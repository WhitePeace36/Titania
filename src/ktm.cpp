/*
 * Kernel Transaction Manager (ktmw32): transaction managers, resource managers,
 * enlistments, and transaction objects for transacted file/registry APIs and KTM SDK callers.
 * Transacted file operations are staged per-transaction and applied on CommitTransaction
 * or discarded on RollbackTransaction / uncommitted handle close.
 */
#include "titania.h"
#include "ktm_internal.h"
#include <atomic>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <mutex>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

using tt_ktm::KtmGuid;
using tt_ktm::KtmGuidKey;
using tt_ktm::KtmGuidKeyHash;
using tt_ktm::KtmRef;
using tt_ktm::KtmRegistry;
using tt_ktm::TRANSACTION_NOTIFICATION_;
using tt_ktm::enlist_destroy;
using tt_ktm::enlist_state;
using tt_ktm::guid_key;
using tt_ktm::ktm_reg;
using tt_ktm::make_guid;
using tt_ktm::reg_erase_if_match_locked;
using tt_ktm::reg_insert_locked;
using tt_ktm::rm_destroy;
using tt_ktm::rm_state;
using tt_ktm::tm_destroy;
using tt_ktm::tm_state;
using tt_ktm::tx_destroy;
using tt_ktm::tx_state;

constexpr DWORD KTM_ERR_INVALID_PARAMETER             = 87u;
constexpr DWORD KTM_ERR_INSUFFICIENT_BUFFER           = 122u;
constexpr DWORD KTM_ERR_ALREADY_EXISTS                = 183u;
constexpr DWORD KTM_ERR_MORE_DATA                     = 234u;
constexpr DWORD KTM_ERR_NOACCESS                      = 998u;
constexpr DWORD KTM_ERR_TRANSACTION_NOT_ACTIVE        = 6701u;
constexpr DWORD KTM_ERR_TRANSACTION_ALREADY_ABORTED   = 6704u;
constexpr DWORD KTM_ERR_TRANSACTION_ALREADY_COMMITTED = 6705u;
constexpr DWORD KTM_ERR_TM_VOLATILE                   = 6828u;
constexpr DWORD KTM_ERR_TRANSACTION_NOT_FOUND         = 6715u;
constexpr DWORD KTM_ERR_RESOURCEMANAGER_NOT_FOUND     = 6716u;
constexpr DWORD KTM_ERR_ENLISTMENT_NOT_FOUND          = 6717u;
constexpr DWORD KTM_ERR_TRANSACTIONMANAGER_NOT_FOUND  = 6718u;
constexpr DWORD KTM_ERR_ENLISTMENT_NOT_SUPERIOR       = 6820u;
constexpr DWORD KTM_ERR_TIMEOUT                       = 1460u;
constexpr ULONG KTM_NOTIFY_END_OF_LOG                 = 0x00002000u;

struct KtmSecAttr { DWORD nLength; void *lpSecurityDescriptor; BOOL bInheritHandle; };
static bool ktm_probe_sid(const void *p)
{
    if (!tt_mem_readable(p, 8)) return false;
    BYTE hdr[8];
    memcpy(hdr, p, sizeof hdr);
    if (hdr[0] != 1 || hdr[1] > 15) return true;
    return tt_mem_readable(p, 8u + 4u * hdr[1]);
}
static bool ktm_probe_acl(const void *p)
{
    if (!tt_mem_readable(p, 8)) return false;
    WORD sz = 0;
    memcpy(&sz, (const BYTE *)p + 2, 2);
    return sz < 8 || tt_mem_readable(p, sz);
}
static bool ktm_probe_sd(const void *sd)
{
    if (!sd) return true;
    if (!tt_mem_readable(sd, 4)) return false;
    BYTE rev = 0; WORD ctrl = 0;
    memcpy(&rev, sd, 1);
    memcpy(&ctrl, (const BYTE *)sd + 2, 2);
    if (ctrl & 0x8000u) {   /* SE_SELF_RELATIVE */
        if (!tt_mem_readable(sd, 20)) return false;
        if (rev != 1) return true;
        const BYTE *base = (const BYTE *)sd;
        for (int i = 0; i < 4; i++) {
            if ((i == 2 && !(ctrl & 0x10u)) || (i == 3 && !(ctrl & 0x04u))) continue;
            DWORD off = 0;
            memcpy(&off, base + 4 + 4 * i, 4);
            if (!off || off < 20 || (off & 3u)) continue;
            uintptr_t target = (uintptr_t)base + off;
            if (target < (uintptr_t)base) return false;
            if (!(i < 2 ? ktm_probe_sid((const void *)target) : ktm_probe_acl((const void *)target))) return false;
        }
        return true;
    }
    const size_t abs_sz = TT_64 ? 40 : 20;
    if (!tt_mem_readable(sd, abs_sz)) return false;
    if (rev != 1) return true;
    const BYTE *base = (const BYTE *)sd;
    const size_t pbase = TT_64 ? 8 : 4;
    for (int i = 0; i < 4; i++) {
        if ((i == 2 && !(ctrl & 0x10u)) || (i == 3 && !(ctrl & 0x04u))) continue;
        void *ptr = nullptr;
        memcpy(&ptr, base + pbase + i * sizeof(void *), sizeof(void *));
        if (!ptr) continue;
        if (!(i < 2 ? ktm_probe_sid(ptr) : ktm_probe_acl(ptr))) return false;
    }
    return true;
}
static bool valid_ktm_sa(const void *sa)
{
    if (!sa) return true;
    if (!tt_mem_readable(sa, sizeof(KtmSecAttr))) return false;
    KtmSecAttr a{};
    memcpy(&a, sa, sizeof(a));
    if (a.nLength < sizeof(KtmSecAttr)) return false;
    if (!ktm_probe_sd(a.lpSecurityDescriptor)) return false;
    return tt_sa_check(&a) == 0;
}

/* Open...: a handle to `o` (a reference, taken over), as its descriptor allows. Without one it has every right, whatever was asked for. */
static HANDLE open_existing(tt_object *o, DWORD access)
{
    DWORD rights = 0;
    if (o->sd) if (DWORD e = tt_ktm_open_rights(o, access, &rights)) { tt_object_release(o); tt_set_last_error(e); return INVALID_HANDLE_VALUE; }
    HANDLE h = rights ? tt_handle_alloc_access(o, rights) : tt_handle_alloc(o);
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    return h;
}

static bool read_optional_wstr(const WCHAR *s, std::u16string &out, size_t max_chars = 1024)
{
    out.clear();
    if (!s) return true;
    size_t n = 0;
    if (!tt_safe_wcsnlen(s, max_chars, &n) || n >= max_chars) return false;
    out.assign((const char16_t *)s, n);
    return true;
}

constexpr size_t KTM_OVERLAPPED_SIZE = sizeof(ULONG_PTR) * 3 + 8; /* 32 on x64, 20 on i386 */
static_assert(KTM_OVERLAPPED_SIZE == (TT_64 ? 32 : 20), "OVERLAPPED ABI size");

} // namespace

static KtmRef<tx_state> tx_get(HANDLE h)
{
    tt::Ref r = tt::handle(h, TT_OBJ_CUSTOM);
    if (!r || r->u.custom.kind != 'T' || r->u.custom.destroy != tx_destroy) return {};
    auto *p = (tx_state *)r->u.custom.data;
    return { std::move(r), p };
}

static KtmRef<tm_state> tm_get(HANDLE h)
{
    tt::Ref r = tt::handle(h, TT_OBJ_CUSTOM);
    if (!r || r->u.custom.kind != 'M' || r->u.custom.destroy != tm_destroy) return {};
    auto *p = (tm_state *)r->u.custom.data;
    return { std::move(r), p };
}

static KtmRef<rm_state> rm_get(HANDLE h)
{
    tt::Ref r = tt::handle(h, TT_OBJ_CUSTOM);
    if (!r || r->u.custom.kind != 'R' || r->u.custom.destroy != rm_destroy) return {};
    auto *p = (rm_state *)r->u.custom.data;
    return { std::move(r), p };
}

static KtmRef<enlist_state> enlist_get(HANDLE h)
{
    tt::Ref r = tt::handle(h, TT_OBJ_CUSTOM);
    if (!r || r->u.custom.kind != 'E' || r->u.custom.destroy != enlist_destroy) return {};
    auto *p = (enlist_state *)r->u.custom.data;
    return { std::move(r), p };
}

/* Returns 0 (active), 1 (committed), 2 (rolled back), or -1 (not a KTM transaction handle). */
int tt_ktm_tx_state(HANDLE h)
{
    auto t = tx_get(h);
    if (!t) return -1;
    auto &reg = ktm_reg();
    tt::ScopedLock lk(reg.mu);
    return (int)t->state;
}

/* ---- Transaction APIs ---- */

static WINAPI HANDLE tt_CreateTransaction(void *sa, void *uow, DWORD opts, DWORD iso, DWORD isof, DWORD timeout, LPWSTR desc)
{
    if (!valid_ktm_sa(sa) || (opts & ~1u) != 0 || isof != 0) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    tt_tx_recover();
    KtmGuid id = make_guid();
    if (uow) {
        if (!tt_mem_readable(uow, sizeof(KtmGuid))) {
            tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
            return INVALID_HANDLE_VALUE;
        }
        memcpy(&id, uow, sizeof(KtmGuid));
    }
    std::u16string dstr;
    if (!read_optional_wstr(desc, dstr)) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    auto *t = new (std::nothrow) tx_state();
    if (!t) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    t->state = 0;
    t->id = id;
    t->iso = iso;
    t->isof = isof;
    t->timeout = timeout;
    t->timeout_100ns = timeout ? -((int64_t)timeout * 10000LL) : 0;
    t->create_seq = tt_ktm::next_tx_seq();
    t->desc = std::move(dstr);
    o->u.custom.kind = 'T';
    o->u.custom.data = t;
    o->u.custom.destroy = tx_destroy;
    if (sa) tt_object_created(o, sa);   /* its descriptor, before it can be found */

    /* Register BEFORE publishing handle to guest (H1) */
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        if (!reg_insert_locked(reg.txs, id, o)) {
            o->u.custom.destroy = nullptr;
            o->u.custom.data = nullptr;
            delete t;
            tt_object_release(o);
            tt_set_last_error(KTM_ERR_ALREADY_EXISTS);
            return INVALID_HANDLE_VALUE;
        }
    }
    HANDLE h = tt_handle_alloc_sa(o, sa);
    if (!h) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    tt_set_last_error(0);
    return h;
}

static WINAPI HANDLE tt_PrivCreateTransaction(void *sa, void *uow, DWORD opts, DWORD iso, DWORD isof, DWORD timeout, LPWSTR desc)
{
    return tt_CreateTransaction(sa, uow, opts, iso, isof, timeout, desc);
}

static WINAPI HANDLE tt_OpenTransaction(DWORD desired_access, void *tx_id)
{
    if (!tx_id || !tt_mem_readable(tx_id, sizeof(KtmGuid))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    KtmGuid g{};
    memcpy(&g, tx_id, sizeof(g));
    tt_object *found = nullptr;
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        auto it = reg.txs.find(guid_key(g));
        if (it != reg.txs.end()) {
            tt_object *o = it->second;
            int refs = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
            while (refs > 0 && !__atomic_compare_exchange_n(&o->refs, &refs, refs + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            if (refs > 0) found = o;
        }
    }
    if (!found) {
        tt_set_last_error(KTM_ERR_TRANSACTION_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return open_existing(found, desired_access);
}

static WINAPI BOOL tt_CommitTransaction(HANDLE h)
{
    auto t = tx_get(h);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    KtmGuid tx_id{};
    std::unordered_map<std::string, tt_ktm::TxStagedFile> staged;
    std::vector<std::pair<tt_object *, tt_ktm::KtmNotification>> pending_notifs;
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        if (t->state == 1) { tt_set_last_error(KTM_ERR_TRANSACTION_ALREADY_COMMITTED); return FALSE; }
        if (t->state == 2) { tt_set_last_error(KTM_ERR_TRANSACTION_ALREADY_ABORTED); return FALSE; }
        t->state = 1;
        tx_id = t->id;
        staged = std::move(t->staged_files);
        for (const auto &kv : reg.enlists) {
            tt_object *eo = kv.second;
            if (!eo || __atomic_load_n(&eo->refs, __ATOMIC_ACQUIRE) <= 0) continue;
            auto *es = (enlist_state *)eo->u.custom.data;
            if (!es || !tt_ktm::guid_eq(es->tx_id, tx_id)) continue;
            ULONG bit = (es->mask & tt_ktm::NOTIFY_PREPREPARE) ? tt_ktm::NOTIFY_PREPREPARE
                      : (es->mask & tt_ktm::NOTIFY_PREPARE)    ? tt_ktm::NOTIFY_PREPARE
                      : (es->mask & tt_ktm::NOTIFY_COMMIT)     ? tt_ktm::NOTIFY_COMMIT : 0u;
            if (!bit) continue;
            if (tt_object *rmo = tt_ktm::reg_find_addref_locked(reg.rms, es->rm_id)) {
                tt_ktm::KtmNotification kn{};
                kn.tx_key = es->key;
                kn.notif_type = bit;
                kn.vclock = 1;
                pending_notifs.push_back({ rmo, std::move(kn) });
            }
        }
    }
    int err = tt_ktm::tx_apply_staged_commit(t.ptr, staged);
    for (auto &pn : pending_notifs) {
        if (!err) tt_ktm::rm_deliver_notification(pn.first, pn.second);
        tt_object_release(pn.first);
    }
    if (err) { tt_set_last_error(tt_errno_to_win(err)); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_CommitTransactionAsync(HANDLE h) { return tt_CommitTransaction(h); }

static WINAPI BOOL tt_RollbackTransaction(HANDLE h)
{
    auto t = tx_get(h);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    KtmGuid tx_id{};
    std::unordered_map<std::string, tt_ktm::TxStagedFile> staged;
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        if (t->state == 1) { tt_set_last_error(KTM_ERR_TRANSACTION_ALREADY_COMMITTED); return FALSE; }
        if (t->state == 2) return TRUE;
        t->state = 2;
        tx_id = t->id;
        staged = std::move(t->staged_files);
    }
    tt_ktm::tx_discard_staged(staged);
    tt_ktm::tx_notify_enlistments(tx_id, tt_ktm::NOTIFY_ROLLBACK, 1);
    return TRUE;
}

static WINAPI BOOL tt_RollbackTransactionAsync(HANDLE h) { return tt_RollbackTransaction(h); }

static WINAPI BOOL tt_GetTransactionId(HANDLE h, void *out_id)
{
    auto t = tx_get(h);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!out_id || !tt_mem_writable(out_id, sizeof(KtmGuid))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    memcpy(out_id, &t->id, sizeof(KtmGuid));
    return TRUE;
}

/* TRANSACTION_OUTCOME: 1 undetermined, 2 committed, 3 aborted */
static WINAPI BOOL tt_GetTransactionInformation(HANDLE h, DWORD *outcome, DWORD *iso, DWORD *isof, DWORD *timeout, DWORD n, LPWSTR desc)
{
    auto t = tx_get(h);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if ((outcome && !tt_mem_writable(outcome, sizeof(DWORD))) ||
        (iso && !tt_mem_writable(iso, sizeof(DWORD))) ||
        (isof && !tt_mem_writable(isof, sizeof(DWORD))) ||
        (timeout && !tt_mem_writable(timeout, sizeof(DWORD)))) {
        tt_set_last_error(KTM_ERR_NOACCESS);
        return FALSE;
    }
    if (desc && n) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes) || !tt_mem_writable(desc, bytes)) {
            tt_set_last_error(KTM_ERR_NOACCESS);
            return FALSE;
        }
    }
    DWORD st_val = 0, iso_val = 0, isof_val = 0, to_val = 0;
    std::u16string desc_copy;
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        st_val = t->state;
        iso_val = t->iso;
        isof_val = t->isof;
        to_val = t->timeout;
        if (desc && n) desc_copy = t->desc;
    }
    if (outcome) *outcome = st_val == 1 ? 2 : st_val == 2 ? 3 : 1;
    if (iso) *iso = iso_val;
    if (isof) *isof = isof_val;
    if (timeout) *timeout = to_val;
    if (desc && n) {
        size_t copy = desc_copy.size();
        bool truncated = copy + 1 > (size_t)n;
        if (truncated) copy = (size_t)n - 1;
        if (copy) memcpy(desc, desc_copy.data(), copy * sizeof(WCHAR));
        desc[copy] = 0;
        if (truncated) {
            tt_set_last_error(KTM_ERR_MORE_DATA);
            return FALSE;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_SetTransactionInformation(HANDLE h, DWORD iso, DWORD isof, DWORD timeout, LPWSTR desc)
{
    auto t = tx_get(h);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    std::u16string dstr;
    if (desc && !read_optional_wstr(desc, dstr)) {
        tt_set_last_error(KTM_ERR_NOACCESS);
        return FALSE;
    }
    if (desc && dstr.empty()) {
        tt_set_last_error(24u /* ERROR_BAD_LENGTH */);
        return FALSE;
    }
    auto &reg = ktm_reg();
    tt::ScopedLock lk(reg.mu);
    if (t->state != 0) {
        tt_set_last_error(KTM_ERR_TRANSACTION_NOT_ACTIVE);
        return FALSE;
    }
    t->iso = iso;
    t->isof = isof;
    t->timeout = timeout;
    t->timeout_100ns = timeout ? -((int64_t)timeout * 10000LL) : 0;
    if (desc) t->desc = std::move(dstr);
    return TRUE;
}

/* ---- Transaction Manager APIs ---- */

static WINAPI HANDLE tt_CreateTransactionManager(void *sa, LPWSTR log_file_name, ULONG create_opts, ULONG commit_strength)
{
    if (!valid_ktm_sa(sa) || (create_opts & ~tt_ktm::TM_OPT_MAX) != 0) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    std::u16string lname;
    if (!read_optional_wstr(log_file_name, lname)) {
        tt_set_last_error(KTM_ERR_NOACCESS);
        return INVALID_HANDLE_VALUE;
    }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    auto *m = new (std::nothrow) tm_state();
    if (!m) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    m->id = make_guid();
    m->log_id = make_guid();
    m->log_name = std::move(lname);
    m->create_opts = create_opts;
    m->commit_strength = commit_strength;
    m->volatile_tm = m->log_name.empty() || ((create_opts & 0x00000001u) != 0);
    o->u.custom.kind = 'M';
    o->u.custom.data = m;
    o->u.custom.destroy = tm_destroy;
    if (sa) tt_object_created(o, sa);   /* its descriptor, before it can be found */
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        reg_insert_locked(reg.tms, m->id, o);
    }
    HANDLE h = tt_handle_alloc_sa(o, sa);
    if (!h) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

static WINAPI HANDLE tt_OpenTransactionManager(LPWSTR log_file_name, DWORD desired_access, ULONG open_opts)
{
    (void)open_opts;
    if (!log_file_name) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    std::u16string lname;
    if (!read_optional_wstr(log_file_name, lname) || lname.empty()) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    tt_object *found = nullptr;
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        for (auto &kv : reg.tms) {
            tt_object *o = kv.second;
            int refs = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
            if (refs <= 0) continue;
            auto *m = (tm_state *)o->u.custom.data;
            if (m && m->log_name == lname) {
                while (refs > 0 && !__atomic_compare_exchange_n(&o->refs, &refs, refs + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
                if (refs > 0) { found = o; break; }
            }
        }
    }
    if (!found) {
        tt_set_last_error(KTM_ERR_TRANSACTIONMANAGER_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return open_existing(found, desired_access);
}

static WINAPI HANDLE tt_OpenTransactionManagerById(void *tm_id, DWORD desired_access, ULONG open_opts)
{
    (void)open_opts;
    if (!tm_id || !tt_mem_readable(tm_id, sizeof(KtmGuid))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    KtmGuid g{};
    memcpy(&g, tm_id, sizeof(g));
    tt_object *found = nullptr;
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        auto it = reg.tms.find(guid_key(g));
        if (it != reg.tms.end()) {
            tt_object *o = it->second;
            int refs = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
            while (refs > 0 && !__atomic_compare_exchange_n(&o->refs, &refs, refs + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            if (refs > 0) found = o;
        }
    }
    if (!found) {
        tt_set_last_error(KTM_ERR_TRANSACTIONMANAGER_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return open_existing(found, desired_access);
}

static WINAPI BOOL tt_GetTransactionManagerId(HANDLE h, void *out_id)
{
    auto m = tm_get(h);
    if (!m) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!out_id || !tt_mem_writable(out_id, sizeof(KtmGuid))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    memcpy(out_id, &m->id, sizeof(KtmGuid));
    return TRUE;
}

static WINAPI BOOL tt_GetCurrentClockTransactionManager(HANDLE h, void *vclock_out)
{
    auto m = tm_get(h);
    if (!m) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!vclock_out || !tt_mem_writable(vclock_out, sizeof(int64_t))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    int64_t vc = 0;
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        vc = m->vclock;
    }
    memcpy(vclock_out, &vc, sizeof(vc));
    return TRUE;
}

static WINAPI BOOL tt_RecoverTransactionManager(HANDLE h)
{
    auto m = tm_get(h);
    if (!m) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    auto &reg = ktm_reg();
    tt::ScopedLock lk(reg.mu);
    if (m->volatile_tm) {
        tt_set_last_error(KTM_ERR_TM_VOLATILE);
        return FALSE;
    }
    m->recovered = true;
    return TRUE;
}

static WINAPI BOOL tt_RollforwardTransactionManager(HANDLE h, void *vclock_in)
{
    auto m = tm_get(h);
    if (!m) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    int64_t vc = 0;
    bool has_vc = false;
    if (vclock_in) {
        if (!tt_mem_readable(vclock_in, sizeof(int64_t))) {
            tt_set_last_error(KTM_ERR_NOACCESS);
            return FALSE;
        }
        memcpy(&vc, vclock_in, sizeof(vc));
        has_vc = true;
    }
    auto &reg = ktm_reg();
    tt::ScopedLock lk(reg.mu);
    if (has_vc && vc > m->vclock) m->vclock = vc;
    m->recovered = true;
    return TRUE;
}

static WINAPI BOOL tt_RenameTransactionManager(LPWSTR log_file_name, void *existing_tm_guid)
{
    if (!log_file_name || !existing_tm_guid || !tt_mem_readable(existing_tm_guid, sizeof(KtmGuid))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string lname;
    if (!read_optional_wstr(log_file_name, lname) || lname.empty()) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    KtmGuid g{};
    memcpy(&g, existing_tm_guid, sizeof(g));
    auto &reg = ktm_reg();
    tt::ScopedLock lk(reg.mu);
    auto it = reg.tms.find(guid_key(g));
    if (it == reg.tms.end() || __atomic_load_n(&it->second->refs, __ATOMIC_ACQUIRE) <= 0) {
        tt_set_last_error(KTM_ERR_TRANSACTIONMANAGER_NOT_FOUND);
        return FALSE;
    }
    auto *m = (tm_state *)it->second->u.custom.data;
    if (m) m->log_name = std::move(lname);
    return TRUE;
}

static WINAPI BOOL tt_PrivIsLogWritableTransactionManager(HANDLE h)
{
    auto m = tm_get(h);
    if (!m) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return !m->volatile_tm ? TRUE : FALSE;
}

/* ---- Resource Manager APIs ---- */

static WINAPI HANDLE tt_CreateResourceManager(void *sa, void *rm_id, DWORD create_opts, HANDLE tm_handle, LPWSTR desc)
{
    auto m = tm_get(tm_handle);
    if (!m) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return INVALID_HANDLE_VALUE;
    }
    KtmGuid id = make_guid();
    if (rm_id) {
        if (!tt_mem_readable(rm_id, sizeof(KtmGuid))) {
            tt_set_last_error(KTM_ERR_NOACCESS);
            return INVALID_HANDLE_VALUE;
        }
        memcpy(&id, rm_id, sizeof(id));
    }
    if (!valid_ktm_sa(sa) || (create_opts & ~tt_ktm::RM_OPT_MAX) != 0) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    std::u16string dstr;
    if (!read_optional_wstr(desc, dstr)) {
        tt_set_last_error(KTM_ERR_NOACCESS);
        return INVALID_HANDLE_VALUE;
    }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    auto *r = new (std::nothrow) rm_state();
    if (!r) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    r->id = id;
    r->tm_id = m->id;
    r->create_opts = create_opts;
    r->desc = std::move(dstr);
    o->u.custom.kind = 'R';
    o->u.custom.data = r;
    o->u.custom.destroy = rm_destroy;
    if (sa) tt_object_created(o, sa);   /* its descriptor, before it can be found */
    o->u.custom.last_close = tt_ktm::rm_last_close;
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        if (!reg_insert_locked(reg.rms, id, o)) {
            o->u.custom.destroy = nullptr;
            o->u.custom.data = nullptr;
            delete r;
            tt_object_release(o);
            tt_set_last_error(KTM_ERR_ALREADY_EXISTS);
            return INVALID_HANDLE_VALUE;
        }
    }
    HANDLE h = tt_handle_alloc_sa(o, sa);
    if (!h) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

static WINAPI HANDLE tt_OpenResourceManager(DWORD desired_access, HANDLE tm_handle, void *rm_guid)
{
    auto m = tm_get(tm_handle);
    if (!m) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return INVALID_HANDLE_VALUE;
    }
    if (!rm_guid || !tt_mem_readable(rm_guid, sizeof(KtmGuid))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    KtmGuid g{};
    memcpy(&g, rm_guid, sizeof(g));
    tt_object *found = nullptr;
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        auto it = reg.rms.find(guid_key(g));
        if (it != reg.rms.end()) {
            tt_object *o = it->second;
            int refs = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
            while (refs > 0 && !__atomic_compare_exchange_n(&o->refs, &refs, refs + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            if (refs > 0) found = o;
        }
    }
    if (!found) {
        tt_set_last_error(KTM_ERR_RESOURCEMANAGER_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return open_existing(found, desired_access);
}

static WINAPI BOOL tt_RecoverResourceManager(HANDLE h)
{
    auto r = rm_get(h);
    if (!r) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    bool first = false;
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        first = !r->recovered;
        r->recovered = true;
    }
    if (first) {
        tt_ktm::KtmNotification kn{};
        kn.tx_key = nullptr;
        kn.notif_type = KTM_NOTIFY_END_OF_LOG;
        kn.vclock = 0;
        tt_ktm::rm_deliver_notification(r.obj.get(), kn);
    }
    return TRUE;
}

static WINAPI BOOL tt_SetResourceManagerCompletionPort(HANDLE h, HANDLE iocp, ULONG_PTR key)
{
    auto r = rm_get(h);
    if (!r) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::Ref iocp_ref;
    if (!iocp || tt_nt_ref(iocp, TT_OBJ_IOCP, iocp_ref) != 0) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&r->nq_mu);
    tt::Ref old_iocp = std::move(r->iocp_obj);
    r->iocp = iocp;
    r->iocp_obj = std::move(iocp_ref);
    r->iocp_key = key;
    pthread_mutex_unlock(&r->nq_mu);
    (void)old_iocp;
    return TRUE;
}

static WINAPI BOOL tt_GetNotificationResourceManager(HANDLE h, void *notif, ULONG notif_len, DWORD timeout_ms, ULONG *ret_len)
{
    auto r = rm_get(h);
    if (!r) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (ret_len && !tt_mem_writable(ret_len, sizeof(ULONG))) {
        tt_set_last_error(KTM_ERR_NOACCESS);
        return FALSE;
    }
    if (!notif || notif_len < sizeof(TRANSACTION_NOTIFICATION_)) {
        if (ret_len) *ret_len = sizeof(TRANSACTION_NOTIFICATION_);
        tt_set_last_error(KTM_ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(notif, notif_len)) {
        tt_set_last_error(KTM_ERR_NOACCESS);
        return FALSE;
    }
    struct timespec deadline {};
    bool has_deadline = (timeout_ms != 0 && timeout_ms != 0xFFFFFFFFu);
    if (has_deadline) {
        clock_gettime(CLOCK_MONOTONIC, &deadline);
        deadline.tv_sec += (time_t)(timeout_ms / 1000u);
        deadline.tv_nsec += (long)((timeout_ms % 1000u) * 1000000u);
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec++;
            deadline.tv_nsec -= 1000000000L;
        }
    }
    tt_ktm::KtmNotification item{};
    pthread_mutex_lock(&r->nq_mu);
    while (r->nq.empty() && !r->closed) {
        if (timeout_ms == 0) {
            pthread_mutex_unlock(&r->nq_mu);
            if (ret_len) *ret_len = 0;
            tt_set_last_error(KTM_ERR_TIMEOUT);
            return FALSE;
        }
        int rc = has_deadline ? pthread_cond_clockwait(&r->nq_cv, &r->nq_mu, CLOCK_MONOTONIC, &deadline)
                              : pthread_cond_wait(&r->nq_cv, &r->nq_mu);
        if (rc == ETIMEDOUT && r->nq.empty()) {
            pthread_mutex_unlock(&r->nq_mu);
            if (ret_len) *ret_len = 0;
            tt_set_last_error(KTM_ERR_TIMEOUT);
            return FALSE;
        }
    }
    if (r->nq.empty()) {
        pthread_mutex_unlock(&r->nq_mu);
        if (ret_len) *ret_len = 0;
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    ULONG need = (ULONG)(sizeof(TRANSACTION_NOTIFICATION_) + r->nq.front().args.size());
    if (notif_len < need) {
        pthread_mutex_unlock(&r->nq_mu);
        if (ret_len) *ret_len = need;
        tt_set_last_error(KTM_ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    item = std::move(r->nq.front());
    r->nq.pop_front();
    pthread_mutex_unlock(&r->nq_mu);

    TRANSACTION_NOTIFICATION_ hdr{};
    hdr.TransactionKey = item.tx_key;
    hdr.TransactionNotification = item.notif_type;
    hdr.TmVirtualClock = item.vclock;
    hdr.ArgumentLength = (ULONG)item.args.size();
    memcpy(notif, &hdr, sizeof(hdr));
    if (!item.args.empty()) memcpy((BYTE *)notif + sizeof(hdr), item.args.data(), item.args.size());
    if (ret_len) *ret_len = need;
    return TRUE;
}

static WINAPI BOOL tt_GetNotificationResourceManagerAsync(HANDLE h, void *notif, ULONG notif_len, ULONG *ret_len, void *ov)
{
    auto r = rm_get(h);
    if (!r) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (ret_len && !tt_mem_writable(ret_len, sizeof(ULONG))) {
        tt_set_last_error(KTM_ERR_NOACCESS);
        return FALSE;
    }
    if (!notif || notif_len < sizeof(TRANSACTION_NOTIFICATION_)) {
        if (ret_len) *ret_len = sizeof(TRANSACTION_NOTIFICATION_);
        tt_set_last_error(KTM_ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(notif, notif_len)) {
        tt_set_last_error(KTM_ERR_NOACCESS);
        return FALSE;
    }
    if (!ov || !tt_mem_writable(ov, KTM_OVERLAPPED_SIZE)) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (ret_len) *ret_len = 0;
    tt_set_last_error(KTM_ERR_TIMEOUT);
    return FALSE;
}

static WINAPI BOOL tt_PrivPropagationComplete(HANDLE h, ULONG request_cookie, ULONG buf_len, void *buf)
{
    auto r = rm_get(h);
    if (!r) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (buf_len && (!buf || !tt_mem_readable(buf, buf_len))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    (void)request_cookie;
    return TRUE;
}

static WINAPI BOOL tt_PrivPropagationFailed(HANDLE h, ULONG request_cookie)
{
    auto r = rm_get(h);
    if (!r) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    (void)request_cookie;
    return TRUE;
}

static WINAPI BOOL tt_PrivRegisterProtocolAddressInformation(HANDLE h, void *protocol_id, ULONG info_size, void *info, ULONG create_opts)
{
    auto r = rm_get(h);
    if (!r) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!protocol_id || !tt_mem_readable(protocol_id, sizeof(KtmGuid))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (info_size && (!info || !tt_mem_readable(info, info_size))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    (void)create_opts;
    return TRUE;
}

/* ---- Enlistment APIs ---- */

static WINAPI HANDLE tt_CreateEnlistment(void *sa, HANDLE rm_handle, HANDLE tx_handle, DWORD notif_mask, DWORD create_opts, void *enlist_key)
{
    if (!valid_ktm_sa(sa)) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    auto r = rm_get(rm_handle);
    if (!r) { tt_set_last_error(ERROR_INVALID_HANDLE); return INVALID_HANDLE_VALUE; }
    auto t = tx_get(tx_handle);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return INVALID_HANDLE_VALUE; }
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        if (t->state != 0) {
            tt_set_last_error(KTM_ERR_TRANSACTION_NOT_ACTIVE);
            return INVALID_HANDLE_VALUE;
        }
    }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    auto *e = new (std::nothrow) enlist_state();
    if (!e) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    e->id = make_guid();
    e->tm_id = r->tm_id;
    e->rm_id = r->id;
    e->tx_id = t->id;
    e->mask = notif_mask;
    e->create_opts = create_opts;
    e->key = enlist_key;
    o->u.custom.kind = 'E';
    o->u.custom.data = e;
    o->u.custom.destroy = enlist_destroy;
    if (sa) tt_object_created(o, sa);   /* its descriptor, before it can be found */
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        reg_insert_locked(reg.enlists, e->id, o);
    }
    HANDLE h = tt_handle_alloc_sa(o, sa);
    if (!h) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

static WINAPI HANDLE tt_OpenEnlistment(DWORD desired_access, HANDLE rm_handle, void *enlist_id)
{
    auto r = rm_get(rm_handle);
    if (!r) { tt_set_last_error(ERROR_INVALID_HANDLE); return INVALID_HANDLE_VALUE; }
    if (!enlist_id || !tt_mem_readable(enlist_id, sizeof(KtmGuid))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    KtmGuid g{};
    memcpy(&g, enlist_id, sizeof(g));
    tt_object *found = nullptr;
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        auto it = reg.enlists.find(guid_key(g));
        if (it != reg.enlists.end()) {
            tt_object *o = it->second;
            int refs = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
            while (refs > 0 && !__atomic_compare_exchange_n(&o->refs, &refs, refs + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            if (refs > 0) found = o;
        }
    }
    if (!found) {
        tt_set_last_error(KTM_ERR_ENLISTMENT_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return open_existing(found, desired_access);
}

static WINAPI BOOL tt_GetEnlistmentId(HANDLE h, void *out_id)
{
    auto e = enlist_get(h);
    if (!e) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!out_id || !tt_mem_writable(out_id, sizeof(KtmGuid))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    memcpy(out_id, &e->id, sizeof(KtmGuid));
    return TRUE;
}

static WINAPI BOOL tt_SetEnlistmentRecoveryInformation(HANDLE h, ULONG buf_size, void *buf)
{
    auto e = enlist_get(h);
    if (!e) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (buf_size && (!buf || !tt_mem_readable(buf, buf_size))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    auto &reg = ktm_reg();
    tt::ScopedLock lk(reg.mu);
    e->recovery_info.resize(buf_size);
    if (buf_size) memcpy(e->recovery_info.data(), buf, buf_size);
    return TRUE;
}

static WINAPI BOOL tt_GetEnlistmentRecoveryInformation(HANDLE h, ULONG buf_size, void *buf, ULONG *buf_used)
{
    auto e = enlist_get(h);
    if (!e) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (buf_used && !tt_mem_writable(buf_used, sizeof(ULONG))) {
        tt_set_last_error(KTM_ERR_NOACCESS);
        return FALSE;
    }
    std::vector<BYTE> copy;
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        copy = e->recovery_info;
    }
    ULONG need = (ULONG)copy.size();
    if (buf_used) *buf_used = need;
    if (buf_size < need) {
        tt_set_last_error(KTM_ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (need > 0) {
        if (!buf || !tt_mem_writable(buf, need)) {
            tt_set_last_error(KTM_ERR_NOACCESS);
            return FALSE;
        }
        memcpy(buf, copy.data(), need);
    }
    return TRUE;
}

static WINAPI BOOL tt_RecoverEnlistment(HANDLE h, void *enlist_key)
{
    auto e = enlist_get(h);
    if (!e) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    auto &reg = ktm_reg();
    tt::ScopedLock lk(reg.mu);
    e->key = enlist_key;
    return TRUE;
}

static BOOL enlist_phase_op(HANDLE h, void *vclock, DWORD target_phase, bool require_superior, ULONG next_notif = 0)
{
    auto e = enlist_get(h);
    if (!e) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (vclock && !tt_mem_readable(vclock, sizeof(int64_t))) {
        tt_set_last_error(KTM_ERR_NOACCESS);
        return FALSE;
    }
    tt_object *rmo = nullptr;
    tt_ktm::KtmNotification kn{};
    {
        auto &reg = ktm_reg();
        tt::ScopedLock lk(reg.mu);
        if (require_superior && !(e->create_opts & 0x00000001u)) {
            tt_set_last_error(KTM_ERR_ENLISTMENT_NOT_SUPERIOR);
            return FALSE;
        }
        bool advance = (e->phase < target_phase);
        e->phase = target_phase;
        if (advance && next_notif) {
            auto it = reg.txs.find(guid_key(e->tx_id));
            bool tx_committing = false;
            if (it != reg.txs.end() && it->second && __atomic_load_n(&it->second->refs, __ATOMIC_ACQUIRE) > 0) {
                auto *ts = (tx_state *)it->second->u.custom.data;
                if (ts && ts->state == 1) tx_committing = true;
            }
            if (tx_committing) {
                ULONG bit = (next_notif == tt_ktm::NOTIFY_PREPARE)
                          ? ((e->mask & tt_ktm::NOTIFY_PREPARE) ? tt_ktm::NOTIFY_PREPARE
                             : (e->mask & tt_ktm::NOTIFY_COMMIT) ? tt_ktm::NOTIFY_COMMIT : 0u)
                          : ((e->mask & tt_ktm::NOTIFY_COMMIT) ? tt_ktm::NOTIFY_COMMIT : 0u);
                if (bit) {
                    rmo = tt_ktm::reg_find_addref_locked(reg.rms, e->rm_id);
                    if (rmo) {
                        kn.tx_key = e->key;
                        kn.notif_type = bit;
                        kn.vclock = 1;
                    }
                }
            }
        }
    }
    if (rmo) {
        tt_ktm::rm_deliver_notification(rmo, kn);
        tt_object_release(rmo);
    }
    return TRUE;
}

static WINAPI BOOL tt_PrePrepareEnlistment(HANDLE h, void *vc) { return enlist_phase_op(h, vc, 1, true); }
static WINAPI BOOL tt_PrepareEnlistment(HANDLE h, void *vc)    { return enlist_phase_op(h, vc, 2, true); }
static WINAPI BOOL tt_CommitEnlistment(HANDLE h, void *vc)     { return enlist_phase_op(h, vc, 3, true); }
static WINAPI BOOL tt_RollbackEnlistment(HANDLE h, void *vc)   { return enlist_phase_op(h, vc, 4, false); }
static WINAPI BOOL tt_ReadOnlyEnlistment(HANDLE h, void *vc)   { return enlist_phase_op(h, vc, 5, false); }

static WINAPI BOOL tt_PrePrepareComplete(HANDLE h, void *vc)   { return enlist_phase_op(h, vc, 1, false, tt_ktm::NOTIFY_PREPARE); }
static WINAPI BOOL tt_PrepareComplete(HANDLE h, void *vc)      { return enlist_phase_op(h, vc, 2, false, tt_ktm::NOTIFY_COMMIT); }
static WINAPI BOOL tt_CommitComplete(HANDLE h, void *vc)       { return enlist_phase_op(h, vc, 3, false); }
static WINAPI BOOL tt_RollbackComplete(HANDLE h, void *vc)     { return enlist_phase_op(h, vc, 4, false); }
static WINAPI BOOL tt_SinglePhaseReject(HANDLE h, void *vc)    { return enlist_phase_op(h, vc, 4, false); }

TT_EXPORTS("ktmw32", ktm,
    TT_X(CommitComplete),
    TT_X(CommitEnlistment),
    TT_X(CommitTransaction),
    TT_X(CommitTransactionAsync),
    TT_X(CreateEnlistment),
    TT_X(CreateResourceManager),
    TT_X(CreateTransaction),
    TT_X(CreateTransactionManager),
    TT_X(GetCurrentClockTransactionManager),
    TT_X(GetEnlistmentId),
    TT_X(GetEnlistmentRecoveryInformation),
    TT_X(GetNotificationResourceManager),
    TT_X(GetNotificationResourceManagerAsync),
    TT_X(GetTransactionId),
    TT_X(GetTransactionInformation),
    TT_X(GetTransactionManagerId),
    TT_X(OpenEnlistment),
    TT_X(OpenResourceManager),
    TT_X(OpenTransaction),
    TT_X(OpenTransactionManager),
    TT_X(OpenTransactionManagerById),
    TT_X(PrePrepareComplete),
    TT_X(PrePrepareEnlistment),
    TT_X(PrepareComplete),
    TT_X(PrepareEnlistment),
    TT_X(PrivCreateTransaction),
    TT_X(PrivIsLogWritableTransactionManager),
    TT_X(PrivPropagationComplete),
    TT_X(PrivPropagationFailed),
    TT_X(PrivRegisterProtocolAddressInformation),
    TT_X(ReadOnlyEnlistment),
    TT_X(RecoverEnlistment),
    TT_X(RecoverResourceManager),
    TT_X(RecoverTransactionManager),
    TT_X(RenameTransactionManager),
    TT_X(RollbackComplete),
    TT_X(RollbackEnlistment),
    TT_X(RollbackTransaction),
    TT_X(RollbackTransactionAsync),
    TT_X(RollforwardTransactionManager),
    TT_X(SetEnlistmentRecoveryInformation),
    TT_X(SetResourceManagerCompletionPort),
    TT_X(SetTransactionInformation),
    TT_X(SinglePhaseReject))
