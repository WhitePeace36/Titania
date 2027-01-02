/*
 * Kernel Transaction Manager (ktmw32): transaction managers, resource managers,
 * enlistments, and transaction objects for transacted file/registry APIs and KTM SDK callers.
 * Transacted file operations are staged per-transaction and applied on CommitTransaction
 * or discarded on RollbackTransaction / uncommitted handle close.
 */
#include "titania.h"
#include "ktm_internal.h"
#include "util/handle_rights.h"
#include "util/named_object.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/io_threads.h"
#include "util/sa_copy.h"
#include "util/sd_probe.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <atomic>
#include <cerrno>
#include <cstdlib>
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
static bool valid_ktm_sa(const void *&sa, tt_sa_copy &own)
{
    if (!sa) return true;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(sa, sizeof(KtmSecAttr), &pst)) return false;
    KtmSecAttr a{};
    tt_read_once(a, sa);
    if (a.nLength < sizeof(KtmSecAttr)) return false;
    if (a.lpSecurityDescriptor && !tt_probe_sd_read(a.lpSecurityDescriptor, &pst)) return false;
    const void *p = &a;
    if (own.check(p) != 0) return false;
    sa = p;
    return true;
}

/* Open...: a handle to `o` (handle-pinned reference, taken over), with the requested/allowed rights. */
static HANDLE open_existing(tt_object *o, DWORD access)
{
    DWORD rights = 0;
    if (DWORD e = tt_ktm_open_rights(o, access, &rights)) { tt_object_handle_unpin(o); tt_set_last_error(e); return INVALID_HANDLE_VALUE; }
    HANDLE h = tt_handle_alloc_counted(o, rights, false, true);
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    return h;
}

static bool read_optional_wstr(const WCHAR *s, std::u16string &out)
{
    return tt_peek_guest_wstr(s, out, /*allow_null=*/true);
}

constexpr size_t KTM_OVERLAPPED_SIZE = sizeof(ULONG_PTR) * 3 + 8; /* 32 on x64, 20 on i386 */
static_assert(KTM_OVERLAPPED_SIZE == (TT_64 ? 32 : 20), "OVERLAPPED ABI size");

} // namespace

template <class T>
static DWORD ktm_ref(HANDLE h, int kind, void (*destroy_fn)(void *), DWORD req_right, KtmRef<T> &out, DWORD *rights_out = nullptr)
{
    if (tt_is_pseudo_handle(h)) return ERROR_INVALID_HANDLE;
    DWORD granted = 0;
    tt::Ref r = tt_ref_rights(h, TT_OBJ_CUSTOM, &granted);
    if (!r || r->u.custom.kind != kind || r->u.custom.destroy != destroy_fn || !r->u.custom.data)
        return ERROR_INVALID_HANDLE;
    if (req_right && !tt_rights_all(granted, req_right))
        return ERROR_ACCESS_DENIED;
    if (rights_out) *rights_out = granted;
    out.ptr = (T *)r->u.custom.data;
    out.obj = std::move(r);
    return 0;
}

static DWORD tx_get(HANDLE h, DWORD req_right, KtmRef<tx_state> &out)
{
    return ktm_ref(h, tt_ktm::KIND_TX, tx_destroy, req_right, out);
}

static DWORD tm_get(HANDLE h, DWORD req_right, KtmRef<tm_state> &out)
{
    return ktm_ref(h, tt_ktm::KIND_TM, tm_destroy, req_right, out);
}

static DWORD rm_get(HANDLE h, DWORD req_right, KtmRef<rm_state> &out)
{
    return ktm_ref(h, tt_ktm::KIND_RM, rm_destroy, req_right, out);
}

static DWORD enlist_get(HANDLE h, DWORD req_right, KtmRef<enlist_state> &out, DWORD *rights_out = nullptr)
{
    return ktm_ref(h, tt_ktm::KIND_EN, enlist_destroy, req_right, out, rights_out);
}

/* Returns 0 (active), 1 (committed), 2 (rolled back), or -1 (not a KTM transaction handle). */
WINAPI int tt_ktm_tx_state(HANDLE h)
{
    KtmRef<tx_state> t;
    if (tx_get(h, 0, t)) return -1;
    auto &reg = ktm_reg();
    tt::SysvScopedLock lk(reg.mu);
    return (int)t->state;
}

/* ---- Transaction APIs ---- */

static WINAPI HANDLE tt_CreateTransaction(void *sa, void *uow, DWORD opts, DWORD iso, DWORD isof, DWORD timeout, LPWSTR desc)
{
    tt_sa_copy sa_own;
    const void *sa_p = sa;
    if (!valid_ktm_sa(sa_p, sa_own) || (opts & ~1u) != 0 || isof != 0) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    KtmGuid id = make_guid();
    if (uow) {
        if (!tt_peek_copy(&id, uow, sizeof(KtmGuid))) {
            tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
            return INVALID_HANDLE_VALUE;
        }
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
    if (sa_p) tt_object_created(o, sa_p);   /* its descriptor, before it can be found */
    o->handles = 1;

    /* Register BEFORE publishing handle to guest (H1) */
    DWORD reg_err = 0;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        if (reg.txs.find(guid_key(id)) == reg.txs.end() && !tt::try_hash_insert_probe(reg.txs))
            reg_err = ERROR_NOT_ENOUGH_MEMORY;
        else if (!reg_insert_locked(reg.txs, id, o))
            reg_err = KTM_ERR_ALREADY_EXISTS;
    }
    if (reg_err) {
        o->handles = 0;
        o->u.custom.destroy = nullptr;
        o->u.custom.data = nullptr;
        delete t;
        tt_object_release(o);
        tt_set_last_error(reg_err);
        return INVALID_HANDLE_VALUE;
    }
    HANDLE h = tt_handle_alloc_counted(o, tt_ktm::TX_ALL_ACCESS, tt_sa_inherit(sa_p), true);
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
    KtmGuid g{};
    if (!tx_id || !tt_peek_copy(&g, tx_id, sizeof(g))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    tt_object *found = nullptr;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        auto it = reg.txs.find(guid_key(g));
        if (it != reg.txs.end() && tt_object_handle_pin(it->second)) found = it->second;
    }
    if (!found) {
        tt_set_last_error(KTM_ERR_TRANSACTION_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return open_existing(found, desired_access);
}

static WINAPI BOOL tt_CommitTransaction(HANDLE h)
{
    KtmRef<tx_state> t;
    if (DWORD err = tx_get(h, tt_ktm::TX_COMMIT, t)) { tt_set_last_error(err); return FALSE; }
    KtmGuid tx_id{};
    std::unordered_map<std::string, tt_ktm::TxStagedFile> staged;
    std::vector<std::pair<tt_object *, tt_ktm::KtmNotification>> pending_notifs;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        if (t->state == 1) { tt_set_last_error(KTM_ERR_TRANSACTION_ALREADY_COMMITTED); return FALSE; }
        if (t->state == 2) { tt_set_last_error(KTM_ERR_TRANSACTION_ALREADY_ABORTED); return FALSE; }
        size_t nnotifs = 0;
        for (const auto &kv : reg.enlists) {
            tt_object *eo = kv.second;
            if (!eo || __atomic_load_n(&eo->refs, __ATOMIC_ACQUIRE) <= 0) continue;
            auto *es = (enlist_state *)eo->u.custom.data;
            if (!es || !tt_ktm::guid_eq(es->tx_id, t->id)) continue;
            if (es->mask & (tt_ktm::NOTIFY_PREPREPARE | tt_ktm::NOTIFY_PREPARE | tt_ktm::NOTIFY_COMMIT))
                nnotifs++;
        }
        if (nnotifs && !tt::try_vec_grow(pending_notifs, nnotifs)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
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
    KtmRef<tx_state> t;
    if (DWORD err = tx_get(h, tt_ktm::TX_ROLLBACK, t)) { tt_set_last_error(err); return FALSE; }
    KtmGuid tx_id{};
    std::unordered_map<std::string, tt_ktm::TxStagedFile> staged;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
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
    KtmRef<tx_state> t;
    if (DWORD err = tx_get(h, tt_ktm::TX_QUERY_INFORMATION, t)) { tt_set_last_error(err); return FALSE; }
    if (!out_id || !tt_poke_copy(out_id, &t->id, sizeof(KtmGuid))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

/* TRANSACTION_OUTCOME: 1 undetermined, 2 committed, 3 aborted */
static WINAPI BOOL tt_GetTransactionInformation(HANDLE h, DWORD *outcome, DWORD *iso, DWORD *isof, DWORD *timeout, DWORD n, LPWSTR desc)
{
    KtmRef<tx_state> t;
    if (DWORD err = tx_get(h, tt_ktm::TX_QUERY_INFORMATION, t)) { tt_set_last_error(err); return FALSE; }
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
        tt::SysvScopedLock lk(reg.mu);
        st_val = t->state;
        iso_val = t->iso;
        isof_val = t->isof;
        to_val = t->timeout;
        if (desc && n) {
            if (!tt::try_str_reserve(desc_copy, t->desc.size())) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            desc_copy = t->desc;
        }
    }
    DWORD out_val = st_val == 1 ? 2 : st_val == 2 ? 3 : 1;
    if ((outcome && !tt_poke_copy(outcome, &out_val, sizeof(out_val))) ||
        (iso && !tt_poke_copy(iso, &iso_val, sizeof(iso_val))) ||
        (isof && !tt_poke_copy(isof, &isof_val, sizeof(isof_val))) ||
        (timeout && !tt_poke_copy(timeout, &to_val, sizeof(to_val)))) {
        tt_set_last_error(KTM_ERR_NOACCESS);
        return FALSE;
    }
    if (desc && n) {
        size_t copy = desc_copy.size();
        bool truncated = copy + 1 > (size_t)n;
        if (truncated) copy = (size_t)n - 1;
        WCHAR nul = 0;
        if ((copy && !tt_poke_copy(desc, desc_copy.data(), copy * sizeof(WCHAR))) ||
            !tt_poke_copy(desc + copy, &nul, sizeof(nul))) {
            tt_set_last_error(KTM_ERR_NOACCESS);
            return FALSE;
        }
        if (truncated) {
            tt_set_last_error(KTM_ERR_MORE_DATA);
            return FALSE;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_SetTransactionInformation(HANDLE h, DWORD iso, DWORD isof, DWORD timeout, LPWSTR desc)
{
    KtmRef<tx_state> t;
    if (DWORD err = tx_get(h, tt_ktm::TX_SET_INFORMATION, t)) { tt_set_last_error(err); return FALSE; }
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
    tt::SysvScopedLock lk(reg.mu);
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
    tt_sa_copy sa_own;
    const void *sa_p = sa;
    if (!valid_ktm_sa(sa_p, sa_own) || (create_opts & ~tt_ktm::TM_OPT_MAX) != 0) {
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
    if (sa_p) tt_object_created(o, sa_p);   /* its descriptor, before it can be found */
    o->handles = 1;
    bool inserted = false;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        if (reg.tms.find(guid_key(m->id)) != reg.tms.end() || tt::try_hash_insert_probe(reg.tms)) {
            reg_insert_locked(reg.tms, m->id, o);
            inserted = true;
        }
    }
    if (!inserted) {
        o->handles = 0;
        o->u.custom.destroy = nullptr;
        o->u.custom.data = nullptr;
        delete m;
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    HANDLE h = tt_handle_alloc_counted(o, tt_ktm::TM_ALL_ACCESS, tt_sa_inherit(sa_p), true);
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
        tt::SysvScopedLock lk(reg.mu);
        for (auto &kv : reg.tms) {
            tt_object *o = kv.second;
            if (__atomic_load_n(&o->handles, __ATOMIC_ACQUIRE) <= 0) continue;
            auto *m = (tm_state *)o->u.custom.data;
            if (m && m->log_name == lname && tt_object_handle_pin(o)) {
                found = o;
                break;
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
    KtmGuid g{};
    if (!tm_id || !tt_peek_copy(&g, tm_id, sizeof(g))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    tt_object *found = nullptr;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        auto it = reg.tms.find(guid_key(g));
        if (it != reg.tms.end() && tt_object_handle_pin(it->second)) found = it->second;
    }
    if (!found) {
        tt_set_last_error(KTM_ERR_TRANSACTIONMANAGER_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return open_existing(found, desired_access);
}

static WINAPI BOOL tt_GetTransactionManagerId(HANDLE h, void *out_id)
{
    KtmRef<tm_state> m;
    if (DWORD err = tm_get(h, tt_ktm::TM_QUERY_INFORMATION, m)) { tt_set_last_error(err); return FALSE; }
    if (!out_id || !tt_poke_copy(out_id, &m->id, sizeof(KtmGuid))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetCurrentClockTransactionManager(HANDLE h, void *vclock_out)
{
    KtmRef<tm_state> m;
    if (DWORD err = tm_get(h, tt_ktm::TM_QUERY_INFORMATION, m)) { tt_set_last_error(err); return FALSE; }
    if (!vclock_out || !tt_mem_writable(vclock_out, sizeof(int64_t))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    int64_t vc = 0;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        vc = m->vclock;
    }
    if (!tt_poke_copy(vclock_out, &vc, sizeof(vc))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_RecoverTransactionManager(HANDLE h)
{
    KtmRef<tm_state> m;
    if (DWORD err = tm_get(h, tt_ktm::TM_RECOVER, m)) { tt_set_last_error(err); return FALSE; }
    auto &reg = ktm_reg();
    tt::SysvScopedLock lk(reg.mu);
    if (m->volatile_tm) {
        tt_set_last_error(KTM_ERR_TM_VOLATILE);
        return FALSE;
    }
    m->recovered = true;
    return TRUE;
}

static WINAPI BOOL tt_RollforwardTransactionManager(HANDLE h, void *vclock_in)
{
    KtmRef<tm_state> m;
    if (DWORD err = tm_get(h, tt_ktm::TM_RECOVER, m)) { tt_set_last_error(err); return FALSE; }
    int64_t vc = 0;
    bool has_vc = false;
    if (vclock_in) {
        if (!tt_peek_copy(&vc, vclock_in, sizeof(vc))) {
            tt_set_last_error(KTM_ERR_NOACCESS);
            return FALSE;
        }
        has_vc = true;
    }
    auto &reg = ktm_reg();
    tt::SysvScopedLock lk(reg.mu);
    if (has_vc && vc > m->vclock) m->vclock = vc;
    m->recovered = true;
    return TRUE;
}

static WINAPI BOOL tt_RenameTransactionManager(LPWSTR log_file_name, void *existing_tm_guid)
{
    KtmGuid g{};
    if (!log_file_name || !existing_tm_guid || !tt_peek_copy(&g, existing_tm_guid, sizeof(g))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string lname;
    if (!read_optional_wstr(log_file_name, lname) || lname.empty()) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    auto &reg = ktm_reg();
    tt::SysvScopedLock lk(reg.mu);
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
    KtmRef<tm_state> m;
    if (DWORD err = tm_get(h, tt_ktm::TM_QUERY_INFORMATION, m)) { tt_set_last_error(err); return FALSE; }
    return !m->volatile_tm ? TRUE : FALSE;
}

/* ---- Resource Manager APIs ---- */

static WINAPI HANDLE tt_CreateResourceManager(void *sa, void *rm_id, DWORD create_opts, HANDLE tm_handle, LPWSTR desc)
{
    tt_ktm::rm_drain_retired();
    KtmRef<tm_state> m;
    if (DWORD err = tm_get(tm_handle, tt_ktm::TM_CREATE_RM, m)) {
        tt_set_last_error(err);
        return INVALID_HANDLE_VALUE;
    }
    KtmGuid id = make_guid();
    if (rm_id) {
        if (!tt_peek_copy(&id, rm_id, sizeof(id))) {
            tt_set_last_error(KTM_ERR_NOACCESS);
            return INVALID_HANDLE_VALUE;
        }
    }
    tt_sa_copy sa_own;
    const void *sa_p = sa;
    if (!valid_ktm_sa(sa_p, sa_own) || (create_opts & ~tt_ktm::RM_OPT_MAX) != 0) {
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
    constexpr size_t rm_probe = sizeof(rm_state) +
        (sizeof(tt_ktm::KtmNotification) > 512u ? sizeof(tt_ktm::KtmNotification) : 512u) +
        (sizeof(tt_ktm::KtmAsyncWaiter) > 512u ? sizeof(tt_ktm::KtmAsyncWaiter) : 512u) + 2u * 32u * sizeof(void *);
    auto *r = tt::try_alloc_probe(rm_probe) ? new (std::nothrow) rm_state() : nullptr;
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
    if (sa_p) tt_object_created(o, sa_p);   /* its descriptor, before it can be found */
    o->u.custom.last_close = tt_ktm::rm_last_close;
    o->handles = 1;
    DWORD reg_err = 0;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        if (reg.rms.find(guid_key(id)) == reg.rms.end() && !tt::try_hash_insert_probe(reg.rms))
            reg_err = ERROR_NOT_ENOUGH_MEMORY;
        else if (!reg_insert_locked(reg.rms, id, o))
            reg_err = KTM_ERR_ALREADY_EXISTS;
    }
    if (reg_err) {
        o->handles = 0;
        o->u.custom.destroy = nullptr;
        o->u.custom.data = nullptr;
        delete r;
        tt_object_release(o);
        tt_set_last_error(reg_err);
        return INVALID_HANDLE_VALUE;
    }
    HANDLE h = tt_handle_alloc_counted(o, tt_ktm::RM_ALL_ACCESS, tt_sa_inherit(sa_p), true);
    if (!h) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

static WINAPI HANDLE tt_OpenResourceManager(DWORD desired_access, HANDLE tm_handle, void *rm_guid)
{
    KtmRef<tm_state> m;
    if (DWORD err = tm_get(tm_handle, 0, m)) {
        tt_set_last_error(err);
        return INVALID_HANDLE_VALUE;
    }
    KtmGuid g{};
    if (!rm_guid || !tt_peek_copy(&g, rm_guid, sizeof(g))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    tt_object *found = nullptr;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        auto it = reg.rms.find(guid_key(g));
        if (it != reg.rms.end() && tt_object_handle_pin(it->second)) found = it->second;
    }
    if (!found) {
        tt_set_last_error(KTM_ERR_RESOURCEMANAGER_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return open_existing(found, desired_access);
}

static WINAPI BOOL tt_RecoverResourceManager(HANDLE h)
{
    KtmRef<rm_state> r;
    if (DWORD err = rm_get(h, tt_ktm::RM_RECOVER, r)) { tt_set_last_error(err); return FALSE; }
    bool first = false;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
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
    KtmRef<rm_state> r;
    if (DWORD err = rm_get(h, tt_ktm::RM_SET_INFORMATION, r)) { tt_set_last_error(err); return FALSE; }
    tt::Ref iocp_ref;
    DWORD iocp_rights = 0;
    if (!iocp || tt_nt_ref_rights(iocp, TT_OBJ_IOCP, iocp_ref, &iocp_rights) != 0) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!tt_rights_any(iocp_rights, 0x0002u /* IO_COMPLETION_MODIFY_STATE */)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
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
    tt_ktm::rm_drain_retired();
    KtmRef<rm_state> r;
    if (DWORD err = rm_get(h, tt_ktm::RM_GET_NOTIFICATION, r)) { tt_set_last_error(err); return FALSE; }
    if (ret_len && !tt_mem_writable(ret_len, sizeof(ULONG))) {
        tt_set_last_error(KTM_ERR_NOACCESS);
        return FALSE;
    }
    if (!notif || notif_len < sizeof(TRANSACTION_NOTIFICATION_)) {
        ULONG min_sz = sizeof(TRANSACTION_NOTIFICATION_);
        if (ret_len && !tt_poke_copy(ret_len, &min_sz, sizeof min_sz)) {
            tt_set_last_error(KTM_ERR_NOACCESS);
            return FALSE;
        }
        tt_set_last_error(KTM_ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(notif, notif_len)) {
        tt_set_last_error(KTM_ERR_NOACCESS);
        return FALSE;
    }
    int64_t deadline_ns = -1;
    if (timeout_ms != 0 && timeout_ms != 0xFFFFFFFFu) {
        struct timespec now {};
        clock_gettime(CLOCK_MONOTONIC, &now);
        constexpr int64_t kMaxSec = (INT64_MAX - 999999999LL) / 1000000000LL;
        int64_t now_ns = (int64_t)now.tv_sec >= kMaxSec ? INT64_MAX
                       : (int64_t)now.tv_sec * 1000000000LL + (int64_t)now.tv_nsec;
        uint64_t add_ns = (uint64_t)timeout_ms * 1000000ULL;
        deadline_ns = (now_ns < 0 || add_ns >= (uint64_t)(INT64_MAX - now_ns)) ? INT64_MAX : now_ns + (int64_t)add_ns;
    }
    tt_ktm::KtmNotification item{};
    ULONG need = 0;
    {
        tt_ktm::RmRefGuard rm_guard(r);
        tt::SysvScopedLock lk(r->nq_mu);
        while (r->nq.empty() && !r->closed && !tt_process_only_exiter()) {
            if (timeout_ms == 0) {
                lk.unlock();
                ULONG z = 0;
                if (ret_len && !tt_poke_copy(ret_len, &z, sizeof z)) {
                    tt_set_last_error(KTM_ERR_NOACCESS);
                    return FALSE;
                }
                tt_set_last_error(KTM_ERR_TIMEOUT);
                return FALSE;
            }
            if (!tt_cond_wait_look(&r->nq_cv, &r->nq_mu, deadline_ns) && r->nq.empty()) {
                lk.unlock();
                ULONG z = 0;
                if (ret_len && !tt_poke_copy(ret_len, &z, sizeof z)) {
                    tt_set_last_error(KTM_ERR_NOACCESS);
                    return FALSE;
                }
                tt_set_last_error(KTM_ERR_TIMEOUT);
                return FALSE;
            }
        }
        if (r->nq.empty()) {
            lk.unlock();
            ULONG z = 0;
            if (ret_len && !tt_poke_copy(ret_len, &z, sizeof z)) {
                tt_set_last_error(KTM_ERR_NOACCESS);
                return FALSE;
            }
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        need = (ULONG)(sizeof(TRANSACTION_NOTIFICATION_) + r->nq.front().args.size());
        if (notif_len < need) {
            lk.unlock();
            if (ret_len && !tt_poke_copy(ret_len, &need, sizeof need)) {
                tt_set_last_error(KTM_ERR_NOACCESS);
                return FALSE;
            }
            tt_set_last_error(KTM_ERR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        item = std::move(r->nq.front());
        r->nq.pop_front();
    }

    TRANSACTION_NOTIFICATION_ hdr{};
    hdr.TransactionKey = item.tx_key;
    hdr.TransactionNotification = item.notif_type;
    hdr.TmVirtualClock = item.vclock;
    hdr.ArgumentLength = (ULONG)item.args.size();
    if (!tt_poke_copy(notif, &hdr, sizeof(hdr)) ||
        (!item.args.empty() && !tt_poke_copy((BYTE *)notif + sizeof(hdr), item.args.data(), item.args.size())) ||
        (ret_len && !tt_poke_copy(ret_len, &need, sizeof need))) {
        tt_set_last_error(KTM_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetNotificationResourceManagerAsync(HANDLE h, void *notif, ULONG notif_len, ULONG *ret_len, void *ov)
{
    KtmRef<rm_state> r;
    if (DWORD err = rm_get(h, tt_ktm::RM_GET_NOTIFICATION, r)) { tt_set_last_error(err); return FALSE; }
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
    KtmRef<rm_state> r;
    if (DWORD err = rm_get(h, tt_ktm::RM_COMPLETE_PROPAGATION, r)) { tt_set_last_error(err); return FALSE; }
    if (buf_len && (!buf || !tt_mem_readable(buf, buf_len))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    (void)request_cookie;
    return TRUE;
}

static WINAPI BOOL tt_PrivPropagationFailed(HANDLE h, ULONG request_cookie)
{
    KtmRef<rm_state> r;
    if (DWORD err = rm_get(h, tt_ktm::RM_COMPLETE_PROPAGATION, r)) { tt_set_last_error(err); return FALSE; }
    (void)request_cookie;
    return TRUE;
}

static WINAPI BOOL tt_PrivRegisterProtocolAddressInformation(HANDLE h, void *protocol_id, ULONG info_size, void *info, ULONG create_opts)
{
    KtmRef<rm_state> r;
    if (DWORD err = rm_get(h, tt_ktm::RM_REGISTER_PROTOCOL, r)) { tt_set_last_error(err); return FALSE; }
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
    tt_sa_copy sa_own;
    const void *sa_p = sa;
    if (!valid_ktm_sa(sa_p, sa_own)) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    KtmRef<rm_state> r;
    if (DWORD err = rm_get(rm_handle, tt_ktm::RM_ENLIST, r)) { tt_set_last_error(err); return INVALID_HANDLE_VALUE; }
    KtmRef<tx_state> t;
    if (DWORD err = tx_get(tx_handle, tt_ktm::TX_ENLIST, t)) { tt_set_last_error(err); return INVALID_HANDLE_VALUE; }
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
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
    if (sa_p) tt_object_created(o, sa_p);   /* its descriptor, before it can be found */
    o->handles = 1;
    bool inserted = false;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        if (reg.enlists.find(guid_key(e->id)) != reg.enlists.end() || tt::try_hash_insert_probe(reg.enlists)) {
            reg_insert_locked(reg.enlists, e->id, o);
            inserted = true;
        }
    }
    if (!inserted) {
        o->handles = 0;
        o->u.custom.destroy = nullptr;
        o->u.custom.data = nullptr;
        delete e;
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    HANDLE h = tt_handle_alloc_counted(o, tt_ktm::EN_ALL_ACCESS, tt_sa_inherit(sa_p), true);
    if (!h) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

static WINAPI HANDLE tt_OpenEnlistment(DWORD desired_access, HANDLE rm_handle, void *enlist_id)
{
    KtmRef<rm_state> r;
    if (DWORD err = rm_get(rm_handle, 0, r)) { tt_set_last_error(err); return INVALID_HANDLE_VALUE; }
    KtmGuid g{};
    if (!enlist_id || !tt_peek_copy(&g, enlist_id, sizeof(g))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    tt_object *found = nullptr;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        auto it = reg.enlists.find(guid_key(g));
        if (it != reg.enlists.end() && tt_object_handle_pin(it->second)) found = it->second;
    }
    if (!found) {
        tt_set_last_error(KTM_ERR_ENLISTMENT_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return open_existing(found, desired_access);
}

static WINAPI BOOL tt_GetEnlistmentId(HANDLE h, void *out_id)
{
    KtmRef<enlist_state> e;
    if (DWORD err = enlist_get(h, tt_ktm::EN_QUERY_INFORMATION, e)) { tt_set_last_error(err); return FALSE; }
    if (!out_id || !tt_poke_copy(out_id, &e->id, sizeof(KtmGuid))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetEnlistmentRecoveryInformation(HANDLE h, ULONG buf_size, void *buf)
{
    KtmRef<enlist_state> e;
    if (DWORD err = enlist_get(h, tt_ktm::EN_SET_INFORMATION, e)) { tt_set_last_error(err); return FALSE; }
    if (buf_size && !buf) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    BYTE *staged = nullptr;
    if (buf_size) {
        if (!tt_mem_readable(buf, buf_size)) {
            tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt::can_alloc_hw(buf_size)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        staged = (BYTE *)malloc(buf_size);
        if (!staged) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!tt_peek_copy(staged, buf, buf_size)) {
            free(staged);
            tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    BYTE *old = nullptr;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        old = e->recovery_data;
        e->recovery_data = staged;
        e->recovery_size = buf_size;
    }
    free(old);
    return TRUE;
}

static WINAPI BOOL tt_GetEnlistmentRecoveryInformation(HANDLE h, ULONG buf_size, void *buf, ULONG *buf_used)
{
    KtmRef<enlist_state> e;
    if (DWORD err = enlist_get(h, tt_ktm::EN_QUERY_INFORMATION, e)) { tt_set_last_error(err); return FALSE; }
    BYTE *copy = nullptr;
    ULONG need = 0;
    bool oom = false;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        need = (ULONG)e->recovery_size;
        if (need > 0 && buf && buf_size >= need) {
            copy = (BYTE *)malloc(need);
            if (!copy) oom = true;
            else memcpy(copy, e->recovery_data, need);
        }
    }
    if (oom) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (buf_used && !tt_poke_copy(buf_used, &need, sizeof need)) {
        free(copy);
        tt_set_last_error(KTM_ERR_NOACCESS);
        return FALSE;
    }
    if (buf_size < need) {
        free(copy);
        tt_set_last_error(KTM_ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (need > 0) {
        bool ok = buf && tt_poke_copy(buf, copy, need);
        free(copy);
        if (!ok) {
            tt_set_last_error(KTM_ERR_NOACCESS);
            return FALSE;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_RecoverEnlistment(HANDLE h, void *enlist_key)
{
    KtmRef<enlist_state> e;
    if (DWORD err = enlist_get(h, tt_ktm::EN_RECOVER, e)) { tt_set_last_error(err); return FALSE; }
    auto &reg = ktm_reg();
    tt::SysvScopedLock lk(reg.mu);
    e->key = enlist_key;
    return TRUE;
}

static BOOL enlist_phase_op(HANDLE h, void *vclock, DWORD target_phase, bool require_superior, DWORD req_right, ULONG next_notif = 0)
{
    KtmRef<enlist_state> e;
    DWORD granted = 0;
    if (DWORD err = enlist_get(h, req_right, e, &granted)) { tt_set_last_error(err); return FALSE; }
    if (!req_right && !tt_rights_any(granted, tt_ktm::EN_SUBORDINATE_RIGHTS | tt_ktm::EN_SUPERIOR_RIGHTS)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    if (vclock && !tt_mem_readable(vclock, sizeof(int64_t))) {
        tt_set_last_error(KTM_ERR_NOACCESS);
        return FALSE;
    }
    tt_object *rmo = nullptr;
    tt_ktm::KtmNotification kn{};
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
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

static WINAPI BOOL tt_PrePrepareEnlistment(HANDLE h, void *vc) { return enlist_phase_op(h, vc, 1, true, tt_ktm::EN_SUPERIOR_RIGHTS); }
static WINAPI BOOL tt_PrepareEnlistment(HANDLE h, void *vc)    { return enlist_phase_op(h, vc, 2, true, tt_ktm::EN_SUPERIOR_RIGHTS); }
static WINAPI BOOL tt_CommitEnlistment(HANDLE h, void *vc)     { return enlist_phase_op(h, vc, 3, true, tt_ktm::EN_SUPERIOR_RIGHTS); }
static WINAPI BOOL tt_RollbackEnlistment(HANDLE h, void *vc)   { return enlist_phase_op(h, vc, 4, false, 0); }
static WINAPI BOOL tt_ReadOnlyEnlistment(HANDLE h, void *vc)   { return enlist_phase_op(h, vc, 5, false, tt_ktm::EN_SUBORDINATE_RIGHTS); }

static WINAPI BOOL tt_PrePrepareComplete(HANDLE h, void *vc)   { return enlist_phase_op(h, vc, 1, false, tt_ktm::EN_SUBORDINATE_RIGHTS, tt_ktm::NOTIFY_PREPARE); }
static WINAPI BOOL tt_PrepareComplete(HANDLE h, void *vc)      { return enlist_phase_op(h, vc, 2, false, tt_ktm::EN_SUBORDINATE_RIGHTS, tt_ktm::NOTIFY_COMMIT); }
static WINAPI BOOL tt_CommitComplete(HANDLE h, void *vc)       { return enlist_phase_op(h, vc, 3, false, tt_ktm::EN_SUBORDINATE_RIGHTS); }
static WINAPI BOOL tt_RollbackComplete(HANDLE h, void *vc)     { return enlist_phase_op(h, vc, 4, false, tt_ktm::EN_SUBORDINATE_RIGHTS); }
static WINAPI BOOL tt_SinglePhaseReject(HANDLE h, void *vc)    { return enlist_phase_op(h, vc, 4, false, tt_ktm::EN_SUBORDINATE_RIGHTS); }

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
