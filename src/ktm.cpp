/*
 * Kernel Transaction Manager (ktmw32): transaction managers, resource managers,
 * enlistments, and transaction objects for transacted file/registry APIs and KTM SDK callers.
 * Operations inside a transaction are applied immediately (Titania has no transactional
 * storage), so CommitTransaction succeeds and RollbackTransaction reports ERROR_NOT_SUPPORTED.
 */
#include "titania.h"
#include <atomic>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

constexpr DWORD KTM_ERR_INVALID_PARAMETER             = 87u;
constexpr DWORD KTM_ERR_NOT_SUPPORTED                 = 50u;
constexpr DWORD KTM_ERR_INSUFFICIENT_BUFFER           = 122u;
constexpr DWORD KTM_ERR_ALREADY_EXISTS                = 183u;
constexpr DWORD KTM_ERR_NOACCESS                      = 998u;
constexpr DWORD KTM_ERR_OBJECT_NOT_FOUND              = 4312u;
constexpr DWORD KTM_ERR_TRANSACTION_ALREADY_ABORTED   = 6702u;
constexpr DWORD KTM_ERR_TRANSACTION_ALREADY_COMMITTED = 6703u;
constexpr DWORD KTM_ERR_TRANSACTION_NOT_ACTIVE        = 6701u;
constexpr DWORD KTM_ERR_ENLISTMENT_NOT_SUPERIOR       = 6715u;
constexpr DWORD KTM_ERR_TIMEOUT                       = 1460u;

struct KtmGuid {
    DWORD Data1;
    WORD  Data2;
    WORD  Data3;
    BYTE  Data4[8];
};
static_assert(sizeof(KtmGuid) == 16);

struct KtmGuidKey {
    uint64_t lo, hi;
    bool operator==(const KtmGuidKey &o) const { return lo == o.lo && hi == o.hi; }
};
struct KtmGuidKeyHash {
    size_t operator()(const KtmGuidKey &k) const {
        return std::hash<uint64_t>{}(k.lo) ^ (std::hash<uint64_t>{}(k.hi) * 0x9e3779b97f4a7c15ULL);
    }
};

static KtmGuidKey guid_key(const KtmGuid &g)
{
    KtmGuidKey k{};
    memcpy(&k.lo, &g, 8);
    memcpy(&k.hi, (const BYTE *)&g + 8, 8);
    return k;
}

static KtmGuid make_guid()
{
    static std::atomic<uint64_t> seq{1};
    uint64_t n = seq.fetch_add(1, std::memory_order_relaxed);
    KtmGuid g{};
    g.Data1 = (DWORD)(0x4B544D00u ^ (n & 0xFFFFFFFFu));
    g.Data2 = (WORD)((n >> 32) & 0xFFFFu);
    g.Data3 = (WORD)(0x4000u | ((n >> 48) & 0x0FFFu));
    g.Data4[0] = 0x80u;
    g.Data4[1] = 0x4Bu;
    g.Data4[2] = 0x54u;
    g.Data4[3] = 0x4Du;
    g.Data4[4] = (BYTE)(n & 0xFFu);
    g.Data4[5] = (BYTE)((n >> 8) & 0xFFu);
    g.Data4[6] = (BYTE)((n >> 16) & 0xFFu);
    g.Data4[7] = (BYTE)((n >> 24) & 0xFFu);
    return g;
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

struct tx_state {
    DWORD state = 0;      /* 0 active, 1 committed, 2 rolled back */
    KtmGuid id{};
    DWORD iso = 0;
    DWORD isof = 0;
    DWORD timeout = 0;
    std::u16string desc;
};

struct tm_state {
    KtmGuid id{};
    std::u16string log_name;
    ULONG create_opts = 0;
    ULONG commit_strength = 0;
    int64_t vclock = 1;
    bool recovered = false;
    bool volatile_tm = true;
};

struct rm_state {
    KtmGuid id{};
    KtmGuid tm_id{};
    std::u16string desc;
    DWORD create_opts = 0;
    bool recovered = false;
    HANDLE iocp = nullptr;
    ULONG_PTR iocp_key = 0;
};

struct enlist_state {
    KtmGuid id{};
    KtmGuid rm_id{};
    KtmGuid tx_id{};
    DWORD mask = 0;
    DWORD create_opts = 0;
    void *key = nullptr;
    DWORD phase = 0; /* 0 active, 1 preprepared, 2 prepared, 3 committed, 4 rolledback, 5 readonly */
    std::vector<BYTE> recovery_info;
};

struct KtmRegistry {
    std::mutex mu;
    std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> txs;
    std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> tms;
    std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> rms;
    std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> enlists;
};

KtmRegistry &ktm_reg()
{
    static KtmRegistry r;
    return r;
}

struct TRANSACTION_NOTIFICATION_ {
    void               *TransactionKey;
    ULONG               TransactionNotification;
    alignas(8) int64_t  TmVirtualClock;
    ULONG               ArgumentLength;
};
static_assert(sizeof(TRANSACTION_NOTIFICATION_) == (TT_64 ? 32 : 24), "TRANSACTION_NOTIFICATION ABI size");

constexpr size_t KTM_OVERLAPPED_SIZE = sizeof(ULONG_PTR) * 3 + 8; /* 32 on x64, 20 on i386 */
static_assert(KTM_OVERLAPPED_SIZE == (TT_64 ? 32 : 20), "OVERLAPPED ABI size");

template <class T>
struct KtmRef {
    tt::Ref obj;
    T *ptr = nullptr;
    explicit operator bool() const { return ptr != nullptr; }
    T *operator->() const { return ptr; }
};

/* Try to insert o into map[key]; fail with false if a live object already owns key. */
static bool reg_insert_locked(std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> &m,
                              const KtmGuid &id, tt_object *o)
{
    KtmGuidKey k = guid_key(id);
    auto it = m.find(k);
    if (it != m.end()) {
        if (__atomic_load_n(&it->second->refs, __ATOMIC_ACQUIRE) > 0)
            return false;
        it->second = o;
        return true;
    }
    m.emplace(k, o);
    return true;
}

/* Erase map[key] only if it still points to this exact state object p (H1). */
static void reg_erase_if_match_locked(std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> &m,
                                      const KtmGuid &id, void *p)
{
    auto it = m.find(guid_key(id));
    if (it != m.end() && it->second->u.custom.data == p)
        m.erase(it);
}

} // namespace

static void tx_destroy(void *p)
{
    auto *t = (tx_state *)p;
    if (t) {
        auto &reg = ktm_reg();
        std::lock_guard<std::mutex> lk(reg.mu);
        reg_erase_if_match_locked(reg.txs, t->id, p);
        delete t;
    }
}

static void tm_destroy(void *p)
{
    auto *m = (tm_state *)p;
    if (m) {
        auto &reg = ktm_reg();
        std::lock_guard<std::mutex> lk(reg.mu);
        reg_erase_if_match_locked(reg.tms, m->id, p);
        delete m;
    }
}

static void rm_destroy(void *p)
{
    auto *r = (rm_state *)p;
    if (r) {
        auto &reg = ktm_reg();
        std::lock_guard<std::mutex> lk(reg.mu);
        reg_erase_if_match_locked(reg.rms, r->id, p);
        delete r;
    }
}

static void enlist_destroy(void *p)
{
    auto *e = (enlist_state *)p;
    if (e) {
        auto &reg = ktm_reg();
        std::lock_guard<std::mutex> lk(reg.mu);
        reg_erase_if_match_locked(reg.enlists, e->id, p);
        delete e;
    }
}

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
    std::lock_guard<std::mutex> lk(reg.mu);
    return (int)t->state;
}

/* ---- Transaction APIs ---- */

static WINAPI HANDLE tt_CreateTransaction(void *sa, void *uow, DWORD opts, DWORD iso, DWORD isof, DWORD timeout, LPWSTR desc)
{
    (void)opts;
    KtmGuid id = make_guid();
    if (uow) {
        if (!tt_mem_readable(uow, sizeof(KtmGuid))) {
            tt_set_last_error(KTM_ERR_NOACCESS);
            return INVALID_HANDLE_VALUE;
        }
        memcpy(&id, uow, sizeof(KtmGuid));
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
    auto *t = new tx_state();
    t->state = 0;
    t->id = id;
    t->iso = iso;
    t->isof = isof;
    t->timeout = timeout;
    t->desc = std::move(dstr);
    o->u.custom.kind = 'T';
    o->u.custom.data = t;
    o->u.custom.destroy = tx_destroy;

    /* Register BEFORE publishing handle to guest (H1) */
    {
        auto &reg = ktm_reg();
        std::lock_guard<std::mutex> lk(reg.mu);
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
    return h;
}

static WINAPI HANDLE tt_PrivCreateTransaction(void *sa, void *uow, DWORD opts, DWORD iso, DWORD isof, DWORD timeout, LPWSTR desc)
{
    return tt_CreateTransaction(sa, uow, opts, iso, isof, timeout, desc);
}

static WINAPI HANDLE tt_OpenTransaction(DWORD desired_access, void *tx_id)
{
    (void)desired_access;
    if (!tx_id || !tt_mem_readable(tx_id, sizeof(KtmGuid))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    KtmGuid g{};
    memcpy(&g, tx_id, sizeof(g));
    tt_object *found = nullptr;
    {
        auto &reg = ktm_reg();
        std::lock_guard<std::mutex> lk(reg.mu);
        auto it = reg.txs.find(guid_key(g));
        if (it != reg.txs.end()) {
            tt_object *o = it->second;
            int refs = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
            while (refs > 0 && !__atomic_compare_exchange_n(&o->refs, &refs, refs + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            if (refs > 0) found = o;
        }
    }
    if (!found) {
        tt_set_last_error(KTM_ERR_OBJECT_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    HANDLE h = tt_handle_alloc(found);
    if (!h) {
        tt_object_release(found);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

static WINAPI BOOL tt_CommitTransaction(HANDLE h)
{
    auto t = tx_get(h);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    auto &reg = ktm_reg();
    std::lock_guard<std::mutex> lk(reg.mu);
    if (t->state == 2) { tt_set_last_error(KTM_ERR_TRANSACTION_ALREADY_ABORTED); return FALSE; }
    t->state = 1;
    return TRUE;
}

static WINAPI BOOL tt_CommitTransactionAsync(HANDLE h) { return tt_CommitTransaction(h); }

static WINAPI BOOL tt_RollbackTransaction(HANDLE h)
{
    auto t = tx_get(h);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    auto &reg = ktm_reg();
    std::lock_guard<std::mutex> lk(reg.mu);
    if (t->state == 1) { tt_set_last_error(KTM_ERR_TRANSACTION_ALREADY_COMMITTED); return FALSE; }
    t->state = 2;
    tt_set_last_error(KTM_ERR_NOT_SUPPORTED);
    return FALSE;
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
        std::lock_guard<std::mutex> lk(reg.mu);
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
        if (copy >= (size_t)n) copy = (size_t)n - 1;
        if (copy) memcpy(desc, desc_copy.data(), copy * sizeof(WCHAR));
        desc[copy] = 0;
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
    auto &reg = ktm_reg();
    std::lock_guard<std::mutex> lk(reg.mu);
    t->iso = iso;
    t->isof = isof;
    t->timeout = timeout;
    if (desc) t->desc = std::move(dstr);
    return TRUE;
}

/* ---- Transaction Manager APIs ---- */

static WINAPI HANDLE tt_CreateTransactionManager(void *sa, LPWSTR log_file_name, ULONG create_opts, ULONG commit_strength)
{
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
    auto *m = new tm_state();
    m->id = make_guid();
    m->log_name = std::move(lname);
    m->create_opts = create_opts;
    m->commit_strength = commit_strength;
    m->volatile_tm = m->log_name.empty() || ((create_opts & 0x00000001u) != 0);
    o->u.custom.kind = 'M';
    o->u.custom.data = m;
    o->u.custom.destroy = tm_destroy;
    {
        auto &reg = ktm_reg();
        std::lock_guard<std::mutex> lk(reg.mu);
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
    (void)desired_access; (void)open_opts;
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
        std::lock_guard<std::mutex> lk(reg.mu);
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
        tt_set_last_error(KTM_ERR_OBJECT_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    HANDLE h = tt_handle_alloc(found);
    if (!h) {
        tt_object_release(found);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

static WINAPI HANDLE tt_OpenTransactionManagerById(void *tm_id, DWORD desired_access, ULONG open_opts)
{
    (void)desired_access; (void)open_opts;
    if (!tm_id || !tt_mem_readable(tm_id, sizeof(KtmGuid))) {
        tt_set_last_error(KTM_ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    KtmGuid g{};
    memcpy(&g, tm_id, sizeof(g));
    tt_object *found = nullptr;
    {
        auto &reg = ktm_reg();
        std::lock_guard<std::mutex> lk(reg.mu);
        auto it = reg.tms.find(guid_key(g));
        if (it != reg.tms.end()) {
            tt_object *o = it->second;
            int refs = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
            while (refs > 0 && !__atomic_compare_exchange_n(&o->refs, &refs, refs + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            if (refs > 0) found = o;
        }
    }
    if (!found) {
        tt_set_last_error(KTM_ERR_OBJECT_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    HANDLE h = tt_handle_alloc(found);
    if (!h) {
        tt_object_release(found);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    return h;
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
        std::lock_guard<std::mutex> lk(reg.mu);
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
    std::lock_guard<std::mutex> lk(reg.mu);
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
    std::lock_guard<std::mutex> lk(reg.mu);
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
    std::lock_guard<std::mutex> lk(reg.mu);
    auto it = reg.tms.find(guid_key(g));
    if (it == reg.tms.end() || __atomic_load_n(&it->second->refs, __ATOMIC_ACQUIRE) <= 0) {
        tt_set_last_error(KTM_ERR_OBJECT_NOT_FOUND);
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
    auto *r = new rm_state();
    r->id = id;
    r->tm_id = m->id;
    r->create_opts = create_opts;
    r->desc = std::move(dstr);
    o->u.custom.kind = 'R';
    o->u.custom.data = r;
    o->u.custom.destroy = rm_destroy;
    {
        auto &reg = ktm_reg();
        std::lock_guard<std::mutex> lk(reg.mu);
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
    (void)desired_access;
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
        std::lock_guard<std::mutex> lk(reg.mu);
        auto it = reg.rms.find(guid_key(g));
        if (it != reg.rms.end()) {
            tt_object *o = it->second;
            int refs = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
            while (refs > 0 && !__atomic_compare_exchange_n(&o->refs, &refs, refs + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            if (refs > 0) found = o;
        }
    }
    if (!found) {
        tt_set_last_error(KTM_ERR_OBJECT_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    HANDLE h = tt_handle_alloc(found);
    if (!h) {
        tt_object_release(found);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

static WINAPI BOOL tt_RecoverResourceManager(HANDLE h)
{
    auto r = rm_get(h);
    if (!r) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    auto &reg = ktm_reg();
    std::lock_guard<std::mutex> lk(reg.mu);
    r->recovered = true;
    return TRUE;
}

static WINAPI BOOL tt_SetResourceManagerCompletionPort(HANDLE h, HANDLE iocp, ULONG_PTR key)
{
    auto r = rm_get(h);
    if (!r) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!iocp) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    auto &reg = ktm_reg();
    std::lock_guard<std::mutex> lk(reg.mu);
    r->iocp = iocp;
    r->iocp_key = key;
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
    (void)timeout_ms;
    if (ret_len) *ret_len = 0;
    tt_set_last_error(KTM_ERR_TIMEOUT);
    return FALSE;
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
    auto r = rm_get(rm_handle);
    if (!r) { tt_set_last_error(ERROR_INVALID_HANDLE); return INVALID_HANDLE_VALUE; }
    auto t = tx_get(tx_handle);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return INVALID_HANDLE_VALUE; }
    {
        auto &reg = ktm_reg();
        std::lock_guard<std::mutex> lk(reg.mu);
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
    auto *e = new enlist_state();
    e->id = make_guid();
    e->rm_id = r->id;
    e->tx_id = t->id;
    e->mask = notif_mask;
    e->create_opts = create_opts;
    e->key = enlist_key;
    o->u.custom.kind = 'E';
    o->u.custom.data = e;
    o->u.custom.destroy = enlist_destroy;
    {
        auto &reg = ktm_reg();
        std::lock_guard<std::mutex> lk(reg.mu);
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
    (void)desired_access;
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
        std::lock_guard<std::mutex> lk(reg.mu);
        auto it = reg.enlists.find(guid_key(g));
        if (it != reg.enlists.end()) {
            tt_object *o = it->second;
            int refs = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
            while (refs > 0 && !__atomic_compare_exchange_n(&o->refs, &refs, refs + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            if (refs > 0) found = o;
        }
    }
    if (!found) {
        tt_set_last_error(KTM_ERR_OBJECT_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    HANDLE h = tt_handle_alloc(found);
    if (!h) {
        tt_object_release(found);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    return h;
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
    std::lock_guard<std::mutex> lk(reg.mu);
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
        std::lock_guard<std::mutex> lk(reg.mu);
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
    std::lock_guard<std::mutex> lk(reg.mu);
    e->key = enlist_key;
    return TRUE;
}

static BOOL enlist_phase_op(HANDLE h, void *vclock, DWORD target_phase, bool require_superior)
{
    auto e = enlist_get(h);
    if (!e) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (vclock && !tt_mem_readable(vclock, sizeof(int64_t))) {
        tt_set_last_error(KTM_ERR_NOACCESS);
        return FALSE;
    }
    auto &reg = ktm_reg();
    std::lock_guard<std::mutex> lk(reg.mu);
    if (require_superior && !(e->create_opts & 0x00000001u)) {
        tt_set_last_error(KTM_ERR_ENLISTMENT_NOT_SUPERIOR);
        return FALSE;
    }
    e->phase = target_phase;
    return TRUE;
}

static WINAPI BOOL tt_PrePrepareEnlistment(HANDLE h, void *vc) { return enlist_phase_op(h, vc, 1, true); }
static WINAPI BOOL tt_PrepareEnlistment(HANDLE h, void *vc)    { return enlist_phase_op(h, vc, 2, true); }
static WINAPI BOOL tt_CommitEnlistment(HANDLE h, void *vc)     { return enlist_phase_op(h, vc, 3, true); }
static WINAPI BOOL tt_RollbackEnlistment(HANDLE h, void *vc)   { return enlist_phase_op(h, vc, 4, false); }
static WINAPI BOOL tt_ReadOnlyEnlistment(HANDLE h, void *vc)   { return enlist_phase_op(h, vc, 5, false); }

static WINAPI BOOL tt_PrePrepareComplete(HANDLE h, void *vc)   { return enlist_phase_op(h, vc, 1, false); }
static WINAPI BOOL tt_PrepareComplete(HANDLE h, void *vc)      { return enlist_phase_op(h, vc, 2, false); }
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
