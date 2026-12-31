/*
 * Shared internal KTM (Kernel Transaction Manager) & Registry Transaction object core.
 * Used by:
 *   - src/ntdll_ktm_syscalls.cpp (ntdll.dll Wave 8: 41 KTM + RegistryTransaction syscalls)
 *   - src/ntdll_syscalls_ext.cpp (NtCreateTransaction / NtCommitTransaction / NtRollbackTransaction)
 *   - src/ktm.cpp                (ktmw32.dll Win32 wrappers)
 *   - src/ntdll.cpp              (NtCreateKeyTransacted / NtOpenKeyTransacted[Ex] / NtQueryObject)
 *   - src/ntdll_obj.cpp          (ObjectTypeInformation custom type names)
 */
#pragma once

#include "titania.h"
#include "util/completing.h"
#include "util/nosuspend.h"
#include "util/unwind_undo.h"
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <mutex>
#include <pthread.h>
#include <string>
#include <unordered_map>
#include <vector>

/* ntdll_ktm_syscalls.cpp */
bool tt_ktm_map_rights(const tt_object *o, DWORD access, DWORD *out);
DWORD tt_ktm_open_rights(tt_object *o, DWORD access, DWORD *rights);

namespace tt_ktm {

/* TT_OBJ_CUSTOM kinds (preserved ABI with ktm.cpp / ntdll.cpp / ntdll_syscalls_ext.cpp) */
constexpr int KIND_TX    = 'T';        /* TmTx: KTM Transaction */
constexpr int KIND_TM    = 'M';        /* TmTm: KTM Transaction Manager */
constexpr int KIND_RM    = 'R';        /* TmRm: KTM Resource Manager */
constexpr int KIND_EN    = 'E';        /* TmEn: KTM Enlistment */
constexpr int KIND_REGTX = 0x52545831; /* 'RTX1': Win10+ RegistryTransaction */

/* KTM access rights (winnt.h) */
constexpr DWORD TM_QUERY_INFORMATION          = 0x00000001u;
constexpr DWORD TM_SET_INFORMATION            = 0x00000002u;
constexpr DWORD TM_RECOVER                    = 0x00000004u;
constexpr DWORD TM_RENAME                     = 0x00000008u;
constexpr DWORD TM_CREATE_RM                  = 0x00000010u;
constexpr DWORD TM_BIND_TRANSACTION           = 0x00000020u;
constexpr DWORD TM_GENERIC_READ               = 0x00020001u;
constexpr DWORD TM_GENERIC_WRITE              = 0x0002001Eu;
constexpr DWORD TM_GENERIC_EXECUTE            = 0x00020000u;
constexpr DWORD TM_ALL_ACCESS                 = 0x000F003Fu;

constexpr DWORD TX_QUERY_INFORMATION          = 0x00000001u;
constexpr DWORD TX_SET_INFORMATION            = 0x00000002u;
constexpr DWORD TX_ENLIST                     = 0x00000004u;
constexpr DWORD TX_COMMIT                     = 0x00000008u;
constexpr DWORD TX_ROLLBACK                   = 0x00000010u;
constexpr DWORD TX_PROPAGATE                  = 0x00000020u;
constexpr DWORD TX_GENERIC_READ               = 0x00120001u;
constexpr DWORD TX_GENERIC_WRITE              = 0x0012003Eu;
constexpr DWORD TX_GENERIC_EXECUTE            = 0x00120018u;
constexpr DWORD TX_ALL_ACCESS                 = 0x001F003Fu;

constexpr DWORD RM_QUERY_INFORMATION          = 0x00000001u;
constexpr DWORD RM_SET_INFORMATION            = 0x00000002u;
constexpr DWORD RM_RECOVER                    = 0x00000004u;
constexpr DWORD RM_ENLIST                     = 0x00000008u;
constexpr DWORD RM_GET_NOTIFICATION           = 0x00000010u;
constexpr DWORD RM_REGISTER_PROTOCOL          = 0x00000020u;
constexpr DWORD RM_COMPLETE_PROPAGATION       = 0x00000040u;
constexpr DWORD RM_GENERIC_READ               = 0x00120001u;
constexpr DWORD RM_GENERIC_WRITE              = 0x0012007Eu;
constexpr DWORD RM_GENERIC_EXECUTE            = 0x0012005Cu;
constexpr DWORD RM_ALL_ACCESS                 = 0x001F007Fu;

constexpr DWORD EN_QUERY_INFORMATION          = 0x00000001u;
constexpr DWORD EN_SET_INFORMATION            = 0x00000002u;
constexpr DWORD EN_RECOVER                    = 0x00000004u;
constexpr DWORD EN_SUBORDINATE_RIGHTS         = 0x00000008u;
constexpr DWORD EN_SUPERIOR_RIGHTS            = 0x00000010u;
constexpr DWORD EN_GENERIC_READ               = 0x00020001u;
constexpr DWORD EN_GENERIC_WRITE              = 0x0002001Eu;
constexpr DWORD EN_GENERIC_EXECUTE            = 0x0002001Cu;
constexpr DWORD EN_ALL_ACCESS                 = 0x000F001Fu;

/* Notification masks (ktmtypes.h) */
constexpr ULONG NOTIFY_PREPREPARE             = 0x00000001u;
constexpr ULONG NOTIFY_PREPARE                = 0x00000002u;
constexpr ULONG NOTIFY_COMMIT                 = 0x00000004u;
constexpr ULONG NOTIFY_ROLLBACK               = 0x00000008u;
constexpr ULONG NOTIFY_PREPREPARE_COMPLETE    = 0x00000010u;
constexpr ULONG NOTIFY_PREPARE_COMPLETE       = 0x00000020u;
constexpr ULONG NOTIFY_COMMIT_COMPLETE        = 0x00000040u;
constexpr ULONG NOTIFY_ROLLBACK_COMPLETE      = 0x00000080u;
constexpr ULONG NOTIFY_VALID_MASK             = 0x7FFFFFFFu;

/* Create option limits (ktmtypes.h) */
constexpr ULONG TM_OPT_VOLATILE               = 0x00000001u;
constexpr ULONG TM_OPT_MAX                    = 0x0000003Fu;
constexpr ULONG TX_OPT_MAX                    = 0x00000001u;
constexpr ULONG RM_OPT_MAX                    = 0x00000003u;
constexpr ULONG EN_OPT_SUPERIOR               = 0x00000001u;
constexpr ULONG EN_OPT_MAX                    = 0x00000001u;
constexpr ULONG CRM_OPT_MAX                   = 0x00000003u;

struct KtmGuid {
    DWORD Data1;
    WORD  Data2;
    WORD  Data3;
    BYTE  Data4[8];
};
static_assert(sizeof(KtmGuid) == 16, "KtmGuid size");

struct KtmGuidKey {
    uint64_t lo, hi;
    bool operator==(const KtmGuidKey &o) const { return lo == o.lo && hi == o.hi; }
};
struct KtmGuidKeyHash {
    size_t operator()(const KtmGuidKey &k) const {
        return std::hash<uint64_t>{}(k.lo) ^ (std::hash<uint64_t>{}(k.hi) * 0x9e3779b97f4a7c15ULL);
    }
};

inline KtmGuidKey guid_key(const KtmGuid &g)
{
    KtmGuidKey k{};
    memcpy(&k.lo, &g, 8);
    memcpy(&k.hi, (const BYTE *)&g + 8, 8);
    return k;
}

inline bool guid_is_zero(const KtmGuid &g)
{
    KtmGuidKey k = guid_key(g);
    return k.lo == 0 && k.hi == 0;
}

inline bool guid_eq(const KtmGuid &a, const KtmGuid &b)
{
    return memcmp(&a, &b, sizeof(KtmGuid)) == 0;
}

inline bool guid_less(const KtmGuid &a, const KtmGuid &b)
{
    return memcmp(&a, &b, sizeof(KtmGuid)) < 0;
}

struct TRANSACTION_NOTIFICATION_ {
    void               *TransactionKey;
    ULONG               TransactionNotification;
    alignas(8) int64_t  TmVirtualClock;
    ULONG               ArgumentLength;
};
static_assert(sizeof(TRANSACTION_NOTIFICATION_) == (TT_64 ? 32 : 24), "TRANSACTION_NOTIFICATION ABI size");

struct KtmNotification {
    void *tx_key = nullptr;
    ULONG notif_type = 0;
    int64_t vclock = 0;
    std::vector<BYTE> args;
};

struct KtmAsyncWaiter {
    void *buf = nullptr;
    ULONG buf_len = 0;
    ULONG *ret_len = nullptr;
    ULONG_PTR ctx = 0;
    uint64_t issuer = 0;
};

struct KtmProtocolEntry {
    KtmGuid id{};
    std::vector<BYTE> info;
    ULONG opts = 0;
};

struct TxStagedFile {
    std::string target_unix;
    std::string stage_unix;
    std::u16string stage_win;
    bool deleted = false;
    bool noreplace = false;
    uint8_t own_delete = 0;   /* the program itself takes the stage away, it may be gone at the commit: 1 an open handle with
                               * DELETE_ON_CLOSE, 2 a disposition or such a handle that was closed, 4 the name is gone for good (a rename, NtDeleteFile) */
    std::string name_unix{};  /* target_unix as the program wrote it, where that is not the same */
    bool of_file = false;     /* a copy of the file that has the name: deleted through a handle, that one goes at the commit */
    bool fresh = false;       /* no file had the name before: given up again, it is none of the transaction's (tx_file_gone) */
    bool held = false;        /* nobody else can use the name: tx_hold_name */
};

struct tx_state {
    DWORD state = 0;      /* 0 active, 1 committed, 2 rolled back */
    KtmGuid id{};
    KtmGuid tm_id{};
    bool has_tm = false;
    DWORD create_opts = 0;
    DWORD iso = 0;
    DWORD isof = 0;
    DWORD timeout = 0;    /* Win32 ms (ktmw32 Get/SetTransactionInformation) */
    int64_t timeout_100ns = 0; /* NT 100ns LARGE_INTEGER */
    std::u16string desc;
    uint64_t create_seq = 0;
    uint64_t stage_seq = 0;
    std::unordered_map<std::string, TxStagedFile> staged_files;
};

struct tm_state {
    KtmGuid id{};
    KtmGuid log_id{};
    std::u16string log_name;
    ULONG create_opts = 0;
    ULONG commit_strength = 0;
    int64_t vclock = 1;
    uint64_t last_recovered_lsn = 0;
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
    tt::Ref iocp_obj;
    ULONG_PTR iocp_key = 0;
    ULONG last_prop_cookie = 0;
    NTSTATUS last_prop_status = 0;
    std::vector<KtmProtocolEntry> protocols;

    /* Notification queue (always acquire nq_mu independently, NEVER before reg.mu) */
    pthread_mutex_t nq_mu;
    pthread_cond_t nq_cv;
    bool closed = false;
    tt_completing completing;   /* off-lock guest notif_buf/ret_len writes + IOCP posts (guarded by nq_mu, wakes on nq_cv) */
    std::deque<KtmNotification> nq;
    std::deque<KtmAsyncWaiter> async_waiters;

    /* Deferred tt_object_release from at_end=true UnwindUndo callbacks (PlainLock-only). */
    tt_object *retire_obj = nullptr;
    rm_state *retire_next = nullptr;
    uint32_t retired_refs = 0;

    rm_state()
    {
        pthread_mutex_init(&nq_mu, nullptr);
        pthread_condattr_t attr;
        pthread_condattr_init(&attr);
        pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
        pthread_cond_init(&nq_cv, &attr);
        pthread_condattr_destroy(&attr);
    }
    ~rm_state()
    {
        pthread_cond_destroy(&nq_cv);
        pthread_mutex_destroy(&nq_mu);
    }
    rm_state(const rm_state &) = delete;
    rm_state &operator=(const rm_state &) = delete;
};

struct enlist_state {
    KtmGuid id{};
    KtmGuid tm_id{};
    KtmGuid rm_id{};
    KtmGuid tx_id{};
    DWORD mask = 0;
    DWORD create_opts = 0;
    void *key = nullptr;
    DWORD phase = 0; /* 0 active, 1 preprepared, 2 prepared, 3 committed, 4 rolledback, 5 readonly */
    bool recovered = false;
    BYTE *recovery_data = nullptr;
    size_t recovery_size = 0;
    enlist_state() = default;
    ~enlist_state() { free(recovery_data); }
    enlist_state(const enlist_state &) = delete;
    enlist_state &operator=(const enlist_state &) = delete;
};

struct regtx_state {
    DWORD state = 0; /* 0 active, 1 committed, 2 rolled back */
};

struct KtmRegistry {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    bool frozen = false;
    std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> txs;
    std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> tms;
    std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> rms;
    std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> enlists;
};

template <class T>
struct KtmRef {
    tt::Ref obj;
    T *ptr = nullptr;
    explicit operator bool() const { return ptr != nullptr; }
    T *operator->() const { return ptr; }
};

/* Core singleton & helpers defined in src/ntdll_ktm_syscalls.cpp */
WINAPI KtmRegistry &ktm_reg();
KtmGuid make_guid();
uint64_t next_tx_seq();

bool reg_insert_locked(std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> &m,
                       const KtmGuid &id, tt_object *o);
void reg_erase_if_match_locked(std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> &m,
                               const KtmGuid &id, void *p);
tt_object *reg_find_addref_locked(std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> &m,
                                  const KtmGuid &id);

void tx_destroy(void *p);
void tm_destroy(void *p);
void rm_destroy(void *p);
void rm_last_close(void *p);
void rm_retire_ref(void *o);
void rm_drain_retired();

/* Guards a KtmRef<rm_state>'s tt_object reference across blocking waits so TerminateThread
 * retires the reference via PlainLock without leaking o->refs or running ScopedLock/delete in at_end. */
struct RmRefGuard {
    tt_object *obj = nullptr;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit RmRefGuard(KtmRef<rm_state> &r)
        : undo(nullptr, rm_retire_ref, /*at_end=*/true)
    {
        tt::NoSuspend ns;
        obj = r.obj.release();
        undo.held(obj);
    }
    __attribute__((always_inline)) ~RmRefGuard()
    {
        if (!obj) return;
        tt_object *o = obj;
        obj = nullptr;
        bool last = false;
        {
            tt::NoSuspend ns;
            int r = __atomic_load_n(&o->refs, __ATOMIC_RELAXED);
            while (r > 1 && !__atomic_compare_exchange_n(&o->refs, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {}
            undo.end();
            if (r <= 1) {
                rm_retire_ref(o);
                last = true;
            }
        }
        if (last) rm_drain_retired();
    }
    RmRefGuard(const RmRefGuard &) = delete;
    RmRefGuard &operator=(const RmRefGuard &) = delete;
};
void enlist_destroy(void *p);
void regtx_destroy(void *p);

/* Validate an optional TX / RegistryTransaction handle is live & active (0 = active; else NTSTATUS). */
NTSTATUS validate_active_tx_or_regtx(HANDLE tx);

/* Push a notification to an RM's queue (or complete an async waiter + IOCP). Never call while holding reg.mu! */
void rm_deliver_notification(tt_object *rm_obj, const KtmNotification &n);

/* Fan out a transaction notification to all enlisted RMs for tx_id (takes & releases reg.mu internally). */
void tx_notify_enlistments(const KtmGuid &tx_id, ULONG notif_bit, int64_t vclock, bool superior_only = false);

/* f, the entry with this key, has its name for itself in all processes until it leaves the transaction; and: the file goes in the
 * transaction. Both under reg.mu */
void tx_hold_name(const std::string &key, TxStagedFile &f);
void tx_file_gone(tx_state *t, std::unordered_map<std::string, TxStagedFile>::iterator it);

/* Apply or discard staged TxF files stolen from tx_state outside reg.mu.
 * Apply: 0, or the errno of a file that cannot take or leave its place. Then every file is again what it was before, and t
 * is active with all of staged: the program can commit again or roll back. */
int tx_apply_staged_commit(tx_state *t, std::unordered_map<std::string, TxStagedFile> &staged);
void tx_discard_staged(std::unordered_map<std::string, TxStagedFile> &staged);

/* Direct NT implementations for the 3 existing TX syscalls (called from src/ntdll_syscalls_ext.cpp) */
NTSTATUS nt_create_transaction(HANDLE *out, DWORD access, const void *oa, const void *uow, HANDLE tm,
                               ULONG opts, ULONG iso, ULONG iso_flags, const int64_t *timeout,
                               const UNICODE_STRING *desc);
NTSTATUS nt_commit_transaction(HANDLE h, BOOLEAN wait);
NTSTATUS nt_rollback_transaction(HANDLE h, BOOLEAN wait);

} // namespace tt_ktm
