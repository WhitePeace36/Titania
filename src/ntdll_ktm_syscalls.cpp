/*
 * Kernel Transaction Manager (KTM) & Lightweight Registry Transaction system calls
 * (ntdll.dll Wave 8, Topic 541 — closes the final 41/474 slots in syscall_table.inc to 100.0%):
 *
 *   TransactionManager (8): NtCreateTransactionManager, NtOpenTransactionManager,
 *                           NtQueryInformationTransactionManager, NtSetInformationTransactionManager,
 *                           NtRecoverTransactionManager, NtRenameTransactionManager,
 *                           NtRollforwardTransactionManager, NtEnumerateTransactionObject
 *   ResourceManager (7):    NtCreateResourceManager, NtOpenResourceManager,
 *                           NtQueryInformationResourceManager, NtSetInformationResourceManager,
 *                           NtRecoverResourceManager, NtGetNotificationResourceManager,
 *                           NtRegisterProtocolAddressInformation
 *   Transaction (7 + 3):    NtOpenTransaction, NtQueryInformationTransaction,
 *                           NtSetInformationTransaction, NtFreezeTransactions, NtThawTransactions,
 *                           NtPropagationComplete, NtPropagationFailed
 *                           (+ shared core for NtCreateTransaction, NtCommitTransaction,
 *                           NtRollbackTransaction in ntdll_syscalls_ext.cpp & ktmw32 in ktm.cpp)
 *   Enlistment (15):        NtCreateEnlistment, NtOpenEnlistment, NtQueryInformationEnlistment,
 *                           NtSetInformationEnlistment, NtRecoverEnlistment,
 *                           NtPrePrepareEnlistment, NtPrepareEnlistment, NtCommitEnlistment,
 *                           NtRollbackEnlistment, NtPrePrepareComplete, NtPrepareComplete,
 *                           NtCommitComplete, NtRollbackComplete, NtReadOnlyEnlistment,
 *                           NtSinglePhaseReject
 *   RegistryTransaction (4): NtCreateRegistryTransaction, NtOpenRegistryTransaction,
 *                            NtCommitRegistryTransaction, NtRollbackRegistryTransaction
 *   (+ paired Zw* exports).
 */
#include "ktm_internal.h"
#include "util/handle_rights.h"
#include "util/retire_drain.h"
#include "util/sd_tail.h"
#include "nt_internal.h"
#include "nt_due.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/host_move.h"
#include "util/try_alloc.h"
#include "util/random.h"
#include "util/readdir.h"
#include "util/named_object.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/oa_probe.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include "iocp_post.h"
#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <errno.h>
#include <fcntl.h>
#include <limits>
#include <new>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <utility>

struct SD_;
namespace tt_sec { bool probe_sd_read(const SD_ *sd, NTSTATUS *status); }
void tt_share_keep(dev_t dev, ino_t ino);   /* share.cpp */
DWORD tt_share_check(dev_t dev, ino_t ino, DWORD access, DWORD share);   /* share.cpp */
void tt_name_hold(const std::string &key, bool on);   /* share.cpp */
int tt_sync_folder(const char *path);   /* process_env.cpp */
extern bool tt_test_hooks;   /* loader_builtin.cpp: TITANIA_TEST_HOOKS=1 */
extern NTSTATUS tt_nt_object_name(const void *oa, std::u16string &out, bool need_name);

namespace {

constexpr NTSTATUS ST_OK                             = 0;
constexpr NTSTATUS ST_TIMEOUT                        = 0x00000102;
constexpr NTSTATUS ST_PENDING                        = 0x00000103;
constexpr NTSTATUS ST_OBJECT_NAME_EXISTS             = 0x40000000;
constexpr NTSTATUS ST_NO_MORE_ENTRIES                = (NTSTATUS)0x8000001A;
constexpr NTSTATUS ST_INVALID_INFO_CLASS             = (NTSTATUS)0xC0000003;
constexpr NTSTATUS ST_INFO_LENGTH_MISMATCH           = (NTSTATUS)0xC0000004;
constexpr NTSTATUS ST_ACCESS_VIOLATION               = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_HANDLE                 = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_PARAMETER              = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_MEMORY                      = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_ACCESS_DENIED                  = (NTSTATUS)0xC0000022;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL               = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_OBJECT_TYPE_MISMATCH           = (NTSTATUS)0xC0000024;
constexpr NTSTATUS ST_OBJECT_NAME_INVALID            = (NTSTATUS)0xC0000033;
constexpr NTSTATUS ST_OBJECT_NAME_NOT_FOUND          = (NTSTATUS)0xC0000034;
constexpr NTSTATUS ST_OBJECT_NAME_COLLISION          = (NTSTATUS)0xC0000035;
constexpr NTSTATUS ST_OBJECT_PATH_NOT_FOUND          = (NTSTATUS)0xC000003A;
constexpr NTSTATUS ST_OBJECT_PATH_SYNTAX_BAD         = (NTSTATUS)0xC000003B;
constexpr NTSTATUS ST_CANCELLED                      = (NTSTATUS)0xC0000120;
constexpr NTSTATUS ST_HANDLES_CLOSED                 = (NTSTATUS)0xC000012C;
constexpr NTSTATUS ST_TRANSACTION_NOT_ACTIVE         = (NTSTATUS)0xC0190003;
constexpr NTSTATUS ST_TRANSACTION_SUPERIOR_EXISTS    = (NTSTATUS)0xC0190012;
constexpr NTSTATUS ST_TRANSACTION_REQUEST_NOT_VALID  = (NTSTATUS)0xC0190013;
constexpr NTSTATUS ST_TRANSACTION_ALREADY_ABORTED    = (NTSTATUS)0xC0190015;
constexpr NTSTATUS ST_TRANSACTION_ALREADY_COMMITTED  = (NTSTATUS)0xC0190016;
constexpr NTSTATUS ST_ENLISTMENT_NOT_SUPERIOR        = (NTSTATUS)0xC0190033;
constexpr NTSTATUS ST_TRANSACTIONS_NOT_FROZEN        = (NTSTATUS)0xC0190045;
constexpr NTSTATUS ST_TRANSACTION_FREEZE_IN_PROGRESS = (NTSTATUS)0xC0190046;
constexpr NTSTATUS ST_TM_IDENTITY_MISMATCH           = (NTSTATUS)0xC019004A;
constexpr NTSTATUS ST_TRANSACTION_NOT_FOUND          = (NTSTATUS)0xC019004E;
constexpr NTSTATUS ST_ENLISTMENT_NOT_FOUND           = (NTSTATUS)0xC0190050;
constexpr NTSTATUS ST_TRANSACTIONMANAGER_NOT_FOUND   = (NTSTATUS)0xC0190051;
constexpr NTSTATUS ST_TM_RECOVERY_NAME_COLLISION     = (NTSTATUS)0xC0190053;

constexpr ULONG OBJ_INHERIT_          = 0x00000002u;
constexpr ULONG OBJ_CASE_INSENSITIVE_ = 0x00000040u;
constexpr ULONG OBJ_OPENIF_           = 0x00000080u;
constexpr DWORD ACCESS_NONE_SENTINEL  = 0x00800000u; /* matches ntdll_eventpair.cpp TT_ACCESS_NONE */

struct KtmProtoBlob {
    tt_ktm::KtmGuid id{};
    tt::TryBuf info;
    ULONG opts = 0;
};
using RmProtoMap = std::unordered_map<const tt_ktm::rm_state *, std::vector<KtmProtoBlob>>;
static RmProtoMap *g_rm_protos = nullptr;
static WINAPI __attribute__((noinline, cold)) RmProtoMap *rm_protos_init_slow()
{
    alignas(RmProtoMap) static unsigned char buf[sizeof(RmProtoMap)];
    static RmProtoMap *m = new (buf) RmProtoMap();
    __atomic_store_n(&g_rm_protos, m, __ATOMIC_RELEASE);
    return m;
}
RmProtoMap &rm_protos()
{
    RmProtoMap *p = __atomic_load_n(&g_rm_protos, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *rm_protos_init_slow();
}

constexpr bool IS64 = sizeof(void *) == 8;

struct OA_ {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
};
static_assert(sizeof(OA_) == (IS64 ? 48 : 24), "OBJECT_ATTRIBUTES ABI size");

struct TRANSACTIONMANAGER_BASIC_INFORMATION_ {
    tt_ktm::KtmGuid TmIdentity;
    alignas(8) int64_t VirtualClock;
};
static_assert(sizeof(TRANSACTIONMANAGER_BASIC_INFORMATION_) == 24, "TM_BASIC_INFO size");

struct TRANSACTIONMANAGER_LOG_INFORMATION_ {
    tt_ktm::KtmGuid LogIdentity;
};
static_assert(sizeof(TRANSACTIONMANAGER_LOG_INFORMATION_) == 16, "TM_LOG_INFO size");

struct TRANSACTIONMANAGER_RECOVERY_INFORMATION_ {
    alignas(8) uint64_t LastRecoveredLsn;
};
static_assert(sizeof(TRANSACTIONMANAGER_RECOVERY_INFORMATION_) == 8, "TM_RECOVERY_INFO size");

struct TRANSACTIONMANAGER_OLDEST_INFORMATION_ {
    tt_ktm::KtmGuid OldestTransactionGuid;
};
static_assert(sizeof(TRANSACTIONMANAGER_OLDEST_INFORMATION_) == 16, "TM_OLDEST_INFO size");

struct TRANSACTION_BASIC_INFORMATION_ {
    tt_ktm::KtmGuid TransactionId;
    ULONG State;
    ULONG Outcome;
};
static_assert(sizeof(TRANSACTION_BASIC_INFORMATION_) == 24, "TX_BASIC_INFO size");

struct TRANSACTION_PROPERTIES_HEADER_ {
    ULONG IsolationLevel;
    ULONG IsolationFlags;
    alignas(8) int64_t Timeout;
    ULONG Outcome;
    ULONG DescriptionLength;
};
static_assert(sizeof(TRANSACTION_PROPERTIES_HEADER_) == 24, "TX_PROPS_HDR size");

struct TRANSACTION_ENLISTMENT_PAIR_ {
    tt_ktm::KtmGuid EnlistmentId;
    tt_ktm::KtmGuid ResourceManagerId;
};
static_assert(sizeof(TRANSACTION_ENLISTMENT_PAIR_) == 32, "TX_ENLISTMENT_PAIR size");

struct RESOURCEMANAGER_BASIC_HEADER_ {
    tt_ktm::KtmGuid ResourceManagerId;
    ULONG DescriptionLength;
};
static_assert(sizeof(RESOURCEMANAGER_BASIC_HEADER_) == 20, "RM_BASIC_HDR size");

struct RESOURCEMANAGER_COMPLETION_INFORMATION_ {
    HANDLE IoCompletionPortHandle;
    ULONG_PTR CompletionKey;
};
static_assert(sizeof(RESOURCEMANAGER_COMPLETION_INFORMATION_) == (IS64 ? 16 : 8), "RM_COMPLETION_INFO size");

struct ENLISTMENT_BASIC_INFORMATION_ {
    tt_ktm::KtmGuid EnlistmentId;
    tt_ktm::KtmGuid TransactionId;
    tt_ktm::KtmGuid ResourceManagerId;
};
static_assert(sizeof(ENLISTMENT_BASIC_INFORMATION_) == 48, "EN_BASIC_INFO size");

struct ENLISTMENT_CRM_INFORMATION_ {
    tt_ktm::KtmGuid CrmTransactionManagerId;
    tt_ktm::KtmGuid CrmResourceManagerId;
    tt_ktm::KtmGuid CrmEnlistmentId;
};
static_assert(sizeof(ENLISTMENT_CRM_INFORMATION_) == 48, "EN_CRM_INFO size");

struct KTMOBJECT_CURSOR_HDR_ {
    tt_ktm::KtmGuid LastQuery;
    ULONG ObjectIdCount;
};
static_assert(sizeof(KTMOBJECT_CURSOR_HDR_) == 20, "KTMOBJECT_CURSOR_HDR size");

/* ---- probing helpers ---- */

inline bool rd(const void *p, size_t n, size_t align, NTSTATUS *st) { return tt_probe_read_aligned(p, n, align, st); }
inline bool wr(void *p, size_t n, size_t align, NTSTATUS *st) { return tt_probe_write_aligned(p, n, align, st); }

inline bool probe_out_handle(HANDLE *out, NTSTATUS *st)
{
    return wr(out, sizeof(HANDLE), sizeof(HANDLE), st);
}

inline bool probe_opt_retlen(ULONG *ret_len, NTSTATUS *st)
{
    if (!ret_len) return true;
    return wr(ret_len, sizeof(ULONG), sizeof(ULONG), st);
}

inline bool write_opt_retlen(ULONG *ret_len, ULONG v)
{
    return !ret_len || tt_probe_poke_copy(ret_len, &v, sizeof v);
}

inline bool read_guid(const tt_ktm::KtmGuid *p, tt_ktm::KtmGuid &out, NTSTATUS *st)
{
    if (!rd(p, sizeof(tt_ktm::KtmGuid), sizeof(ULONG), st)) return false;
    if (!tt_probe_peek_copy(&out, p, sizeof(out))) {
        if (st) *st = ST_ACCESS_VIOLATION;
        return false;
    }
    return true;
}

bool read_us(const UNICODE_STRING *us, std::u16string &out, NTSTATUS *st)
{
    out.clear();
    if (!rd(us, sizeof(UNICODE_STRING), sizeof(ULONG), st)) return false;
    UNICODE_STRING u{};
    if (!tt_probe_peek_copy(&u, us, sizeof u)) {
        if (st) *st = ST_ACCESS_VIOLATION;
        return false;
    }
    if ((u.Length & 1u) != 0 || u.Length > u.MaximumLength) {
        if (st) *st = ST_INVALID_PARAMETER;
        return false;
    }
    if (!u.Length) return true;
    if (!rd(u.Buffer, u.Length, sizeof(WCHAR), st)) return false;
    if (!tt::try_str_reset_resize(out, u.Length / 2)) {
        if (st) *st = ST_NO_MEMORY;
        return false;
    }
    if (!tt_probe_peek_copy(&out[0], u.Buffer, u.Length)) {
        out.clear();
        if (st) *st = ST_ACCESS_VIOLATION;
        return false;
    }
    return true;
}

bool u16_ieq(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca - u'A' + u'a');
        if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb - u'A' + u'a');
        if (ca != cb) return false;
    }
    return true;
}

bool u16_istarts_with(const std::u16string &s, const char *pfx)
{
    size_t n = strlen(pfx);
    if (s.size() < n) return false;
    for (size_t i = 0; i < n; i++) {
        char16_t c = s[i];
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c - u'A' + u'a');
        char p = pfx[i];
        if (p >= 'A' && p <= 'Z') p = (char)(p - 'A' + 'a');
        if (c != (char16_t)(unsigned char)p) return false;
    }
    return true;
}

/* Probe OBJECT_ATTRIBUTES (alignment + Length + SecurityDescriptor + SQOS + ObjectName) and resolve optional NT name.
 * new_sd: the descriptor for the object of this kind that is to be made */
NTSTATUS resolve_ktm_oa(const OA_ *oa, bool need_name, std::u16string &canon_out, ULONG *attrs_out, std::vector<BYTE> *new_sd = nullptr, int kind = 0)
{
    canon_out.clear();
    if (attrs_out) *attrs_out = 0;
    if (!oa) return need_name ? ST_INVALID_PARAMETER : ST_OK;
    tt_probed_oa poa;
    if (NTSTATUS st = tt_probe_oa_copy(oa, &poa, new_sd != nullptr)) return st;
    if (attrs_out) *attrs_out = poa.oa.Attributes;
    if (new_sd) {
        if (NTSTATUS st = tt_sd_for_new(poa.oa.SecurityDescriptor, TT_OBJ_CUSTOM, kind, new_sd)) return st;
    }
    if (!poa.oa.ObjectName) {
        if (poa.oa.RootDirectory) {
            if (tt_is_pseudo_handle(poa.oa.RootDirectory)) return ST_OBJECT_TYPE_MISMATCH;
            tt::Ref rr = tt::handle(poa.oa.RootDirectory, 0);
            if (!rr) return ST_INVALID_HANDLE;
            if (char *pfx = tt_pns_prefix(rr.get())) {
                free(pfx);
            } else if (rr->type != TT_OBJ_CUSTOM || rr->u.custom.kind != 0x4E544449 /* DIR_KIND */) {
                return ST_OBJECT_TYPE_MISMATCH;
            }
        }
        return need_name ? ST_OBJECT_PATH_SYNTAX_BAD : ST_OK;
    }
    std::u16string raw_name;
    if (!poa.buf.empty()) {
        if (!tt::try_str_reset_resize(raw_name, poa.buf.size())) return ST_NO_MEMORY;
        memcpy(&raw_name[0], poa.buf.data(), poa.buf.size() * sizeof(WCHAR));
    }
    if (raw_name.empty()) {
        if (!poa.oa.RootDirectory) return need_name ? ST_OBJECT_PATH_SYNTAX_BAD : ST_OK;
    }
    /* Support KTM-specific kernel directories (\TransactionManager\, \ResourceManager\, \Transaction\, \Enlistment\) */
    std::u16string ktm_name;
    if (!poa.oa.RootDirectory && !raw_name.empty()) {
        ktm_name = raw_name;
    } else if (poa.oa.RootDirectory) {
        std::u16string dpath;
        if (tt_nt_dir_path(poa.oa.RootDirectory, dpath)) {
            if (raw_name.empty()) return ST_OBJECT_TYPE_MISMATCH;
            if (raw_name[0] == u'\\') return ST_OBJECT_PATH_SYNTAX_BAD;
            ktm_name = (dpath == u"\\" ? dpath : dpath + u'\\') + raw_name;
        }
    }
    if (!ktm_name.empty()) {
        static const char *const ktm_dirs[] = {
            "\\TransactionManager\\", "\\ResourceManager\\", "\\Transaction\\", "\\Enlistment\\"
        };
        for (const char *d : ktm_dirs) {
            if (u16_istarts_with(ktm_name, d)) {
                size_t pfx_len = strlen(d);
                if (ktm_name.size() <= pfx_len) return ST_OBJECT_NAME_INVALID;
                for (size_t i = pfx_len; i < ktm_name.size(); i++)
                    if (ktm_name[i] == u'\\') return ST_OBJECT_PATH_NOT_FOUND;
                canon_out = u"KTM";
                for (const char *c = d; *c; c++) canon_out.push_back((char16_t)(unsigned char)*c);
                bool ci = (poa.oa.Attributes & OBJ_CASE_INSENSITIVE_) != 0;
                for (size_t i = pfx_len; i < ktm_name.size(); i++) {
                    char16_t ch = ktm_name[i];
                    if (ci && ch >= u'A' && ch <= u'Z') ch = (char16_t)(ch - u'A' + u'a');
                    canon_out.push_back(ch);
                }
                return ST_OK;
            }
        }
    }
    return tt_nt_object_name(&poa.local_oa, canon_out, need_name);
}

/* ---- access mapping ---- */

DWORD map_access(DWORD access, DWORD all_acc, DWORD gen_r, DWORD gen_w, DWORD gen_x)
{
    DWORD r = access & all_acc;
    if (access & 0x10000000u /* GENERIC_ALL */)     r |= all_acc;
    if (access & 0x80000000u /* GENERIC_READ */)    r |= gen_r;
    if (access & 0x40000000u /* GENERIC_WRITE */)   r |= gen_w;
    if (access & 0x20000000u /* GENERIC_EXECUTE */) r |= gen_x;
    if (access & 0x02000000u /* MAXIMUM_ALLOWED */) r |= all_acc;
    return r ? r : ACCESS_NONE_SENTINEL;
}

DWORD map_tm_access(DWORD a) { return map_access(a, tt_ktm::TM_ALL_ACCESS, tt_ktm::TM_GENERIC_READ, tt_ktm::TM_GENERIC_WRITE, tt_ktm::TM_GENERIC_EXECUTE); }
DWORD map_tx_access(DWORD a) { return map_access(a, tt_ktm::TX_ALL_ACCESS, tt_ktm::TX_GENERIC_READ, tt_ktm::TX_GENERIC_WRITE, tt_ktm::TX_GENERIC_EXECUTE); }
DWORD map_rm_access(DWORD a) { return map_access(a, tt_ktm::RM_ALL_ACCESS, tt_ktm::RM_GENERIC_READ, tt_ktm::RM_GENERIC_WRITE, tt_ktm::RM_GENERIC_EXECUTE); }
DWORD map_en_access(DWORD a) { return map_access(a, tt_ktm::EN_ALL_ACCESS, tt_ktm::EN_GENERIC_READ, tt_ktm::EN_GENERIC_WRITE, tt_ktm::EN_GENERIC_EXECUTE); }

/* ---- handle dereference + type & access checks ---- */

template <class T>
NTSTATUS ref_custom(HANDLE h, int kind, void (*destroy_fn)(void *), DWORD req_right, tt_ktm::KtmRef<T> &out, DWORD *rights = nullptr)
{
    if (tt_is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD granted; tt::Ref r = tt_ref_rights(h, 0, &granted);
    if (!r) return ST_INVALID_HANDLE;
    if (r->type != TT_OBJ_CUSTOM || r->u.custom.kind != kind ||
        r->u.custom.destroy != destroy_fn || !r->u.custom.data)
        return ST_OBJECT_TYPE_MISMATCH;
    if (!tt_rights_all(granted, req_right)) return ST_ACCESS_DENIED;
    if (rights) *rights = granted;
    out.ptr = (T *)r->u.custom.data;
    out.obj = std::move(r);
    return ST_OK;
}

NTSTATUS ref_tm(HANDLE h, DWORD right, tt_ktm::KtmRef<tt_ktm::tm_state> &out)
{
    return ref_custom(h, tt_ktm::KIND_TM, tt_ktm::tm_destroy, right, out);
}
NTSTATUS ref_rm(HANDLE h, DWORD right, tt_ktm::KtmRef<tt_ktm::rm_state> &out)
{
    return ref_custom(h, tt_ktm::KIND_RM, tt_ktm::rm_destroy, right, out);
}
NTSTATUS ref_tx(HANDLE h, DWORD right, tt_ktm::KtmRef<tt_ktm::tx_state> &out)
{
    return ref_custom(h, tt_ktm::KIND_TX, tt_ktm::tx_destroy, right, out);
}
NTSTATUS ref_en(HANDLE h, DWORD right, tt_ktm::KtmRef<tt_ktm::enlist_state> &out, DWORD *rights = nullptr)
{
    return ref_custom(h, tt_ktm::KIND_EN, tt_ktm::enlist_destroy, right, out, rights);
}
NTSTATUS ref_regtx(HANDLE h, DWORD right, tt_ktm::KtmRef<tt_ktm::regtx_state> &out)
{
    return ref_custom(h, tt_ktm::KIND_REGTX, tt_ktm::regtx_destroy, right, out);
}

/* A handle to an existing object (a reference, taken over; counted: the handle is counted already), as its descriptor allows. */
NTSTATUS open_existing(tt_object *o, DWORD access, ULONG oa_attrs, HANDLE *out_handle, bool counted = false)
{
    DWORD rights = 0;
    if (DWORD e = tt_ktm_open_rights(o, access, &rights)) { counted ? tt_object_handle_unpin(o) : tt_object_release(o); return e == 1314 ? (NTSTATUS)0xC0000061 : ST_ACCESS_DENIED; }
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE h = tt_handle_alloc_counted(o, rights, (oa_attrs & OBJ_INHERIT_) != 0, counted);
    if (!h) { tt_object_release(o); tt_object_release(o); return ST_NO_MEMORY; }
    bool poked = tt_poke_copy(out_handle, &h, sizeof h);
    if (!poked) tt_handle_close_if(h, o);
    tt_object_release(o);
    return poked ? ST_OK : ST_ACCESS_VIOLATION;
}

void (*expected_destroy(int want_kind))(void *)
{
    switch (want_kind) {
    case tt_ktm::KIND_TX:    return tt_ktm::tx_destroy;
    case tt_ktm::KIND_TM:    return tt_ktm::tm_destroy;
    case tt_ktm::KIND_RM:    return tt_ktm::rm_destroy;
    case tt_ktm::KIND_EN:    return tt_ktm::enlist_destroy;
    case tt_ktm::KIND_REGTX: return tt_ktm::regtx_destroy;
    default:                 return nullptr;
    }
}

tt_object *lookup_named_object(const std::u16string &canon_name, int want_kind, NTSTATUS *err_out);

DWORD ktm_valid_create_access(int want_kind)
{
    switch (want_kind) {
    case tt_ktm::KIND_TM:
    case tt_ktm::KIND_TX:
    case tt_ktm::KIND_REGTX: return 0xF31F003Fu;
    case tt_ktm::KIND_RM:    return 0xF31F007Fu;
    case tt_ktm::KIND_EN:    return 0xF31F001Fu;
    default:                 return 0xF31FFFFFu;
    }
}

/* Publish a named/unnamed object handle with the access asked for, its descriptor (sd; empty: the default one) and OBJ_INHERIT.
 * Registers into reg.* via reg_fn only after SD attachment and handle pre-counting (o->handles == 1). */
template <typename RegFn>
NTSTATUS publish_object_reg(tt_object *o, int want_kind, const std::u16string &canon_name,
                            ULONG oa_attrs, DWORD access, const std::vector<BYTE> &sd, HANDLE *out_handle,
                            RegFn &&reg_fn)
{
    if ((oa_attrs & 0x10u /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */)) {
        tt_object_release(o);
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    }
    if (access & ~ktm_valid_create_access(want_kind)) {
        tt_object_release(o);
        return ST_ACCESS_DENIED;
    }
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */)) {
        if (!canon_name.empty() && (oa_attrs & OBJ_OPENIF_)) {
            NTSTATUS lk_st = ST_OK;
            if (tt_object *ex = lookup_named_object(canon_name, want_kind, &lk_st)) {
                tt_object_release(o);
                NTSTATUS st = open_existing(ex, access, oa_attrs, out_handle, true);
                return st ? st : ST_OBJECT_NAME_EXISTS;
            }
            tt_object_release(o);
            return lk_st == ST_OBJECT_NAME_NOT_FOUND ? (NTSTATUS)0xC0000061 : lk_st;
        }
        tt_object_release(o);
        return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    }
    if (!sd.empty()) tt_object_sd_set_raw(o, sd.data(), sd.size());
    if (!canon_name.empty()) {
        tt::U8 u8((const WCHAR *)canon_name.c_str(), (int)canon_name.size());
        if (!u8.c_str()) { tt_object_release(o); return ST_NO_MEMORY; }
        char *cn = nullptr;
        if (!u16_istarts_with(canon_name, "KTM\\")) {
            DWORD err = 0;
            cn = tt_pns_translate(u8, &err);
            if (err) { tt_object_release(o); return ST_OBJECT_PATH_NOT_FOUND; }
        }
        const char *name = cn ? cn : u8.c_str();
        o->name = cn ? cn : strdup(name);
        if (!o->name) { tt_object_release(o); return ST_NO_MEMORY; }
        if (tt_object *ex = tt_named_insert(o)) {
            tt_object_release(o);
            if (ex->type != TT_OBJ_CUSTOM || ex->u.custom.kind != want_kind || ex->u.custom.destroy != expected_destroy(want_kind)) {
                tt_object_handle_unpin(ex);
                return ST_OBJECT_TYPE_MISMATCH;
            }
            if (!(oa_attrs & OBJ_OPENIF_)) {
                tt_object_handle_unpin(ex);
                return ST_OBJECT_NAME_COLLISION;
            }
            NTSTATUS st = open_existing(ex, access, oa_attrs, out_handle, true);
            return st ? st : ST_OBJECT_NAME_EXISTS;
        }
    } else {
        o->handles = 1;
    }
    if (NTSTATUS rst = reg_fn()) {
        tt_object_handle_unpin(o);
        return rst;
    }
    DWORD granted = 0;
    tt_ktm_map_rights(o, access, &granted);
    if (access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */)
        granted = (granted == ACCESS_NONE_SENTINEL ? 0u : granted) | 0x01000000u;
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE h = tt_handle_alloc_counted(o, granted, (oa_attrs & OBJ_INHERIT_) != 0, true);
    if (!h) { tt_object_release(o); tt_object_release(o); return ST_NO_MEMORY; }
    bool poked = tt_poke_copy(out_handle, &h, sizeof h);
    if (!poked) tt_handle_close_if(h, o);
    tt_object_release(o);
    return poked ? ST_OK : ST_ACCESS_VIOLATION;
}
NTSTATUS publish_object(tt_object *o, int want_kind, const std::u16string &canon_name,
                        ULONG oa_attrs, DWORD access, const std::vector<BYTE> &sd, HANDLE *out_handle)
{
    return publish_object_reg(o, want_kind, canon_name, oa_attrs, access, sd, out_handle, []() -> NTSTATUS { return ST_OK; });
}

/* its handle is counted already (named_object.h): open_existing(..., true) or tt_object_handle_unpin */
tt_object *lookup_named_object(const std::u16string &canon_name, int want_kind, NTSTATUS *err_out)
{
    tt::U8 u8((const WCHAR *)canon_name.c_str(), (int)canon_name.size());
    if (!u8.c_str()) { *err_out = ST_NO_MEMORY; return nullptr; }
    char *cn = nullptr;
    if (!u16_istarts_with(canon_name, "KTM\\")) {
        DWORD err = 0;
        cn = tt_pns_translate(u8, &err);
        if (err) { *err_out = ST_OBJECT_PATH_NOT_FOUND; return nullptr; }
    }
    tt_object *o = tt_named_open(cn ? cn : u8.c_str());
    free(cn);
    if (!o) { *err_out = ST_OBJECT_NAME_NOT_FOUND; return nullptr; }
    if (o->type != TT_OBJ_CUSTOM || o->u.custom.kind != want_kind || o->u.custom.destroy != expected_destroy(want_kind)) {
        tt_object_handle_unpin(o);
        *err_out = ST_OBJECT_TYPE_MISMATCH;
        return nullptr;
    }
    *err_out = ST_OK;
    return o;
}

int64_t advance_tm_vclock_locked(const tt_ktm::KtmGuid &tm_id, bool has_tm, bool has_vc, int64_t vc_in)
{
    if (!has_tm) return has_vc ? vc_in : 1;
    auto &reg = tt_ktm::ktm_reg();
    auto it = reg.tms.find(tt_ktm::guid_key(tm_id));
    if (it == reg.tms.end() || __atomic_load_n(&it->second->refs, __ATOMIC_ACQUIRE) <= 0)
        return has_vc ? vc_in : 1;
    auto *m = (tt_ktm::tm_state *)it->second->u.custom.data;
    if (!m) return has_vc ? vc_in : 1;
    if (has_vc && vc_in > m->vclock) m->vclock = vc_in;
    else m->vclock++;
    return m->vclock;
}

} // namespace

/* an existing object opened with `access`: the rights of the handle, or the error of its descriptor */
DWORD tt_ktm_open_rights(tt_object *o, DWORD access, DWORD *rights)
{
    DWORD granted = 0;
    if (DWORD e = tt_object_access_check(o, access, false, &granted)) return e;
    if ((access & 0x02000000u /* MAXIMUM_ALLOWED */) && granted) *rights = granted;
    else {
        tt_ktm_map_rights(o, access, rights);
        if (access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */)
            *rights = (*rights == ACCESS_NONE_SENTINEL ? 0u : *rights) | 0x01000000u;
    }
    return 0;
}
bool tt_ktm_map_rights(const tt_object *o, DWORD access, DWORD *out)
{
    if (!o || o->type != TT_OBJ_CUSTOM) return false;
    int k = o->u.custom.kind;
    void (*d)(void *) = o->u.custom.destroy;
    if (k == tt_ktm::KIND_TM && d == tt_ktm::tm_destroy) { *out = map_tm_access(access); return true; }
    if ((k == tt_ktm::KIND_TX && d == tt_ktm::tx_destroy) || (k == tt_ktm::KIND_REGTX && d == tt_ktm::regtx_destroy)) { *out = map_tx_access(access); return true; }
    if (k == tt_ktm::KIND_RM && d == tt_ktm::rm_destroy) { *out = map_rm_access(access); return true; }
    if (k == tt_ktm::KIND_EN && d == tt_ktm::enlist_destroy) { *out = map_en_access(access); return true; }
    return false;
}

/* ================================================================== tt_ktm shared core */

namespace tt_ktm {

static KtmRegistry *g_ktm_reg = nullptr;
static WINAPI __attribute__((noinline, cold)) KtmRegistry *ktm_reg_init_slow()
{
    alignas(KtmRegistry) static unsigned char buf[sizeof(KtmRegistry)];
    static KtmRegistry *r = new (buf) KtmRegistry();
    __atomic_store_n(&g_ktm_reg, r, __ATOMIC_RELEASE);
    return r;
}
WINAPI __attribute__((noinline)) KtmRegistry &ktm_reg()
{
    KtmRegistry *p = __atomic_load_n(&g_ktm_reg, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *ktm_reg_init_slow();
}

KtmGuid make_guid()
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

static void tx_recover(void);
uint64_t next_tx_seq()
{
    tx_recover();
    static std::atomic<uint64_t> seq{1};
    return seq.fetch_add(1, std::memory_order_relaxed);
}

static NTSTATUS reg_insert_status_locked(std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> &m,
                                         const KtmGuid &id, tt_object *o)
{
    KtmGuidKey k = guid_key(id);
    auto it = m.find(k);
    if (it != m.end()) {
        if (__atomic_load_n(&it->second->refs, __ATOMIC_ACQUIRE) > 0)
            return ST_OBJECT_NAME_COLLISION;
        it->second = o;
        return ST_OK;
    }
    if (!tt::try_hash_insert_probe(m)) return ST_NO_MEMORY;
    m.emplace(k, o);
    return ST_OK;
}

bool reg_insert_locked(std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> &m,
                       const KtmGuid &id, tt_object *o)
{
    return reg_insert_status_locked(m, id, o) == ST_OK;
}

void reg_erase_if_match_locked(std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> &m,
                               const KtmGuid &id, void *p)
{
    auto it = m.find(guid_key(id));
    if (it != m.end() && it->second->u.custom.data == p)
        m.erase(it);
}

tt_object *reg_find_addref_locked(std::unordered_map<KtmGuidKey, tt_object *, KtmGuidKeyHash> &m,
                                  const KtmGuid &id)
{
    auto it = m.find(guid_key(id));
    if (it == m.end()) return nullptr;
    tt_object *o = it->second;
    int refs = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
    while (refs > 0 && !__atomic_compare_exchange_n(&o->refs, &refs, refs + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    return refs > 0 ? o : nullptr;
}

static int sync_file(const std::string &n)
{
    int fd;
    while ((fd = open(n.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)) < 0 && errno == EINTR) {}
    if (fd < 0) return errno;
    int e = tt_fd_sync(fd, false);
    close(fd);
    return e;
}
/* what a name stands for; st_ino 0: nothing */
static struct stat named(const std::string &n)
{
    struct stat st{};
    (void)lstat(n.c_str(), &st);
    return st;
}
/* the stage and the file it replaced, which is old now, have their names again */
static bool swap_back(const TxStagedFile &sf, const std::string &old)
{
    std::string kept;
    return !tt_exchange(AT_FDCWD, old, AT_FDCWD, sf.target_unix.c_str(), kept) &&
           (kept == sf.stage_unix || !tt_move_noreplace(AT_FDCWD, kept.c_str(), AT_FDCWD, sf.stage_unix.c_str()));
}

using Staged = std::unordered_map<std::string, TxStagedFile>::iterator;
void tx_hold_name(const std::string &key, TxStagedFile &f)
{
    if (!f.held) tt_name_hold(key, true);
    f.held = true;
}
static void release_name(Staged it)
{
    if (it->second.held) tt_name_hold(it->first, false);
}
void tx_file_gone(tx_state *t, Staged it)
{
    TxStagedFile &f = it->second;
    if (f.fresh) {   /* (bug, DATA LOSS: marked as deleted, the commit deleted what another program had made there) */
        release_name(it);
        t->staged_files.erase(it);
        return;
    }
    f.stage_unix.clear();
    f.stage_win.clear();
    f.deleted = true;
}

struct CommitTodo {
    Staged it;
    dev_t dev;
    ino_t ino;
};

/* KTM-4: journal multi-file commits to <prefix>/.titania-ktm/<rand>.log (locked while committing)
 * so a process killed mid-commit is recovered cleanly without half-applied transactions, while
 * enforcing TRV-1..4 safety invariants (no unlink/delete when inodes/files/dirs changed or open). */
static std::string journal_dir(void)
{
    return (tt_prefix && *tt_prefix) ? std::string(tt_prefix) + "/.titania-ktm/" : std::string();
}

static int journal_write(const std::vector<CommitTodo> &todo, std::string &path)
{
    path.clear();
    const std::string dir = journal_dir();
    uint64_t r = 0;
    if (dir.empty() || todo.size() < 2 || !tt_getrandom_full(&r, sizeof r)) return -1;
    std::string all;
    for (const CommitTodo &item : todo) {
        const TxStagedFile &sf = item.it->second;
        if (!item.ino) continue;
        const struct stat old = named(sf.target_unix);
        /* TRV-4: if a file scheduled for deletion was already replaced during stage sync, do not journal deleting it */
        if (sf.deleted && (old.st_ino != item.ino || old.st_dev != item.dev)) continue;
        char n[192];
        all.append(n, (size_t)snprintf(n, sizeof n, "%d %d %llu %llu %llu %llu %lld %ld",
                                       sf.deleted ? 1 : 0, sf.noreplace ? 1 : 0,
                                       (unsigned long long)item.dev, (unsigned long long)item.ino,
                                       (unsigned long long)old.st_dev, (unsigned long long)old.st_ino,
                                       (long long)old.st_ctim.tv_sec, (long)old.st_ctim.tv_nsec) + 1);
        for (const std::string *s : { &sf.target_unix, &sf.stage_unix, &sf.name_unix })
            all.append(s->c_str(), s->size() + 1);
    }
    if (all.empty()) return -1;
    (void)mkdir(dir.c_str(), 0700);
    char tag[48];
    snprintf(tag, sizeof tag, "%016llx.log", (unsigned long long)r);
    std::string fin = dir + tag;
    std::string tmp = fin + ".new";
    int fd;
    do {
        fd = open(tmp.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    int fl;
    do {
        fl = flock(fd, LOCK_EX | LOCK_NB);
    } while (fl < 0 && errno == EINTR);
    if (fl || !tt_write_all_fd(fd, all.data(), all.size())) {
        close(fd);
        unlink(tmp.c_str());
        return -1;
    }
    if (tt_fd_sync(fd, false) || rename(tmp.c_str(), fin.c_str())) {
        close(fd);
        unlink(tmp.c_str());
        return -1;
    }
    (void)tt_sync_folder(dir.c_str());
    path = std::move(fin);
    return fd;
}

static int tx_apply_staged_commit_ex(tx_state *t, std::unordered_map<std::string, TxStagedFile> &staged, bool use_journal)
{
    /* what a file replaces and what is deleted waits under another name until everything has its place. What is deleted comes last, while it is still
     * the same file: in a host folder that ignores case its name can be that of a placed one (bug, DATA LOSS: "strasse" went with "stra\u00dfe") */
    enum How { PLACED, SWAPPED, REMOVED };
    struct Done { Staged it; How how; ino_t ino; std::string old; };
    std::vector<CommitTodo> todo, last;
    std::vector<Done> done;
    int err = 0;
    /* all new content is on the disk before the first name changes: after a power cut a file is the old or the new one */
    for (auto it = staged.begin(); it != staged.end() && !err; ++it) {
        TxStagedFile &sf = it->second;
        if (sf.target_unix.empty()) continue;
        struct stat st = named(sf.deleted ? sf.target_unix : sf.stage_unix);
        if (!sf.deleted && !st.st_ino && sf.of_file && (sf.own_delete & 2)) { sf.deleted = true; st = named(sf.target_unix); }   /* (sweep309 q1440.stage.file_there_before.*) */
        (sf.deleted ? last : todo).push_back({ it, st.st_dev, st.st_ino });
        if (sf.deleted) continue;
        if (st.st_ino) tt_share_keep(st.st_dev, st.st_ino);   /* a handle that is still open to delete it does not any more (sweep309 q1440.stage.*) */
        err = sync_file(sf.stage_unix);
        if (err == ENOENT && sf.own_delete) err = 0;
    }
    todo.insert(todo.end(), last.begin(), last.end());
    std::string jpath;
    int jfd = (!err && use_journal) ? journal_write(todo, jpath) : -1;
    auto end_journal = [&]() {
        if (jfd >= 0) {
            if (!jpath.empty()) (void)unlink(jpath.c_str());
            close(jfd);
            jfd = -1;
            jpath.clear();
        }
    };
    for (size_t i = 0; i < todo.size() && !err; i++) {
        const auto [it, dev, ino] = todo[i];
        (void)dev;
        TxStagedFile &sf = it->second;
        const char *to = sf.target_unix.c_str();
        How how = PLACED;
        std::string old;
        int e;
        if (sf.deleted) {
            uint64_t r;
            char name[40];
            const struct stat now = named(sf.target_unix);
            if (S_ISDIR(now.st_mode) || now.st_ino != ino) continue;   /* the file is gone already */
            if (!tt_getrandom_full(&r, sizeof r)) { err = EIO; break; }
            snprintf(name, sizeof name, ".tt_ktm_%016llx.tmp", (unsigned long long)r);
            std::string aside = sf.target_unix.substr(0, sf.target_unix.rfind('/') + 1) + name;
            how = REMOVED;
            e = rename(to, aside.c_str()) ? errno : 0;
            if (e == ENOENT) continue;
            if (!e) sf.stage_unix = aside;
        } else if (!ino) {
            if (sf.own_delete) continue;
            e = ENOENT;
        } else for (;;) {
            if (tt_has_streams(to)) tt_mark_streams(sf.stage_unix.c_str());   /* they stay under the name */
            e = sf.noreplace ? ENOENT : tt_exchange(AT_FDCWD, sf.stage_unix, AT_FDCWD, to, old) ? errno : 0;
            if (!e) {
                how = SWAPPED;
                if (S_ISDIR(named(old).st_mode) && swap_back(sf, old)) e = EISDIR;
            } else if (e == ENOENT) {
                e = tt_move_noreplace(AT_FDCWD, sf.stage_unix.c_str(), AT_FDCWD, to) ? errno : 0;
                if (e == EEXIST && !sf.noreplace) continue;   /* made just now */
            }
            break;
        }
        if (e == EEXIST && sf.held) {   /* somebody else has the name: the program can delete that file and commit again */
            release_name(it);
            sf.held = false;
        }
        if (e) err = e;
        else {
            done.push_back({ it, how, ino, old });
            if (__builtin_expect(tt_test_hooks, 0) && use_journal && i == 0) {
                char hv[4] = {};
                static void *s_gev = nullptr;
                auto gev = (DWORD (WINAPI *)(const char *, char *, DWORD))tt_cached_builtin(&s_gev, "kernel32", "GetEnvironmentVariableA");
                if (getenv("TITANIA_TEST_KTM_KILL_MID") || (gev && gev("TITANIA_TEST_KTM_KILL_MID", hv, sizeof hv) && hv[0] == '1'))
                    _exit(99);
            }
        }
    }
    if (err) {
        for (; !done.empty(); done.pop_back()) {
            const Done &d = done.back();
            TxStagedFile &sf = d.it->second;
            /* only what this commit put there is taken back; what cannot go back stays, under either name */
            bool back = d.how == REMOVED ? !tt_move_noreplace(AT_FDCWD, sf.stage_unix.c_str(), AT_FDCWD, sf.target_unix.c_str())
                      : named(sf.target_unix).st_ino == d.ino &&
                        (d.how == SWAPPED ? swap_back(sf, d.old) : !tt_move_noreplace(AT_FDCWD, sf.target_unix.c_str(), AT_FDCWD, sf.stage_unix.c_str()));
            if (!back) { release_name(d.it); staged.erase(d.it); }
            else if (d.how == REMOVED) sf.stage_unix.clear();
        }
        end_journal();
        tt::SysvScopedLock lk(ktm_reg().mu);
        t->staged_files = std::move(staged);
        t->state = 0;
        return err;
    }
    std::unordered_map<std::string, bool> folders;
    for (const Done &d : done) {
        TxStagedFile &sf = d.it->second;
        if (d.how != REMOVED && !sf.name_unix.empty()) (void)tt_host_move(sf.target_unix.c_str(), sf.target_unix.c_str(), false, &sf.name_unix);
        folders[sf.target_unix.substr(0, sf.target_unix.rfind('/') + 1)] = true;
    }
    /* the new names are on the disk before the old content goes and the program hears of it; when one cannot be, all of it stays:
     * what goes here may have its new name there */
    int bad = 0;
    for (const auto &f : folders) bad |= tt_sync_folder(f.first.c_str());
    for (const Done &d : done) if (d.how != PLACED && !bad) (void)unlink(d.how == SWAPPED ? d.old.c_str() : d.it->second.stage_unix.c_str());
    end_journal();
    for (Staged it = staged.begin(); it != staged.end(); ++it) release_name(it);
    staged.clear();
    return 0;
}

int tx_apply_staged_commit(tx_state *t, std::unordered_map<std::string, TxStagedFile> &staged)
{
    return tx_apply_staged_commit_ex(t, staged, true);
}

/* Replay an orphaned commit journal from a killed process, upholding TRV-1..4:
 *   TRV-1: a non-deleted record counts as placed ONLY when target has (dev,ino); otherwise stage MUST exist
 *          with (dev,ino) and target MUST still match (old_dev,old_ino,old_ctim), else abort without touching anything.
 *   TRV-2: never unlink a stage file unless target already holds (dev,ino) AND stage holds (old_dev,old_ino) != (dev,ino).
 *   TRV-3: never replace or delete any target currently open in any Titania process (return false to retry later).
 *   TRV-4: delete a target ONLY when old_ino == ino && old_dev == dev and current stat still matches exact (dev,ino,ctim). */
static bool carry_on(const std::vector<uint8_t> &log)
{
    struct Rec {
        int deleted, noreplace;
        unsigned long long dev, ino, old_dev, old_ino;
        long long sec;
        long nsec;
        std::string target, stage, name;
    };
    std::vector<Rec> recs;
    for (size_t at = 0; at < log.size();) {
        std::string f[4];
        for (std::string &s : f) {
            const void *nul = at < log.size() ? memchr(&log[at], 0, log.size() - at) : nullptr;
            if (!nul) return true;
            size_t len = (const uint8_t *)nul - &log[at];
            if (!tt::try_str_reserve(s, len)) return false;
            s.assign((const char *)&log[at], len);
            at += len + 1;
        }
        Rec r{};
        if (sscanf(f[0].c_str(), "%d %d %llu %llu %llu %llu %lld %ld",
                   &r.deleted, &r.noreplace, &r.dev, &r.ino, &r.old_dev, &r.old_ino, &r.sec, &r.nsec) != 8 ||
            f[1].empty())
            return true;
        if (!r.deleted) {
            size_t sl = f[2].rfind('/');
            if (sl == std::string::npos || f[2].compare(sl + 1, 8, ".tt_ktm_") != 0) return true;
        }
        r.target = std::move(f[1]);
        r.stage = std::move(f[2]);
        r.name = std::move(f[3]);
        if (!tt::try_vec_grow(recs, recs.size() + 1u)) return false;
        recs.push_back(std::move(r));
    }
    if (recs.empty()) return true;

    std::unordered_map<std::string, TxStagedFile> rest;
    for (const Rec &r : recs) {
        const struct stat now = named(r.target);
        const bool same_old = (unsigned long long)now.st_ino == r.old_ino &&
                              (!r.old_ino || ((unsigned long long)now.st_dev == r.old_dev &&
                                              now.st_ctim.tv_sec == r.sec && now.st_ctim.tv_nsec == r.nsec));
        if (r.deleted) {
            /* TRV-4: delete only if original inode matches recorded ino and is still unchanged */
            if (r.old_ino && r.old_ino == r.ino && r.old_dev == r.dev && same_old) {
                TxStagedFile sf{};
                sf.target_unix = r.target;
                sf.deleted = true;
                rest[r.target] = std::move(sf);
            }
        } else {
            /* TRV-1 & TRV-2: placed ONLY if target has exact (dev, ino) */
            if (r.ino && (unsigned long long)now.st_ino == r.ino && (unsigned long long)now.st_dev == r.dev)
                continue;
            const struct stat st_stage = named(r.stage);
            if (!r.ino || (unsigned long long)st_stage.st_ino != r.ino || (unsigned long long)st_stage.st_dev != r.dev || !same_old)
                return true;   /* abort untouched: missing folder, changed inodes, or user modified target */
            TxStagedFile sf{};
            sf.target_unix = r.target;
            sf.stage_unix = r.stage;
            sf.noreplace = (r.noreplace != 0);
            sf.name_unix = r.name;
            rest[r.target] = std::move(sf);
        }
    }
    /* TRV-3: refuse to replace or delete any target currently held open by any Titania process */
    for (const auto &kv : rest) {
        const struct stat now = named(kv.second.target_unix);
        if (now.st_ino && tt_share_check(now.st_dev, now.st_ino, 0x00010002u /* DELETE | FILE_WRITE_DATA */, 0) != 0)
            return false;   /* keep journal; retry later once closed */
    }
    tx_state tmp_tx;
    if (!rest.empty() && tx_apply_staged_commit_ex(&tmp_tx, rest, false))
        return false;
    /* TRV-2: unlink swapped-out old stage files ONLY when target holds (dev,ino) and stage holds exact old (old_dev,old_ino) */
    for (Rec &r : recs) {
        if (r.deleted) continue;
        const struct stat now = named(r.target);
        if (!r.ino || (unsigned long long)now.st_ino != r.ino || (unsigned long long)now.st_dev != r.dev)
            continue;
        if (!r.stage.empty() && r.old_ino && (r.old_ino != r.ino || r.old_dev != r.dev)) {
            const struct stat st_stage = named(r.stage);
            if ((unsigned long long)st_stage.st_ino == r.old_ino && (unsigned long long)st_stage.st_dev == r.old_dev)
                (void)unlink(r.stage.c_str());
        }
        if (!r.name.empty())
            (void)tt_host_move(r.target.c_str(), r.target.c_str(), false, &r.name);
    }
    return true;
}

static void tx_recover(void)
{
    const std::string dir = journal_dir();
    DIR *d = !dir.empty() ? opendir(dir.c_str()) : nullptr;
    if (!d) return;
    std::vector<std::string> logs;
    while (struct dirent *e = tt_readdir(d)) {
        const char *ext = strrchr(e->d_name, '.');
        if (ext && strcmp(ext, ".log") == 0) {
            if (!tt::try_vec_grow(logs, logs.size() + 1u)) break;
            logs.push_back(dir + e->d_name);
        }
    }
    closedir(d);
    for (const std::string &p : logs) {
        int fd = tt_open_regular_ro(p.c_str(), nullptr, /*nofollow=*/true);
        if (fd < 0) continue;
        struct stat st{};
        std::vector<uint8_t> log;
        int fl;
        do {
            fl = flock(fd, LOCK_EX | LOCK_NB);
        } while (fl < 0 && errno == EINTR);
        if (!fl && !fstat(fd, &st) && st.st_nlink &&
            tt_read_regular_file(p.c_str(), log, SIZE_MAX, /*nofollow=*/true) && carry_on(log))
            (void)unlink(p.c_str());
        close(fd);
    }
}

void tx_discard_staged(std::unordered_map<std::string, TxStagedFile> &staged)
{
    for (auto &kv : staged) {
        const TxStagedFile &sf = kv.second;
        if (!sf.stage_unix.empty()) (void)unlink(sf.stage_unix.c_str());
    }
    for (Staged it = staged.begin(); it != staged.end(); ++it) release_name(it);
    staged.clear();
}

void tx_destroy(void *p)
{
    auto *t = (tx_state *)p;
    if (t) {
        std::unordered_map<std::string, TxStagedFile> leftover;
        {
            auto &reg = ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            reg_erase_if_match_locked(reg.txs, t->id, p);
            leftover = std::move(t->staged_files);
        }
        tx_discard_staged(leftover);
        delete t;
    }
}

void tm_destroy(void *p)
{
    auto *m = (tm_state *)p;
    if (m) {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        reg_erase_if_match_locked(reg.tms, m->id, p);
        delete m;
    }
}

void rm_destroy(void *p)
{
    auto *r = (rm_state *)p;
    if (r) {
        {
            auto &reg = ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            reg_erase_if_match_locked(reg.rms, r->id, p);
            rm_protos().erase(r);
        }
        delete r;
    }
}

static pthread_mutex_t g_rm_retire_mu = PTHREAD_MUTEX_INITIALIZER;
static rm_state *g_rm_retire_head = nullptr;
static uint32_t g_rm_retire_pending = 0;
static uint32_t g_ktm_async_active = 0;   /* queued async waiters + in-flight completions (fast path for tt_ktm_thread_gone) */
void rm_drain_retired();
TT_RETIRE_DRAIN_HOOK(g_rm_drain_hook, rm_drain_retired)

void rm_retire_ref(void *p)
{
    tt_object *o = (tt_object *)p;
    if (!o) return;
    auto *rm = (rm_state *)o->u.custom.data;
    {
        tt::PlainLock lk(g_rm_retire_mu);
        if (rm->retired_refs++ == 0) {
            rm->retire_obj = o;
            rm->retire_next = g_rm_retire_head;
            g_rm_retire_head = rm;
            __atomic_store_n(&g_rm_retire_pending, 1u, __ATOMIC_RELEASE);
        }
    }
    tt_retire_drain_mark(&g_rm_drain_hook);
}

static void rm_rearm_drain(void *p)
{
    if (p) tt_retire_drain_mark(&g_rm_drain_hook);
}

void rm_drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&g_rm_retire_pending, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_rm_drain_hook);
        return;
    }
    tt::UnwindUndo rearm(nullptr, rm_rearm_drain, /*at_end=*/true);
    for (;;) {
        tt_object *o = nullptr;
        {
            tt::SysvScopedLock lk(g_rm_retire_mu);
            rm_state *rm = g_rm_retire_head;
            if (!rm) {
                __atomic_store_n(&g_rm_retire_pending, 0u, __ATOMIC_RELAXED);
                rearm.held(nullptr);
                break;
            }
            o = rm->retire_obj;
            if (--rm->retired_refs == 0) {
                g_rm_retire_head = rm->retire_next;
                rm->retire_next = nullptr;
                rm->retire_obj = nullptr;
            }
            rearm.held(g_rm_retire_head ? (void *)1 : nullptr);
        }
        if (o) tt_object_release(o);
    }
    rearm.end();
}

void rm_last_close(void *p)
{
    auto *r = (rm_state *)p;
    if (!r) return;
    std::vector<KtmAsyncWaiter> cancelled;
    tt::Ref old_iocp;
    ULONG_PTR iocp_key = 0;
    bool any_cancelled = false;
    pthread_mutex_lock(&r->nq_mu);
    r->closed = true;
    old_iocp = std::move(r->iocp_obj);
    iocp_key = r->iocp_key;
    any_cancelled = !r->async_waiters.empty();
    if (any_cancelled) r->completing.begin();
    while (!r->async_waiters.empty() && tt::try_vec_grow(cancelled, cancelled.size() + 1u)) {
        cancelled.push_back(std::move(r->async_waiters.front()));
        r->async_waiters.pop_front();
    }
    pthread_cond_broadcast(&r->nq_cv);
    pthread_mutex_unlock(&r->nq_mu);
    uint32_t total_cancelled = (uint32_t)cancelled.size();
    if (old_iocp) {
        for (const auto &w : cancelled)
            tt_iocp_post(old_iocp.get(), iocp_key, (void *)w.ctx, (DWORD)ST_HANDLES_CLOSED, 0);
    }
    cancelled.clear();
    for (;;) {
        KtmAsyncWaiter w{};
        bool got = false;
        pthread_mutex_lock(&r->nq_mu);
        if (!r->async_waiters.empty()) {
            w = std::move(r->async_waiters.front());
            r->async_waiters.pop_front();
            got = true;
        }
        pthread_mutex_unlock(&r->nq_mu);
        if (!got) break;
        total_cancelled++;
        if (old_iocp)
            tt_iocp_post(old_iocp.get(), iocp_key, (void *)w.ctx, (DWORD)ST_HANDLES_CLOSED, 0);
    }
    pthread_mutex_lock(&r->nq_mu);
    if (any_cancelled) {
        r->completing.end(&r->nq_cv);
        if (total_cancelled)
            __atomic_fetch_sub(&g_ktm_async_active, total_cancelled, __ATOMIC_RELEASE);
    }
    r->completing.wait(&r->nq_cv, &r->nq_mu);
    pthread_mutex_unlock(&r->nq_mu);
    rm_drain_retired();
}

void enlist_destroy(void *p)
{
    auto *e = (enlist_state *)p;
    if (e) {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        reg_erase_if_match_locked(reg.enlists, e->id, p);
        delete e;
    }
}

void regtx_destroy(void *p)
{
    delete (regtx_state *)p;
}

NTSTATUS validate_active_tx_or_regtx(HANDLE tx)
{
    if (!tx) return ST_OK;
    if (tt_is_pseudo_handle(tx)) return ST_OBJECT_TYPE_MISMATCH;
    tt::Ref tr = tt::handle(tx, 0);
    if (!tr) return ST_INVALID_HANDLE;
    if (tr->type == TT_OBJ_CUSTOM && tr->u.custom.kind == KIND_TX &&
        tr->u.custom.destroy == tx_destroy && tr->u.custom.data) {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        return ((tx_state *)tr->u.custom.data)->state == 0 ? ST_OK : ST_TRANSACTION_NOT_ACTIVE;
    }
    if (tr->type == TT_OBJ_CUSTOM && tr->u.custom.kind == KIND_REGTX &&
        tr->u.custom.destroy == regtx_destroy && tr->u.custom.data) {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        return ((regtx_state *)tr->u.custom.data)->state == 0 ? ST_OK : ST_TRANSACTION_NOT_ACTIVE;
    }
    return ST_OBJECT_TYPE_MISMATCH;
}

void rm_deliver_notification(tt_object *rm_obj, const KtmNotification &n)
{
    if (!rm_obj || rm_obj->type != TT_OBJ_CUSTOM || rm_obj->u.custom.kind != KIND_RM || !rm_obj->u.custom.data)
        return;
    auto *r = (rm_state *)rm_obj->u.custom.data;
    const ULONG total = (ULONG)(sizeof(TRANSACTION_NOTIFICATION_) + n.args.size());
    tt::Ref iocp_post_obj;
    ULONG_PTR iocp_key = 0;
    KtmAsyncWaiter waiter{};
    std::vector<KtmAsyncWaiter> too_small;
    bool has_waiter = false;

    KtmNotification n_copy;
    n_copy.tx_key = n.tx_key;
    n_copy.notif_type = n.notif_type;
    n_copy.vclock = n.vclock;
    if (!n.args.empty()) {
        if (!tt::try_vec_grow(n_copy.args, n.args.size())) return;
        n_copy.args.assign(n.args.begin(), n.args.end());
    }

    pthread_mutex_lock(&r->nq_mu);
    if (r->closed) {
        pthread_mutex_unlock(&r->nq_mu);
        return;
    }
    while (!r->async_waiters.empty() && r->iocp_obj) {
        const KtmAsyncWaiter &front = r->async_waiters.front();
        if (front.buf_len < total) {
            if (!tt::try_vec_grow(too_small, too_small.size() + 1)) break;
            too_small.push_back(front);
            r->async_waiters.pop_front();
            continue;
        }
        waiter = front;
        r->async_waiters.pop_front();
        has_waiter = true;
        break;
    }
    const uint32_t popped = (uint32_t)too_small.size() + (has_waiter ? 1u : 0u);
    if (popped) {
        tt_object *raw_iocp = r->iocp_obj.get();
        __atomic_fetch_add(&raw_iocp->refs, 1, __ATOMIC_RELAXED);
        iocp_post_obj = tt::Ref(raw_iocp);
        iocp_key = r->iocp_key;
        r->completing.begin();
    }
    if (!has_waiter) {
        /* Re-queue before completing too-small waiters so an immediate retry never misses n. */
        if (tt::try_deque_push_ok(r->nq)) {
            if (!too_small.empty()) r->nq.push_front(std::move(n_copy));
            else r->nq.push_back(std::move(n_copy));
        }
        /* nq_cv is shared with r->completing.wait; broadcast so a completing waiter cannot steal the wakeup */
        pthread_cond_broadcast(&r->nq_cv);
    }
    pthread_mutex_unlock(&r->nq_mu);

    if (popped) {
        if (iocp_post_obj) {
            for (const auto &w : too_small) {
                tt_iocp_announce(iocp_post_obj.get());
                if (w.ret_len) tt_poke_copy(w.ret_len, &total, sizeof total);
                tt_iocp_post_announced(iocp_post_obj.get(), iocp_key, (void *)w.ctx, (DWORD)ST_BUFFER_TOO_SMALL, 0);
            }
        }
        if (has_waiter && iocp_post_obj) {
            NTSTATUS comp_st = ST_OK;
            ULONG written = 0;
            tt_iocp_announce(iocp_post_obj.get());   /* before the buffer changes */
            TRANSACTION_NOTIFICATION_ hdr{};
            hdr.TransactionKey = n.tx_key;
            hdr.TransactionNotification = n.notif_type;
            hdr.TmVirtualClock = n.vclock;
            hdr.ArgumentLength = (ULONG)n.args.size();
            if (waiter.buf && tt_poke_copy(waiter.buf, &hdr, sizeof hdr) &&
                (n.args.empty() || tt_poke_copy((BYTE *)waiter.buf + sizeof hdr, n.args.data(), n.args.size()))) {
                if (waiter.ret_len) tt_poke_copy(waiter.ret_len, &total, sizeof total);
                written = total;
            } else {
                comp_st = ST_ACCESS_VIOLATION;
            }
            tt_iocp_post_announced(iocp_post_obj.get(), iocp_key, (void *)waiter.ctx, (DWORD)comp_st, written);
        }
        pthread_mutex_lock(&r->nq_mu);
        r->completing.end(&r->nq_cv);
        __atomic_fetch_sub(&g_ktm_async_active, popped, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&r->nq_mu);
    }
}

void tx_notify_enlistments(const KtmGuid &tx_id, ULONG notif_bit, int64_t vclock, bool superior_only)
{
    struct PendingPush {
        tt::Ref rm_obj;
        KtmNotification notif;
    };
    std::vector<PendingPush> pushes;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        for (auto &kv : reg.enlists) {
            tt_object *eo = kv.second;
            if (__atomic_load_n(&eo->refs, __ATOMIC_ACQUIRE) <= 0) continue;
            auto *e = (enlist_state *)eo->u.custom.data;
            if (!e || !guid_eq(e->tx_id, tx_id)) continue;
            if (e->phase == 5 /* readonly */) continue;
            if (superior_only && !(e->create_opts & EN_OPT_SUPERIOR)) continue;
            if (!(e->mask & notif_bit)) continue;
            if (!tt::try_vec_grow(pushes, pushes.size() + 1)) break;
            tt_object *rmo = reg_find_addref_locked(reg.rms, e->rm_id);
            if (!rmo) continue;
            KtmNotification kn{};
            kn.tx_key = e->key;
            kn.notif_type = notif_bit;
            kn.vclock = vclock;
            pushes.push_back({ tt::Ref(rmo), std::move(kn) });
        }
    }
    for (auto &p : pushes)
        rm_deliver_notification(p.rm_obj.get(), p.notif);
}

NTSTATUS nt_create_transaction(HANDLE *out, DWORD access, const void *oa, const void *uow, HANDLE tm,
                               ULONG opts, ULONG iso, ULONG iso_flags, const int64_t *timeout,
                               const UNICODE_STRING *desc)
{
    NTSTATUS st = 0;
    if (!probe_out_handle(out, &st)) return st;
    std::u16string canon_name;
    ULONG oa_attrs = 0;
    std::vector<BYTE> sd;
    if (NTSTATUS oast = resolve_ktm_oa((const OA_ *)oa, false, canon_name, &oa_attrs, &sd, KIND_TX)) return oast;
    KtmGuid id = make_guid();
    if (uow) {
        if (!read_guid((const KtmGuid *)uow, id, &st)) return st;
    }
    int64_t tv = 0;
    if (timeout) {
        if (!tt_probe_read_i64((const LONGLONG *)timeout, &tv, &st)) return st;
    }
    std::u16string dstr;
    if (desc) {
        if (!read_us(desc, dstr, &st)) return st;
    }
    if (opts & ~TX_OPT_MAX) return ST_INVALID_PARAMETER;

    KtmRef<tm_state> tm_ref;
    if (tm) {
        if (NTSTATUS tst = ref_tm(tm, TM_BIND_TRANSACTION, tm_ref)) return tst;
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        if (!tm_ref->recovered) return ST_INVALID_PARAMETER;
    }

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return ST_NO_MEMORY;
    auto *t = new (std::nothrow) tx_state();
    if (!t) { tt_object_release(o); return ST_NO_MEMORY; }
    t->state = 0;
    t->id = id;
    if (tm_ref) { t->tm_id = tm_ref->id; t->has_tm = true; }
    t->create_opts = opts;
    t->iso = iso;
    t->isof = iso_flags;
    t->timeout_100ns = tv;
    if (tv < 0) {
        uint64_t abs100 = (uint64_t)(-(tv + 1)) + 1u;
        uint64_t ms = abs100 / 10000u;
        t->timeout = ms > 0xFFFFFFFFu ? 0xFFFFFFFFu : (DWORD)ms;
    } else if (tv > 0) {
        uint64_t ms = (uint64_t)tv / 10000u;
        t->timeout = ms > 0xFFFFFFFFu ? 0xFFFFFFFFu : (DWORD)ms;
    }
    t->desc = std::move(dstr);
    t->create_seq = next_tx_seq();
    o->u.custom.kind = KIND_TX;
    o->u.custom.data = t;
    o->u.custom.destroy = tx_destroy;

    return publish_object_reg(o, KIND_TX, canon_name, oa_attrs, access, sd, out, [&]() -> NTSTATUS {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        return reg_insert_status_locked(reg.txs, id, o);
    });
}

NTSTATUS nt_commit_transaction(HANDLE h, BOOLEAN wait)
{
    (void)wait;
    KtmRef<tx_state> t;
    if (NTSTATUS st = ref_tx(h, TX_COMMIT, t)) return st;
    KtmGuid tx_id{};
    int64_t vc = 1;
    std::unordered_map<std::string, TxStagedFile> staged;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        if (t->state == 1) return ST_TRANSACTION_ALREADY_COMMITTED;
        if (t->state == 2) return ST_TRANSACTION_ALREADY_ABORTED;
        t->state = 1;
        tx_id = t->id;
        vc = advance_tm_vclock_locked(t->tm_id, t->has_tm, false, 0);
        staged = std::move(t->staged_files);
    }
    if (tx_apply_staged_commit(t.ptr, staged)) return ST_ACCESS_DENIED;   /* (inferred) */
    tx_notify_enlistments(tx_id, NOTIFY_COMMIT, vc);
    return ST_OK;
}

NTSTATUS nt_rollback_transaction(HANDLE h, BOOLEAN wait)
{
    (void)wait;
    KtmRef<tx_state> t;
    if (NTSTATUS st = ref_tx(h, TX_ROLLBACK, t)) return st;
    KtmGuid tx_id{};
    int64_t vc = 1;
    std::unordered_map<std::string, TxStagedFile> staged;
    {
        auto &reg = ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        if (t->state == 1) return ST_TRANSACTION_ALREADY_COMMITTED;
        if (t->state == 2) return ST_OK;
        t->state = 2;
        tx_id = t->id;
        vc = advance_tm_vclock_locked(t->tm_id, t->has_tm, false, 0);
        staged = std::move(t->staged_files);
    }
    tx_discard_staged(staged);
    tx_notify_enlistments(tx_id, NOTIFY_ROLLBACK, vc);
    return ST_OK;
}

} // namespace tt_ktm

/* ================================================================== TransactionManager (8) */

static WINAPI NTSTATUS tt_NtCreateTransactionManager(HANDLE *tm_handle, DWORD desired_access,
                                                     const OA_ *oa, const UNICODE_STRING *log_file_name,
                                                     ULONG create_opts, ULONG commit_strength)
{
    NTSTATUS st = 0;
    if (!probe_out_handle(tm_handle, &st)) return st;
    std::u16string canon_name;
    ULONG oa_attrs = 0;
    std::vector<BYTE> sd;
    if (NTSTATUS oast = resolve_ktm_oa(oa, false, canon_name, &oa_attrs, &sd, tt_ktm::KIND_TM)) return oast;
    std::u16string lname;
    if (log_file_name) {
        if (!read_us(log_file_name, lname, &st)) return st;
    }
    if (create_opts & ~tt_ktm::TM_OPT_MAX) return ST_INVALID_PARAMETER;
    if ((create_opts & tt_ktm::TM_OPT_VOLATILE) && !lname.empty()) return ST_INVALID_PARAMETER;

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return ST_NO_MEMORY;
    auto *m = new (std::nothrow) tt_ktm::tm_state();
    if (!m) { tt_object_release(o); return ST_NO_MEMORY; }
    m->id = tt_ktm::make_guid();
    m->log_id = tt_ktm::make_guid();
    m->log_name = std::move(lname);
    m->create_opts = create_opts;
    m->commit_strength = commit_strength;
    m->volatile_tm = m->log_name.empty() || ((create_opts & tt_ktm::TM_OPT_VOLATILE) != 0);
    o->u.custom.kind = tt_ktm::KIND_TM;
    o->u.custom.data = m;
    o->u.custom.destroy = tt_ktm::tm_destroy;

    return publish_object_reg(o, tt_ktm::KIND_TM, canon_name, oa_attrs, desired_access, sd, tm_handle, [&]() -> NTSTATUS {
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        if (!m->log_name.empty()) {
            for (auto &kv : reg.tms) {
                tt_object *ex = kv.second;
                if (__atomic_load_n(&ex->handles, __ATOMIC_ACQUIRE) <= 0) continue;
                auto *em = (tt_ktm::tm_state *)ex->u.custom.data;
                if (em && u16_ieq(em->log_name, m->log_name))
                    return ST_TM_RECOVERY_NAME_COLLISION;
            }
        }
        return tt_ktm::reg_insert_status_locked(reg.tms, m->id, o);
    });
}

static WINAPI NTSTATUS tt_NtOpenTransactionManager(HANDLE *tm_handle, DWORD desired_access,
                                                   const OA_ *oa, const UNICODE_STRING *log_file_name,
                                                   const tt_ktm::KtmGuid *tm_identity, ULONG open_opts)
{
    NTSTATUS st = 0;
    if (!probe_out_handle(tm_handle, &st)) return st;
    std::u16string canon_name;
    ULONG oa_attrs = 0;
    if (NTSTATUS oast = resolve_ktm_oa(oa, false, canon_name, &oa_attrs)) return oast;
    std::u16string lname;
    bool has_lname = false;
    if (log_file_name) {
        if (!read_us(log_file_name, lname, &st)) return st;
        has_lname = !lname.empty();
    }
    tt_ktm::KtmGuid want_id{};
    bool has_id = false;
    if (tm_identity) {
        if (!read_guid(tm_identity, want_id, &st)) return st;
        has_id = true;
    }
    if (open_opts & ~tt_ktm::TM_OPT_MAX) return ST_INVALID_PARAMETER;
    if (!has_lname && !has_id && canon_name.empty()) return ST_INVALID_PARAMETER;

    tt_object *found = nullptr;
    if (has_id) {
        bool id_mismatch = false;
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            auto it = reg.tms.find(tt_ktm::guid_key(want_id));
            if (it != reg.tms.end() && tt_object_handle_pin(it->second)) {
                auto *m = (tt_ktm::tm_state *)it->second->u.custom.data;
                if (has_lname && (!m || !u16_ieq(m->log_name, lname)))
                    id_mismatch = true;
                found = it->second;
            }
        }
        if (id_mismatch) { tt_object_handle_unpin(found); return ST_TM_IDENTITY_MISMATCH; }
        if (!found) return ST_TRANSACTIONMANAGER_NOT_FOUND;
    } else if (has_lname) {
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        for (auto &kv : reg.tms) {
            tt_object *o = kv.second;
            if (__atomic_load_n(&o->handles, __ATOMIC_ACQUIRE) <= 0) continue;
            auto *m = (tt_ktm::tm_state *)o->u.custom.data;
            if (m && u16_ieq(m->log_name, lname) && tt_object_handle_pin(o)) {
                found = o;
                break;
            }
        }
        if (!found) return ST_OBJECT_NAME_NOT_FOUND;
    } else {
        NTSTATUS lst = 0;
        found = lookup_named_object(canon_name, tt_ktm::KIND_TM, &lst);
        if (!found) return lst;
    }

    return open_existing(found, desired_access, oa_attrs, tm_handle, true);
}

static WINAPI NTSTATUS tt_NtQueryInformationTransactionManager(HANDLE tm_handle, ULONG info_class,
                                                               void *info, ULONG info_len, ULONG *ret_len)
{
    NTSTATUS st = 0;
    if (!probe_opt_retlen(ret_len, &st)) return st;
    if (info_len > 0 && !wr(info, info_len, sizeof(ULONG), &st)) return st;

    ULONG fixed_need = 0;
    switch (info_class) {
    case 0: fixed_need = sizeof(TRANSACTIONMANAGER_BASIC_INFORMATION_); break;
    case 1: fixed_need = sizeof(TRANSACTIONMANAGER_LOG_INFORMATION_); break;
    case 2: break;
    case 3: break;
    case 4: fixed_need = sizeof(TRANSACTIONMANAGER_RECOVERY_INFORMATION_); break;
    case 5: fixed_need = sizeof(TRANSACTIONMANAGER_OLDEST_INFORMATION_); break;
    default: return ST_INVALID_INFO_CLASS;
    }
    if (fixed_need && info_len < fixed_need) {
        if (!write_opt_retlen(ret_len, fixed_need)) return ST_ACCESS_VIOLATION;
        return ST_BUFFER_TOO_SMALL;
    }

    tt_ktm::KtmRef<tt_ktm::tm_state> m;
    if (NTSTATUS hst = ref_tm(tm_handle, tt_ktm::TM_QUERY_INFORMATION, m)) return hst;

    switch (info_class) {
    case 0: { /* TransactionManagerBasicInformation */
        TRANSACTIONMANAGER_BASIC_INFORMATION_ out{};
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            out.TmIdentity = m->id;
            out.VirtualClock = m->vclock;
        }
        if (!tt_probe_poke_copy(info, &out, sizeof out)) return ST_ACCESS_VIOLATION;
        if (!write_opt_retlen(ret_len, fixed_need)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    case 1: { /* TransactionManagerLogInformation */
        TRANSACTIONMANAGER_LOG_INFORMATION_ out{};
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            out.LogIdentity = m->log_id;
        }
        if (!tt_probe_poke_copy(info, &out, sizeof out)) return ST_ACCESS_VIOLATION;
        if (!write_opt_retlen(ret_len, fixed_need)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    case 2: { /* TransactionManagerLogPathInformation */
        std::u16string path;
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            if (!tt::try_str_reserve(path, m->log_name.size())) return ST_NO_MEMORY;
            path.assign(m->log_name.data(), m->log_name.size());
        }
        ULONG path_bytes = (ULONG)(path.size() * sizeof(WCHAR));
        ULONG need = (ULONG)sizeof(ULONG) + path_bytes;
        if (info_len < need) {
            if (!write_opt_retlen(ret_len, need)) return ST_ACCESS_VIOLATION;
            return ST_BUFFER_TOO_SMALL;
        }
        const bool add_nul = info_len >= need + sizeof(WCHAR);
        const size_t total_wr = add_nul ? (size_t)need + sizeof(WCHAR) : (size_t)need;
        if (!tt_mem_writable(info, total_wr)) return ST_ACCESS_VIOLATION;
        if (!tt_probe_poke_copy(info, &path_bytes, sizeof path_bytes)) return ST_ACCESS_VIOLATION;
        if (path_bytes && !tt_probe_poke_copy((BYTE *)info + sizeof(ULONG), path.data(), path_bytes)) return ST_ACCESS_VIOLATION;
        if (add_nul) {
            WCHAR nul = 0;
            if (!tt_probe_poke_copy((BYTE *)info + need, &nul, sizeof nul)) return ST_ACCESS_VIOLATION;
        }
        if (!write_opt_retlen(ret_len, need)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    case 3: { /* TransactionManagerOnlineProbeInformation */
        if (!write_opt_retlen(ret_len, 0)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    case 4: { /* TransactionManagerRecoveryInformation */
        TRANSACTIONMANAGER_RECOVERY_INFORMATION_ out{};
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            out.LastRecoveredLsn = m->last_recovered_lsn;
        }
        if (!tt_probe_poke_copy(info, &out, sizeof out)) return ST_ACCESS_VIOLATION;
        if (!write_opt_retlen(ret_len, fixed_need)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    case 5: { /* TransactionManagerOldestTransactionInformation */
        TRANSACTIONMANAGER_OLDEST_INFORMATION_ out{};
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            uint64_t best_seq = UINT64_MAX;
            for (auto &kv : reg.txs) {
                tt_object *to = kv.second;
                if (__atomic_load_n(&to->refs, __ATOMIC_ACQUIRE) <= 0) continue;
                auto *t = (tt_ktm::tx_state *)to->u.custom.data;
                if (!t || t->state != 0 || !t->has_tm || !tt_ktm::guid_eq(t->tm_id, m->id)) continue;
                if (t->create_seq < best_seq) {
                    best_seq = t->create_seq;
                    out.OldestTransactionGuid = t->id;
                }
            }
        }
        if (!tt_probe_poke_copy(info, &out, sizeof out)) return ST_ACCESS_VIOLATION;
        if (!write_opt_retlen(ret_len, fixed_need)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    default:
        return ST_INVALID_INFO_CLASS;
    }
}

static WINAPI NTSTATUS tt_NtSetInformationTransactionManager(HANDLE tm_handle, ULONG info_class,
                                                             const void *info, ULONG info_len)
{
    NTSTATUS st = 0;
    if (info_len > 0 && !rd(info, info_len, sizeof(ULONG), &st)) return st;

    TRANSACTIONMANAGER_RECOVERY_INFORMATION_ in{};
    switch (info_class) {
    case 3: /* TransactionManagerOnlineProbeInformation */
        break;
    case 4: /* TransactionManagerRecoveryInformation */
        if (info_len < sizeof(TRANSACTIONMANAGER_RECOVERY_INFORMATION_)) return ST_INFO_LENGTH_MISMATCH;
        if (!tt_probe_peek_copy(&in, info, sizeof in)) return ST_ACCESS_VIOLATION;
        break;
    default:
        return ST_INVALID_INFO_CLASS;
    }

    tt_ktm::KtmRef<tt_ktm::tm_state> m;
    if (NTSTATUS hst = ref_tm(tm_handle, tt_ktm::TM_SET_INFORMATION, m)) return hst;

    if (info_class == 4u) {
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        m->last_recovered_lsn = in.LastRecoveredLsn;
    }
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtRecoverTransactionManager(HANDLE tm_handle)
{
    tt_ktm::KtmRef<tt_ktm::tm_state> m;
    if (NTSTATUS hst = ref_tm(tm_handle, tt_ktm::TM_RECOVER, m)) return hst;
    auto &reg = tt_ktm::ktm_reg();
    tt::SysvScopedLock lk(reg.mu);
    m->recovered = true;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtRenameTransactionManager(const UNICODE_STRING *log_file_name,
                                                     const tt_ktm::KtmGuid *existing_tm_guid)
{
    NTSTATUS st = 0;
    if (!log_file_name || !existing_tm_guid) return ST_INVALID_PARAMETER;
    std::u16string lname;
    if (!read_us(log_file_name, lname, &st)) return st;
    if (lname.empty()) return ST_INVALID_PARAMETER;
    tt_ktm::KtmGuid gid{};
    if (!read_guid(existing_tm_guid, gid, &st)) return st;

    auto &reg = tt_ktm::ktm_reg();
    tt::SysvScopedLock lk(reg.mu);
    auto it = reg.tms.find(tt_ktm::guid_key(gid));
    if (it == reg.tms.end() || __atomic_load_n(&it->second->refs, __ATOMIC_ACQUIRE) <= 0)
        return ST_TRANSACTIONMANAGER_NOT_FOUND;
    auto *target = (tt_ktm::tm_state *)it->second->u.custom.data;
    if (!target) return ST_TRANSACTIONMANAGER_NOT_FOUND;
    for (auto &kv : reg.tms) {
        if (kv.second == it->second) continue;
        if (__atomic_load_n(&kv.second->refs, __ATOMIC_ACQUIRE) <= 0) continue;
        auto *other = (tt_ktm::tm_state *)kv.second->u.custom.data;
        if (other && u16_ieq(other->log_name, lname))
            return ST_TM_RECOVERY_NAME_COLLISION;
    }
    target->log_name = std::move(lname);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtRollforwardTransactionManager(HANDLE tm_handle, const LONGLONG *tm_virtual_clock)
{
    NTSTATUS st = 0;
    int64_t vc = 0;
    bool has_vc = false;
    if (tm_virtual_clock) {
        if (!tt_probe_read_i64(tm_virtual_clock, &vc, &st)) return st;
        has_vc = true;
    }
    tt_ktm::KtmRef<tt_ktm::tm_state> m;
    if (NTSTATUS hst = ref_tm(tm_handle, tt_ktm::TM_RECOVER, m)) return hst;
    auto &reg = tt_ktm::ktm_reg();
    tt::SysvScopedLock lk(reg.mu);
    if (has_vc && vc > m->vclock) m->vclock = vc;
    m->recovered = true;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtEnumerateTransactionObject(HANDLE root_handle, ULONG query_type,
                                                       void *cursor_buf, ULONG cursor_len, ULONG *ret_len)
{
    NTSTATUS st = 0;
    if (!probe_opt_retlen(ret_len, &st)) return st;
    constexpr ULONG MIN_CURSOR = sizeof(KTMOBJECT_CURSOR_HDR_) + sizeof(tt_ktm::KtmGuid); /* 36 bytes */
    if (cursor_len > 0 && !wr(cursor_buf, cursor_len, sizeof(ULONG), &st)) return st;
    if (query_type >= 4u) return ST_INVALID_PARAMETER;
    if (cursor_len < MIN_CURSOR || !cursor_buf) {
        write_opt_retlen(ret_len, MIN_CURSOR);
        return ST_BUFFER_TOO_SMALL;
    }

    tt_ktm::KtmGuid filter_tm{}, filter_rm{}, filter_tx{};
    bool has_tm_filter = false, has_rm_filter = false, has_tx_filter = false;
    if (root_handle) {
        if (query_type == 1u /* KTMOBJECT_TRANSACTION_MANAGER */) {
            /* RootObjectHandle must be NULL when enumerating TMs */
            if (tt_is_pseudo_handle(root_handle)) return ST_OBJECT_TYPE_MISMATCH;
            if (!tt::handle(root_handle, 0)) return ST_INVALID_HANDLE;
            return ST_INVALID_PARAMETER;
        }
        if (query_type == 0u /* KTMOBJECT_TRANSACTION */ || query_type == 2u /* KTMOBJECT_RESOURCE_MANAGER */) {
            tt_ktm::KtmRef<tt_ktm::tm_state> mr;
            if (NTSTATUS hst = ref_tm(root_handle, 0x0001u /* TRANSACTIONMANAGER_QUERY_INFORMATION */, mr)) return hst;
            filter_tm = mr->id;
            has_tm_filter = true;
        } else if (query_type == 3u /* KTMOBJECT_ENLISTMENT */) {
            tt_ktm::KtmRef<tt_ktm::rm_state> rr;
            NTSTATUS hst = ref_rm(root_handle, 0x0001u /* RESOURCEMANAGER_QUERY_INFORMATION */, rr);
            if (hst == ST_OK) {
                filter_rm = rr->id;
                has_rm_filter = true;
            } else if (hst == ST_OBJECT_TYPE_MISMATCH) {
                tt_ktm::KtmRef<tt_ktm::tx_state> tr;
                if (NTSTATUS tst = ref_tx(root_handle, 0x0001u /* TRANSACTION_QUERY_INFORMATION */, tr)) return tst;
                filter_tx = tr->id;
                has_tx_filter = true;
            } else {
                return hst;
            }
        }
    }

    KTMOBJECT_CURSOR_HDR_ hdr{};
    if (!tt_probe_peek_copy(&hdr, cursor_buf, sizeof hdr)) return ST_ACCESS_VIOLATION;
    bool first_query = tt_ktm::guid_is_zero(hdr.LastQuery);

    std::vector<tt_ktm::KtmGuid> matching;
    {
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        if (query_type == 0u) {
            for (auto &kv : reg.txs) {
                tt_object *o = kv.second;
                if (__atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) <= 0) continue;
                auto *t = (tt_ktm::tx_state *)o->u.custom.data;
                if (!t) continue;
                if (has_tm_filter && (!t->has_tm || !tt_ktm::guid_eq(t->tm_id, filter_tm))) continue;
                if (!tt::try_vec_grow(matching, matching.size() + 1u)) return ST_NO_MEMORY;
                matching.push_back(t->id);
            }
        } else if (query_type == 1u) {
            for (auto &kv : reg.tms) {
                tt_object *o = kv.second;
                if (__atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) <= 0) continue;
                auto *m = (tt_ktm::tm_state *)o->u.custom.data;
                if (m) {
                    if (!tt::try_vec_grow(matching, matching.size() + 1u)) return ST_NO_MEMORY;
                    matching.push_back(m->id);
                }
            }
        } else if (query_type == 2u) {
            for (auto &kv : reg.rms) {
                tt_object *o = kv.second;
                if (__atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) <= 0) continue;
                auto *r = (tt_ktm::rm_state *)o->u.custom.data;
                if (!r) continue;
                if (has_tm_filter && !tt_ktm::guid_eq(r->tm_id, filter_tm)) continue;
                if (!tt::try_vec_grow(matching, matching.size() + 1u)) return ST_NO_MEMORY;
                matching.push_back(r->id);
            }
        } else {
            for (auto &kv : reg.enlists) {
                tt_object *o = kv.second;
                if (__atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) <= 0) continue;
                auto *e = (tt_ktm::enlist_state *)o->u.custom.data;
                if (!e) continue;
                if (has_rm_filter && !tt_ktm::guid_eq(e->rm_id, filter_rm)) continue;
                if (has_tx_filter && !tt_ktm::guid_eq(e->tx_id, filter_tx)) continue;
                if (!tt::try_vec_grow(matching, matching.size() + 1u)) return ST_NO_MEMORY;
                matching.push_back(e->id);
            }
        }
    }

    std::sort(matching.begin(), matching.end(), tt_ktm::guid_less);
    size_t start = 0;
    if (!first_query) {
        while (start < matching.size() && !tt_ktm::guid_less(hdr.LastQuery, matching[start]))
            start++;
    }
    ULONG cap = (cursor_len - (ULONG)sizeof(KTMOBJECT_CURSOR_HDR_)) / (ULONG)sizeof(tt_ktm::KtmGuid);
    size_t avail = matching.size() > start ? matching.size() - start : 0;
    ULONG count = (ULONG)(avail < (size_t)cap ? avail : (size_t)cap);
    if (count > 0) hdr.LastQuery = matching[start + count - 1u];
    hdr.ObjectIdCount = count;
    ULONG out_bytes = (ULONG)(sizeof(KTMOBJECT_CURSOR_HDR_) + count * sizeof(tt_ktm::KtmGuid));
    if (!tt_mem_writable(cursor_buf, out_bytes)) return ST_ACCESS_VIOLATION;
    if (!tt_probe_poke_copy(cursor_buf, &hdr, sizeof hdr)) return ST_ACCESS_VIOLATION;
    if (count > 0 && !tt_probe_poke_copy((BYTE *)cursor_buf + sizeof(KTMOBJECT_CURSOR_HDR_),
                                         &matching[start], count * sizeof(tt_ktm::KtmGuid)))
        return ST_ACCESS_VIOLATION;
    if (!write_opt_retlen(ret_len, out_bytes)) return ST_ACCESS_VIOLATION;
    return count > 0 ? ST_OK : ST_NO_MORE_ENTRIES;
}

/* ================================================================== ResourceManager (7) */

static WINAPI NTSTATUS tt_NtCreateResourceManager(HANDLE *rm_handle, DWORD desired_access,
                                                  HANDLE tm_handle, const tt_ktm::KtmGuid *rm_guid,
                                                  const OA_ *oa, ULONG create_opts,
                                                  const UNICODE_STRING *description)
{
    tt_ktm::rm_drain_retired();
    NTSTATUS st = 0;
    if (!probe_out_handle(rm_handle, &st)) return st;
    tt_ktm::KtmGuid id = tt_ktm::make_guid();
    if (rm_guid) {
        if (!read_guid(rm_guid, id, &st)) return st;
    }
    std::u16string canon_name;
    ULONG oa_attrs = 0;
    std::vector<BYTE> sd;
    if (NTSTATUS oast = resolve_ktm_oa(oa, false, canon_name, &oa_attrs, &sd, tt_ktm::KIND_RM)) return oast;
    std::u16string dstr;
    if (description) {
        if (!read_us(description, dstr, &st)) return st;
    }
    if (create_opts & ~tt_ktm::RM_OPT_MAX) return ST_INVALID_PARAMETER;

    tt_ktm::KtmRef<tt_ktm::tm_state> m;
    if (NTSTATUS tst = ref_tm(tm_handle, tt_ktm::TM_CREATE_RM, m)) return tst;

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return ST_NO_MEMORY;
    constexpr size_t rm_probe = sizeof(tt_ktm::rm_state) +
        (sizeof(tt_ktm::KtmNotification) > 512u ? sizeof(tt_ktm::KtmNotification) : 512u) +
        (sizeof(tt_ktm::KtmAsyncWaiter) > 512u ? sizeof(tt_ktm::KtmAsyncWaiter) : 512u) +
        64u * sizeof(void *);
    auto *r = tt::try_alloc_probe(rm_probe) ? new (std::nothrow) tt_ktm::rm_state() : nullptr;
    if (!r) { tt_object_release(o); return ST_NO_MEMORY; }
    r->id = id;
    r->tm_id = m->id;
    r->create_opts = create_opts;
    r->desc = std::move(dstr);
    o->u.custom.kind = tt_ktm::KIND_RM;
    o->u.custom.data = r;
    o->u.custom.destroy = tt_ktm::rm_destroy;
    o->u.custom.last_close = tt_ktm::rm_last_close;

    return publish_object_reg(o, tt_ktm::KIND_RM, canon_name, oa_attrs, desired_access, sd, rm_handle, [&]() -> NTSTATUS {
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        return tt_ktm::reg_insert_status_locked(reg.rms, id, o);
    });
}

static WINAPI NTSTATUS tt_NtOpenResourceManager(HANDLE *rm_handle, DWORD desired_access,
                                                HANDLE tm_handle, const tt_ktm::KtmGuid *rm_guid,
                                                const OA_ *oa)
{
    NTSTATUS st = 0;
    if (!probe_out_handle(rm_handle, &st)) return st;
    tt_ktm::KtmGuid want_id{};
    bool has_id = false;
    if (rm_guid) {
        if (!read_guid(rm_guid, want_id, &st)) return st;
        has_id = true;
    }
    std::u16string canon_name;
    ULONG oa_attrs = 0;
    if (NTSTATUS oast = resolve_ktm_oa(oa, false, canon_name, &oa_attrs)) return oast;
    if (!has_id && canon_name.empty()) return ST_INVALID_PARAMETER;

    tt_ktm::KtmRef<tt_ktm::tm_state> m;
    if (NTSTATUS tst = ref_tm(tm_handle, 0, m)) return tst;

    tt_object *found = nullptr;
    if (has_id) {
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        auto it = reg.rms.find(tt_ktm::guid_key(want_id));
        if (it != reg.rms.end() && __atomic_load_n(&it->second->handles, __ATOMIC_ACQUIRE) > 0) {
            auto *r = (tt_ktm::rm_state *)it->second->u.custom.data;
            if (r && tt_ktm::guid_eq(r->tm_id, m->id) && tt_object_handle_pin(it->second))
                found = it->second;
        }
        if (!found) return ST_OBJECT_NAME_NOT_FOUND;
    } else {
        NTSTATUS lst = 0;
        found = lookup_named_object(canon_name, tt_ktm::KIND_RM, &lst);
        if (!found) return lst;
        auto *r = (tt_ktm::rm_state *)found->u.custom.data;
        if (!r || !tt_ktm::guid_eq(r->tm_id, m->id)) {
            tt_object_handle_unpin(found);
            return ST_OBJECT_NAME_NOT_FOUND;
        }
    }

    return open_existing(found, desired_access, oa_attrs, rm_handle, true);
}

static WINAPI NTSTATUS tt_NtQueryInformationResourceManager(HANDLE rm_handle, ULONG info_class,
                                                            void *info, ULONG info_len, ULONG *ret_len)
{
    NTSTATUS st = 0;
    if (!probe_opt_retlen(ret_len, &st)) return st;
    if (info_len > 0 && !wr(info, info_len, sizeof(ULONG), &st)) return st;
    if (info_class != 0u /* ResourceManagerBasicInformation */)
        return ST_INVALID_INFO_CLASS;

    tt_ktm::KtmRef<tt_ktm::rm_state> r;
    if (NTSTATUS hst = ref_rm(rm_handle, tt_ktm::RM_QUERY_INFORMATION, r)) return hst;

    tt_ktm::KtmGuid gid{};
    std::u16string desc;
    {
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        gid = r->id;
        if (!tt::try_str_reserve(desc, r->desc.size())) return ST_NO_MEMORY;
        desc.assign(r->desc.data(), r->desc.size());
    }
    ULONG desc_bytes = (ULONG)(desc.size() * sizeof(WCHAR));
    ULONG need = (ULONG)sizeof(RESOURCEMANAGER_BASIC_HEADER_) + desc_bytes;
    if (info_len < need) {
        if (!write_opt_retlen(ret_len, need)) return ST_ACCESS_VIOLATION;
        return ST_BUFFER_TOO_SMALL;
    }

    const bool add_nul = info_len >= need + sizeof(WCHAR);
    const size_t total_wr = add_nul ? (size_t)need + sizeof(WCHAR) : (size_t)need;
    if (!tt_mem_writable(info, total_wr)) return ST_ACCESS_VIOLATION;
    RESOURCEMANAGER_BASIC_HEADER_ hdr{ gid, desc_bytes };
    if (!tt_probe_poke_copy(info, &hdr, sizeof hdr)) return ST_ACCESS_VIOLATION;
    if (desc_bytes && !tt_probe_poke_copy((BYTE *)info + sizeof hdr, desc.data(), desc_bytes)) return ST_ACCESS_VIOLATION;
    if (add_nul) {
        WCHAR nul = 0;
        if (!tt_probe_poke_copy((BYTE *)info + need, &nul, sizeof nul)) return ST_ACCESS_VIOLATION;
    }
    if (!write_opt_retlen(ret_len, need)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtSetInformationResourceManager(HANDLE rm_handle, ULONG info_class,
                                                          const void *info, ULONG info_len)
{
    NTSTATUS st = 0;
    if (info_len > 0 && !rd(info, info_len, sizeof(ULONG), &st)) return st;
    if (info_class != 1u /* ResourceManagerCompletionInformation */)
        return ST_INVALID_INFO_CLASS;
    if (info_len != sizeof(RESOURCEMANAGER_COMPLETION_INFORMATION_))
        return ST_INFO_LENGTH_MISMATCH;

    RESOURCEMANAGER_COMPLETION_INFORMATION_ in{};
    if (!tt_probe_peek_copy(&in, info, sizeof in)) return ST_ACCESS_VIOLATION;

    tt_ktm::KtmRef<tt_ktm::rm_state> r;
    if (NTSTATUS hst = ref_rm(rm_handle, tt_ktm::RM_SET_INFORMATION, r)) return hst;

    tt::Ref iocp_ref;
    DWORD iocp_rights = 0;
    if (NTSTATUS ist = tt_nt_ref_rights(in.IoCompletionPortHandle, TT_OBJ_IOCP, iocp_ref, &iocp_rights))
        return ist;
    if (!tt_rights_any(iocp_rights, 0x0002u /* IO_COMPLETION_MODIFY_STATE */))
        return ST_ACCESS_DENIED;

    pthread_mutex_lock(&r->nq_mu);
    tt::Ref old_iocp = std::move(r->iocp_obj);
    r->iocp = in.IoCompletionPortHandle;
    r->iocp_obj = std::move(iocp_ref);
    r->iocp_key = in.CompletionKey;
    pthread_mutex_unlock(&r->nq_mu);
    (void)old_iocp;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtRecoverResourceManager(HANDLE rm_handle)
{
    tt_ktm::KtmRef<tt_ktm::rm_state> r;
    if (NTSTATUS hst = ref_rm(rm_handle, tt_ktm::RM_RECOVER, r)) return hst;
    auto &reg = tt_ktm::ktm_reg();
    tt::SysvScopedLock lk(reg.mu);
    r->recovered = true;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtGetNotificationResourceManager(HANDLE rm_handle, void *notif_buf,
                                                           ULONG notif_len, const LONGLONG *timeout,
                                                           ULONG *ret_len, ULONG asynchronous,
                                                           ULONG_PTR async_ctx)
{
    tt_ktm::rm_drain_retired();
    NTSTATUS st = 0;
    if (!probe_opt_retlen(ret_len, &st)) return st;
    int64_t tv = 0;
    bool has_timeout = false;
    if (timeout) {
        if (!tt_probe_read_i64(timeout, &tv, &st)) return st;
        has_timeout = true;
    }
    if (notif_len > 0 && !wr(notif_buf, notif_len, sizeof(ULONG), &st)) return st;

    tt_ktm::KtmRef<tt_ktm::rm_state> r;
    if (NTSTATUS hst = ref_rm(rm_handle, tt_ktm::RM_GET_NOTIFICATION, r)) return hst;

    if (notif_len < sizeof(tt_ktm::TRANSACTION_NOTIFICATION_) || !notif_buf) {
        write_opt_retlen(ret_len, (ULONG)sizeof(tt_ktm::TRANSACTION_NOTIFICATION_));
        return ST_BUFFER_TOO_SMALL;
    }

    tt_ktm::RmRefGuard rm_guard(r);
    tt::SysvScopedLock lk(r->nq_mu);
    if (asynchronous && !r->iocp_obj) return ST_INVALID_PARAMETER;

    auto try_pop_locked = [&](tt_ktm::KtmNotification &kn_out, NTSTATUS &pop_st, ULONG &out_len) -> bool {
        if (r->nq.empty()) return false;
        const auto &front = r->nq.front();
        ULONG need = (ULONG)(sizeof(tt_ktm::TRANSACTION_NOTIFICATION_) + front.args.size());
        if (notif_len < need) {
            out_len = need;
            pop_st = ST_BUFFER_TOO_SMALL;
            /* Wake another waiter that may have a larger buffer (nq_cv is shared with completing.wait) */
            pthread_cond_broadcast(&r->nq_cv);
            return true;
        }
        kn_out = std::move(r->nq.front());
        r->nq.pop_front();
        out_len = need;
        pop_st = ST_OK;
        return true;
    };

    auto write_popped_unlocked = [&](const tt_ktm::KtmNotification &kn, ULONG out_len) -> NTSTATUS {
        tt_ktm::TRANSACTION_NOTIFICATION_ hdr{};
        hdr.TransactionKey = kn.tx_key;
        hdr.TransactionNotification = kn.notif_type;
        hdr.TmVirtualClock = kn.vclock;
        hdr.ArgumentLength = (ULONG)kn.args.size();
        if (!tt_poke_copy(notif_buf, &hdr, sizeof hdr) ||
            (!kn.args.empty() && !tt_poke_copy((BYTE *)notif_buf + sizeof hdr, kn.args.data(), kn.args.size())))
            return ST_ACCESS_VIOLATION;
        if (ret_len) tt_poke_copy(ret_len, &out_len, sizeof out_len);
        return ST_OK;
    };

    tt_ktm::KtmNotification kn{};
    NTSTATUS pop_st = ST_OK;
    ULONG out_len = 0;
    if (try_pop_locked(kn, pop_st, out_len)) {
        lk.unlock();
        if (pop_st == ST_OK) return write_popped_unlocked(kn, out_len);
        if (ret_len) tt_poke_copy(ret_len, &out_len, sizeof out_len);
        return pop_st;
    }

    if (r->closed) {
        lk.unlock();
        write_opt_retlen(ret_len, 0);
        return ST_HANDLES_CLOSED;
    }

    if (asynchronous) {
        if (has_timeout && tv == 0) {
            lk.unlock();
            write_opt_retlen(ret_len, 0);
            return ST_TIMEOUT;
        }
        if (!tt::try_deque_push_ok(r->async_waiters)) {
            lk.unlock();
            write_opt_retlen(ret_len, 0);
            return ST_NO_MEMORY;
        }
        __atomic_fetch_add(&tt_ktm::g_ktm_async_active, 1u, __ATOMIC_SEQ_CST);
        r->async_waiters.push_back({ notif_buf, notif_len, ret_len, async_ctx, tt_issuer() });
        return ST_PENDING;
    }

    if (has_timeout && tv == 0) {
        lk.unlock();
        write_opt_retlen(ret_len, 0);
        return ST_TIMEOUT;
    }

    if (has_timeout) {
        uint64_t rem_100ns = (tv < 0) ? (0ull - (uint64_t)tv) : tt_kuser_until_100ns((uint64_t)tv);
        if (rem_100ns == 0) {
            lk.unlock();
            if (tv > 0) tt_kuser_reach(tv);
            write_opt_retlen(ret_len, 0);
            return ST_TIMEOUT;
        }
        /* Clamp single sleep step only to the genuine time_t / kernel ktime_t ceiling and re-arm if longer. */
        constexpr int64_t kKernelMaxSec = INT64_MAX / 1000000000LL;
        constexpr int64_t kTimeTMax = (int64_t)std::numeric_limits<time_t>::max();
        constexpr int64_t kMaxAbsSec = (kTimeTMax < kKernelMaxSec ? kTimeTMax : kKernelMaxSec) - 1;
        auto arm_deadline = [](uint64_t r100, struct timespec &ts_out, uint64_t &step_s_out,
                               uint64_t &step_ns_out, bool &clamped_out) {
            struct timespec now{};
            clock_gettime(CLOCK_MONOTONIC, &now);
            int64_t max_add = ((int64_t)now.tv_sec < kMaxAbsSec) ? (kMaxAbsSec - (int64_t)now.tv_sec) : 0;
            uint64_t rem_s = r100 / 10000000ull;
            uint64_t rem_ns = (r100 % 10000000ull) * 100ull;
            if (rem_s > (uint64_t)max_add) {
                step_s_out = (uint64_t)max_add;
                step_ns_out = 0;
                clamped_out = true;
            } else {
                step_s_out = rem_s;
                step_ns_out = rem_ns;
                clamped_out = false;
            }
            ts_out = now;
            ts_out.tv_sec += (time_t)step_s_out;
            ts_out.tv_nsec += (long)step_ns_out;
            if (ts_out.tv_nsec >= 1000000000L) { ts_out.tv_sec++; ts_out.tv_nsec -= 1000000000L; }
        };
        struct timespec ts{};
        uint64_t step_s = 0, step_ns = 0;
        bool clamped = false;
        arm_deadline(rem_100ns, ts, step_s, step_ns, clamped);
        while (r->nq.empty() && !r->closed && !tt_process_only_exiter()) {
            constexpr int64_t kMaxSec = (INT64_MAX - 999999999LL) / 1000000000LL;
            int64_t dl = (int64_t)ts.tv_sec >= kMaxSec ? INT64_MAX
                       : (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
            bool ok = tt_cond_wait_look(&r->nq_cv, &r->nq_mu, dl);
            if (!r->nq.empty() || r->closed || tt_process_only_exiter()) break;
            if (!ok) {
                if (clamped) {
                    if (tv < 0) {
                        uint64_t done_100ns = step_s * 10000000ull + step_ns / 100ull;
                        rem_100ns = (rem_100ns > done_100ns) ? (rem_100ns - done_100ns) : 0ull;
                    } else {
                        rem_100ns = tt_kuser_until_100ns((uint64_t)tv);
                    }
                    if (rem_100ns > 0) {
                        arm_deadline(rem_100ns, ts, step_s, step_ns, clamped);
                        continue;
                    }
                }
                lk.unlock();
                if (tv > 0) tt_kuser_reach(tv);
                ULONG z = 0;
                if (ret_len) tt_poke_copy(ret_len, &z, sizeof z);
                return ST_TIMEOUT;
            }
        }
    } else {
        while (r->nq.empty() && !r->closed && !tt_process_only_exiter())
            tt_cond_wait_look(&r->nq_cv, &r->nq_mu);
    }

    bool got = try_pop_locked(kn, pop_st, out_len);
    bool was_closed = r->closed || tt_process_only_exiter();
    lk.unlock();
    if (!got) {
        ULONG z = 0;
        if (ret_len) tt_poke_copy(ret_len, &z, sizeof z);
        return was_closed ? ST_HANDLES_CLOSED : ST_TIMEOUT;
    }
    if (pop_st == ST_OK) return write_popped_unlocked(kn, out_len);
    if (ret_len) tt_poke_copy(ret_len, &out_len, sizeof out_len);
    return pop_st;
}

static WINAPI NTSTATUS tt_NtRegisterProtocolAddressInformation(HANDLE rm_handle, const tt_ktm::KtmGuid *protocol_id,
                                                               ULONG info_size, const void *info,
                                                               ULONG create_opts)
{
    NTSTATUS st = 0;
    if (!protocol_id) return ST_INVALID_PARAMETER;
    tt_ktm::KtmGuid pid{};
    if (!read_guid(protocol_id, pid, &st)) return st;
    if (info_size > 0 && !rd(info, info_size, 1, &st)) return st;
    if (create_opts & ~tt_ktm::CRM_OPT_MAX) return ST_INVALID_PARAMETER;

    tt_ktm::KtmRef<tt_ktm::rm_state> r;
    if (NTSTATUS hst = ref_rm(rm_handle, tt_ktm::RM_REGISTER_PROTOCOL, r)) return hst;

    tt::TryBuf blob;
    if (info_size > 0) {
        BYTE chunk[2048];
        for (size_t off = 0; off < info_size; ) {
            size_t n = info_size - off;
            if (n > sizeof chunk) n = sizeof chunk;
            if (!tt_peek_copy(chunk, (const BYTE *)info + off, n)) return ST_ACCESS_VIOLATION;
            if (!blob.append(chunk, n)) return ST_NO_MEMORY;
            off += n;
        }
    }
    tt::TryBuf old_blob;
    {
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        auto &pmap = rm_protos();
        auto pit = pmap.find(r.operator->());
        if (pit != pmap.end()) {
            for (auto &e : pit->second) {
                if (tt_ktm::guid_eq(e.id, pid)) {
                    old_blob = std::move(e.info);
                    e.info = std::move(blob);
                    e.opts = create_opts;
                    return ST_OK;
                }
            }
            if (!tt::try_vec_grow(pit->second, pit->second.size() + 1u))
                return ST_NO_MEMORY;
            pit->second.push_back({ pid, std::move(blob), create_opts });
        } else {
            std::vector<KtmProtoBlob> fresh;
            if (!tt::try_vec_grow(fresh, 1u) || !tt::try_hash_insert_probe(pmap))
                return ST_NO_MEMORY;
            fresh.push_back({ pid, std::move(blob), create_opts });
            pmap.emplace(r.operator->(), std::move(fresh));
        }
    }
    return ST_OK;
}

/* ================================================================== Transaction (7) */

static WINAPI NTSTATUS tt_NtOpenTransaction(HANDLE *tx_handle, DWORD desired_access,
                                            const OA_ *oa, const tt_ktm::KtmGuid *uow,
                                            HANDLE tm_handle)
{
    NTSTATUS st = 0;
    if (!probe_out_handle(tx_handle, &st)) return st;
    std::u16string canon_name;
    ULONG oa_attrs = 0;
    if (NTSTATUS oast = resolve_ktm_oa(oa, false, canon_name, &oa_attrs)) return oast;
    tt_ktm::KtmGuid want_uow{};
    bool has_uow = false;
    if (uow) {
        if (!read_guid(uow, want_uow, &st)) return st;
        has_uow = true;
    }
    if (!has_uow && canon_name.empty()) return ST_INVALID_PARAMETER;

    tt_ktm::KtmRef<tt_ktm::tm_state> tm_ref;
    if (tm_handle) {
        if (NTSTATUS tst = ref_tm(tm_handle, 0, tm_ref)) return tst;
    }

    tt_object *found = nullptr;
    if (has_uow) {
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        auto it = reg.txs.find(tt_ktm::guid_key(want_uow));
        if (it != reg.txs.end() && __atomic_load_n(&it->second->handles, __ATOMIC_ACQUIRE) > 0) {
            auto *t = (tt_ktm::tx_state *)it->second->u.custom.data;
            if (t && (!tm_ref || !t->has_tm || tt_ktm::guid_eq(t->tm_id, tm_ref->id)) &&
                tt_object_handle_pin(it->second))
                found = it->second;
        }
        if (!found) return ST_TRANSACTION_NOT_FOUND;
    } else {
        NTSTATUS lst = 0;
        found = lookup_named_object(canon_name, tt_ktm::KIND_TX, &lst);
        if (!found) return lst;
        if (tm_ref) {
            bool mismatch = false;
            {
                auto &reg = tt_ktm::ktm_reg();
                tt::SysvScopedLock lk(reg.mu);
                auto *t = (tt_ktm::tx_state *)found->u.custom.data;
                mismatch = !t || (t->has_tm && !tt_ktm::guid_eq(t->tm_id, tm_ref->id));
            }
            if (mismatch) {
                tt_object_handle_unpin(found);
                return ST_TRANSACTION_NOT_FOUND;
            }
        }
    }

    return open_existing(found, desired_access, oa_attrs, tx_handle, true);
}

static WINAPI NTSTATUS tt_NtQueryInformationTransaction(HANDLE tx_handle, ULONG info_class,
                                                        void *info, ULONG info_len, ULONG *ret_len)
{
    NTSTATUS st = 0;
    if (!probe_opt_retlen(ret_len, &st)) return st;
    if (info_len > 0 && !wr(info, info_len, sizeof(ULONG), &st)) return st;

    ULONG fixed_need = 0;
    switch (info_class) {
    case 0: fixed_need = sizeof(TRANSACTION_BASIC_INFORMATION_); break;
    case 1: break;
    case 2: break;
    case 3: fixed_need = sizeof(TRANSACTION_ENLISTMENT_PAIR_); break;
    default: return ST_INVALID_INFO_CLASS;
    }
    if (fixed_need && info_len < fixed_need) {
        if (!write_opt_retlen(ret_len, fixed_need)) return ST_ACCESS_VIOLATION;
        return ST_BUFFER_TOO_SMALL;
    }

    tt_ktm::KtmRef<tt_ktm::tx_state> t;
    if (NTSTATUS hst = ref_tx(tx_handle, tt_ktm::TX_QUERY_INFORMATION, t)) return hst;

    switch (info_class) {
    case 0: { /* TransactionBasicInformation */
        TRANSACTION_BASIC_INFORMATION_ out{};
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            out.TransactionId = t->id;
            out.State = (t->state == 1) ? 3u /* CommittedNotify */ : 1u /* Normal */;
            out.Outcome = (t->state == 1) ? 2u /* Committed */ : (t->state == 2) ? 3u /* Aborted */ : 1u /* Undetermined */;
        }
        if (!tt_probe_poke_copy(info, &out, sizeof out)) return ST_ACCESS_VIOLATION;
        if (!write_opt_retlen(ret_len, fixed_need)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    case 1: { /* TransactionPropertiesInformation */
        TRANSACTION_PROPERTIES_HEADER_ hdr{};
        std::u16string desc;
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            hdr.IsolationLevel = t->iso;
            hdr.IsolationFlags = t->isof;
            hdr.Timeout = t->timeout_100ns;
            hdr.Outcome = (t->state == 1) ? 2u : (t->state == 2) ? 3u : 1u;
            if (!tt::try_str_reserve(desc, t->desc.size())) return ST_NO_MEMORY;
            desc.assign(t->desc.data(), t->desc.size());
        }
        ULONG desc_bytes = (ULONG)(desc.size() * sizeof(WCHAR));
        hdr.DescriptionLength = desc_bytes;
        ULONG need = (ULONG)sizeof(TRANSACTION_PROPERTIES_HEADER_) + desc_bytes;
        if (info_len < need) {
            if (!write_opt_retlen(ret_len, need)) return ST_ACCESS_VIOLATION;
            return ST_BUFFER_TOO_SMALL;
        }
        const bool add_nul = info_len >= need + sizeof(WCHAR);
        const size_t total_wr = add_nul ? (size_t)need + sizeof(WCHAR) : (size_t)need;
        if (!tt_mem_writable(info, total_wr)) return ST_ACCESS_VIOLATION;
        if (!tt_probe_poke_copy(info, &hdr, sizeof hdr)) return ST_ACCESS_VIOLATION;
        if (desc_bytes && !tt_probe_poke_copy((BYTE *)info + sizeof hdr, desc.data(), desc_bytes)) return ST_ACCESS_VIOLATION;
        if (add_nul) {
            WCHAR nul = 0;
            if (!tt_probe_poke_copy((BYTE *)info + need, &nul, sizeof nul)) return ST_ACCESS_VIOLATION;
        }
        if (!write_opt_retlen(ret_len, need)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    case 2: { /* TransactionEnlistmentInformation */
        std::vector<TRANSACTION_ENLISTMENT_PAIR_> pairs;
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            for (auto &kv : reg.enlists) {
                tt_object *eo = kv.second;
                if (__atomic_load_n(&eo->refs, __ATOMIC_ACQUIRE) <= 0) continue;
                auto *e = (tt_ktm::enlist_state *)eo->u.custom.data;
                if (!e || !tt_ktm::guid_eq(e->tx_id, t->id)) continue;
                if (!tt::try_vec_grow(pairs, pairs.size() + 1u)) return ST_NO_MEMORY;
                pairs.push_back({ e->id, e->rm_id });
            }
        }
        size_t need_sz = sizeof(ULONG) + pairs.size() * sizeof(TRANSACTION_ENLISTMENT_PAIR_);
        if (need_sz > 0xFFFFFFFFu) return ST_NO_MEMORY;
        ULONG need = (ULONG)need_sz;
        if (info_len < need) {
            if (!write_opt_retlen(ret_len, need)) return ST_ACCESS_VIOLATION;
            return ST_BUFFER_TOO_SMALL;
        }
        ULONG count = (ULONG)pairs.size();
        if (!tt_mem_writable(info, need)) return ST_ACCESS_VIOLATION;
        if (!tt_probe_poke_copy(info, &count, sizeof count)) return ST_ACCESS_VIOLATION;
        if (count && !tt_probe_poke_copy((BYTE *)info + sizeof(ULONG), pairs.data(), count * sizeof(TRANSACTION_ENLISTMENT_PAIR_)))
            return ST_ACCESS_VIOLATION;
        if (!write_opt_retlen(ret_len, need)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    case 3: { /* TransactionSuperiorEnlistmentInformation */
        TRANSACTION_ENLISTMENT_PAIR_ sup{};
        bool found = false;
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            for (auto &kv : reg.enlists) {
                tt_object *eo = kv.second;
                if (__atomic_load_n(&eo->refs, __ATOMIC_ACQUIRE) <= 0) continue;
                auto *e = (tt_ktm::enlist_state *)eo->u.custom.data;
                if (!e || !tt_ktm::guid_eq(e->tx_id, t->id)) continue;
                if (e->create_opts & tt_ktm::EN_OPT_SUPERIOR) {
                    sup.EnlistmentId = e->id;
                    sup.ResourceManagerId = e->rm_id;
                    found = true;
                    break;
                }
            }
        }
        if (!found) {
            if (!write_opt_retlen(ret_len, fixed_need)) return ST_ACCESS_VIOLATION;
            return ST_ENLISTMENT_NOT_FOUND;
        }
        if (!tt_probe_poke_copy(info, &sup, sizeof sup)) return ST_ACCESS_VIOLATION;
        if (!write_opt_retlen(ret_len, fixed_need)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    default:
        return ST_INVALID_INFO_CLASS;
    }
}

static WINAPI NTSTATUS tt_NtSetInformationTransaction(HANDLE tx_handle, ULONG info_class,
                                                      const void *info, ULONG info_len)
{
    NTSTATUS st = 0;
    if (info_len > 0 && !rd(info, info_len, sizeof(ULONG), &st)) return st;

    TRANSACTION_PROPERTIES_HEADER_ hdr{};
    std::u16string dstr;
    HANDLE tm_h = nullptr;
    switch (info_class) {
    case 1: /* TransactionPropertiesInformation */
        if (info_len < sizeof(TRANSACTION_PROPERTIES_HEADER_)) return ST_INFO_LENGTH_MISMATCH;
        if (!tt_probe_peek_copy(&hdr, info, sizeof hdr)) return ST_ACCESS_VIOLATION;
        if ((hdr.DescriptionLength & 1u) != 0 || hdr.DescriptionLength > 0xFFFEu) return ST_INVALID_PARAMETER;
        if (hdr.DescriptionLength > info_len - sizeof(TRANSACTION_PROPERTIES_HEADER_)) return ST_INVALID_PARAMETER;
        if (hdr.DescriptionLength > 0) {
            if (!tt::try_str_reset_resize(dstr, hdr.DescriptionLength / 2)) return ST_NO_MEMORY;
            if (!tt_probe_peek_copy(&dstr[0], (const BYTE *)info + sizeof(TRANSACTION_PROPERTIES_HEADER_), hdr.DescriptionLength))
                return ST_ACCESS_VIOLATION;
        }
        break;
    case 4: /* TransactionBindInformation */
        if (info_len != sizeof(HANDLE)) return ST_INFO_LENGTH_MISMATCH;
        if (!tt_probe_peek_copy(&tm_h, info, sizeof tm_h)) return ST_ACCESS_VIOLATION;
        break;
    default:
        return ST_INVALID_INFO_CLASS;
    }

    tt_ktm::KtmRef<tt_ktm::tx_state> t;
    if (NTSTATUS hst = ref_tx(tx_handle, tt_ktm::TX_SET_INFORMATION, t)) return hst;

    switch (info_class) {
    case 1: {
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        if (t->state != 0) return ST_TRANSACTION_NOT_ACTIVE;
        t->iso = hdr.IsolationLevel;
        t->isof = hdr.IsolationFlags;
        t->timeout_100ns = hdr.Timeout;
        if (hdr.Timeout < 0) {
            uint64_t abs100 = (uint64_t)(-(hdr.Timeout + 1)) + 1u;
            uint64_t ms = abs100 / 10000u;
            t->timeout = ms > 0xFFFFFFFFu ? 0xFFFFFFFFu : (DWORD)ms;
        } else {
            uint64_t ms = (uint64_t)hdr.Timeout / 10000u;
            t->timeout = ms > 0xFFFFFFFFu ? 0xFFFFFFFFu : (DWORD)ms;
        }
        t->desc = std::move(dstr);
        return ST_OK;
    }
    case 4: {
        tt_ktm::KtmRef<tt_ktm::tm_state> m;
        if (NTSTATUS mst = ref_tm(tm_h, tt_ktm::TM_BIND_TRANSACTION, m)) return mst;
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        if (!m->recovered) return ST_INVALID_PARAMETER;
        if (t->state != 0) return ST_TRANSACTION_NOT_ACTIVE;
        t->tm_id = m->id;
        t->has_tm = true;
        return ST_OK;
    }
    default:
        return ST_INVALID_INFO_CLASS;
    }
}

static WINAPI NTSTATUS tt_NtFreezeTransactions(const LONGLONG *freeze_timeout, const LONGLONG *thaw_timeout)
{
    NTSTATUS st = 0;
    int64_t ft = 0, tt = 0;
    if (freeze_timeout && !tt_probe_read_i64(freeze_timeout, &ft, &st)) return st;
    if (thaw_timeout && !tt_probe_read_i64(thaw_timeout, &tt, &st)) return st;
    auto &reg = tt_ktm::ktm_reg();
    tt::ScopedLock lk(reg.mu);
    if (reg.frozen) return ST_TRANSACTION_FREEZE_IN_PROGRESS;
    reg.frozen = true;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtThawTransactions(void)
{
    auto &reg = tt_ktm::ktm_reg();
    tt::ScopedLock lk(reg.mu);
    if (!reg.frozen) return ST_TRANSACTIONS_NOT_FROZEN;
    reg.frozen = false;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtPropagationComplete(HANDLE rm_handle, ULONG request_cookie,
                                                ULONG buf_len, const void *buf)
{
    NTSTATUS st = 0;
    if (buf_len > 0 && !rd(buf, buf_len, 1, &st)) return st;

    tt_ktm::KtmRef<tt_ktm::rm_state> r;
    if (NTSTATUS hst = ref_rm(rm_handle, tt_ktm::RM_COMPLETE_PROPAGATION, r)) return hst;
    auto &reg = tt_ktm::ktm_reg();
    tt::SysvScopedLock lk(reg.mu);
    r->last_prop_cookie = request_cookie;
    r->last_prop_status = ST_OK;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtPropagationFailed(HANDLE rm_handle, ULONG request_cookie, NTSTATUS prop_status)
{
    tt_ktm::KtmRef<tt_ktm::rm_state> r;
    if (NTSTATUS hst = ref_rm(rm_handle, tt_ktm::RM_COMPLETE_PROPAGATION, r)) return hst;
    auto &reg = tt_ktm::ktm_reg();
    tt::SysvScopedLock lk(reg.mu);
    r->last_prop_cookie = request_cookie;
    r->last_prop_status = prop_status;
    return ST_OK;
}

/* ================================================================== Enlistment (15) */

static WINAPI NTSTATUS tt_NtCreateEnlistment(HANDLE *en_handle, DWORD desired_access,
                                             HANDLE rm_handle, HANDLE tx_handle,
                                             const OA_ *oa, ULONG create_opts,
                                             ULONG notif_mask, void *enlist_key)
{
    NTSTATUS st = 0;
    if (!probe_out_handle(en_handle, &st)) return st;
    std::u16string canon_name;
    ULONG oa_attrs = 0;
    std::vector<BYTE> sd;
    if (NTSTATUS oast = resolve_ktm_oa(oa, false, canon_name, &oa_attrs, &sd, tt_ktm::KIND_EN)) return oast;
    if (create_opts & ~tt_ktm::EN_OPT_MAX) return ST_INVALID_PARAMETER;
    if (!notif_mask || (notif_mask & ~tt_ktm::NOTIFY_VALID_MASK)) return ST_INVALID_PARAMETER;

    tt_ktm::KtmRef<tt_ktm::rm_state> r;
    if (NTSTATUS rst = ref_rm(rm_handle, tt_ktm::RM_ENLIST, r)) return rst;
    tt_ktm::KtmRef<tt_ktm::tx_state> t;
    if (NTSTATUS tst = ref_tx(tx_handle, tt_ktm::TX_ENLIST, t)) return tst;

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return ST_NO_MEMORY;
    auto *e = new (std::nothrow) tt_ktm::enlist_state();
    if (!e) { tt_object_release(o); return ST_NO_MEMORY; }
    e->id = tt_ktm::make_guid();
    e->tm_id = r->tm_id;
    e->rm_id = r->id;
    e->tx_id = t->id;
    e->mask = notif_mask;
    e->create_opts = create_opts;
    e->key = enlist_key;
    o->u.custom.kind = tt_ktm::KIND_EN;
    o->u.custom.data = e;
    o->u.custom.destroy = tt_ktm::enlist_destroy;

    return publish_object_reg(o, tt_ktm::KIND_EN, canon_name, oa_attrs, desired_access, sd, en_handle, [&]() -> NTSTATUS {
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        if (t->state != 0) return ST_TRANSACTION_NOT_ACTIVE;
        if (create_opts & tt_ktm::EN_OPT_SUPERIOR) {
            for (auto &kv : reg.enlists) {
                tt_object *eo = kv.second;
                if (__atomic_load_n(&eo->handles, __ATOMIC_ACQUIRE) <= 0) continue;
                auto *ex = (tt_ktm::enlist_state *)eo->u.custom.data;
                if (ex && tt_ktm::guid_eq(ex->tx_id, t->id) && (ex->create_opts & tt_ktm::EN_OPT_SUPERIOR))
                    return ST_TRANSACTION_SUPERIOR_EXISTS;
            }
        }
        return tt_ktm::reg_insert_status_locked(reg.enlists, e->id, o);
    });
}

static WINAPI NTSTATUS tt_NtOpenEnlistment(HANDLE *en_handle, DWORD desired_access,
                                           HANDLE rm_handle, const tt_ktm::KtmGuid *en_guid,
                                           const OA_ *oa)
{
    NTSTATUS st = 0;
    if (!probe_out_handle(en_handle, &st)) return st;
    tt_ktm::KtmGuid want_id{};
    bool has_id = false;
    if (en_guid) {
        if (!read_guid(en_guid, want_id, &st)) return st;
        has_id = true;
    }
    std::u16string canon_name;
    ULONG oa_attrs = 0;
    if (NTSTATUS oast = resolve_ktm_oa(oa, false, canon_name, &oa_attrs)) return oast;
    if (!has_id && canon_name.empty()) return ST_INVALID_PARAMETER;

    tt_ktm::KtmRef<tt_ktm::rm_state> r;
    if (NTSTATUS rst = ref_rm(rm_handle, 0, r)) return rst;

    tt_object *found = nullptr;
    if (has_id) {
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        auto it = reg.enlists.find(tt_ktm::guid_key(want_id));
        if (it != reg.enlists.end() && __atomic_load_n(&it->second->handles, __ATOMIC_ACQUIRE) > 0) {
            auto *e = (tt_ktm::enlist_state *)it->second->u.custom.data;
            if (e && tt_ktm::guid_eq(e->rm_id, r->id) && tt_object_handle_pin(it->second))
                found = it->second;
        }
        if (!found) return ST_ENLISTMENT_NOT_FOUND;
    } else {
        NTSTATUS lst = 0;
        found = lookup_named_object(canon_name, tt_ktm::KIND_EN, &lst);
        if (!found) return lst;
        auto *e = (tt_ktm::enlist_state *)found->u.custom.data;
        if (!e || !tt_ktm::guid_eq(e->rm_id, r->id)) {
            tt_object_handle_unpin(found);
            return ST_ENLISTMENT_NOT_FOUND;
        }
    }

    return open_existing(found, desired_access, oa_attrs, en_handle, true);
}

static WINAPI NTSTATUS tt_NtQueryInformationEnlistment(HANDLE en_handle, ULONG info_class,
                                                       void *info, ULONG info_len, ULONG *ret_len)
{
    NTSTATUS st = 0;
    if (!probe_opt_retlen(ret_len, &st)) return st;
    size_t align = (info_class == 1u) ? 1u : sizeof(ULONG);
    if (info_len > 0 && !wr(info, info_len, align, &st)) return st;

    ULONG fixed_need = 0;
    switch (info_class) {
    case 0: fixed_need = sizeof(ENLISTMENT_BASIC_INFORMATION_); break;
    case 1: break;
    case 2: fixed_need = sizeof(ENLISTMENT_CRM_INFORMATION_); break;
    default: return ST_INVALID_INFO_CLASS;
    }
    if (fixed_need && info_len < fixed_need) {
        if (!write_opt_retlen(ret_len, fixed_need)) return ST_ACCESS_VIOLATION;
        return ST_BUFFER_TOO_SMALL;
    }

    tt_ktm::KtmRef<tt_ktm::enlist_state> e;
    if (NTSTATUS hst = ref_en(en_handle, tt_ktm::EN_QUERY_INFORMATION, e)) return hst;

    switch (info_class) {
    case 0: { /* EnlistmentBasicInformation */
        ENLISTMENT_BASIC_INFORMATION_ out{};
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            out.EnlistmentId = e->id;
            out.TransactionId = e->tx_id;
            out.ResourceManagerId = e->rm_id;
        }
        if (!tt_probe_poke_copy(info, &out, sizeof out)) return ST_ACCESS_VIOLATION;
        if (!write_opt_retlen(ret_len, fixed_need)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    case 1: { /* EnlistmentRecoveryInformation */
        BYTE *copy = nullptr;
        ULONG need = 0;
        bool oom = false;
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            need = (ULONG)e->recovery_size;
            if (need > 0 && info_len >= need) {
                copy = (BYTE *)malloc(need);
                if (!copy) oom = true;
                else memcpy(copy, e->recovery_data, need);
            }
        }
        if (oom) return ST_NO_MEMORY;
        if (info_len < need) {
            free(copy);
            if (!write_opt_retlen(ret_len, need)) return ST_ACCESS_VIOLATION;
            return ST_BUFFER_TOO_SMALL;
        }
        if (need > 0) {
            bool ok = tt_probe_poke_copy(info, copy, need);
            free(copy);
            if (!ok) return ST_ACCESS_VIOLATION;
        }
        if (!write_opt_retlen(ret_len, need)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    case 2: { /* EnlistmentCrmInformation */
        ENLISTMENT_CRM_INFORMATION_ out{};
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            out.CrmTransactionManagerId = e->tm_id;
            out.CrmResourceManagerId = e->rm_id;
            out.CrmEnlistmentId = e->id;
        }
        if (!tt_probe_poke_copy(info, &out, sizeof out)) return ST_ACCESS_VIOLATION;
        if (!write_opt_retlen(ret_len, fixed_need)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    default:
        return ST_INVALID_INFO_CLASS;
    }
}

static WINAPI NTSTATUS tt_NtSetInformationEnlistment(HANDLE en_handle, ULONG info_class,
                                                     const void *info, ULONG info_len)
{
    NTSTATUS st = 0;
    if (info_len > 0 && !rd(info, info_len, 1, &st)) return st;
    if (info_class != 1u /* EnlistmentRecoveryInformation */)
        return ST_INVALID_INFO_CLASS;

    tt_ktm::KtmRef<tt_ktm::enlist_state> e;
    if (NTSTATUS hst = ref_en(en_handle, tt_ktm::EN_SET_INFORMATION, e)) return hst;

    BYTE *staged = nullptr;
    if (info_len > 0) {
        staged = (BYTE *)malloc(info_len);
        if (!staged) return ST_NO_MEMORY;
        if (!tt_probe_peek_copy(staged, info, info_len)) { free(staged); return ST_ACCESS_VIOLATION; }
    }
    BYTE *old = nullptr;
    {
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        old = e->recovery_data;
        e->recovery_data = staged;
        e->recovery_size = info_len;
    }
    free(old);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtRecoverEnlistment(HANDLE en_handle, void *enlist_key)
{
    tt_ktm::KtmRef<tt_ktm::enlist_state> e;
    if (NTSTATUS hst = ref_en(en_handle, tt_ktm::EN_RECOVER, e)) return hst;
    auto &reg = tt_ktm::ktm_reg();
    tt::SysvScopedLock lk(reg.mu);
    e->key = enlist_key;
    e->recovered = true;
    return ST_OK;
}

/* Shared helper for enlistment phase initiators & completions.
 *   op: 0=PrePrepareEnlistment, 1=PrepareEnlistment, 2=CommitEnlistment, 3=RollbackEnlistment,
 *       4=PrePrepareComplete, 5=PrepareComplete, 6=CommitComplete, 7=RollbackComplete,
 *       8=ReadOnlyEnlistment, 9=SinglePhaseReject
 */
static WINAPI NTSTATUS enlist_phase_nt(HANDLE en_handle, const LONGLONG *vclock_ptr, int op)
{
    NTSTATUS st = 0;
    int64_t vc_in = 0;
    bool has_vc = false;
    if (vclock_ptr) {
        if (!tt_probe_read_i64(vclock_ptr, &vc_in, &st)) return st;
        has_vc = true;
    }

    bool superior_only = (op == 0 || op == 1 || op == 2);
    DWORD req_right = superior_only ? tt_ktm::EN_SUPERIOR_RIGHTS
                    : (op == 3 ? 0u /* checked below: sub or sup */ : tt_ktm::EN_SUBORDINATE_RIGHTS);

    tt_ktm::KtmRef<tt_ktm::enlist_state> e;
    DWORD granted;
    if (NTSTATUS hst = ref_en(en_handle, req_right, e, &granted)) return hst;
    if (op == 3) {
        if (granted && !(granted & (tt_ktm::EN_SUBORDINATE_RIGHTS | tt_ktm::EN_SUPERIOR_RIGHTS)))
            return ST_ACCESS_DENIED;
    }

    tt_ktm::KtmGuid tx_id{};
    int64_t out_vc = 1;
    ULONG notify_bit = 0;
    bool notify_sup_only = false;
    std::unordered_map<std::string, tt_ktm::TxStagedFile> staged;
    int staged_action = 0; /* 1 commit, 2 discard */
    tt_object *txo = nullptr;   /* of a commit: held */
    uint32_t old_phase = 0;

    {
        auto &reg = tt_ktm::ktm_reg();
        tt::SysvScopedLock lk(reg.mu);
        if (superior_only && !(e->create_opts & tt_ktm::EN_OPT_SUPERIOR))
            return ST_ENLISTMENT_NOT_SUPERIOR;

        /* Terminal states (3=committed, 4=rolledback, 5=readonly) reject further phase ops */
        if (e->phase >= 3u)
            return ST_TRANSACTION_REQUEST_NOT_VALID;

        switch (op) {
        case 0: /* PrePrepareEnlistment: Active(0) -> PrePrepared(1) */
            if (e->phase != 0u) return ST_TRANSACTION_REQUEST_NOT_VALID;
            e->phase = 1u;
            notify_bit = tt_ktm::NOTIFY_PREPREPARE;
            break;
        case 1: /* PrepareEnlistment: Active(0)/PrePrepared(1) -> Prepared(2) */
            if (e->phase > 1u) return ST_TRANSACTION_REQUEST_NOT_VALID;
            e->phase = 2u;
            notify_bit = tt_ktm::NOTIFY_PREPARE;
            break;
        case 2: { /* CommitEnlistment: 0/1/2 -> Committed(3) + mark TX committed */
            auto it = reg.txs.find(tt_ktm::guid_key(e->tx_id));
            if (it != reg.txs.end() && __atomic_load_n(&it->second->refs, __ATOMIC_ACQUIRE) > 0) {
                auto *tx = (tt_ktm::tx_state *)it->second->u.custom.data;
                if (tx) {
                    if (tx->state == 2u) return ST_TRANSACTION_ALREADY_ABORTED;
                    if (tx->state == 0u && (txo = tt_ktm::reg_find_addref_locked(reg.txs, e->tx_id))) {
                        tx->state = 1u;
                        staged = std::move(tx->staged_files);
                        staged_action = 1;
                    }
                }
            }
            old_phase = e->phase;
            e->phase = 3u;
            notify_bit = tt_ktm::NOTIFY_COMMIT;
            break;
        }
        case 3: { /* RollbackEnlistment: 0/1/2 -> RolledBack(4) + mark TX aborted */
            auto it = reg.txs.find(tt_ktm::guid_key(e->tx_id));
            if (it != reg.txs.end() && __atomic_load_n(&it->second->refs, __ATOMIC_ACQUIRE) > 0) {
                auto *tx = (tt_ktm::tx_state *)it->second->u.custom.data;
                if (tx) {
                    if (tx->state == 1u) return ST_TRANSACTION_ALREADY_COMMITTED;
                    if (tx->state == 0u) {
                        tx->state = 2u;
                        staged = std::move(tx->staged_files);
                        staged_action = 2;
                    }
                }
            }
            e->phase = 4u;
            notify_bit = tt_ktm::NOTIFY_ROLLBACK;
            break;
        }
        case 4: /* PrePrepareComplete: 0 -> 1 */
            if (e->phase >= 2u) return ST_TRANSACTION_REQUEST_NOT_VALID;
            e->phase = 1u;
            notify_bit = tt_ktm::NOTIFY_PREPREPARE_COMPLETE;
            notify_sup_only = true;
            break;
        case 5: /* PrepareComplete: 0/1 -> 2 */
            if (e->phase >= 2u) return ST_TRANSACTION_REQUEST_NOT_VALID;
            e->phase = 2u;
            notify_bit = tt_ktm::NOTIFY_PREPARE_COMPLETE;
            notify_sup_only = true;
            break;
        case 6: /* CommitComplete: 0/1/2 -> 3 */
            e->phase = 3u;
            notify_bit = tt_ktm::NOTIFY_COMMIT_COMPLETE;
            notify_sup_only = true;
            break;
        case 7: /* RollbackComplete: 0/1/2 -> 4 */
            e->phase = 4u;
            notify_bit = tt_ktm::NOTIFY_ROLLBACK_COMPLETE;
            notify_sup_only = true;
            break;
        case 8: /* ReadOnlyEnlistment: 0/1/2 -> 5 */
            e->phase = 5u;
            break;
        case 9: /* SinglePhaseReject: fallback to 2PC prepare (stays non-terminal) */
            notify_bit = tt_ktm::NOTIFY_PREPARE;
            break;
        default:
            return ST_INVALID_PARAMETER;
        }

        tx_id = e->tx_id;
        out_vc = advance_tm_vclock_locked(e->tm_id, !tt_ktm::guid_is_zero(e->tm_id), has_vc, vc_in);
    }

    if (staged_action == 1) {
        int err = tt_ktm::tx_apply_staged_commit((tt_ktm::tx_state *)txo->u.custom.data, staged);
        tt_object_release(txo);
        if (err) {   /* not committed (the error is inferred) */
            tt::SysvScopedLock lk(tt_ktm::ktm_reg().mu);
            e->phase = old_phase;
            return ST_ACCESS_DENIED;
        }
    } else if (staged_action == 2) tt_ktm::tx_discard_staged(staged);
    if (notify_bit)
        tt_ktm::tx_notify_enlistments(tx_id, notify_bit, out_vc, notify_sup_only);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtPrePrepareEnlistment(HANDLE h, const LONGLONG *vc) { return enlist_phase_nt(h, vc, 0); }
static WINAPI NTSTATUS tt_NtPrepareEnlistment(HANDLE h, const LONGLONG *vc)    { return enlist_phase_nt(h, vc, 1); }
static WINAPI NTSTATUS tt_NtCommitEnlistment(HANDLE h, const LONGLONG *vc)     { return enlist_phase_nt(h, vc, 2); }
static WINAPI NTSTATUS tt_NtRollbackEnlistment(HANDLE h, const LONGLONG *vc)   { return enlist_phase_nt(h, vc, 3); }
static WINAPI NTSTATUS tt_NtPrePrepareComplete(HANDLE h, const LONGLONG *vc)   { return enlist_phase_nt(h, vc, 4); }
static WINAPI NTSTATUS tt_NtPrepareComplete(HANDLE h, const LONGLONG *vc)      { return enlist_phase_nt(h, vc, 5); }
static WINAPI NTSTATUS tt_NtCommitComplete(HANDLE h, const LONGLONG *vc)       { return enlist_phase_nt(h, vc, 6); }
static WINAPI NTSTATUS tt_NtRollbackComplete(HANDLE h, const LONGLONG *vc)     { return enlist_phase_nt(h, vc, 7); }
static WINAPI NTSTATUS tt_NtReadOnlyEnlistment(HANDLE h, const LONGLONG *vc)   { return enlist_phase_nt(h, vc, 8); }
static WINAPI NTSTATUS tt_NtSinglePhaseReject(HANDLE h, const LONGLONG *vc)    { return enlist_phase_nt(h, vc, 9); }

/* ================================================================== RegistryTransaction (4) */

static WINAPI NTSTATUS tt_NtCreateRegistryTransaction(HANDLE *tx_handle, DWORD desired_access,
                                                      const OA_ *oa, ULONG create_opts)
{
    NTSTATUS st = 0;
    if (!probe_out_handle(tx_handle, &st)) return st;
    std::u16string canon_name;
    ULONG oa_attrs = 0;
    std::vector<BYTE> sd;
    if (NTSTATUS oast = resolve_ktm_oa(oa, false, canon_name, &oa_attrs, &sd, tt_ktm::KIND_REGTX)) return oast;
    if (create_opts != 0u) return ST_INVALID_PARAMETER;

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return ST_NO_MEMORY;
    auto *rt = new (std::nothrow) tt_ktm::regtx_state();
    if (!rt) { tt_object_release(o); return ST_NO_MEMORY; }
    o->u.custom.kind = tt_ktm::KIND_REGTX;
    o->u.custom.data = rt;
    o->u.custom.destroy = tt_ktm::regtx_destroy;
    return publish_object(o, tt_ktm::KIND_REGTX, canon_name, oa_attrs, desired_access, sd, tx_handle);
}

static WINAPI NTSTATUS tt_NtOpenRegistryTransaction(HANDLE *tx_handle, DWORD desired_access, const OA_ *oa)
{
    NTSTATUS st = 0;
    if (!probe_out_handle(tx_handle, &st)) return st;
    std::u16string canon_name;
    ULONG oa_attrs = 0;
    if (NTSTATUS oast = resolve_ktm_oa(oa, true, canon_name, &oa_attrs)) return oast;

    NTSTATUS lst = 0;
    tt_object *found = lookup_named_object(canon_name, tt_ktm::KIND_REGTX, &lst);
    if (!found) return lst;

    return open_existing(found, desired_access, oa_attrs, tx_handle, true);
}

static WINAPI NTSTATUS tt_NtCommitRegistryTransaction(HANDLE tx_handle, ULONG flags)
{
    if (flags != 0u) return ST_INVALID_PARAMETER;
    tt_ktm::KtmRef<tt_ktm::regtx_state> rt;
    if (NTSTATUS hst = ref_regtx(tx_handle, tt_ktm::TX_COMMIT, rt)) return hst;
    auto &reg = tt_ktm::ktm_reg();
    tt::SysvScopedLock lk(reg.mu);
    if (rt->state == 1u) return ST_TRANSACTION_ALREADY_COMMITTED;
    if (rt->state == 2u) return ST_TRANSACTION_ALREADY_ABORTED;
    rt->state = 1u;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtRollbackRegistryTransaction(HANDLE tx_handle, ULONG flags)
{
    if (flags != 0u) return ST_INVALID_PARAMETER;
    tt_ktm::KtmRef<tt_ktm::regtx_state> rt;
    if (NTSTATUS hst = ref_regtx(tx_handle, tt_ktm::TX_ROLLBACK, rt)) return hst;
    auto &reg = tt_ktm::ktm_reg();
    tt::SysvScopedLock lk(reg.mu);
    if (rt->state == 1u) return ST_TRANSACTION_ALREADY_COMMITTED;
    if (rt->state == 2u) return ST_TRANSACTION_ALREADY_ABORTED;
    rt->state = 2u;
    return ST_OK;
}

/* Cancel and drain every pending async NtGetNotificationResourceManager issued by a dying thread
 * before its stack/buffers can be unmapped (called from iocp.cpp tt_io_thread_exit). */
void tt_ktm_thread_gone(uint64_t serial)
{
    if (!serial || __builtin_expect(__atomic_load_n(&tt_ktm::g_ktm_async_active, __ATOMIC_SEQ_CST) == 0, 1))
        return;
    uintptr_t after = 0;
    for (;;) {
        uintptr_t keys[32];
        tt_object *objs[32];
        size_t rn = 0;
        {
            auto &reg = tt_ktm::ktm_reg();
            tt::SysvScopedLock lk(reg.mu);
            for (const auto &kv : reg.rms) {
                uintptr_t k = (uintptr_t)kv.second;
                if (k <= after) continue;
                if (rn == 32 && k >= keys[31]) continue;
                size_t pos = rn < 32 ? rn++ : 31;
                while (pos > 0 && keys[pos - 1] > k) {
                    keys[pos] = keys[pos - 1];
                    objs[pos] = objs[pos - 1];
                    pos--;
                }
                keys[pos] = k;
                objs[pos] = kv.second;
            }
            for (size_t i = 0; i < rn; i++) {
                tt_object *o = objs[i];
                int refs = __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE);
                while (refs > 0 && !__atomic_compare_exchange_n(&o->refs, &refs, refs + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
                if (refs <= 0) objs[i] = nullptr;
            }
        }
        if (!rn) break;
        after = keys[rn - 1];
        for (size_t i = 0; i < rn; i++) {
            if (!objs[i]) continue;
            tt::Ref rm_obj(objs[i]);
            auto *r = (tt_ktm::rm_state *)rm_obj->u.custom.data;
            if (!r) continue;
            bool began = false;
            uint32_t total_erased = 0;
            for (;;) {
                tt_ktm::KtmAsyncWaiter batch[16];
                size_t bn = 0;
                tt::Ref iocp_post_obj;
                ULONG_PTR iocp_key = 0;
                pthread_mutex_lock(&r->nq_mu);
                for (auto it = r->async_waiters.begin(); it != r->async_waiters.end() && bn < 16;) {
                    if (it->issuer == serial) {
                        batch[bn++] = *it;
                        it = r->async_waiters.erase(it);
                    } else {
                        ++it;
                    }
                }
                if (bn) {
                    if (r->iocp_obj) {
                        tt_object *raw_iocp = r->iocp_obj.get();
                        __atomic_fetch_add(&raw_iocp->refs, 1, __ATOMIC_RELAXED);
                        iocp_post_obj = tt::Ref(raw_iocp);
                        iocp_key = r->iocp_key;
                    }
                    if (!began) { r->completing.begin(); began = true; }
                    total_erased += (uint32_t)bn;
                    pthread_mutex_unlock(&r->nq_mu);
                    if (iocp_post_obj) {
                        for (size_t bi = 0; bi < bn; bi++)
                            tt_iocp_post(iocp_post_obj.get(), iocp_key, (void *)batch[bi].ctx, (DWORD)ST_CANCELLED, 0);
                    }
                    continue;
                }
                if (began) {
                    r->completing.end(&r->nq_cv);
                    __atomic_fetch_sub(&tt_ktm::g_ktm_async_active, total_erased, __ATOMIC_RELEASE);
                }
                r->completing.wait(&r->nq_cv, &r->nq_mu);
                pthread_mutex_unlock(&r->nq_mu);
                break;
            }
        }
    }
}

/* ================================================================== Exports (41 Nt* + 41 Zw*) */

#define TT_NTZW(name) TT_X(Nt##name), { "Zw" #name, (void *)tt_Nt##name }
TT_EXPORTS("ntdll", ntdll_ktm_syscalls,
    /* TransactionManager (8) */
    TT_NTZW(CreateTransactionManager),
    TT_NTZW(OpenTransactionManager),
    TT_NTZW(QueryInformationTransactionManager),
    TT_NTZW(SetInformationTransactionManager),
    TT_NTZW(RecoverTransactionManager),
    TT_NTZW(RenameTransactionManager),
    TT_NTZW(RollforwardTransactionManager),
    TT_NTZW(EnumerateTransactionObject),
    /* ResourceManager (7) */
    TT_NTZW(CreateResourceManager),
    TT_NTZW(OpenResourceManager),
    TT_NTZW(QueryInformationResourceManager),
    TT_NTZW(SetInformationResourceManager),
    TT_NTZW(RecoverResourceManager),
    TT_NTZW(GetNotificationResourceManager),
    TT_NTZW(RegisterProtocolAddressInformation),
    /* Transaction (7) */
    TT_NTZW(OpenTransaction),
    TT_NTZW(QueryInformationTransaction),
    TT_NTZW(SetInformationTransaction),
    TT_NTZW(FreezeTransactions),
    TT_NTZW(ThawTransactions),
    TT_NTZW(PropagationComplete),
    TT_NTZW(PropagationFailed),
    /* Enlistment (15) */
    TT_NTZW(CreateEnlistment),
    TT_NTZW(OpenEnlistment),
    TT_NTZW(QueryInformationEnlistment),
    TT_NTZW(SetInformationEnlistment),
    TT_NTZW(RecoverEnlistment),
    TT_NTZW(PrePrepareEnlistment),
    TT_NTZW(PrepareEnlistment),
    TT_NTZW(CommitEnlistment),
    TT_NTZW(RollbackEnlistment),
    TT_NTZW(PrePrepareComplete),
    TT_NTZW(PrepareComplete),
    TT_NTZW(CommitComplete),
    TT_NTZW(RollbackComplete),
    TT_NTZW(ReadOnlyEnlistment),
    TT_NTZW(SinglePhaseReject),
    /* RegistryTransaction (4) */
    TT_NTZW(CreateRegistryTransaction),
    TT_NTZW(OpenRegistryTransaction),
    TT_NTZW(CommitRegistryTransaction),
    TT_NTZW(RollbackRegistryTransaction))
