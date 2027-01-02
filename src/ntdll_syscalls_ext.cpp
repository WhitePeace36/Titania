/*
 * Extended ntdll.dll syscalls (Nt* / Zw*) and Rtl* exports:
 *   - LPC & ALPC local port IPC (NtCreatePort, NtConnectPort, NtSecureConnectPort, NtListenPort,
 *     NtAcceptConnectPort, NtCompleteConnectPort, NtImpersonateClientOfPort, NtReadRequestData,
 *     NtWriteRequestData, NtRegisterThreadTerminatePort, NtRequestWaitReplyPort, NtReplyPort,
 *     NtReplyWaitReceivePort, NtReplyWaitReceivePortEx, NtAlpcCreatePort, NtAlpcConnectPort,
 *     NtAlpcAcceptConnectPort, NtAlpcDisconnectPort, NtAlpcSendWaitReceivePort,
 *     NtAlpcImpersonateClientOfPort)
 *   - Transactions, Object flags, Private namespace (NtCreateTransaction, NtCommitTransaction,
 *     NtRollbackTransaction, NtSetInformationObject, NtCreatePrivateNamespace, NtOpenPrivateNamespace,
 *     NtDeletePrivateNamespace)
 *   - File I/O, EA, Mailslots, Dirwatch, Volume (NtCreateMailslotFile, NtNotifyChangeDirectoryFile,
 *     NtQueryEaFile, NtSetEaFile, NtReadFileScatter, NtWriteFileGather, NtSetVolumeInformationFile)
 *   - NLS & Locale (NtGetNlsSectionPtr, NtInitializeNlsFiles, NtQueryDefaultLocale,
 *     NtSetDefaultLocale, NtQueryDefaultUILanguage, NtSetDefaultUILanguage, NtQueryInstallUILanguage)
 *   - Threads, WorkerFactory, Virtual (NtCreateThread, NtWorkerFactoryWorkerReady,
 *     NtCreatePagingFile, NtSetLdtEntries)
 *   - System, Power, Debug, Profile, Time, Trace, Driver (NtConvertBetweenAuxiliaryCounterAndPerformanceCounter,
 *     NtDisplayString, NtInitiatePowerAction, NtLoadDriver, NtUnloadDriver,
 *     NtQuerySystemEnvironmentValue, NtQuerySystemEnvironmentValueEx, NtSetIntervalProfile, NtQueryIntervalProfile,
 *     NtSetSystemInformation, NtSetSystemTime, NtSetThreadExecutionState, NtShutdownSystem,
 *     NtSystemDebugControl, NtTraceControl, NtTraceEvent, NtWaitForMultipleObjects32)
 *   - Code Integrity (NtGetCachedSigningLevel, NtSetCachedSigningLevel, NtCompareSigningLevels, NtQuerySecurityPolicy)
 *   - Process & WOW64 Rtl* helpers (RtlCreateUserProcess, RtlOpenCrossProcessEmulatorWorkConnection,
 *     RtlWow64GetSharedInfoProcess, RtlWow64GetThreadContext, RtlWow64SetThreadContext,
 *     RtlWow64GetThreadSelectorEntry, RtlWow64SuspendThread, RtlWow64*CrossProcessWork*,
 *     RtlWow64RequestCrossProcessHeavyFlush)
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/guest_copy.h"
#include "util/keep_last_error.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
#include "util/handle_rights.h"
#include "util/fd_sync.h"
#include "util/open_eintr.h"
#include "util/filetime.h"
#include "util/guid.h"
#include "util/oa_probe.h"
#include "util/sd_tail.h"
#include "util/secureboot.h"
#include "util/driver_diag.h"
#include "util/str_conv.h"
#include "util/xattr_copy.h"
#include "util/win_id.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/io_threads.h"
#include "nt_due.h"
#include "nt_internal.h"
#include "nt_io.h"
#include "nt_hook_call.h"
#include "ntdll_alpc_internal.h"
extern void tt_memory_unregister_unmap(void *base, size_t size);
extern void tt_alpc_cl_detach_channel(void *chan);
extern void tt_alpc_zone_detach_channel(void *chan);
extern bool tt_alpc_cl_enqueue(void *chan, const void *hdr, size_t hdr_sz, const BYTE *payload, size_t payload_sz, ULONG msg_id);
#include "ktm_internal.h"
#include "etw_int.h"
#include "codepage.h"
#include <unicode/unorm2.h>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <map>
#include <memory>
#include <pthread.h>
#include <string>
#include <string_view>
#include <unordered_set>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>
#include <new>
#include "iocp_post.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

extern bool tt_wl_available(void);
extern void tt_wl_idle_inhibit(bool on);
extern void tt_portal_idle_inhibit(bool display, bool system);
extern void *tt_sec_capture_pipe_token(int level, bool effective_only);   /* security.cpp */
extern void tt_sec_ref_pipe_token(void *tok);
extern void tt_sec_release_pipe_token(void *tok);
extern BOOL tt_sec_impersonate_token(void *tok);
extern int tt_thread_impersonation_level(void);
struct SD_;
namespace tt_sec { bool probe_sd_read(const SD_ *sd, NTSTATUS *status); }   /* security.cpp: a descriptor, its SIDs and ACLs */
/* sync.cpp: NtWaitForMultipleObjects' core (the handles already copied out of the caller's array) */
extern WINAPI NTSTATUS tt_wait_multi_nt(DWORD count, const HANDLE *hs, bool all, bool alertable, const LONGLONG *timeout);
extern NTSTATUS tt_dirwatch_notify_nt(HANDLE h, HANDLE event, void *apc, void *apc_ctx, void *iosb,
                                      void *buf, ULONG len, ULONG filter, BOOLEAN subtree);
extern DWORD tt_file_mode_extra(tt_object *o);   /* file.cpp */

namespace {

constexpr NTSTATUS ST_OK                       = 0;
constexpr NTSTATUS ST_TIMEOUT                  = 0x00000102;
constexpr NTSTATUS ST_PENDING                  = 0x00000103;
constexpr NTSTATUS ST_NO_MORE_EAS              = (NTSTATUS)0x80000012;
constexpr NTSTATUS ST_UNSUCCESSFUL             = (NTSTATUS)0xC0000001;
constexpr NTSTATUS ST_NOT_IMPLEMENTED          = (NTSTATUS)0xC0000002;
constexpr NTSTATUS ST_INVALID_INFO_CLASS       = (NTSTATUS)0xC0000003;
constexpr NTSTATUS ST_INFO_LENGTH_MISMATCH     = (NTSTATUS)0xC0000004;
constexpr NTSTATUS ST_ACCESS_VIOLATION         = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_HANDLE           = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_PARAMETER        = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_END_OF_FILE              = (NTSTATUS)0xC0000011;
constexpr NTSTATUS ST_NO_MEMORY                = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_ACCESS_DENIED            = (NTSTATUS)0xC0000022;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL         = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_OBJECT_TYPE_MISMATCH     = (NTSTATUS)0xC0000024;
constexpr NTSTATUS ST_PORT_MESSAGE_TOO_LONG    = (NTSTATUS)0xC000002F;
constexpr NTSTATUS ST_PORT_CONNECTION_REFUSED  = (NTSTATUS)0xC0000041;
constexpr NTSTATUS ST_PORT_DISCONNECTED        = (NTSTATUS)0xC0000037;
constexpr NTSTATUS ST_REPLY_MESSAGE_MISMATCH   = (NTSTATUS)0xC000021F;
constexpr NTSTATUS ST_OBJECTID_NOT_FOUND       = (NTSTATUS)0xC00002F0;
constexpr NTSTATUS ST_INVALID_MESSAGE          = (NTSTATUS)0xC0000702;
constexpr NTSTATUS ST_OBJECT_NAME_INVALID      = (NTSTATUS)0xC0000033;
constexpr NTSTATUS ST_OBJECT_NAME_NOT_FOUND    = (NTSTATUS)0xC0000034;
constexpr NTSTATUS ST_OBJECT_NAME_COLLISION    = (NTSTATUS)0xC0000035;
constexpr NTSTATUS ST_EA_LIST_INCONSISTENT     = (NTSTATUS)0x80000014;
constexpr NTSTATUS ST_NO_EAS_ON_FILE           = (NTSTATUS)0xC0000052;
constexpr NTSTATUS ST_PRIVILEGE_NOT_HELD       = (NTSTATUS)0xC0000061;
constexpr NTSTATUS ST_DISK_FULL                = (NTSTATUS)0xC000007F;
constexpr NTSTATUS ST_NOT_SUPPORTED            = (NTSTATUS)0xC00000BB;
constexpr NTSTATUS ST_VARIABLE_NOT_FOUND       = (NTSTATUS)0xC0000100;
constexpr NTSTATUS ST_INVALID_LDT_DESCRIPTOR   = (NTSTATUS)0xC000011A;
constexpr NTSTATUS ST_INVALID_BUFFER_SIZE      = (NTSTATUS)0xC0000206;
constexpr NTSTATUS ST_DEBUGGER_INACTIVE        = (NTSTATUS)0xC0000354;

using tt_alpc::KIND_PORT_CONN;
using tt_alpc::KIND_PORT_COMM;
using tt_alpc::KIND_PORT_WAITABLE;
using tt_alpc::LPC_REQUEST;
using tt_alpc::LPC_REPLY;
using tt_alpc::LPC_DATAGRAM;
using tt_alpc::LPC_LOST_REPLY;
using tt_alpc::LPC_PORT_CLOSED;
using tt_alpc::LPC_CLIENT_DIED;
using tt_alpc::LPC_EXCEPTION;
using tt_alpc::LPC_DEBUG_EVENT;
using tt_alpc::LPC_ERROR_EVENT;
using tt_alpc::LPC_CONNECTION_REQUEST;
using tt_alpc::OA_;
using tt_alpc::CLIENT_ID_;
using tt_alpc::PORT_MESSAGE_;
using tt_alpc::ALPC_PORT_ATTRIBUTES_;
using tt_alpc::PortMsg;
using tt_alpc::PortChannel;
using tt_alpc::PortHandleData;

inline bool is_pseudo_handle(HANDLE h)
{
    return tt_alpc::is_pseudo_handle(h);
}

using tt::KeepLastError;

/* zero-syscall probes (tt_probe_*): NULL, wrap-around and kernel-space pointers fail with STATUS_ACCESS_VIOLATION, a
 * consumed PAGE_GUARD with STATUS_GUARD_PAGE_VIOLATION (as Windows' copy from user memory) */
inline bool probe_rd(const void *p, size_t n, NTSTATUS *st)
{
    return tt_probe_read_range(p, n, st);
}

inline bool probe_wr(void *p, size_t n, NTSTATUS *st)
{
    return tt_probe_write_range(p, n, st);
}

struct IOSB_ {
    union { NTSTATUS Status; void *Pointer; };
    ULONG_PTR Information;
};

using tt_alpc::read_us;
using tt_alpc::read_oa_name;
using tt_alpc::fold_ci;
using tt_alpc::nt_timeout_to_mono;
/* the end of a wait with that timeout: its status */
static NTSTATUS port_timed_out(int64_t nt_val)
{
    if (nt_val > 0) tt_kuser_reach(nt_val);
    return ST_TIMEOUT;
}

} // namespace

/* ================================================================== Shared LPC / ALPC port core */

DWORD tt_port_rights(DWORD access)
{
    DWORD r = access & tt_alpc::PORT_ALL_ACCESS;
    if (access & 0x10000000u /* GENERIC_ALL */)     r |= tt_alpc::PORT_ALL_ACCESS;
    if (access & 0x80000000u /* GENERIC_READ */)    r |= 0x00020001u;
    if (access & 0x40000000u /* GENERIC_WRITE */)   r |= 0x00010001u;
    /* GENERIC_EXECUTE maps to 0x00000000 on Win11 ALPC Port */
    if (access & 0x02000000u /* MAXIMUM_ALLOWED */) r |= tt_alpc::PORT_ALL_ACCESS;
    return r ? r : 0x00800000u; /* TT_ACCESS_NONE */
}

extern bool tt_process_is_shutting_down(void);

namespace tt_alpc {

pthread_mutex_t g_port_reg_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<std::u16string, std::weak_ptr<PortChannel>> g_port_registry;
ULONG g_next_msg_id = 1;

struct PortMsgTok {
    void *tok = nullptr;
    CLIENT_ID_ cid{};
};
struct PortSecState {
    ULONG sqos_level = 2;
    bool dynamic_tracking = true;
    bool effective_only = false;
    void *connect_tok = nullptr;
    ULONG last_dgram_mid = 0;
    std::unordered_map<ULONG, PortMsgTok> msg_toks;
};
static pthread_mutex_t g_port_sec_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<const PortChannel *, PortSecState> g_port_sec;

static void *port_capture_client_token(ULONG sqos_level, bool effective_only)
{
    int cap = (int)(sqos_level <= 3u ? sqos_level : 2u);
    int cur = tt_thread_impersonation_level();
    if (cur >= 0 && cur < cap) cap = cur;
    return tt_sec_capture_pipe_token(cap, effective_only);
}

static bool port_set_client_sqos(const PortChannel *cli, ULONG level, bool dynamic_tracking,
                                 bool effective_only, void *connect_tok)
{
    void *old_tok = nullptr;
    {
        tt::SysvScopedLock l(g_port_sec_mu);
        auto it = g_port_sec.find(cli);
        if (it == g_port_sec.end()) {
            if (!tt::try_hash_insert_probe(g_port_sec)) {
                l.unlock();
                if (connect_tok) tt_sec_release_pipe_token(connect_tok);
                return false;
            }
            it = g_port_sec.emplace(cli, PortSecState{}).first;
        }
        old_tok = it->second.connect_tok;
        it->second.sqos_level = level;
        it->second.dynamic_tracking = dynamic_tracking;
        it->second.effective_only = effective_only;
        it->second.connect_tok = connect_tok;
    }
    if (old_tok) tt_sec_release_pipe_token(old_tok);
    return true;
}

void *port_capture_for_channel(const PortChannel *cli)
{
    ULONG level = 2;
    bool effective_only = false;
    {
        tt::SysvScopedLock l(g_port_sec_mu);
        auto it = g_port_sec.find(cli);
        if (it != g_port_sec.end()) {
            if (!it->second.dynamic_tracking && it->second.connect_tok) {
                void *tok = it->second.connect_tok;
                tt_sec_ref_pipe_token(tok);
                return tok;
            }
            level = it->second.sqos_level;
            effective_only = it->second.effective_only;
        }
    }
    return port_capture_client_token(level, effective_only);
}

bool port_record_msg_token(const PortChannel *target, ULONG mid, CLIENT_ID_ cid, void *tok)
{
    if (!tok || !mid) {
        if (tok) tt_sec_release_pipe_token(tok);
        return true;
    }
    void *old_tok = nullptr;
    {
        tt::SysvScopedLock l(g_port_sec_mu);
        auto it = g_port_sec.find(target);
        if (it == g_port_sec.end()) {
            const std::unordered_map<ULONG, PortMsgTok> empty_toks;
            size_t b1 = 0, b2 = 0, total = 0;
            if (!tt::hash_insert_probe_bytes(g_port_sec, &b1) ||
                !tt::hash_insert_probe_bytes(empty_toks, &b2) ||
                !tt::checked_add(b1, b2, &total) ||
                !tt::try_alloc_probe(total)) {
                l.unlock();
                tt_sec_release_pipe_token(tok);
                return false;
            }
            it = g_port_sec.emplace(target, PortSecState{}).first;
            it->second.msg_toks.emplace(mid, PortMsgTok{ tok, cid });
        } else {
            auto mit = it->second.msg_toks.find(mid);
            if (mit != it->second.msg_toks.end()) {
                old_tok = mit->second.tok;
                mit->second = PortMsgTok{ tok, cid };
            } else {
                if (!tt::try_hash_insert_probe(it->second.msg_toks)) {
                    l.unlock();
                    tt_sec_release_pipe_token(tok);
                    return false;
                }
                it->second.msg_toks.emplace(mid, PortMsgTok{ tok, cid });
            }
        }
    }
    if (old_tok) tt_sec_release_pipe_token(old_tok);
    return true;
}

void port_erase_msg_token(const PortChannel *target, ULONG mid)
{
    if (!target || !mid) return;
    void *old_tok = nullptr;
    {
        tt::SysvScopedLock l(g_port_sec_mu);
        auto it = g_port_sec.find(target);
        if (it != g_port_sec.end()) {
            if (it->second.last_dgram_mid == mid) it->second.last_dgram_mid = 0;
            auto mit = it->second.msg_toks.find(mid);
            if (mit != it->second.msg_toks.end()) {
                old_tok = mit->second.tok;
                it->second.msg_toks.erase(mit);
            }
        }
    }
    if (old_tok) tt_sec_release_pipe_token(old_tok);
}

static void port_on_msg_received(const PortChannel *ch, ULONG mid, bool is_dgram)
{
    if (!ch) return;
    void *old_tok = nullptr;
    {
        tt::SysvScopedLock l(g_port_sec_mu);
        auto it = g_port_sec.find(ch);
        if (it != g_port_sec.end()) {
            ULONG prev = it->second.last_dgram_mid;
            if (prev && prev != mid) {
                auto mit = it->second.msg_toks.find(prev);
                if (mit != it->second.msg_toks.end()) {
                    old_tok = mit->second.tok;
                    it->second.msg_toks.erase(mit);
                }
            }
            it->second.last_dgram_mid = is_dgram ? mid : 0;
        }
    }
    if (old_tok) tt_sec_release_pipe_token(old_tok);
}

static void port_clear_channel_sec(const PortChannel *ch, bool destroy)
{
    void *conn_tok = nullptr;
    std::unordered_map<ULONG, PortMsgTok> dead_msgs;
    {
        tt::SysvScopedLock l(g_port_sec_mu);
        auto it = g_port_sec.find(ch);
        if (it != g_port_sec.end()) {
            dead_msgs.swap(it->second.msg_toks);
            it->second.last_dgram_mid = 0;
            if (destroy) {
                conn_tok = it->second.connect_tok;
                it->second.connect_tok = nullptr;
                g_port_sec.erase(it);
            }
        }
    }
    if (conn_tok) tt_sec_release_pipe_token(conn_tok);
    for (auto &kv : dead_msgs)
        if (kv.second.tok) tt_sec_release_pipe_token(kv.second.tok);
}

static void *port_lookup_msg_token(const std::shared_ptr<PortChannel> &ch, ULONG mid, CLIENT_ID_ cid)
{
    if (!mid) return nullptr;
    auto find_on = [&](const PortChannel *p) -> void * {
        tt::SysvScopedLock l(g_port_sec_mu);
        auto it = g_port_sec.find(p);
        if (it == g_port_sec.end()) return nullptr;
        auto mit = it->second.msg_toks.find(mid);
        if (mit == it->second.msg_toks.end() || !mit->second.tok) return nullptr;
        if (cid.UniqueProcess != mit->second.cid.UniqueProcess ||
            cid.UniqueThread != mit->second.cid.UniqueThread)
            return nullptr;
        void *tok = mit->second.tok;
        tt_sec_ref_pipe_token(tok);
        return tok;
    };
    if (void *tok = find_on(ch.get())) return tok;
    std::shared_ptr<PortChannel> srv;
    pthread_mutex_lock(&ch->mu);
    srv = ch->server.lock();
    pthread_mutex_unlock(&ch->mu);
    if (srv && srv.get() != ch.get()) return find_on(srv.get());
    return nullptr;
}

bool is_pseudo_handle(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -1 || v == -2 || v == -4 || v == -5 || v == -6;
}

bool read_us(const UNICODE_STRING *us_ptr, std::u16string &out, NTSTATUS *st)
{
    out.clear();
    if (!tt_probe_read_range(us_ptr, sizeof *us_ptr, st)) return false;
    UNICODE_STRING us;
    if (!tt_peek_copy(&us, us_ptr, sizeof us)) { *st = ST_ACCESS_VIOLATION; return false; }
    if (us.Length && ((uintptr_t)us.Buffer & 1u)) { *st = (NTSTATUS)0x80000002u /* STATUS_DATATYPE_MISALIGNMENT */; return false; }
    if ((us.Length & 1u) || us.Length >= 0xFFFEu || us.Length > us.MaximumLength) { *st = ST_OBJECT_NAME_INVALID; return false; }
    if (us.Length) {
        if (!tt_probe_read_range(us.Buffer, us.Length, st)) return false;
        if (!tt::try_str_reset_resize(out, us.Length / 2)) { *st = ST_NO_MEMORY; return false; }
        if (!tt_peek_copy(out.data(), us.Buffer, us.Length)) { out.clear(); *st = ST_ACCESS_VIOLATION; return false; }
    }
    return true;
}

static bool read_oa_name_impl(const OA_ *oa, OA_ &oa_copy, std::u16string &name, bool &has_name, NTSTATUS *st, bool create, bool check_header)
{
    has_name = false;
    name.clear();
    if (!oa) return true;
    tt_probed_oa poa;
    NTSTATUS pst = tt_probe_oa_copy(oa, &poa, create, false, check_header);
    if (pst) { *st = pst; return false; }
    static_assert(sizeof(OA_) == sizeof(tt_oa_raw));
    memcpy(&oa_copy, &poa.oa, sizeof oa_copy);
    if (!poa.buf.empty()) {
        if (!tt::try_str_reset_resize(name, poa.buf.size())) { *st = ST_NO_MEMORY; return false; }
        memcpy(name.data(), poa.buf.data(), poa.buf.size() * 2);
        has_name = true;
    }
    if (oa_copy.RootDirectory) {
        std::u16string dpath;
        if (tt_nt_dir_path(oa_copy.RootDirectory, dpath)) {
            if (!oa_copy.ObjectName) { *st = ST_OBJECT_NAME_INVALID; return false; }
            if (name.empty()) { *st = ST_OBJECT_TYPE_MISMATCH; return false; }
            if (name[0] == u'\\') { *st = (NTSTATUS)0xC000003B; return false; } /* STATUS_OBJECT_PATH_SYNTAX_BAD */
            name = (dpath == u"\\" ? dpath : dpath + u'\\') + name;
            has_name = true;
            oa_copy.RootDirectory = nullptr;
        }
    }
    return true;
}

bool read_oa_name(const OA_ *oa, OA_ &oa_copy, std::u16string &name, bool &has_name, NTSTATUS *st, bool check_header)
{
    return read_oa_name_impl(oa, oa_copy, name, has_name, st, false, check_header);
}

std::u16string fold_ci(const std::u16string &s)
{
    std::u16string r = s;
    for (auto &c : r) if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
    return r;
}

bool nt_timeout_to_mono(int64_t nt_val, struct timespec &ts)
{
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t rel_ns = 0;
    if (nt_val <= 0) {
        uint64_t ticks = 0ull - (uint64_t)nt_val;
        if (ticks > (uint64_t)INT64_MAX / 100ull) return false; /* effectively infinite */
        rel_ns = (int64_t)(ticks * 100ull);
    } else {
        uint64_t diff = tt_kuser_until_100ns((uint64_t)nt_val);
        if (diff > (uint64_t)INT64_MAX / 100ull) return false;
        rel_ns = (int64_t)(diff * 100ull);
    }
    constexpr int64_t MAX_TIME_T = (sizeof(time_t) < 8) ? (int64_t)INT32_MAX : (int64_t)INT64_MAX;
    int64_t sec = rel_ns / 1000000000ll;
    int64_t nsec = rel_ns % 1000000000ll;
    int64_t total_nsec = (int64_t)ts.tv_nsec + nsec;
    int64_t carry = total_nsec >= 1000000000ll ? 1 : 0;
    if (carry) total_nsec -= 1000000000ll;
    if (sec > MAX_TIME_T - (int64_t)ts.tv_sec - carry) return false;   /* exceeds time_t -> effectively infinite */
    ts.tv_sec = (time_t)((int64_t)ts.tv_sec + sec + carry);
    ts.tv_nsec = (long)total_nsec;
    return true;
}

PortChannel::~PortChannel()
{
    port_clear_channel_sec(this, true);
    tt_alpc_cl_detach_channel(this);
    tt_alpc_zone_detach_channel(this);
    for (auto &kv : views) {
        if (kv.second.view_base && kv.second.view_size)
            ::tt_memory_unregister_unmap(kv.second.view_base, kv.second.view_size);
    }
    views.clear();
    for (auto &kv : sections) {
        if (kv.second.fd >= 0) close(kv.second.fd);
    }
    sections.clear();
    if (iocp_obj) {
        tt_object_release(iocp_obj);
        iocp_obj = nullptr;
    }
    pthread_cond_destroy(&cv);
    pthread_mutex_destroy(&mu);
}

/* The completion port it is associated with hears of each message, or a server that waits there never receives (bug).
 * shortcut: the key and the message's number; what else Windows puts into the packet is not recorded (question 35 j) */
void PortChannel::queue(PortMsg &&m)
{
    const ULONG mid = m.hdr.MessageId;
    if (has_completion_list)
        tt_alpc_cl_enqueue(this, &m.hdr, sizeof(m.hdr), m.payload.data(), m.payload.size(), mid);
    inbox.push_back(std::move(m));
    pthread_cond_broadcast(&cv);
    if (iocp_obj) tt_iocp_post(iocp_obj, (ULONG_PTR)iocp_key, (void *)(ULONG_PTR)mid, 0, 0);
}

void port_disconnect_channel(const std::shared_ptr<PortChannel> &ch)
{
    std::shared_ptr<PortChannel> peer;
    std::unordered_map<ULONG, std::weak_ptr<PortChannel>> pending_connects;
    std::unordered_map<ULONG, std::weak_ptr<PortChannel>> pending_replies;
    pthread_mutex_lock(&ch->mu);
    ch->disconnected = true;
    peer = ch->peer.lock();
    ch->peer.reset();
    pending_connects.swap(ch->pending_connects);
    pending_replies.swap(ch->pending_replies);
    ch->inbox.clear();
    pthread_cond_broadcast(&ch->cv);
    pthread_mutex_unlock(&ch->mu);
    port_clear_channel_sec(ch.get(), false);
    if (peer) {
        pthread_mutex_lock(&peer->mu);
        peer->disconnected = true;
        peer->peer.reset();
        pthread_cond_broadcast(&peer->cv);
        pthread_mutex_unlock(&peer->mu);
    }
    for (auto &kv : pending_connects) {
        auto c = kv.second.lock();
        if (!c) continue;
        pthread_mutex_lock(&c->mu);
        c->rejected = true;
        c->completed = true;
        c->disconnected = true;
        pthread_cond_broadcast(&c->cv);
        pthread_mutex_unlock(&c->mu);
    }
    for (auto &kv : pending_replies) {
        auto w = kv.second.lock();
        if (!w || w.get() == ch.get()) continue;
        pthread_mutex_lock(&w->mu);
        if (w->waiting_replies.count(kv.first)) {
            if (w->aborted_replies.count(kv.first) || tt::try_hash_insert_probe(w->aborted_replies))
                w->aborted_replies.insert(kv.first);   /* (nobody waits: it would stay) */
            else
                w->waiting_replies.erase(kv.first);   /* (no memory: the waiter sees it waits for nothing) */
        }
        pthread_cond_broadcast(&w->cv);
        pthread_mutex_unlock(&w->mu);
    }
}

static constexpr unsigned PORT_WAIT_POOL_CAP = 64;
static PortWaitState *g_port_wait_pool[PORT_WAIT_POOL_CAP];
static int32_t g_port_wait_pool_n = 0;
static uint32_t g_port_wait_pool_hint = 0;

static PortWaitState *port_wait_pool_try_pop()
{
    if (__atomic_load_n(&g_port_wait_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_port_wait_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < PORT_WAIT_POOL_CAP; i++) {
        unsigned idx = (start + i) & (PORT_WAIT_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_port_wait_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (PortWaitState *ws = __atomic_exchange_n(&g_port_wait_pool[idx], (PortWaitState *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_port_wait_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_port_wait_pool_hint, idx, __ATOMIC_RELAXED);
            return ws;
        }
    }
    return nullptr;
}

static bool port_wait_pool_try_push(PortWaitState *ws)
{
    if (!ws || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_port_wait_pool_n, __ATOMIC_RELAXED) >= (int32_t)PORT_WAIT_POOL_CAP) return false;
    ws->retire_next = nullptr;
    ws->connect_mid = 0;
    ws->reply_mid = 0;
    unsigned start = __atomic_load_n(&g_port_wait_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < PORT_WAIT_POOL_CAP; i++) {
        unsigned idx = (start + i) & (PORT_WAIT_POOL_CAP - 1u);
        if (__atomic_load_n(&g_port_wait_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        PortWaitState *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_port_wait_pool[idx], &exp, ws, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_port_wait_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_port_wait_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}

PortWaitState *port_wait_acquire(tt::UnwindUndo &undo)
{
    tt::NoStop ns;
    PortWaitState *ws = port_wait_pool_try_pop();
    if (!ws) ws = new (std::nothrow) PortWaitState();
    if (ws) {
        ws->retire_next = nullptr;
        ws->connect_mid = 0;
        ws->reply_mid = 0;
        undo.held(ws);
    }
    return ws;
}

static pthread_mutex_t g_port_retire_mu = PTHREAD_MUTEX_INITIALIZER;
static PortWaitState *g_port_retire_head = nullptr;
static uint32_t g_port_retire_pending = 0;
TT_RETIRE_DRAIN_HOOK(g_port_drain_hook, port_drain_retired)

/* at_end=true: PlainLock + intrusive retire only (no heap free, map erase, or shared_ptr drop). */
void port_wait_retire(void *p)
{
    auto *ws = (PortWaitState *)p;
    if (!ws) return;
    {
        tt::PlainLock lk(g_port_retire_mu);
        ws->retire_next = g_port_retire_head;
        g_port_retire_head = ws;
        __atomic_store_n(&g_port_retire_pending, 1u, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_port_drain_hook);
}

static void port_repush_retired(void *p)
{
    auto *list = static_cast<PortWaitState *>(p);
    if (!list) return;
    PortWaitState *tail = list;
    while (tail->retire_next) tail = tail->retire_next;
    {
        tt::PlainLock lk(g_port_retire_mu);
        tail->retire_next = g_port_retire_head;
        g_port_retire_head = list;
        __atomic_store_n(&g_port_retire_pending, 1u, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_port_drain_hook);
}

static WINAPI __attribute__((noinline, cold)) void port_drain_retired_slow()
{
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_port_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, port_repush_retired, /*at_end=*/true);
    PortWaitState *list = nullptr;
    {
        tt::SysvScopedLock lk(g_port_retire_mu);
        list = g_port_retire_head;
        g_port_retire_head = nullptr;
        __atomic_store_n(&g_port_retire_pending, 0u, __ATOMIC_RELAXED);
        repush.held(list);
    }
    while (list) {
        PortWaitState *ws = list;
        {
            tt::NoSuspend ns;
            list = ws->retire_next;
            repush.held(list);
            ws->retire_next = nullptr;
        }
        if (ws->connect_mid && ws->peer) {
            {
                tt::SysvScopedLock slk(ws->peer->mu);
                auto it = ws->peer->pending_connects.find(ws->connect_mid);
                if (it != ws->peer->pending_connects.end() && it->second.lock().get() == ws->ch.get())
                    ws->peer->pending_connects.erase(it);
            }
            port_erase_msg_token(ws->peer.get(), ws->connect_mid);
        }
        if (ws->reply_mid) {
            if (ws->ch) {
                tt::SysvScopedLock clk(ws->ch->mu);
                ws->ch->stop_waiting(ws->reply_mid);
            }
            if (ws->peer) {
                {
                    tt::SysvScopedLock tlk(ws->peer->mu);
                    auto it = ws->peer->pending_replies.find(ws->reply_mid);
                    if (it != ws->peer->pending_replies.end() && it->second.lock().get() == ws->ch.get())
                        ws->peer->pending_replies.erase(it);
                }
                port_erase_msg_token(ws->peer.get(), ws->reply_mid);
            }
        }
        ws->connect_mid = 0;
        ws->reply_mid = 0;
        ws->retire_next = nullptr;
        ws->ch.reset();
        ws->peer.reset();
        if (!port_wait_pool_try_push(ws)) delete ws;
    }
    repush.end();
}
void port_drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&g_port_retire_pending, __ATOMIC_ACQUIRE), 1)) return;
    port_drain_retired_slow();
}

static void port_handle_destroy(void *p)
{
    auto *d = (PortHandleData *)p;
    if (d && d->ch) {
        auto ch = d->ch;
        if (ch->is_conn_port && !ch->name.empty()) {
            tt::SysvScopedLock rl(g_port_reg_lock);
            auto it = g_port_registry.find(fold_ci(ch->name));
            if (it != g_port_registry.end() && it->second.lock().get() == ch.get())
                g_port_registry.erase(it);
        }
        port_disconnect_channel(ch);
    }
    delete d;
    port_drain_retired();
}

NTSTATUS get_port_chan(HANDLE h, bool allow_conn, bool allow_comm, std::shared_ptr<PortChannel> &out, DWORD *rights)
{
    if (is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD granted; tt::Ref r = tt_ref_rights(h, 0, &granted);
    if (rights) *rights = granted;
    if (!r) return ST_INVALID_HANDLE;
    if (r->type != TT_OBJ_CUSTOM) return ST_OBJECT_TYPE_MISMATCH;
    int k = r->u.custom.kind;
    if ((((k == KIND_PORT_CONN) || (k == KIND_PORT_WAITABLE)) && allow_conn) || (k == KIND_PORT_COMM && allow_comm)) {
        auto *d = (PortHandleData *)r->u.custom.data;
        if (!d || !d->ch) return ST_INVALID_HANDLE;
        out = d->ch;
        return ST_OK;
    }
    return ST_OBJECT_TYPE_MISMATCH;
}

static NTSTATUS get_port_checked(HANDLE h, bool allow_conn, bool allow_comm, DWORD req_right,
                                 std::shared_ptr<PortChannel> &out)
{
    DWORD granted = 0;
    NTSTATUS st = get_port_chan(h, allow_conn, allow_comm, out, &granted);
    if (st) return st;
    if (!tt_rights_all(granted, req_right)) return ST_ACCESS_DENIED;
    return ST_OK;
}

/* the object-manager path an LPC/ALPC connection port was created with (NtQueryObject's ObjectNameInformation) */
bool port_object_name(const tt_object *o, std::u16string &out)
{
    int k = o->type == TT_OBJ_CUSTOM ? o->u.custom.kind : 0;
    if (k != KIND_PORT_CONN && k != KIND_PORT_WAITABLE && k != KIND_PORT_COMM) return false;
    auto *d = (PortHandleData *)o->u.custom.data;
    if (d && d->ch) out = d->ch->name;
    return true;
}

static HANDLE alloc_port_handle_obj(std::shared_ptr<PortChannel> ch, int kind, ULONG oa_attrs, tt_object **out_obj)
{
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return nullptr;
    auto *d = new (std::nothrow) PortHandleData{ std::move(ch) };
    if (!d) { tt_object_release(o); return nullptr; }
    o->u.custom.kind = kind;
    o->u.custom.data = d;
    o->u.custom.destroy = port_handle_destroy;
    if (out_obj) __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE h = tt_handle_alloc_flags_access(o, (oa_attrs & 2 /* OBJ_INHERIT */) ? 1u : 0u, PORT_ALL_ACCESS);
    if (!h) {
        if (out_obj) tt_object_release(o);
        tt_object_release(o);
        return nullptr;
    }
    if (out_obj) *out_obj = o;
    return h;
}

HANDLE alloc_port_handle(std::shared_ptr<PortChannel> ch, int kind, ULONG oa_attrs)
{
    return alloc_port_handle_obj(std::move(ch), kind, oa_attrs, nullptr);
}

CLIENT_ID_ current_cid()
{
    if (__builtin_expect(tt_thread_has_teb(), 1)) {
        uint8_t *teb = tt_teb();
        DWORD pid = (DWORD)*(volatile ULONG_PTR *)(teb + TEB_ClientId);
        DWORD tid = (DWORD)*(volatile ULONG_PTR *)(teb + TEB_ClientId + sizeof(ULONG_PTR));
        return { (HANDLE)(uintptr_t)pid, (HANDLE)(uintptr_t)tid };
    }
    return { (HANDLE)(uintptr_t)tt_win_id(tt_self_pid()), (HANDLE)(uintptr_t)tt_win_id((uint32_t)syscall(SYS_gettid)) };
}

int cond_wait_deadline(pthread_cond_t *cv, pthread_mutex_t *mu, const struct timespec *deadline)
{
    int64_t dl = -1;
    if (deadline) {
        constexpr int64_t kMaxSec = (INT64_MAX - 999999999LL) / 1000000000LL;
        dl = (int64_t)deadline->tv_sec >= kMaxSec ? INT64_MAX
           : (int64_t)deadline->tv_sec * 1000000000LL + (int64_t)deadline->tv_nsec;
    }
    return tt_cond_wait_look(cv, mu, dl) ? 0 : ETIMEDOUT;
}

#if !TT_64
struct PORT_MESSAGE64_ {
    union { struct { USHORT DataLength; USHORT TotalLength; } s1; ULONG Length; } u1;
    union { struct { USHORT Type; USHORT DataInfoOffset; } s2; ULONG ZeroInit; } u2;
    uint64_t UniqueProcess;
    uint64_t UniqueThread;
    ULONG MessageId;
    ULONG Pad;
    uint64_t ClientViewSize;
};
static_assert(sizeof(PORT_MESSAGE64_) == 40, "PORT_MESSAGE64 size");
#endif

NTSTATUS copy_port_msg_in(const PORT_MESSAGE_ *src, SIZE_T max_len, PortMsg &out)
{
    NTSTATUS st = 0;
    if (!probe_rd(src, sizeof *src, &st)) return st;
    PORT_MESSAGE_ h32{};
    if (!tt_peek_copy(&h32, src, sizeof h32)) return ST_ACCESS_VIOLATION;
    USHORT dlen = h32.u1.s1.DataLength;
    USHORT tlen = h32.u1.s1.TotalLength;
#if !TT_64
    if (tlen >= sizeof(PORT_MESSAGE64_) && tlen - sizeof(PORT_MESSAGE64_) == dlen) {
        if (tlen > max_len) return ST_INVALID_PARAMETER;
        if (!probe_rd(src, sizeof(PORT_MESSAGE64_), &st)) return st;
        PORT_MESSAGE64_ h64{};
        if (!tt_peek_copy(&h64, src, sizeof h64)) return ST_ACCESS_VIOLATION;
        out.hdr.u1.s1.DataLength = dlen;
        out.hdr.u1.s1.TotalLength = tlen;
        out.hdr.u2.ZeroInit = h64.u2.ZeroInit;
        out.hdr.ClientId.UniqueProcess = (HANDLE)(uintptr_t)h64.UniqueProcess;
        out.hdr.ClientId.UniqueThread = (HANDLE)(uintptr_t)h64.UniqueThread;
        out.hdr.MessageId = h64.MessageId;
        out.hdr.ClientViewSize = (SIZE_T)h64.ClientViewSize;
        out.is_msg64 = true;
        if (dlen) {
            if (!probe_rd((const BYTE *)src + sizeof(PORT_MESSAGE64_), dlen, &st)) return st;
            if (!tt::try_vec_grow(out.payload, dlen)) return ST_NO_MEMORY;
            out.payload.resize(dlen);
            if (!tt_peek_copy(out.payload.data(), (const BYTE *)src + sizeof(PORT_MESSAGE64_), dlen)) return ST_ACCESS_VIOLATION;
        }
        return ST_OK;
    }
#endif
    out.hdr = h32;
    out.is_msg64 = false;
    if (tlen < sizeof(PORT_MESSAGE_) || dlen > tlen - sizeof(PORT_MESSAGE_)) return ST_INVALID_PARAMETER;
    if (tlen > max_len) return ST_INVALID_PARAMETER;
    if (dlen) {
        if (!probe_rd((const BYTE *)src + sizeof(PORT_MESSAGE_), dlen, &st)) return st;
        if (!tt::try_vec_grow(out.payload, dlen)) return ST_NO_MEMORY;
        out.payload.resize(dlen);
        if (!tt_peek_copy(out.payload.data(), (const BYTE *)src + sizeof(PORT_MESSAGE_), dlen)) return ST_ACCESS_VIOLATION;
    }
    return ST_OK;
}

NTSTATUS copy_alpc_send_msg_in(const PORT_MESSAGE_ *src, SIZE_T max_len, PortMsg &out)
{
    NTSTATUS st = 0;
    PORT_MESSAGE_ hdr{};
    if (!tt_peek_copy(&hdr, src, sizeof hdr)) return ST_ACCESS_VIOLATION;
    USHORT dlen = hdr.u1.s1.DataLength;
#if TT_64
    USHORT tlen = hdr.u1.s1.TotalLength;
    if ((SIZE_T)tlen != sizeof(PORT_MESSAGE_) + dlen) return ST_INVALID_PARAMETER;
    if (tlen > max_len) return ST_PORT_MESSAGE_TOO_LONG;
    out.hdr = hdr;
#else
    /* WoW64 wow64.dll!whNtAlpcSendWaitReceivePort thunks 24-byte PORT_MESSAGE32
     * into 40-byte PORT_MESSAGE64 using DataLength alone (recomputing TotalLength64 =
     * 40 + DataLength and ignoring 32-bit TotalLength). */
    const SIZE_T max_allowed = std::min<SIZE_T>(max_len, 0xFFEFu);
    if (sizeof(PORT_MESSAGE_) + (SIZE_T)dlen > max_allowed) return ST_PORT_MESSAGE_TOO_LONG;
    out.hdr = hdr;
    out.hdr.u1.s1.TotalLength = (USHORT)(sizeof(PORT_MESSAGE_) + dlen);
#endif
    out.is_msg64 = false;
    if (dlen) {
        if (!probe_rd((const BYTE *)src + sizeof(PORT_MESSAGE_), dlen, &st)) return st;
        if (!tt::try_vec_grow(out.payload, dlen)) return ST_NO_MEMORY;
        out.payload.resize(dlen);
        if (!tt_peek_copy(out.payload.data(), (const BYTE *)src + sizeof(PORT_MESSAGE_), dlen)) return ST_ACCESS_VIOLATION;
    }
    return ST_OK;
}

NTSTATUS copy_port_msg_out(const PortMsg &msg, PORT_MESSAGE_ *dst, SIZE_T *buf_sz_inout)
{
    NTSTATUS st = 0;
#if !TT_64
    if (msg.is_msg64) {
        SIZE_T need = sizeof(PORT_MESSAGE64_) + msg.payload.size();
        if (buf_sz_inout) {
            SIZE_T avail = 0;
            if (!probe_rd(buf_sz_inout, sizeof avail, &st) || !probe_wr(buf_sz_inout, sizeof avail, &st)) return st;
            if (!tt_peek_copy(&avail, buf_sz_inout, sizeof avail) || !tt_poke_copy(buf_sz_inout, &need, sizeof need))
                return ST_ACCESS_VIOLATION;
            if (avail < need) return ST_BUFFER_TOO_SMALL;
        }
        if (!probe_wr(dst, need, &st)) return st;
        PORT_MESSAGE64_ h64{};
        h64.u1.s1.DataLength = (USHORT)msg.payload.size();
        h64.u1.s1.TotalLength = (USHORT)need;
        h64.u2.ZeroInit = msg.hdr.u2.ZeroInit;
        h64.UniqueProcess = (uint64_t)(uintptr_t)msg.hdr.ClientId.UniqueProcess;
        h64.UniqueThread = (uint64_t)(uintptr_t)msg.hdr.ClientId.UniqueThread;
        h64.MessageId = msg.hdr.MessageId;
        h64.ClientViewSize = (uint64_t)msg.hdr.ClientViewSize;
        if (!tt_poke_copy(dst, &h64, sizeof h64) ||
            (!msg.payload.empty() && !tt_poke_copy((BYTE *)dst + sizeof(PORT_MESSAGE64_), msg.payload.data(), msg.payload.size())))
            return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
#endif
    SIZE_T need = sizeof(PORT_MESSAGE_) + msg.payload.size();
    if (buf_sz_inout) {
        SIZE_T avail = 0;
        if (!probe_rd(buf_sz_inout, sizeof avail, &st) || !probe_wr(buf_sz_inout, sizeof avail, &st)) return st;
        if (!tt_peek_copy(&avail, buf_sz_inout, sizeof avail) || !tt_poke_copy(buf_sz_inout, &need, sizeof need))
            return ST_ACCESS_VIOLATION;
        if (avail < need) return ST_BUFFER_TOO_SMALL;
    }
    if (!probe_wr(dst, need, &st)) return st;
    PORT_MESSAGE_ hdr = msg.hdr;
    hdr.u1.s1.DataLength = (USHORT)msg.payload.size();
    hdr.u1.s1.TotalLength = (USHORT)need;
    if (!tt_poke_copy(dst, &hdr, sizeof hdr) ||
        (!msg.payload.empty() && !tt_poke_copy((BYTE *)dst + sizeof(PORT_MESSAGE_), msg.payload.data(), msg.payload.size())))
        return ST_ACCESS_VIOLATION;
    return ST_OK;
}

NTSTATUS create_port_common(HANDLE *out, const OA_ *oa, SIZE_T max_conn, SIZE_T max_msg,
                            bool is_alpc, bool is_waitable, ULONG port_flags)
{
    port_drain_retired();
    NTSTATUS st = 0;
    if (!probe_wr(out, sizeof *out, &st)) return st;
    OA_ oa_copy{};
    std::u16string name;
    bool has_name = false;
    if (!read_oa_name_impl(oa, oa_copy, name, has_name, &st, true, true)) return st;
    if (oa && (oa_copy.Attributes & 0x10u /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return ST_PRIVILEGE_NOT_HELD;
    std::vector<BYTE> sd;
    if ((st = tt_sd_for_new(oa_copy.SecurityDescriptor, TT_OBJ_CUSTOM, KIND_PORT_CONN, &sd))) return st;

    constexpr size_t pc_probe = sizeof(PortChannel) + tt::detail::kTrySharedCtrlSize +
        (sizeof(PortMsg) > 512u ? sizeof(PortMsg) : 512u) + 32u * sizeof(void *);
    auto ch = tt::try_alloc_probe(pc_probe) ? tt::try_make_shared<PortChannel>() : std::shared_ptr<PortChannel>{};
    if (!ch) return ST_NO_MEMORY;
    ch->sd = std::move(sd);
    ch->is_alpc = is_alpc;
    ch->is_conn_port = true;
    ch->is_waitable = is_waitable;
    ch->port_flags = port_flags;
    constexpr SIZE_T MAX_PORT_TOTAL = 0xFFFFu;
    const SIZE_T max_alpc_total = (!TT_64 && is_alpc) ? 0xFFEFu : MAX_PORT_TOTAL;
    constexpr SIZE_T MAX_CONN_DATA = MAX_PORT_TOTAL - sizeof(PORT_MESSAGE_);
    ch->max_conn_info = max_conn ? std::min<SIZE_T>(max_conn, MAX_CONN_DATA) : 256;
    ch->max_msg_len = max_msg ? std::min<SIZE_T>(max_msg, max_alpc_total) : max_alpc_total;
    ch->name = name;

    if (has_name) {
        std::u16string key = fold_ci(name);
        tt::SysvScopedLock l(g_port_reg_lock);
        auto it = g_port_registry.find(key);
        if (it != g_port_registry.end()) {
            if (!it->second.expired()) return ST_OBJECT_NAME_COLLISION;
            it->second = ch;
        } else {
            if (!tt::try_hash_insert_probe(g_port_registry)) return ST_NO_MEMORY;
            g_port_registry.emplace(std::move(key), ch);
        }
    }

    tt_object *po = nullptr;
    HANDLE h = alloc_port_handle_obj(ch, is_waitable ? KIND_PORT_WAITABLE : KIND_PORT_CONN, oa_copy.Attributes, &po);
    if (!h) return ST_NO_MEMORY;
    bool poked = tt_poke_copy(out, &h, sizeof h);
    if (!poked) tt_handle_close_if(h, po);
    tt_object_release(po);
    return poked ? ST_OK : ST_ACCESS_VIOLATION;
}

/* the port to connect to; its descriptor must give the caller PORT_CONNECT */
NTSTATUS lookup_named_port(const std::u16string &name, std::shared_ptr<PortChannel> &out)
{
    {
        tt::SysvScopedLock l(g_port_reg_lock);
        auto it = g_port_registry.find(fold_ci(name));
        if (it != g_port_registry.end()) out = it->second.lock();
    }
    if (!out) return ST_OBJECT_NAME_NOT_FOUND;
    pthread_mutex_lock(&out->mu);
    std::vector<BYTE> sd = out->sd;
    pthread_mutex_unlock(&out->mu);
    DWORD granted = 0;
    return tt_sd_buf_access_check(sd, TT_OBJ_CUSTOM, KIND_PORT_CONN, PORT_CONNECT, &granted) ? ST_ACCESS_DENIED : ST_OK;
}

NTSTATUS alpc_connect_common(HANDLE *out, const std::u16string &name, const OA_ *client_oa,
                             const ALPC_PORT_ATTRIBUTES_ *port_attr, DWORD flags,
                             PORT_MESSAGE_ *conn_msg, SIZE_T *conn_msg_sz,
                             const int64_t *timeout)
{
    (void)flags;
    port_drain_retired();
    NTSTATUS st = 0;
    OA_ oa_copy{}; std::u16string unused; bool has_unused = false;
    if (!read_oa_name_impl(client_oa, oa_copy, unused, has_unused, &st, true, true)) return st;
    ALPC_PORT_ATTRIBUTES_ pa{};
    ULONG sqos_level = 2;
    bool sqos_dynamic = true;
    bool sqos_eff_only = false;
    if (port_attr) {
        if (!probe_rd(port_attr, sizeof *port_attr, &st)) return st;
        if (!tt_peek_copy(&pa, port_attr, sizeof pa)) return ST_ACCESS_VIOLATION;
        if (pa.QosLength != 0) {
            if (pa.QosLength != sizeof(ALPC_SECURITY_QOS_) || pa.QosImpersonationLevel > 3u)
                return ST_INVALID_PARAMETER;
            sqos_level = pa.QosImpersonationLevel;
            sqos_dynamic = (pa.QosContextTrackingMode != 0);
            sqos_eff_only = (pa.QosEffectiveOnly != 0);
        }
    }
    struct timespec deadline{};
    bool has_deadline = false;
    int64_t tv = 0;
    if (timeout) {
        if (!tt_probe_read_i64((const LONGLONG *)timeout, &tv, &st)) return st;
        has_deadline = nt_timeout_to_mono(tv, deadline);
    }
    if (conn_msg_sz && (!probe_rd(conn_msg_sz, sizeof(SIZE_T), &st) || !probe_wr(conn_msg_sz, sizeof(SIZE_T), &st))) return st;
    if (name.empty()) return ST_OBJECT_NAME_INVALID;

    auto trace_port_fail = [&](NTSTATUS code) {
        if (__builtin_expect(tt_debug >= 2, 0)) {
            char nb[128];
            size_t n = 0;
            for (char16_t c : name) { if (n + 1 >= sizeof(nb)) break; nb[n++] = (c >= 0x20 && c < 0x7f) ? (char)c : '?'; }
            nb[n] = '\0';
            TT_TRACE("NtAlpcConnectPort('%s') failed st=0x%08x\n", nb, (unsigned)code);
        }
    };
    PortWaitGuard wg;
    std::shared_ptr<PortChannel> srv;
    if ((st = lookup_named_port(name, srv))) { trace_port_fail(st); return st; }
    constexpr size_t pc_probe = sizeof(PortChannel) + tt::detail::kTrySharedCtrlSize +
        (sizeof(PortMsg) > 512u ? sizeof(PortMsg) : 512u) + 32u * sizeof(void *);
    auto client_ch = tt::try_alloc_probe(pc_probe) ? tt::try_make_shared<PortChannel>() : std::shared_ptr<PortChannel>{};
    if (!client_ch) { trace_port_fail(ST_NO_MEMORY); return ST_NO_MEMORY; }
    PortWaitState *ws = wg.arm_new();
    if (!ws) { trace_port_fail(ST_NO_MEMORY); return ST_NO_MEMORY; }
    client_ch->is_alpc = true;
    client_ch->port_flags = pa.Flags;
    client_ch->server = srv;
    client_ch->max_msg_len = srv->max_msg_len;
    client_ch->max_section_size = pa.MaxSectionSize;
    client_ch->max_view_size = pa.MaxViewSize;
    {
        tt::NoSuspend ns;
        ws->peer = std::move(srv);
        ws->ch = std::move(client_ch);
    }
    ULONG mid = __atomic_fetch_add(&g_next_msg_id, 1, __ATOMIC_RELAXED);

    PortMsg req{};
    if (conn_msg) {
        if ((st = copy_port_msg_in(conn_msg, ws->peer->max_msg_len, req))) return st;
    } else {
        req.hdr.u1.s1.TotalLength = sizeof(PORT_MESSAGE_);
    }
    req.hdr.u2.s2.Type = LPC_CONNECTION_REQUEST;
    req.hdr.ClientId = current_cid();
    req.hdr.MessageId = mid;
    req.reply_chan = ws->ch;

    {
        tt::NoSuspend ns;
        void *ctok = port_capture_client_token(sqos_level, sqos_eff_only);
        if (!ctok) { trace_port_fail(ST_NO_MEMORY); return ST_NO_MEMORY; }
        tt_sec_ref_pipe_token(ctok);
        if (!port_set_client_sqos(ws->ch.get(), sqos_level, sqos_dynamic, sqos_eff_only, ctok)) {
            tt_sec_release_pipe_token(ctok);
            trace_port_fail(ST_NO_MEMORY);
            return ST_NO_MEMORY;
        }
        if (!port_record_msg_token(ws->peer.get(), mid, req.hdr.ClientId, ctok)) {
            trace_port_fail(ST_NO_MEMORY);
            return ST_NO_MEMORY;
        }
        ws->connect_mid = mid;
    }

    {
        tt::SysvScopedLock slk(ws->peer->mu);
        if (ws->peer->disconnected) {
            ws->connect_mid = 0;
            slk.unlock();
            port_erase_msg_token(ws->peer.get(), mid);
            trace_port_fail(ST_PORT_DISCONNECTED);
            return ST_PORT_DISCONNECTED;
        }
        size_t need = 0, q_need = 0;
        const bool need_pc = ws->peer->pending_connects.find(mid) == ws->peer->pending_connects.end();
        if ((need_pc && !tt::hash_insert_probe_bytes(ws->peer->pending_connects, &need)) ||
            !tt::deque_push_probe_bytes(ws->peer->inbox, 1u, &q_need) ||
            __builtin_add_overflow(need, q_need, &need) ||
            (need && !tt::try_alloc_probe(need))) {
            ws->connect_mid = 0;
            slk.unlock();
            port_erase_msg_token(ws->peer.get(), mid);
            trace_port_fail(ST_NO_MEMORY);
            return ST_NO_MEMORY;
        }
        ws->peer->pending_connects[mid] = ws->ch;
        ws->peer->queue(std::move(req));
    }

    bool ok = false;
    std::vector<BYTE> reply_data;
    {
        tt::SysvScopedLock clk(ws->ch->mu);
        while (!ws->ch->completed && !ws->ch->rejected && !ws->ch->disconnected) {
            if (tt_process_only_exiter()) {
                clk.unlock();
                {
                    tt::SysvScopedLock slk(ws->peer->mu);
                    ws->peer->pending_connects.erase(mid);
                    ws->connect_mid = 0;
                }
                port_erase_msg_token(ws->peer.get(), mid);
                trace_port_fail(ST_PORT_DISCONNECTED);
                return ST_PORT_DISCONNECTED;
            }
            int rc = cond_wait_deadline(&ws->ch->cv, &ws->ch->mu, has_deadline ? &deadline : nullptr);
            if (rc == ETIMEDOUT) {
                clk.unlock();
                {
                    tt::SysvScopedLock slk(ws->peer->mu);
                    ws->peer->pending_connects.erase(mid);
                    ws->connect_mid = 0;
                }
                port_erase_msg_token(ws->peer.get(), mid);
                trace_port_fail(ST_TIMEOUT);
                return port_timed_out(tv);
            }
        }
        ok = ws->ch->accepted && !ws->ch->rejected && !ws->ch->disconnected;
        reply_data = ws->ch->connect_reply_data;
        ws->connect_mid = 0;
    }

    if (!ok) { trace_port_fail(ST_PORT_CONNECTION_REFUSED); return ST_PORT_CONNECTION_REFUSED; }
    if (conn_msg && !reply_data.empty()) {
        PortMsg rep{};
        rep.hdr.u2.s2.Type = LPC_REPLY;
        rep.hdr.MessageId = mid;
        rep.payload = std::move(reply_data);
        if ((st = copy_port_msg_out(rep, conn_msg, conn_msg_sz))) return st;
    }
    if (!probe_wr(out, sizeof(HANDLE), &st)) return st;
    tt_object *po = nullptr;
    HANDLE h = alloc_port_handle_obj(ws->ch, KIND_PORT_COMM, oa_copy.Attributes, &po);
    if (!h) return ST_NO_MEMORY;
    bool poked = tt_poke_copy(out, &h, sizeof h);
    if (!poked) tt_handle_close_if(h, po);
    tt_object_release(po);
    return poked ? ST_OK : ST_ACCESS_VIOLATION;
}

} // namespace tt_alpc

using tt_alpc::g_port_reg_lock;
using tt_alpc::g_port_registry;
using tt_alpc::g_next_msg_id;
using tt_alpc::port_disconnect_channel;
using tt_alpc::get_port_chan;
using tt_alpc::get_port_checked;
using tt_alpc::PORT_CONNECT;
using tt_alpc::alloc_port_handle;
using tt_alpc::current_cid;
using tt_alpc::cond_wait_deadline;
using tt_alpc::copy_port_msg_in;
using tt_alpc::copy_port_msg_out;
using tt_alpc::create_port_common;
using tt_alpc::lookup_named_port;
using tt_alpc::PortWaitState;
using tt_alpc::PortWaitGuard;
using tt_alpc::port_drain_retired;

/* security_objects.cpp: a connection port's descriptor */
void tt_port_get_sd(const tt_object *o, std::vector<BYTE> *out)
{
    if (!o || o->type != TT_OBJ_CUSTOM ||
        (o->u.custom.kind != KIND_PORT_CONN && o->u.custom.kind != KIND_PORT_COMM && o->u.custom.kind != KIND_PORT_WAITABLE) ||
        !o->u.custom.data)
        return;
    auto *ch = ((tt_alpc::PortHandleData *)o->u.custom.data)->ch.get();
    if (!ch) return;
    pthread_mutex_lock(&ch->mu);
    *out = ch->sd;
    pthread_mutex_unlock(&ch->mu);
}
void tt_port_set_sd(tt_object *o, const std::vector<BYTE> &sd)
{
    if (!o || o->type != TT_OBJ_CUSTOM ||
        (o->u.custom.kind != KIND_PORT_CONN && o->u.custom.kind != KIND_PORT_COMM && o->u.custom.kind != KIND_PORT_WAITABLE) ||
        !o->u.custom.data)
        return;
    auto *ch = ((tt_alpc::PortHandleData *)o->u.custom.data)->ch.get();
    if (!ch) return;
    pthread_mutex_lock(&ch->mu);
    ch->sd = sd;
    pthread_mutex_unlock(&ch->mu);
}

/* ---- LPC syscalls ---- */
static WINAPI NTSTATUS tt_NtCreatePort(HANDLE *out, const OA_ *oa, ULONG max_conn_info, ULONG max_msg_len, ULONG *reserved)
{
    (void)reserved;
    return create_port_common(out, oa, max_conn_info, max_msg_len, false, false, 0);
}

static WINAPI NTSTATUS tt_NtSecureConnectPort(HANDLE *out, const UNICODE_STRING *port_name, void *qos,
                                              void *client_view, void *server_sid, void *server_view,
                                              ULONG *max_msg_len, void *conn_info, ULONG *conn_info_len)
{
    (void)client_view; (void)server_sid; (void)server_view;
    port_drain_retired();
    NTSTATUS st = 0;
    if (!probe_wr(out, sizeof *out, &st)) return st;
    ULONG sqos_level = 2;
    bool sqos_dynamic = true;
    bool sqos_eff_only = false;
    if (qos) {
        if (!probe_rd(qos, sizeof(tt_alpc::ALPC_SECURITY_QOS_), &st)) return st;
        tt_alpc::ALPC_SECURITY_QOS_ sq{};
        if (!tt_peek_copy(&sq, qos, sizeof sq)) return ST_ACCESS_VIOLATION;
        if ((sq.Length != 0 && sq.Length != sizeof sq) || sq.ImpersonationLevel > 3u)
            return ST_INVALID_PARAMETER;
        sqos_level = sq.ImpersonationLevel;
        sqos_dynamic = (sq.ContextTrackingMode != 0);
        sqos_eff_only = (sq.EffectiveOnly != 0);
    }
    if (max_msg_len && !probe_wr(max_msg_len, sizeof *max_msg_len, &st)) return st;
    ULONG clen = 0;
    if (conn_info_len) {
        if (!probe_rd(conn_info_len, sizeof clen, &st) || !probe_wr(conn_info_len, sizeof clen, &st)) return st;
        if (!tt_peek_copy(&clen, conn_info_len, sizeof clen)) return ST_ACCESS_VIOLATION;
        if (clen && !conn_info) return ST_ACCESS_VIOLATION;
        if (clen && !probe_wr(conn_info, clen, &st)) return st;   /* STATUS_GUARD_PAGE_VIOLATION stays */
    }
    std::u16string name;
    if (!read_us(port_name, name, &st)) return st;
    if (name.empty()) return ST_OBJECT_NAME_INVALID;

    auto trace_lpc_fail = [&](NTSTATUS code) {
        if (__builtin_expect(tt_debug >= 2, 0)) {
            char nb[128];
            size_t n = 0;
            for (char16_t c : name) { if (n + 1 >= sizeof(nb)) break; nb[n++] = (c >= 0x20 && c < 0x7f) ? (char)c : '?'; }
            nb[n] = '\0';
            TT_TRACE("NtConnectPort('%s') failed st=0x%08x\n", nb, (unsigned)code);
        }
    };
    PortWaitGuard wg;
    std::shared_ptr<PortChannel> srv;
    if ((st = lookup_named_port(name, srv))) { trace_lpc_fail(st); return st; }
    constexpr size_t pc_probe = sizeof(PortChannel) + tt::detail::kTrySharedCtrlSize +
        (sizeof(PortMsg) > 512u ? sizeof(PortMsg) : 512u) + 32u * sizeof(void *);
    auto client_ch = tt::try_alloc_probe(pc_probe) ? tt::try_make_shared<PortChannel>() : std::shared_ptr<PortChannel>{};
    if (!client_ch) { trace_lpc_fail(ST_NO_MEMORY); return ST_NO_MEMORY; }
    PortWaitState *ws = wg.arm_new();
    if (!ws) { trace_lpc_fail(ST_NO_MEMORY); return ST_NO_MEMORY; }
    client_ch->server = srv;
    client_ch->max_msg_len = srv->max_msg_len;
    {
        tt::NoSuspend ns;
        ws->peer = std::move(srv);
        ws->ch = std::move(client_ch);
    }
    ULONG mid = __atomic_fetch_add(&g_next_msg_id, 1, __ATOMIC_RELAXED);

    PortMsg req{};
    SIZE_T max_ci = std::min<SIZE_T>(ws->peer->max_conn_info, 0xFFFFu - sizeof(PORT_MESSAGE_));
    req.hdr.u1.s1.DataLength = (USHORT)std::min<SIZE_T>(clen, max_ci);
    req.hdr.u1.s1.TotalLength = (USHORT)(sizeof(PORT_MESSAGE_) + req.hdr.u1.s1.DataLength);
    req.hdr.u2.s2.Type = LPC_CONNECTION_REQUEST;
    req.hdr.ClientId = current_cid();
    req.hdr.MessageId = mid;
    if (req.hdr.u1.s1.DataLength && conn_info) {
        if (!tt::try_vec_grow(req.payload, req.hdr.u1.s1.DataLength)) { trace_lpc_fail(ST_NO_MEMORY); return ST_NO_MEMORY; }
        req.payload.resize(req.hdr.u1.s1.DataLength);
        if (!tt_peek_copy(req.payload.data(), conn_info, req.hdr.u1.s1.DataLength)) return ST_ACCESS_VIOLATION;
    }
    req.reply_chan = ws->ch;

    {
        tt::NoSuspend ns;
        void *ctok = tt_alpc::port_capture_client_token(sqos_level, sqos_eff_only);
        if (!ctok) { trace_lpc_fail(ST_NO_MEMORY); return ST_NO_MEMORY; }
        tt_sec_ref_pipe_token(ctok);
        if (!tt_alpc::port_set_client_sqos(ws->ch.get(), sqos_level, sqos_dynamic, sqos_eff_only, ctok)) {
            tt_sec_release_pipe_token(ctok);
            trace_lpc_fail(ST_NO_MEMORY);
            return ST_NO_MEMORY;
        }
        if (!tt_alpc::port_record_msg_token(ws->peer.get(), mid, req.hdr.ClientId, ctok)) {
            trace_lpc_fail(ST_NO_MEMORY);
            return ST_NO_MEMORY;
        }
        ws->connect_mid = mid;
    }

    {
        tt::SysvScopedLock slk(ws->peer->mu);
        if (ws->peer->disconnected) {
            ws->connect_mid = 0;
            slk.unlock();
            tt_alpc::port_erase_msg_token(ws->peer.get(), mid);
            trace_lpc_fail(ST_PORT_DISCONNECTED);
            return ST_PORT_DISCONNECTED;
        }
        size_t need = 0, q_need = 0;
        const bool need_pc = ws->peer->pending_connects.find(mid) == ws->peer->pending_connects.end();
        if ((need_pc && !tt::hash_insert_probe_bytes(ws->peer->pending_connects, &need)) ||
            !tt::deque_push_probe_bytes(ws->peer->inbox, 1u, &q_need) ||
            __builtin_add_overflow(need, q_need, &need) ||
            (need && !tt::try_alloc_probe(need))) {
            ws->connect_mid = 0;
            slk.unlock();
            tt_alpc::port_erase_msg_token(ws->peer.get(), mid);
            trace_lpc_fail(ST_NO_MEMORY);
            return ST_NO_MEMORY;
        }
        ws->peer->pending_connects[mid] = ws->ch;
        ws->peer->queue(std::move(req));
    }

    /* Wait for server NtAcceptConnectPort + NtCompleteConnectPort */
    bool ok = false;
    std::vector<BYTE> reply_data;
    {
        tt::SysvScopedLock clk(ws->ch->mu);
        while (!ws->ch->completed && !ws->ch->rejected && !ws->ch->disconnected) {
            if (tt_process_only_exiter()) {
                clk.unlock();
                {
                    tt::SysvScopedLock slk(ws->peer->mu);
                    ws->peer->pending_connects.erase(mid);
                    ws->connect_mid = 0;
                }
                tt_alpc::port_erase_msg_token(ws->peer.get(), mid);
                trace_lpc_fail(ST_PORT_DISCONNECTED);
                return ST_PORT_DISCONNECTED;
            }
            tt_cond_wait_look(&ws->ch->cv, &ws->ch->mu);
        }
        ok = ws->ch->accepted && !ws->ch->rejected && !ws->ch->disconnected;
        reply_data = ws->ch->connect_reply_data;
        ws->connect_mid = 0;
    }

    if (!ok) { trace_lpc_fail(ST_PORT_CONNECTION_REFUSED); return ST_PORT_CONNECTION_REFUSED; }
    /* the wait may have been long: the caller's buffers are probed again before the results go there */
    if (conn_info_len) {
        ULONG copy_n = (ULONG)std::min<size_t>(clen, reply_data.size());
        if (copy_n && conn_info && !probe_wr(conn_info, copy_n, &st)) return st;
        if (!probe_wr(conn_info_len, sizeof copy_n, &st)) return st;
        if (copy_n && conn_info && !tt_poke_copy(conn_info, reply_data.data(), copy_n)) return ST_ACCESS_VIOLATION;
        if (!tt_poke_copy(conn_info_len, &copy_n, sizeof copy_n)) return ST_ACCESS_VIOLATION;
    }
    if (max_msg_len) {
        ULONG ml = (ULONG)ws->ch->max_msg_len;
        if (!probe_wr(max_msg_len, sizeof ml, &st)) return st;
        if (!tt_poke_copy(max_msg_len, &ml, sizeof ml)) return ST_ACCESS_VIOLATION;
    }
    if (!probe_wr(out, sizeof(HANDLE), &st)) return st;
    tt_object *po = nullptr;
    HANDLE h = tt_alpc::alloc_port_handle_obj(ws->ch, KIND_PORT_COMM, 0, &po);
    if (!h) return ST_NO_MEMORY;
    bool poked = tt_poke_copy(out, &h, sizeof h);
    if (!poked) tt_handle_close_if(h, po);
    tt_object_release(po);
    return poked ? ST_OK : ST_ACCESS_VIOLATION;
}

static WINAPI NTSTATUS tt_NtConnectPort(HANDLE *out, const UNICODE_STRING *port_name, void *qos,
                                        void *client_view, void *server_view, ULONG *max_msg_len,
                                        void *conn_info, ULONG *conn_info_len)
{
    return tt_NtSecureConnectPort(out, port_name, qos, client_view, nullptr, server_view, max_msg_len, conn_info, conn_info_len);
}

static WINAPI NTSTATUS tt_NtListenPort(HANDLE port_h, PORT_MESSAGE_ *conn_req)
{
    port_drain_retired();
    NTSTATUS pst = 0;
    if (!probe_wr(conn_req, sizeof *conn_req, &pst)) return pst;
#if !TT_64
    PORT_MESSAGE_ init_hdr{};
    if (!tt_peek_copy(&init_hdr, conn_req, sizeof init_hdr)) return ST_ACCESS_VIOLATION;
    bool want_msg64 = init_hdr.u1.s1.TotalLength >= sizeof(tt_alpc::PORT_MESSAGE64_);
#endif
    PortWaitGuard wg;
    std::shared_ptr<PortChannel> srv;
    if (NTSTATUS st = get_port_checked(port_h, true, false, PORT_CONNECT, srv)) return st;
    PortWaitState *ws = wg.arm_new();
    if (!ws) return ST_NO_MEMORY;
    {
        tt::NoSuspend ns;
        ws->ch = std::move(srv);
    }
    tt::SysvScopedLock slk(ws->ch->mu);
    for (;;) {
        for (auto it = ws->ch->inbox.begin(); it != ws->ch->inbox.end(); ++it) {
            if (it->hdr.u2.s2.Type == LPC_CONNECTION_REQUEST) {
                PortMsg m = std::move(*it);
                ws->ch->inbox.erase(it);
                slk.unlock();
#if !TT_64
                if (want_msg64) m.is_msg64 = true;
#endif
                return copy_port_msg_out(m, conn_req, nullptr);
            }
        }
        if (ws->ch->disconnected || tt_process_only_exiter()) return ST_PORT_DISCONNECTED;
        tt_cond_wait_look(&ws->ch->cv, &ws->ch->mu);
    }
}

static WINAPI NTSTATUS tt_NtAcceptConnectPort(HANDLE *out, ULONG_PTR port_ctx, PORT_MESSAGE_ *conn_req,
                                              BOOLEAN accept, void *server_view, void *client_view)
{
    (void)server_view; (void)client_view;
    port_drain_retired();
    NTSTATUS st = 0;
    if (!probe_wr(out, sizeof *out, &st)) return st;
    PortMsg parsed{};
    if (NTSTATUS pst = copy_port_msg_in(conn_req, 65535, parsed)) return pst;
    PORT_MESSAGE_ hdr = parsed.hdr;
    std::vector<BYTE> reply_data = std::move(parsed.payload);

    /* Find the pending client by MessageId across active listening ports */
    std::shared_ptr<PortChannel> client_ch;
    std::shared_ptr<PortChannel> srv;
    {
        tt::SysvScopedLock rl(g_port_reg_lock);
        for (auto &kv : g_port_registry) {
            auto p = kv.second.lock();
            if (!p) continue;
            pthread_mutex_lock(&p->mu);
            auto it = p->pending_connects.find(hdr.MessageId);
            if (it != p->pending_connects.end()) {
                client_ch = it->second.lock();
                srv = p;
                p->pending_connects.erase(it);
                pthread_mutex_unlock(&p->mu);
                break;
            }
            pthread_mutex_unlock(&p->mu);
        }
    }
    if (srv) tt_alpc::port_erase_msg_token(srv.get(), hdr.MessageId);
    if (!client_ch) return ST_INVALID_PARAMETER;

    auto reject_client = [&] {
        pthread_mutex_lock(&client_ch->mu);
        client_ch->rejected = true;
        client_ch->completed = true;
        pthread_cond_broadcast(&client_ch->cv);
        pthread_mutex_unlock(&client_ch->mu);
    };

    if (!accept) {
        reject_client();
        HANDLE nul = nullptr;
        return tt_poke_copy(out, &nul, sizeof nul) ? ST_OK : ST_ACCESS_VIOLATION;
    }

    constexpr size_t pc_probe = sizeof(PortChannel) + tt::detail::kTrySharedCtrlSize +
        ((sizeof(PortMsg) > 512u ? sizeof(PortMsg) : 512u) + 16u * sizeof(void *));
    auto server_comm = tt::try_alloc_probe(pc_probe) ? tt::try_make_shared<PortChannel>() : std::shared_ptr<PortChannel>{};
    if (!server_comm) {
        reject_client();
        return ST_NO_MEMORY;
    }
    server_comm->port_context = port_ctx;
    server_comm->max_msg_len = srv->max_msg_len;
    server_comm->peer = client_ch;
    server_comm->server = srv;

    tt_object *po = nullptr;
    HANDLE h = alloc_port_handle_obj(server_comm, KIND_PORT_COMM, 0, &po);
    if (!h) {
        reject_client();
        return ST_NO_MEMORY;
    }
    if (!tt_poke_copy(out, &h, sizeof h)) {
        tt_handle_close_if(h, po);
        tt_object_release(po);
        reject_client();
        return ST_ACCESS_VIOLATION;
    }
    tt_object_release(po);

    pthread_mutex_lock(&client_ch->mu);
    client_ch->peer = server_comm;
    client_ch->accepted = true;
    client_ch->connect_reply_data = std::move(reply_data);
    pthread_mutex_unlock(&client_ch->mu);

    return ST_OK;
}

static WINAPI NTSTATUS tt_NtCompleteConnectPort(HANDLE port_h)
{
    port_drain_retired();
    std::shared_ptr<PortChannel> ch;
    if (NTSTATUS st = get_port_checked(port_h, false, true, PORT_CONNECT, ch)) return st;
    std::shared_ptr<PortChannel> peer;
    pthread_mutex_lock(&ch->mu);
    peer = ch->peer.lock();
    pthread_mutex_unlock(&ch->mu);
    if (!peer) return ST_PORT_DISCONNECTED;
    pthread_mutex_lock(&peer->mu);
    peer->completed = true;
    pthread_cond_broadcast(&peer->cv);
    pthread_mutex_unlock(&peer->mu);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtRequestWaitReplyPort(HANDLE port_h, PORT_MESSAGE_ *req_msg, PORT_MESSAGE_ *reply_msg)
{
    port_drain_retired();
    NTSTATUS st = 0;
    if (!probe_rd(req_msg, sizeof *req_msg, &st)) return st;
    if (!probe_wr(reply_msg, sizeof *reply_msg, &st)) return st;
    PortWaitGuard wg;
    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, false, true, PORT_CONNECT, ch))) return st;
    PortWaitState *ws = wg.arm_new();
    if (!ws) return ST_NO_MEMORY;
    {
        tt::NoSuspend ns;
        ws->ch = std::move(ch);
    }
    PortMsg m;
    if ((st = copy_port_msg_in(req_msg, ws->ch->max_msg_len, m))) return st;
    ULONG mid = __atomic_fetch_add(&g_next_msg_id, 1, __ATOMIC_RELAXED);
    m.hdr.u2.s2.Type = LPC_REQUEST;
    m.hdr.ClientId = current_cid();
    m.hdr.MessageId = mid;
    m.reply_chan = ws->ch;

    {
        tt::NoSuspend ns;
        std::shared_ptr<PortChannel> peer;
        pthread_mutex_lock(&ws->ch->mu);
        peer = ws->ch->peer.lock();
        pthread_mutex_unlock(&ws->ch->mu);
        if (!peer) return ST_PORT_DISCONNECTED;
        pthread_mutex_lock(&peer->mu);
        m.port_context = peer->port_context;
        auto psrv = peer->server.lock();
        pthread_mutex_unlock(&peer->mu);
        ws->peer = psrv ? std::move(psrv) : std::move(peer);
        void *mtok = tt_alpc::port_capture_for_channel(ws->ch.get());
        if (!mtok) return ST_NO_MEMORY;
        if (!tt_alpc::port_record_msg_token(ws->peer.get(), mid, m.hdr.ClientId, mtok)) return ST_NO_MEMORY;
        bool ok;
        {
            tt::SysvScopedLock clk(ws->ch->mu);
            if ((ok = tt::try_hash_insert_probe(ws->ch->waiting_replies))) {
                ws->ch->waiting_replies.insert(mid);   /* before the request goes: the reply may come at once */
                ws->reply_mid = mid;
            }
        }
        if (!ok) { tt_alpc::port_erase_msg_token(ws->peer.get(), mid); return ST_NO_MEMORY; }
    }
    bool gone = false, oom = false;
    {
        tt::SysvScopedLock tlk(ws->peer->mu);
        gone = ws->peer->disconnected;
        size_t need = 0;
        oom = !gone && !(tt::hash_insert_probe_bytes(ws->peer->pending_replies, &need) && tt::try_deque_push_ok(ws->peer->inbox, need));
        if (!gone && !oom) {
            ws->peer->pending_replies[mid] = ws->ch;
            ws->peer->queue(std::move(m));
        }
    }
    if (gone || oom) {
        tt_alpc::port_erase_msg_token(ws->peer.get(), mid);
        tt::SysvScopedLock clk(ws->ch->mu);
        ws->ch->stop_waiting(mid);
        ws->reply_mid = 0;
        return gone ? ST_PORT_DISCONNECTED : ST_NO_MEMORY;
    }

    tt::SysvScopedLock clk(ws->ch->mu);
    for (;;) {
        auto it = ws->ch->replies.find(mid);
        if (it != ws->ch->replies.end()) {
            PortMsg rep = std::move(it->second);
            ws->ch->stop_waiting(mid);
            ws->reply_mid = 0;
            clk.unlock();
            return copy_port_msg_out(rep, reply_msg, nullptr);
        }
        /* the server closed its connection port with the request still queued (port_disconnect_channel) */
        if (ws->ch->aborted_replies.count(mid) || !ws->ch->waiting_replies.count(mid) || ws->ch->disconnected || tt_process_only_exiter()) {
            ws->ch->stop_waiting(mid);
            clk.unlock();
            {
                tt::SysvScopedLock tlk(ws->peer->mu);
                ws->peer->pending_replies.erase(mid);   /* (our own side went: the server's entry would stay) */
                ws->reply_mid = 0;
            }
            tt_alpc::port_erase_msg_token(ws->peer.get(), mid);
            return ST_PORT_DISCONNECTED;
        }
        tt_cond_wait_look(&ws->ch->cv, &ws->ch->mu);
    }
}

static WINAPI __attribute__((noinline)) NTSTATUS nt_reply_port_body(HANDLE port_h, PORT_MESSAGE_ *reply_msg)
{
    std::shared_ptr<PortChannel> ch;
    if (NTSTATUS st = get_port_checked(port_h, true, true, PORT_CONNECT, ch)) return st;
    PortMsg m;
    if (NTSTATUS st = copy_port_msg_in(reply_msg, ch->max_msg_len, m)) return st;
    m.hdr.u2.s2.Type = LPC_REPLY;
    std::shared_ptr<PortChannel> target, srv;
    pthread_mutex_lock(&ch->mu);
    auto rit = ch->pending_replies.find(m.hdr.MessageId);
    if (rit != ch->pending_replies.end()) {
        target = rit->second.lock();
        ch->pending_replies.erase(rit);
    } else {
        target = ch->peer.lock();
        srv = ch->server.lock();
    }
    pthread_mutex_unlock(&ch->mu);
    if (srv) {
        pthread_mutex_lock(&srv->mu);
        srv->pending_replies.erase(m.hdr.MessageId);
        pthread_mutex_unlock(&srv->mu);
    }
    tt_alpc::port_erase_msg_token(ch.get(), m.hdr.MessageId);
    if (srv) tt_alpc::port_erase_msg_token(srv.get(), m.hdr.MessageId);
    if (!target) return ST_PORT_DISCONNECTED;
    pthread_mutex_lock(&target->mu);
    if (target->disconnected) { pthread_mutex_unlock(&target->mu); return ST_PORT_DISCONNECTED; }
    ULONG mid = m.hdr.MessageId;
    bool kept = target->put_reply(mid, std::move(m));
    if (kept) pthread_cond_broadcast(&target->cv);
    pthread_mutex_unlock(&target->mu);
    return kept ? ST_OK : ST_REPLY_MESSAGE_MISMATCH;
}

static WINAPI TT_NOSP NTSTATUS tt_NtReplyPort(HANDLE port_h, PORT_MESSAGE_ *reply_msg)
{
    port_drain_retired();
    NTSTATUS pst = 0;
    if (!probe_rd(reply_msg, sizeof *reply_msg, &pst)) return pst;
    return nt_reply_port_body(port_h, reply_msg);
}

static WINAPI NTSTATUS tt_NtReplyWaitReceivePortEx(HANDLE port_h, ULONG_PTR *port_ctx_out, PORT_MESSAGE_ *reply_msg,
                                                   PORT_MESSAGE_ *recv_msg, const int64_t *timeout)
{
    port_drain_retired();
    NTSTATUS st = 0;
    if (port_ctx_out && !probe_wr(port_ctx_out, sizeof *port_ctx_out, &st)) return st;
    if (reply_msg && !probe_rd(reply_msg, sizeof *reply_msg, &st)) return st;
    if (!probe_wr(recv_msg, sizeof *recv_msg, &st)) return st;
    struct timespec deadline{};
    bool has_deadline = false;
    int64_t tv = 0;
    if (timeout) {
        if (!tt_probe_read_i64((const LONGLONG *)timeout, &tv, &st)) return st;
        has_deadline = nt_timeout_to_mono(tv, deadline);
    }
    PortWaitGuard wg;
    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, true, true, PORT_CONNECT, ch))) return st;
    PortWaitState *ws = wg.arm_new();
    if (!ws) return ST_NO_MEMORY;
    {
        tt::NoSuspend ns;
        ws->ch = std::move(ch);
    }
    if (reply_msg) {
        if (NTSTATUS rst = tt_NtReplyPort(port_h, reply_msg)) return rst;
    }
    PortMsg m;
    {
        tt::SysvScopedLock clk(ws->ch->mu);
        while (ws->ch->inbox.empty() && !ws->ch->disconnected && !tt_process_only_exiter()) {
            int rc = cond_wait_deadline(&ws->ch->cv, &ws->ch->mu, has_deadline ? &deadline : nullptr);
            if (rc == ETIMEDOUT) return port_timed_out(tv);
        }
        if (ws->ch->inbox.empty()) return ST_PORT_DISCONNECTED;
        m = std::move(ws->ch->inbox.front());
        ws->ch->inbox.pop_front();
    }
    tt_alpc::port_on_msg_received(ws->ch.get(), m.hdr.MessageId, m.hdr.u2.s2.Type == LPC_DATAGRAM);

    if (port_ctx_out && !tt_poke_copy(port_ctx_out, &m.port_context, sizeof m.port_context))
        return ST_ACCESS_VIOLATION;
    return copy_port_msg_out(m, recv_msg, nullptr);
}

static WINAPI NTSTATUS tt_NtReplyWaitReceivePort(HANDLE port_h, ULONG_PTR *port_ctx_out, PORT_MESSAGE_ *reply_msg, PORT_MESSAGE_ *recv_msg)
{
    return tt_NtReplyWaitReceivePortEx(port_h, port_ctx_out, reply_msg, recv_msg, nullptr);
}

static NTSTATUS port_impersonate_client(HANDLE port_h, PORT_MESSAGE_ *msg, bool alpc)
{
    NTSTATUS st = 0;
    if (!probe_rd(msg, sizeof *msg, &st)) return st;
    PORT_MESSAGE_ mhdr{};
    if (!tt_peek_copy(&mhdr, msg, sizeof mhdr)) return ST_ACCESS_VIOLATION;
    ULONG mid = mhdr.MessageId;
    CLIENT_ID_ cid = mhdr.ClientId;
#if !TT_64
    USHORT dlen = mhdr.u1.s1.DataLength, tlen = mhdr.u1.s1.TotalLength;
    if (tlen >= sizeof(tt_alpc::PORT_MESSAGE64_) && tlen - sizeof(tt_alpc::PORT_MESSAGE64_) == dlen) {
        if (!probe_rd(msg, sizeof(tt_alpc::PORT_MESSAGE64_), &st)) return st;
        tt_alpc::PORT_MESSAGE64_ h64{};
        if (!tt_peek_copy(&h64, msg, sizeof h64)) return ST_ACCESS_VIOLATION;
        mid = h64.MessageId;
        cid = { (HANDLE)(uintptr_t)h64.UniqueProcess, (HANDLE)(uintptr_t)h64.UniqueThread };
    }
#endif
    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, true, true, PORT_CONNECT, ch))) return st;
    void *tok = tt_alpc::port_lookup_msg_token(ch, mid, cid);
    if (!tok) return (alpc || ch->is_alpc) ? ST_INVALID_MESSAGE : ST_REPLY_MESSAGE_MISMATCH;
    KeepLastError keep;
    BOOL ok = tt_sec_impersonate_token(tok);
    tt_sec_release_pipe_token(tok);
    return ok ? ST_OK : ST_NO_MEMORY;
}

static WINAPI NTSTATUS tt_NtImpersonateClientOfPort(HANDLE port_h, PORT_MESSAGE_ *msg)
{
    return port_impersonate_client(port_h, msg, false);
}

static WINAPI NTSTATUS tt_NtReadRequestData(HANDLE port_h, PORT_MESSAGE_ *msg, ULONG data_idx, void *buf, ULONG len, ULONG *ret_len)
{
    (void)data_idx;
    NTSTATUS st = 0;
    if (!probe_rd(msg, sizeof *msg, &st)) return st;
    if (len && !probe_wr(buf, len, &st)) return st;
    if (ret_len && !probe_wr(ret_len, sizeof *ret_len, &st)) return st;
    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, true, true, PORT_CONNECT, ch))) return st;
    if (ret_len) { ULONG z = 0; if (!tt_poke_copy(ret_len, &z, sizeof z)) return ST_ACCESS_VIOLATION; }
    return ST_INVALID_PARAMETER;
}

static WINAPI NTSTATUS tt_NtWriteRequestData(HANDLE port_h, PORT_MESSAGE_ *msg, ULONG data_idx, void *buf, ULONG len, ULONG *ret_len)
{
    (void)data_idx;
    NTSTATUS st = 0;
    if (!probe_rd(msg, sizeof *msg, &st)) return st;
    if (len && !probe_rd(buf, len, &st)) return st;
    if (ret_len && !probe_wr(ret_len, sizeof *ret_len, &st)) return st;
    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, true, true, PORT_CONNECT, ch))) return st;
    if (ret_len) { ULONG z = 0; if (!tt_poke_copy(ret_len, &z, sizeof z)) return ST_ACCESS_VIOLATION; }
    return ST_INVALID_PARAMETER;
}

/* NtRegisterThreadTerminatePort: when the calling thread ends, the server of each port it registered receives an
 * LPC_CLIENT_DIED datagram (a server's receive loop ends its client's session on it; bug: accepted and forgotten,
 * the server waited for good). g_term_count keeps a thread's end at one load while nothing is registered. */
static pthread_mutex_t g_term_lock = PTHREAD_MUTEX_INITIALIZER;
struct term_entry { uint64_t created = 0; std::vector<std::weak_ptr<PortChannel>> ports; };   /* created: the thread's creation time, taken by the thread itself */
static std::unordered_map<uint64_t, term_entry> *g_term_ports;   /* by tt_thread::serial */
static uint32_t g_term_count;
static WINAPI NTSTATUS tt_NtRegisterThreadTerminatePort(HANDLE port_h)
{
    std::shared_ptr<PortChannel> ch;
    if (NTSTATUS st = get_port_checked(port_h, true, true, PORT_CONNECT, ch)) return st;
    uint64_t created = 0, ft[3];   /* FILETIMEs */
    typedef WINAPI BOOL (*times_fn)(HANDLE, uint64_t *, uint64_t *, uint64_t *, uint64_t *);
    static void *s_times;
    times_fn times = (times_fn)tt_cached_builtin(&s_times, "kernel32", "GetThreadTimes");
    if (!times || !times((HANDLE)(LONG_PTR)-2, &created, &ft[0], &ft[1], &ft[2])) created = 0;
    tt::SysvScopedLock l(g_term_lock);
    if (!g_term_ports) {
        g_term_ports = new (std::nothrow) std::unordered_map<uint64_t, term_entry>();
        if (!g_term_ports) return ST_NO_MEMORY;
    }
    uint64_t ser = tt_current()->serial;
    auto it = g_term_ports->find(ser);
    bool added = false;
    if (it == g_term_ports->end()) {
        if (!tt::try_hash_insert_probe(*g_term_ports)) return ST_NO_MEMORY;
        it = g_term_ports->emplace(ser, term_entry{}).first;
        added = true;
    }
    if (!tt::try_vec_grow(it->second.ports, it->second.ports.size() + 1u)) {
        if (added) g_term_ports->erase(it);
        return ST_NO_MEMORY;
    }
    it->second.created = created;
    it->second.ports.push_back(ch);
    __atomic_add_fetch(&g_term_count, 1, __ATOMIC_RELEASE);
    return ST_OK;
}
/* as thread t ends: by itself (process.cpp, process_suspend.cpp) or by TerminateThread (process_thread.cpp, on the
 * terminating thread) */
void tt_port_thread_exit(tt_thread *t)
{
    if (!__atomic_load_n(&g_term_count, __ATOMIC_ACQUIRE)) return;
    std::vector<std::weak_ptr<PortChannel>> ports;
    uint64_t created = 0;   /* LPC_CLIENT_DIED_MSG's CreateTime */
    {
        tt::SysvScopedLock l(g_term_lock);
        auto it = g_term_ports->find(t->serial);
        if (it == g_term_ports->end()) return;
        ports.swap(it->second.ports);
        created = it->second.created;
        g_term_ports->erase(it);
        __atomic_sub_fetch(&g_term_count, (uint32_t)ports.size(), __ATOMIC_RELEASE);
    }
    for (auto &wp : ports) {
        std::shared_ptr<PortChannel> ch = wp.lock(), peer, target;
        if (!ch) continue;
        pthread_mutex_lock(&ch->mu);
        peer = ch->peer.lock();
        bool own_queue = !peer && ch->is_conn_port;   /* a connection port is its own queue (as LpcRequestPort) */
        ULONG_PTR ctx = ch->port_context;
        pthread_mutex_unlock(&ch->mu);
        if (!peer && !own_queue) continue;   /* a communication port not connected (any more): nobody to tell */
        PortMsg m;
        m.payload.resize(sizeof(LONGLONG));
        memcpy(m.payload.data(), &created, sizeof(LONGLONG));
        m.hdr.u2.s2.Type = LPC_CLIENT_DIED;
        m.hdr.ClientId = { (HANDLE)(uintptr_t)tt_win_id(getpid()), (HANDLE)(uintptr_t)tt_win_id(t->tid) };
        m.hdr.MessageId = __atomic_fetch_add(&g_next_msg_id, 1, __ATOMIC_RELAXED);
        if (own_queue) { m.port_context = ctx; target = ch; }
        else {
            pthread_mutex_lock(&peer->mu);
            m.port_context = peer->port_context;
            target = peer->server.lock();
            pthread_mutex_unlock(&peer->mu);
            if (!target) target = peer;
        }
        pthread_mutex_lock(&target->mu);
        if (!target->disconnected) target->queue(std::move(m));
        pthread_mutex_unlock(&target->mu);
    }
}

/* ---- ALPC syscalls ---- */
static WINAPI NTSTATUS tt_NtAlpcCreatePort(HANDLE *out, const OA_ *oa, const ALPC_PORT_ATTRIBUTES_ *port_attr)
{
    NTSTATUS st = 0;
    SIZE_T max_msg = 65535;
    ULONG pflags = 0;
    if (port_attr) {
        if (!probe_rd(port_attr, sizeof *port_attr, &st)) return st;
        ALPC_PORT_ATTRIBUTES_ pa{};
        memcpy(&pa, port_attr, sizeof pa);
        if (pa.Flags & 0x100000u) return ST_INVALID_PARAMETER;
        if (pa.MaxMessageLength) max_msg = pa.MaxMessageLength;
        pflags = pa.Flags;
    }
    return create_port_common(out, oa, 256, max_msg, true, false, pflags);
}

static WINAPI NTSTATUS tt_NtAlpcConnectPort(HANDLE *out, const UNICODE_STRING *port_name, const OA_ *oa,
                                            const ALPC_PORT_ATTRIBUTES_ *port_attr, DWORD flags, void *req_sid,
                                            PORT_MESSAGE_ *conn_msg, SIZE_T *conn_msg_sz,
                                            void *send_attr, void *recv_attr, const int64_t *timeout)
{
    (void)req_sid; (void)send_attr; (void)recv_attr;
    NTSTATUS st = 0;
    if (!probe_wr(out, sizeof *out, &st)) return st;
    std::u16string name;
    if (!read_us(port_name, name, &st)) return st;
    return tt_alpc::alpc_connect_common(out, name, oa, port_attr, flags, conn_msg, conn_msg_sz, timeout);
}

static WINAPI NTSTATUS tt_NtAlpcAcceptConnectPort(HANDLE *out, HANDLE conn_port, DWORD flags, const OA_ *oa,
                                                  const ALPC_PORT_ATTRIBUTES_ *port_attr, void *port_ctx,
                                                  PORT_MESSAGE_ *conn_req, void *send_attr, BOOLEAN accept)
{
    (void)flags; (void)send_attr;
    port_drain_retired();
    NTSTATUS st = 0;
    if (!probe_wr(out, sizeof *out, &st)) return st;
    OA_ oa_copy{}; std::u16string unused; bool has_unused = false;
    if (!tt_alpc::read_oa_name_impl(oa, oa_copy, unused, has_unused, &st, true, true)) return st;
    if (port_attr && !probe_rd(port_attr, sizeof *port_attr, &st)) return st;
    std::shared_ptr<PortChannel> srv;
    if ((st = get_port_checked(conn_port, true, false, PORT_CONNECT, srv))) return st;
    PortMsg req{};
    if ((st = copy_port_msg_in(conn_req, srv->max_msg_len, req))) return st;

    std::shared_ptr<PortChannel> client_ch;
    bool found_conn = false;
    pthread_mutex_lock(&srv->mu);
    auto it = srv->pending_connects.find(req.hdr.MessageId);
    if (it != srv->pending_connects.end()) {
        found_conn = true;
        client_ch = it->second.lock();
        srv->pending_connects.erase(it);
    }
    pthread_mutex_unlock(&srv->mu);
    if (found_conn) tt_alpc::port_erase_msg_token(srv.get(), req.hdr.MessageId);
    if (!client_ch) return ST_INVALID_PARAMETER;

    auto reject_client = [&] {
        pthread_mutex_lock(&client_ch->mu);
        client_ch->rejected = true;
        client_ch->completed = true;
        pthread_cond_broadcast(&client_ch->cv);
        pthread_mutex_unlock(&client_ch->mu);
    };

    if (!accept) {
        reject_client();
        HANDLE nul = nullptr;
        return tt_poke_copy(out, &nul, sizeof nul) ? ST_OK : ST_ACCESS_VIOLATION;
    }

    constexpr size_t pc_probe = sizeof(PortChannel) + tt::detail::kTrySharedCtrlSize +
        ((sizeof(PortMsg) > 512u ? sizeof(PortMsg) : 512u) + 16u * sizeof(void *));
    auto server_comm = tt::try_alloc_probe(pc_probe) ? tt::try_make_shared<PortChannel>() : std::shared_ptr<PortChannel>{};
    if (!server_comm) {
        reject_client();
        return ST_NO_MEMORY;
    }
    server_comm->is_alpc = true;
    server_comm->port_context = (ULONG_PTR)port_ctx;
    server_comm->max_msg_len = srv->max_msg_len;
    server_comm->peer = client_ch;
    server_comm->server = srv;

    tt_object *po = nullptr;
    HANDLE h = tt_alpc::alloc_port_handle_obj(server_comm, KIND_PORT_COMM, oa_copy.Attributes, &po);
    if (!h) {
        reject_client();
        return ST_NO_MEMORY;
    }
    if (!tt_poke_copy(out, &h, sizeof h)) {
        tt_handle_close_if(h, po);
        tt_object_release(po);
        reject_client();
        return ST_ACCESS_VIOLATION;
    }
    tt_object_release(po);

    pthread_mutex_lock(&client_ch->mu);
    client_ch->peer = server_comm;
    client_ch->accepted = true;
    client_ch->connect_reply_data = std::move(req.payload);
    client_ch->completed = true;
    pthread_cond_broadcast(&client_ch->cv);
    pthread_mutex_unlock(&client_ch->mu);

    return ST_OK;
}

static WINAPI NTSTATUS tt_NtAlpcDisconnectPort(HANDLE port_h, ULONG flags)
{
    (void)flags;
    port_drain_retired();
    std::shared_ptr<PortChannel> ch;
    if (NTSTATUS st = get_port_checked(port_h, true, true, PORT_CONNECT, ch)) return st;
    port_disconnect_channel(ch);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtAlpcSendWaitReceivePort(HANDLE port_h, DWORD flags, PORT_MESSAGE_ *send_msg,
                                                    void *send_attr, PORT_MESSAGE_ *recv_msg, SIZE_T *recv_sz,
                                                    void *recv_attr, const int64_t *timeout)
{
    (void)send_attr; (void)recv_attr;
    port_drain_retired();
    NTSTATUS st = 0;
    struct timespec deadline{};
    bool has_deadline = false;
    int64_t tv = 0;
    if (timeout) {
        if (!tt_probe_read_i64((const LONGLONG *)timeout, &tv, &st)) return st;
        has_deadline = nt_timeout_to_mono(tv, deadline);
    }
    if (send_msg && !probe_rd(send_msg, sizeof *send_msg, &st)) return st;
    SIZE_T rlen = 0;
    if (recv_sz) {
        if (!probe_wr(recv_sz, sizeof *recv_sz, &st)) return st;
        if (!tt_peek_copy(&rlen, recv_sz, sizeof rlen)) return ST_ACCESS_VIOLATION;
        if (recv_msg && rlen && !probe_wr(recv_msg, rlen, &st)) return st;
    } else if (recv_msg && !probe_wr(recv_msg, sizeof *recv_msg, &st)) {
        return st;
    }
    std::shared_ptr<PortChannel> ch;
    PortWaitState *ws = nullptr;
    PortWaitGuard wg;
    if ((st = get_port_checked(port_h, true, true, PORT_CONNECT, ch))) return st;
    if (recv_msg) {
        ws = wg.arm_new();
        if (!ws) return ST_NO_MEMORY;
        tt::NoSuspend ns;
        ws->ch = std::move(ch);
    }
    PortChannel *chp = ws ? ws->ch.get() : ch.get();
    bool sync_req = (flags & 0x20000 /* ALPC_MSGFLG_SYNC_REQUEST */) != 0;
    ULONG sent_mid = 0;
    if (send_msg) {
        PortMsg m;
        if ((st = tt_alpc::copy_alpc_send_msg_in(send_msg, chp->max_msg_len, m))) return st;
        if (m.hdr.u2.s2.DataInfoOffset != 0)
            return ST_INVALID_PARAMETER;
        bool is_reply = (m.hdr.MessageId != 0 && !sync_req);
        if (is_reply) {
            std::shared_ptr<PortChannel> rtarget, srv;
            pthread_mutex_lock(&chp->mu);
            auto rit = chp->pending_replies.find(m.hdr.MessageId);
            if (rit != chp->pending_replies.end()) {
                rtarget = rit->second.lock();
                chp->pending_replies.erase(rit);
            } else {
                rtarget = chp->peer.lock();
                srv = chp->server.lock();
            }
            pthread_mutex_unlock(&chp->mu);
            if (srv) {
                pthread_mutex_lock(&srv->mu);
                srv->pending_replies.erase(m.hdr.MessageId);
                pthread_mutex_unlock(&srv->mu);
            }
            tt_alpc::port_erase_msg_token(chp, m.hdr.MessageId);
            if (srv) tt_alpc::port_erase_msg_token(srv.get(), m.hdr.MessageId);
            if (!rtarget) return ST_PORT_DISCONNECTED;
            m.hdr.u2.s2.Type = LPC_REPLY;
            pthread_mutex_lock(&rtarget->mu);
            if (rtarget->disconnected) { pthread_mutex_unlock(&rtarget->mu); return ST_PORT_DISCONNECTED; }
            ULONG mid = m.hdr.MessageId;
            bool kept = rtarget->put_reply(mid, std::move(m));
            if (kept) pthread_cond_broadcast(&rtarget->cv);
            pthread_mutex_unlock(&rtarget->mu);
            if (!kept) return (mid & 0x80000000u) ? ST_OBJECTID_NOT_FOUND : ST_INVALID_MESSAGE;
        } else {
            if (m.hdr.MessageId != 0)
                return (m.hdr.MessageId & 0x80000000u) ? ST_OBJECTID_NOT_FOUND : ST_INVALID_MESSAGE;
            if (m.hdr.ClientId.UniqueProcess != nullptr || m.hdr.ClientId.UniqueThread != nullptr)
                return ST_INVALID_MESSAGE;
            std::shared_ptr<PortChannel> req_target;
            {
                tt::NoSuspend ns;
                std::shared_ptr<PortChannel> peer;
                pthread_mutex_lock(&chp->mu);
                peer = chp->peer.lock();
                pthread_mutex_unlock(&chp->mu);
                if (!peer) return ST_PORT_DISCONNECTED;
                pthread_mutex_lock(&peer->mu);
                m.port_context = peer->port_context;
                auto psrv = peer->server.lock();
                pthread_mutex_unlock(&peer->mu);
                if (ws) ws->peer = psrv ? std::move(psrv) : std::move(peer);
                else req_target = psrv ? std::move(psrv) : std::move(peer);
            }
            PortChannel *tp = ws ? ws->peer.get() : req_target.get();

            sent_mid = __atomic_fetch_add(&g_next_msg_id, 1, __ATOMIC_RELAXED);
            m.hdr.u2.s2.Type = sync_req ? LPC_REQUEST : LPC_DATAGRAM;
            m.hdr.ClientId = current_cid();
            m.hdr.MessageId = sent_mid;
            m.reply_chan = ws ? ws->ch : ch;
            bool wait = sync_req && recv_msg;   /* (no receive buffer: nobody reads the reply) */
            {
                tt::NoSuspend ns;
                void *mtok = tt_alpc::port_capture_for_channel(chp);
                if (!mtok) return ST_NO_MEMORY;
                if (!tt_alpc::port_record_msg_token(tp, sent_mid, m.hdr.ClientId, mtok)) return ST_NO_MEMORY;
                if (wait) {   /* before the request goes: the reply may come at once */
                    bool ok;
                    {
                        tt::SysvScopedLock clk(ws->ch->mu);
                        if ((ok = tt::try_hash_insert_probe(ws->ch->waiting_replies))) {
                            ws->ch->waiting_replies.insert(sent_mid);
                            ws->reply_mid = sent_mid;
                        }
                    }
                    if (!ok) { tt_alpc::port_erase_msg_token(tp, sent_mid); return ST_NO_MEMORY; }
                }
            }
            {
                tt::SysvScopedLock tlk(tp->mu);
                size_t need = 0;
                NTSTATUS fst = tp->disconnected ? ST_PORT_DISCONNECTED
                    : ((sync_req && !tt::hash_insert_probe_bytes(tp->pending_replies, &need)) || !tt::try_deque_push_ok(tp->inbox, need)) ? ST_NO_MEMORY : ST_OK;
                if (fst) {
                    tlk.unlock();
                    tt_alpc::port_erase_msg_token(tp, sent_mid);
                    if (wait) {
                        tt::SysvScopedLock clk(ws->ch->mu);
                        ws->ch->stop_waiting(sent_mid);
                        ws->reply_mid = 0;
                    }
                    return fst;
                }
                if (sync_req) tp->pending_replies[sent_mid] = ws ? ws->ch : ch;
                tp->queue(std::move(m));
            }
        }
    }
    if (!recv_msg) return ST_OK;
    auto msg_need = [](const PortMsg &msg) -> SIZE_T {
#if !TT_64
        if (msg.is_msg64) return sizeof(tt_alpc::PORT_MESSAGE64_) + msg.payload.size();
#endif
        return sizeof(PORT_MESSAGE_) + msg.payload.size();
    };
    if (sync_req && sent_mid) {
        tt::SysvScopedLock clk(ws->ch->mu);
        for (;;) {
            auto it = ws->ch->replies.find(sent_mid);
            if (it != ws->ch->replies.end()) {
                PortMsg rep = std::move(it->second);
                ws->ch->stop_waiting(sent_mid);
                ws->reply_mid = 0;
                SIZE_T need = msg_need(rep);
                if (recv_sz && rlen < need) {
                    if (!ws->ch->disconnected) {
                        if (!tt::try_deque_push_ok(ws->ch->inbox)) return ST_NO_MEMORY;
                        ws->ch->inbox.push_front(std::move(rep));
                        pthread_cond_broadcast(&ws->ch->cv);
                    }
                    clk.unlock();
                    if (!probe_wr(recv_sz, sizeof need, &st)) return st;
                    if (!tt_poke_copy(recv_sz, &need, sizeof need)) return ST_ACCESS_VIOLATION;
                    return ST_BUFFER_TOO_SMALL;
                }
                clk.unlock();
                NTSTATUS cst = copy_port_msg_out(rep, recv_msg, recv_sz);
                if (cst == ST_BUFFER_TOO_SMALL) {
                    tt::SysvScopedLock clk2(ws->ch->mu);
                    if (!ws->ch->disconnected) {
                        if (!tt::try_deque_push_ok(ws->ch->inbox)) return ST_NO_MEMORY;
                        ws->ch->inbox.push_front(std::move(rep));
                        pthread_cond_broadcast(&ws->ch->cv);
                    }
                }
                return cst;
            }
            /* the server closed its connection port with the request still queued (port_disconnect_channel) */
            if (ws->ch->aborted_replies.count(sent_mid) || !ws->ch->waiting_replies.count(sent_mid) || ws->ch->disconnected ||
                tt_process_only_exiter()) {
                ws->ch->stop_waiting(sent_mid);
                clk.unlock();
                if (ws->peer) {
                    {
                        tt::SysvScopedLock tlk(ws->peer->mu);
                        ws->peer->pending_replies.erase(sent_mid);   /* (our own side went: the server's entry would stay) */
                        ws->reply_mid = 0;
                    }
                    tt_alpc::port_erase_msg_token(ws->peer.get(), sent_mid);
                } else {
                    ws->reply_mid = 0;
                }
                return ST_PORT_DISCONNECTED;
            }
            int rc = cond_wait_deadline(&ws->ch->cv, &ws->ch->mu, has_deadline ? &deadline : nullptr);
            if (rc == ETIMEDOUT && !ws->ch->replies.count(sent_mid)) {
                ws->ch->stop_waiting(sent_mid);   /* a reply after this is refused, not kept */
                clk.unlock();
                if (ws->peer) {
                    {
                        tt::SysvScopedLock tlk(ws->peer->mu);
                        ws->peer->pending_replies.erase(sent_mid);
                        ws->reply_mid = 0;
                    }
                    tt_alpc::port_erase_msg_token(ws->peer.get(), sent_mid);
                } else {
                    ws->reply_mid = 0;
                }
                return port_timed_out(tv);
            }
        }
    }
    PortMsg m;
    {
        tt::SysvScopedLock clk(ws->ch->mu);
        while (ws->ch->inbox.empty() && !ws->ch->disconnected && !tt_process_only_exiter()) {
            int rc = cond_wait_deadline(&ws->ch->cv, &ws->ch->mu, has_deadline ? &deadline : nullptr);
            if (rc == ETIMEDOUT) return port_timed_out(tv);
        }
        if (ws->ch->inbox.empty()) return ST_PORT_DISCONNECTED;
        SIZE_T need = msg_need(ws->ch->inbox.front());
        if (recv_sz && rlen < need) {
            clk.unlock();
            if (!probe_wr(recv_sz, sizeof need, &st)) return st;
            if (!tt_poke_copy(recv_sz, &need, sizeof need)) return ST_ACCESS_VIOLATION;
            return ST_BUFFER_TOO_SMALL;
        }
        m = std::move(ws->ch->inbox.front());
        ws->ch->inbox.pop_front();
    }
    NTSTATUS cst = copy_port_msg_out(m, recv_msg, recv_sz);
    if (cst == ST_BUFFER_TOO_SMALL) {
        tt::SysvScopedLock clk2(ws->ch->mu);
        if (!ws->ch->disconnected) {
            if (!tt::try_deque_push_ok(ws->ch->inbox)) return ST_NO_MEMORY;
            ws->ch->inbox.push_front(std::move(m));
            pthread_cond_broadcast(&ws->ch->cv);
        }
    } else if (cst == ST_OK) {
        tt_alpc::port_on_msg_received(ws->ch.get(), m.hdr.MessageId, m.hdr.u2.s2.Type == LPC_DATAGRAM);
    }
    return cst;
}

static WINAPI NTSTATUS tt_NtAlpcImpersonateClientOfPort(HANDLE port_h, PORT_MESSAGE_ *msg, void *reserved)
{
    (void)reserved;
    return port_impersonate_client(port_h, msg, true);
}

/* ================================================================== Transactions / Object / PrivateNamespace */

static WINAPI NTSTATUS tt_NtCreateTransaction(HANDLE *out, DWORD access, const OA_ *oa, void *uow, HANDLE tm,
                                              ULONG opts, ULONG iso, ULONG iso_flags, const int64_t *timeout,
                                              const UNICODE_STRING *desc)
{
    return tt_ktm::nt_create_transaction(out, access, oa, uow, tm, opts, iso, iso_flags, timeout, desc);
}

static WINAPI NTSTATUS tt_NtCommitTransaction(HANDLE h, BOOLEAN wait)
{
    return tt_ktm::nt_commit_transaction(h, wait);
}

static WINAPI NTSTATUS tt_NtRollbackTransaction(HANDLE h, BOOLEAN wait)
{
    return tt_ktm::nt_rollback_transaction(h, wait);
}

static WINAPI TT_NOSP NTSTATUS tt_NtSetInformationObject(HANDLE h, ULONG info_class, void *info, ULONG len)
{
    NTSTATUS st = 0;
    if (info_class != 4 /* ObjectHandleFlagInformation */) return ST_INVALID_INFO_CLASS;
    if (len != 2) return ST_INFO_LENGTH_MISMATCH;
    if (!probe_rd(info, 2, &st)) return st;
    BYTE flags[2] = {};
    if (!tt_peek_copy(flags, info, 2)) return ST_ACCESS_VIOLATION;
    if (is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    KeepLastError keep;
    typedef BOOL (WINAPI *shi_t)(HANDLE, DWORD, DWORD);
    static void *shi_slot = nullptr;
    auto shi = (shi_t)tt_cached_builtin(&shi_slot, "kernel32", "SetHandleInformation");
    DWORD val = (flags[0] ? 1u : 0u) | (flags[1] ? 2u : 0u);
    /* Windows ObSetHandleAttributes returns STATUS_ACCESS_DENIED when ExChangeHandle fails to find the handle. */
    return (shi && shi(h, 3u, val)) ? ST_OK : ST_ACCESS_DENIED;
}

/* private namespaces (shobj.cpp keeps them, kernel32's CreatePrivateNamespace too): the boundary descriptor is
 * Titania's own (CreateBoundaryDescriptor's), probed and checked there; the attributes' name, if any, is the alias
 * kernel32-style "alias\object" names use, otherwise the namespace is reached through RootDirectory */
extern DWORD tt_dir_rights(DWORD access);   /* ntdll_obj.cpp */
extern NTSTATUS tt_pns_open_nt(void *sa, const void *bd, const WCHAR *alias, bool create, DWORD access, bool inherit, HANDLE *out);   /* shobj.cpp */
extern NTSTATUS tt_pns_delete_nt(HANDLE h);
static NTSTATUS private_namespace(HANDLE *out, DWORD access, const OA_ *oa, const void *bd, bool create)
{
    NTSTATUS st = 0;
    if (!probe_wr(out, sizeof *out, &st)) return st;
    OA_ oa_copy{}; std::u16string name; bool has_name = false;
    if (!tt_alpc::read_oa_name_impl(oa, oa_copy, name, has_name, &st, create, true)) return st;
    if (!bd) return ST_INVALID_PARAMETER;
    const bool bad_access = (!create && !access) || (access & ~0xF30F000Fu);
    if (create) {
        if ((oa_copy.Attributes & 0x10u /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
            return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
        if (bad_access) return ST_ACCESS_DENIED;
        if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
            return (NTSTATUS)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    }
    bool inherit = (oa_copy.Attributes & 2 /* OBJ_INHERIT */) != 0;
    struct { DWORD nLength; void *lpSecurityDescriptor; BOOL bInheritHandle; } sa = {
        (DWORD)sizeof sa, oa_copy.SecurityDescriptor, inherit ? TRUE : FALSE };
    HANDLE h = NULL;
    DWORD req_access = create
        ? (tt_dir_rights(access) | (access & 0x01000000u))
        : (bad_access
            ? 0x04000000u
            : ((access & 0x02000000u /* MAXIMUM_ALLOWED */)
                ? ((tt_dir_rights(access & ~0x02000000u) & ~0x00800000u) | (access & 0x03000000u))
                : (tt_dir_rights(access) | (access & 0x01000000u))));
    if ((st = tt_pns_open_nt(create ? &sa : nullptr, bd, has_name ? reinterpret_cast<const WCHAR *>(name.c_str()) : nullptr, create, req_access, inherit, &h))) return st;
    tt::Ref h_hold = tt::handle(h, 0);
    if (!tt_poke_copy(out, &h, sizeof h)) {
        if (h_hold) tt_handle_close_if(h, h_hold.get());
        return ST_ACCESS_VIOLATION;
    }
    return ST_OK;
}
static WINAPI NTSTATUS tt_NtOpenPrivateNamespace(HANDLE *out, DWORD access, const OA_ *oa, const void *bd)
{
    return private_namespace(out, access, oa, bd, false);
}
static WINAPI NTSTATUS tt_NtCreatePrivateNamespace(HANDLE *out, DWORD access, const OA_ *oa, const void *bd)
{
    return private_namespace(out, access, oa, bd, true);
}
/* the namespace can no longer be opened (a new create makes another one); the handle stays open */
static WINAPI NTSTATUS tt_NtDeletePrivateNamespace(HANDLE h) { return tt_pns_delete_nt(h); }

/* ================================================================== File / EA / Mailslot / Dirwatch / Scatter-Gather / Volume */

namespace {
/* Extended attributes fallback map for filesystems without user.* xattr support (e.g. tmpfs) */
pthread_mutex_t g_ea_lock = PTHREAD_MUTEX_INITIALIZER;
struct EaKey { dev_t dev; ino_t ino; bool operator<(const EaKey &o) const { return dev < o.dev || (dev == o.dev && ino < o.ino); } };
struct EaEntry { BYTE flags; std::string name; std::vector<BYTE> value; };
std::map<EaKey, std::vector<EaEntry>> g_ea_fallback;
std::atomic<uint32_t> g_ea_fallback_cnt{ 0 };
std::atomic<uint32_t> g_ea_xattr_any{ 0 };
constexpr const char *EA_XATTR_PREFIX = "user.ntea.";

ULONG ea_entries_size(const std::vector<EaEntry> &all)
{
    if (all.empty()) return 0;
    size_t sz = 4;
    for (const auto &e : all) sz += 5u + e.name.size() + e.value.size();
    return (ULONG)sz;
}

bool ea_load(int fd, std::vector<EaEntry> &out)
{
    out.clear();
    struct stat st{};
    if (fstat(fd, &st) != 0) return false;
    std::vector<char> list;
    const ssize_t n = tt_xattr_names(list, [&](char *l, size_t s) { return flistxattr(fd, l, s); });
    if (n >= 0) {
        size_t pfx_len = strlen(EA_XATTR_PREFIX);
        for (size_t off = 0; off < (size_t)n; ) {
            const char *k = list.data() + off;
            size_t klen = strnlen(k, (size_t)n - off);
            off += klen + 1;
            if (klen > pfx_len && memcmp(k, EA_XATTR_PREFIX, pfx_len) == 0) {
                ssize_t vn = fgetxattr(fd, k, nullptr, 0);
                if (vn >= 1 && (size_t)vn <= 65536u && (klen - pfx_len) <= 255u) {
                    std::vector<BYTE> raw((size_t)vn);
                    if (fgetxattr(fd, k, raw.data(), raw.size()) == vn) {
                        EaEntry e{};
                        e.flags = raw[0];
                        e.name = std::string(k + pfx_len, klen - pfx_len);
                        e.value.assign(raw.begin() + 1, raw.end());
                        out.push_back(std::move(e));
                    }
                }
            }
        }
        return true;
    }
    if (errno == EOPNOTSUPP || errno == ENOTSUP) {
        tt::SysvScopedLock l(g_ea_lock);
        auto it = g_ea_fallback.find({ st.st_dev, st.st_ino });
        if (it != g_ea_fallback.end()) out = it->second;
        return true;
    }
    return false;
}

bool ea_store_one(int fd, const EaEntry &e)
{
    struct stat st{};
    if (fstat(fd, &st) != 0) return false;
    std::string xname = std::string(EA_XATTR_PREFIX) + e.name;
    int rc = 0;
    if (e.value.empty()) {
        rc = fremovexattr(fd, xname.c_str());
        if (rc == 0 || errno == ENODATA) return true;
    } else {
        std::vector<BYTE> raw;
        if (!tt::try_vec_grow(raw, 1u + e.value.size())) { errno = ENOMEM; return false; }
        raw.resize(1u + e.value.size());
        raw[0] = e.flags;
        memcpy(raw.data() + 1, e.value.data(), e.value.size());
        rc = fsetxattr(fd, xname.c_str(), raw.data(), raw.size(), 0);
        if (rc == 0) { g_ea_xattr_any.store(1, std::memory_order_release); return true; }
    }
    if (errno == EOPNOTSUPP || errno == ENOTSUP) {
        tt::SysvScopedLock l(g_ea_lock);
        EaKey key{ st.st_dev, st.st_ino };
        auto mit = g_ea_fallback.find(key);
        if (e.value.empty()) {
            if (mit != g_ea_fallback.end()) {
                auto &vec = mit->second;
                auto it = std::find_if(vec.begin(), vec.end(), [&](const EaEntry &x) {
                    if (x.name.size() != e.name.size()) return false;
                    for (size_t i = 0; i < x.name.size(); i++)
                        if (toupper((unsigned char)x.name[i]) != toupper((unsigned char)e.name[i])) return false;
                    return true;
                });
                if (it != vec.end()) vec.erase(it);
                if (vec.empty()) g_ea_fallback.erase(mit);
                g_ea_fallback_cnt.store((uint32_t)g_ea_fallback.size(), std::memory_order_release);
            }
            return true;
        }
        EaEntry copy;
        if (!tt::try_str_reserve(copy.name, e.name.size()) || !tt::try_vec_grow(copy.value, e.value.size())) {
            errno = ENOMEM;
            return false;
        }
        copy.flags = e.flags;
        copy.name = e.name;
        copy.value = e.value;
        bool added_key = false;
        if (mit == g_ea_fallback.end()) {
            if (!tt::try_alloc_probe(sizeof(std::pair<const EaKey, std::vector<EaEntry>>) + 64u)) {
                errno = ENOMEM;
                return false;
            }
            mit = g_ea_fallback.emplace(key, std::vector<EaEntry>{}).first;
            added_key = true;
        }
        auto &vec = mit->second;
        auto it = std::find_if(vec.begin(), vec.end(), [&](const EaEntry &x) {
            if (x.name.size() != copy.name.size()) return false;
            for (size_t i = 0; i < x.name.size(); i++)
                if (toupper((unsigned char)x.name[i]) != toupper((unsigned char)copy.name[i])) return false;
            return true;
        });
        if (it != vec.end()) {
            *it = std::move(copy);
        } else {
            if (!tt::try_vec_grow(vec, vec.size() + 1u)) {
                if (added_key) g_ea_fallback.erase(mit);
                errno = ENOMEM;
                return false;
            }
            vec.push_back(std::move(copy));
        }
        g_ea_fallback_cnt.store((uint32_t)g_ea_fallback.size(), std::memory_order_release);
        return true;
    }
    return false;
}
} // namespace

static WINAPI NTSTATUS tt_NtCreateMailslotFile(HANDLE *out, ULONG access, const OA_ *oa, IOSB_ *iosb,
                                               ULONG options, ULONG quota, ULONG max_msg_size, const int64_t *timeout)
{
    (void)options; (void)quota;
    NTSTATUS st = 0;
    if (!probe_wr(out, sizeof *out, &st)) return st;
    if (!tt_probe_write_iosb(iosb, &st)) return st;
    int64_t to = -1;
    if (timeout) {
        if (!tt_probe_read_i64((const LONGLONG *)timeout, &to, &st)) return st;
    }
    OA_ oa_copy{}; std::u16string name; bool has_name = false;
    if (!oa) return ST_INVALID_PARAMETER;
    if (!tt_alpc::read_oa_name_impl(oa, oa_copy, name, has_name, &st, true, true)) return st;
    if (!oa_copy.ObjectName) return oa_copy.RootDirectory ? ST_OBJECT_NAME_INVALID : (NTSTATUS)0xC000003B /* STATUS_OBJECT_PATH_SYNTAX_BAD */;
    if (oa_copy.RootDirectory) {
        if (is_pseudo_handle(oa_copy.RootDirectory)) return ST_OBJECT_TYPE_MISMATCH;
        tt::Ref rr = tt::handle(oa_copy.RootDirectory, 0);
        if (!rr) return ST_INVALID_HANDLE;
    }
    if (!has_name) return (NTSTATUS)0xC000003B; /* STATUS_OBJECT_PATH_SYNTAX_BAD */
    if ((oa_copy.Attributes & 0x10u /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return ST_PRIVILEGE_NOT_HELD;
    if (!access) return ST_ACCESS_DENIED;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return ST_PRIVILEGE_NOT_HELD;

    extern NTSTATUS tt_mailslot_create_nt(HANDLE *out, ULONG access, const std::u16string &name, ULONG oa_attrs, const void *sd,
                                          void *iosb_ptr, ULONG options, ULONG quota, ULONG max_msg_size, int64_t timeout);
    return tt_mailslot_create_nt(out, access, name, oa_copy.Attributes, oa_copy.SecurityDescriptor, iosb, options, quota, max_msg_size, to);
}

static WINAPI NTSTATUS tt_NtNotifyChangeDirectoryFile(HANDLE h, HANDLE event, void *apc, void *apc_ctx,
                                                      IOSB_ *iosb, void *buf, ULONG len, ULONG filter, BOOLEAN subtree)
{
    return tt_dirwatch_notify_nt(h, event, apc, apc_ctx, iosb, buf, len, filter, subtree);
}

static WINAPI NTSTATUS tt_NtNotifyChangeDirectoryFileEx(HANDLE h, HANDLE event, void *apc, void *apc_ctx,
                                                        IOSB_ *iosb, void *buf, ULONG len, ULONG filter,
                                                        BOOLEAN subtree, ULONG notify_class)
{
    /* DirectoryNotifyInformation (1), DirectoryNotifyExtendedInformation (2), DirectoryNotifyFullInformation (3) */
    if (notify_class < 1 || notify_class > 3) {
        /* Probe user buffers before handle lookup (Win11 precedence), then validate handle and reject invalid class */
        NTSTATUS st = 0;
        if (!tt_probe_write_iosb(iosb, &st)) return st;
        if (len && !probe_wr(buf, len, &st)) return st;
        if (is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
        tt::Ref r = tt::handle(h, 0);
        if (!r) return ST_INVALID_HANDLE;
        if (r->type != TT_OBJ_FILE || r->u.file.fd < 0) return ST_OBJECT_TYPE_MISMATCH;
        return ST_INVALID_INFO_CLASS;
    }
    return tt_dirwatch_notify_nt(h, event, apc, apc_ctx, iosb, buf, len, filter, subtree);
}

static WINAPI NTSTATUS tt_NtSetEaFile(HANDLE h, IOSB_ *iosb, const void *buf, ULONG len)
{
    NTSTATUS st = 0;
    if (!tt_probe_write_iosb(iosb, &st)) return st;
    if (len && !probe_rd(buf, len, &st)) return st;
    if (is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD rights; tt::Ref f = tt_ref_rights(h, 0, &rights);
    if (!f) return ST_INVALID_HANDLE;
    if (f->type != TT_OBJ_FILE || f->u.file.fd < 0) return ST_OBJECT_TYPE_MISMATCH;
    if (rights && !(rights & 0x10 /* FILE_WRITE_EA */)) return ST_ACCESS_DENIED;
    if (!len) return ST_INVALID_PARAMETER;

    /* Parse FILE_FULL_EA_INFORMATION entries: NextEntryOffset(4), Flags(1), EaNameLength(1), EaValueLength(2), Name+NUL+Val */
    std::vector<BYTE> ea_snap;
    if (!tt::try_vec_grow(ea_snap, len)) return ST_NO_MEMORY;
    ea_snap.resize(len);
    if (!tt_peek_copy(ea_snap.data(), buf, len)) return ST_ACCESS_VIOLATION;
    const BYTE *p = ea_snap.data();
    size_t off = 0;
    std::vector<EaEntry> parsed;
    for (;;) {
        if (len - off < 8) return ST_EA_LIST_INCONSISTENT;
        ULONG next_off = 0;
        BYTE flags = p[off + 4], nlen = p[off + 5];
        USHORT vlen = 0;
        memcpy(&next_off, p + off, 4);
        memcpy(&vlen, p + off + 6, 2);
        size_t need = 0;
        if (!nlen || !tt::checked_add((size_t)8 + nlen + 1, (size_t)vlen, &need) || need > len - off)
            return ST_EA_LIST_INCONSISTENT;
        if (p[off + 8 + nlen] != 0 || memchr(p + off + 8, 0, nlen) != nullptr) return ST_EA_LIST_INCONSISTENT;
        EaEntry e{};
        e.flags = flags;
        if (!tt::try_str_reserve(e.name, nlen)) return ST_NO_MEMORY;
        e.name.assign((const char *)(p + off + 8), nlen);
        if (vlen) {
            if (!tt::try_vec_grow(e.value, vlen)) return ST_NO_MEMORY;
            e.value.assign(p + off + 8 + nlen + 1, p + off + 8 + nlen + 1 + vlen);
        }
        if (!tt::try_vec_grow(parsed, parsed.size() + 1u)) return ST_NO_MEMORY;
        parsed.push_back(std::move(e));
        if (!next_off) break;
        size_t next_pos = 0;
        if ((next_off & 3u) || next_off < need || !tt::checked_add(off, (size_t)next_off, &next_pos) || next_pos > len)
            return ST_EA_LIST_INCONSISTENT;
        off = next_pos;
    }
    for (const auto &e : parsed) {
        if (!ea_store_one(f->u.file.fd, e)) return errno == ENOMEM ? ST_NO_MEMORY : ST_ACCESS_DENIED;
    }
    IOSB_ io = { { ST_OK }, 0 };
    if (!tt_poke_copy(iosb, &io, sizeof io)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtQueryEaFile(HANDLE h, IOSB_ *iosb, void *buf, ULONG len, BOOLEAN single_entry,
                                        const void *ea_list, ULONG ea_list_len, const ULONG *ea_index, BOOLEAN restart)
{
    (void)restart;
    NTSTATUS st = 0;
    if (!tt_probe_write_iosb(iosb, &st)) return st;
    if (len && !probe_wr(buf, len, &st)) return st;
    if (ea_list_len && !probe_rd(ea_list, ea_list_len, &st)) return st;
    ULONG start_idx = 0;
    if (ea_index) {
        if (!probe_rd(ea_index, sizeof start_idx, &st)) return st;
        if (!tt_peek_copy(&start_idx, ea_index, sizeof start_idx)) return ST_ACCESS_VIOLATION;
        if (start_idx > 0) start_idx--; /* 1-based in NT */
    }
    if (is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD rights; tt::Ref f = tt_ref_rights(h, 0, &rights);
    if (!f) return ST_INVALID_HANDLE;
    if (f->type != TT_OBJ_FILE || f->u.file.fd < 0) return ST_OBJECT_TYPE_MISMATCH;
    if (rights && !(rights & 0x08 /* FILE_READ_EA */)) return ST_ACCESS_DENIED;

    std::vector<EaEntry> all;
    if (!ea_load(f->u.file.fd, all) || all.empty()) {
        if (buf && len && !tt_poke_zero(buf, len)) return ST_ACCESS_VIOLATION;
        return ST_NO_EAS_ON_FILE;
    }

    /* Optional filter by FILE_GET_EA_INFORMATION list */
    std::vector<EaEntry> selected;
    if (ea_list && ea_list_len) {
        std::vector<BYTE> list_snap;
        if (!tt::try_vec_grow(list_snap, ea_list_len)) return ST_NO_MEMORY;
        list_snap.resize(ea_list_len);
        if (!tt_peek_copy(list_snap.data(), ea_list, ea_list_len)) return ST_ACCESS_VIOLATION;
        const BYTE *lp = list_snap.data();
        size_t loff = 0;
        for (;;) {
            if (ea_list_len - loff < 5) return ST_EA_LIST_INCONSISTENT;
            ULONG next_off = 0;
            memcpy(&next_off, lp + loff, 4);
            BYTE nlen = lp[loff + 4];
            size_t min_need = (size_t)5u + nlen + 1u;
            if (!nlen || min_need > ea_list_len - loff || lp[loff + 5 + nlen] != 0 ||
                memchr(lp + loff + 5, 0, nlen) != nullptr)
                return ST_EA_LIST_INCONSISTENT;
            std::string want;
            if (!tt::try_str_reserve(want, nlen)) return ST_NO_MEMORY;
            want.assign((const char *)(lp + loff + 5), nlen);
            bool found = false;
            for (const auto &e : all) {
                if (e.name.size() == want.size()) {
                    bool eq = true;
                    for (size_t i = 0; i < want.size(); i++)
                        if (toupper((unsigned char)e.name[i]) != toupper((unsigned char)want[i])) { eq = false; break; }
                    if (eq) {
                        if (!tt::try_vec_grow(selected, selected.size() + 1u)) return ST_NO_MEMORY;
                        selected.push_back(e); found = true; break;
                    }
                }
            }
            if (!found) {
                if (!tt::try_vec_grow(selected, selected.size() + 1u)) return ST_NO_MEMORY;
                selected.push_back({ 0, std::move(want), {} });
            }
            if (!next_off) break;
            size_t next_pos = 0;
            if ((next_off & 3u) || next_off < min_need ||
                !tt::checked_add(loff, (size_t)next_off, &next_pos) || next_pos > ea_list_len)
                return ST_EA_LIST_INCONSISTENT;
            loff = next_pos;
        }
    } else {
        if (start_idx >= all.size()) {
            IOSB_ io = { { ST_NO_MORE_EAS }, 0 };
            if (!tt_poke_copy(iosb, &io, sizeof io)) return ST_ACCESS_VIOLATION;
            return ST_NO_MORE_EAS;
        }
        if (!tt::try_vec_grow(selected, all.size() - start_idx)) return ST_NO_MEMORY;
        for (size_t i = start_idx; i < all.size(); i++) selected.push_back(all[i]);
    }

    std::vector<BYTE> out_buf;
    size_t pos = 0, last_entry_pos = 0;
    size_t written_count = 0;
    for (size_t i = 0; i < selected.size(); i++) {
        const auto &e = selected[i];
        size_t raw_sz = 8 + e.name.size() + 1 + e.value.size();
        size_t aligned_sz = (raw_sz + 3u) & ~3u;
        size_t need = (single_entry || i + 1 == selected.size()) ? raw_sz : aligned_sz;
        size_t end_pos = 0;
        if (!tt::checked_add(pos, need, &end_pos) || end_pos > len) {
            if (written_count == 0) {
                IOSB_ io = { { ST_BUFFER_TOO_SMALL }, 0 };
                if (!tt_poke_copy(iosb, &io, sizeof io)) return ST_ACCESS_VIOLATION;
                return ST_BUFFER_TOO_SMALL;
            }
            break;
        }
        if (!tt::try_vec_grow(out_buf, end_pos)) return ST_NO_MEMORY;
        out_buf.resize(end_pos, 0);
        if (written_count > 0) {
            ULONG delta = (ULONG)(pos - last_entry_pos);
            memcpy(out_buf.data() + last_entry_pos, &delta, 4);
        }
        last_entry_pos = pos;
        out_buf[pos + 4] = e.flags;
        out_buf[pos + 5] = (BYTE)e.name.size();
        USHORT vlen = (USHORT)e.value.size();
        memcpy(out_buf.data() + pos + 6, &vlen, 2);
        memcpy(out_buf.data() + pos + 8, e.name.data(), e.name.size());
        out_buf[pos + 8 + e.name.size()] = 0;
        if (!e.value.empty()) memcpy(out_buf.data() + pos + 8 + e.name.size() + 1, e.value.data(), e.value.size());
        pos = end_pos;
        written_count++;
        if (single_entry) break;
    }
    if (!out_buf.empty() && !tt_poke_copy(buf, out_buf.data(), out_buf.size())) return ST_ACCESS_VIOLATION;
    IOSB_ io = { { ST_OK }, (ULONG_PTR)pos };
    if (!tt_poke_copy(iosb, &io, sizeof io)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

ULONG tt_ea_size_for_fd(int fd)
{
    if (fd < 0) return 0;
    std::vector<EaEntry> all;
    return ea_load(fd, all) ? ea_entries_size(all) : 0;
}

ULONG tt_ea_size_for_path(const char *path, const struct stat &st)
{
    if (g_ea_fallback_cnt.load(std::memory_order_acquire)) {
        tt::SysvScopedLock l(g_ea_lock);
        auto it = g_ea_fallback.find({ st.st_dev, st.st_ino });
        if (it != g_ea_fallback.end()) return ea_entries_size(it->second);
    }
    if (!path || !g_ea_xattr_any.load(std::memory_order_acquire)) return 0;
    std::vector<char> list;
    const ssize_t n = tt_xattr_names(list, [&](char *l, size_t s) { return llistxattr(path, l, s); });
    if (n <= 0) return 0;
    size_t pfx_len = strlen(EA_XATTR_PREFIX), total = 0;
    for (size_t off = 0; off < (size_t)n; ) {
        const char *k = list.data() + off;
        size_t klen = strnlen(k, (size_t)n - off);
        off += klen + 1;
        if (klen > pfx_len && memcmp(k, EA_XATTR_PREFIX, pfx_len) == 0) {
            ssize_t vn = lgetxattr(path, k, nullptr, 0);
            if (vn >= 1 && (size_t)vn <= 65536u && (klen - pfx_len) <= 255u)
                total += 5u + (klen - pfx_len) + (size_t)(vn - 1);
        }
    }
    return total ? (ULONG)(4u + total) : 0;
}

extern void tt_ov_wake_if_needed(void *ovp);

namespace {
union FILE_SEG_ELEM_ { uint64_t Buffer; uint64_t Alignment; };

WINAPI NTSTATUS nt_scatter_gather(HANDLE file_h, HANDLE event, void *apc, void *apc_ctx, IOSB_ *iosb,
                           const FILE_SEG_ELEM_ *segs, ULONG len, const int64_t *offset, const ULONG *key, bool is_write)
{
    (void)key;
    if (is_pseudo_handle(file_h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD rights; tt::Ref f = tt_ref_rights(file_h, 0, &rights);
    if (!f) return ST_INVALID_HANDLE;
    if (f->type != TT_OBJ_FILE || f->u.file.fd < 0) return ST_OBJECT_TYPE_MISMATCH;
    DWORD need_r = is_write ? 2u /* FILE_WRITE_DATA */ : 1u /* FILE_READ_DATA */;
    if (rights && !(rights & need_r)) return ST_ACCESS_DENIED;
    NTSTATUS st = 0;
    if (!tt_probe_write_iosb(iosb, &st)) return st;
    if (!f->u.file.unbuffered || !f->u.file.overlapped) return ST_INVALID_PARAMETER;
    if (apc && __atomic_load_n(&f->port, __ATOMIC_ACQUIRE)) return ST_INVALID_PARAMETER;
    if (is_write && (len & 4095u)) return ST_INVALID_PARAMETER;

    int64_t off_val = -2;
    if (offset) {
        if (!tt_probe_read_i64((const LONGLONG *)offset, &off_val, &st)) return st;
        if (off_val < -2) return ST_INVALID_PARAMETER;
    }
    tt::Ref ev;
    if (event) {
        if (is_pseudo_handle(event)) return ST_OBJECT_TYPE_MISMATCH;
        DWORD er; ev = tt_ref_rights(event, 0, &er);
        if (!ev) return ST_INVALID_HANDLE;
        if (ev->type != TT_OBJ_EVENT) return ST_OBJECT_TYPE_MISMATCH;
        if (er && !(er & 0x2u /* EVENT_MODIFY_STATE */)) return ST_ACCESS_DENIED;
    }

    constexpr ULONG PAGE = 4096;
    ULONG pages = len ? ((len - 1u) / PAGE + 1u) : 0;
    size_t seg_bytes = 0;
    if (pages && !segs) return ST_ACCESS_VIOLATION;
    if (pages && !tt::checked_mul((size_t)pages, sizeof(FILE_SEG_ELEM_), &seg_bytes)) return ST_ACCESS_VIOLATION;
    if (pages && !probe_rd(segs, seg_bytes, &st)) return st;   /* STATUS_GUARD_PAGE_VIOLATION stays */

    struct iovec sbuf[64];
    std::vector<struct iovec> hbuf;
    struct iovec *iov = sbuf;
    if (pages > 64) {
        if (!tt::try_vec_grow(hbuf, pages)) return ST_NO_MEMORY;
        hbuf.resize(pages);
        iov = hbuf.data();
    }
    for (ULONG i = 0; i < pages; i++) {
        FILE_SEG_ELEM_ el{};
        memcpy(&el, segs + i, sizeof el);
#ifndef __x86_64__
        if (el.Buffer > 0xFFFFFFFFull) return ST_ACCESS_VIOLATION;
#endif
        void *ptr = (void *)(uintptr_t)el.Buffer;
        size_t plen = (i + 1 < pages || !(len % PAGE)) ? PAGE : (len % PAGE);
        if (!ptr || ((uintptr_t)ptr & (PAGE - 1))) return ST_INVALID_PARAMETER;
        if (is_write ? !probe_rd(ptr, plen, &st) : !probe_wr(ptr, plen, &st)) return st;
        iov[i].iov_base = ptr;
        iov[i].iov_len = plen;
    }

    int fd = f->u.file.fd;
    off_t at = -1;
    int wfl = 0;
    if (off_val >= 0) at = (off_t)off_val;
    else if (off_val == -1 && is_write) { at = 0; wfl = RWF_APPEND; }   /* FILE_WRITE_TO_END_OF_FILE: the kernel picks the end (bug: lseek(SEEK_END) raced other appenders).
                                                                       * shortcut: over 64 pages it appends in parts a concurrent appender can split; one call if that matters */
    else if (off_val == -2) at = lseek(fd, 0, SEEK_CUR);
    else return ST_INVALID_PARAMETER;
    if (at < 0) return ST_INVALID_PARAMETER;
    if (ev) tt_event_reset(ev.get());

    size_t done_iov = 0, skip = 0;
    int64_t total = 0;   /* len reaches 4 GiB - 1: a 32-bit ssize_t (i386) would go negative past 2 GiB */
    int last_err = 0;
    auto scatter_err_status = [](int e) -> NTSTATUS {
        if (tt_errno_to_win(e) == 112 /* ERROR_DISK_FULL */) return ST_DISK_FULL;
        if (e == EIO) return (NTSTATUS)0xC0000185u;   /* STATUS_IO_DEVICE_ERROR */
        if (e == EFAULT) return ST_ACCESS_VIOLATION;
        if (e == EBADF) return ST_INVALID_HANDLE;
        if (e == ENOMEM) return ST_NO_MEMORY;
        return ST_UNSUCCESSFUL;
    };
    while (done_iov < pages) {
        struct iovec part[64];
        int c = 0;
        for (size_t i = done_iov; i < pages && c < 64; i++, c++) part[c] = iov[i];
        part[0].iov_base = (char *)part[0].iov_base + skip;
        part[0].iov_len -= skip;
        int64_t cur_off = 0;
        if (__builtin_add_overflow((int64_t)at, (int64_t)total, &cur_off) || cur_off < 0)
            return ST_INVALID_PARAMETER;
        ssize_t k;
        do k = is_write ? pwritev2(fd, part, c, (off_t)cur_off, wfl) : preadv(fd, part, c, (off_t)cur_off);
        while (k < 0 && errno == EINTR);
        if (k < 0 && wfl && !total && (errno == EOPNOTSUPP || errno == EINVAL || errno == ENOSYS)) {   /* no RWF_APPEND (< 4.16) */
            wfl = 0;
            if ((at = lseek(fd, 0, SEEK_END)) < 0) return ST_INVALID_PARAMETER;
            continue;
        }
        if (k < 0) {
            last_err = errno;
            if (total) break;
            return scatter_err_status(last_err);
        }
        if (k == 0) break;
        total += k;
        size_t left = (size_t)k + skip;
        while (done_iov < pages && left >= iov[done_iov].iov_len) { left -= iov[done_iov].iov_len; done_iov++; }
        skip = left;
    }
    if (is_write && total < (int64_t)len)
        return (!last_err || last_err == EAGAIN) ? ST_DISK_FULL : scatter_err_status(last_err);
    if (is_write && total > 0 && (tt_file_mode_extra(f.get()) & 0x02u /* FILE_WRITE_THROUGH */)) {
        int fl = fcntl(fd, F_GETFL);
        if (fl >= 0 && !(fl & (O_DSYNC | O_PATH))) {
            if (int se = tt_fd_sync(fd, true)) return scatter_err_status(se);
        }
    }

    NTSTATUS done_st = (!is_write && total == 0 && len > 0) ? ST_END_OF_FILE : ST_OK;
    tt_object *port = nullptr;
    ULONG_PTR port_key = 0;
    if (!apc && apc_ctx && done_st == ST_OK &&
        !(__atomic_load_n(&f->port_flags, __ATOMIC_ACQUIRE) & 1u /* FILE_SKIP_COMPLETION_PORT_ON_SUCCESS */))
        tt_iocp_load_binding(f.get(), &port, &port_key);
    if (port) tt_iocp_announce(port);
    tt_ov_store(iosb, (DWORD)done_st, done_st == ST_OK ? (ULONG_PTR)total : 0);
    tt_ov_wake_if_needed(iosb);
    if (done_st == ST_OK) {
        if (ev) tt_event_set(ev.get());
        if (apc) {
            tt_nt_queue_apc(tt_current(), apc, apc_ctx, iosb);
        } else if (port) {
            tt_iocp_post_announced(port, port_key, apc_ctx, (DWORD)done_st, (ULONG_PTR)total);
        }
    }
    return done_st;
}
} // namespace

static WINAPI NTSTATUS tt_NtReadFileScatter(HANDLE h, HANDLE ev, void *apc, void *ctx, IOSB_ *iosb,
                                            const FILE_SEG_ELEM_ *segs, ULONG len, const int64_t *off, const ULONG *key)
{
    return nt_scatter_gather(h, ev, apc, ctx, iosb, segs, len, off, key, false);
}

static WINAPI NTSTATUS tt_NtWriteFileGather(HANDLE h, HANDLE ev, void *apc, void *ctx, IOSB_ *iosb,
                                            const FILE_SEG_ELEM_ *segs, ULONG len, const int64_t *off, const ULONG *key)
{
    return nt_scatter_gather(h, ev, apc, ctx, iosb, segs, len, off, key, true);
}

static WINAPI NTSTATUS tt_NtSetVolumeInformationFile(HANDLE h, IOSB_ *iosb, const void *info, ULONG len, ULONG cls)
{
    NTSTATUS st = 0;
    if (!tt_probe_write_iosb(iosb, &st)) return st;
    if (len && !probe_rd(info, len, &st)) return st;
    if (is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD fa; tt::Ref f = tt_ref_rights(h, 0, &fa);
    if (!f) return ST_INVALID_HANDLE;
    if (f->type != TT_OBJ_FILE) return ST_OBJECT_TYPE_MISMATCH;
    {
        if (!fa) fa = f->u.file.access;
        if (fa && !(fa & 0x0102u /* FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES */)) return ST_ACCESS_DENIED;
    }
    if (cls == 2 /* FileFsLabelInformation */) {
        if (len < sizeof(ULONG)) return ST_INFO_LENGTH_MISMATCH;
        IOSB_ io = { { ST_OK }, 0 };
        if (!tt_poke_copy(iosb, &io, sizeof io)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    IOSB_ io = { { ST_INVALID_INFO_CLASS }, 0 };
    if (!tt_poke_copy(iosb, &io, sizeof io)) return ST_ACCESS_VIOLATION;
    return ST_INVALID_INFO_CLASS;
}

/* ================================================================== NLS & Locale */

namespace {
DWORD g_user_lcid = 0;
DWORD g_sys_lcid  = 0;
WORD  g_user_ui   = 0, g_install_ui = 0;   /* the display language, not the locale of the formats */

uint8_t g_nls_inited = 0;

WINAPI __attribute__((noinline, cold)) void init_nls_defaults_slow()
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, [] {
        typedef DWORD (WINAPI *glcid_t)(void);
        static void *s_gu, *s_gs, *s_gui;
        auto gu = (glcid_t)tt_cached_builtin(&s_gu, "kernel32", "GetUserDefaultLCID");
        auto gs = (glcid_t)tt_cached_builtin(&s_gs, "kernel32", "GetSystemDefaultLCID");
        DWORD ul = gu ? gu() : 0x0409;
        DWORD sl = gs ? gs() : 0x0409;
        __atomic_store_n(&g_user_lcid, ul ? ul : 0x0409, __ATOMIC_RELEASE);
        __atomic_store_n(&g_sys_lcid,  sl ? sl : 0x0409, __ATOMIC_RELEASE);
        auto gui = (WORD (WINAPI *)(void))tt_cached_builtin(&s_gui, "kernel32", "GetUserDefaultUILanguage");
        WORD ui = gui ? gui() : 0x0409;
        __atomic_store_n(&g_user_ui, ui, __ATOMIC_RELEASE);
        __atomic_store_n(&g_install_ui, ui, __ATOMIC_RELEASE);
    });
    __atomic_store_n(&g_nls_inited, 1, __ATOMIC_RELEASE);
}

inline __attribute__((always_inline)) void init_nls_defaults()
{
    if (__builtin_expect(!__atomic_load_n(&g_nls_inited, __ATOMIC_ACQUIRE), 0))
        init_nls_defaults_slow();
}

} // namespace

static WINAPI TT_NOSP NTSTATUS tt_NtQueryDefaultLocale(BOOLEAN user, DWORD *lcid)
{
    NTSTATUS st = 0;
    if (!probe_wr(lcid, sizeof *lcid, &st)) return st;
    init_nls_defaults();
    DWORD v = __atomic_load_n(user ? &g_user_lcid : &g_sys_lcid, __ATOMIC_ACQUIRE);
    if (!tt_poke_copy(lcid, &v, sizeof v)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI TT_NOSP NTSTATUS tt_NtSetDefaultLocale(BOOLEAN user, DWORD lcid)
{
    init_nls_defaults();
    if (!lcid) return ST_INVALID_PARAMETER;
    __atomic_store_n(user ? &g_user_lcid : &g_sys_lcid, lcid, __ATOMIC_RELEASE);
    return ST_OK;
}

static WINAPI TT_NOSP NTSTATUS tt_NtQueryDefaultUILanguage(WORD *lang)
{
    NTSTATUS st = 0;
    if (!probe_wr(lang, sizeof *lang, &st)) return st;
    init_nls_defaults();
    WORD v = __atomic_load_n(&g_user_ui, __ATOMIC_ACQUIRE);
    if (!tt_poke_copy(lang, &v, sizeof v)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI TT_NOSP NTSTATUS tt_NtSetDefaultUILanguage(WORD lang)
{
    init_nls_defaults();
    if (lang) __atomic_store_n(&g_user_ui, lang, __ATOMIC_RELEASE);
    return ST_OK;
}

static WINAPI TT_NOSP NTSTATUS tt_NtQueryInstallUILanguage(WORD *lang)
{
    NTSTATUS st = 0;
    if (!probe_wr(lang, sizeof *lang, &st)) return st;
    init_nls_defaults();
    WORD v = __atomic_load_n(&g_install_ui, __ATOMIC_ACQUIRE);
    if (!tt_poke_copy(lang, &v, sizeof v)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static void *map_nls_section(ULONG type, ULONG id, size_t *sz_out)
{
    struct nls_fd_entry { int fd; size_t sz; };
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    static std::unordered_map<uint64_t, nls_fd_entry> cache;
    uint64_t key = (type == 14u) ? ((uint64_t)14u << 32) : (((uint64_t)type << 32) | (uint32_t)id);
    int fd = -1;
    size_t sz = 0;
    {
        tt::SysvScopedLock lk(mu);
        auto it = cache.find(key);
        if (it != cache.end()) {
            fd = it->second.fd;
            sz = it->second.sz;
        } else {
            std::vector<uint8_t> data;
            if (type == 0xFFFFu) {
                /* locale.nls (NtInitializeNlsFiles): ptr[4]=0x1000 offset to NSDS block (tail[0]=8, tail[3]='NSDS'). */
                sz = 0x2000u;
                if (!tt::try_vec_grow(data, sz)) return nullptr;
                data.assign(sz, 0);
                uint32_t *hdr = (uint32_t *)data.data();
                hdr[0] = 0x00010000u;
                hdr[1] = 0x40u;
                hdr[2] = 1u;
                hdr[3] = id ? id : 0x0409u;
                hdr[4] = 0x1000u;
                uint32_t *tail = (uint32_t *)(data.data() + 0x1000u);
                tail[0] = 8u;
                tail[3] = 0x5344534Eu; /* "NSDS" */
            } else if (type == 11) {
                /* Real Windows .nls codepage table (RtlInitCodePageTable / RtlCustomCPToUnicodeN). */
                const cp_table *t = tt_cp_find(id);
                bool dbcs = t && t->maxchar == 2;
                uint32_t nlead = 0;
                uint16_t lead_map[256] = {};
                if (dbcs) {
                    for (int b = 0; b < 256; b++) {
                        if (t->leadbits[b >> 5] & (1u << (b & 31))) {
                            lead_map[b] = (uint16_t)(256u + nlead * 256u);
                            nlead++;
                        }
                    }
                }
                size_t wc_off_words = dbcs ? (1u + 256u + 1u + 1u + 256u + nlead * 256u) : (1u + 256u + 1u + 1u);
                size_t wc_bytes = dbcs ? (65536u * 2u) : 65536u;
                size_t raw_bytes = (13u + wc_off_words) * 2u + wc_bytes;
                sz = (raw_bytes + 0xFFFu) & ~(size_t)0xFFFu;
                if (!tt::try_vec_grow(data, sz)) return nullptr;
                data.assign(sz, 0);
                uint16_t *w = (uint16_t *)data.data();
                w[0] = 13u;
                w[1] = (uint16_t)id;
                w[2] = dbcs ? 2u : 1u;
                w[3] = t ? t->defmb : (uint16_t)'?';
                w[4] = t ? t->defwc : (uint16_t)'?';
                w[5] = t ? t->defmb : (uint16_t)'?';
                w[6] = t ? t->trans_defwc : (uint16_t)'?';
                if (t) memcpy(w + 7, t->lead, 12);
                uint16_t *p = w + 13;
                p[0] = (uint16_t)(wc_off_words - 1u);
                for (int b = 0; b < 256; b++) {
                    if (dbcs && lead_map[b]) p[1 + b] = 0;
                    else p[1 + b] = t ? t->mb[b] : (uint16_t)b;
                }
                p[257] = 0; /* oem_flag */
                p[258] = (uint16_t)nlead;
                if (dbcs) {
                    uint16_t *dbcs_off = p + 259;
                    for (int b = 0; b < 256; b++) dbcs_off[b] = lead_map[b];
                    for (int lb = 0; lb < 256; lb++) {
                        if (!lead_map[lb]) continue;
                        uint16_t *sub = dbcs_off + lead_map[lb];
                        for (int tb = 0; tb < 256; tb++) {
                            if (tb == 0) { sub[tb] = t->defwc; continue; }
                            char pair[2] = { (char)lb, (char)tb };
                            WCHAR wc = 0;
                            int r = tt_cp_mbstowcs(t, 0, pair, 2, &wc, 1);
                            sub[tb] = (r == 1) ? wc : t->defwc;
                        }
                    }
                    uint16_t *wct = (uint16_t *)(p + wc_off_words);
                    for (uint32_t u = 0; u < 65536u; u++) {
                        WCHAR wu = (WCHAR)u;
                        char mb[4] = {};
                        int r = tt_cp_wcstombs(t, 0, &wu, 1, mb, sizeof mb, nullptr, nullptr);
                        if (r == 2) wct[u] = (uint16_t)(((uint16_t)(uint8_t)mb[0] << 8) | (uint8_t)mb[1]);
                        else if (r == 1) wct[u] = (uint8_t)mb[0];
                        else wct[u] = t->defmb;
                    }
                } else {
                    uint8_t *wct = (uint8_t *)(p + wc_off_words);
                    for (uint32_t u = 0; u < 65536u; u++) {
                        if (t) {
                            WCHAR wu = (WCHAR)u;
                            char mb[4] = {};
                            int r = tt_cp_wcstombs(t, 0, &wu, 1, mb, sizeof mb, nullptr, nullptr);
                            wct[u] = (r == 1) ? (uint8_t)mb[0] : (uint8_t)t->defmb;
                        } else {
                            wct[u] = u < 256u ? (uint8_t)u : (uint8_t)'?';
                        }
                    }
                }
            } else if (type == 12) {
                /* Win11 10.0.26100 exact normalization section sizes: NFC(1)=0xE000, NFD(2)=0xD000, NFKC(5)=0x14000, NFKD(6)=0x12000, IDNA(13)=0x14000 */
                sz = id == 1 ? 0xE000u : id == 2 ? 0xD000u : id == 6 ? 0x12000u : 0x14000u;
                if (!tt::try_vec_grow(data, sz)) return nullptr;
                data.assign(sz, 0);
                uint16_t *hdr = (uint16_t *)data.data();
                /* Header (0x00..0x3F): Unicode version 15.1.0.0, UTF-16 form name, form flags, max expansion, table offsets */
                hdr[0] = 15u; hdr[1] = 1u; hdr[2] = 0u; hdr[3] = 0u;
                const char *fname = id == 1 ? "NFC" : id == 2 ? "NFD" : id == 5 ? "NFKC" : id == 6 ? "NFKD" : "IDNA";
                for (size_t i = 0; fname[i] && i < 12; i++) hdr[4 + i] = (uint16_t)(uint8_t)fname[i];
                uint16_t flags = (uint16_t)((id & 0xFFu) << 8);
                if (id == 1 || id == 5 || id == 13) flags |= 0x0001u; /* composed */
                if (id == 5 || id == 6 || id == 13) flags |= 0x0002u; /* compatibility */
                if (id == 13) flags |= 0x0004u;                       /* IDNA */
                hdr[17] = 0u;                                         /* offset 0x22: common across NFC/NFD on Win11 26100 (S149-OPEN-10) */
                hdr[18] = (id == 1 || id == 2) ? 4u : 18u;            /* offset 0x24: max expansion */
                constexpr uint32_t ccc_off = 0x0040u;
                constexpr uint32_t ccc_len = 0x3000u;                 /* U+0000..U+2FFF */
                constexpr uint32_t didx_off = 0x3040u;
                constexpr uint32_t didx_cnt = 0x2000u;                /* U+0000..U+1FFF (0x4000 bytes) */
                constexpr uint32_t ddat_off = 0x7040u;
                hdr[19] = (uint16_t)ccc_off;                          /* offset 0x26 */
                hdr[20] = (uint16_t)didx_off;                         /* offset 0x28 */
                hdr[21] = (uint16_t)ddat_off;                         /* offset 0x2A */
                hdr[23] = flags;                                      /* offset 0x2E: form flags */
                UErrorCode ue = U_ZERO_ERROR;
                const UNormalizer2 *norm = (id == 1) ? unorm2_getNFCInstance(&ue)
                                         : (id == 2) ? unorm2_getNFDInstance(&ue)
                                         : (id == 6) ? unorm2_getNFKDInstance(&ue)
                                         : unorm2_getNFKCInstance(&ue);
                if (U_SUCCESS(ue) && norm) {
                    uint8_t *ccc = data.data() + ccc_off;
                    for (uint32_t cp = 0; cp < ccc_len; cp++)
                        ccc[cp] = unorm2_getCombiningClass(norm, (UChar32)cp);
                    uint16_t *didx = (uint16_t *)(data.data() + didx_off);
                    uint16_t *ddat = (uint16_t *)(data.data() + ddat_off);
                    size_t ddat_cap = (sz - ddat_off) / sizeof(uint16_t);
                    size_t ddat_pos = 1u; /* 0 = no decomposition */
                    uint16_t decomp_cnt = 0;
                    for (uint32_t cp = 0; cp < didx_cnt; cp++) {
                        UErrorCode de = U_ZERO_ERROR;
                        UChar buf[32];
                        int32_t n = unorm2_getDecomposition(norm, (UChar32)cp, buf, 32, &de);
                        if (U_SUCCESS(de) && n > 0 && ddat_pos + 1u + (size_t)n <= ddat_cap && ddat_pos <= 0xFFFFu) {
                            didx[cp] = (uint16_t)ddat_pos;
                            ddat[ddat_pos++] = (uint16_t)n;
                            for (int32_t j = 0; j < n; j++) ddat[ddat_pos++] = (uint16_t)buf[j];
                            if (decomp_cnt < 0xFFFFu) decomp_cnt++;
                        }
                    }
                    hdr[22] = decomp_cnt;
                }
            } else {
                /* Type 14 (Win11 10.0.26100 size 0x3000): NLS extended locale/sortkey header + ASCII primary weights */
                sz = 0x3000u;
                if (!tt::try_vec_grow(data, sz)) return nullptr;
                data.assign(sz, 0);
                uint16_t *hdr = (uint16_t *)data.data();
                hdr[0] = 6u; hdr[1] = 4u; hdr[2] = 3u; hdr[3] = 0u;   /* Win11 NLS version 6.4.3.0 */
                hdr[4] = 14u;                                         /* section type 14 */
                hdr[5] = 0x0040u;                                     /* primary weight table offset */
                uint16_t *wt = (uint16_t *)(data.data() + 0x0040u);
                for (uint32_t c = 0; c < 256u; c++) {
                    uint32_t uc = (c >= 'a' && c <= 'z') ? (c - 32u) : c;
                    wt[c] = (uint16_t)((uc << 8) | (c >= 'a' && c <= 'z' ? 0x02u : 0x01u));
                }
            }
            fd = memfd_create("nls", MFD_CLOEXEC);
            if (fd < 0) return nullptr;
            if (!tt_fd_fill(fd, sz)) { close(fd); return nullptr; }
            for (size_t off = 0; off < data.size(); ) {
                ssize_t w = pwrite(fd, data.data() + off, data.size() - off, (off_t)off);
                if (w < 0 && errno == EINTR) continue;
                if (w <= 0) { close(fd); return nullptr; }
                off += (size_t)w;
            }
            if (!tt::try_hash_insert_probe(cache)) { close(fd); return nullptr; }
            cache.emplace(key, nls_fd_entry{ fd, sz });
        }
    }
    void *ro = tt_map_view_raw(fd, sz, 2u /* PAGE_READONLY */, nullptr, nullptr, 4u /* FILE_MAP_READ */, 0, sz, nullptr, 0, nullptr);
    if (ro && sz_out) *sz_out = sz;
    return ro;
}

static WINAPI NTSTATUS tt_NtGetNlsSectionPtr(ULONG type, ULONG id, void *unknown, void **ptr, SIZE_T *size)
{
    (void)unknown;
    NTSTATUS st = 0;
    if (!ptr) return ST_INVALID_PARAMETER;
    if (!probe_wr(ptr, sizeof *ptr, &st)) return st;
    if (size && !probe_wr(size, sizeof *size, &st)) return st;
    /* 9 (sort keys), 10 (case map) and 13 are gone in Windows 11 */
    if (type != 11 && type != 12 && type != 14) return (NTSTATUS)0xC00000EFu; /* STATUS_INVALID_PARAMETER_1 */
    if (type == 11) {
        typedef BOOL (WINAPI *ivcp_t)(UINT);
        static void *s_ivcp;
        auto pIVCP = (ivcp_t)tt_cached_builtin(&s_ivcp, "kernel32", "IsValidCodePage");
        if (!id || id == 65000 || id == 65001 || !pIVCP || !pIVCP(id))
            return (NTSTATUS)0xC0000034u; /* STATUS_OBJECT_NAME_NOT_FOUND */
    }
    if (type == 12 && id != 1 && id != 2 && id != 5 && id != 6 && id != 13)
        return (NTSTATUS)0xC0000034u; /* STATUS_OBJECT_NAME_NOT_FOUND */
    size_t sz = 0;
    void *p = map_nls_section(type, id, &sz);
    if (!p) return ST_NO_MEMORY;
    SIZE_T s = sz;
    if ((size && !tt_poke_copy(size, &s, sizeof s)) || !tt_poke_copy(ptr, &p, sizeof p)) {
        tt_unmap_view_local(p, true);
        return ST_ACCESS_VIOLATION;
    }
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtInitializeNlsFiles(void **ptr, DWORD *lcid, int64_t *size)
{
    NTSTATUS st = 0;
    if (!probe_wr(ptr, sizeof *ptr, &st)) return st;
    if (!probe_wr(lcid, sizeof *lcid, &st)) return st;
    if (size && !probe_wr(size, sizeof *size, &st)) return st;
    init_nls_defaults();
    DWORD sys = __atomic_load_n(&g_sys_lcid, __ATOMIC_ACQUIRE);
    size_t sz = 0;
    void *p = map_nls_section(0xFFFFu, sys, &sz);
    if (!p) return ST_NO_MEMORY;
    int64_t s = 0x1000;
    if (!tt_poke_copy(lcid, &sys, sizeof sys) ||
        (size && !tt_poke_copy(size, &s, sizeof s)) ||
        !tt_poke_copy(ptr, &p, sizeof p)) {
        tt_unmap_view_local(p, true);
        return ST_ACCESS_VIOLATION;
    }
    return ST_OK;
}

/* ================================================================== Thread / WorkerFactory / Virtual */

static WINAPI NTSTATUS tt_NtCreateThread(HANDLE *out, DWORD access, const OA_ *oa, HANDLE process,
                                         CLIENT_ID_ *cid, const void *ctx, const void *init_teb, BOOLEAN suspended)
{
    NTSTATUS st = 0;
    if (!probe_wr(out, sizeof *out, &st)) return st;
    if (cid && !probe_wr(cid, sizeof *cid, &st)) return st;
    if (!ctx || !probe_rd(ctx, 256, &st)) return ctx ? st : ST_INVALID_PARAMETER;
    if (!init_teb || !probe_rd(init_teb, 5 * sizeof(void *), &st)) return init_teb ? st : ST_INVALID_PARAMETER;
    OA_ oa_copy{}; std::u16string nm; bool has_nm = false;
    if (!tt_alpc::read_oa_name_impl(oa, oa_copy, nm, has_nm, &st, true, true)) return st;

    /* Extract entry point & arg from CONTEXT (x64: Rcx=start, Rdx=arg or Rip; i386: Eax=start, Ebx=arg or Eip) */
    void *start = nullptr, *arg = nullptr;
#ifdef __x86_64__
    /* CONTEXT64 offsets: Rcx=0x80, Rdx=0x88, Rip=0xF8 */
    uint64_t rcx = 0, rdx = 0, rip = 0;
    if (!tt_probe_peek_copy(&rcx, (const BYTE *)ctx + 0x80, 8) ||
        !tt_probe_peek_copy(&rdx, (const BYTE *)ctx + 0x88, 8) ||
        !tt_probe_peek_copy(&rip, (const BYTE *)ctx + 0xF8, 8))
        return ST_ACCESS_VIOLATION;
    start = (void *)(uintptr_t)(rcx ? rcx : rip);
    arg   = (void *)(uintptr_t)rdx;
#else
    /* CONTEXT32 offsets: Ebx=0xA4, Eax=0xB0, Eip=0xB8 */
    uint32_t ebx = 0, eax = 0, eip = 0;
    if (!tt_probe_peek_copy(&ebx, (const BYTE *)ctx + 0xA4, 4) ||
        !tt_probe_peek_copy(&eax, (const BYTE *)ctx + 0xB0, 4) ||
        !tt_probe_peek_copy(&eip, (const BYTE *)ctx + 0xB8, 4))
        return ST_ACCESS_VIOLATION;
    start = (void *)(uintptr_t)(eax ? eax : eip);
    arg   = (void *)(uintptr_t)ebx;
#endif
    struct PS_ATTR_ { ULONG_PTR Attribute; SIZE_T Size; void *ValuePtr; SIZE_T *ReturnLength; };
    struct PS_LIST_ { SIZE_T TotalLength; PS_ATTR_ Attrs[1]; } attrs{};
    if (cid) {
        attrs.TotalLength = sizeof attrs;
        attrs.Attrs[0] = { 0x10003 /* PS_ATTRIBUTE_CLIENT_ID */, sizeof *cid, cid, nullptr };
    }
    return tt_nt_create_thread_ex_internal(out, access, oa, process, start, arg, suspended ? 1u : 0u, 0, 0, 0,
                                           cid ? &attrs : nullptr, true, true, false);
}

static WINAPI NTSTATUS tt_NtCreatePagingFile(const UNICODE_STRING *name, const int64_t *min_sz,
                                             const int64_t *max_sz, const int64_t *actual_sz)
{
    (void)actual_sz;
    NTSTATUS st = 0;
    std::u16string nm;
    if (!read_us(name, nm, &st)) return st;
    if (!min_sz || !probe_rd(min_sz, sizeof *min_sz, &st)) return min_sz ? st : ST_INVALID_PARAMETER;
    if (!max_sz || !probe_rd(max_sz, sizeof *max_sz, &st)) return max_sz ? st : ST_INVALID_PARAMETER;
    return ST_PRIVILEGE_NOT_HELD;
}

static WINAPI NTSTATUS tt_NtSetLdtEntries(ULONG sel1, ULONG lo1, ULONG hi1, ULONG sel2, ULONG lo2, ULONG hi2)
{
    (void)lo1; (void)hi1; (void)lo2; (void)hi2;
#ifdef __x86_64__
    (void)sel1; (void)sel2;
    return ST_NOT_IMPLEMENTED;
#else
    if ((sel1 >> 16) || (sel2 >> 16)) return ST_INVALID_LDT_DESCRIPTOR;
    return ST_OK;
#endif
}

/* ================================================================== System / Power / Debug / Profile / Time / Trace / Driver */

static WINAPI NTSTATUS tt_NtConvertBetweenAuxiliaryCounterAndPerformanceCounter(ULONG flag, const uint64_t *from,
                                                                                 uint64_t *to, uint64_t *error)
{
    NTSTATUS st = 0;
    if (!probe_rd(from, sizeof *from, &st)) return st;   /* NULL: STATUS_ACCESS_VIOLATION; a guard page keeps its status */
    if (!probe_wr(to, sizeof *to, &st)) return st;
    if (error && !probe_wr(error, sizeof *error, &st)) return st;
    (void)flag;
    return ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_NtDisplayString(const UNICODE_STRING *str)
{
    NTSTATUS st = 0;
    std::u16string s;
    if (!read_us(str, s, &st)) return st;
    if (!s.empty()) {
        char *u8 = tt_w2u((const WCHAR *)s.data(), (int)s.size());
        if (u8) { tt_log("%s\n", u8); free(u8); }
    }
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtInitiatePowerAction(ULONG action, ULONG state, ULONG flags, BOOLEAN async)
{
    (void)flags; (void)async;
    if (action > 7 || state > 7) return ST_INVALID_PARAMETER;
    return ST_PRIVILEGE_NOT_HELD;
}

static bool parse_driver_reg_path(const std::u16string &s, std::u16string &subkey, std::string &svc_name, NTSTATUS *st_out)
{
    if (s.find(u'\0') != std::u16string::npos) { *st_out = ST_OBJECT_NAME_INVALID; return false; }
    if (s[0] != u'\\') { *st_out = (NTSTATUS)0xC000003Bu /* STATUS_OBJECT_PATH_SYNTAX_BAD */; return false; }
    if (s.size() >= 2 && s[1] == u'\\') { *st_out = ST_OBJECT_NAME_INVALID; return false; }
    std::u16string low = fold_ci(s);
    while (low.size() > 1 && low.back() == u'\\') low.pop_back();
    std::u16string orig = s.substr(0, low.size());
    if (low.rfind(u"\\device\\", 0) == 0 || low.rfind(u"\\??\\", 0) == 0 || low.rfind(u"\\dosdevices\\", 0) == 0) {
        *st_out = ST_OBJECT_TYPE_MISMATCH;
        return false;
    }
    static constexpr std::u16string_view kPrefix = u"\\registry\\machine\\";
    if (low.size() <= kPrefix.size() || low.compare(0, kPrefix.size(), kPrefix) != 0) {
        *st_out = ST_OBJECT_NAME_NOT_FOUND;
        return false;
    }
    size_t lead = orig.find_first_not_of(u'\\', kPrefix.size());
    if (lead == std::u16string::npos) { *st_out = ST_OBJECT_NAME_NOT_FOUND; return false; }
    size_t tail = orig.size();
    while (tail > lead && orig[tail - 1] == u'\\') tail--;
    subkey = orig.substr(lead, tail - lead);
    size_t sl = subkey.find_last_of(u'\\');
    std::u16string leaf = (sl == std::u16string::npos) ? subkey : subkey.substr(sl + 1);
    svc_name = tt_u16_to_utf8(leaf.c_str(), leaf.size());
    return true;
}

static NTSTATUS open_driver_reg_key(const std::u16string &subkey, HANDLE *hk_out)
{
    typedef LONG (WINAPI *ropen_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    static void *s_ropen;
    auto ropen = (ropen_t)tt_cached_builtin(&s_ropen, "advapi32", "RegOpenKeyExW");
    if (!ropen) return ST_OBJECT_NAME_NOT_FOUND;
    tt_reg_system reg_sys_;
    HANDLE hk = nullptr;
    LONG rc = ropen((HANDLE)(ULONG_PTR)0x80000002u /* HKEY_LOCAL_MACHINE */,
                    (const WCHAR *)subkey.c_str(), 0, 0x20019u /* KEY_READ */ | 0x0100u /* KEY_WOW64_64KEY */, &hk);
    if (rc != 0) return rc == 5 ? ST_ACCESS_DENIED : ST_OBJECT_NAME_NOT_FOUND;
    *hk_out = hk;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtLoadDriver(const UNICODE_STRING *name)
{
    NTSTATUS st = 0;
    std::u16string s;
    if (!read_us(name, s, &st)) return st;
    if (s.empty()) return ST_OBJECT_NAME_INVALID;
    if (!tt_privilege_enabled(10 /* SeLoadDriverPrivilege */)) return ST_PRIVILEGE_NOT_HELD;
    std::u16string subkey;
    std::string svc_name;
    if (!parse_driver_reg_path(s, subkey, svc_name, &st)) return st;
    DWORD saved_err = tt_get_last_error();
    HANDLE hk = nullptr;
    st = open_driver_reg_key(subkey, &hk);
    if (st != ST_OK) { tt_set_last_error(saved_err); return st; }
    typedef LONG (WINAPI *rquery_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *rclose_t)(HANDLE);
    static void *s_rquery, *s_rclose;
    auto rquery = (rquery_t)tt_cached_builtin(&s_rquery, "advapi32", "RegQueryValueExW");
    auto rclose = (rclose_t)tt_cached_builtin(&s_rclose, "advapi32", "RegCloseKey");
    std::string img_path;
    if (rquery) {
        tt_reg_system reg_sys_;
        DWORD ty = 0, cb = 0;
        if (rquery(hk, (const WCHAR *)u"ImagePath", nullptr, &ty, nullptr, &cb) == 0 &&
            (ty == 1 /* REG_SZ */ || ty == 2 /* REG_EXPAND_SZ */) && cb >= 2 && cb <= 65536u) {
            std::vector<WCHAR> buf(cb / 2 + 1, 0);
            DWORD cb2 = cb;
            if (rquery(hk, (const WCHAR *)u"ImagePath", nullptr, &ty, (BYTE *)buf.data(), &cb2) == 0) {
                size_t wlen = 0;
                while (wlen < cb2 / 2 && buf[wlen]) wlen++;
                img_path = tt_u16_to_utf8((const char16_t *)buf.data(), wlen);
            }
        }
    }
    if (rclose) { tt_reg_system reg_sys_; rclose(hk); }
    if (tt_is_builtin_running_driver(svc_name)) {
        tt_set_last_error(saved_err);
        return (NTSTATUS)0xC000010Eu; /* STATUS_IMAGE_ALREADY_LOADED */
    }
    if (img_path.empty() && !svc_name.empty())
        img_path = "\\SystemRoot\\System32\\drivers\\" + svc_name + ".sys";
    DWORD verr = tt_validate_driver_image(img_path);
    tt_set_last_error(saved_err);
    if (verr == ERROR_PATH_NOT_FOUND) return (NTSTATUS)0xC000003Au; /* STATUS_OBJECT_PATH_NOT_FOUND */
    if (verr == ERROR_FILE_NOT_FOUND) return ST_OBJECT_NAME_NOT_FOUND;
    if (verr == ERROR_ACCESS_DENIED) return ST_ACCESS_DENIED;
    if (verr == 193 /* ERROR_BAD_EXE_FORMAT */) return (NTSTATUS)0xC000007Bu; /* STATUS_INVALID_IMAGE_FORMAT */
    if (verr != 0) return ST_NOT_SUPPORTED;
    tt_log_unsupported_driver(img_path, svc_name);
    return (NTSTATUS)0xC000036Cu; /* STATUS_DRIVER_BLOCKED */
}

static WINAPI NTSTATUS tt_NtUnloadDriver(const UNICODE_STRING *name)
{
    NTSTATUS st = 0;
    std::u16string s;
    if (!read_us(name, s, &st)) return st;
    if (s.empty()) return ST_OBJECT_NAME_INVALID;
    if (!tt_privilege_enabled(10 /* SeLoadDriverPrivilege */)) return ST_PRIVILEGE_NOT_HELD;
    std::u16string subkey;
    std::string svc_name;
    if (!parse_driver_reg_path(s, subkey, svc_name, &st)) return st;
    DWORD saved_err = tt_get_last_error();
    HANDLE hk = nullptr;
    st = open_driver_reg_key(subkey, &hk);
    if (st != ST_OK) { tt_set_last_error(saved_err); return st; }
    typedef LONG (WINAPI *rclose_t)(HANDLE);
    static void *s_rclose;
    if (auto rclose = (rclose_t)tt_cached_builtin(&s_rclose, "advapi32", "RegCloseKey")) {
        tt_reg_system reg_sys_;
        rclose(hk);
    }
    tt_set_last_error(saved_err);
    if (tt_is_builtin_running_driver(svc_name))
        return (NTSTATUS)0xC0000010u; /* STATUS_INVALID_DEVICE_REQUEST */
    return ST_OBJECT_NAME_NOT_FOUND;
}

static WINAPI NTSTATUS tt_NtEnumerateSystemEnvironmentValuesEx(ULONG info_class, void *buf, ULONG *len)
{
    NTSTATUS st = 0;
    ULONG blen = 0;
    if (!tt_probe_read_val(len, &blen, &st)) return st;
    if (!tt_probe_write_range(len, sizeof *len, &st)) return st;
    if (buf && blen && !tt_probe_write_range(buf, blen, &st)) return st;
    if (!tt_privilege_enabled(22 /* SeSystemEnvironmentPrivilege */)) return ST_PRIVILEGE_NOT_HELD;
    if (info_class != 1 && info_class != 2) return ST_INVALID_PARAMETER;

    if (!tt_efi_has_efivars()) return ST_NOT_IMPLEMENTED;
    std::string efivars_dir = std::string(tt_efi_root()) + "/efivars";
    DIR *d = opendir(efivars_dir.c_str());
    if (!d) return errno == EACCES ? ST_PRIVILEGE_NOT_HELD : ST_NOT_IMPLEMENTED;

    tt::TryBuf out, prev_entry;
    bool oom = false;
    while (dirent *e = readdir(d)) {
        const char *fn = e->d_name;
        size_t flen = strlen(fn);
        if (flen < 38 || fn[flen - 37] != '-') continue;   /* <Name>-<8-4-4-4-12> */
        struct G_ { DWORD d1; WORD d2, d3; BYTE d4[8]; } g{};
        if (!tt_guid_parse_a(fn + flen - 36, 36, &g, TT_GUID_BARE_ONLY))
            continue;

        size_t nlen = flen - 37;
        WCHAR *wn = tt_u2w(fn, (int)nlen);
        if (!wn) continue;
        size_t wchars = tt_wcslen(wn);
        size_t name_bytes = (wchars + 1) * sizeof(WCHAR);

        ULONG attr_v = 0;
        tt::TryBuf raw;
        if (info_class == 2) {
            int fd = tt_openat_eintr(dirfd(d), fn, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
            if (fd < 0) { free(wn); continue; }
            struct stat fst{};
            bool ok = fstat(fd, &fst) == 0 && S_ISREG(fst.st_mode);
            if (ok) {
                BYTE chunk[2048];
                for (;;) {
                    ssize_t nr = read(fd, chunk, sizeof chunk);
                    if (nr < 0 && errno == EINTR) continue;
                    if (nr < 0) { ok = false; break; }
                    if (nr == 0) break;
                    if (!raw.append(chunk, (size_t)nr)) { oom = true; ok = false; break; }
                }
                if (ok && raw.size() >= 4) {
                    memcpy(&attr_v, raw.data(), 4);
                } else {
                    ok = false;
                }
            }
            close(fd);
            if (oom) { free(wn); break; }
            if (!ok) { free(wn); continue; }
        }

        size_t val_len = raw.size() > 4 ? (raw.size() - 4) : 0;
        size_t hdr_sz = (info_class == 1) ? (4u + 16u) : (16u + 16u);
        size_t val_off = 0, raw_sz = 0, entry_sz = 0;
        if (__builtin_add_overflow(hdr_sz, name_bytes, &val_off)) { free(wn); continue; }
        if (info_class == 2) {
            if (__builtin_add_overflow(val_off, (size_t)3u, &val_off)) { free(wn); continue; }
            val_off &= ~(size_t)3u;
            if (__builtin_add_overflow(val_off, val_len, &raw_sz)) { free(wn); continue; }
        } else {
            raw_sz = val_off;
        }
        if (__builtin_add_overflow(raw_sz, (size_t)3u, &entry_sz)) { free(wn); continue; }
        entry_sz &= ~(size_t)3u;
        size_t new_total = 0;
        if (__builtin_add_overflow(out.size(), prev_entry.size(), &new_total) ||
            __builtin_add_overflow(new_total, entry_sz, &new_total) ||
            new_total > UINT32_MAX || val_len > UINT32_MAX || val_off > UINT32_MAX) {
            free(wn);
            oom = true;
            break;
        }

        tt::TryBuf cur;
        static const BYTE zpad[4] = {};
        ULONG zero = 0;
        bool app_ok = cur.append(&zero, 4);
        if (info_class == 1) {
            app_ok = app_ok && cur.append(&g, 16) && cur.append(wn, name_bytes);
        } else {
            ULONG vo = (ULONG)val_off, vl = (ULONG)val_len;
            size_t name_pad = val_off - (32u + name_bytes);
            app_ok = app_ok && cur.append(&vo, 4) && cur.append(&vl, 4) && cur.append(&attr_v, 4) &&
                     cur.append(&g, 16) && cur.append(wn, name_bytes) &&
                     (!name_pad || cur.append(zpad, name_pad)) &&
                     (!val_len || cur.append(raw.data() + 4, val_len));
        }
        size_t tail_pad = entry_sz - cur.size();
        app_ok = app_ok && (!tail_pad || cur.append(zpad, tail_pad));
        free(wn);
        if (!app_ok) { oom = true; break; }

        if (prev_entry.size() > 0) {
            ULONG delta = (ULONG)prev_entry.size();
            if (!out.append(&delta, 4) || !out.append(prev_entry.data() + 4, prev_entry.size() - 4)) {
                oom = true;
                break;
            }
        }
        prev_entry = std::move(cur);
    }
    closedir(d);
    if (!oom && prev_entry.size() > 0) {
        if (!out.append(prev_entry.data(), prev_entry.size())) oom = true;
    }
    if (oom) return ST_NO_MEMORY;

    ULONG total = (ULONG)out.size();
    if (!tt_poke_copy(len, &total, sizeof total)) return ST_ACCESS_VIOLATION;
    if (total == 0) return ST_OK;
    if (!buf || blen < total) return ST_BUFFER_TOO_SMALL;
    if (!tt_poke_copy(buf, out.data(), total)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtQuerySystemEnvironmentValue(const UNICODE_STRING *name, WCHAR *buf, ULONG len, ULONG *ret_len)
{
    NTSTATUS st = 0;
    std::u16string s;
    if (!read_us(name, s, &st)) return st;
    if (len && !probe_wr(buf, len, &st)) return st;
    if (ret_len && !probe_wr(ret_len, sizeof *ret_len, &st)) return st;
    if (!tt_privilege_enabled(22 /* SeSystemEnvironmentPrivilege */)) return ST_PRIVILEGE_NOT_HELD;
    if (s.empty()) return ST_INVALID_PARAMETER;
    if (!tt_efi_has_efivars()) return ST_NOT_IMPLEMENTED;
    return ST_VARIABLE_NOT_FOUND;
}

static WINAPI NTSTATUS tt_NtQuerySystemEnvironmentValueEx(const UNICODE_STRING *name, const void *vendor_guid,
                                                           void *buf, ULONG *len, ULONG *attribs)
{
    /* Win11 26100 checks SeSystemEnvironmentPrivilege before probing user pointers */
    if (!tt_privilege_enabled(22 /* SeSystemEnvironmentPrivilege */)) return ST_PRIVILEGE_NOT_HELD;
    NTSTATUS st = 0;
    std::u16string s;
    if (!read_us(name, s, &st)) return st;
    if (!vendor_guid || !probe_rd(vendor_guid, 16, &st)) return vendor_guid ? st : ST_ACCESS_VIOLATION;
    BYTE guid_snap[16];
    if (!tt_peek_copy(guid_snap, vendor_guid, sizeof guid_snap)) return ST_ACCESS_VIOLATION;
    if (!len || !probe_rd(len, sizeof *len, &st) || !probe_wr(len, sizeof *len, &st)) return len ? st : ST_ACCESS_VIOLATION;
    ULONG blen = 0;
    if (!tt_peek_copy(&blen, len, sizeof blen)) return ST_ACCESS_VIOLATION;
    if (blen && buf && !probe_wr(buf, blen, &st)) return st;
    if (attribs && !probe_wr(attribs, sizeof *attribs, &st)) return st;
    if (s.empty()) return ST_INVALID_PARAMETER;
    /* Reject path separators, embedded NUL, and traversal segments before touching host efivarfs */
    if (s == u"." || s == u"..") return ST_INVALID_PARAMETER;
    for (size_t i = 0; i < s.size(); i++) {
        char16_t c = s[i];
        if (c == 0 || c == u'/' || c == u'\\') return ST_INVALID_PARAMETER;
        if (c == u'.' && i + 1 < s.size() && s[i + 1] == u'.') return ST_INVALID_PARAMETER;
    }
    if (!tt_efi_has_efivars()) return ST_NOT_IMPLEMENTED;

    /* Try reading Linux efivarfs (/sys/firmware/efi/efivars/<Name>-<GUID>) if present */
    char *u8 = tt_w2u((const WCHAR *)s.data(), (int)s.size());
    if (!u8) return ST_NO_MEMORY;
    std::vector<uint8_t> data;
    uint32_t attr_v = 0;
    int rd_err = 0;
    bool ok = tt_efi_read_var(u8, guid_snap, data, &attr_v, 1024 * 1024, &rd_err);
    free(u8);
    if (!ok) {
        if (rd_err == EACCES) return ST_PRIVILEGE_NOT_HELD;
        if (rd_err == EINVAL) return ST_INVALID_PARAMETER;
        return ST_VARIABLE_NOT_FOUND;
    }
    ULONG data_sz = (ULONG)data.size();
    if (attribs && !tt_poke_copy(attribs, &attr_v, sizeof attr_v)) return ST_ACCESS_VIOLATION;
    if (!tt_poke_copy(len, &data_sz, sizeof data_sz)) return ST_ACCESS_VIOLATION;
    if (!buf || blen < data_sz) return ST_BUFFER_TOO_SMALL;
    if (data_sz && !tt_poke_copy(buf, data.data(), data_sz)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

namespace {
pthread_mutex_t g_prof_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<ULONG, ULONG> g_prof_intervals;
} // namespace

static WINAPI NTSTATUS tt_NtSetIntervalProfile(ULONG interval, ULONG source)
{
    if (source > 32) return ST_INVALID_PARAMETER;
    tt::SysvScopedLock l(g_prof_lock);
    if (g_prof_intervals.find(source) == g_prof_intervals.end() &&
        !tt::try_hash_insert_probe(g_prof_intervals))
        return ST_NO_MEMORY;
    g_prof_intervals[source] = interval ? interval : 10000;
    return ST_OK;
}
/* the interval NtSetIntervalProfile set for a profile source (100 ns units); ProfileTime (0) starts at Windows'
 * default (KiProfileInterval 39063, 3.9 ms), a source never set (or one Windows does not profile) reads 0 */
static WINAPI TT_NOSP NTSTATUS tt_NtQueryIntervalProfile(ULONG source, ULONG *interval)
{
    NTSTATUS st = 0;
    if (!probe_wr(interval, sizeof *interval, &st)) return st;
    ULONG v = source == 0 ? 39063u : 0u;
    {
        tt::ScopedLock l(g_prof_lock);
        auto it = g_prof_intervals.find(source);
        if (it != g_prof_intervals.end()) v = it->second;
    }
    if (!tt_poke_copy(interval, &v, sizeof v)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtSetSystemInformation(ULONG cls, const void *info, ULONG len)
{
    /* Win11 10.0.26100 settable class table (cls 0..255); never mutates host kernel state */
    enum : uint8_t {
        INV, UNS, NIM, PRM, DNY, PRV, NOS, IBS, OK0,
        L8P, L4P, L4D, L4H, P31, G68, G77, G90, G91,
    };
    static const uint8_t cls_kind[256] = {
#if TT_64
        /*   0 */ INV, INV, INV, INV, INV, INV, INV, INV, INV, L4D, INV, INV, INV, INV, INV, INV,
        /*  16 */ INV, INV, INV, INV, INV, L8P, INV, INV, L8P, INV, L8P, L8P, L8P, INV, PRV, P31,
        /*  32 */ INV, INV, PRV, INV, INV, L8P, L8P, L4H, L8P, L8P, INV, INV, INV, INV, L8P, NIM,
        /*  48 */ NIM, INV, INV, DNY, INV, INV, L8P, INV, L8P, INV, INV, L4P, INV, INV, INV, INV,
        /*  64 */ INV, INV, INV, INV, INV, NOS, INV, NOS, PRM, INV, NIM, PRV, INV, INV, INV, DNY,
        /*  80 */ L4P, L8P, L8P, INV, INV, INV, DNY, DNY, INV, PRV, INV, DNY, DNY, L8P, DNY, NOS,
        /*  96 */ INV, L8P, INV, INV, INV, INV, L8P, INV, L4P, INV, INV, INV, INV, IBS, NIM, L4D,
        /* 112 */ INV, UNS, INV, INV, INV, INV, INV, INV, INV, INV, INV, INV, INV, INV, PRV, L8P,
        /* 128 */ INV, DNY, L8P, DNY, L4P, INV, L8P, INV, INV, INV, INV, INV, INV, INV, L8P, INV,
        /* 144 */ INV, INV, INV, INV, INV, INV, PRV, PRV, L8P, INV, INV, OK0, INV, INV, INV, NOS,
        /* 160 */ INV, DNY, INV, INV, L8P, INV, INV, INV, G68, INV, L8P, INV, INV, INV, INV, INV,
        /* 176 */ L8P, G77, INV, INV, INV, INV, INV, INV, INV, INV, INV, L8P, INV, INV, G90, G91,
        /* 192 */ INV, INV, G91, INV, INV, INV, INV, L8P, INV, INV, INV, INV, L8P, INV, L8P, L4D,
        /* 208 */ INV, INV, L4P, INV, L4P, INV, INV, INV, INV, DNY, DNY, L8P, L8P, INV, INV, PRV,
        /* 224 */ L4P, L4P, PRV, INV, L8P, L8P, INV, INV, INV, NOS, INV, DNY, INV, INV, INV, INV,
        /* 240 */ INV, INV, INV, NOS, INV, L4H, L4H, INV, INV, INV, INV, INV, INV, INV, INV, INV,
#else
        /*   0 */ INV, INV, INV, INV, INV, INV, INV, INV, INV, L4D, INV, INV, INV, INV, INV, INV,
        /*  16 */ INV, INV, INV, INV, INV, L8P, INV, INV, L8P, INV, PRV, PRV, L8P, INV, PRV, P31,
        /*  32 */ INV, INV, PRV, INV, INV, L8P, L8P, L4H, L8P, L8P, INV, INV, INV, INV, L4P, NIM,
        /*  48 */ NIM, INV, INV, DNY, INV, INV, PRV, INV, L8P, INV, INV, L4P, INV, INV, INV, INV,
        /*  64 */ INV, INV, INV, INV, INV, INV, INV, INV, PRM, INV, INV, PRV, INV, INV, INV, INV,
        /*  80 */ L4P, L8P, L8P, INV, L8P, INV, L8P, DNY, INV, PRV, INV, DNY, L8P, L8P, DNY, L8P,
        /*  96 */ INV, L8P, INV, INV, INV, INV, L8P, INV, L4P, INV, INV, INV, INV, INV, L8P, INV,
        /* 112 */ INV, UNS, INV, INV, INV, INV, INV, L8P, L8P, INV, INV, INV, INV, INV, INV, INV,
        /* 128 */ INV, INV, INV, INV, L4P, INV, L8P, INV, INV, INV, INV, INV, INV, INV, INV, INV,
        /* 144 */ INV, INV, INV, INV, INV, INV, INV, INV, L4P, INV, INV, INV, INV, INV, INV, INV,
        /* 160 */ INV, INV, INV, INV, L8P, INV, INV, INV, G68, INV, INV, INV, INV, INV, INV, INV,
        /* 176 */ L8P, INV, INV, INV, INV, INV, INV, INV, INV, INV, INV, L8P, INV, INV, INV, INV,
        /* 192 */ INV, INV, INV, INV, INV, INV, INV, INV, INV, INV, INV, INV, INV, INV, L8P, L4D,
        /* 208 */ INV, INV, L4P, INV, L4P, INV, INV, INV, INV, INV, INV, INV, INV, INV, INV, INV,
        /* 224 */ INV, INV, INV, INV, L8P, L8P, INV, INV, INV, INV, INV, INV, INV, INV, INV, INV,
        /* 240 */ INV, INV, INV, INV, INV, INV, L4H, INV, INV, INV, INV, INV, INV, INV, INV, INV,
#endif
    };
    if (cls >= 256) return ST_INVALID_INFO_CLASS;
    NTSTATUS st = 0;
    switch (cls_kind[cls]) {
    case INV: return ST_INVALID_INFO_CLASS;
    case UNS: return ST_UNSUCCESSFUL;
    case NIM: return ST_NOT_IMPLEMENTED;
    case PRM: return ST_INVALID_PARAMETER;
    case DNY: return ST_ACCESS_DENIED;
    case NOS: return ST_NOT_SUPPORTED;
    case IBS: return ST_INVALID_BUFFER_SIZE;
    case OK0: return ST_OK;
    case PRV: {
        DWORD priv = (cls == 26 || cls == 27 || cls == 54) ? 10u /* SeLoadDriverPrivilege */ : 7u /* SeTcbPrivilege */;
        return tt_privilege_enabled(priv) ? ST_ACCESS_DENIED : ST_PRIVILEGE_NOT_HELD;
    }
    case L8P:
        if (cls == 28) { /* SystemTimeAdjustmentInformation: SYSTEM_TIME_ADJUSTMENT (8 bytes) */
            if (len != 8) return ST_INFO_LENGTH_MISMATCH;
            if (!probe_rd(info, 8, &st)) return st;
            return tt_privilege_enabled(12 /* SeSystemtimePrivilege */) ? ST_OK : ST_PRIVILEGE_NOT_HELD;
        }
        if (len < 8) return ST_INFO_LENGTH_MISMATCH;
        if (!probe_rd(info, len, &st)) return st;
        {
            DWORD priv = (cls == 21 || cls == 40) ? 5u /* SeIncreaseQuotaPrivilege */ :
                         (cls == 26 || cls == 27 || cls == 38 || cls == 41 || cls == 54) ? 10u /* SeLoadDriverPrivilege */ : 7u;
            return tt_privilege_enabled(priv) ? ST_ACCESS_DENIED : ST_PRIVILEGE_NOT_HELD;
        }
    case L4P:
        if (cls == 80) { /* SystemMemoryListInformation (4 bytes) */
            if (len != 4) return ST_INFO_LENGTH_MISMATCH;
            if (!probe_rd(info, 4, &st)) return st;
            return tt_privilege_enabled(13 /* SeProfileSingleProcessPrivilege */) ? ST_OK : ST_PRIVILEGE_NOT_HELD;
        }
        if (len < 4) return ST_INFO_LENGTH_MISMATCH;
        if (!probe_rd(info, len, &st)) return st;
        return tt_privilege_enabled(7) ? ST_ACCESS_DENIED : ST_PRIVILEGE_NOT_HELD;
    case L4D:
        if (len < 4) return ST_INFO_LENGTH_MISMATCH;
        return ST_ACCESS_DENIED;
    case L4H:
        if (len != 4) return ST_INFO_LENGTH_MISMATCH;
        if (!tt_privilege_enabled(7 /* SeTcbPrivilege */)) return ST_PRIVILEGE_NOT_HELD;
        if (!probe_rd(info, 4, &st)) return st;
        return cls == 39 /* SystemPrioritySeperation */ ? ST_OK : ST_ACCESS_DENIED;
    case P31:
        if (len < 4) return ST_INVALID_PARAMETER;
        if (!probe_rd(info, len, &st)) return st;
        return tt_privilege_enabled(7) ? ST_ACCESS_DENIED : ST_PRIVILEGE_NOT_HELD;
    case G68:
        if (len == 0) return ST_ACCESS_DENIED;
        if (len < 8) return ST_INFO_LENGTH_MISMATCH;
        if (!probe_rd(info, len, &st)) return st;
        return ST_ACCESS_DENIED;
    case G77:
        if (len == 0) return ST_OK;
        if (len < 8) return ST_INFO_LENGTH_MISMATCH;
        if (!probe_rd(info, len, &st)) return st;
        return ST_ACCESS_DENIED;
    case G90:
        return len == 0 ? ST_INFO_LENGTH_MISMATCH : ST_ACCESS_DENIED;
    case G91:
        if (len == 0) return tt_privilege_enabled(7) ? ST_ACCESS_DENIED : ST_PRIVILEGE_NOT_HELD;
        return ST_INVALID_PARAMETER;
    }
    return ST_INVALID_INFO_CLASS;
}

static WINAPI NTSTATUS tt_NtSetSystemTime(const int64_t *new_time, int64_t *old_time)
{
    NTSTATUS st = 0;
    if (!new_time || !probe_rd(new_time, sizeof *new_time, &st)) return new_time ? st : ST_ACCESS_VIOLATION;
    if (old_time && !probe_wr(old_time, sizeof *old_time, &st)) return st;
    int64_t now = (int64_t)tt_now_ft100();
    if (old_time && !tt_poke_copy(old_time, &now, sizeof now)) return ST_ACCESS_VIOLATION;
    int64_t req = 0;
    if (!tt_peek_copy(&req, new_time, sizeof req)) return ST_ACCESS_VIOLATION;
    if (req < 0) return ST_INVALID_PARAMETER;
    if (req >= now - 5000000ll && req <= now + 5000000ll) return ST_OK;
    return ST_PRIVILEGE_NOT_HELD;
}

/* Execution state: each thread's own (SetThreadExecutionState); display holds drive Wayland
 * zwp_idle_inhibit_manager_v1 and both display/system holds drive optional non-blocking D-Bus
 * inhibition (shared with PowerSetRequest). A thread's request ends automatically on thread exit. */
static __thread ULONG tls_exec_state = 0x80000000u; /* ES_CONTINUOUS */
static pthread_mutex_t power_hold_lock = PTHREAD_MUTEX_INITIALIZER;
static int power_display_holds, power_system_holds;
static pthread_key_t exec_key;
static pthread_once_t exec_key_once = PTHREAD_ONCE_INIT;
void tt_power_hold(int display_delta, int system_delta)
{
    pthread_mutex_lock(&power_hold_lock);
    bool was_disp = power_display_holds > 0, was_sys = power_system_holds > 0;
    power_display_holds += display_delta;
    power_system_holds += system_delta;
    bool now_disp = power_display_holds > 0, now_sys = power_system_holds > 0;
    if (display_delta != 0 || now_disp) tt_wl_idle_inhibit(now_disp);
    if (was_disp != now_disp || was_sys != now_sys) tt_portal_idle_inhibit(now_disp, now_sys);
    pthread_mutex_unlock(&power_hold_lock);
}
static void exec_thread_end(void *val)
{
    uintptr_t bits = (uintptr_t)val;
    int dd = (bits & 2u) ? -1 : 0;
    int sd = (bits & 1u) ? -1 : 0;
    if (dd || sd) tt_power_hold(dd, sd);
}
static void exec_key_init(void) { pthread_key_create(&exec_key, exec_thread_end); }

/* A request without ES_CONTINUOUS resets the idle timers once (documented), and programs repeat it, some in every frame. The
 * desktops have no call for that: awake for a minute from the last request, given back by a thread that lives as long. Within
 * the first sixth of a minute further requests only read the clock. */
static pthread_mutex_t pulse_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pulse_cv = PTHREAD_COND_INITIALIZER;
static std::atomic<uint64_t> pulse_renew[2];   /* system, display: a request before this tick (ms) changes nothing */
static uint64_t pulse_end[2];                  /* 0: not held */
static bool pulse_held[2];                     /* true only after tt_power_hold(+1) completed */
static bool pulse_holding[2];                  /* true while tt_power_hold(+1) is in flight */
static int pulse_state;                        /* 0: off, 1: starting, 2: running */
static uintptr_t pulse_gen;
static int pulse_in_flight;
static void *pulse_main(void *arg)
{
    pthread_setname_np(pthread_self(), "tt-idle-hold");
    const uintptr_t my_gen = (uintptr_t)arg;
    for (;;) {
        uint64_t next = UINT64_MAX;
        int off[2] = {};
        {
            tt::SysvScopedLock l(pulse_lock);
            while (pulse_state == 1 && pulse_gen == my_gen) pthread_cond_wait(&pulse_cv, &pulse_lock);
            if (pulse_gen != my_gen || pulse_state != 2) return nullptr;
            const uint64_t now = tt_tick_ms();
            for (int i = 0; i < 2; i++) {
                if (pulse_held[i] && pulse_end[i] && pulse_end[i] <= now) {
                    off[i] = -1;
                    pulse_held[i] = false;
                    pulse_end[i] = 0;
                    pulse_renew[i].store(0, std::memory_order_relaxed);
                } else if (pulse_end[i]) {
                    next = std::min(next, pulse_end[i] > now ? pulse_end[i] - now : 1);
                }
            }
            if (!off[0] && !off[1] && next == UINT64_MAX && pulse_in_flight == 0) {
                pulse_state = 0;
                return nullptr;
            }
        }
        if (off[0] || off[1]) {
            tt_power_hold(off[1], off[0]);
            continue;
        }
        if (next == UINT64_MAX) next = 50;
        struct timespec ts = { (time_t)(next / 1000), (long)(next % 1000) * 1000000 };
        nanosleep(&ts, nullptr);   /* (interrupted: looks again) */
    }
}
static void pulse_spawn_undo(void *p)
{
    if (!p) return;
    const uintptr_t my_gen = (uintptr_t)p;
    tt::PlainLock l(pulse_lock);
    if (pulse_state == 1 && pulse_gen == my_gen) {
        pulse_state = 0;
        pulse_gen++;
        pthread_cond_broadcast(&pulse_cv);
    }
}
static void pulse_flight_undo(void *p)
{
    uintptr_t mask = (uintptr_t)p;
    if (!mask) return;
    tt::PlainLock l(pulse_lock);
    for (int i = 0; i < 2; i++) {
        if (mask & ((uintptr_t)1u << i)) {
            pulse_holding[i] = false;
            if (!pulse_held[i]) {
                pulse_end[i] = 0;
                pulse_renew[i].store(0, std::memory_order_relaxed);
            }
        }
    }
    if (pulse_in_flight > 0) pulse_in_flight--;
}
static __attribute__((noinline, cold)) void pulse_slow(ULONG bits, uint64_t now)
{
    /* TITANIA_TEST_IDLE_HOLD_DIV=N (with the test hooks): an Nth of the minute */
    static const uint64_t minute = [] {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *d = getenv("TITANIA_TEST_IDLE_HOLD_DIV");
        const int n = h && h[0] == '1' && d ? atoi(d) : 1;
        return (uint64_t)(60000 / (n > 0 ? n : 1));
    }();
    tt_wl_available();   /* (the first call connects: not inside the region) */
    tt::UnwindUndo spawn_undo(nullptr, pulse_spawn_undo, true);
    tt::UnwindUndo flight_undo(nullptr, pulse_flight_undo, true);
    int on[2] = {};
    for (;;) {
        bool need_spawn = false;
        uintptr_t my_gen = 0;
        {
            tt::SysvScopedLock l(pulse_lock);
            while (pulse_state == 1 && !tt_process_only_exiter()) tt_cond_wait_look(&pulse_cv, &pulse_lock);
            if (pulse_state == 1) return;
            if (pulse_state == 0) {
                pulse_state = 1;
                my_gen = ++pulse_gen;
                if (!my_gen) my_gen = ++pulse_gen;
                spawn_undo.held((void *)my_gen);
                tt_nosuspend_enter();
                need_spawn = true;
            } else {
                for (int i = 0; i < 2; i++) if (bits & (1u << i)) {
                    if (!pulse_held[i] && !pulse_holding[i]) { on[i] = 1; pulse_holding[i] = true; }
                    pulse_end[i] = now + minute;
                    pulse_renew[i].store(now + minute / 6, std::memory_order_relaxed);
                }
                if (on[0] || on[1]) {
                    pulse_in_flight++;
                    flight_undo.held((void *)(uintptr_t)(on[0] | (on[1] << 1)));
                }
                break;
            }
        }
        if (need_spawn) {
            pthread_t t; pthread_attr_t a;
            pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 256 << 10);
            int rc = pthread_create(&t, &a, pulse_main, (void *)my_gen);
            pthread_attr_destroy(&a);
            {
                tt::PlainLock l(pulse_lock);
                if (rc != 0) {
                    pulse_state = 0;
                    pulse_gen++;
                    spawn_undo.end();
                    pthread_cond_broadcast(&pulse_cv);
                } else {
                    pulse_state = 2;
                    spawn_undo.end();
                    for (int i = 0; i < 2; i++) if (bits & (1u << i)) {
                        if (!pulse_held[i] && !pulse_holding[i]) { on[i] = 1; pulse_holding[i] = true; }
                        pulse_end[i] = now + minute;
                        pulse_renew[i].store(now + minute / 6, std::memory_order_relaxed);
                    }
                    if (on[0] || on[1]) {
                        pulse_in_flight++;
                        flight_undo.held((void *)(uintptr_t)(on[0] | (on[1] << 1)));
                    }
                    pthread_cond_broadcast(&pulse_cv);
                }
            }
            tt_nosuspend_leave();
            if (rc != 0) return;   /* nobody would give it back */
            break;
        }
    }
    if (on[0] || on[1]) {
        tt_power_hold(on[1], on[0]);
        tt::SysvScopedLock l(pulse_lock);
        for (int i = 0; i < 2; i++) if (on[i]) { pulse_held[i] = true; pulse_holding[i] = false; }
        if (pulse_in_flight > 0) pulse_in_flight--;
        flight_undo.end();
    }
}

static WINAPI NTSTATUS tt_NtSetThreadExecutionState(ULONG new_state, ULONG *old_state)
{
    NTSTATUS st = 0;
    if (!old_state || !probe_wr(old_state, sizeof *old_state, &st)) return old_state ? st : ST_ACCESS_VIOLATION;
    /* ES_SYSTEM_REQUIRED(1), ES_DISPLAY_REQUIRED(2), ES_AWAYMODE_REQUIRED(0x40, only with ES_CONTINUOUS), ES_CONTINUOUS;
     * ES_USER_PRESENT(4) is no longer supported (Windows 10 26100 fails it) */
    if ((new_state & ~0x80000043u) || (new_state & 0x80000040u) == 0x40u) return ST_INVALID_PARAMETER;
    ULONG prev = tls_exec_state;
    if (!tt_poke_copy(old_state, &prev, sizeof prev)) return ST_ACCESS_VIOLATION;
    if (!(new_state & 0x80000000u)) {   /* a request for once leaves the state alone */
        const uint64_t now = tt_tick_ms();
        for (int i = 0; i < 2; i++)
            if ((new_state & (1u << i)) && now >= pulse_renew[i].load(std::memory_order_relaxed)) { pulse_slow(new_state, now); break; }
    } else {
        tls_exec_state = new_state;
        bool was_sys = (prev & 1u) != 0, now_sys = (new_state & 1u) != 0;
        bool was_disp = (prev & 2u) != 0, now_disp = (new_state & 2u) != 0;
        if (was_sys != now_sys || was_disp != now_disp) {
            pthread_once(&exec_key_once, exec_key_init);
            uintptr_t bits = (uintptr_t)(new_state & 3u);
            pthread_setspecific(exec_key, bits ? (void *)bits : nullptr);
        }
        tt_power_hold((int)now_disp - (int)was_disp, (int)now_sys - (int)was_sys);
    }
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtShutdownSystem(ULONG action)
{
    if (action > 2) return ST_INVALID_PARAMETER;
    return ST_PRIVILEGE_NOT_HELD;
}

static WINAPI NTSTATUS tt_NtSystemDebugControl(ULONG cmd, const void *in_buf, ULONG in_len,
                                               void *out_buf, ULONG out_len, ULONG *ret_len)
{
    /* Win11 26100: x64 checks !KdDebuggerEnabled (cmd != 29/37 -> STATUS_DEBUGGER_INACTIVE) and SeDebugPrivilege
     * (cmd 29/37 -> STATUS_ACCESS_DENIED) before length/probing; WoW64 checks cmd 29 in_len == 28 in the thunk,
     * forwards cmds 6 and 21..36 -> STATUS_DEBUGGER_INACTIVE, and rejects others with STATUS_NOT_IMPLEMENTED. */
#if TT_64
    if (cmd != 29 && cmd != 37) return ST_DEBUGGER_INACTIVE;
    if (!tt_privilege_enabled(20 /* SeDebugPrivilege */)) return ST_ACCESS_DENIED;
    if (cmd == 29 && in_len != 48u) return ST_INFO_LENGTH_MISMATCH;
#else
    if (cmd == 29) {
        if (in_len != 28u) return ST_INFO_LENGTH_MISMATCH;
        if (!tt_privilege_enabled(20 /* SeDebugPrivilege */)) return ST_ACCESS_DENIED;
    } else if (cmd == 6 || (cmd >= 21 && cmd <= 36)) {
        return ST_DEBUGGER_INACTIVE;
    } else {
        return ST_NOT_IMPLEMENTED;
    }
#endif
    NTSTATUS st = 0;
    if (in_len && !probe_rd(in_buf, in_len, &st)) return st;
    if (out_len && !probe_wr(out_buf, out_len, &st)) return st;
    if (ret_len && !probe_wr(ret_len, sizeof *ret_len, &st)) return st;
    return ST_DEBUGGER_INACTIVE;
}

static WINAPI NTSTATUS tt_NtTraceControl(ULONG code, const void *in_buf, ULONG in_len,
                                         void *out_buf, ULONG out_len, ULONG *ret_len)
{
    NTSTATUS st = 0;
    if (in_len && !probe_rd(in_buf, in_len, &st)) return st;
    if (out_len && !probe_wr(out_buf, out_len, &st)) return st;
    if (ret_len && !probe_wr(ret_len, sizeof *ret_len, &st)) return st;
    return tt_etw_nt_trace_control(code, in_buf, in_len, out_buf, out_len, ret_len);
}

/* NtTraceEvent: with ETW_NT_FLAGS_TRACE_HEADER (1) Fields is an EVENT_TRACE_HEADER (its Size the whole event) for the
 * classic TraceEvent path into etw.cpp's sessions (EtwLogTraceEvent: an unknown logger is STATUS_INVALID_HANDLE);
 * otherwise FieldSize bytes of event fields, which no kernel session here consumes (dropped, as Windows drops an event
 * no session has enabled) */
static WINAPI TT_NOSP NTSTATUS tt_NtTraceEvent(HANDLE logger, ULONG flags, ULONG field_size, const void *fields)
{
    NTSTATUS st = 0;
    if (!(flags & 1)) return field_size && !probe_rd(fields, field_size, &st) ? st : ST_OK;
    USHORT size = 0;
    if (!tt_probe_read_val((const USHORT *)fields, &size, &st)) return st;
    if (size < 48 /* sizeof(EVENT_TRACE_HEADER) */) return ST_INVALID_PARAMETER;
    if (!probe_rd(fields, size, &st)) return st;
    typedef ULONG (WINAPI *log_t)(ULONG64, void *);
    static void *s_log;
    auto log = (log_t)tt_cached_builtin(&s_log, "ntdll", "EtwLogTraceEvent");
    if (!log) return ST_NOT_IMPLEMENTED;
    KeepLastError keep;
    ULONG e = log((ULONG64)(uintptr_t)logger, (void *)fields);
    return !e ? ST_OK : e == ERROR_INVALID_HANDLE ? ST_INVALID_HANDLE : ST_INVALID_PARAMETER;
}

/* NtWaitForMultipleObjects32: NtWaitForMultipleObjects over a WOW64 caller's array of 32-bit handles, each
 * sign-extended (so -1/-2 stay the pseudo handles) */
static WINAPI TT_NOSP NTSTATUS tt_NtWaitForMultipleObjects32(ULONG n, const LONG *hs, int type, BOOLEAN alertable, const LONGLONG *timeout)
{
    if (n == 0 || n > 64) return (NTSTATUS)0xC00000EF;            /* STATUS_INVALID_PARAMETER_1 */
    if (type != 0 && type != 1) return (NTSTATUS)0xC00000F1;     /* STATUS_INVALID_PARAMETER_3 */
    NTSTATUS st = 0;
    if (!probe_rd(hs, (size_t)n * sizeof(LONG), &st)) return st;
    LONG raw[64];
    memcpy(raw, hs, (size_t)n * sizeof(LONG));
    HANDLE local[64];
    for (ULONG i = 0; i < n; i++) local[i] = (HANDLE)(LONG_PTR)raw[i];
    return tt_wait_multi_nt(n, local, type == 0 /* WaitAll */, alertable != 0, timeout);
}

/* ---- Code Integrity signing levels and secure policy settings ----
 * Windows caches a verified image's signing level in an NTFS extended attribute ($KERNEL.PURGE.ESBCACHE) that only
 * the kernel writes; Titania verifies no image signatures, so no file has a cached level (STATUS_NOT_FOUND, as an
 * unverified file on Windows) and none can be cached (STATUS_NOT_SUPPORTED), and there are no secure policy settings
 * (STATUS_NOT_FOUND). The arguments are checked as Windows checks them: pointers probed first, then the handles. */
constexpr NTSTATUS ST_NOT_FOUND = (NTSTATUS)0xC0000225, ST_INVALID_IMAGE_HASH = (NTSTATUS)0xC0000428;
constexpr unsigned SIGNING_LEVEL_MAX = 0x0F;   /* SE_SIGNING_LEVEL_CUSTOM_6 */
/* a file handle with any of `rights` when its rights are tracked */
static WINAPI NTSTATUS signing_file(HANDLE h, DWORD rights)
{
    if (is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD a; tt::Ref f = tt_ref_rights(h, 0, &a);
    if (!f) return ST_INVALID_HANDLE;
    if (f->type != TT_OBJ_FILE || f->u.file.fd < 0 || f->u.file.pipe || f->u.file.sock) return ST_OBJECT_TYPE_MISMATCH;
    if (a && !(a & rights)) return ST_ACCESS_DENIED;
    return ST_OK;
}
constexpr DWORD SIGNING_FILE_RIGHTS = 0x1 /* FILE_READ_DATA */ | 0x20 /* FILE_EXECUTE */;
static WINAPI NTSTATUS tt_NtGetCachedSigningLevel(HANDLE file, ULONG *flags, BYTE *level, BYTE *thumbprint,
                                                  ULONG *thumbprint_size, ULONG *thumbprint_alg)
{
    NTSTATUS st = 0;
    if (!probe_wr(flags, sizeof *flags, &st)) return st;
    if (!probe_wr(level, sizeof *level, &st)) return st;
    if (thumbprint_size) {
        ULONG tsz = 0;
        if (!tt_probe_read_val(thumbprint_size, &tsz, &st) || !probe_wr(thumbprint_size, sizeof tsz, &st)) return st;
        if (thumbprint && tsz && !probe_wr(thumbprint, tsz, &st)) return st;
    } else if (thumbprint) return ST_INVALID_PARAMETER;
    if (thumbprint_alg && !probe_wr(thumbprint_alg, sizeof *thumbprint_alg, &st)) return st;
    if ((st = signing_file(file, SIGNING_FILE_RIGHTS))) return st;
    return ST_NOT_FOUND;
}
static WINAPI NTSTATUS tt_NtSetCachedSigningLevel(ULONG flags, BYTE level, const HANDLE *sources, ULONG count, HANDLE target)
{
    (void)flags;
    NTSTATUS st = 0;
    if (level > SIGNING_LEVEL_MAX) return ST_INVALID_PARAMETER;
    if (count && !sources) return ST_INVALID_PARAMETER;
    if (count) {
        size_t total_bytes = 0;
        if (!tt::checked_mul((size_t)count, sizeof(HANDLE), &total_bytes)) return ST_ACCESS_VIOLATION;
        if (!probe_rd(sources, total_bytes, &st)) return st;
        for (ULONG off = 0; off < count; ) {
            ULONG chunk = std::min<ULONG>(count - off, 64u);
            HANDLE src[64];
            if (!tt_peek_copy(src, sources + off, (size_t)chunk * sizeof(HANDLE))) return ST_ACCESS_VIOLATION;
            for (ULONG i = 0; i < chunk; i++)
                if ((st = signing_file(src[i], SIGNING_FILE_RIGHTS))) return st;
            off += chunk;
        }
    }
    if ((st = signing_file(target, SIGNING_FILE_RIGHTS))) return st;
    return ST_NOT_SUPPORTED;
}
/* STATUS_SUCCESS when the first level is at least the second (the levels rank by value: unchecked 0, unsigned 1, ...
 * Windows 0xC, Windows TCB 0xE), else STATUS_INVALID_IMAGE_HASH */
static WINAPI NTSTATUS tt_NtCompareSigningLevels(BYTE first, BYTE second)
{
    if (first > SIGNING_LEVEL_MAX || second > SIGNING_LEVEL_MAX) return ST_INVALID_PARAMETER;
    return first >= second ? ST_OK : ST_INVALID_IMAGE_HASH;
}
/* SECURE_SETTING_VALUE_TYPE: Boolean 0, Ulong 1, Binary 2, String 3 */
static WINAPI NTSTATUS tt_NtQuerySecurityPolicy(const UNICODE_STRING *policy, const UNICODE_STRING *key, const UNICODE_STRING *value_name,
                                                ULONG type, void *value, ULONG *value_size)
{
    NTSTATUS st = 0;
    std::u16string p, k, v;
    if (!read_us(policy, p, &st) || !read_us(key, k, &st) || !read_us(value_name, v, &st)) return st;
    if (type > 3) return ST_INVALID_PARAMETER;
    ULONG vsz = 0;
    if (!tt_probe_read_val(value_size, &vsz, &st) || !probe_wr(value_size, sizeof vsz, &st)) return st;
    if (vsz && !probe_wr(value, vsz, &st)) return st;
    if (p.empty()) return ST_INVALID_PARAMETER;
    ULONG zero = 0;
    if (!tt_poke_copy(value_size, &zero, sizeof zero)) return ST_ACCESS_VIOLATION;
    return ST_NOT_FOUND;
}

/* ================================================================== RtlCreateUserProcess & RtlWow64* */

namespace {
struct RTL_USER_PROC_PARAMS_ {
    ULONG MaximumLength, Length, Flags, DebugFlags;
    HANDLE ConsoleHandle;
    ULONG ConsoleFlags;
    HANDLE StandardInput, StandardOutput, StandardError;
    UNICODE_STRING CurDirPath;
    HANDLE CurDirHandle;
    UNICODE_STRING DllPath;
    UNICODE_STRING ImagePathName;
    UNICODE_STRING CommandLine;
    void *Environment;
};

struct RTL_USER_PROC_INFO_ {
    ULONG Length;
    HANDLE Process;
    HANDLE Thread;
    CLIENT_ID_ ClientId;
    BYTE ImageInformation[sizeof(void *) == 8 ? 64 : 48];
};
static_assert(sizeof(RTL_USER_PROC_INFO_) == (sizeof(void *) == 8 ? 104 : 68), "RTL_USER_PROCESS_INFORMATION size");

struct alignas(8) CROSS_PROCESS_WORK_HDR_ {
    union {
        struct { uint32_t first; uint32_t counter; };
        int64_t hdr;
    };
};
static_assert(sizeof(CROSS_PROCESS_WORK_HDR_) == 8, "CROSS_PROCESS_WORK_HDR size");

struct CROSS_PROCESS_WORK_ENTRY_ {
    uint32_t next;
    uint32_t id;
    alignas(8) uint64_t addr;
    alignas(8) uint64_t size;
    uint32_t arg0;
    uint32_t arg1;
    uint32_t arg2;
    uint32_t arg3;
};

constexpr uint32_t CP_LIST_FLUSH = 0x80000000u;

struct WOW64INFO_ {
    ULONG NativeSystemPageSize;
    ULONG CpuFlags;
    ULONG Wow64ExecuteFlags;
    ULONG unknown;
    alignas(8) uint64_t SectionHandle;
    alignas(8) uint64_t CrossProcessWorkList;
    USHORT NativeMachineType;
    USHORT EmulatedMachineType;
    ULONG _pad;
};
static_assert(sizeof(WOW64INFO_) == 40, "WOW64INFO ABI");

struct THREAD_DESC_INFO_ {
    ULONG Selector;
    BYTE Entry[8]; /* LDT_ENTRY */
};
} // namespace

static WINAPI NTSTATUS tt_RtlCreateUserProcess(const UNICODE_STRING *image_path, ULONG attrs,
                                               const RTL_USER_PROC_PARAMS_ *params, void *proc_sd, void *thr_sd,
                                               HANDLE parent, BOOLEAN inherit, HANDLE debug_port, HANDLE token,
                                               RTL_USER_PROC_INFO_ *info)
{
    (void)attrs; (void)proc_sd; (void)thr_sd; (void)parent; (void)debug_port;
    NTSTATUS st = 0;
    if (!info || !probe_wr(info, sizeof(RTL_USER_PROC_INFO_), &st))
        return info ? st : ST_ACCESS_VIOLATION;
    std::u16string img;
    if (!read_us(image_path, img, &st)) return st;
    if (img.empty()) return ST_OBJECT_NAME_INVALID;

    /* Strip leading \??\ NT path prefix for CreateProcessW */
    std::u16string win_img = img;
    if (win_img.size() > 4 && win_img.compare(0, 4, u"\\??\\") == 0) win_img = win_img.substr(4);

    std::u16string cmdline, curdir;
    bool has_cmd = false, has_dir = false;
    void *env = nullptr;
    if (params) {
        if (!probe_rd(params, sizeof *params, &st)) return st;
        if (params->CommandLine.Length || params->CommandLine.Buffer) {
            if (!read_us(&params->CommandLine, cmdline, &st)) return st;
            has_cmd = !cmdline.empty();
        }
        if (params->CurDirPath.Length || params->CurDirPath.Buffer) {
            if (!read_us(&params->CurDirPath, curdir, &st)) return st;
            has_dir = !curdir.empty();
        }
        env = params->Environment;
    }

    struct STARTUPINFOW_ {
        DWORD cb; WCHAR *lpReserved, *lpDesktop, *lpTitle;
        DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        WORD wShowWindow, cbReserved2; BYTE *lpReserved2;
        HANDLE hStdInput, hStdOutput, hStdError;
    } si{};
    si.cb = sizeof si;
    struct PROC_INFO_ { HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId; } pi{};
    typedef BOOL (WINAPI *cpw_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
    static void *s_cpw;
    auto fn = (cpw_t)tt_cached_builtin(&s_cpw, "kernel32", "CreateProcessW");
    if (!fn) return ST_NOT_IMPLEMENTED;

    std::vector<WCHAR> wapp(win_img.size() + 1, 0);
    memcpy(wapp.data(), win_img.data(), win_img.size() * 2);
    std::vector<WCHAR> wcmd;
    if (has_cmd) { wcmd.resize(cmdline.size() + 1, 0); memcpy(wcmd.data(), cmdline.data(), cmdline.size() * 2); }
    std::vector<WCHAR> wdir;
    if (has_dir) { wdir.resize(curdir.size() + 1, 0); memcpy(wdir.data(), curdir.data(), curdir.size() * 2); }

    KeepLastError keep;
    extern NTSTATUS tt_spawn_token_enter(HANDLE tok, void **saved, void **held);
    extern void *tt_spawn_token_current(void);
    extern void tt_spawn_token_restore(void *saved);
    extern void tt_spawn_token_drop(void *held);
    tt::UnwindUndo tok_undo(nullptr, [](void *p) { if (p) tt_spawn_token_drop(p); });
    tt::UnwindUndo sp_undo([]() -> void * { return tt_spawn_token_current(); },
                           [](void *p) { tt_spawn_token_restore(p); });
    void *tok_saved = nullptr, *tok_held = nullptr;
    if (token) {
        if (NTSTATUS tst = tt_spawn_token_enter(token, &tok_saved, &tok_held)) {
            sp_undo.end();
            tok_undo.end();
            return tst;
        }
        tok_undo.held(tok_held);
    } else {
        sp_undo.end();
        tok_undo.end();
    }
    DWORD flags = 0x00000004 /* CREATE_SUSPENDED */ | (env ? 0x00000400u /* CREATE_UNICODE_ENVIRONMENT */ : 0u);
    BOOL ok = fn(wapp.data(), has_cmd ? wcmd.data() : nullptr, nullptr, nullptr, inherit != 0, flags,
                 env, has_dir ? wdir.data() : nullptr, &si, &pi);
    if (tok_held) {
        sp_undo.back();
        tt_spawn_token_restore(tok_saved);
        sp_undo.end();
        tok_undo.end();
        tt_spawn_token_drop(tok_held);
    }
    if (!ok) {
        DWORD e = tt_get_last_error();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return ST_OBJECT_NAME_NOT_FOUND;
        if (e == ERROR_ACCESS_DENIED) return ST_ACCESS_DENIED;
        return ST_UNSUCCESSFUL;
    }

    RTL_USER_PROC_INFO_ out_info{};
    out_info.Length = sizeof(RTL_USER_PROC_INFO_);
    out_info.Process = pi.hProcess;
    out_info.Thread = pi.hThread;
    out_info.ClientId.UniqueProcess = (HANDLE)(uintptr_t)pi.dwProcessId;
    out_info.ClientId.UniqueThread  = (HANDLE)(uintptr_t)pi.dwThreadId;
    tt::Ref proc = tt::handle(pi.hProcess, TT_OBJ_PROCESS);
    tt::Ref thr = tt::handle(pi.hThread, TT_OBJ_THREAD);
    if (!tt_poke_copy(info, &out_info, sizeof out_info)) {
        extern bool tt_spawn_terminate_obj(tt_object *o, UINT code);
        if (proc) {
            tt_spawn_terminate_obj(proc.get(), 1u);
            tt_handle_close_if(pi.hProcess, proc.get());
        }
        if (thr) tt_handle_close_if(pi.hThread, thr.get());
        return ST_ACCESS_VIOLATION;
    }
    return ST_OK;
}

static WINAPI void tt_RtlOpenCrossProcessEmulatorWorkConnection(HANDLE process, HANDLE *section_out, void **addr_out)
{
    (void)process;
    if (section_out && tt_mem_writable(section_out, sizeof *section_out)) *section_out = nullptr;
    if (addr_out && tt_mem_writable(addr_out, sizeof *addr_out)) *addr_out = nullptr;
}

static WINAPI NTSTATUS tt_RtlWow64GetSharedInfoProcess(HANDLE process, BOOLEAN *is_wow64, WOW64INFO_ *info)
{
    NTSTATUS st = 0;
    if (!is_wow64 || !probe_wr(is_wow64, sizeof *is_wow64, &st)) return is_wow64 ? st : ST_ACCESS_VIOLATION;
    if (info && !probe_wr(info, sizeof *info, &st)) return st;
    ULONG_PTR peb32 = 0;
    NTSTATUS r = 0;
    if (!::tt_ntdll_hooked_qip(process, 26 /* ProcessWow64Information */, &peb32, sizeof peb32, nullptr, &r))
        r = tt_nt_query_info_process_internal(process, 26 /* ProcessWow64Information */, &peb32, sizeof peb32, nullptr);
    if (r) return r;
    BOOLEAN is_w = peb32 ? 1 : 0;
    if (!tt_probe_write_val(is_wow64, is_w, &st)) return st;
    if (peb32 && info) {
        WOW64INFO_ wi{};
        wi.NativeSystemPageSize = 4096;
        wi.CpuFlags = 1 /* WOW64_CPUFLAGS_MSFT64 */;
        wi.NativeMachineType = 0x8664;
        wi.EmulatedMachineType = 0x014C;
        if (!tt_probe_write_val(info, wi, &st)) return st;
    }
    return ST_OK;
}

#ifdef __x86_64__   /* 64-bit ntdll only: a 32-bit process asks GetThreadContext */
static WINAPI TT_NOSP NTSTATUS tt_RtlWow64GetThreadContext(HANDLE thread_h, void *ctx)
{
    NTSTATUS st = 0;
    if (!ctx || !probe_wr(ctx, 716 /* sizeof(WOW64_CONTEXT) */, &st)) return ctx ? st : ST_ACCESS_VIOLATION;
    typedef NTSTATUS (WINAPI *qit_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    static void *s_hk, *s_fn;
    if (void *hk = tt_ntdll_hooked(&s_hk, "NtQueryInformationThread"))   /* a program's hook on it */
        return tt_hooked_nt(hk, thread_h, (ULONG)29, ctx, (ULONG)716, (ULONG *)nullptr);
    auto fn = (qit_t)tt_cached_builtin(&s_fn, "ntdll", "NtQueryInformationThread");
    if (!fn) return ST_NOT_IMPLEMENTED;
    return fn(thread_h, 29 /* ThreadWow64Context */, ctx, 716, nullptr);
}

static WINAPI TT_NOSP NTSTATUS tt_RtlWow64SetThreadContext(HANDLE thread_h, const void *ctx)
{
    NTSTATUS st = 0;
    if (!ctx || !probe_rd(ctx, 716, &st)) return ctx ? st : ST_ACCESS_VIOLATION;
    typedef NTSTATUS (WINAPI *sit_t)(HANDLE, ULONG, const void *, ULONG);
    static void *s_hk, *s_fn;
    if (void *hk = tt_ntdll_hooked(&s_hk, "NtSetInformationThread"))
        return tt_hooked_nt(hk, thread_h, (ULONG)29, ctx, (ULONG)716);
    auto fn = (sit_t)tt_cached_builtin(&s_fn, "ntdll", "NtSetInformationThread");
    if (!fn) return ST_NOT_IMPLEMENTED;
    return fn(thread_h, 29 /* ThreadWow64Context */, ctx, 716);
}

static WINAPI NTSTATUS tt_RtlWow64GetThreadSelectorEntry(HANDLE thread_h, THREAD_DESC_INFO_ *info, ULONG size, ULONG *ret_len)
{
    NTSTATUS st = 0;
    if (ret_len && !probe_wr(ret_len, sizeof *ret_len, &st)) return st;
    if (size != sizeof(THREAD_DESC_INFO_)) return ST_INFO_LENGTH_MISMATCH;
    if (!info || !probe_wr(info, sizeof *info, &st)) return info ? st : ST_ACCESS_VIOLATION;
    ULONG sel = 0;
    memcpy(&sel, &info->Selector, sizeof sel);
    bool flat = (sel & ~3u) == 0x20 || (sel & ~3u) == 0x28 || (sel & ~3u) == 0x30;
    /* the flat descriptors are the same for every thread: Windows gives them without looking at the handle (a bogus one
     * too); any other selector needs the thread */
    if (!flat && is_pseudo_handle(thread_h) && (LONG_PTR)thread_h != -2) return ST_OBJECT_TYPE_MISMATCH;
    if (!flat && (LONG_PTR)thread_h != -2) {
        tt::Ref r = tt::handle(thread_h, 0);
        if (!r) return ST_INVALID_HANDLE;
        if (r->type != TT_OBJ_THREAD) return ST_OBJECT_TYPE_MISMATCH;
    }
    /* no LDT in a Titania process: an LDT selector is STATUS_UNSUCCESSFUL (Windows), info and ret_len untouched */
    if (sel & 4) return ST_UNSUCCESSFUL;
    BYTE entry[8] = {};
    /* Flat 4GB 32-bit user code/data segment descriptors (0x23 CS, 0x2B DS/ES/SS) */
    if (flat) {
        bool code = ((sel & ~3u) == 0x20);
        entry[0] = 0xFF; entry[1] = 0xFF; /* LimitLow */
        entry[5] = code ? 0xFB : 0xF3;    /* P=1, DPL=3, S=1, Type */
        entry[6] = 0xCF;                  /* G=1, D/B=1, LimitHi=0xF */
    }
    memcpy(info->Entry, entry, sizeof entry);
    if (ret_len) { ULONG rl = sizeof entry; memcpy(ret_len, &rl, sizeof rl); }   /* the descriptor's size (Windows) */
    return ST_OK;
}

#else
/* ------------------------------------------------------------------ the 64-bit view of a 32-bit process (32-bit ntdll
 * only). The i386 runtime is a 32-bit process without a 64-bit half: no 64-bit PEB of its own, nothing above 4 GB;
 * a 64-bit process (the x64 runtime) has its real ones. */
struct PBI64_ { LONG ExitStatus; alignas(8) ULONG64 PebBaseAddress; alignas(8) ULONG64 AffinityMask; LONG BasePriority; alignas(8) ULONG64 UniqueProcessId, InheritedFromUniqueProcessId; };
static_assert(sizeof(PBI64_) == 48 && __builtin_offsetof(PBI64_, PebBaseAddress) == 8 && __builtin_offsetof(PBI64_, UniqueProcessId) == 32, "PROCESS_BASIC_INFORMATION64");
static WINAPI NTSTATUS tt_NtWow64QueryInformationProcess64(HANDLE h, ULONG cls, void *buf, ULONG len, ULONG *ret)
{
    /* Win11 26100 WoW64 checks ProcessInformationClass before handle and only implements 0, 27, 43, 60. */
    if (cls != 0 && cls != 27 && cls != 43 && cls != 60)
        return ST_NOT_IMPLEMENTED;
    NTSTATUS st = 0;
    if (ret && !probe_wr(ret, sizeof *ret, &st)) return st;
    auto qip32 = [&](ULONG c, void *b, ULONG l, ULONG *r) -> NTSTATUS {
        NTSTATUS res = 0;
        if (!::tt_ntdll_hooked_qip(h, c, b, l, r, &res))
            res = tt_nt_query_info_process_internal(h, (int)c, b, l, r);
        return res;
    };
    if (cls == 27 /* ProcessImageFileName */ || cls == 43 /* ProcessImageFileNameWin32 */ || cls == 60 /* ProcessCommandLineInformation */) {
        std::vector<uint8_t> tmp(512, 0);
        ULONG r32 = 0;
        NTSTATUS e = qip32(cls, tmp.data(), (ULONG)tmp.size(), &r32);
        if ((e == ST_INFO_LENGTH_MISMATCH || e == ST_BUFFER_TOO_SMALL) && r32 > tmp.size() && tt::try_alloc_probe(r32)) {
            tmp.assign(r32, 0);
            e = qip32(cls, tmp.data(), r32, &r32);
        }
        if (e) {
            if ((e == ST_INFO_LENGTH_MISMATCH || e == ST_BUFFER_TOO_SMALL) && ret && r32 >= 8u) {
                ULONG need = r32 + 8u;
                if (!tt_poke_copy(ret, &need, sizeof need)) return ST_ACCESS_VIOLATION;
            }
            return e;
        }
        if (r32 < 8u || r32 > tmp.size()) return ST_INFO_LENGTH_MISMATCH;
        ULONG str_bytes = r32 - 8u;
        ULONG need = 16u + str_bytes;
        if (ret && !tt_poke_copy(ret, &need, sizeof need)) return ST_ACCESS_VIOLATION;
        if (len < need) return ST_INFO_LENGTH_MISMATCH;
        if (!probe_wr(buf, need, &st)) return st;
        struct { uint16_t Length, MaximumLength; uint32_t Buffer; } us32 = {};
        memcpy(&us32, tmp.data(), sizeof us32);
        struct { uint16_t Length, MaximumLength; uint32_t Pad; ULONG64 Buffer; } us64 = {};
        us64.Length = us32.Length;
        us64.MaximumLength = us32.MaximumLength;
        us64.Buffer = str_bytes ? (ULONG64)(uintptr_t)((uint8_t *)buf + 16) : 0ull;
        if (!tt_poke_copy(buf, &us64, sizeof us64)) return ST_ACCESS_VIOLATION;
        if (str_bytes && !tt_poke_copy((uint8_t *)buf + 16, tmp.data() + 8, str_bytes)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    if (len != sizeof(PBI64_) && len != 64u) {
        ULONG need = sizeof(PBI64_);
        if (ret && !tt_poke_copy(ret, &need, sizeof need)) return ST_ACCESS_VIOLATION;
        return ST_INFO_LENGTH_MISMATCH;
    }
    if (!probe_wr(buf, len, &st)) return st;
    struct { LONG ExitStatus; ULONG Peb, Affinity; LONG BasePriority; ULONG Pid, PPid; } b32{};
    static_assert(sizeof b32 == 24, "PROCESS_BASIC_INFORMATION");
    NTSTATUS e = qip32(0, &b32, sizeof b32, nullptr);
    if (e) return e;
    PBI64_ o = {};
    o.ExitStatus = b32.ExitStatus; o.AffinityMask = b32.Affinity; o.BasePriority = b32.BasePriority;
    o.UniqueProcessId = b32.Pid; o.InheritedFromUniqueProcessId = b32.PPid;
    extern int tt_process_is_32bit(HANDLE h);
    int is32 = tt_process_is_32bit(h);
    if (is32 == 0) {   /* a 64-bit process: its PEB as NtQueryInformationProcess finds it (ntdll.cpp) */
        extern uint64_t tt_process_peb(DWORD pid); extern uint64_t tt_spawn_peb(HANDLE h, DWORD pid);
        uint64_t peb = tt_spawn_peb(h, tt_linux_id(b32.Pid));
        o.PebBaseAddress = peb ? peb : tt_process_peb(tt_linux_id(b32.Pid));
    } else if (tt_linux_id(b32.Pid) == getpid()) {
        extern uint8_t *tt_peb64_shadow;
        if (tt_peb64_shadow) {
            uint64_t peb64 = 0;
            if (tt_thread_has_teb()) {
                uint8_t *teb64 = tt_teb() - 0x2000;   /* WOW_TEB64_SIZE */
                (void)tt_peek_copy(&peb64, teb64 + 0x60 /* TEB64.Peb */, sizeof(peb64));
            }
            o.PebBaseAddress = peb64 ? peb64 : (uint64_t)(uintptr_t)tt_peb64_shadow;
        }
    } else if (is32 > 0) {
        extern uint64_t tt_process_peb(DWORD pid); extern uint64_t tt_spawn_peb(HANDLE h, DWORD pid);
        uint64_t peb = tt_spawn_peb(h, tt_linux_id(b32.Pid));
        if (!peb) peb = tt_process_peb(tt_linux_id(b32.Pid));
        if (peb >= 0x1000u) o.PebBaseAddress = peb - 0x1000u;   /* WoW64 PEB64 at PEB32 - 0x1000 */
    }
    if (len == 64u) {
        uint8_t ext64[64] = {};
        ULONG64 sz64 = 64u;
        ULONG flags = (is32 > 0 ? 2u : 0u) | (o.ExitStatus != 0x103 ? 4u : 0u);
        memcpy(ext64, &sz64, 8);
        memcpy(ext64 + 8, &o, sizeof o);
        memcpy(ext64 + 56, &flags, 4);
        if (!tt_poke_copy(buf, ext64, sizeof ext64)) return ST_ACCESS_VIOLATION;
    } else {
        if (!tt_poke_copy(buf, &o, sizeof o)) return ST_ACCESS_VIOLATION;
    }
    if (ret && !tt_poke_copy(ret, &len, sizeof len)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}
/* memory at 64-bit addresses: below 4 GB as NtReadVirtualMemory, above it only a 64-bit process has any (read through
 * /proc/<pid>/mem, which takes 64-bit offsets where process_vm_readv of a 32-bit process cannot) */
static NTSTATUS read_mem64(HANDLE h, ULONG64 addr, void *buf, ULONG64 n, ULONG64 *got)
{
    extern bool tt_vm_hidden_overlaps(const void *p, size_t n);   /* kernel32_vm.cpp */
    if (addr <= 0x100000000ull && n <= 0x100000000ull - addr) {
        if (n == 0x100000000ull) return ST_ACCESS_VIOLATION;   /* no 32-bit buffer holds it */
        SIZE_T d = 0;
        static void *s_hk;
        NTSTATUS st;
        if (void *hk = tt_ntdll_hooked(&s_hk, "NtReadVirtualMemory")) {
            st = tt_hooked_nt(hk, h, (const void *)(uintptr_t)addr, buf, (SIZE_T)n, &d);
        } else {
            extern NTSTATUS tt_nt_read_virtual_memory_guest_buf(HANDLE, const void *, void *, SIZE_T, SIZE_T *);
            st = tt_nt_read_virtual_memory_guest_buf(h, (const void *)(uintptr_t)addr, buf, (SIZE_T)n, &d);
        }
        *got = d;
        return st;
    }
    pid_t pid;
    if (NTSTATUS st = tt_vm_target_nt(h, 0x10 /* PROCESS_VM_READ */, &pid)) return st;
    if (addr >= 0x800000000000ull || n > 0xFFFFFFFFull || n > 0x800000000000ull - addr) return ST_ACCESS_VIOLATION;   /* past user space / any 32-bit buffer */
    NTSTATUS st = 0;
    if (!n) return ST_OK;
    if (tt_vm_hidden_overlaps(buf, (size_t)n) || !probe_wr(buf, (size_t)n, &st)) return st ? st : ST_ACCESS_VIOLATION;
    if (!pid) return (NTSTATUS)0x8000000D;   /* STATUS_PARTIAL_COPY: nothing of ours is mapped there */
    char path[32];
    snprintf(path, sizeof path, "/proc/%d/mem", (int)pid);
    int fd;
    do { fd = open(path, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return errno == ENOENT || errno == ESRCH ? (NTSTATUS)0xC000010Au /* STATUS_PROCESS_IS_TERMINATING */ : ST_ACCESS_DENIED;
    ULONG64 total = 0;
    while (total < n) {
        ssize_t r;
        do r = pread64(fd, (char *)buf + (size_t)total, (size_t)(n - total), (off64_t)(addr + total));
        while (r < 0 && errno == EINTR);
        if (r <= 0) break;
        total += (ULONG64)r;
    }
    close(fd);
    *got = total;
    return total == n ? ST_OK : (NTSTATUS)0x8000000D;   /* STATUS_PARTIAL_COPY */
}
static WINAPI NTSTATUS tt_NtWow64ReadVirtualMemory64(HANDLE h, ULONG64 addr, void *buf, ULONG64 n, ULONG64 *done)
{
    extern bool tt_vm_hidden_overlaps(const void *p, size_t n);   /* kernel32_vm.cpp */
    NTSTATUS st = 0;
    if (done && (tt_vm_hidden_overlaps(done, sizeof *done) || !probe_wr(done, sizeof *done, &st)))
        return st ? st : ST_ACCESS_VIOLATION;
    ULONG64 got = 0;
    st = read_mem64(h, addr, buf, n, &got);
    if (done && !tt_poke_copy(done, &got, sizeof got)) return ST_ACCESS_VIOLATION;
    return st;
}
static NTSTATUS write_mem64(HANDLE h, ULONG64 addr, const void *buf, ULONG64 n, ULONG64 *written)
{
    extern bool tt_vm_hidden_overlaps(const void *p, size_t n);   /* kernel32_vm.cpp */
    if (addr <= 0x100000000ull && n <= 0x100000000ull - addr) {
        if (n == 0x100000000ull) return ST_ACCESS_VIOLATION;
        SIZE_T d = 0;
        static void *s_hk;
        NTSTATUS st;
        if (void *hk = tt_ntdll_hooked(&s_hk, "NtWriteVirtualMemory")) {
            st = tt_hooked_nt(hk, h, (void *)(uintptr_t)addr, buf, (SIZE_T)n, &d);
        } else {
            extern NTSTATUS tt_nt_write_virtual_memory_guest_buf(HANDLE, void *, const void *, SIZE_T, SIZE_T *);
            st = tt_nt_write_virtual_memory_guest_buf(h, (void *)(uintptr_t)addr, buf, (SIZE_T)n, &d);
        }
        *written = d;
        return st;
    }
    pid_t pid;
    if (NTSTATUS st = tt_vm_target_nt(h, 0x20 /* PROCESS_VM_WRITE */, &pid)) return st;
    if (addr >= 0x800000000000ull || n > 0xFFFFFFFFull || n > 0x800000000000ull - addr) return ST_ACCESS_VIOLATION;
    NTSTATUS st = 0;
    if (!n) return ST_OK;
    if (tt_vm_hidden_overlaps(buf, (size_t)n) || !probe_rd(buf, (size_t)n, &st)) return st ? st : ST_ACCESS_VIOLATION;
    if (!pid) return (NTSTATUS)0x8000000D;   /* STATUS_PARTIAL_COPY */
    char path[32];
    snprintf(path, sizeof path, "/proc/%d/mem", (int)pid);
    int fd;
    do { fd = open(path, O_WRONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return errno == ENOENT || errno == ESRCH ? (NTSTATUS)0xC000010Au : ST_ACCESS_DENIED;
    ULONG64 total = 0;
    while (total < n) {
        ssize_t w;
        do w = pwrite64(fd, (const char *)buf + (size_t)total, (size_t)(n - total), (off64_t)(addr + total));
        while (w < 0 && errno == EINTR);
        if (w <= 0) break;
        total += (ULONG64)w;
    }
    close(fd);
    *written = total;
    return total == n ? ST_OK : (NTSTATUS)0x8000000D;
}
static WINAPI NTSTATUS tt_NtWow64WriteVirtualMemory64(HANDLE h, ULONG64 addr, const void *buf, ULONG64 n, ULONG64 *done)
{
    extern bool tt_vm_hidden_overlaps(const void *p, size_t n);   /* kernel32_vm.cpp */
    NTSTATUS st = 0;
    if (done && (tt_vm_hidden_overlaps(done, sizeof *done) || !probe_wr(done, sizeof *done, &st)))
        return st ? st : ST_ACCESS_VIOLATION;
    ULONG64 put = 0;
    st = write_mem64(h, addr, buf, n, &put);
    if (done && !tt_poke_copy(done, &put, sizeof put)) return ST_ACCESS_VIOLATION;
    return st;
}
/* the native (64-bit) system: RtlGetNativeSystemInformation is this call in a 32-bit ntdll */
static WINAPI NTSTATUS tt_NtWow64GetNativeSystemInformation(ULONG cls, void *buf, ULONG len, ULONG *ret)
{
    typedef NTSTATUS (WINAPI *gnsi_t)(ULONG, void *, ULONG, ULONG *);
    static void *s_hk, *s_fn;
    if (void *hk = tt_ntdll_hooked(&s_hk, "RtlGetNativeSystemInformation")) return tt_hooked_nt(hk, cls, buf, len, ret);
    auto fn = (gnsi_t)tt_cached_builtin(&s_fn, "ntdll", "RtlGetNativeSystemInformation");
    return fn ? fn(cls, buf, len, ret) : ST_NOT_IMPLEMENTED;
}
#endif

static WINAPI TT_NOSP NTSTATUS tt_RtlWow64SuspendThread(HANDLE thread_h, ULONG *prev_count)
{
    typedef NTSTATUS (WINAPI *susp_t)(HANDLE, ULONG *);
    static void *s_hk, *s_fn;
    if (void *hk = tt_ntdll_hooked(&s_hk, "NtSuspendThread")) return tt_hooked_nt(hk, thread_h, prev_count);   /* a program's hook on it */
    auto fn = (susp_t)tt_cached_builtin(&s_fn, "ntdll", "NtSuspendThread");
    return fn ? fn(thread_h, prev_count) : ST_NOT_IMPLEMENTED;
}

TT_NT_BRIDGE(RtlWow64SuspendThread)

static WINAPI CROSS_PROCESS_WORK_ENTRY_ *tt_RtlWow64PopAllCrossProcessWorkFromWorkList(CROSS_PROCESS_WORK_HDR_ *list, BOOLEAN *flush_out)
{
    if (!list || !tt_mem_writable(list, sizeof *list)) return nullptr;
    if (flush_out && !tt_mem_writable(flush_out, sizeof *flush_out)) return nullptr;
    CROSS_PROCESS_WORK_HDR_ prev{}, next{};
    do {
        prev.hdr = __atomic_load_n(&list->hdr, __ATOMIC_ACQUIRE);
        if (!prev.first) {
            if (flush_out) *flush_out = 0;
            return nullptr;
        }
        next.first = 0;
        next.counter = prev.counter + 1;
    } while (!__atomic_compare_exchange_n(&list->hdr, &prev.hdr, next.hdr, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));

    if (flush_out) *flush_out = (prev.first & CP_LIST_FLUSH) ? 1 : 0;
    uint32_t pos = prev.first & ~CP_LIST_FLUSH;
    if (!pos) return nullptr;

    /* Reverse singly linked offset list so oldest item comes first (cycle-checked, zero artificial cap) */
    uint32_t small_seen[16];
    size_t small_n = 0;
    std::unordered_set<uint32_t> seen;
    uint32_t prev_pos = 0;
    for (;;) {
        if (pos > UINTPTR_MAX - (uintptr_t)list) return nullptr;
        if (seen.empty()) {
            for (size_t i = 0; i < small_n; i++)
                if (small_seen[i] == pos) return nullptr;
            if (small_n < 16) {
                small_seen[small_n++] = pos;
            } else {
                for (size_t i = 0; i < small_n; i++) {
                    if (!tt::try_hash_insert_probe(seen)) return nullptr;
                    seen.insert(small_seen[i]);
                }
                if (!tt::try_hash_insert_probe(seen)) return nullptr;
                seen.insert(pos);
            }
        } else {
            if (!tt::try_hash_insert_probe(seen)) return nullptr;
            if (!seen.insert(pos).second) return nullptr;
        }
        auto *entry = (CROSS_PROCESS_WORK_ENTRY_ *)((char *)list + pos);
        if (!tt_mem_writable(entry, sizeof *entry)) return nullptr;
        uint32_t nx = entry->next;
        entry->next = prev_pos;
        if (!nx) return entry;
        prev_pos = pos;
        pos = nx;
    }
}

static WINAPI TT_NOSP CROSS_PROCESS_WORK_ENTRY_ *tt_RtlWow64PopCrossProcessWorkFromFreeList(CROSS_PROCESS_WORK_HDR_ *list)
{
    if (!list || !tt_mem_writable(list, sizeof *list)) return nullptr;
    CROSS_PROCESS_WORK_HDR_ prev{}, next{};
    CROSS_PROCESS_WORK_ENTRY_ *ret = nullptr;
    do {
        prev.hdr = __atomic_load_n(&list->hdr, __ATOMIC_ACQUIRE);
        if (!prev.first) return nullptr;
        ret = (CROSS_PROCESS_WORK_ENTRY_ *)((char *)list + prev.first);
        if (!tt_mem_writable(ret, sizeof *ret)) return nullptr;
        next.first = ret->next;
        next.counter = prev.counter + 1;
    } while (!__atomic_compare_exchange_n(&list->hdr, &prev.hdr, next.hdr, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    ret->next = 0;
    return ret;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlWow64PushCrossProcessWorkOntoFreeList(CROSS_PROCESS_WORK_HDR_ *list, CROSS_PROCESS_WORK_ENTRY_ *entry)
{
    if (!list || !entry || !tt_mem_writable(list, sizeof *list) || !tt_mem_writable(entry, sizeof *entry)) return FALSE;
    if ((uintptr_t)entry <= (uintptr_t)list) return FALSE;
    uintptr_t diff = (uintptr_t)entry - (uintptr_t)list;
    if (diff > 0x7FFFFFFFu || (diff & (CP_LIST_FLUSH | 1u)) != 0) return FALSE;
    CROSS_PROCESS_WORK_HDR_ prev{}, next{};
    uint32_t off = (uint32_t)diff;
    do {
        prev.hdr = __atomic_load_n(&list->hdr, __ATOMIC_ACQUIRE);
        entry->next = prev.first;
        next.first = off;
        next.counter = prev.counter + 1;
    } while (!__atomic_compare_exchange_n(&list->hdr, &prev.hdr, next.hdr, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    return TRUE;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlWow64PushCrossProcessWorkOntoWorkList(CROSS_PROCESS_WORK_HDR_ *list, CROSS_PROCESS_WORK_ENTRY_ *entry, void **unknown)
{
    if (!list || !entry || !tt_mem_writable(list, sizeof *list) || !tt_mem_writable(entry, sizeof *entry)) return FALSE;
    if ((uintptr_t)entry <= (uintptr_t)list) return FALSE;
    uintptr_t diff = (uintptr_t)entry - (uintptr_t)list;
    if (diff > 0x7FFFFFFFu || (diff & (CP_LIST_FLUSH | 1u)) != 0) return FALSE;
    if (unknown && tt_mem_writable(unknown, sizeof *unknown)) *unknown = nullptr;
    CROSS_PROCESS_WORK_HDR_ prev{}, next{};
    uint32_t off = (uint32_t)diff;
    do {
        prev.hdr = __atomic_load_n(&list->hdr, __ATOMIC_ACQUIRE);
        entry->next = prev.first & ~CP_LIST_FLUSH;
        next.first = off | (prev.first & CP_LIST_FLUSH);
        next.counter = prev.counter + 1;
    } while (!__atomic_compare_exchange_n(&list->hdr, &prev.hdr, next.hdr, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    return TRUE;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlWow64RequestCrossProcessHeavyFlush(CROSS_PROCESS_WORK_HDR_ *list)
{
    if (!list || !tt_mem_writable(list, sizeof *list)) return FALSE;
    CROSS_PROCESS_WORK_HDR_ prev{}, next{};
    do {
        prev.hdr = __atomic_load_n(&list->hdr, __ATOMIC_ACQUIRE);
        next.first = prev.first | CP_LIST_FLUSH;
        next.counter = prev.counter + 1;
    } while (!__atomic_compare_exchange_n(&list->hdr, &prev.hdr, next.hdr, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    return TRUE;
}

#define TT_NTZW(name) TT_X(Nt##name), { "Zw" #name, (void *)tt_Nt##name }

TT_EXPORTS("ntdll", ntdll_syscalls_ext,
    /* LPC (14) */
    TT_NTZW(CreatePort),
    TT_NTZW(ConnectPort),
    TT_NTZW(SecureConnectPort),
    TT_NTZW(ListenPort),
    TT_NTZW(AcceptConnectPort),
    TT_NTZW(CompleteConnectPort),
    TT_NTZW(ImpersonateClientOfPort),
    TT_NTZW(ReadRequestData),
    TT_NTZW(WriteRequestData),
    TT_NTZW(RegisterThreadTerminatePort),
    TT_NTZW(RequestWaitReplyPort),
    TT_NTZW(ReplyPort),
    TT_NTZW(ReplyWaitReceivePort),
    TT_NTZW(ReplyWaitReceivePortEx),
    /* ALPC (6) */
    TT_NTZW(AlpcCreatePort),
    TT_NTZW(AlpcConnectPort),
    TT_NTZW(AlpcAcceptConnectPort),
    TT_NTZW(AlpcDisconnectPort),
    TT_NTZW(AlpcSendWaitReceivePort),
    TT_NTZW(AlpcImpersonateClientOfPort),
    /* Transactions / Object / PrivateNamespace (5) */
    TT_NTZW(CreateTransaction),
    TT_NTZW(CommitTransaction),
    TT_NTZW(RollbackTransaction),
    TT_NTZW(SetInformationObject),
    TT_NTZW(OpenPrivateNamespace),
    TT_NTZW(CreatePrivateNamespace),
    TT_NTZW(DeletePrivateNamespace),
    /* File / EA / Mailslot / Dirwatch / Scatter-Gather / Volume (7) */
    TT_NTZW(CreateMailslotFile),
    TT_NTZW(NotifyChangeDirectoryFile),
    TT_NTZW(NotifyChangeDirectoryFileEx),
    TT_NTZW(QueryEaFile),
    TT_NTZW(SetEaFile),
    TT_NTZW(ReadFileScatter),
    TT_NTZW(WriteFileGather),
    TT_NTZW(SetVolumeInformationFile),
    /* NLS & Locale (7) */
    TT_NTZW(GetNlsSectionPtr),
    TT_NTZW(InitializeNlsFiles),
    TT_NTZW(QueryDefaultLocale),
    TT_NTZW(SetDefaultLocale),
    TT_NTZW(QueryDefaultUILanguage),
    TT_NTZW(SetDefaultUILanguage),
    TT_NTZW(QueryInstallUILanguage),
    /* Thread / WorkerFactory / Virtual (4) */
    TT_NTZW(CreateThread),
    TT_NTZW(CreatePagingFile),
    TT_NTZW(SetLdtEntries),
    /* System / Power / Debug / Profile / Time / Trace / Driver (14) */
    TT_NTZW(ConvertBetweenAuxiliaryCounterAndPerformanceCounter),
    TT_NTZW(DisplayString),
    TT_NTZW(InitiatePowerAction),
    TT_NTZW(LoadDriver),
    TT_NTZW(UnloadDriver),
    TT_NTZW(EnumerateSystemEnvironmentValuesEx),
    TT_NTZW(QuerySystemEnvironmentValue),
    TT_NTZW(QuerySystemEnvironmentValueEx),
    TT_NTZW(SetIntervalProfile),
    TT_NTZW(QueryIntervalProfile),
    TT_NTZW(SetSystemInformation),
    TT_NTZW(SetSystemTime),
    TT_NTZW(SetThreadExecutionState),
    TT_NTZW(ShutdownSystem),
    TT_NTZW(SystemDebugControl),
    TT_NTZW(TraceControl),
    TT_NTZW(TraceEvent),
    TT_NTZW(WaitForMultipleObjects32),
    /* Code Integrity signing levels / secure policy settings (4) */
    TT_NTZW(GetCachedSigningLevel),
    TT_NTZW(SetCachedSigningLevel),
    TT_NTZW(CompareSigningLevels),
    TT_NTZW(QuerySecurityPolicy),
    /* Rtl* (12) */
    TT_X(RtlCreateUserProcess),
    TT_X(RtlOpenCrossProcessEmulatorWorkConnection),
    TT_X(RtlWow64GetSharedInfoProcess),
    TT_XNT(RtlWow64SuspendThread),
    TT_X(RtlWow64PopAllCrossProcessWorkFromWorkList),
    TT_X(RtlWow64PopCrossProcessWorkFromFreeList),
    TT_X(RtlWow64PushCrossProcessWorkOntoFreeList),
    TT_X(RtlWow64PushCrossProcessWorkOntoWorkList),
    TT_X(RtlWow64RequestCrossProcessHeavyFlush))
/* exports only one bitness of ntdll has (Windows) */
#ifdef __x86_64__
TT_NT_BRIDGE(RtlWow64GetThreadContext)
TT_NT_BRIDGE(RtlWow64SetThreadContext)
TT_EXPORTS("ntdll", ntdll_syscalls_ext_x64,
    TT_XNT(RtlWow64GetThreadContext),
    TT_XNT(RtlWow64SetThreadContext),
    TT_X(RtlWow64GetThreadSelectorEntry))
#else
TT_EXPORTS("ntdll", ntdll_syscalls_ext_wow64,
    TT_NTZW(Wow64QueryInformationProcess64),
    TT_NTZW(Wow64ReadVirtualMemory64),
    TT_NTZW(Wow64WriteVirtualMemory64),
    TT_NTZW(Wow64GetNativeSystemInformation))
#endif
