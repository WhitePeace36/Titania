/*
 * Extended ALPC & LPC syscalls (ntdll.dll Wave 4, Topic 533):
 *   ALPC (17): NtAlpcCancelMessage, NtAlpcConnectPortEx, NtAlpcCreatePortSection,
 *              NtAlpcCreateResourceReserve, NtAlpcCreateSectionView, NtAlpcCreateSecurityContext,
 *              NtAlpcDeletePortSection, NtAlpcDeleteResourceReserve, NtAlpcDeleteSectionView,
 *              NtAlpcDeleteSecurityContext, NtAlpcImpersonateClientContainerOfPort,
 *              NtAlpcOpenSenderProcess, NtAlpcOpenSenderThread, NtAlpcQueryInformation,
 *              NtAlpcQueryInformationMessage, NtAlpcRevokeSecurityContext, NtAlpcSetInformation
 *   LPC  (4):  NtCreateWaitablePort, NtQueryInformationPort, NtReplyWaitReplyPort, NtRequestPort
 *
 * Operates on the shared tt_alpc::PortChannel objects from src/ntdll_syscalls_ext.cpp.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "fingerprint.h"
#include "nt_internal.h"
#include "ntdll_alpc_internal.h"
#include "util/guest_copy.h"
#include "util/handle_rights.h"
#include "util/io_threads.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <cstring>
#include <errno.h>
#include <fcntl.h>
#include <limits>
#include <sys/mman.h>
#include <unistd.h>

extern void tt_memory_register_flags(void *base, size_t size, DWORD prot, DWORD type, void *alloc_base, uint8_t flags);
extern void tt_memory_unregister_unmap(void *base, size_t size);
extern NTSTATUS tt_alpc_cl_register_channel(void *chan, void *buf, ULONG size, ULONG concurrency, ULONG attr_flags);
extern NTSTATUS tt_alpc_cl_unregister_channel(void *chan);
extern NTSTATUS tt_alpc_cl_rundown_channel(void *chan);
extern NTSTATUS tt_alpc_cl_adjust_concurrency_channel(void *chan, ULONG count);

struct SD_;
namespace tt_sec { bool probe_sd_read(const SD_ *sd, NTSTATUS *status); }

namespace {

constexpr NTSTATUS ST_OK                       = 0;
constexpr NTSTATUS ST_UNSUCCESSFUL             = (NTSTATUS)0xC0000001;
constexpr NTSTATUS ST_INVALID_INFO_CLASS       = (NTSTATUS)0xC0000003;
constexpr NTSTATUS ST_INFO_LENGTH_MISMATCH     = (NTSTATUS)0xC0000004;
constexpr NTSTATUS ST_ACCESS_VIOLATION         = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_HANDLE           = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_CID              = (NTSTATUS)0xC000000B;
constexpr NTSTATUS ST_INVALID_PARAMETER        = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_MEMORY                = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_ACCESS_DENIED            = (NTSTATUS)0xC0000022;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL         = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_OBJECT_TYPE_MISMATCH     = (NTSTATUS)0xC0000024;
constexpr NTSTATUS ST_OBJECT_NAME_INVALID      = (NTSTATUS)0xC0000033;
constexpr NTSTATUS ST_PORT_DISCONNECTED        = (NTSTATUS)0xC0000037;
constexpr NTSTATUS ST_REPLY_MESSAGE_MISMATCH   = (NTSTATUS)0xC000021F;
constexpr NTSTATUS ST_NOT_SUPPORTED            = (NTSTATUS)0xC00000BB;
constexpr NTSTATUS ST_NOT_FOUND                = (NTSTATUS)0xC0000225;

constexpr ULONG ALPC_PORT_BASIC_INFO                 = 0;
constexpr ULONG ALPC_PORT_ATTRIBUTES_INFO            = 1;
constexpr ULONG ALPC_PORT_ASSOCIATE_COMPLETION_PORT  = 2;
constexpr ULONG ALPC_PORT_MESSAGE_ZONE_INFO          = 5;
constexpr ULONG ALPC_PORT_REGISTER_COMPLETION_LIST   = 6;
constexpr ULONG ALPC_PORT_UNREGISTER_COMPLETION_LIST = 7;
constexpr ULONG ALPC_PORT_ADJUST_CONCURRENCY         = 8;
constexpr ULONG ALPC_PORT_SERVER_INFO                = 4;
constexpr ULONG ALPC_PORT_SERVER_SESSION_INFO        = 11;

constexpr ULONG ALPC_MSG_SID_INFO             = 1;
constexpr ULONG ALPC_MSG_TOKEN_MODIFIED_INFO  = 2;
constexpr ULONG ALPC_MSG_DIRECT_STATUS_INFO   = 3;

struct ALPC_PORT_MESSAGE_ZONE_INFO_ {
    void *Buffer;
    ULONG Size;
};
struct ALPC_PORT_COMPLETION_LIST_INFO_ {
    void *Buffer;
    ULONG Size;
    ULONG ConcurrencyCount;
    ULONG AttributeFlags;
};

pthread_mutex_t g_alpc_zone_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<void *, ALPC_PORT_MESSAGE_ZONE_INFO_> g_alpc_msg_zones;
constexpr ULONG ALPC_MSG_HANDLE_INFO          = 4;

using namespace tt_alpc;

inline bool probe_rd(const void *p, size_t n, NTSTATUS *st) { return tt_probe_read_range(p, n, st); }
inline bool probe_wr(void *p, size_t n, NTSTATUS *st) { return tt_probe_write_range(p, n, st); }

static bool alpc_deque_push_oom_ok(const std::deque<PortMsg> &dq) noexcept
{
    constexpr size_t chunk_bytes = sizeof(PortMsg) < 512u ? 512u : sizeof(PortMsg);
    constexpr size_t per_chunk = chunk_bytes / sizeof(PortMsg) ? chunk_bytes / sizeof(PortMsg) : 1u;
    size_t chunks = 0, map_slots = 0, map_bytes = 0, need = 0;
    if (!tt::checked_add(dq.size() / per_chunk, (size_t)8u, &chunks)) return false;
    if (chunks < 16u) chunks = 16u;
    if (!tt::checked_mul(chunks, (size_t)4u, &map_slots) ||
        !tt::checked_add(map_slots, (size_t)2u, &map_slots) ||
        !tt::checked_mul(map_slots, sizeof(void *), &map_bytes) ||
        !tt::checked_add(chunk_bytes, map_bytes, &need) ||
        !tt::checked_add(need, (size_t)128u, &need))
        return false;
    return tt::try_alloc_probe(need);
}

NTSTATUS get_port_checked(HANDLE h, bool allow_conn, bool allow_comm, DWORD req_right,
                          std::shared_ptr<PortChannel> &out)
{
    DWORD granted;
    NTSTATUS st = get_port_chan(h, allow_conn, allow_comm, out, &granted);
    if (st) return st;
    if (!tt_rights_all(granted, req_right)) return ST_ACCESS_DENIED;
    return ST_OK;
}

} // namespace

/* ================================================================== Legacy LPC (4 syscalls) */

static WINAPI NTSTATUS tt_NtCreateWaitablePort(HANDLE *out, const OA_ *oa, ULONG max_conn_info,
                                               ULONG max_msg_len, ULONG max_pool_usage)
{
    (void)max_pool_usage;
    return create_port_common(out, oa, max_conn_info, max_msg_len, false, true, 0);
}

static WINAPI NTSTATUS tt_NtQueryInformationPort(HANDLE port_h, ULONG info_class, void *info,
                                                 ULONG len, ULONG *ret_len)
{
    NTSTATUS st = 0;
    if (ret_len && !probe_wr(ret_len, sizeof *ret_len, &st)) return st;
    if (len && !probe_wr(info, len, &st)) return st;
    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, true, true, 0, ch))) return st;
    if (info_class == 0 /* PortBasicInformation */) {
        if (ret_len) { ULONG z = 0; if (!tt_poke_copy(ret_len, &z, sizeof z)) return ST_ACCESS_VIOLATION; }
        return ST_OK;
    }
    return ST_INVALID_INFO_CLASS;
}

static WINAPI NTSTATUS tt_NtRequestPort(HANDLE port_h, PORT_MESSAGE_ *req_msg)
{
    NTSTATUS pst = 0;
    if (!probe_rd(req_msg, sizeof *req_msg, &pst)) return pst;
    std::shared_ptr<PortChannel> ch;
    if (NTSTATUS st = get_port_checked(port_h, false, true, PORT_CONNECT, ch)) return st;
    PortMsg m;
    if (NTSTATUS st = copy_port_msg_in(req_msg, ch->max_msg_len, m)) return st;

    ULONG mid = __atomic_fetch_add(&g_next_msg_id, 1, __ATOMIC_RELAXED);
    m.hdr.u2.s2.Type = LPC_DATAGRAM;
    m.hdr.ClientId = current_cid();
    m.hdr.MessageId = mid;

    std::shared_ptr<PortChannel> peer, target;
    pthread_mutex_lock(&ch->mu);
    peer = ch->peer.lock();
    pthread_mutex_unlock(&ch->mu);
    if (!peer) return ST_PORT_DISCONNECTED;
    pthread_mutex_lock(&peer->mu);
    m.port_context = peer->port_context;
    auto psrv = peer->server.lock();
    pthread_mutex_unlock(&peer->mu);
    target = psrv ? psrv : peer;

    void *mtok = tt_alpc::port_capture_for_channel(ch.get());
    if (!mtok) return ST_NO_MEMORY;
    if (!tt_alpc::port_record_msg_token(target.get(), mid, m.hdr.ClientId, mtok)) return ST_NO_MEMORY;

    tt::SysvScopedLock lk(target->mu);
    if (target->disconnected) {
        lk.unlock();
        tt_alpc::port_erase_msg_token(target.get(), mid);
        return ST_PORT_DISCONNECTED;
    }
    if (!alpc_deque_push_oom_ok(target->inbox)) {
        lk.unlock();
        tt_alpc::port_erase_msg_token(target.get(), mid);
        return ST_NO_MEMORY;
    }
    target->queue(std::move(m));
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtReplyWaitReplyPort(HANDLE port_h, PORT_MESSAGE_ *reply_msg)
{
    tt_alpc::port_drain_retired();
    NTSTATUS pst = 0;
    if (!probe_wr(reply_msg, sizeof *reply_msg, &pst)) return pst;
    /* ws is armed before any channel ref is taken, and every ref goes into it (or lives) under tt_nosuspend: one held on
     * the stack at tt_nosuspend == 0 leaked on TerminateThread (H48-TER-06) */
    tt_alpc::PortWaitGuard wg;
    tt_alpc::PortWaitState *ws = wg.arm_new();
    if (!ws) return ST_NO_MEMORY;
    {
        tt::NoSuspend ns;
        if (NTSTATUS st = get_port_checked(port_h, true, true, PORT_CONNECT, ws->ch)) return st;
    }
    PortMsg m;
    if (NTSTATUS st = copy_port_msg_in(reply_msg, ws->ch->max_msg_len, m)) return st;

    ULONG mid = m.hdr.MessageId;
    m.hdr.u2.s2.Type = LPC_REPLY;
    m.reply_chan = ws->ch;

    {
        tt::NoSuspend ns;
        std::shared_ptr<PortChannel> srv;
        PortChannel *ch = ws->ch.get();
        pthread_mutex_lock(&ch->mu);
        auto rit = ch->pending_replies.find(mid);
        if (rit != ch->pending_replies.end()) {
            ws->peer = rit->second.lock();
            ch->pending_replies.erase(rit);
        } else {
            ws->peer = ch->peer.lock();
            srv = ch->server.lock();
        }
        pthread_mutex_unlock(&ch->mu);
        if (srv) {
            pthread_mutex_lock(&srv->mu);
            srv->pending_replies.erase(mid);
            pthread_mutex_unlock(&srv->mu);
        }
        tt_alpc::port_erase_msg_token(ch, mid);
        if (srv) tt_alpc::port_erase_msg_token(srv.get(), mid);
    }
    if (!ws->peer) return ST_PORT_DISCONNECTED;

    {
        tt::SysvScopedLock clk(ws->ch->mu);
        if (!ws->ch->waiting_replies.count(mid) && !tt::try_hash_insert_probe(ws->ch->waiting_replies))
            return ST_NO_MEMORY;
        ws->ch->waiting_replies.insert(mid);   /* before the reply goes: the answer to it may come at once */
        ws->reply_mid = mid;
    }
    NTSTATUS sst = ST_OK;
    {
        tt::SysvScopedLock tlk(ws->peer->mu);
        sst = ws->peer->disconnected ? ST_PORT_DISCONNECTED : ST_OK;
        if (!sst) {
            if (!ws->peer->waiting_replies.count(mid)) {
                sst = ST_REPLY_MESSAGE_MISMATCH;   /* nobody waits for it there */
            } else {
                size_t pr_need = 0, rep_need = 0, tot = 0;
                bool pr_ok = ws->peer->pending_replies.count(mid) ? true : tt::hash_insert_probe_bytes(ws->peer->pending_replies, &pr_need);
                bool rep_ok = ws->peer->replies.count(mid) ? true : tt::hash_insert_probe_bytes(ws->peer->replies, &rep_need);
                if (!pr_ok || !rep_ok || !tt::checked_add(pr_need, rep_need, &tot) ||
                    (tot && !tt::try_alloc_probe(tot))) {
                    sst = ST_NO_MEMORY;
                } else {
                    ws->peer->pending_replies[mid] = ws->ch;
                    ws->peer->put_reply(mid, std::move(m));
                    pthread_cond_broadcast(&ws->peer->cv);
                }
            }
        }
    }
    if (sst) {
        tt::SysvScopedLock clk(ws->ch->mu);
        ws->ch->stop_waiting(mid);
        ws->reply_mid = 0;
        return sst;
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
        if (ws->ch->aborted_replies.count(mid) || !ws->ch->waiting_replies.count(mid) || ws->ch->disconnected || tt_process_only_exiter()) {
            ws->ch->stop_waiting(mid);
            clk.unlock();
            {
                tt::SysvScopedLock tlk(ws->peer->mu);
                ws->peer->pending_replies.erase(mid);
                ws->reply_mid = 0;
            }
            return ST_PORT_DISCONNECTED;
        }
        tt_cond_wait_look(&ws->ch->cv, &ws->ch->mu);
    }
}

/* ================================================================== ALPC (17 syscalls) */

static WINAPI NTSTATUS tt_NtAlpcConnectPortEx(HANDLE *out, const OA_ *conn_port_oa,
                                              const OA_ *client_port_oa,
                                              const ALPC_PORT_ATTRIBUTES_ *port_attr,
                                              ULONG flags, const void *server_sec_req,
                                              PORT_MESSAGE_ *conn_msg, SIZE_T *conn_msg_sz,
                                              void *out_attr, void *in_attr,
                                              const int64_t *timeout)
{
    NTSTATUS st = 0;
    if (!probe_wr(out, sizeof *out, &st)) return st;
    if (!conn_port_oa) return ST_INVALID_PARAMETER;
    OA_ conn_oa_copy{};
    std::u16string name;
    bool has_name = false;
    if (!read_oa_name(conn_port_oa, conn_oa_copy, name, has_name, &st)) return st;
    if (conn_oa_copy.SecurityDescriptor &&
        !tt_sec::probe_sd_read((const SD_ *)conn_oa_copy.SecurityDescriptor, &st)) return st;
    if (server_sec_req && !tt_sec::probe_sd_read((const SD_ *)server_sec_req, &st)) return st;
    /* Probe ALPC_MESSAGE_ATTRIBUTES 8-byte headers (AllocatedAttributes + ValidAttributes) */
    if (out_attr && !probe_rd(out_attr, 8, &st)) return st;
    if (in_attr && (!probe_rd(in_attr, 8, &st) || !probe_wr(in_attr, 8, &st))) return st;
    if (!has_name) return ST_OBJECT_NAME_INVALID;
    st = alpc_connect_common(out, name, client_port_oa, port_attr, flags, conn_msg, conn_msg_sz, timeout);
    if (__builtin_expect(st != 0 && tt_debug >= 2, 0)) {
        char nb[128];
        size_t n = 0;
        for (char16_t c : name) { if (n + 1 >= sizeof(nb)) break; nb[n++] = (c >= 0x20 && c < 0x7f) ? (char)c : '?'; }
        nb[n] = '\0';
        TT_TRACE("NtAlpcConnectPortEx('%s') failed st=0x%08x\n", nb, (unsigned)st);
    }
    return st;
}

static WINAPI NTSTATUS tt_NtAlpcCancelMessage(HANDLE port_h, ULONG flags, ALPC_CONTEXT_ATTR_ *msg_ctx)
{
    NTSTATUS st = 0;
    if (!probe_rd(msg_ctx, sizeof *msg_ctx, &st) || !probe_wr(msg_ctx, sizeof *msg_ctx, &st)) return st;
    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, true, true, PORT_CONNECT, ch))) return st;
    if (flags & ~0x00010000u /* ALPC_CANCELFLG_TRY_CANCEL */) return ST_INVALID_PARAMETER;
    ALPC_CONTEXT_ATTR_ ctx{};
    if (!tt_peek_copy(&ctx, msg_ctx, sizeof ctx)) return ST_ACCESS_VIOLATION;

    auto cancel_on = [](const std::shared_ptr<PortChannel> &target, ULONG mid,
                        std::shared_ptr<PortChannel> &sender_out) -> bool {
        bool hit = false;
        pthread_mutex_lock(&target->mu);
        for (auto it = target->inbox.begin(); it != target->inbox.end(); ++it) {
            if (it->hdr.MessageId == mid) {
                if (!sender_out) sender_out = it->reply_chan.lock();
                target->inbox.erase(it);
                hit = true;
                break;
            }
        }
        auto rit = target->pending_replies.find(mid);
        if (rit != target->pending_replies.end()) {
            if (!sender_out) sender_out = rit->second.lock();
            target->pending_replies.erase(rit);
            hit = true;
        }
        pthread_mutex_unlock(&target->mu);
        if (hit) tt_alpc::port_erase_msg_token(target.get(), mid);
        return hit;
    };

    bool cancelled = false;
    std::shared_ptr<PortChannel> sender;
    if (ctx.MessageId) {
        cancelled = cancel_on(ch, ctx.MessageId, sender);
        if (!cancelled) {
            std::shared_ptr<PortChannel> peer, srv, target;
            pthread_mutex_lock(&ch->mu);
            peer = ch->peer.lock();
            pthread_mutex_unlock(&ch->mu);
            if (peer) {
                pthread_mutex_lock(&peer->mu);
                srv = peer->server.lock();
                pthread_mutex_unlock(&peer->mu);
                target = srv ? srv : peer;
                cancelled = cancel_on(target, ctx.MessageId, sender);
            }
        }
        if (cancelled && sender) {
            tt::SysvScopedLock slk(sender->mu);
            if (sender->waiting_replies.count(ctx.MessageId)) {
                if (sender->aborted_replies.count(ctx.MessageId) || tt::try_hash_insert_probe(sender->aborted_replies))
                    sender->aborted_replies.insert(ctx.MessageId);
                else
                    sender->waiting_replies.erase(ctx.MessageId);
                pthread_cond_broadcast(&sender->cv);
            }
        }
    }
    return cancelled ? ST_OK : ST_NOT_FOUND;
}

static WINAPI NTSTATUS tt_NtAlpcCreatePortSection(HANDLE port_h, ULONG flags, HANDLE section_h,
                                                  SIZE_T section_size, HANDLE *alpc_sec_out,
                                                  SIZE_T *actual_size_out)
{
    NTSTATUS st = 0;
    if (!probe_wr(alpc_sec_out, sizeof *alpc_sec_out, &st)) return st;
    if (!probe_wr(actual_size_out, sizeof *actual_size_out, &st)) return st;
    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, true, true, PORT_CONNECT, ch))) return st;
    if (flags & ~0x00040000u /* ALPC_SECTION_SECURE */) return ST_INVALID_PARAMETER;

    int sec_fd = -1;
    SIZE_T actual_sz = 0;
    if (section_h) {
        if (is_pseudo_handle(section_h)) return ST_OBJECT_TYPE_MISMATCH;
        DWORD srights; tt::Ref sr = tt_ref_rights(section_h, 0, &srights);
        if (!sr) return ST_INVALID_HANDLE;
        if (sr->type != TT_OBJ_MAPPING || sr->u.mapping.fd < 0) return ST_OBJECT_TYPE_MISMATCH;
        if (srights && (srights & 0x0006u /* SECTION_MAP_WRITE | SECTION_MAP_READ */) != 0x0006u)
            return ST_ACCESS_DENIED;
        uint64_t req_sz = section_size ? (uint64_t)section_size : sr->u.mapping.size;
        if (req_sz == 0 || req_sz > sr->u.mapping.size || req_sz > (uint64_t)SIZE_MAX)
            return ST_INVALID_PARAMETER;
        actual_sz = (SIZE_T)req_sz;
        sec_fd = fcntl(sr->u.mapping.fd, F_DUPFD_CLOEXEC, 0);
        if (sec_fd < 0) return ST_NO_MEMORY;
    } else {
        if (section_size == 0) return ST_INVALID_PARAMETER;
        SIZE_T rounded = (section_size + 4095u) & ~(SIZE_T)4095u;
        if (rounded < section_size || (uint64_t)rounded > (uint64_t)std::numeric_limits<off_t>::max())
            return ST_INVALID_PARAMETER;
        sec_fd = memfd_create("alpc-sec", MFD_CLOEXEC);
        if (sec_fd < 0) return ST_NO_MEMORY;
        /* Pre-allocate small ALPC sections (<= 1 MiB) to prevent tmpfs SIGBUS; larger sections demand-zero via ftruncate. */
        constexpr SIZE_T SMALL_ALPC_FILL_MAX = 1u << 20;
        bool ok = false;
        if (rounded <= SMALL_ALPC_FILL_MAX) {
            ok = tt_fd_fill(sec_fd, rounded);
        } else {
            int fr;
            do { fr = ftruncate(sec_fd, (off_t)rounded); } while (fr < 0 && errno == EINTR);
            ok = (fr == 0);
        }
        if (!ok) {
            close(sec_fd);
            return ST_NO_MEMORY;
        }
        actual_sz = rounded;
    }

    HANDLE ah = nullptr;
    {
        tt::SysvScopedLock l(ch->mu);
        if (ch->disconnected) {
            close(sec_fd);
            return ST_PORT_DISCONNECTED;
        }
        if (!tt::try_hash_insert_probe(ch->sections)) {
            close(sec_fd);
            return ST_NO_MEMORY;
        }
        ah = (HANDLE)(uintptr_t)(0x10000u + (ch->next_res_id++));
        ch->sections[ah] = PortSection{ ah, sec_fd, actual_sz, flags };
    }
    NTSTATUS poke_st = ST_ACCESS_VIOLATION;
    bool poked = probe_wr(alpc_sec_out, sizeof *alpc_sec_out, &poke_st) &&
                 probe_wr(actual_size_out, sizeof *actual_size_out, &poke_st) &&
                 tt_poke_copy(actual_size_out, &actual_sz, sizeof actual_sz);
    if (poked) {
        size_t done = 0;
        poked = tt_poke_copy(alpc_sec_out, &ah, sizeof ah, &done);
        if (!poked && done) {
            HANDLE zh = nullptr;
            (void)tt_poke_copy(alpc_sec_out, &zh, done, &done);
        }
    }
    if (!poked) {
        int close_fd = -1;
        {
            tt::SysvScopedLock l(ch->mu);
            auto it = ch->sections.find(ah);
            if (it != ch->sections.end()) { close_fd = it->second.fd; ch->sections.erase(it); }
        }
        if (close_fd >= 0) close(close_fd);
        return poke_st;
    }
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtAlpcDeletePortSection(HANDLE port_h, ULONG flags, HANDLE alpc_sec_h)
{
    std::shared_ptr<PortChannel> ch;
    if (NTSTATUS st = get_port_checked(port_h, true, true, PORT_CONNECT, ch)) return st;
    if (flags != 0) return ST_INVALID_PARAMETER;
    if (!alpc_sec_h) return ST_INVALID_HANDLE;

    int fd_to_close = -1;
    {
        tt::SysvScopedLock l(ch->mu);
        auto it = ch->sections.find(alpc_sec_h);
        if (it == ch->sections.end()) return ST_NOT_FOUND;
        fd_to_close = it->second.fd;
        ch->sections.erase(it);
    }
    if (fd_to_close >= 0) close(fd_to_close);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtAlpcCreateSectionView(HANDLE port_h, ULONG flags, ALPC_DATA_VIEW_ATTR_ *view_attr)
{
    NTSTATUS st = 0;
    if (!probe_rd(view_attr, sizeof *view_attr, &st) || !probe_wr(view_attr, sizeof *view_attr, &st)) return st;
    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, true, true, PORT_CONNECT, ch))) return st;
    if (flags != 0) return ST_INVALID_PARAMETER;
    ALPC_DATA_VIEW_ATTR_ attr{};
    if (!tt_peek_copy(&attr, view_attr, sizeof attr)) return ST_ACCESS_VIOLATION;
    if (attr.ViewBase != nullptr) return ST_INVALID_PARAMETER;

    int dup_fd = -1;
    SIZE_T map_sz = 0;
    {
        tt::SysvScopedLock l(ch->mu);
        if (ch->disconnected) return ST_PORT_DISCONNECTED;
        auto it = ch->sections.find(attr.SectionHandle);
        if (it == ch->sections.end()) return ST_INVALID_HANDLE;
        map_sz = attr.ViewSize ? attr.ViewSize : it->second.size;
        if (map_sz == 0 || map_sz > it->second.size) return ST_INVALID_PARAMETER;
        dup_fd = fcntl(it->second.fd, F_DUPFD_CLOEXEC, 0);
        if (dup_fd < 0) return ST_NO_MEMORY;
    }

    SIZE_T reg_sz = (map_sz + 4095u) & ~(SIZE_T)4095u;
    if (reg_sz < map_sz) { close(dup_fd); return ST_INVALID_PARAMETER; }
    void *base = tt_vm_mmap_user(reg_sz, PROT_READ | PROT_WRITE, MAP_SHARED, dup_fd, 0);
    close(dup_fd);
    if (base == MAP_FAILED) return ST_NO_MEMORY;
    /* flags=8 blocks UnmapViewOfFile/NtUnmapViewOfSection so only NtAlpcDeleteSectionView/PortChannel::~PortChannel unmaps it. */
    tt_memory_register_flags(base, reg_sz, 0x04 /* PAGE_READWRITE */, 0x40000 /* MEM_MAPPED */, base, 8);

    {
        tt::SysvScopedLock l(ch->mu);
        if (ch->disconnected || !tt::try_hash_insert_probe(ch->views)) {
            NTSTATUS err = ch->disconnected ? ST_PORT_DISCONNECTED : ST_NO_MEMORY;
            l.unlock();
            tt_memory_unregister_unmap(base, reg_sz);
            return err;
        }
        ch->views[base] = PortView{ attr.SectionHandle, base, reg_sz, attr.Flags };
    }
    attr.ViewBase = base;
    attr.ViewSize = map_sz;
    if (!tt_poke_copy(view_attr, &attr, sizeof attr)) {
        SIZE_T rollback_sz = 0;
        {
            tt::SysvScopedLock l(ch->mu);
            auto it = ch->views.find(base);
            if (it != ch->views.end()) { rollback_sz = it->second.view_size; ch->views.erase(it); }
        }
        if (rollback_sz) tt_memory_unregister_unmap(base, rollback_sz);
        return ST_ACCESS_VIOLATION;
    }
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtAlpcDeleteSectionView(HANDLE port_h, ULONG flags, void *view_base)
{
    std::shared_ptr<PortChannel> ch;
    if (NTSTATUS st = get_port_checked(port_h, true, true, PORT_CONNECT, ch)) return st;
    if (flags != 0 || !view_base) return ST_INVALID_PARAMETER;

    SIZE_T unmap_sz = 0;
    {
        tt::SysvScopedLock l(ch->mu);
        auto it = ch->views.find(view_base);
        if (it == ch->views.end()) return ST_NOT_FOUND;
        unmap_sz = it->second.view_size;
        ch->views.erase(it);
    }
    if (unmap_sz) tt_memory_unregister_unmap(view_base, unmap_sz);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtAlpcCreateResourceReserve(HANDLE port_h, ULONG flags,
                                                      SIZE_T msg_size, HANDLE *res_id_out)
{
    NTSTATUS st = 0;
    if (!probe_wr(res_id_out, sizeof *res_id_out, &st)) return st;
    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, true, true, PORT_CONNECT, ch))) return st;
    if (flags != 0 || msg_size == 0) return ST_INVALID_PARAMETER;

    HANDLE rh = nullptr;
    {
        tt::SysvScopedLock l(ch->mu);
        if (ch->disconnected) return ST_PORT_DISCONNECTED;
        if (!tt::try_hash_insert_probe(ch->reserves)) return ST_NO_MEMORY;
        rh = (HANDLE)(uintptr_t)(0x20000u + (ch->next_res_id++));
        ch->reserves[rh] = PortReserve{ rh, msg_size };
    }
    if (!tt_poke_copy(res_id_out, &rh, sizeof rh)) {
        tt::SysvScopedLock l(ch->mu);
        ch->reserves.erase(rh);
        return ST_ACCESS_VIOLATION;
    }
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtAlpcDeleteResourceReserve(HANDLE port_h, ULONG flags, HANDLE res_id)
{
    std::shared_ptr<PortChannel> ch;
    if (NTSTATUS st = get_port_checked(port_h, true, true, PORT_CONNECT, ch)) return st;
    if (flags != 0) return ST_INVALID_PARAMETER;
    if (!res_id) return ST_INVALID_HANDLE;

    tt::SysvScopedLock l(ch->mu);
    auto it = ch->reserves.find(res_id);
    if (it == ch->reserves.end()) return ST_NOT_FOUND;
    ch->reserves.erase(it);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtAlpcCreateSecurityContext(HANDLE port_h, ULONG flags,
                                                      ALPC_SECURITY_ATTR_ *sec_attr)
{
    NTSTATUS st = 0;
    if (!probe_rd(sec_attr, sizeof *sec_attr, &st) || !probe_wr(sec_attr, sizeof *sec_attr, &st)) return st;
    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, true, true, PORT_CONNECT, ch))) return st;
    if (flags != 0) return ST_INVALID_PARAMETER;
    ALPC_SECURITY_ATTR_ attr{};
    if (!tt_peek_copy(&attr, sec_attr, sizeof attr)) return ST_ACCESS_VIOLATION;
    if (attr.Flags & ~0x30000u /* ALPC_CREATE_SEC_CONTEXT flags */) return ST_INVALID_PARAMETER;

    ALPC_SECURITY_QOS_ qos{};
    if (attr.SecurityQos) {
        if (!probe_rd(attr.SecurityQos, sizeof qos, &st)) return st;
        if (!tt_peek_copy(&qos, attr.SecurityQos, sizeof qos)) return ST_ACCESS_VIOLATION;
        if (qos.Length != sizeof qos || qos.ImpersonationLevel > 3) return ST_INVALID_PARAMETER;
    }

    HANDLE ctx_h = nullptr;
    {
        tt::SysvScopedLock l(ch->mu);
        if (ch->disconnected) return ST_PORT_DISCONNECTED;
        if (!tt::try_hash_insert_probe(ch->sec_contexts)) return ST_NO_MEMORY;
        ctx_h = (HANDLE)(uintptr_t)(0x30000u + (ch->next_res_id++));
        ch->sec_contexts[ctx_h] = PortSecCtx{ ctx_h, attr.Flags, false, qos };
    }
    attr.ContextHandle = ctx_h;
    if (!tt_poke_copy(sec_attr, &attr, sizeof attr)) {
        tt::SysvScopedLock l(ch->mu);
        ch->sec_contexts.erase(ctx_h);
        return ST_ACCESS_VIOLATION;
    }
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtAlpcRevokeSecurityContext(HANDLE port_h, ULONG flags, HANDLE ctx_h)
{
    std::shared_ptr<PortChannel> ch;
    if (NTSTATUS st = get_port_checked(port_h, true, true, PORT_CONNECT, ch)) return st;
    if (flags != 0) return ST_INVALID_PARAMETER;
    if (!ctx_h) return ST_INVALID_HANDLE;

    tt::SysvScopedLock l(ch->mu);
    auto it = ch->sec_contexts.find(ctx_h);
    if (it == ch->sec_contexts.end()) return ST_NOT_FOUND;
    it->second.revoked = true;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtAlpcDeleteSecurityContext(HANDLE port_h, ULONG flags, HANDLE ctx_h)
{
    std::shared_ptr<PortChannel> ch;
    if (NTSTATUS st = get_port_checked(port_h, true, true, PORT_CONNECT, ch)) return st;
    if (flags != 0) return ST_INVALID_PARAMETER;
    if (!ctx_h) return ST_INVALID_HANDLE;

    tt::SysvScopedLock l(ch->mu);
    auto it = ch->sec_contexts.find(ctx_h);
    if (it == ch->sec_contexts.end()) return ST_NOT_FOUND;
    ch->sec_contexts.erase(it);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtAlpcImpersonateClientContainerOfPort(HANDLE port_h, PORT_MESSAGE_ *msg, ULONG flags)
{
    NTSTATUS st = 0;
    if (!probe_rd(msg, sizeof *msg, &st)) return st;
    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, true, true, PORT_CONNECT, ch))) return st;
    if (flags != 0) return ST_INVALID_PARAMETER;
    /* Not running inside a Windows Server Silo / container */
    return ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_NtAlpcOpenSenderProcess(HANDLE *out, HANDLE port_h, PORT_MESSAGE_ *msg,
                                                  ULONG flags, DWORD access, const OA_ *oa)
{
    NTSTATUS st = 0;
    if (!probe_wr(out, sizeof *out, &st)) return st;
    if (!probe_rd(msg, sizeof *msg, &st)) return st;
    OA_ oa_copy{};
    std::u16string nm;
    bool has_nm = false;
    /* no header rule, as NtOpenProcess/NtOpenThread by client id (what Windows does here is unconfirmed) */
    if (!read_oa_name(oa, oa_copy, nm, has_nm, &st, false)) return st;
    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, true, true, PORT_CONNECT, ch))) return st;
    if (flags != 0) return ST_INVALID_PARAMETER;
    PORT_MESSAGE_ mhdr{};
    if (!tt_peek_copy(&mhdr, msg, sizeof mhdr)) return ST_ACCESS_VIOLATION;
    if (has_nm) return ST_INVALID_PARAMETER;
    if (!mhdr.ClientId.UniqueProcess) return ST_INVALID_CID;

    CLIENT_ID_ cid = { mhdr.ClientId.UniqueProcess, nullptr };
    OA_ clean_oa{};
    clean_oa.Length = sizeof clean_oa;
    clean_oa.Attributes = oa ? oa_copy.Attributes : 0;
    return tt_nt_open_process_internal(out, access, &clean_oa, &cid, true);
}

static WINAPI NTSTATUS tt_NtAlpcOpenSenderThread(HANDLE *out, HANDLE port_h, PORT_MESSAGE_ *msg,
                                                 ULONG flags, DWORD access, const OA_ *oa)
{
    NTSTATUS st = 0;
    if (!probe_wr(out, sizeof *out, &st)) return st;
    if (!probe_rd(msg, sizeof *msg, &st)) return st;
    OA_ oa_copy{};
    std::u16string nm;
    bool has_nm = false;
    /* no header rule, as NtOpenProcess/NtOpenThread by client id (what Windows does here is unconfirmed) */
    if (!read_oa_name(oa, oa_copy, nm, has_nm, &st, false)) return st;
    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, true, true, PORT_CONNECT, ch))) return st;
    if (flags != 0) return ST_INVALID_PARAMETER;
    PORT_MESSAGE_ mhdr{};
    if (!tt_peek_copy(&mhdr, msg, sizeof mhdr)) return ST_ACCESS_VIOLATION;
    if (has_nm) return ST_INVALID_PARAMETER;
    if (!mhdr.ClientId.UniqueThread) return ST_INVALID_CID;

    CLIENT_ID_ cid = { mhdr.ClientId.UniqueProcess, mhdr.ClientId.UniqueThread };
    OA_ clean_oa{};
    clean_oa.Length = sizeof clean_oa;
    clean_oa.Attributes = oa ? oa_copy.Attributes : 0;
    return tt_nt_open_thread_internal(out, access, &clean_oa, &cid, true);
}

static WINAPI NTSTATUS tt_NtAlpcQueryInformation(HANDLE port_h, ULONG info_class, void *info,
                                                 ULONG len, ULONG *ret_len)
{
    NTSTATUS st = 0;
    if (ret_len && !probe_wr(ret_len, sizeof *ret_len, &st)) return st;
    if (len && !probe_wr(info, len, &st)) return st;

    if (info_class == ALPC_PORT_SERVER_INFO) {
        /* AlpcServerInformation allows NULL PortHandle when querying a thread */
        if (len < sizeof(ALPC_SERVER_INFORMATION_)) {
            if (ret_len) { ULONG need = sizeof(ALPC_SERVER_INFORMATION_); if (!tt_poke_copy(ret_len, &need, sizeof need)) return ST_ACCESS_VIOLATION; }
            return ST_INFO_LENGTH_MISMATCH;
        }
        ALPC_SERVER_INFORMATION_ si{};
        if (!probe_rd(info, sizeof si, &st)) return st;
        if (!tt_peek_copy(&si, info, sizeof si)) return ST_ACCESS_VIOLATION;
        if (!si.In.ThreadHandle) return ST_INVALID_HANDLE;
        if ((LONG_PTR)si.In.ThreadHandle != -2) {
            if (is_pseudo_handle(si.In.ThreadHandle)) return ST_OBJECT_TYPE_MISMATCH;
            DWORD trights = 0;
            tt::Ref tr = tt_ref_rights(si.In.ThreadHandle, 0, &trights);
            if (!tr) return ST_INVALID_HANDLE;
            if (tr->type != TT_OBJ_THREAD) return ST_OBJECT_TYPE_MISMATCH;
            if (!tt_rights_any(trights, 0x0040u /* THREAD_QUERY_INFORMATION */ | 0x0800u /* THREAD_QUERY_LIMITED_INFORMATION */))
                return ST_ACCESS_DENIED;
        }
        if (port_h) {
            std::shared_ptr<PortChannel> ch;
            if ((st = get_port_checked(port_h, true, true, 0, ch))) return st;
        }
        ALPC_SERVER_INFORMATION_ out{};
        out.Out.ThreadBlocked = 0;
        out.Out.ConnectedProcessId = current_cid().UniqueProcess;
        if (!tt_poke_copy(info, &out, sizeof out)) return ST_ACCESS_VIOLATION;
        if (ret_len) { ULONG need = sizeof out; if (!tt_poke_copy(ret_len, &need, sizeof need)) return ST_ACCESS_VIOLATION; }
        return ST_OK;
    }

    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, true, true, 0, ch))) return st;

    switch (info_class) {
    case ALPC_PORT_BASIC_INFO: {
        ULONG need = sizeof(ALPC_BASIC_INFORMATION_);
        if (ret_len && !tt_poke_copy(ret_len, &need, sizeof need)) return ST_ACCESS_VIOLATION;
        if (len < need) return ST_INFO_LENGTH_MISMATCH;
        ALPC_BASIC_INFORMATION_ bi{};
        {
            tt::SysvScopedLock l(ch->mu);
            bi.Flags = ch->port_flags;
            bi.SequenceNo = ch->seq_no;
            bi.PortContext = (void *)ch->port_context;
        }
        if (!tt_poke_copy(info, &bi, sizeof bi)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    case ALPC_PORT_SERVER_SESSION_INFO: {
        ULONG need = sizeof(ALPC_SERVER_SESSION_INFORMATION_);
        if (ret_len && !tt_poke_copy(ret_len, &need, sizeof need)) return ST_ACCESS_VIOLATION;
        if (len < need) return ST_INFO_LENGTH_MISMATCH;
        ALPC_SERVER_SESSION_INFORMATION_ ssi{};
        ULONG sid = tt_session_id();
        if (uint8_t *peb = tt_current_peb()) (void)tt_peek_u32(peb + PEB_SessionId, &sid);
        ssi.SessionId = sid;
        ssi.ProcessId = (ULONG)(uintptr_t)current_cid().UniqueProcess;
        if (!tt_poke_copy(info, &ssi, sizeof ssi)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    default:
        return ST_INVALID_INFO_CLASS;
    }
}

static WINAPI NTSTATUS tt_NtAlpcSetInformation(HANDLE port_h, ULONG info_class, void *info, ULONG len)
{
    NTSTATUS st = 0;
    if (len && !probe_rd(info, len, &st)) return st;
    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, true, true, PORT_CONNECT, ch))) return st;

    switch (info_class) {
    case ALPC_PORT_ATTRIBUTES_INFO:
        return ST_INFO_LENGTH_MISMATCH;   /* (recorded for the 16 bytes of an association; the attributes themselves are not taken) */
    case ALPC_PORT_ASSOCIATE_COMPLETION_PORT: {
        if (len != sizeof(ALPC_PORT_ASSOCIATE_COMPLETION_PORT_)) return ST_INFO_LENGTH_MISMATCH;
        ALPC_PORT_ASSOCIATE_COMPLETION_PORT_ acp{};
        if (!tt_peek_copy(&acp, info, sizeof acp)) return ST_ACCESS_VIOLATION;
        tt_object *new_iocp = nullptr;
        if (acp.CompletionPort) {
            if (is_pseudo_handle(acp.CompletionPort)) return ST_OBJECT_TYPE_MISMATCH;
            DWORD iocp_acc; tt::Ref r = tt_ref_rights(acp.CompletionPort, 0, &iocp_acc);
            if (!r) return ST_INVALID_HANDLE;
            if (r->type != TT_OBJ_IOCP) return ST_OBJECT_TYPE_MISMATCH;
            if (iocp_acc && !(iocp_acc & 0x2u /* IO_COMPLETION_MODIFY_STATE */))
                return ST_ACCESS_DENIED;
            new_iocp = r.get();
            __atomic_add_fetch(&new_iocp->refs, 1, __ATOMIC_ACQ_REL);
        }
        tt_object *old_iocp = nullptr;
        {
            tt::SysvScopedLock l(ch->mu);
            old_iocp = ch->iocp_obj;
            ch->iocp_obj = new_iocp;
            ch->iocp_key = acp.CompletionKey;
        }
        if (old_iocp) tt_object_release(old_iocp);
        return ST_OK;
    }
    case ALPC_PORT_MESSAGE_ZONE_INFO: {
#if TT_64
        if (len != sizeof(ALPC_PORT_MESSAGE_ZONE_INFO_)) return ST_INVALID_PARAMETER;
#else
        if (len != sizeof(ALPC_PORT_MESSAGE_ZONE_INFO_)) return ST_INFO_LENGTH_MISMATCH;
#endif
        ALPC_PORT_MESSAGE_ZONE_INFO_ zi{};
        if (!tt_peek_copy(&zi, info, sizeof zi)) return ST_ACCESS_VIOLATION;
        if (!zi.Buffer || !zi.Size) return ST_INVALID_PARAMETER;
        if (!probe_wr(zi.Buffer, zi.Size, &st)) return st;
        tt::SysvScopedLock l(g_alpc_zone_mu);
        if (!g_alpc_msg_zones.count(ch.get()) && !tt::try_hash_insert_probe(g_alpc_msg_zones))
            return ST_NO_MEMORY;
        g_alpc_msg_zones[ch.get()] = zi;
        return ST_OK;
    }
    case ALPC_PORT_REGISTER_COMPLETION_LIST: {
        if (len != sizeof(ALPC_PORT_COMPLETION_LIST_INFO_)) return ST_INFO_LENGTH_MISMATCH;
        ALPC_PORT_COMPLETION_LIST_INFO_ cli{};
        if (!tt_peek_copy(&cli, info, sizeof cli)) return ST_ACCESS_VIOLATION;
        if (!cli.Buffer || cli.Size < 64u) return ST_INVALID_PARAMETER;
        if (!probe_wr(cli.Buffer, cli.Size, &st)) return st;
        {
            tt::SysvScopedLock l(ch->mu);
            if (ch->has_completion_list) return ST_INVALID_PARAMETER;
        }
        st = tt_alpc_cl_register_channel(ch.get(), cli.Buffer, cli.Size, cli.ConcurrencyCount, cli.AttributeFlags);
        if (st != ST_OK) return st;
        {
            tt::SysvScopedLock l(ch->mu);
            if (ch->has_completion_list) {
                l.unlock();
                tt_alpc_cl_unregister_channel(ch.get());
                return ST_INVALID_PARAMETER;
            }
            ch->has_completion_list = true;
            ch->concurrency_count = cli.ConcurrencyCount;
        }
        return ST_OK;
    }
    case ALPC_PORT_UNREGISTER_COMPLETION_LIST: {
        if (len != 0) return ST_INFO_LENGTH_MISMATCH;
        tt::SysvScopedLock l(ch->mu);
        if (!ch->has_completion_list) return ST_INVALID_PARAMETER;
        ch->has_completion_list = false;
        tt_alpc_cl_unregister_channel(ch.get());
        return ST_OK;
    }
    case ALPC_PORT_ADJUST_CONCURRENCY: {
        if (len != sizeof(ULONG)) return ST_INFO_LENGTH_MISMATCH;
        ULONG count = 0;
        if (!tt_peek_copy(&count, info, sizeof count)) return ST_ACCESS_VIOLATION;
        tt::SysvScopedLock l(ch->mu);
        ch->concurrency_count = count;
        if (ch->has_completion_list) tt_alpc_cl_adjust_concurrency_channel(ch.get(), count);
        return ST_OK;
    }
    default:
        return ST_INVALID_INFO_CLASS;
    }
}

NTSTATUS tt_alpc_cl_register_port(HANDLE port_h, void *buf, ULONG size, ULONG concurrency, ULONG attr_flags)
{
    std::shared_ptr<PortChannel> ch;
    NTSTATUS st = get_port_checked(port_h, true, true, PORT_CONNECT, ch);
    if (st != ST_OK || !ch) return st ? st : ST_INVALID_HANDLE;
    st = tt_alpc_cl_register_channel(ch.get(), buf, size, concurrency, attr_flags);
    if (st == ST_OK) {
        tt::SysvScopedLock l(ch->mu);
        if (ch->has_completion_list) {
            l.unlock();
            tt_alpc_cl_unregister_channel(ch.get());
            return ST_INVALID_PARAMETER;
        }
        ch->has_completion_list = true;
        ch->concurrency_count = concurrency;
    }
    return st;
}

NTSTATUS tt_alpc_cl_unregister_port(HANDLE port_h)
{
    std::shared_ptr<PortChannel> ch;
    NTSTATUS st = get_port_checked(port_h, true, true, PORT_CONNECT, ch);
    if (st != ST_OK || !ch) return st ? st : ST_INVALID_HANDLE;
    tt::SysvScopedLock l(ch->mu);
    ch->has_completion_list = false;
    return tt_alpc_cl_unregister_channel(ch.get());
}

NTSTATUS tt_alpc_cl_rundown_port(HANDLE port_h)
{
    std::shared_ptr<PortChannel> ch;
    NTSTATUS st = get_port_checked(port_h, true, true, PORT_CONNECT, ch);
    if (st != ST_OK || !ch) return st ? st : ST_INVALID_HANDLE;
    return tt_alpc_cl_rundown_channel(ch.get());
}

NTSTATUS tt_alpc_cl_adjust_concurrency_port(HANDLE port_h, ULONG count)
{
    std::shared_ptr<PortChannel> ch;
    NTSTATUS st = get_port_checked(port_h, true, true, PORT_CONNECT, ch);
    if (st != ST_OK || !ch) return st ? st : ST_INVALID_HANDLE;
    tt::SysvScopedLock l(ch->mu);
    st = tt_alpc_cl_adjust_concurrency_channel(ch.get(), count);
    if (st == ST_OK) ch->concurrency_count = count;
    return st;
}

void tt_alpc_zone_detach_channel(void *chan)
{
    if (!chan) return;
    tt::SysvScopedLock l(g_alpc_zone_mu);
    g_alpc_msg_zones.erase(chan);
}

static WINAPI NTSTATUS tt_NtAlpcQueryInformationMessage(HANDLE port_h, PORT_MESSAGE_ *msg,
                                                        ULONG msg_info_class, void *msg_info,
                                                        ULONG len, ULONG *ret_len)
{
    NTSTATUS st = 0;
    if (!probe_rd(msg, sizeof *msg, &st)) return st;
    if (ret_len && !probe_wr(ret_len, sizeof *ret_len, &st)) return st;
    if (len && !probe_wr(msg_info, len, &st)) return st;
    std::shared_ptr<PortChannel> ch;
    if ((st = get_port_checked(port_h, true, true, 0, ch))) return st;

    switch (msg_info_class) {
    case ALPC_MSG_SID_INFO: {
        BYTE user_sid[28];
        tt_fp::user_sid_bytes(user_sid);
        ULONG need = sizeof user_sid;
        if (ret_len && !tt_poke_copy(ret_len, &need, sizeof need)) return ST_ACCESS_VIOLATION;
        if (len < need) return ST_BUFFER_TOO_SMALL;
        if (!tt_poke_copy(msg_info, user_sid, need)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    case ALPC_MSG_TOKEN_MODIFIED_INFO: {
        ULONG need = 8; /* LUID */
        if (ret_len && !tt_poke_copy(ret_len, &need, sizeof need)) return ST_ACCESS_VIOLATION;
        if (len < need) return ST_INFO_LENGTH_MISMATCH;
        uint64_t luid = 0x3E7u;
        if (!tt_poke_copy(msg_info, &luid, sizeof luid)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }
    case ALPC_MSG_DIRECT_STATUS_INFO: {
        if (ret_len) { ULONG z = 0; if (!tt_poke_copy(ret_len, &z, sizeof z)) return ST_ACCESS_VIOLATION; }
        return ST_OK;
    }
    case ALPC_MSG_HANDLE_INFO: {
        ULONG need = sizeof(ALPC_MESSAGE_HANDLE_INFORMATION_);
        if (ret_len && !tt_poke_copy(ret_len, &need, sizeof need)) return ST_ACCESS_VIOLATION;
        if (len < need) return ST_INFO_LENGTH_MISMATCH;
        if (!probe_rd(msg_info, need, &st)) return st;
        return ST_NOT_FOUND;
    }
    default:
        return ST_INVALID_INFO_CLASS;
    }
}

#define TT_NTZW(name) TT_X(Nt##name), { "Zw" #name, (void *)tt_Nt##name }

TT_EXPORTS("ntdll", ntdll_alpc_ext,
    /* ALPC (17) */
    TT_NTZW(AlpcCancelMessage),
    TT_NTZW(AlpcConnectPortEx),
    TT_NTZW(AlpcCreatePortSection),
    TT_NTZW(AlpcCreateResourceReserve),
    TT_NTZW(AlpcCreateSectionView),
    TT_NTZW(AlpcCreateSecurityContext),
    TT_NTZW(AlpcDeletePortSection),
    TT_NTZW(AlpcDeleteResourceReserve),
    TT_NTZW(AlpcDeleteSectionView),
    TT_NTZW(AlpcDeleteSecurityContext),
    TT_NTZW(AlpcImpersonateClientContainerOfPort),
    TT_NTZW(AlpcOpenSenderProcess),
    TT_NTZW(AlpcOpenSenderThread),
    TT_NTZW(AlpcQueryInformation),
    TT_NTZW(AlpcQueryInformationMessage),
    TT_NTZW(AlpcRevokeSecurityContext),
    TT_NTZW(AlpcSetInformation),
    /* Legacy LPC (4) */
    TT_NTZW(CreateWaitablePort),
    TT_NTZW(QueryInformationPort),
    TT_NTZW(ReplyWaitReplyPort),
    TT_NTZW(RequestPort))
