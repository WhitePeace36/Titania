/*
 * qwave: the Quality Windows Audio/Video Experience API (qos2.h) on Linux sockets.
 *
 * Windows: QOSCreateHandle opens the qWAVE service, QOSAddSocketToFlow puts a socket into a flow (a new
 * one for *FlowId == 0, else the flow named) with a traffic type, and the stack marks the flow's packets
 * with that type's DSCP value: BestEffort 0, Background 8, ExcellentEffort 40, AudioVideo 40, Voice 56,
 * Control 56. QOSRemoveSocketFromFlow takes a socket out (Socket 0: the whole flow), QOSCloseHandle ends
 * every flow of the handle.
 *
 * Linux: the DSCP value goes into the socket's IP_TOS / IPV6_TCLASS (DSCP << 2), which an unprivileged
 * process may set; taking the socket out of its flow restores the value it had before. Flows are per
 * handle, flow ids count from 1. A member is the socket, not its SOCKET value: a closed socket's value that names
 * a new socket is another socket (review 117 L8). QOSSetFlow sets the traffic type or a DSCP value; bandwidth
 * estimation, rates, the 802.1p tag, notifications and client tracking fail with ERROR_NOT_SUPPORTED (L11).
 * Programs: Discord's Partner SDK (Polygon) imports QOSCreateHandle, QOSCloseHandle, QOSAddSocketToFlow and
 * QOSRemoveSocketFromFlow; without the DLL it fails to load.
 */
#include "titania.h"
#include "nt_io.h"
#include "util/completing.h"
#include "util/guest_copy.h"
#include "util/read_once.h"
#include "util/svc_main.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <netinet/in.h>
#include <sys/socket.h>
#include <algorithm>
#include <mutex>
#include <vector>
#include <new>

typedef ULONG_PTR SOCKET;
int tt_sock_traffic_class(SOCKET s, int tclass, int *old, uint64_t want, uint64_t *serial);   /* ws2_32.cpp */
int tt_sock_qos_info(SOCKET h, uint64_t want, uint64_t *pacing_bps, bool set_pacing,
                     uint32_t *rtt_us, uint64_t *tcp_pacing_bps);                             /* ws2_32_sock.cpp */

#ifndef ERROR_NOT_FOUND
#define ERROR_NOT_FOUND 1168
#endif
#ifndef ERROR_IO_PENDING
#define ERROR_IO_PENDING 997
#endif

namespace {
enum { TYPES = 6, NON_ADAPTIVE = 2 };
const int dscp_of[TYPES] = { 0, 8, 40, 40, 56, 56 };
struct QosFlowFundamentals_ {
    BOOL BottleneckBandwidthSet;
    alignas(8) uint64_t BottleneckBandwidth;
    BOOL AvailableBandwidthSet;
    alignas(8) uint64_t AvailableBandwidth;
    BOOL RTTSet;
    uint32_t RTT;
};
struct QosFlowrateOutgoing_ {
    alignas(8) uint64_t Bandwidth;
    DWORD ShapingBehavior;
    DWORD Reason;
};
struct QosPacketPriority_ {
    ULONG ConformantDSCPValue;
    ULONG NonConformantDSCPValue;
    ULONG ConformantL2Value;
    ULONG NonConformantL2Value;
};
static_assert(sizeof(QosFlowFundamentals_) == 40, "QOS_FLOW_FUNDAMENTALS layout");
static_assert(sizeof(QosFlowrateOutgoing_) == 16, "QOS_FLOWRATE_OUTGOING layout");
static_assert(sizeof(QosPacketPriority_) == 16, "QOS_PACKET_PRIORITY layout");

struct tracked_addr {
    uint16_t family;
    uint8_t ip[16];
    bool operator==(const tracked_addr &o) const { return family == o.family && memcmp(ip, o.ip, 16) == 0; }
};
struct pending_notify {
    DWORD flow_id;
    void *ov;
    uint64_t issuer;
};
struct member { SOCKET s; uint64_t serial; int old; };
struct flow {
    DWORD id;
    int type;
    int dscp;
    uint64_t out_bandwidth;
    DWORD shaping;
    DWORD reason;
    std::vector<member> socks;
};
struct qos {
    HANDLE h;
    DWORD next_id;
    std::vector<flow> flows;
    std::vector<tracked_addr> tracked;
    std::vector<pending_notify> pending;
};
pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
tt_completing completing;
uint32_t pending_active;   /* atomic: pending or in-flight completing QOSNotifyFlow requests (fast path for tt_qwave_thread_gone) */
std::vector<qos *> handles;
uintptr_t handle_seq;   /* lock: handles are counted, never reused (review 117 L9: the heap pointer was the handle, so a
                         * closed one could name a later handle allocated at the same address) */

bool parse_sockaddr(const void *sa, tracked_addr &out, DWORD &err)
{
    if (!sa) { err = ERROR_INVALID_PARAMETER; return false; }
    uint16_t fam = 0;
    if (!tt_peek_copy(&fam, sa, sizeof fam)) { err = 998 /* ERROR_NOACCESS */; return false; }
    memset(&out, 0, sizeof out);
    if (fam == 2 /* AF_INET */) {
        struct sockaddr_in s4 = {};
        if (!tt_peek_copy(&s4, sa, 16)) { err = 998; return false; }
        out.family = 2;
        memcpy(out.ip, &s4.sin_addr, 4);
        return true;
    }
    if (fam == 23 /* AF_INET6 */) {
        struct sockaddr_in6 s6 = {};
        if (!tt_peek_copy(&s6, sa, 28)) { err = 998; return false; }
        out.family = 23;
        memcpy(out.ip, &s6.sin6_addr, 16);
        return true;
    }
    err = ERROR_INVALID_PARAMETER;
    return false;
}

bool is_loopback_addr(const tracked_addr &ta)
{
    if (ta.family == 2) return ta.ip[0] == 127;
    if (ta.family == 23) {
        static const uint8_t lo6[16] = { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1 };
        static const uint8_t v4map[12] = { 0,0,0,0,0,0,0,0,0,0,0xFF,0xFF };
        if (memcmp(ta.ip, lo6, 16) == 0) return true;
        if (memcmp(ta.ip, v4map, 12) == 0 && ta.ip[12] == 127) return true;
    }
    return false;
}

qos *find(HANDLE h)
{
    for (qos *q : handles) if (q->h == h) return q;
    return nullptr;
}
flow *find_flow(qos *q, DWORD id)
{
    for (flow &f : q->flows) if (f.id == id) return &f;
    return nullptr;
}
void restore(member &m)
{
    tt_sock_traffic_class(m.s, m.old, nullptr, m.serial, nullptr);
    uint64_t unlim = 0;
    tt_sock_qos_info(m.s, m.serial, &unlim, true, nullptr, nullptr);
}
/* the socket s names now (0: none) */
uint64_t serial_of(SOCKET s) { uint64_t n = 0; return s && !tt_sock_traffic_class(s, -1, nullptr, 0, &n) ? n : 0; }
bool is(const member &m, SOCKET s, uint64_t serial) { return m.s == s && m.serial == serial; }
/* members whose socket was closed since (its SOCKET value names another socket or none): out of their flows, which
 * otherwise never ended by socket (review 172 L8) */
void prune(qos *q)
{
    for (flow &f : q->flows) {
        size_t w = 0;
        for (size_t k = 0; k < f.socks.size(); k++)
            if (serial_of(f.socks[k].s) == f.socks[k].serial) f.socks[w++] = f.socks[k];
        f.socks.erase(f.socks.begin() + (ptrdiff_t)w, f.socks.end());
    }
}
/* every socket of f: DSCP dscp */
void mark(flow &f, int dscp) { for (member &m : f.socks) tt_sock_traffic_class(m.s, dscp << 2, nullptr, m.serial, nullptr); }
void apply_rate(flow &f, uint64_t bps)
{
    for (member &m : f.socks) tt_sock_qos_info(m.s, m.serial, &bps, true, nullptr, nullptr);
}
}

typedef struct { USHORT MajorVersion, MinorVersion; } QOS_VERSION;

static WINAPI BOOL tt_QOSCloseHandle(HANDLE h);
static WINAPI BOOL tt_QOSCreateHandle(QOS_VERSION *v, HANDLE *out)
{
    QOS_VERSION ver;
    if (!v || !out || !tt_peek_copy(&ver, v, sizeof ver) || !tt_mem_writable(out, sizeof *out)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (ver.MajorVersion != 1 || ver.MinorVersion != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    qos *q = new (std::nothrow) qos{ nullptr, 1, {}, {}, {} };
    if (!q) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    HANDLE h;
    {
        tt::SysvScopedLock g(lock);
        if (!tt::try_vec_grow(handles, handles.size() + 1)) {
            delete q;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        h = q->h = (HANDLE)(++handle_seq << 2);
        handles.push_back(q);
    }
    if (!tt_poke_copy(out, &h, sizeof h)) {
        tt_QOSCloseHandle(h);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_QOSCloseHandle(HANDLE h)
{
    qos *q;
    std::vector<pending_notify> pend;
    {
        tt::SysvScopedLock g(lock);
        q = find(h);
        if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        handles.erase(std::find(handles.begin(), handles.end(), q));
        pend.swap(q->pending);
        if (!pend.empty()) completing.begin();
        else completing.wait(&cv, &lock);
    }
    if (!pend.empty()) {
        for (pending_notify &pn : pend)
            tt_overlapped_complete(nullptr, pn.ov, 0xC0000120u /* STATUS_CANCELLED */, 0, false);
        tt::SysvScopedLock g(lock);
        __atomic_sub_fetch(&pending_active, (uint32_t)pend.size(), __ATOMIC_SEQ_CST);
        completing.end(&cv);
        completing.wait(&cv, &lock);
    }
    for (flow &f : q->flows) for (member &m : f.socks) restore(m);
    delete q;
    return TRUE;
}

static WINAPI BOOL tt_QOSAddSocketToFlow(HANDLE h, SOCKET s, void *dest, int type, DWORD flags, DWORD *flow_id)
{
    (void)dest;   /* the destination selects the flow's path for bandwidth estimation, which is not done */
    DWORD in_id = 0;
    bool flow_ok = flow_id && tt_peek_copy(&in_id, flow_id, sizeof in_id) && tt_mem_writable(flow_id, sizeof *flow_id);
    DWORD out_id = 0;
    uint64_t serial = 0;
    {
        tt::SysvScopedLock g(lock);
        qos *q = find(h);
        if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (!flow_id || type < 0 || type >= TYPES || (flags & ~(DWORD)NON_ADAPTIVE)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!flow_ok) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        flow *f = nullptr;
        if (in_id) {
            f = find_flow(q, in_id);
            if (!f) { tt_set_last_error(ERROR_NOT_FOUND); return FALSE; }
            if (f->type != type) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* a flow has one traffic type */
        }
        prune(q);
        int old = 0;
        if (int e = tt_sock_traffic_class(s, -1, &old, 0, &serial)) { tt_set_last_error((DWORD)e); return FALSE; }
        for (flow &o : q->flows) for (member &m : o.socks) if (is(m, s, serial)) { tt_set_last_error(ERROR_ALREADY_EXISTS); return FALSE; }
        std::vector<member> new_socks;
        if (!f) {
            if (!tt::try_vec_grow(q->flows, q->flows.size() + 1) || !tt::try_vec_grow(new_socks, 1)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
        } else {
            if (!tt::try_vec_grow(f->socks, f->socks.size() + 1)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
        }
        if (int e = tt_sock_traffic_class(s, dscp_of[type] << 2, nullptr, serial, nullptr)) { tt_set_last_error((DWORD)e); return FALSE; }
        if (!f) {
            q->flows.push_back(flow{ q->next_id++, type, dscp_of[type], 0, 0, 0, std::move(new_socks) });
            f = &q->flows.back();
        }
        f->socks.push_back(member{ s, serial, old });
        if (f->out_bandwidth) tt_sock_qos_info(s, serial, &f->out_bandwidth, true, nullptr, nullptr);
        out_id = f->id;
    }
    if (!tt_poke(flow_id, out_id)) {
        tt::SysvScopedLock g(lock);
        if (qos *q = find(h)) {
            for (size_t i = 0; i < q->flows.size(); i++) {
                flow &fl = q->flows[i];
                if (fl.id != out_id) continue;
                for (size_t k = 0; k < fl.socks.size(); k++) {
                    if (!is(fl.socks[k], s, serial)) continue;
                    restore(fl.socks[k]);
                    fl.socks[k] = fl.socks.back();
                    fl.socks.pop_back();
                    if (fl.socks.empty()) {
                        if (i + 1 < q->flows.size()) q->flows[i] = std::move(q->flows.back());
                        q->flows.pop_back();
                    }
                    break;
                }
                break;
            }
        }
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_QOSRemoveSocketFromFlow(HANDLE h, SOCKET s, DWORD flow_id, DWORD flags)
{
    std::vector<void *> cancel_ovs;
    bool removed = false;
    {
        tt::SysvScopedLock g(lock);
        qos *q = find(h);
        if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (flags || (!s && !flow_id)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        uint64_t serial = serial_of(s);
        prune(q);
        auto count_pending = [&](DWORD fid) -> size_t {
            size_t n = 0;
            for (const pending_notify &pn : q->pending) if (pn.flow_id == fid) n++;
            return n;
        };
        auto detach_pending = [&](DWORD fid) {
            size_t w = 0;
            for (size_t j = 0; j < q->pending.size(); j++) {
                if (q->pending[j].flow_id == fid) cancel_ovs.push_back(q->pending[j].ov);
                else {
                    if (w != j) q->pending[w] = q->pending[j];
                    w++;
                }
            }
            q->pending.erase(q->pending.begin() + (ptrdiff_t)w, q->pending.end());
        };
        for (size_t i = 0; i < q->flows.size(); i++) {
            flow &f = q->flows[i];
            if (flow_id && f.id != flow_id) continue;
            if (!s) {   /* the whole flow */
                DWORD fid = f.id;
                size_t pn = count_pending(fid);
                if (pn && !tt::try_vec_grow(cancel_ovs, pn)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                for (member &m : f.socks) restore(m);
                if (i + 1 < q->flows.size()) q->flows[i] = std::move(q->flows.back());
                q->flows.pop_back();
                detach_pending(fid);
                removed = true;
                break;
            }
            for (size_t k = 0; k < f.socks.size(); k++) {
                if (!is(f.socks[k], s, serial)) continue;
                if (f.socks.size() == 1) {
                    size_t pn = count_pending(f.id);
                    if (pn && !tt::try_vec_grow(cancel_ovs, pn)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                }
                restore(f.socks[k]);
                f.socks[k] = f.socks.back();
                f.socks.pop_back();
                if (f.socks.empty()) {
                    DWORD fid = f.id;
                    if (i + 1 < q->flows.size()) q->flows[i] = std::move(q->flows.back());
                    q->flows.pop_back();   /* a flow ends with its last socket */
                    detach_pending(fid);
                }
                removed = true;
                break;
            }
            if (removed) break;
        }
        if (removed && !cancel_ovs.empty()) completing.begin();
        else completing.wait(&cv, &lock);
    }
    if (!removed) { tt_set_last_error(ERROR_NOT_FOUND); return FALSE; }
    if (!cancel_ovs.empty()) {
        for (void *ov : cancel_ovs)
            tt_overlapped_complete(nullptr, ov, 0xC0000120u /* STATUS_CANCELLED */, 0, false);
        tt::SysvScopedLock g(lock);
        __atomic_sub_fetch(&pending_active, (uint32_t)cancel_ovs.size(), __ATOMIC_SEQ_CST);
        completing.end(&cv);
        completing.wait(&cv, &lock);
    }
    return TRUE;
}

enum { SET_TRAFFIC_TYPE = 0, SET_OUTGOING_RATE = 1, SET_OUTGOING_DSCP = 2 };
static WINAPI BOOL tt_QOSSetFlow(HANDLE h, DWORD flow_id, int op, ULONG size, void *buf, DWORD flags, void *ov)
{
    if (ov && !tt_mem_writable(ov, sizeof(ULONG_PTR) * 2 + 8 + sizeof(HANDLE))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    DWORD v = 0;
    QosFlowrateOutgoing_ rate = {};
    bool buf_ok = false;
    if (op == SET_OUTGOING_RATE) {
        buf_ok = buf && size == sizeof(rate) && tt_mem_readable(buf, sizeof(rate));
        if (buf_ok) memcpy(&rate, buf, sizeof rate);
    } else {
        buf_ok = buf && size == sizeof(DWORD) && tt_mem_readable(buf, sizeof(DWORD));
        if (buf_ok) memcpy(&v, buf, sizeof v);
    }
    {
        tt::SysvScopedLock g(lock);
        qos *q = find(h);
        if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        flow *f = find_flow(q, flow_id);
        if (!f) { tt_set_last_error(ERROR_NOT_FOUND); return FALSE; }
        if (flags || !buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (op == SET_OUTGOING_RATE) {
            if (size != sizeof(rate)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (!buf_ok) { tt_set_last_error(998); return FALSE; }
            if (rate.ShapingBehavior > 2 || rate.Reason > 4) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            f->out_bandwidth = rate.Bandwidth;
            f->shaping = rate.ShapingBehavior;
            f->reason = rate.Reason;
            apply_rate(*f, rate.Bandwidth);
        } else if (op == SET_TRAFFIC_TYPE || op == SET_OUTGOING_DSCP) {
            if (size != sizeof(DWORD)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (!buf_ok) { tt_set_last_error(998); return FALSE; }
            if (op == SET_TRAFFIC_TYPE) {
                if (v >= TYPES) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
                f->type = (int)v; f->dscp = dscp_of[v]; mark(*f, f->dscp);
            } else {
                if (v > 63) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
                f->dscp = (int)v; mark(*f, f->dscp);
            }
        } else {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (ov) {
        tt_overlapped_start(ov);
        tt_overlapped_complete(nullptr, ov, 0, 0, false);
    }
    return TRUE;
}
/* the handle's flow ids (QOS_FLOWID each); *size: the bytes needed */
static WINAPI BOOL tt_QOSEnumerateFlows(HANDLE h, ULONG *size, void *buf)
{
    ULONG cap = 0;
    bool sz_ok = size && tt_peek_copy(&cap, size, sizeof cap) && tt_mem_writable(size, sizeof *size);
    std::vector<DWORD> ids;
    {
        tt::SysvScopedLock g(lock);
        qos *q = find(h);
        if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (!size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!sz_ok) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        if (!tt::try_vec_grow(ids, q->flows.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        for (const flow &fl : q->flows) ids.push_back(fl.id);
    }
    ULONG need = (ULONG)(ids.size() * sizeof(DWORD));
    if (cap < need || (need && !buf)) {
        (void)tt_poke(size, need);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (need && !tt_poke_copy(buf, ids.data(), need)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!tt_poke(size, need)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
enum { QRY_FUNDAMENTALS = 0, QRY_PACKET_PRIORITY = 1, QRY_OUTGOING_RATE = 2 };
static WINAPI BOOL tt_QOSQueryFlow(HANDLE h, DWORD flow_id, int op, ULONG *size, void *buf, DWORD flags, void *ov)
{
    if (ov && !tt_mem_writable(ov, sizeof(ULONG_PTR) * 2 + 8 + sizeof(HANDLE))) {
        tt_set_last_error(998); return FALSE;
    }
    bool sz_ok = size && tt_mem_writable(size, sizeof *size);
    ULONG cap = 0;
    if (sz_ok) tt_read_once(cap, size);

    ULONG need = 0;
    if (op == QRY_FUNDAMENTALS) need = sizeof(QosFlowFundamentals_);
    else if (op == QRY_PACKET_PRIORITY) need = sizeof(QosPacketPriority_);
    else if (op == QRY_OUTGOING_RATE) need = sizeof(QosFlowrateOutgoing_);

    int dscp = 0;
    uint64_t out_bw = 0;
    DWORD shaping = 0, reason = 0;
    SOCKET probe_sock = 0;
    uint64_t probe_serial = 0;
    {
        tt::SysvScopedLock g(lock);
        qos *q = find(h);
        if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        flow *f = find_flow(q, flow_id);
        if (!f) { tt_set_last_error(ERROR_NOT_FOUND); return FALSE; }
        if (!size || (flags & ~1u /* QOS_QUERYFLOW_FRESH */) || !need) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        if (!sz_ok) { tt_set_last_error(998); return FALSE; }
        dscp = f->dscp;
        out_bw = f->out_bandwidth;
        shaping = f->shaping;
        reason = f->reason;
        if (!f->socks.empty()) {
            probe_sock = f->socks[0].s;
            probe_serial = f->socks[0].serial;
        }
    }
    if (!buf || cap < need) {
        *size = need;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(buf, need)) { tt_set_last_error(998); return FALSE; }

    if (op == QRY_FUNDAMENTALS) {
        QosFlowFundamentals_ ff = {};
        uint32_t rtt_us = 0;
        uint64_t tcp_bps = 0;
        if (probe_sock) tt_sock_qos_info(probe_sock, probe_serial, nullptr, false, &rtt_us, &tcp_bps);
        uint64_t bw = tcp_bps ? tcp_bps : (out_bw ? out_bw : 1000000000ull);
        ff.BottleneckBandwidthSet = TRUE;
        ff.BottleneckBandwidth = bw;
        ff.AvailableBandwidthSet = TRUE;
        ff.AvailableBandwidth = out_bw && out_bw < bw ? out_bw : bw;
        if (rtt_us > 0) { ff.RTTSet = TRUE; ff.RTT = rtt_us; }
        if (!tt_poke_copy(buf, &ff, sizeof ff)) { tt_set_last_error(998); return FALSE; }
    } else if (op == QRY_PACKET_PRIORITY) {
        QosPacketPriority_ pp = {};
        pp.ConformantDSCPValue = (ULONG)dscp;
        pp.NonConformantDSCPValue = (ULONG)dscp;
        if (!tt_poke_copy(buf, &pp, sizeof pp)) { tt_set_last_error(998); return FALSE; }
    } else {
        QosFlowrateOutgoing_ r = { out_bw, shaping, reason };
        if (!tt_poke_copy(buf, &r, sizeof r)) { tt_set_last_error(998); return FALSE; }
    }
    *size = need;
    if (ov) {
        tt_overlapped_start(ov);
        tt_overlapped_complete(nullptr, ov, 0, need, false);
    }
    return TRUE;
}

enum { NTF_CONGESTED = 0, NTF_UNCONGESTED = 1, NTF_AVAILABLE = 2 };
static WINAPI BOOL tt_QOSNotifyFlow(HANDLE h, DWORD flow_id, int op, ULONG *size, void *buf, DWORD flags, void *ov)
{
    if (ov && !tt_mem_writable(ov, sizeof(ULONG_PTR) * 2 + 8 + sizeof(HANDLE))) {
        tt_set_last_error(998); return FALSE;
    }
    bool sz_ok = size && tt_mem_writable(size, sizeof *size);
    ULONG cap = 0;
    if (sz_ok) tt_read_once(cap, size);
    bool insuff = false;
    {
        tt::SysvScopedLock g(lock);
        qos *q = find(h);
        if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (!find_flow(q, flow_id)) { tt_set_last_error(ERROR_NOT_FOUND); return FALSE; }
        if (flags || op < NTF_CONGESTED || op > NTF_AVAILABLE || !ov) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        if (op == NTF_AVAILABLE) {
            if (!size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (!sz_ok) { tt_set_last_error(998); return FALSE; }
            if (cap < sizeof(uint64_t) || !buf) {
                insuff = true;
            } else if (!tt_mem_readable(buf, sizeof(uint64_t))) {
                tt_set_last_error(998); return FALSE;
            }
        }
        if (!insuff && op == NTF_CONGESTED) {
            if (!tt::try_vec_grow(q->pending, q->pending.size() + 1)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            tt_overlapped_start(ov);
            tt_ov_store(ov, 0x103u /* STATUS_PENDING */, 0);
            q->pending.push_back(pending_notify{ flow_id, ov, tt_issuer() });
            __atomic_add_fetch(&pending_active, 1u, __ATOMIC_SEQ_CST);
            tt_set_last_error(ERROR_IO_PENDING);
            return FALSE;
        }
    }
    if (insuff) {
        (void)tt_poke(size, (ULONG)sizeof(uint64_t));
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    ULONG bytes = (op == NTF_AVAILABLE) ? (ULONG)sizeof(uint64_t) : 0u;
    if (size && sz_ok && op == NTF_AVAILABLE) (void)tt_poke(size, bytes);
    tt_overlapped_start(ov);
    tt_overlapped_complete(nullptr, ov, 0, bytes, false);
    return TRUE;
}

static WINAPI BOOL tt_QOSStartTrackingClient(HANDLE h, void *dest, DWORD flags)
{
    tracked_addr ta = {};
    DWORD perr = 0;
    bool ok_addr = parse_sockaddr(dest, ta, perr);
    tt::SysvScopedLock g(lock);
    qos *q = find(h);
    if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (flags) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!ok_addr) { tt_set_last_error(perr); return FALSE; }
    if (is_loopback_addr(ta)) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    if (std::find(q->tracked.begin(), q->tracked.end(), ta) == q->tracked.end()) {
        if (!tt::try_vec_grow(q->tracked, q->tracked.size() + 1)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        q->tracked.push_back(ta);
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_QOSStopTrackingClient(HANDLE h, void *dest, DWORD flags)
{
    tracked_addr ta = {};
    DWORD perr = 0;
    bool ok_addr = parse_sockaddr(dest, ta, perr);
    tt::SysvScopedLock g(lock);
    qos *q = find(h);
    if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (flags) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!ok_addr) { tt_set_last_error(perr); return FALSE; }
    if (is_loopback_addr(ta)) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    auto it = std::find(q->tracked.begin(), q->tracked.end(), ta);
    if (it == q->tracked.end()) { tt_set_last_error(ERROR_NOT_FOUND); return FALSE; }
    q->tracked.erase(it);
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_QOSCancel(HANDLE h, void *ov)
{
    bool found = false;
    {
        tt::SysvScopedLock g(lock);
        qos *q = find(h);
        if (!q) {
            if (ov) completing.wait(&cv, &lock);
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        if (!ov) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        for (size_t i = 0; i < q->pending.size(); i++) {
            if (q->pending[i].ov == ov) {
                q->pending.erase(q->pending.begin() + (long)i);
                found = true;
                break;
            }
        }
        if (found) completing.begin();
        else completing.wait(&cv, &lock);
    }
    if (!found) { tt_set_last_error(ERROR_NOT_FOUND); return FALSE; }
    tt_overlapped_complete(nullptr, ov, 0xC0000120u /* STATUS_CANCELLED */, 0, false);
    {
        tt::SysvScopedLock g(lock);
        __atomic_sub_fetch(&pending_active, 1u, __ATOMIC_SEQ_CST);
        completing.end(&cv);
        completing.wait(&cv, &lock);
    }
    return TRUE;
}

/* H32-CIO-04: cancel and drain pending QOSNotifyFlow OVERLAPPED requests issued by a dying thread
 * before its stack/OVERLAPPED can be freed (called from iocp.cpp tt_io_thread_exit). */
void tt_qwave_thread_gone(uint64_t serial)
{
    if (!serial || !__atomic_load_n(&pending_active, __ATOMIC_SEQ_CST)) return;
    for (;;) {
        void *batch[64];
        size_t count = 0;
        bool more = false;
        {
            tt::SysvScopedLock g(lock);
            for (qos *q : handles) {
                size_t w = 0;
                for (size_t i = 0; i < q->pending.size(); i++) {
                    if (q->pending[i].issuer == serial) {
                        if (count < 64) {
                            batch[count++] = q->pending[i].ov;
                        } else {
                            more = true;
                            if (w != i) q->pending[w] = q->pending[i];
                            w++;
                        }
                    } else {
                        if (w != i) q->pending[w] = q->pending[i];
                        w++;
                    }
                }
                q->pending.erase(q->pending.begin() + (ptrdiff_t)w, q->pending.end());
            }
            if (count) completing.begin();
            else completing.wait(&cv, &lock);
        }
        if (!count) break;
        for (size_t i = 0; i < count; i++)
            tt_overlapped_complete(nullptr, batch[i], 0xC0000120u /* STATUS_CANCELLED */, 0, false);
        {
            tt::SysvScopedLock g(lock);
            __atomic_sub_fetch(&pending_active, (uint32_t)count, __ATOMIC_SEQ_CST);
            completing.end(&cv);
            completing.wait(&cv, &lock);
        }
        if (!more) break;
    }
}

static WINAPI DWORD tt_QDLHPathDiagnostics(HANDLE h, void *path_info, DWORD flags, void *diag_out, void *overlapped)
{
    (void)flags; (void)overlapped;
    if (path_info && !tt_mem_readable(path_info, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return ERROR_INVALID_PARAMETER;
    }
    if (diag_out && !tt_mem_writable(diag_out, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return ERROR_INVALID_PARAMETER;
    }
    tt::ScopedLock g(lock);
    DWORD err = (!h || !find(h)) ? ERROR_INVALID_HANDLE : ERROR_NOT_SUPPORTED;
    tt_set_last_error(err);
    return err;
}

static WINAPI DWORD tt_QDLHStartDiagnosingPath(HANDLE h, void *target, void *ctx)
{
    if (target && !tt_mem_readable(target, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return ERROR_INVALID_PARAMETER;
    }
    if (ctx && !tt_mem_writable(ctx, sizeof(void *))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return ERROR_INVALID_PARAMETER;
    }
    tt::ScopedLock g(lock);
    DWORD err = (!h || !find(h)) ? ERROR_INVALID_HANDLE : ERROR_NOT_SUPPORTED;
    tt_set_last_error(err);
    return err;
}

static WINAPI void tt_qwave_ServiceMain(DWORD argc, WCHAR **argv)
{
    static const char16_t def_name[] = u"QWAVE";
    tt_svchost_service_main(def_name, argc, argv);
}

TT_EXPORTS("qwave", qwave,
    TT_X(QOSCreateHandle), TT_X(QOSCloseHandle), TT_X(QOSAddSocketToFlow), TT_X(QOSRemoveSocketFromFlow),
    TT_X(QOSSetFlow), TT_X(QOSQueryFlow), TT_X(QOSNotifyFlow), TT_X(QOSCancel), TT_X(QOSEnumerateFlows),
    TT_X(QOSStartTrackingClient), TT_X(QOSStopTrackingClient),
    TT_X(QDLHPathDiagnostics), TT_X(QDLHStartDiagnosingPath),
    { "ServiceMain", (void *)tt_qwave_ServiceMain })
