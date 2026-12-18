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
#include <algorithm>
#include <mutex>
#include <vector>
#include <new>

typedef ULONG_PTR SOCKET;
int tt_sock_traffic_class(SOCKET s, int tclass, int *old, uint64_t want, uint64_t *serial);   /* ws2_32.cpp */

#ifndef ERROR_NOT_FOUND
#define ERROR_NOT_FOUND 1168
#endif

namespace {
enum { TYPES = 6, NON_ADAPTIVE = 2 };
const int dscp_of[TYPES] = { 0, 8, 40, 40, 56, 56 };
struct member { SOCKET s; uint64_t serial; int old; };
struct flow { DWORD id; int type; std::vector<member> socks; };
struct qos { HANDLE h; DWORD next_id; std::vector<flow> flows; };
pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<qos *> handles;
uintptr_t handle_seq;   /* lock: handles are counted, never reused (review 117 L9: the heap pointer was the handle, so a
                         * closed one could name a later handle allocated at the same address) */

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
void restore(member &m) { tt_sock_traffic_class(m.s, m.old, nullptr, m.serial, nullptr); }   /* (closed: nothing) */
/* the socket s names now (0: none) */
uint64_t serial_of(SOCKET s) { uint64_t n = 0; return s && !tt_sock_traffic_class(s, -1, nullptr, 0, &n) ? n : 0; }
bool is(const member &m, SOCKET s, uint64_t serial) { return m.s == s && m.serial == serial; }
/* members whose socket was closed since (its SOCKET value names another socket or none): out of their flows, which
 * otherwise never ended by socket (review 172 L8) */
void prune(qos *q)
{
    for (flow &f : q->flows)
        for (size_t k = f.socks.size(); k-- > 0;) if (serial_of(f.socks[k].s) != f.socks[k].serial) f.socks.erase(f.socks.begin() + (long)k);
}
/* every socket of f: DSCP dscp */
void mark(flow &f, int dscp) { for (member &m : f.socks) tt_sock_traffic_class(m.s, dscp << 2, nullptr, m.serial, nullptr); }
}

typedef struct { USHORT MajorVersion, MinorVersion; } QOS_VERSION;

static WINAPI BOOL tt_QOSCreateHandle(QOS_VERSION *v, HANDLE *out)
{
    if (!v || !out || v->MajorVersion != 1 || v->MinorVersion != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    qos *q = new (std::nothrow) qos{ nullptr, 1, {} };
    if (!q) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    { tt::ScopedLock g(lock); q->h = (HANDLE)(++handle_seq << 2); handles.push_back(q); }
    *out = q->h;
    return TRUE;
}

static WINAPI BOOL tt_QOSCloseHandle(HANDLE h)
{
    qos *q;
    {
        tt::ScopedLock g(lock);
        q = find(h);
        if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        handles.erase(std::find(handles.begin(), handles.end(), q));
    }
    for (flow &f : q->flows) for (member &m : f.socks) restore(m);
    delete q;
    return TRUE;
}

static WINAPI BOOL tt_QOSAddSocketToFlow(HANDLE h, SOCKET s, void *dest, int type, DWORD flags, DWORD *flow_id)
{
    (void)dest;   /* the destination selects the flow's path for bandwidth estimation, which is not done */
    if (!flow_id || type < 0 || type >= TYPES || (flags & ~(DWORD)NON_ADAPTIVE)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(flow_id, sizeof *flow_id)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    DWORD in_id = *flow_id;
    DWORD out_id = 0;
    {
        tt::ScopedLock g(lock);
        qos *q = find(h);
        if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        flow *f = nullptr;
        if (in_id) {
            f = find_flow(q, in_id);
            if (!f) { tt_set_last_error(ERROR_NOT_FOUND); return FALSE; }
            if (f->type != type) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* a flow has one traffic type */
        }
        prune(q);
        int old = 0;
        uint64_t serial = 0;
        if (int e = tt_sock_traffic_class(s, -1, &old, 0, &serial)) { tt_set_last_error((DWORD)e); return FALSE; }
        for (flow &o : q->flows) for (member &m : o.socks) if (is(m, s, serial)) { tt_set_last_error(ERROR_ALREADY_EXISTS); return FALSE; }
        if (int e = tt_sock_traffic_class(s, dscp_of[type] << 2, nullptr, serial, nullptr)) { tt_set_last_error((DWORD)e); return FALSE; }
        if (!f) { q->flows.push_back(flow{ q->next_id++, type, {} }); f = &q->flows.back(); }
        f->socks.push_back(member{ s, serial, old });
        out_id = f->id;
    }
    *flow_id = out_id;
    return TRUE;
}

static WINAPI BOOL tt_QOSRemoveSocketFromFlow(HANDLE h, SOCKET s, DWORD flow_id, DWORD flags)
{
    tt::ScopedLock g(lock);
    qos *q = find(h);
    if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (flags || (!s && !flow_id)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    uint64_t serial = serial_of(s);
    prune(q);
    for (size_t i = 0; i < q->flows.size(); i++) {
        flow &f = q->flows[i];
        if (flow_id && f.id != flow_id) continue;
        if (!s) {   /* the whole flow */
            for (member &m : f.socks) restore(m);
            q->flows.erase(q->flows.begin() + (long)i);
            return TRUE;
        }
        for (size_t k = 0; k < f.socks.size(); k++) {
            if (!is(f.socks[k], s, serial)) continue;
            restore(f.socks[k]);
            f.socks.erase(f.socks.begin() + (long)k);
            if (f.socks.empty()) q->flows.erase(q->flows.begin() + (long)i);   /* a flow ends with its last socket */
            return TRUE;
        }
    }
    tt_set_last_error(ERROR_NOT_FOUND);
    return FALSE;
}

enum { SET_TRAFFIC_TYPE = 0, SET_OUTGOING_RATE = 1, SET_OUTGOING_DSCP = 2 };
/* the traffic type (its DSCP value) or a DSCP value (0-63) for every socket of the flow; rates: not supported.
 * (Windows wants administrator rights for QOS_SET_OUTGOING_DSCP_VALUE; allowed here on purpose: Linux lets any user
 * set IP_TOS) */
static WINAPI BOOL tt_QOSSetFlow(HANDLE h, DWORD flow_id, int op, ULONG size, void *buf, DWORD flags, void *ov)
{
    (void)ov;
    DWORD v = 0;
    bool have_val = !flags && buf && (op == SET_TRAFFIC_TYPE || op == SET_OUTGOING_DSCP) && size == sizeof(DWORD);
    if (have_val) {
        if (!tt_mem_readable(buf, sizeof(DWORD))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        v = *(const DWORD *)buf;
    }
    tt::ScopedLock g(lock);
    qos *q = find(h);
    if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    flow *f = find_flow(q, flow_id);
    if (!f) { tt_set_last_error(ERROR_NOT_FOUND); return FALSE; }
    if (flags || !buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (op == SET_OUTGOING_RATE) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    if ((op != SET_TRAFFIC_TYPE && op != SET_OUTGOING_DSCP) || size != sizeof(DWORD)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (op == SET_TRAFFIC_TYPE) {
        if (v >= TYPES) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        f->type = (int)v; mark(*f, dscp_of[v]);
    } else {
        if (v > 63) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        mark(*f, (int)v);
    }
    return TRUE;
}
/* the handle's flow ids (QOS_FLOWID each); *size: the bytes needed */
static WINAPI BOOL tt_QOSEnumerateFlows(HANDLE h, ULONG *size, void *buf)
{
    if (!size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(size, sizeof *size)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    ULONG cap = *size;
    std::vector<DWORD> ids;
    {
        tt::ScopedLock g(lock);
        qos *q = find(h);
        if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        ids.reserve(q->flows.size());
        for (const flow &fl : q->flows) ids.push_back(fl.id);
    }
    ULONG need = (ULONG)(ids.size() * sizeof(DWORD));
    if (cap < need || (need && !buf)) { *size = need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (need && !tt_mem_writable(buf, need)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    *size = need;
    if (need) memcpy(buf, ids.data(), need);
    return TRUE;
}
static BOOL not_supported(HANDLE h)
{
    tt::ScopedLock g(lock);
    tt_set_last_error(find(h) ? ERROR_NOT_SUPPORTED : ERROR_INVALID_HANDLE);
    return FALSE;
}
static WINAPI BOOL tt_QOSQueryFlow(HANDLE h, DWORD, int, ULONG *, void *, DWORD, void *) { return not_supported(h); }
static WINAPI BOOL tt_QOSNotifyFlow(HANDLE h, DWORD, int, ULONG *, void *, DWORD, void *) { return not_supported(h); }
static WINAPI BOOL tt_QOSStartTrackingClient(HANDLE h, void *, DWORD) { return not_supported(h); }
static WINAPI BOOL tt_QOSStopTrackingClient(HANDLE h, void *, DWORD) { return not_supported(h); }
/* nothing is ever pending */
static WINAPI BOOL tt_QOSCancel(HANDLE h, void *ov)
{
    tt::ScopedLock g(lock);
    tt_set_last_error(!find(h) ? ERROR_INVALID_HANDLE : !ov ? ERROR_INVALID_PARAMETER : ERROR_NOT_FOUND);
    return FALSE;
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

static WINAPI DWORD qwave_svc_ctrl(DWORD ctrl, DWORD, void *, void *)
{
    return (ctrl == 1 /* SERVICE_CONTROL_STOP */ || ctrl == 4 /* SERVICE_CONTROL_INTERROGATE */ ||
            ctrl == 5 /* SERVICE_CONTROL_SHUTDOWN */) ? 0 : 120 /* ERROR_CALL_NOT_IMPLEMENTED */;
}

static WINAPI void tt_qwave_ServiceMain(DWORD argc, WCHAR **argv)
{
    static const char16_t def_name[] = u"QWAVE";
    const WCHAR *svc_name = (const WCHAR *)def_name;
    if (argc > 0) {
        if (!argv || !tt_mem_readable(argv, sizeof(WCHAR *))) return;
        const WCHAR *a0 = argv[0];
        size_t n = 0;
        if (!a0 || !tt_safe_cwcsnlen(a0, 256, &n) || n == 0) return;
        svc_name = a0;
    }
    using reg_ctrl_t = void *(WINAPI *)(const WCHAR *, DWORD (WINAPI *)(DWORD, DWORD, void *, void *), void *);
    using set_stat_t = BOOL (WINAPI *)(void *, const DWORD *);
    auto reg_ctrl = (reg_ctrl_t)tt_builtin_lookup("advapi32", "RegisterServiceCtrlHandlerExW");
    auto set_stat = (set_stat_t)tt_builtin_lookup("advapi32", "SetServiceStatus");
    if (!reg_ctrl || !set_stat) return;
    void *h = reg_ctrl(svc_name, qwave_svc_ctrl, nullptr);
    if (!h) return;
    DWORD st[7] = { 0x20 /* SERVICE_WIN32_SHARE_PROCESS */, 2 /* SERVICE_START_PENDING */, 0, 0, 0, 1, 1000 };
    set_stat(h, st);
    st[1] = 4 /* SERVICE_RUNNING */; st[2] = 1 /* SERVICE_ACCEPT_STOP */; st[5] = 0; st[6] = 0;
    set_stat(h, st);
    st[1] = 1 /* SERVICE_STOPPED */; st[2] = 0;
    set_stat(h, st);
}

TT_EXPORTS("qwave", qwave,
    TT_X(QOSCreateHandle), TT_X(QOSCloseHandle), TT_X(QOSAddSocketToFlow), TT_X(QOSRemoveSocketFromFlow),
    TT_X(QOSSetFlow), TT_X(QOSQueryFlow), TT_X(QOSNotifyFlow), TT_X(QOSCancel), TT_X(QOSEnumerateFlows),
    TT_X(QOSStartTrackingClient), TT_X(QOSStopTrackingClient),
    TT_X(QDLHPathDiagnostics), TT_X(QDLHStartDiagnosingPath),
    { "ServiceMain", (void *)tt_qwave_ServiceMain })
