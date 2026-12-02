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
 * handle, flow ids count from 1. Bandwidth estimation and the 802.1p tag (QOSSetFlow, QOSQueryFlow,
 * QOSNotifyFlow, tracking) are not implemented.
 * Programs: Discord's Partner SDK (Polygon) imports the four functions below; without the DLL it fails to load.
 */
#include "titania.h"
#include <algorithm>
#include <mutex>
#include <vector>

typedef ULONG_PTR SOCKET;
int tt_sock_traffic_class(SOCKET s, int tclass, int *old);   /* ws2_32.cpp */

#ifndef ERROR_NOT_FOUND
#define ERROR_NOT_FOUND 1168
#endif

namespace {
enum { TYPES = 6, NON_ADAPTIVE = 2 };
const int dscp_of[TYPES] = { 0, 8, 40, 40, 56, 56 };
struct member { SOCKET s; int old; };
struct flow { DWORD id; int type; std::vector<member> socks; };
struct qos { HANDLE h; DWORD next_id; std::vector<flow> flows; };
std::mutex lock;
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
void restore(member &m) { tt_sock_traffic_class(m.s, m.old, nullptr); }
}

typedef struct { USHORT MajorVersion, MinorVersion; } QOS_VERSION;

static WINAPI BOOL tt_QOSCreateHandle(QOS_VERSION *v, HANDLE *out)
{
    if (!v || !out || v->MajorVersion != 1 || v->MinorVersion != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    qos *q = new qos{ nullptr, 1, {} };
    { std::lock_guard<std::mutex> g(lock); q->h = (HANDLE)(++handle_seq << 2); handles.push_back(q); }
    *out = q->h;
    return TRUE;
}

static WINAPI BOOL tt_QOSCloseHandle(HANDLE h)
{
    qos *q;
    {
        std::lock_guard<std::mutex> g(lock);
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
    std::lock_guard<std::mutex> g(lock);
    qos *q = find(h);
    if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!flow_id || type < 0 || type >= TYPES || (flags & ~(DWORD)NON_ADAPTIVE)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    flow *f = nullptr;
    if (*flow_id) {
        f = find_flow(q, *flow_id);
        if (!f) { tt_set_last_error(ERROR_NOT_FOUND); return FALSE; }
        if (f->type != type) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* a flow has one traffic type */
    }
    for (flow &o : q->flows) for (member &m : o.socks) if (m.s == s) { tt_set_last_error(ERROR_ALREADY_EXISTS); return FALSE; }
    int old = 0;
    if (int e = tt_sock_traffic_class(s, dscp_of[type] << 2, &old)) { tt_set_last_error((DWORD)e); return FALSE; }
    if (!f) { q->flows.push_back(flow{ q->next_id++, type, {} }); f = &q->flows.back(); }
    f->socks.push_back(member{ s, old });
    *flow_id = f->id;
    return TRUE;
}

static WINAPI BOOL tt_QOSRemoveSocketFromFlow(HANDLE h, SOCKET s, DWORD flow_id, DWORD flags)
{
    std::lock_guard<std::mutex> g(lock);
    qos *q = find(h);
    if (!q) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (flags || (!s && !flow_id)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    for (size_t i = 0; i < q->flows.size(); i++) {
        flow &f = q->flows[i];
        if (flow_id && f.id != flow_id) continue;
        if (!s) {   /* the whole flow */
            for (member &m : f.socks) restore(m);
            q->flows.erase(q->flows.begin() + (long)i);
            return TRUE;
        }
        for (size_t k = 0; k < f.socks.size(); k++) {
            if (f.socks[k].s != s) continue;
            restore(f.socks[k]);
            f.socks.erase(f.socks.begin() + (long)k);
            if (f.socks.empty()) q->flows.erase(q->flows.begin() + (long)i);   /* a flow ends with its last socket */
            return TRUE;
        }
    }
    tt_set_last_error(ERROR_NOT_FOUND);
    return FALSE;
}

TT_EXPORTS("qwave", qwave,
    TT_X(QOSCreateHandle), TT_X(QOSCloseHandle), TT_X(QOSAddSocketToFlow), TT_X(QOSRemoveSocketFromFlow))
