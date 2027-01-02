/*
 * Media Foundation playback (mf.dll): topologies and topology nodes (MFCreateTopology,
 * MFCreateTopologyNode), the topology loader (MFCreateTopoLoader), the presentation clock and the
 * system time source (MFCreatePresentationClock, MFCreateSystemTimeSource, MFGetSystemTime), the
 * media session (MFCreateMediaSession), MFGetService and MFShutdownObject. The sinks are in
 * src/mfsinks.cpp, the sources in src/mfsource.cpp, the decoders/converters in src/mftransform.cpp.
 *
 * Topology resolution: every source-stream -> output branch gets the stream sink bound (activating
 * IMFActivate objects); if the sink does not take the stream's type, one Titania transform is
 * inserted that decodes and/or converts straight to a type the sink accepts (the sink's preferred
 * types, completed with the stream's size, rate and channels). Application transforms in a branch
 * get their input type set (with a decoder in front if needed).
 *
 * The session is event driven like Windows': it listens to its sources, streams and stream sinks,
 * answers each MEStreamSinkRequestSample by pulling through the branch's transforms (requesting
 * source samples as needed), places an end-of-segment marker after a stream's last sample and ends
 * the presentation when every sink has rendered its marker. The sinks present samples against the
 * presentation clock. Commands (SetTopology, Start, Pause, Stop, Close) run in order; each
 * completes with its session event (MESessionTopologySet, MESessionStarted, ...).
 */
#include "mf_d3d.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "mf_attr.h"
#include "mf_dxva_ifaces.h"
#include "rtworkq.h"
#include "wasapi_com.h"
#include "util/box_vec.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
template <typename T>
static inline __attribute__((always_inline)) bool zero_out(T **out) { return tt::com_clear(out); }
#include "util/call_refs.h"
#include "util/fiber_tls.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/io_threads.h"
#include "util/clock_sync.h"
#include "util/com_alloc.h"
#include "util/guest_probe.h"
#include "util/known_wait.h"
#include "util/oleaut_decl.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/str_conv.h"
#include "util/unwind_undo.h"
#include "util/v4l2_cam.h"
#include "util/win_id.h"
#include <algorithm>
#include <deque>
#include <new>
#include <unordered_set>
#include <time.h>
#include <unistd.h>

using namespace tt_mfattr;

namespace {
static inline HRESULT mfs_qi(tt::IUnknown *u, const GUID &iid, void **out)
{
    tt::StackGuid sg(iid);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return u->QueryInterface(sg, out);
}
static inline HRESULT mfs_activate(IMFActivate_ *a, const GUID &iid, void **out)
{
    tt::StackGuid sg(iid);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->ActivateObject(sg, out);
}
static inline HRESULT mfs_get_service(IMFGetService_ *gs, const GUID &svc, const GUID &iid, void **out)
{
    tt::StackGuid s1(svc);
    if (!s1) return E_OUTOFMEMORY;
    tt::StackGuid s2(iid);
    if (!s2) return E_OUTOFMEMORY;
    tt::AppCall app;
    return gs->GetService(s1, s2, out);
}
static inline HRESULT mfs_get_guid(IMFAttributes_ *a, const GUID &k, GUID *out)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetGUID(sg, out);
}
static inline HRESULT mfs_get_u32(IMFAttributes_ *a, const GUID &k, UINT *out)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetUINT32(sg, out);
}
static inline HRESULT mfs_get_u64(IMFAttributes_ *a, const GUID &k, ULONGLONG *out)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetUINT64(sg, out);
}
static inline HRESULT mfs_set_u32(IMFAttributes_ *a, const GUID &k, UINT v)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->SetUINT32(sg, v);
}
static inline HRESULT mfs_get_unknown(IMFAttributes_ *a, const GUID &k, const GUID &iid, void **out)
{
    tt::StackGuid sk(k);
    if (!sk) return E_OUTOFMEMORY;
    tt::StackGuid si(iid);
    if (!si) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetUnknown(sk, si, out);
}
static inline HRESULT mfs_get_alloc_str(IMFAttributes_ *a, const GUID &k, WCHAR **ws, UINT *len)
{
    tt::StackGuid sg(k);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return a->GetAllocatedString(sg, ws, len);
}
}

/* private IIDs: Titania's own objects behind interface pointers */
TT_GUID(MF_EVENT_START_PRESENTATION_TIME_AT_OUTPUT_, 0x5ad914d2, 0x9b45, 0x4a8d, 0xa2, 0xc0, 0x81, 0xd1, 0xe5, 0xb, 0xfb, 0x7);
TT_GUID(IID_TtTopologyNode, 0x9a4e1f60, 0x6c52, 0x4d1b, 0x8e, 0x0a, 0x52, 0x31, 0x77, 0x0c, 0x6d, 0x01);
TT_GUID(IID_TtTopology, 0x9a4e1f60, 0x6c52, 0x4d1b, 0x8e, 0x0a, 0x52, 0x31, 0x77, 0x0c, 0x6d, 0x02);
TT_GUID(IID_TtPresentationClock, 0x9a4e1f60, 0x6c52, 0x4d1b, 0x8e, 0x0a, 0x52, 0x31, 0x77, 0x0c, 0x6d, 0x03);
TT_GUID(IID_TtSequencerSegmentOffset, 0x9a4e1f60, 0x6c52, 0x4d1b, 0x8e, 0x0a, 0x52, 0x31, 0x77, 0x0c, 0x6d, 0x04);
/* node attribute: the IMFActivate an output node's stream sink came from (shut down on Close) */
TT_GUID(TT_TOPONODE_ACTIVATE, 0x9a4e1f60, 0x6c52, 0x4d1b, 0x8e, 0x0a, 0x52, 0x31, 0x77, 0x0c, 0x6d, 0x10);

constexpr HRESULT MF_E_TOPO_STREAM_DESCRIPTOR_NOT_SELECTED = (HRESULT)0xC00D5219, MF_E_THINNING_UNSUPPORTED = (HRESULT)0xC00D36D1, MF_E_REVERSE_UNSUPPORTED = (HRESULT)0xC00D36D2,
    MF_E_END_OF_STREAM_ = (HRESULT)0xC00D3E84, MF_E_SEQUENCER_UNKNOWN_SEGMENT_ID = (HRESULT)0xC00D61AC, E_ABORT_ = (HRESULT)0x80004004;

TT_GUID(IID_IMFSequencerSource, 0x197cd219, 0x19cb, 0x4de1, 0xa6, 0x4c, 0xac, 0xf2, 0xed, 0xcb, 0xe5, 0x9e);
TT_GUID(IID_INamedPropertyStore_mf, 0x71604B0F, 0x97B0, 0x4764, 0x85, 0x77, 0x2F, 0x13, 0xE9, 0x8A, 0x14, 0x22);

struct IMFSequencerSource_ : tt::IUnknown {
    virtual HRESULT WINAPI AppendTopology(IMFTopology_ *pTopology, DWORD dwFlags, DWORD *pdwId) = 0;
    virtual HRESULT WINAPI DeleteTopology(DWORD dwId) = 0;
    virtual HRESULT WINAPI GetPresentationContext(IMFPresentationDescriptor_ *pPD, DWORD *pId, IMFTopology_ **ppTopology) = 0;
    virtual HRESULT WINAPI UpdateTopology(DWORD dwId, IMFTopology_ *pTopology) = 0;
    virtual HRESULT WINAPI UpdateTopologyFlags(DWORD dwId, DWORD dwFlags) = 0;
};

struct INamedPropertyStore_mf : tt::IUnknown {
    virtual HRESULT WINAPI GetNamedValue(const WCHAR *pszName, PROPVARIANT *ppropvar) = 0;
    virtual HRESULT WINAPI SetNamedValue(const WCHAR *pszName, const PROPVARIANT *propvar) = 0;
    virtual HRESULT WINAPI GetNameCount(DWORD *pdwCount) = 0;
    virtual HRESULT WINAPI GetNameAt(DWORD iProp, WCHAR **pbstrName) = 0;
};

static LONGLONG system_time(void) { return (LONGLONG)tt_qpc_fast_100ns(); }   /* MFGetSystemTime is QueryPerformanceCounter in 100 ns: it counts host suspend (bug: CLOCK_MONOTONIC) */
static WINAPI LONGLONG tt_MFGetSystemTime(void) { return (LONGLONG)tt_qpc_fast_100ns(); }

/* ================================================================== topologies */

namespace {

inline bool probe_com_slot(const void *obj, size_t slot)
{
    return tt_probe_com_slots(obj, { slot }, false);
}

inline bool probe_activate(const void *act)
{
    return tt_probe_com_iface(act, 3, true) && probe_com_slot(act, 33);
}

template <class T> T *hold_comref(tt::CallRefs &refs, tt::ComBox<T> &&r)
{
    tt::ComBoxNode<T> *b = r.detach();
    if (!b) return nullptr;
    refs.hold(b, [](void *p) { static_cast<tt::ComBoxNode<T> *>(p)->release(); });
    return b->ptr;
}
template <class T> std::vector<T *> *hold_comrefs(tt::CallRefs &refs, std::vector<tt::ComBox<T>> &v)
{
    auto *out = new (std::nothrow) std::vector<T *>();
    if (out) {
        refs.hold(out, [](void *p) { delete static_cast<std::vector<T *> *>(p); });
        if (!tt::try_vec_grow(*out, v.size())) out = nullptr;
    }
    for (auto &r : v) {
        T *p = hold_comref(refs, std::move(r));
        if (out && p) out->push_back(p);
    }
    std::vector<tt::ComBox<T>>().swap(v);
    return out;
}
template <class T> HRESULT poke_comref(tt::ComBox<T> &&r, T **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    tt::CallRefs refs;
    T *p = hold_comref(refs, std::move(r));
    if (p) {
        if (!tt::com_addref_safe(p)) return E_FAIL;
        return tt::com_publish_guest_owned(out, p);
    }
    return tt::com_clear(out) ? S_OK : E_POINTER;
}

ULONGLONG next_node_id(void)
{
    static ULONGLONG counter;
    return ((ULONGLONG)tt_win_id(tt_self_pid()) << 32) | __atomic_add_fetch(&counter, 1, __ATOMIC_RELAXED);
}
ULONGLONG next_topo_id(void)
{
    static ULONGLONG counter;
    return __atomic_add_fetch(&counter, 1, __ATOMIC_RELAXED);
}

class Node;
class Topology;
struct ClockTimerKey;
template <class T> struct AutoRel {
    T *p;
    ~AutoRel() { reset(); }
    void reset(T *n = nullptr) { T *old = p; p = n; if (old) old->Release(); }
};
static pthread_mutex_t g_mf_live_lock = PTHREAD_MUTEX_INITIALIZER;
/* Lock order: Topology::lock_ -> Node::lock_ -> g_topo_link_lock (leaf; never Release/AppCall under it). */
static pthread_mutex_t g_topo_link_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<void *> g_live_nodes;
static std::unordered_set<void *> g_live_topos;
static std::unordered_set<void *> g_live_timer_keys;

struct INode : IMFTopologyNode_ { Node *self; };

class Node final : public Attributes<Node, INode> {
public:
    struct Link { Node *node = nullptr; DWORD index = 0; };
    struct LinkVec {
        std::vector<Link> *v;
        tt::UnwindUndo undo;
        static void drop(void *p)
        {
            auto *vec = static_cast<std::vector<Link> *>(p);
            if (!vec) return;
            for (auto &l : *vec) if (l.node) l.node->Release();
            delete vec;
        }
        __attribute__((always_inline)) LinkVec() : v(new (std::nothrow) std::vector<Link>()), undo(v, drop, /*at_end=*/false) {}
        __attribute__((always_inline)) ~LinkVec() { undo.end(); drop(v); }
        LinkVec(const LinkVec &) = delete;
        LinkVec &operator=(const LinkVec &) = delete;
    };
    LONG live_refs_ = 1;
    bool unreg_done_ = false;
    DWORD type_;
    ULONGLONG id_;
    tt::ComBox<tt::IUnknown> object_;
    std::vector<Link> inputs_, outputs_;           /* both ends hold references (broken on disconnect/Clear/RemoveNode) */
    std::vector<tt::ComBox<IMFMediaType_>> in_pref_, out_pref_;

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Node *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->unreg_done_) {
            self->unreg_done_ = true;
            tt::SysvScopedLock l(g_mf_live_lock);
            g_live_nodes.erase(static_cast<INode *>(self));
        }
        tt::UnwindUndo retry(self, destroy);
        for (;;) {
            Node *peer = nullptr;
            {
                tt::SysvScopedLock ll(g_topo_link_lock);
                while (!self->outputs_.empty()) {
                    Link l = self->outputs_.back();
                    self->outputs_.pop_back();
                    if (l.node) {
                        peer = l.node;
                        if (peer->inputs_.size() > l.index && peer->inputs_[l.index].node == self)
                            peer->inputs_[l.index].node = nullptr;
                        break;
                    }
                }
            }
            if (!peer) break;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            peer->Release();
        }
        for (;;) {
            Node *peer = nullptr;
            {
                tt::SysvScopedLock ll(g_topo_link_lock);
                while (!self->inputs_.empty()) {
                    Link l = self->inputs_.back();
                    self->inputs_.pop_back();
                    if (l.node) {
                        peer = l.node;
                        if (peer->outputs_.size() > l.index && peer->outputs_[l.index].node == self)
                            peer->outputs_[l.index].node = nullptr;
                        break;
                    }
                }
            }
            if (!peer) break;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            peer->Release();
        }
        while (!self->in_pref_.empty()) {
            auto *n = self->in_pref_.back().detach();
            self->in_pref_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (n) n->release();
        }
        while (!self->out_pref_.empty()) {
            auto *n = self->out_pref_.back().detach();
            self->out_pref_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (n) n->release();
        }
        if (auto *on = self->object_.detach()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            on->release();
        }
        self->drain_attributes();
        retry.end();
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy(this);
        return (ULONG)r;
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&live_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&live_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    void grab_ref() { AddRef(); }
    tt::CallMutex &mutex() { return lock_; }
private:
    explicit Node(DWORD type) : type_(type), id_(next_node_id()) { self = this; }
public:
    static Node *create(DWORD type)
    {
        Node *n = new (std::nothrow) Node(type);
        if (!n) return nullptr;
        {
            tt::SysvScopedLock l(g_mf_live_lock);
            if (!tt::try_hash_insert_probe(g_live_nodes)) {
                n->unreg_done_ = true;
                l.unlock();
                delete n;
                return nullptr;
            }
            g_live_nodes.insert(static_cast<INode *>(n));
        }
        return n;
    }
    ~Node()
    {
        if (!unreg_done_) {
            tt::SysvScopedLock l(g_mf_live_lock);
            g_live_nodes.erase(static_cast<INode *>(this));
        }
    }
    /* Returns an owning ref if n is a live Titania Node (no untrusted guest QI). */
    static Node *from(IMFTopologyNode_ *n)
    {
        if (!n) return nullptr;
        tt::SysvScopedLock l(g_mf_live_lock);
        if (g_live_nodes.find(static_cast<void *>(n)) == g_live_nodes.end()) return nullptr;
        Node *r = static_cast<INode *>(n)->self;
        return r->try_addref() ? r : nullptr;
    }
    bool get_output_ref(DWORD idx, Node **out_node, DWORD *out_in)
    {
        tt::SysvScopedLock ll(g_topo_link_lock);
        if (idx >= outputs_.size() || !outputs_[idx].node) return false;
        Node *d = outputs_[idx].node;
        d->grab_ref();
        *out_node = d;
        if (out_in) *out_in = outputs_[idx].index;
        return true;
    }
    bool get_input_ref(DWORD idx, Node **out_node, DWORD *out_out)
    {
        tt::SysvScopedLock ll(g_topo_link_lock);
        if (idx >= inputs_.size() || !inputs_[idx].node) return false;
        Node *u = inputs_[idx].node;
        u->grab_ref();
        *out_node = u;
        if (out_out) *out_out = inputs_[idx].index;
        return true;
    }
    void snapshot_outputs(std::vector<Link> &out)
    {
        tt::SysvScopedLock ll(g_topo_link_lock);
        if (!tt::try_vec_grow(out, outputs_.size())) return;
        out.assign(outputs_.begin(), outputs_.end());
        for (auto &l : out) if (l.node) l.node->grab_ref();
    }
    void disconnect_output_impl(DWORD out, bool rel_self)
    {
        Node *d = nullptr;
        bool had_in = false;
        {
            tt::SysvScopedLock ll(g_topo_link_lock);
            if (out >= outputs_.size()) return;
            Link &l = outputs_[out];
            if (!l.node) return;
            d = l.node;
            DWORD idx = l.index;
            l.node = nullptr;
            if (d->inputs_.size() > idx && d->inputs_[idx].node == this) {
                d->inputs_[idx].node = nullptr;
                had_in = true;
            }
        }
        if (rel_self) {
            tt::SelfPin<Node> self_pin(this);
            if (had_in) Release();
            d->Release();
        } else {
            d->Release();
        }
    }
    void disconnect_output(DWORD out) { disconnect_output_impl(out, true); }
    void disconnect_all()
    {
        tt::SelfPin<Node> self_pin(this);
        for (size_t idx = 0;; idx++) {
            Node *d = nullptr;
            bool had_in = false;
            {
                tt::SysvScopedLock ll(g_topo_link_lock);
                if (idx >= outputs_.size()) break;
                Link &l = outputs_[idx];
                if (l.node) {
                    d = l.node;
                    DWORD din = l.index;
                    l.node = nullptr;
                    if (d->inputs_.size() > din && d->inputs_[din].node == this) {
                        d->inputs_[din].node = nullptr;
                        had_in = true;
                    }
                }
            }
            if (d) {
                if (had_in) Release();
                d->Release();
            }
        }
        for (size_t idx = 0;; idx++) {
            Node *u = nullptr;
            bool had_out = false;
            {
                tt::SysvScopedLock ll(g_topo_link_lock);
                if (idx >= inputs_.size()) break;
                Link &l = inputs_[idx];
                if (l.node) {
                    u = l.node;
                    DWORD uout = l.index;
                    l.node = nullptr;
                    if (u->outputs_.size() > uout && u->outputs_[uout].node == this) {
                        u->outputs_[uout].node = nullptr;
                        had_out = true;
                    }
                }
            }
            if (u) {
                if (had_out) Release();
                u->Release();
            }
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMFAttributes, &IID_IMFTopologyNode, &IID_TtTopologyNode });
    }
    HRESULT WINAPI SetObject(tt::IUnknown *obj) override
    {
        if (obj && !tt_probe_com_iface(obj, 3, true)) return E_INVALIDARG;
        tt::CallRefs self_pin;
        grab_ref();
        self_pin.hold(this);
        tt::ComBox<tt::IUnknown> next, old;
        if (!tt::ComBox<tt::IUnknown>::retain(obj, next)) return E_OUTOFMEMORY;
        {
            tt::CallLock l(&lock_);
            old.swap(object_);
            object_.swap(next);
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetObject(tt::IUnknown **obj) override
    {
        if (!tt::com_clear(obj)) return E_POINTER;
        tt::ComBox<tt::IUnknown> snap;
        {
            tt::CallLock l(&lock_);
            snap = object_;
        }
        if (!snap) return E_FAIL;
        return poke_comref(std::move(snap), obj);
    }
    HRESULT WINAPI GetNodeType(DWORD *type) override { return tt::com_poke_u32_ms(type, type_) ? S_OK : E_POINTER; }
    HRESULT WINAPI TT_NOSP GetTopoNodeID(ULONGLONG *id) override
    {
        if (!id || !tt_mem_writable(id, sizeof(*id))) return E_POINTER;
        ULONGLONG v;
        { tt::CallLock l(&lock_); v = id_; }
        if (!tt_poke_copy(id, &v, sizeof(v))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetTopoNodeID(ULONGLONG id) override { tt::CallLock l(&lock_); id_ = id; return S_OK; }
    /* preferred types count as streams, like on Windows (except a tee's single input) */
    HRESULT WINAPI GetInputCount(DWORD *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        DWORD cnt;
        {
            tt::CallLock l(&lock_);
            tt::ScopedLock ll(g_topo_link_lock);
            cnt = (DWORD)std::max(inputs_.size(), type_ == MF_TOPOLOGY_TEE_NODE ? 0 : in_pref_.size());
        }
        return tt::com_poke_u32_ms(n, cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetOutputCount(DWORD *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        DWORD cnt;
        {
            tt::CallLock l(&lock_);
            tt::ScopedLock ll(g_topo_link_lock);
            cnt = (DWORD)std::max(outputs_.size(), out_pref_.size());
        }
        return tt::com_poke_u32_ms(n, cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI ConnectOutput(DWORD out, IMFTopologyNode_ *down, DWORD in) override
    {
        if (!down) return E_POINTER;
        if (out == UINT32_MAX || in == UINT32_MAX) return E_INVALIDARG;
        Node *d = from(down);
        if (!d) return E_INVALIDARG;
        AutoRel<Node> d_guard{ d };
        if (type_ == MF_TOPOLOGY_OUTPUT_NODE || d->type_ == MF_TOPOLOGY_SOURCESTREAM_NODE) return E_FAIL;
        if (d == this) return E_INVALIDARG;
        grab_ref();
        AutoRel<Node> self_guard{ this };
        Node *rel[4] = {};
        size_t nrel = 0;
        {
            tt::SysvScopedLock ll(g_topo_link_lock);
            if (outputs_.size() <= out && !tt::try_vec_grow(outputs_, (size_t)out + 1)) return E_OUTOFMEMORY;
            if (d->inputs_.size() <= in && !tt::try_vec_grow(d->inputs_, (size_t)in + 1)) return E_OUTOFMEMORY;
            if (outputs_.size() <= out) outputs_.resize((size_t)out + 1);
            if (d->inputs_.size() <= in) d->inputs_.resize((size_t)in + 1);
            if (outputs_[out].node) {
                Node *old_d = outputs_[out].node;
                DWORD old_in = outputs_[out].index;
                outputs_[out].node = nullptr;
                rel[nrel++] = old_d;
                if (old_d->inputs_.size() > old_in && old_d->inputs_[old_in].node == this) {
                    old_d->inputs_[old_in].node = nullptr;
                    rel[nrel++] = this;
                }
            }
            if (d->inputs_[in].node) {   /* the downstream input was connected elsewhere */
                Node *old_u = d->inputs_[in].node;
                DWORD old_out = d->inputs_[in].index;
                d->inputs_[in].node = nullptr;
                rel[nrel++] = old_u;
                if (old_u->outputs_.size() > old_out && old_u->outputs_[old_out].node == d) {
                    old_u->outputs_[old_out].node = nullptr;
                    rel[nrel++] = d;
                }
            }
            outputs_[out] = { d, in };
            d->grab_ref();
            d->inputs_[in] = { this, out };
            grab_ref();
        }
        for (size_t i = 0; i < nrel; i++) rel[i]->Release();
        return S_OK;
    }
    HRESULT WINAPI DisconnectOutput(DWORD out) override
    {
        Node *d = nullptr;
        bool had_in = false;
        {
            tt::CallLock l(&lock_);
            tt::SysvScopedLock ll(g_topo_link_lock);
            size_t n = std::max(outputs_.size(), out_pref_.size());
            if (out >= n) return E_INVALIDARG;   /* past the outputs (Win11 26100); an unconnected one: not found */
            if (out >= outputs_.size() || !outputs_[out].node) return MF_E_NOT_FOUND;
            d = outputs_[out].node;
            DWORD din = outputs_[out].index;
            outputs_[out].node = nullptr;
            if (d->inputs_.size() > din && d->inputs_[din].node == this) {
                d->inputs_[din].node = nullptr;
                had_in = true;
            }
        }
        grab_ref();
        d->Release();
        if (had_in) Release();
        Release();
        return S_OK;
    }
    HRESULT WINAPI GetInput(DWORD in, IMFTopologyNode_ **up, DWORD *out) override
    {
        if (!up || !out || !tt_mem_writable(up, sizeof(*up)) || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        if (!zero_out(up)) return E_POINTER;
        Node *u = nullptr;
        DWORD uout = 0;
        {
            tt::CallLock l(&lock_);
            tt::SysvScopedLock ll(g_topo_link_lock);
            size_t n = std::max(inputs_.size(), type_ == MF_TOPOLOGY_TEE_NODE ? 0 : in_pref_.size());
            if (in >= n) return E_INVALIDARG;
            if (in >= inputs_.size() || !inputs_[in].node) return MF_E_NOT_FOUND;
            u = inputs_[in].node;
            u->grab_ref();
            uout = inputs_[in].index;
        }
        if (!tt::com_poke_u32_ms(out, uout)) { u->Release(); return E_POINTER; }
        return tt::com_publish_owned(up, static_cast<IMFTopologyNode_ *>(u), u);
    }
    HRESULT WINAPI GetOutput(DWORD out, IMFTopologyNode_ **down, DWORD *in) override
    {
        if (!down || !in || !tt_mem_writable(down, sizeof(*down)) || !tt_mem_writable(in, sizeof(*in))) return E_POINTER;
        if (!zero_out(down)) return E_POINTER;
        Node *d = nullptr;
        DWORD din = 0;
        {
            tt::CallLock l(&lock_);
            tt::SysvScopedLock ll(g_topo_link_lock);
            size_t n = std::max(outputs_.size(), out_pref_.size());
            if (out >= n) return E_INVALIDARG;
            if (out >= outputs_.size() || !outputs_[out].node) return MF_E_NOT_FOUND;
            d = outputs_[out].node;
            d->grab_ref();
            din = outputs_[out].index;
        }
        if (!tt::com_poke_u32_ms(in, din)) { d->Release(); return E_POINTER; }
        return tt::com_publish_owned(down, static_cast<IMFTopologyNode_ *>(d), d);
    }
    HRESULT set_pref(std::vector<tt::ComBox<IMFMediaType_>> &v, DWORD i, IMFMediaType_ *t)
    {
        if (i == UINT32_MAX) return E_INVALIDARG;
        if (t && !tt_probe_com_iface(t, 3, true)) return E_INVALIDARG;
        tt::CallRefs self_pin;
        grab_ref();
        self_pin.hold(this);
        tt::ComBox<IMFMediaType_> next, old;
        if (!tt::ComBox<IMFMediaType_>::retain(t, next)) return E_OUTOFMEMORY;
        {
            tt::CallLock l(&lock_);
            if (v.size() <= i) {
                if (!tt::try_vec_grow(v, (size_t)i + 1)) return E_OUTOFMEMORY;
                v.resize((size_t)i + 1);
            }
            old.swap(v[i]);
            v[i].swap(next);
        }
        return S_OK;
    }
    HRESULT get_pref(std::vector<tt::ComBox<IMFMediaType_>> &v, const std::vector<Link> &ports, DWORD i, IMFMediaType_ **t)
    {
        if (!tt::com_clear(t)) return E_POINTER;
        tt::ComBox<IMFMediaType_> snap;
        HRESULT hr = E_INVALIDARG;
        {
            tt::CallLock l(&lock_);
            tt::SysvScopedLock ll(g_topo_link_lock);
            if (i < v.size() && v[i]) { snap = v[i]; hr = S_OK; }
            else if (i < v.size() || i < ports.size()) hr = E_FAIL;
        }
        if (snap) return poke_comref(std::move(snap), t);
        return hr;
    }
    HRESULT WINAPI SetOutputPrefType(DWORD out, IMFMediaType_ *type) override
    {
        if (type_ == MF_TOPOLOGY_OUTPUT_NODE) return E_NOTIMPL;
        return set_pref(out_pref_, out, type);
    }
    HRESULT WINAPI GetOutputPrefType(DWORD out, IMFMediaType_ **type) override
    {
        if (type_ == MF_TOPOLOGY_OUTPUT_NODE) return E_NOTIMPL;
        return get_pref(out_pref_, outputs_, out, type);
    }
    HRESULT WINAPI SetInputPrefType(DWORD in, IMFMediaType_ *type) override
    {
        if (type_ == MF_TOPOLOGY_SOURCESTREAM_NODE) return E_NOTIMPL;
        if (type_ == MF_TOPOLOGY_TEE_NODE && in) return MF_E_INVALIDTYPE;
        return set_pref(in_pref_, in, type);
    }
    HRESULT WINAPI GetInputPrefType(DWORD in, IMFMediaType_ **type) override
    {
        if (type_ == MF_TOPOLOGY_SOURCESTREAM_NODE) return E_NOTIMPL;
        return get_pref(in_pref_, inputs_, in, type);
    }
    HRESULT WINAPI CloneFrom(IMFTopologyNode_ *node) override
    {
        Node *n = from(node);
        if (!n) return E_POINTER;
        AutoRel<Node> n_guard{ n };
        if (n->type_ != type_) return MF_E_INVALIDREQUEST;
        if (n == this) return S_OK;
        tt::ComBox<tt::IUnknown> nobj, old_obj;
        ULONGLONG nid = 0;
        std::vector<tt::ComBox<IMFMediaType_>> in_snap, out_snap, old_in, old_out;
        {
            tt::CallLock nl(&n->lock_);
            if (!tt::try_vec_grow(in_snap, n->in_pref_.size()) ||
                !tt::try_vec_grow(out_snap, n->out_pref_.size()))
                return E_OUTOFMEMORY;
            nobj = n->object_;
            nid = n->id_;
            in_snap = n->in_pref_;
            out_snap = n->out_pref_;
        }
        n->CopyAllItems(this);
        {
            tt::CallLock l(&lock_);
            if (in_snap.size() > in_pref_.size() && !tt::try_vec_grow(in_pref_, in_snap.size())) return E_OUTOFMEMORY;
            if (out_snap.size() > out_pref_.size() && !tt::try_vec_grow(out_pref_, out_snap.size())) return E_OUTOFMEMORY;
            if (!tt::try_vec_grow(old_in, in_snap.size()) || !tt::try_vec_grow(old_out, out_snap.size())) return E_OUTOFMEMORY;
            old_obj.swap(object_);
            object_.swap(nobj);
            id_ = nid;
            if (in_snap.size() > in_pref_.size()) in_pref_.resize(in_snap.size());
            for (size_t i = 0; i < in_snap.size(); i++) {
                if (in_snap[i]) { old_in.push_back(std::move(in_pref_[i])); in_pref_[i] = std::move(in_snap[i]); }
            }
            if (out_snap.size() > out_pref_.size()) out_pref_.resize(out_snap.size());
            for (size_t i = 0; i < out_snap.size(); i++) {
                if (out_snap[i]) { old_out.push_back(std::move(out_pref_[i])); out_pref_[i] = std::move(out_snap[i]); }
            }
        }
        return S_OK;
    }
};

class Topology;
struct ITopology : IMFTopology_ { Topology *self; };
class Topology final : public Attributes<Topology, ITopology> {
public:
    LONG live_refs_ = 1;
    bool unreg_done_ = false;
    ULONGLONG id_ = next_topo_id();
    std::vector<Node *> nodes_;
    tt_mf_ifaces::TopoExtState *ext_ = nullptr;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Topology *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->unreg_done_) {
            self->unreg_done_ = true;
            tt::SysvScopedLock l(g_mf_live_lock);
            g_live_topos.erase(static_cast<ITopology *>(self));
        }
        tt::UnwindUndo retry(self, destroy);
        for (size_t i = 0; i < self->nodes_.size(); i++) self->nodes_[i]->disconnect_all();
        while (!self->nodes_.empty()) {
            Node *n = self->nodes_.back();
            self->nodes_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            n->Release();
        }
        self->drain_attributes();
        retry.end();
        if (auto *e = self->ext_) {
            self->ext_ = nullptr;
            tt_mf_ifaces::delete_topo_ext_state(e);
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy(this);
        return (ULONG)r;
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&live_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&live_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    void grab_ref() { AddRef(); }
    tt::CallMutex &mutex() { return lock_; }
private:
    Topology() { self = this; }
public:
    static Topology *create()
    {
        Topology *t = new (std::nothrow) Topology;
        if (!t) return nullptr;
        {
            tt::SysvScopedLock l(g_mf_live_lock);
            if (!tt::try_hash_insert_probe(g_live_topos)) {
                t->unreg_done_ = true;
                l.unlock();
                delete t;
                return nullptr;
            }
            g_live_topos.insert(static_cast<ITopology *>(t));
        }
        return t;
    }
    ~Topology()
    {
        if (!unreg_done_) {
            tt::SysvScopedLock l(g_mf_live_lock);
            g_live_topos.erase(static_cast<ITopology *>(this));
        }
        tt_mf_ifaces::delete_topo_ext_state(ext_);
    }
    /* Returns an owning ref if t is a live Titania Topology (no untrusted guest QI). */
    static Topology *from(IMFTopology_ *t)
    {
        if (!t) return nullptr;
        tt::SysvScopedLock l(g_mf_live_lock);
        if (g_live_topos.find(static_cast<void *>(t)) == g_live_topos.end()) return nullptr;
        Topology *r = static_cast<ITopology *>(t)->self;
        return r->try_addref() ? r : nullptr;
    }
    Node *by_id(ULONGLONG id) { for (auto *n : nodes_) if (n->id_ == id) return n; return nullptr; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == tt_mf_ifaces::IID_IMFTopologyNodeAttributeEditor) {
            tt_mf_ifaces::TopoExtState *ext = nullptr;
            {
                tt::CallLock l(&lock_);
                if (!ext_) ext_ = tt_mf_ifaces::new_topo_ext_state(this, this);
                ext = ext_;
            }
            return tt_mf_ifaces::qi_topo_ext(ext, *piid, out);
        }
        return qi(*piid, out, { &IID_IMFAttributes, &IID_IMFTopology, &IID_TtTopology });
    }
    HRESULT WINAPI TT_NOSP GetTopologyID(ULONGLONG *id) override
    {
        if (!id || !tt_mem_writable(id, sizeof(*id))) return E_POINTER;
        ULONGLONG v;
        { tt::CallLock l(&lock_); v = id_; }
        if (!tt_poke_copy(id, &v, sizeof(v))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI AddNode(IMFTopologyNode_ *node) override
    {
        if (!node) return E_POINTER;
        Node *n = Node::from(node);
        if (!n) return E_INVALIDARG;
        AutoRel<Node> n_guard{ n };
        tt::CallLock l(&lock_);
        for (auto *x : nodes_) if (x == n || x->id_ == n->id_) return E_INVALIDARG;
        if (!tt::try_vec_grow(nodes_, nodes_.size() + 1)) return E_OUTOFMEMORY;
        n->grab_ref();
        nodes_.push_back(n);
        return S_OK;
    }
    HRESULT WINAPI RemoveNode(IMFTopologyNode_ *node) override
    {
        if (!node) return E_POINTER;
        Node *n = Node::from(node);
        AutoRel<Node> n_guard{ n };
        Node *drop = nullptr;
        {
            tt::CallLock l(&lock_);
            for (size_t i = 0; i < nodes_.size(); i++)
                if (nodes_[i] == n) {
                    nodes_.erase(nodes_.begin() + (long)i);
                    drop = n;
                    break;
                }
        }
        if (!drop) return E_INVALIDARG;
        drop->disconnect_all();
        drop->Release();
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetNodeCount(WORD *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        WORD cnt;
        { tt::CallLock l(&lock_); cnt = (WORD)nodes_.size(); }
        if (!tt_poke_copy(n, &cnt, sizeof(cnt))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetNode(WORD i, IMFTopologyNode_ **node) override
    {
        if (!node) return E_POINTER;
        if (!zero_out(node)) return E_POINTER;
        Node *n = nullptr;
        {
            tt::CallLock l(&lock_);
            if (i >= nodes_.size()) return MF_E_INVALIDINDEX;
            n = nodes_[i];
            n->grab_ref();
        }
        return tt::com_publish_owned(node, static_cast<IMFTopologyNode_ *>(n), n);
    }
    HRESULT WINAPI Clear() override
    {
        tt::CallRefs refs;
        tt::BoxVec<Node *> drop_b;
        if (!drop_b.v) return E_OUTOFMEMORY;
        {
            tt::CallLock l(&lock_);
            drop_b.v->swap(nodes_);
        }
        for (auto *n : *drop_b.v) refs.hold(n);
        for (auto *n : *drop_b.v) n->disconnect_all();
        return S_OK;
    }
    HRESULT WINAPI CloneFrom(IMFTopology_ *topo) override
    {
        Topology *t = from(topo);
        if (!t) return E_POINTER;
        AutoRel<Topology> t_guard{ t };
        if (t == this) return S_OK;
        struct Edge { size_t from; DWORD out; size_t to; DWORD in; };
        std::vector<Node *> src_nodes;
        std::vector<Edge> edges;
        ULONGLONG tid = 0;
        bool oom = false;
        {
            tt::CallLock tl(&t->lock_);
            tid = t->id_;
            if (!tt::try_vec_grow(src_nodes, t->nodes_.size())) {
                oom = true;
            } else {
                src_nodes = t->nodes_;
                for (auto *n : src_nodes) n->grab_ref();
                for (size_t i = 0; i < src_nodes.size() && !oom; i++) {
                    tt::SysvScopedLock ll(g_topo_link_lock);
                    for (size_t o = 0; o < src_nodes[i]->outputs_.size() && !oom; o++) {
                        auto &lnk = src_nodes[i]->outputs_[o];
                        if (!lnk.node) continue;
                        for (size_t k = 0; k < src_nodes.size(); k++) {
                            if (src_nodes[k] == lnk.node) {
                                if (!tt::try_vec_grow(edges, edges.size() + 1u)) { oom = true; break; }
                                edges.push_back({ i, (DWORD)o, k, lnk.index });
                            }
                        }
                    }
                }
            }
        }
        if (oom) {
            for (auto *x : src_nodes) x->Release();
            return E_OUTOFMEMORY;
        }
        std::vector<Node *> clones;
        if (!tt::try_vec_grow(clones, src_nodes.size())) {
            for (auto *x : src_nodes) x->Release();
            return E_OUTOFMEMORY;
        }
        for (auto *n : src_nodes) {
            Node *c = Node::create(n->type_);
            if (!c) {
                for (auto *x : clones) { x->disconnect_all(); x->Release(); }
                for (auto *x : src_nodes) x->Release();
                return E_OUTOFMEMORY;
            }
            c->CloneFrom(n);
            clones.push_back(c);
        }
        for (const auto &e : edges) clones[e.from]->ConnectOutput(e.out, clones[e.to], e.in);
        for (auto *x : src_nodes) x->Release();
        t->CopyAllItems(this);
        std::vector<Node *> old_nodes;
        {
            tt::CallLock l(&lock_);
            old_nodes.swap(nodes_);
            nodes_ = std::move(clones);
            id_ = tid;
        }
        for (auto *n : old_nodes) { n->disconnect_all(); n->Release(); }
        return S_OK;
    }
    HRESULT WINAPI GetNodeByID(ULONGLONG id, IMFTopologyNode_ **node) override
    {
        if (!node) return E_POINTER;
        if (!zero_out(node)) return E_POINTER;
        Node *n = nullptr;
        {
            tt::CallLock l(&lock_);
            n = by_id(id);
            if (!n) return MF_E_NOT_FOUND;
            n->grab_ref();
        }
        return tt::com_publish_owned(node, static_cast<IMFTopologyNode_ *>(n), n);
    }
    HRESULT collect(DWORD type, IMFCollection_ **out)
    {
        if (!tt::com_clear(out)) return E_POINTER;
        IMFCollection_ *col = nullptr;
        HRESULT hr = tt_mf_create_collection(&col);
        if (hr < 0 || !col) return hr < 0 ? hr : E_OUTOFMEMORY;
        std::vector<Node *> snap;
        bool oom = false;
        {
            tt::CallLock l(&lock_);
            if (!tt::try_vec_grow(snap, nodes_.size())) {
                oom = true;
            } else {
                for (auto *n : nodes_) if (n->type_ == type) { n->grab_ref(); snap.push_back(n); }
            }
        }
        if (oom) { col->Release(); return E_OUTOFMEMORY; }
        for (auto *n : snap) {
            col->AddElement(static_cast<IMFTopologyNode_ *>(n));
            n->Release();
        }
        return tt::com_publish_owned(out, col);
    }
    HRESULT WINAPI GetSourceNodeCollection(IMFCollection_ **out) override { return collect(MF_TOPOLOGY_SOURCESTREAM_NODE, out); }
    HRESULT WINAPI GetOutputNodeCollection(IMFCollection_ **out) override { return collect(MF_TOPOLOGY_OUTPUT_NODE, out); }
};
}   /* namespace */

static WINAPI HRESULT tt_MFCreateTopology(IMFTopology_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    Topology *t = Topology::create();
    return tt::com_publish_owned(out, static_cast<IMFTopology_ *>(t), t);
}
static WINAPI HRESULT tt_MFCreateTopologyNode(DWORD type, IMFTopologyNode_ **out)
{
    if (!out) return E_POINTER;
    if (type > MF_TOPOLOGY_TEE_NODE) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    Node *n = Node::create(type);
    return tt::com_publish_owned(out, static_cast<IMFTopologyNode_ *>(n), n);
}
static WINAPI HRESULT tt_MFGetTopoNodeCurrentType(IMFTopologyNode_ *node, DWORD stream, BOOL output, IMFMediaType_ **type)
{
    if (!tt::com_clear(type)) { tt_set_last_error(0); return E_POINTER; }
    if (!node) { tt_set_last_error(0); return E_POINTER; }
    if (!tt_probe_com_iface(node, 49, true)) return E_INVALIDARG;
    DWORD nt = 0;
    { tt::AppCall app; node->GetNodeType(&nt); }
    tt::IUnknown *obj = nullptr;
    HRESULT hr = E_FAIL;
    tt::CallRefs refs;
    if (nt == MF_TOPOLOGY_SOURCESTREAM_NODE) {
        IMFStreamDescriptor_ *sd = nullptr;
        if (!output || stream) return MF_E_INVALIDSTREAMNUMBER;
        HRESULT uhr;
        uhr = mfs_get_unknown(node, MF_TOPONODE_STREAM_DESCRIPTOR, IID_IMFStreamDescriptor, (void **)&sd);
        if (uhr < 0 || !sd) return MF_E_ATTRIBUTENOTFOUND;
        refs.hold(sd, [](void *p) { tt::com_release_safe(static_cast<IMFStreamDescriptor_ *>(p)); });
        if (!tt_probe_com_iface(sd, 35, true)) return MF_E_ATTRIBUTENOTFOUND;
        IMFMediaTypeHandler_ *h = nullptr;
        { tt::AppCall app; hr = sd->GetMediaTypeHandler(&h); }
        if (hr >= 0 && h) {
            refs.hold(h, [](void *p) { tt::com_release_safe(static_cast<IMFMediaTypeHandler_ *>(p)); });
            if (tt_probe_com_iface(h, 9, true)) {
                IMFMediaType_ *mt = nullptr;
                { tt::AppCall app; hr = h->GetCurrentMediaType(&mt); }
                if (hr >= 0 && tt::com_publish_guest_owned(type, mt) < 0) return E_POINTER;
            } else hr = E_FAIL;
        } else if (hr >= 0) hr = E_FAIL;
        return hr;
    }
    if (nt == MF_TOPOLOGY_TEE_NODE) {
        IMFMediaType_ *mt = nullptr;
        HRESULT phr;
        { tt::AppCall app; phr = node->GetInputPrefType(0, &mt); }
        if (phr >= 0 && mt) return tt::com_publish_guest_owned(type, mt);
        DWORD oc = 0;
        { tt::AppCall app; phr = node->GetOutputCount(&oc); }
        if (phr < 0 || !oc) return E_INVALIDARG;
        static constexpr GUID MF_TOPONODE_PRIMARYOUTPUT_ = { 0x6304ef99, 0x16b2, 0x4ebe, { 0x9d, 0x67, 0xe4, 0xc5, 0x39, 0xb3, 0xa2, 0x59 } };
        UINT32 primary = 0;
        mfs_get_u32(node, MF_TOPONODE_PRIMARYOUTPUT_, &primary);
        mt = nullptr;
        { tt::AppCall app; phr = node->GetOutputPrefType(primary, &mt); }
        if (phr >= 0 && mt) return tt::com_publish_guest_owned(type, mt);
        return E_FAIL;
    }
    if (nt == MF_TOPOLOGY_OUTPUT_NODE && (output || stream)) return MF_E_INVALIDSTREAMNUMBER;
    HRESULT ohr;
    { tt::AppCall app; ohr = node->GetObject(&obj); }
    if (ohr < 0 || !obj || !tt_probe_com_iface(obj, 3, true)) return E_FAIL;
    refs.hold(obj, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    if (nt == MF_TOPOLOGY_TRANSFORM_NODE) {
        IMFTransform_ *t = nullptr;
        hr = mfs_qi(obj, IID_IMFTransform, (void **)&t);
        if (hr >= 0 && t) {
            refs.hold(t, [](void *p) { tt::com_release_safe(static_cast<IMFTransform_ *>(p)); });
            if (tt_probe_com_iface(t, 26, true)) {
                IMFMediaType_ *mt = nullptr;
                {
                    tt::AppCall app;
                    hr = output ? t->GetOutputCurrentType(stream, &mt) : t->GetInputCurrentType(stream, &mt);
                }
                if (hr >= 0 && tt::com_publish_guest_owned(type, mt) < 0) return E_POINTER;
            } else hr = E_FAIL;
        } else if (hr >= 0) hr = E_FAIL;
    } else if (nt == MF_TOPOLOGY_OUTPUT_NODE) {
        IMFStreamSink_ *s = nullptr;
        hr = mfs_qi(obj, IID_IMFStreamSink, (void **)&s);
        if (hr >= 0 && s) {
            refs.hold(s, [](void *p) { tt::com_release_safe(static_cast<IMFStreamSink_ *>(p)); });
            if (tt_probe_com_iface(s, 13, true)) {
                IMFMediaTypeHandler_ *h = nullptr;
                { tt::AppCall app; hr = s->GetMediaTypeHandler(&h); }
                if (hr >= 0 && h) {
                    refs.hold(h, [](void *p) { tt::com_release_safe(static_cast<IMFMediaTypeHandler_ *>(p)); });
                    if (tt_probe_com_iface(h, 9, true)) {
                        IMFMediaType_ *mt = nullptr;
                        { tt::AppCall app; hr = h->GetCurrentMediaType(&mt); }
                        if (hr >= 0 && tt::com_publish_guest_owned(type, mt) < 0) return E_POINTER;
                    } else hr = E_FAIL;
                } else if (hr >= 0) hr = E_FAIL;
            } else hr = E_FAIL;
        } else if (hr >= 0) hr = E_FAIL;
    }
    return hr;
}

/* ================================================================== the topology loader */

static WINAPI HRESULT tt_MFCreateSampleCopierMFT(IMFTransform_ **out);

namespace {
/* does the (complete) type `have` carry every attribute `want` sets, with the same value */
bool type_covers(IMFMediaType_ *want, IMFMediaType_ *have)
{
    if (!tt_probe_com_slots(want, { 30, 31 }) || !tt_probe_com_slots(have, { 5 })) return false;
    UINT n = 0;
    { tt::AppCall app; if (want->GetCount(&n) < 0) return false; }
    for (UINT i = 0; i < n; i++) {
        GUID k{}; PROPVARIANT pv{}; BOOL eq = FALSE;
        HRESULT ghr;
        { tt::AppCall app; ghr = want->GetItemByIndex(i, &k, &pv); }
        if (ghr < 0) return false;
        { tt::AppCall app; have->CompareItem(k, pv, &eq); }
        prop_clear(&pv);
        if (!eq) return false;
    }
    return true;
}

/* the session activates sinks before resolving (the loader itself refuses IMFActivate outputs) */
HRESULT bind_sink(Node *n, IMFStreamSink_ **out)
{
    *out = nullptr;
    tt::IUnknown *obj = nullptr;
    if (n->GetObject(&obj) < 0 || !tt_probe_com_iface(obj, 3, true)) return MF_E_TOPO_UNSUPPORTED;
    tt::CallRefs refs;
    auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
    refs.hold(obj, rel_unk);
    HRESULT hr;
    hr = mfs_qi(obj, IID_IMFStreamSink, (void **)out);
    if (hr >= 0 && tt_probe_com_iface(*out, 13, true)) {
        refs.hold(*out, rel_unk);
        refs.undo(obj);
        refs.give(*out);
        return S_OK;
    }
    if (hr >= 0 && *out && tt_probe_com_iface(*out, 3, true)) tt::com_release_safe(*out);
    *out = nullptr;
    IMFActivate_ *act = nullptr;
    hr = mfs_qi(obj, IID_IMFActivate, (void **)&act);
    if (hr >= 0 && act) refs.hold(act, rel_unk);
    refs.undo(obj);
    if (hr < 0 || !act) return MF_E_TOPO_UNSUPPORTED;
    if (!probe_activate(act)) return MF_E_TOPO_UNSUPPORTED;
    IMFMediaSink_ *sink = nullptr;
    hr = mfs_activate(act, IID_IMFMediaSink, (void **)&sink);
    if (hr >= 0 && sink) {
        refs.hold(sink, rel_unk);
        if (tt_probe_com_iface(sink, 12, true)) {
            UINT id = 0;
            n->GetUINT32(MF_TOPONODE_STREAMID, &id);
            { tt::AppCall app; hr = sink->GetStreamSinkById(id, out); }
            if (hr < 0) {
                *out = nullptr;
                { tt::AppCall app; hr = sink->AddStreamSink(id, nullptr, out); }
            }
            if (hr >= 0 && *out) {
                refs.hold(*out, rel_unk);
                if (!tt_probe_com_iface(*out, 13, true)) {
                    refs.undo(*out);
                    *out = nullptr;
                    hr = MF_E_TOPO_UNSUPPORTED;
                }
            } else {
                *out = nullptr;
                if (hr >= 0) hr = MF_E_TOPO_UNSUPPORTED;
            }
        } else {
            hr = MF_E_TOPO_UNSUPPORTED;
        }
        refs.undo(sink);
    } else if (hr >= 0) {
        hr = MF_E_TOPO_UNSUPPORTED;
    }
    if (hr >= 0) {
        n->SetObject(*out);
        n->SetUnknown(TT_TOPONODE_ACTIVATE, act);
        refs.undo(act);
        refs.give(*out);
    }
    return hr;
}

extern "C" HRESULT tt_mf_create_transform_for_topo(IMFMediaType_ *in, bool allow_decoder, bool allow_converter,
                                                   bool prefer_xvp, GUID *clsid_out, IMFTransform_ **out);

/* the media types to try on a sink: current type only if set; otherwise enumerate all */
static void sink_types(IMFMediaTypeHandler_ *h, std::vector<IMFMediaType_ *> &v, tt::CallRefs &refs, bool *enumerated_out = nullptr)
{
    if (enumerated_out) *enumerated_out = false;
    if (!tt_probe_com_iface(h, 8, true)) return;
    auto rel_mt = [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); };
    IMFMediaType_ *t = nullptr;
    HRESULT cur_hr;
    { tt::AppCall app; cur_hr = h->GetCurrentMediaType(&t); }
    if (cur_hr >= 0 && t) {
        if (tt_probe_com_iface(t, 33, true) && tt::try_vec_grow(v, v.size() + 1)) {
            refs.hold(t, rel_mt);
            v.push_back(t);
        } else {
            tt::com_release_safe(t);
        }
        return;
    }
    if (cur_hr == E_FAIL || cur_hr == (HRESULT)0xC00D6D60 /* MF_E_TRANSFORM_TYPE_NOT_SET */) return;   /* sink explicitly has no media types to enumerate */
    if (enumerated_out) *enumerated_out = true;
    for (DWORD i = 0; i < 64; i++) {
        t = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = h->GetMediaTypeByIndex(i, &t); }
        if (hr < 0 || !t) break;
        if (tt_probe_com_iface(t, 33, true) && tt::try_vec_grow(v, v.size() + 1)) {
            refs.hold(t, rel_mt);
            v.push_back(t);
        } else {
            tt::com_release_safe(t);
        }
    }
}

class TopoLoader final : public tt::Com<TopoLoader, IMFTopoLoader_> {
    static constexpr GUID MF_TOPONODE_CONNECT_METHOD_ = { 0x494bbcf1, 0xb031, 0x4e38, { 0x97, 0xc4, 0xd5, 0x42, 0x2d, 0xd6, 0x18, 0xdc } };
    static constexpr GUID MF_TOPONODE_MARKIN_HERE_ = { 0x494bbd00, 0xb031, 0x4e38, { 0x97, 0xc4, 0xd5, 0x42, 0x2d, 0xd6, 0x18, 0xdc } };
    static constexpr GUID MF_TOPONODE_MARKOUT_HERE_ = { 0x494bbd01, 0xb031, 0x4e38, { 0x97, 0xc4, 0xd5, 0x42, 0x2d, 0xd6, 0x18, 0xdc } };
    static constexpr GUID MF_TOPOLOGY_ENUMERATE_SOURCE_TYPES_ = { 0x6248c36d, 0x5d0b, 0x4f40, { 0xa0, 0xbb, 0xb0, 0xb3, 0x05, 0xf7, 0x76, 0x98 } };
    static constexpr GUID MF_TOPOLOGY_ENABLE_XVP_FOR_PLAYBACK_ = { 0x1967731f, 0xcd78, 0x42fc, { 0xb0, 0x26, 0x09, 0x92, 0xa5, 0x6e, 0x56, 0x93 } };
    static constexpr GUID MF_TOPOLOGY_DXVA_MODE_ = { 0x1e8d34f6, 0xf5ab, 0x4e23, { 0xbb, 0x88, 0x87, 0x4a, 0xa3, 0xa1, 0xa7, 0x4d } };
    static constexpr GUID MF_SA_D3D_AWARE_ = { 0xeaa35c29, 0x775e, 0x488e, { 0x9b, 0x61, 0xb3, 0x28, 0x3e, 0x49, 0x58, 0x3b } };
    static constexpr GUID MF_SA_D3D11_AWARE_ = { 0x206b4fc8, 0xfcf9, 0x4c51, { 0xaf, 0xe3, 0x97, 0x64, 0x36, 0x9e, 0x33, 0xa0 } };
    static constexpr GUID MR_VIDEO_ACCELERATION_SERVICE_ = { 0xefef5175, 0x5c7d, 0x4ce2, { 0xbb, 0xbd, 0x34, 0xff, 0x8b, 0xca, 0x65, 0x54 } };
    static constexpr GUID IID_IDirect3DDeviceManager9_ = { 0xa0cade0f, 0x06d5, 0x4cf4, { 0xa1, 0xc7, 0xf3, 0xcd, 0xd7, 0x25, 0xaa, 0x75 } };
    static constexpr GUID IID_IMFDXGIDeviceManager_ = { 0xeb533d5d, 0x2db6, 0x40f8, { 0x97, 0xa9, 0x49, 0x46, 0x92, 0x01, 0x4f, 0x07 } };
    static constexpr HRESULT MF_E_TRANSFORM_NOT_POSSIBLE_ = (HRESULT)0xC00D6D6F;
    static constexpr DWORD MF_CONNECT_DIRECT_ = 0x0;
    static constexpr DWORD MF_CONNECT_ALLOW_CONVERTER_ = 0x1;
    static constexpr DWORD MF_CONNECT_ALLOW_DECODER_ = 0x3;
    static constexpr DWORD MF_CONNECT_RESOLVE_INDEPENDENT_ = 0x4;
    static constexpr DWORD MF_CONNECT_AS_OPTIONAL_ = 0x10000;
    static constexpr DWORD MF_CONNECT_AS_OPTIONAL_BRANCH_ = 0x20000;

    struct LoadCtx {
        Topology *topo = nullptr;
        bool optional_rejected = false;
        bool xvp_on = false;
        std::vector<Node *> visiting;
    };

    static UINT32 node_connect_method(Node *n)
    {
        UINT32 m = MF_CONNECT_ALLOW_DECODER_;
        if (n) n->GetUINT32(MF_TOPONODE_CONNECT_METHOD_, &m);
        return m;
    }
    static bool is_optional_node(Node *n)
    {
        return n && n->type_ == MF_TOPOLOGY_TRANSFORM_NODE &&
               (node_connect_method(n) & (MF_CONNECT_AS_OPTIONAL_ | MF_CONNECT_AS_OPTIONAL_BRANCH_)) != 0;
    }
    static bool is_converter_clsid(const GUID &g)
    {
        return guid_eq(g, CLSID_CColorConvertDMO) || guid_eq(g, CLSID_CResamplerMediaObject) || guid_eq(g, CLSID_VideoProcessorMFT);
    }
    static IMFMediaType_ *clone_with_frame_size(IMFMediaType_ *want, IMFMediaType_ *src_ref)
    {
        if (!src_ref || !tt_probe_com_iface(src_ref, 9, true) || !tt_probe_com_iface(want, 33, true)) return nullptr;
        ULONGLONG src_fs = 0, want_fs = 0;
        HRESULT shr, whr;
        shr = mfs_get_u64(src_ref, MF_MT_FRAME_SIZE, &src_fs);
        if (shr < 0 || !(src_fs >> 32) || !(UINT)src_fs) return nullptr;
        whr = mfs_get_u64(want, MF_MT_FRAME_SIZE, &want_fs);
        if (whr >= 0 && (want_fs >> 32) && (UINT)want_fs) return nullptr;
        IMFMediaType_ *c = nullptr;
        if (tt_mf_create_media_type(&c) < 0 || !c) return nullptr;
        { tt::AppCall app; want->CopyAllItems(c); }
        c->SetUINT64(MF_MT_FRAME_SIZE, src_fs);
        return c;
    }
public:
    static bool unlock_async_mft(IMFTransform_ *t)
    {
        if (!tt_probe_com_iface(t, 10, true)) return false;
        static constexpr GUID MF_TRANSFORM_ASYNC_ = { 0xf81a699a, 0x649a, 0x497d, { 0x8c, 0x73, 0x29, 0xf8, 0xfe, 0xd6, 0xad, 0x7a } };
        static constexpr GUID MF_TRANSFORM_ASYNC_UNLOCK_ = { 0xe5666d6b, 0x3422, 0x4eb6, { 0xa4, 0x21, 0xda, 0x7d, 0xb1, 0xf8, 0xe2, 0x07 } };
        IMFAttributes_ *a = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = t->GetAttributes(&a); }
        if (hr < 0 || !a) return false;
        tt::CallRefs refs;
        refs.hold(a, [](void *p) { tt::com_release_safe(static_cast<IMFAttributes_ *>(p)); });
        if (!tt_probe_com_iface(a, 33, true)) return false;
        UINT32 async = 0;
        mfs_get_u32(a, MF_TRANSFORM_ASYNC_, &async);
        if (async) mfs_set_u32(a, MF_TRANSFORM_ASYNC_UNLOCK_, 1);
        return async != 0;
    }
    static HRESULT get_node_transform(Node *n, IMFTransform_ **out)
    {
        *out = nullptr;
        tt::IUnknown *obj = nullptr;
        if (n->GetObject(&obj) < 0 || !tt_probe_com_iface(obj, 3, true)) return MF_E_TOPO_UNSUPPORTED;
        tt::CallRefs refs;
        auto rel = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
        refs.hold(obj, rel);
        IMFTransform_ *t = nullptr;
        HRESULT hr;
        hr = mfs_qi(obj, IID_IMFTransform, (void **)&t);
        if (hr >= 0 && t) refs.hold(t, rel);
        if (hr < 0) {
            IMFActivate_ *act = nullptr;
            HRESULT ahr;
            ahr = mfs_qi(obj, IID_IMFActivate, (void **)&act);
            if (ahr >= 0 && act) {
                refs.hold(act, rel);
                if (probe_activate(act)) {
                    hr = mfs_activate(act, IID_IMFTransform, (void **)&t);
                    if (hr >= 0 && t) {
                        refs.hold(t, rel);
                        if (tt_probe_com_iface(t, 26, true)) n->SetObject(t);
                        else {
                            refs.undo(t);
                            t = nullptr;
                            hr = MF_E_TOPO_UNSUPPORTED;
                        }
                    }
                }
                refs.undo(act);
            }
        }
        refs.undo(obj);
        if (hr < 0 || !t || !tt_probe_com_iface(t, 26, true)) return MF_E_TOPO_UNSUPPORTED;
        unlock_async_mft(t);
        refs.give(t);
        *out = t;
        return S_OK;
    }
    static bool try_set_output_matching_want(IMFTransform_ *t, IMFMediaType_ *src_ref, IMFMediaType_ *want, IMFMediaType_ **full_out)
    {
        *full_out = nullptr;
        if (!tt_probe_com_iface(t, 19, true)) return false;
        auto rel_mt = [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); };
        IMFMediaType_ *cloned = clone_with_frame_size(want, src_ref);
        tt::UnwindUndo cloned_u(cloned, rel_mt);
        IMFMediaType_ *cand = cloned ? cloned : want;
        IMFMediaType_ *matched = nullptr;
        tt::UnwindUndo matched_u(nullptr, rel_mt);
        HRESULT shr;
        { tt::AppCall app; shr = t->SetOutputType(0, cand, 0); }
        if (shr >= 0) {
            IMFMediaType_ *full = nullptr;
            HRESULT ghr;
            { tt::AppCall app; ghr = t->GetOutputCurrentType(0, &full); }
            if (ghr >= 0 && full) {
                matched_u.held(full);
                if (tt_probe_com_iface(full, 33, true) && type_covers(want, full)) {
                    matched = full;
                } else {
                    matched_u.held(nullptr);
                    tt::com_release_safe(full);
                }
            }
        }
        if (cloned) { cloned_u.end(); cloned->Release(); }
        if (matched) { matched_u.end(); *full_out = matched; return true; }
        /* Partial target types (e.g. SampleGrabberSink audio Float/2ch without sr/ba/abps): match against MFT's available outputs. */
        for (DWORD ai = 0; ai < 32; ai++) {
            IMFMediaType_ *avail = nullptr;
            HRESULT ahr;
            { tt::AppCall app; ahr = t->GetOutputAvailableType(0, ai, &avail); }
            if (ahr < 0 || !avail) break;
            tt::UnwindUndo avail_u(avail, rel_mt);
            if (tt_probe_com_iface(avail, 33, true) && type_covers(want, avail)) {
                HRESULT set_hr;
                { tt::AppCall app; set_hr = t->SetOutputType(0, avail, 0); }
                if (set_hr >= 0) {
                    IMFMediaType_ *full = nullptr;
                    HRESULT ghr;
                    { tt::AppCall app; ghr = t->GetOutputCurrentType(0, &full); }
                    if (ghr >= 0 && full) {
                        matched_u.held(full);
                        if (tt_probe_com_iface(full, 33, true) && type_covers(want, full)) {
                            matched = full;
                        } else {
                            matched_u.held(nullptr);
                            tt::com_release_safe(full);
                        }
                    }
                }
            }
            avail_u.end();
            tt::com_release_safe(avail);
            if (matched) { matched_u.end(); *full_out = matched; return true; }
        }
        return false;
    }
    /* Builds candidate ordering for sink target types (prefers same subtype as `prefer_sub` for audio; reverse for multi-type video). */
    static std::vector<size_t> sink_order(const std::vector<IMFMediaType_ *> &sinks, bool video, const GUID *prefer_sub)
    {
        std::vector<size_t> ord;
        if (sinks.empty() || !tt::try_vec_grow(ord, sinks.size())) return ord;
        if (video && sinks.size() > 1) {
            for (size_t k = sinks.size(); k-- > 0;) ord.push_back(k);
            return ord;
        }
        if (prefer_sub) {
            for (size_t k = 0; k < sinks.size(); k++) {
                GUID s = {};
                if (mfs_get_guid(sinks[k], MF_MT_SUBTYPE, &s) >= 0 && guid_eq(s, *prefer_sub)) ord.push_back(k);
            }
        }
        for (size_t k = 0; k < sinks.size(); k++) {
            bool already = false;
            for (size_t x : ord) if (x == k) { already = true; break; }
            if (!already) ord.push_back(k);
        }
        return ord;
    }
    static bool is_uncompressed_video_sub(const GUID &sub)
    {
        static constexpr GUID UYVY_ = { 0x59565955, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
        static constexpr GUID YVYU_ = { 0x55595659, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
        static constexpr GUID AYUV_ = { 0x56555941, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
        static constexpr GUID RGB565_ = { 0x17, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
        static constexpr GUID RGB555_ = { 0x18, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
        static constexpr GUID RGB8_ = { 0x29, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
        static constexpr GUID DMO_RGB32_ = { 0x16, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
        return guid_eq(sub, MFVideoFormat_I420) || guid_eq(sub, MFVideoFormat_IYUV) ||
               guid_eq(sub, MFVideoFormat_NV12) || guid_eq(sub, MFVideoFormat_YV12) ||
               guid_eq(sub, MFVideoFormat_YUY2) || guid_eq(sub, MFVideoFormat_RGB32) ||
               guid_eq(sub, MFVideoFormat_ARGB32) || guid_eq(sub, MFVideoFormat_RGB24) ||
               guid_eq(sub, UYVY_) || guid_eq(sub, YVYU_) || guid_eq(sub, AYUV_) ||
               guid_eq(sub, RGB565_) || guid_eq(sub, RGB555_) || guid_eq(sub, RGB8_) ||
               guid_eq(sub, DMO_RGB32_);
    }
    /* Tries 1-hop or 2-hop (decoder + converter) transform from `type` to one of `targets` (with optional sink handler `h` for IsMediaTypeSupported). */
    HRESULT resolve_transforms(LoadCtx &ctx, Node *up, DWORD up_out, IMFMediaType_ *type, Node *down, DWORD in,
                               bool allow_decoder, bool allow_converter,
                               const std::vector<IMFMediaType_ *> &targets, IMFMediaTypeHandler_ *sink_h,
                               IMFTransform_ *down_t, bool *out_matched_direct = nullptr,
                               Node **last_inserted_out = nullptr, IMFMediaType_ **final_type_out = nullptr)
    {
        if (out_matched_direct) *out_matched_direct = false;
        if (last_inserted_out) *last_inserted_out = up;
        if (final_type_out) *final_type_out = nullptr;

        GUID maj = {}, sub = {};
        mfs_get_guid(type, MF_MT_MAJOR_TYPE, &maj);
        mfs_get_guid(type, MF_MT_SUBTYPE, &sub);
        bool is_video = guid_eq(maj, MFMediaType_Video);
        BOOL compressed = FALSE;
        if (!is_video) {
            compressed = !(guid_eq(sub, MFAudioFormat_PCM) || guid_eq(sub, MFAudioFormat_Float));
        } else {
            compressed = !is_uncompressed_video_sub(sub);
        }

        auto accept_on_down = [&](IMFMediaType_ *cand) -> bool {
            if (sink_h) {
                HRESULT ahr;
                { tt::AppCall app; ahr = sink_h->IsMediaTypeSupported(cand, nullptr); }
                if (ahr < 0) return false;
                down->SetInputPrefType(in, cand);
                return true;
            }
            if (down_t) {
                HRESULT ahr;
                { tt::AppCall app; ahr = down_t->SetInputType(in, cand, 0); }
                return ahr >= 0;
            }
            return false;
        };

        /* Case 1: compressed input */
        if (compressed) {
            if (!allow_decoder) {
                return allow_converter ? MF_E_TRANSFORM_NOT_POSSIBLE_ : MF_E_INVALIDMEDIATYPE;
            }
            GUID dec_clsid = {};
            IMFTransform_ *dec = nullptr;
            HRESULT hr = tt_mf_create_transform_for_topo(type, true, false, false, &dec_clsid, &dec);
            if (hr < 0 || !dec) return MF_E_TOPO_CODEC_NOT_FOUND;
            tt::CallRefs rrefs;
            rrefs.hold(dec, [](void *p) { tt::com_release_safe(static_cast<IMFTransform_ *>(p)); });

            /* 1a: Try direct 1-hop decoder -> down */
            for (size_t idx : sink_order(targets, is_video, nullptr)) {
                IMFMediaType_ *want = targets[idx];
                IMFMediaType_ *full = nullptr;
                if (try_set_output_matching_want(dec, type, want, &full)) {
                    rrefs.hold(full, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                    if (accept_on_down(full)) {
                        rrefs.give(dec);
                        Node *dec_node = nullptr;
                        hr = insert(ctx, up, up_out, down, in, dec, type, &dec_clsid, true, &dec_node);
                        if (hr >= 0) {
                            if (last_inserted_out) *last_inserted_out = dec_node;
                            if (final_type_out) { rrefs.give(full); *final_type_out = full; }
                        }
                        return hr;
                    }
                    rrefs.undo(full);
                }
            }
            /* Also try decoder's available output types directly if sink has no enumerated types (support_any) or direct match */
            if (targets.empty() && sink_h) {
                for (DWORD i = 0; i < 16; i++) {
                    IMFMediaType_ *avail = nullptr;
                    if (dec->GetOutputAvailableType(0, i, &avail) < 0 || !avail) break;
                    rrefs.hold(avail, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                    if (dec->SetOutputType(0, avail, 0) >= 0) {
                        IMFMediaType_ *full = nullptr;
                        if (dec->GetOutputCurrentType(0, &full) >= 0 && full) {
                            rrefs.hold(full, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                            if (accept_on_down(full)) {
                                rrefs.give(dec);
                                Node *dec_node = nullptr;
                                hr = insert(ctx, up, up_out, down, in, dec, type, &dec_clsid, true, &dec_node);
                                if (hr >= 0) {
                                    if (last_inserted_out) *last_inserted_out = dec_node;
                                    if (final_type_out) { rrefs.give(full); *final_type_out = full; }
                                }
                                return hr;
                            }
                            rrefs.undo(full);
                        }
                    }
                    rrefs.undo(avail);
                }
            }

            /* 1b: 2-hop decoder -> converter -> down */
            if (allow_converter) {
                for (DWORD di = 0; di < 16; di++) {
                    IMFMediaType_ *dec_avail = nullptr;
                    if (dec->GetOutputAvailableType(0, di, &dec_avail) < 0 || !dec_avail) break;
                    if (dec->SetOutputType(0, dec_avail, 0) < 0) { dec_avail->Release(); continue; }
                    IMFMediaType_ *dec_out = nullptr;
                    dec->GetOutputCurrentType(0, &dec_out);
                    dec_avail->Release();
                    if (!dec_out) continue;
                    rrefs.hold(dec_out, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });

                    GUID dec_out_sub = {};
                    mfs_get_guid(dec_out, MF_MT_SUBTYPE, &dec_out_sub);

                    GUID conv_clsid = {};
                    IMFTransform_ *conv = nullptr;
                    if (tt_mf_create_transform_for_topo(dec_out, false, true, ctx.xvp_on, &conv_clsid, &conv) >= 0 && conv) {
                        rrefs.hold(conv, [](void *p) { tt::com_release_safe(static_cast<IMFTransform_ *>(p)); });
                        for (size_t idx : sink_order(targets, is_video, is_video ? nullptr : &dec_out_sub)) {
                            IMFMediaType_ *want = targets[idx];
                            IMFMediaType_ *full = nullptr;
                            if (try_set_output_matching_want(conv, dec_out, want, &full)) {
                                rrefs.hold(full, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                                if (accept_on_down(full)) {
                                    if (!is_video) {
                                        IMFMediaType_ *conv_in = nullptr;
                                        if (conv->GetInputCurrentType(0, &conv_in) >= 0 && conv_in) {
                                            dec->SetOutputType(0, conv_in, 0);
                                            conv_in->Release();
                                        }
                                    }
                                    rrefs.give(dec);
                                    Node *dec_node = nullptr, *conv_node = nullptr;
                                    hr = insert(ctx, up, up_out, down, in, dec, type, &dec_clsid, true, &dec_node);
                                    if (hr >= 0) {
                                        rrefs.give(conv);
                                        hr = insert(ctx, dec_node, 0, down, in, conv, dec_out, &conv_clsid, false, &conv_node);
                                    }
                                    if (hr >= 0) {
                                        if (last_inserted_out) *last_inserted_out = conv_node;
                                        if (final_type_out) { rrefs.give(full); *final_type_out = full; }
                                    }
                                    return hr;
                                }
                                rrefs.undo(full);
                            }
                        }
                        rrefs.undo(conv);
                    }
                    rrefs.undo(dec_out);
                }
            }
            return MF_E_TOPO_CODEC_NOT_FOUND;
        }

        /* Case 2: uncompressed input -> converter */
        if (!allow_converter) return MF_E_INVALIDMEDIATYPE;
        GUID conv_clsid = {};
        IMFTransform_ *conv = nullptr;
        HRESULT hr = tt_mf_create_transform_for_topo(type, false, true, ctx.xvp_on, &conv_clsid, &conv);
        if (hr < 0 || !conv) return MF_E_TOPO_CODEC_NOT_FOUND;
        tt::CallRefs rrefs;
        rrefs.hold(conv, [](void *p) { tt::com_release_safe(static_cast<IMFTransform_ *>(p)); });

        if (!targets.empty()) {
            for (size_t idx : sink_order(targets, is_video, nullptr)) {
                IMFMediaType_ *want = targets[idx];
                IMFMediaType_ *full = nullptr;
                if (try_set_output_matching_want(conv, type, want, &full)) {
                    rrefs.hold(full, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                    if (accept_on_down(full)) {
                        rrefs.give(conv);
                        Node *conv_node = nullptr;
                        hr = insert(ctx, up, up_out, down, in, conv, type, &conv_clsid, false, &conv_node);
                        if (hr >= 0) {
                            if (last_inserted_out) *last_inserted_out = conv_node;
                            if (final_type_out) { rrefs.give(full); *final_type_out = full; }
                        }
                        return hr;
                    }
                    rrefs.undo(full);
                }
            }
        } else if (sink_h) {
            /* Sink has no enumerated types (e.g. support_any with invalid_type == input): try converter's own output types */
            for (DWORD i = 0; i < 32; i++) {
                IMFMediaType_ *avail = nullptr;
                if (conv->GetOutputAvailableType(0, i, &avail) < 0 || !avail) break;
                rrefs.hold(avail, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                IMFMediaType_ *full = nullptr;
                if (try_set_output_matching_want(conv, type, avail, &full)) {
                    rrefs.hold(full, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                    if (accept_on_down(full)) {
                        rrefs.give(conv);
                        Node *conv_node = nullptr;
                        hr = insert(ctx, up, up_out, down, in, conv, type, &conv_clsid, false, &conv_node);
                        if (hr >= 0) {
                            if (last_inserted_out) *last_inserted_out = conv_node;
                            if (final_type_out) { rrefs.give(full); *final_type_out = full; }
                        }
                        return hr;
                    }
                    rrefs.undo(full);
                }
                rrefs.undo(avail);
            }
            return MF_E_INVALIDMEDIATYPE;
        }
        return MF_E_TOPO_CODEC_NOT_FOUND;
    }

    /* Try to splice an optional transform node `opt` directly between `prev` (outputting `prev_type`) and `down` (no converter/decoder). */
    bool try_splice_optional(Node *prev, DWORD prev_out, IMFMediaType_ *prev_type, Node *opt, Node *down, DWORD down_in,
                             IMFMediaType_ **new_type_out)
    {
        *new_type_out = nullptr;
        IMFTransform_ *opt_t = nullptr;
        if (get_node_transform(opt, &opt_t) < 0 || !opt_t) return false;
        tt::CallRefs refs;
        refs.hold(opt_t, [](void *p) { tt::com_release_safe(static_cast<IMFTransform_ *>(p)); });

        /* Get downstream acceptor */
        IMFMediaTypeHandler_ *sink_h = nullptr;
        IMFTransform_ *down_t = nullptr;
        if (down->type_ == MF_TOPOLOGY_OUTPUT_NODE) {
            tt::IUnknown *obj = nullptr;
            IMFStreamSink_ *ss = nullptr;
            if (down->GetObject(&obj) >= 0 && obj) {
                refs.hold(obj, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                if (tt_probe_com_iface(obj, 3, true)) {
                    HRESULT qhr;
                    qhr = mfs_qi(obj, IID_IMFStreamSink, (void **)&ss);
                    if (qhr >= 0 && ss) {
                        refs.hold(ss, [](void *p) { tt::com_release_safe(static_cast<IMFStreamSink_ *>(p)); });
                        if (tt_probe_com_iface(ss, 13, true)) {
                            HRESULT hhr;
                            { tt::AppCall app; hhr = ss->GetMediaTypeHandler(&sink_h); }
                            if (hhr < 0) sink_h = nullptr;
                            else if (sink_h) {
                                refs.hold(sink_h, [](void *p) { tt::com_release_safe(static_cast<IMFMediaTypeHandler_ *>(p)); });
                                if (!tt_probe_com_slots(sink_h, { 3 })) { refs.undo(sink_h); sink_h = nullptr; }
                            }
                        }
                        refs.undo(ss);
                    }
                }
                refs.undo(obj);
            }
        } else if (down->type_ == MF_TOPOLOGY_TRANSFORM_NODE) {
            if (get_node_transform(down, &down_t) >= 0 && down_t)
                refs.hold(down_t, [](void *p) { tt::com_release_safe(static_cast<IMFTransform_ *>(p)); });
        }

        bool in_accepted = false;
        auto try_with_in_type = [&](IMFMediaType_ *in_mt) -> bool {
            HRESULT shr;
            { tt::AppCall app; shr = opt_t->SetInputType(0, in_mt, 0); }
            if (shr < 0) return false;
            in_accepted = true;
            for (DWORD oi = 0; oi < 32; oi++) {
                IMFMediaType_ *ot = nullptr;
                HRESULT ohr;
                { tt::AppCall app; ohr = opt_t->GetOutputAvailableType(0, oi, &ot); }
                if (ohr < 0 || !ot) break;
                refs.hold(ot, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                HRESULT sohr;
                { tt::AppCall app; sohr = opt_t->SetOutputType(0, ot, 0); }
                if (sohr >= 0) {
                    IMFMediaType_ *cur_ot = nullptr;
                    HRESULT ghr;
                    { tt::AppCall app; ghr = opt_t->GetOutputCurrentType(0, &cur_ot); }
                    if (ghr < 0 || !cur_ot) {
                        if (tt_probe_com_iface(ot, 3, true)) { tt::AppCall app; ot->AddRef(); }
                        cur_ot = ot;
                    }
                    refs.hold(cur_ot, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                    bool down_ok = false;
                    if (sink_h) {
                        HRESULT ihr;
                        { tt::AppCall app; ihr = sink_h->IsMediaTypeSupported(cur_ot, nullptr); }
                        if (ihr >= 0) {
                            down->SetInputPrefType(down_in, cur_ot);
                            down_ok = true;
                        }
                    } else if (down_t) {
                        HRESULT dhr;
                        { tt::AppCall app; dhr = down_t->SetInputType(down_in, cur_ot, 0); }
                        down_ok = (dhr >= 0);
                    }
                    if (down_ok) {
                        prev->ConnectOutput(prev_out, opt, 0);
                        opt->ConnectOutput(0, down, down_in);
                        refs.give(cur_ot);
                        *new_type_out = cur_ot;
                        refs.undo(ot);
                        return true;
                    }
                    refs.undo(cur_ot);
                }
                refs.undo(ot);
            }
            return false;
        };

        bool ok = try_with_in_type(prev_type);
        /* Only enumerate prev's alternate output types if opt rejected prev_type on input. */
        if (!ok && !in_accepted && prev->type_ == MF_TOPOLOGY_TRANSFORM_NODE) {
            IMFTransform_ *prev_t = nullptr;
            if (get_node_transform(prev, &prev_t) >= 0 && prev_t) {
                refs.hold(prev_t, [](void *p) { tt::com_release_safe(static_cast<IMFTransform_ *>(p)); });
                tt::BoxVec<IMFMediaType_ *> prev_outs;
                if (prev_outs.v) {
                    for (DWORD i = 0; i < 32; i++) {
                        IMFMediaType_ *mt = nullptr;
                        HRESULT phr;
                        { tt::AppCall app; phr = prev_t->GetOutputAvailableType(prev_out, i, &mt); }
                        if (phr < 0 || !mt) break;
                        refs.hold(mt, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                        if (!tt::try_vec_grow(*prev_outs.v, prev_outs.v->size() + 1u)) break;
                        prev_outs.v->push_back(mt);
                    }
                    for (IMFMediaType_ *mt : *prev_outs.v) {
                        if (!ok) {
                            HRESULT phr;
                            { tt::AppCall app; phr = prev_t->SetOutputType(prev_out, mt, 0); }
                            if (phr >= 0 && try_with_in_type(mt)) ok = true;
                        }
                    }
                }
                if (!ok) { tt::AppCall app; prev_t->SetOutputType(prev_out, prev_type, 0); }
            }
        }
        return ok;
    }

    /* connects up(type) -> down input `in`, resolving down and everything after it */
    HRESULT connect(LoadCtx &ctx, Node *up, DWORD up_out, IMFMediaType_ *type, Node *down, DWORD in, bool direct_only = false)
    {
        /* Collect any contiguous chain of optional transform nodes sitting between `up` and the next required node. */
        std::vector<Node *> opt_chain;
        Node::LinkVec opt_saved_lv;
        if (!opt_saved_lv.v) return E_OUTOFMEMORY;
        auto &opt_saved_out = *opt_saved_lv.v;
        Node *req = down;
        DWORD req_in = in;
        while (is_optional_node(req)) {
            if (req == up || std::find(opt_chain.begin(), opt_chain.end(), req) != opt_chain.end() ||
                std::find(ctx.visiting.begin(), ctx.visiting.end(), req) != ctx.visiting.end() ||
                opt_chain.size() >= ctx.topo->nodes_.size())
                return MF_E_TOPO_UNSUPPORTED;
            Node *nxt = nullptr;
            DWORD nxt_in = 0;
            if (!req->get_output_ref(0, &nxt, &nxt_in)) return MF_E_TOPO_UNSUPPORTED;
            if (!tt::try_vec_grow(opt_chain, opt_chain.size() + 1u) ||
                !tt::try_vec_grow(opt_saved_out, opt_saved_out.size() + 1u)) {
                nxt->Release();
                return E_OUTOFMEMORY;
            }
            opt_chain.push_back(req);
            opt_saved_out.push_back({ nxt, nxt_in });
            req_in = nxt_in;
            req = nxt;
        }
        if (req == up || std::find(ctx.visiting.begin(), ctx.visiting.end(), req) != ctx.visiting.end() ||
            std::find(opt_chain.begin(), opt_chain.end(), req) != opt_chain.end())
            return MF_E_TOPO_UNSUPPORTED;
        auto restore_optional_chain = [&]() {
            if (opt_chain.empty()) return;
            up->ConnectOutput(up_out, opt_chain[0], in);
            for (size_t k = 0; k < opt_chain.size(); k++)
                opt_chain[k]->ConnectOutput(0, opt_saved_out[k].node, opt_saved_out[k].index);
        };
        if (!opt_chain.empty()) {
            /* Temporarily bypass optional nodes: connect up directly to req */
            up->ConnectOutput(up_out, req, req_in);
            for (Node *o : opt_chain) o->disconnect_all();
        }
        down = req;
        in = req_in;

        if (!tt::try_vec_grow(ctx.visiting, ctx.visiting.size() + 1u)) {
            restore_optional_chain();
            return E_OUTOFMEMORY;
        }
        ctx.visiting.push_back(down);
        struct VisitGuard {
            std::vector<Node *> &v;
            ~VisitGuard() { v.pop_back(); }
        } visit_guard{ ctx.visiting };

        auto finish_optional_chain = [&](Node *prev, DWORD prev_out, IMFMediaType_ *edge_type) {
            if (opt_chain.empty()) return;
            IMFMediaType_ *cur_type = edge_type;
            cur_type->AddRef();
            Node *cur_prev = prev;
            DWORD cur_prev_out = prev_out;
            for (Node *o : opt_chain) {
                IMFMediaType_ *next_type = nullptr;
                if (try_splice_optional(cur_prev, cur_prev_out, cur_type, o, down, in, &next_type)) {
                    cur_type->Release();
                    cur_type = next_type;
                    cur_prev = o;
                    cur_prev_out = 0;
                } else {
                    ctx.topo->RemoveNode(o);
                    ctx.optional_rejected = true;
                }
            }
            cur_type->Release();
        };

        if (down->type_ == MF_TOPOLOGY_OUTPUT_NODE) {
            UINT32 sink_method = node_connect_method(down);
            if (sink_method & (MF_CONNECT_AS_OPTIONAL_ | MF_CONNECT_AS_OPTIONAL_BRANCH_)) {
                restore_optional_chain();
                return MF_E_TOPO_UNSUPPORTED;
            }
            DWORD base_m = sink_method & 0xFFFFu;
            bool allow_conv = !direct_only && (base_m == MF_CONNECT_ALLOW_CONVERTER_ || base_m == MF_CONNECT_ALLOW_DECODER_);
            bool allow_dec = !direct_only && (base_m == MF_CONNECT_ALLOW_DECODER_);

            IMFStreamSink_ *ss = nullptr;
            tt::IUnknown *obj = nullptr;
            if (down->GetObject(&obj) < 0 || !obj || !tt_probe_com_iface(obj, 3, true)) {
                if (obj) tt::com_release_safe(obj);
                restore_optional_chain();
                return MF_E_TOPO_UNSUPPORTED;
            }
            tt::CallRefs crefs;
            auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
            crefs.hold(obj, rel_unk);
            HRESULT hr;
            hr = mfs_qi(obj, IID_IMFStreamSink, (void **)&ss);
            if (hr >= 0 && ss) crefs.hold(ss, rel_unk);
            if (hr < 0 || !ss) {
                IMFActivate_ *act = nullptr;
                HRESULT ahr;
                ahr = mfs_qi(obj, IID_IMFActivate, (void **)&act);
                hr = ahr >= 0 ? MF_E_TOPO_SINK_ACTIVATES_UNSUPPORTED : MF_E_TOPO_UNSUPPORTED;
                if (ahr >= 0 && act) crefs.hold(act, rel_unk);
                restore_optional_chain();
                return hr;
            }
            crefs.undo(obj);
            if (!tt_probe_com_iface(ss, 13, true)) { restore_optional_chain(); return MF_E_TOPO_UNSUPPORTED; }
            bool is_evr = false;
            IMFGetService_ *gs = nullptr;
            HRESULT gshr;
            gshr = mfs_qi(ss, IID_IMFGetService, (void **)&gs);
            if (gshr >= 0 && gs) {
                crefs.hold(gs, [](void *p) { tt::com_release_safe(static_cast<IMFGetService_ *>(p)); });
                if (tt_probe_com_iface(gs, 4, true)) {
                    tt::IUnknown *vdc = nullptr;
                    HRESULT vhr;
                    vhr = mfs_get_service(gs, MR_VIDEO_RENDER_SERVICE, IID_IMFVideoDisplayControl, (void **)&vdc);
                    if (vhr >= 0 && vdc) {
                        is_evr = true;
                        tt::com_release_safe(vdc);
                    }
                }
                crefs.undo(gs);
            }
            if (is_evr) {
                UINT32 cur_sid = 0;
                if (down->GetUINT32(MF_TOPONODE_STREAMID, &cur_sid) < 0) {
                    DWORD sid = 0;
                    HRESULT idhr;
                    { tt::AppCall app; idhr = ss->GetIdentifier(&sid); }
                    if (idhr >= 0) down->SetUINT32(MF_TOPONODE_STREAMID, sid);
                }
            }
            IMFMediaTypeHandler_ *h = nullptr;
            { tt::AppCall app; hr = ss->GetMediaTypeHandler(&h); }
            if (hr >= 0 && h) crefs.hold(h, rel_unk);
            crefs.undo(ss);
            if (hr < 0 || !h) { restore_optional_chain(); return hr < 0 ? hr : E_FAIL; }
            if (!tt_probe_com_slots(h, { 3, 4, 5 })) { restore_optional_chain(); return MF_E_INVALIDMEDIATYPE; }
            HRESULT shhr;
            { tt::AppCall app; shhr = h->IsMediaTypeSupported(type, nullptr); }
            if (shhr >= 0) {
                crefs.undo(h);
                down->SetInputPrefType(in, type);
                if (is_evr && up->type_ == MF_TOPOLOGY_SOURCESTREAM_NODE) {
                    IMFTransform_ *copier = nullptr;
                    if (tt_MFCreateSampleCopierMFT(&copier) >= 0 && copier) {
                        if (copier->SetInputType(0, type, 0) >= 0 && copier->SetOutputType(0, type, 0) >= 0) {
                            Node *cn = nullptr;
                            HRESULT ihr = insert(ctx, up, up_out, down, in, copier, nullptr, nullptr, false, &cn);
                            if (ihr >= 0) finish_optional_chain(cn ? cn : up, 0, type);
                            else restore_optional_chain();
                            return ihr;
                        }
                        copier->Release();
                    }
                }
                finish_optional_chain(up, up_out, type);
                return S_OK;
            }
            if (!allow_conv && !allow_dec) {
                restore_optional_chain();
                return MF_E_INVALIDMEDIATYPE;
            }
            tt::BoxVec<IMFMediaType_ *> targets;
            if (!targets.v) {
                restore_optional_chain();
                return E_OUTOFMEMORY;
            }
            sink_types(h, *targets.v, crefs);
            Node *last_ins = up;
            IMFMediaType_ *final_mt = nullptr;
            hr = resolve_transforms(ctx, up, up_out, type, down, in, allow_dec, allow_conv, *targets.v, h, nullptr, nullptr, &last_ins, &final_mt);
            if (final_mt) crefs.hold(final_mt, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
            if (hr >= 0) {
                finish_optional_chain(last_ins, last_ins == up ? up_out : 0, final_mt ? final_mt : type);
            } else {
                restore_optional_chain();
            }
            return hr;
        }
        if (down->type_ == MF_TOPOLOGY_TRANSFORM_NODE) {
            IMFTransform_ *t = nullptr;
            HRESULT hr = get_node_transform(down, &t);
            if (hr < 0) { restore_optional_chain(); return hr; }
            tt::CallRefs trefs;
            trefs.hold(t, [](void *p) { tt::com_release_safe(static_cast<IMFTransform_ *>(p)); });

            UINT32 mft_method = node_connect_method(down);
            DWORD base_m = mft_method & 0xFFFFu;
            bool allow_conv = !direct_only && (base_m == MF_CONNECT_ALLOW_CONVERTER_ || base_m == MF_CONNECT_ALLOW_DECODER_);
            bool allow_dec = !direct_only && (base_m == MF_CONNECT_ALLOW_DECODER_);

            Node *prev_before_down = up;
            DWORD prev_out_idx = up_out;
            IMFMediaType_ *in_edge_mt = type;
            if (tt_probe_com_iface(in_edge_mt, 3, true)) { tt::AppCall app; in_edge_mt->AddRef(); }
            trefs.hold(in_edge_mt, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });

            IMFMediaType_ *saved_out = nullptr;
            HRESULT ghr;
            { tt::AppCall app; ghr = t->GetOutputCurrentType(0, &saved_out); }
            if (ghr < 0) saved_out = nullptr;
            if (saved_out) trefs.hold(saved_out, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });

            { tt::AppCall app; hr = t->SetInputType(in, type, 0); }
            if (hr < 0) {
                if (saved_out) { trefs.undo(saved_out); saved_out = nullptr; }
                if (direct_only) { restore_optional_chain(); return MF_E_INVALIDMEDIATYPE; }
                /* Enumerate ALL input available types of `t` (so input_enum_complete is set!) */
                tt::BoxVec<IMFMediaType_ *> mft_ins;
                if (!mft_ins.v) { restore_optional_chain(); return E_OUTOFMEMORY; }
                for (DWORD i = 0; i < 64; i++) {
                    IMFMediaType_ *avail = nullptr;
                    HRESULT ahr;
                    { tt::AppCall app; ahr = t->GetInputAvailableType(in, i, &avail); }
                    if (ahr < 0 || !avail) break;
                    trefs.hold(avail, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                    if (!tt::try_vec_grow(*mft_ins.v, mft_ins.v->size() + 1u)) { restore_optional_chain(); return E_OUTOFMEMORY; }
                    mft_ins.v->push_back(avail);
                }
                Node *last_ins = up;
                IMFMediaType_ *final_mt = nullptr;
                hr = resolve_transforms(ctx, up, up_out, type, down, in, allow_dec, allow_conv, *mft_ins.v, nullptr, t, nullptr, &last_ins, &final_mt);
                if (final_mt) trefs.hold(final_mt, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                if (hr < 0) { restore_optional_chain(); return hr; }
                prev_before_down = last_ins;
                prev_out_idx = (last_ins == up) ? up_out : 0;
                if (final_mt) { trefs.undo(in_edge_mt); in_edge_mt = final_mt; }
            } else if (saved_out) {
                IMFMediaType_ *chk_out = nullptr;
                HRESULT chr;
                { tt::AppCall app; chr = t->GetOutputCurrentType(0, &chk_out); }
                if (chr < 0 || !chk_out) {
                    tt::AppCall app;
                    t->SetOutputType(0, saved_out, 0);
                } else {
                    tt::com_release_safe(chk_out);
                }
                trefs.undo(saved_out);
                saved_out = nullptr;
            }

            /* Insert upstream optional nodes NOW (after down's input is set, BEFORE down's output is configured!). */
            finish_optional_chain(prev_before_down, prev_out_idx, in_edge_mt);
            trefs.undo(in_edge_mt);

            /* Configure each output of `down` and recurse downstream */
            Node::LinkVec down_outs_lv;
            if (!down_outs_lv.v) return E_OUTOFMEMORY;
            auto &down_outs = *down_outs_lv.v;
            down->snapshot_outputs(down_outs);
            for (DWORD o = 0; o < down_outs.size(); o++) {
                Node *next = down_outs[o].node;
                DWORD next_in = down_outs[o].index;
                if (!next) continue;

                IMFMediaType_ *cur_ot = nullptr;
                HRESULT gohr;
                { tt::AppCall app; gohr = t->GetOutputCurrentType(o, &cur_ot); }
                if (gohr >= 0 && cur_ot) {
                    trefs.hold(cur_ot, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                    hr = connect(ctx, down, o, cur_ot, next, next_in, direct_only);
                    if (hr >= 0) {
                        { tt::AppCall app; t->SetOutputType(o, cur_ot, 0); }
                        trefs.undo(cur_ot);
                        continue;
                    }
                    trefs.undo(cur_ot);
                    if (!is_optional_node(next)) return hr;
                    /* Re-loading a topology where an optional node changed our current output: re-enumerate outputs. */
                    { tt::AppCall app; t->SetOutputType(o, nullptr, 0); }
                }

                /* No current output type: enumerate output types lazily and only call SetOutputType(0) once downstream accepts. */
                bool connected = false;
                for (DWORD i = 0; i < 64; i++) {
                    IMFMediaType_ *ot = nullptr;
                    HRESULT ohr;
                    { tt::AppCall app; ohr = t->GetOutputAvailableType(o, i, &ot); }
                    if (ohr < 0 || !ot) break;
                    trefs.hold(ot, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                    HRESULT thr;
                    { tt::AppCall app; thr = t->SetOutputType(o, ot, 1 /* MFT_SET_TYPE_TEST_ONLY */); }
                    if (thr < 0) { trefs.undo(ot); continue; }
                    HRESULT chr = connect(ctx, down, o, ot, next, next_in, direct_only);
                    if (chr >= 0) {
                        /* Note: try_splice_optional may already have switched t's output type to satisfy an optional node. */
                        IMFMediaType_ *now_ot = nullptr;
                        HRESULT nhr;
                        { tt::AppCall app; nhr = t->GetOutputCurrentType(o, &now_ot); }
                        if (nhr >= 0 && now_ot) {
                            trefs.hold(now_ot, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                            { tt::AppCall app; t->SetOutputType(o, now_ot, 0); }
                            trefs.undo(now_ot);
                        } else {
                            { tt::AppCall app; t->SetOutputType(o, ot, 0); }
                        }
                        trefs.undo(ot);
                        connected = true;
                        break;
                    }
                    trefs.undo(ot);
                }
                if (!connected) return MF_E_NO_MORE_TYPES;
            }
            return S_OK;
        }
        if (down->type_ == MF_TOPOLOGY_TEE_NODE) {
            static constexpr GUID kPrimaryOutput = { 0x6304ef99, 0x16b2, 0x4ebe, { 0x9d, 0x67, 0xe4, 0xc5, 0x39, 0xb3, 0xa2, 0x59 } };
            Node::LinkVec tee_outs_lv;
            if (!tee_outs_lv.v) return E_OUTOFMEMORY;
            auto &tee_outs = *tee_outs_lv.v;
            down->snapshot_outputs(tee_outs);
            std::vector<DWORD> order;
            if (!tt::try_vec_grow(order, tee_outs.size())) {
                restore_optional_chain();
                return E_OUTOFMEMORY;
            }
            UINT32 primary = 0;
            bool has_primary = down->GetUINT32(kPrimaryOutput, &primary) >= 0;
            if (has_primary && primary < tee_outs.size() && tee_outs[primary].node)
                order.push_back(primary);
            for (DWORD o = 0; o < tee_outs.size(); o++) {
                if (has_primary && o == primary) continue;
                if (tee_outs[o].node) order.push_back(o);
            }
            if (order.empty()) {
                restore_optional_chain();
                return MF_E_TOPO_UNSUPPORTED;
            }
            bool any_ok = false;
            for (DWORD o : order) {
                Node *next = tee_outs[o].node;
                DWORD next_in = tee_outs[o].index;
                if (!next) continue;
                HRESULT hr = connect(ctx, down, o, type, next, next_in, direct_only);
                if (hr < 0) {
                    if (node_connect_method(next) & MF_CONNECT_AS_OPTIONAL_BRANCH_) {
                        down->DisconnectOutput(o);
                        ctx.optional_rejected = true;
                        continue;
                    }
                    restore_optional_chain();
                    return hr;
                }
                any_ok = true;
            }
            if (!any_ok) {
                restore_optional_chain();
                return MF_E_TOPO_UNSUPPORTED;
            }
            down->SetInputPrefType(0, type);
            finish_optional_chain(up, up_out, type);
            return S_OK;
        }
        restore_optional_chain();
        return MF_E_TOPO_UNSUPPORTED;
    }
    /* puts transform `t` (input & output types already set) between up and down */
    HRESULT insert(LoadCtx &ctx, Node *up, DWORD up_out, Node *down, DWORD in, IMFTransform_ *t, IMFMediaType_ *in_type,
                   const GUID *explicit_clsid, bool is_decoder_node, Node **inserted_out = nullptr)
    {
        if (inserted_out) *inserted_out = nullptr;
        Node *tn = Node::create(MF_TOPOLOGY_TRANSFORM_NODE);
        if (!tn) { t->Release(); return E_OUTOFMEMORY; }
        tn->SetObject(t);
        GUID mft_clsid = {};
        bool have_clsid = false;
        static constexpr GUID kGuidNull = {};
        if (explicit_clsid && !guid_eq(*explicit_clsid, kGuidNull)) {
            mft_clsid = *explicit_clsid;
            have_clsid = true;
        } else {
            IMFAttributes_ *ta = nullptr;
            if (t->GetAttributes(&ta) >= 0 && ta) {
                have_clsid = ta->GetGUID(MFT_TRANSFORM_CLSID_Attribute, &mft_clsid) >= 0;
                ta->Release();
            }
        }
        bool is_conv = !is_decoder_node || (have_clsid && is_converter_clsid(mft_clsid));
        if (have_clsid && !(ctx.xvp_on && guid_eq(mft_clsid, CLSID_VideoProcessorMFT)))
            tn->SetGUID(MF_TOPONODE_TRANSFORM_OBJECTID, mft_clsid);
        if (!is_conv) {
            tn->SetUINT32(MF_TOPONODE_DECODER, 1);
            tn->SetUINT32(MF_TOPONODE_MARKIN_HERE_, 1);
            tn->SetUINT32(MF_TOPONODE_MARKOUT_HERE_, 1);
        } else if (!have_clsid && in_type) {
            GUID maj = {};
            if (mfs_get_guid(in_type, MF_MT_MAJOR_TYPE, &maj) >= 0) {
                if (guid_eq(maj, MFMediaType_Audio)) tn->SetGUID(MF_TOPONODE_TRANSFORM_OBJECTID, CLSID_CResamplerMediaObject);
                else if (guid_eq(maj, MFMediaType_Video)) tn->SetGUID(MF_TOPONODE_TRANSFORM_OBJECTID, CLSID_CColorConvertDMO);
            }
        }
        t->Release();
        ctx.topo->AddNode(tn);
        up->ConnectOutput(up_out, tn, 0);
        tn->ConnectOutput(0, down, in);
        if (inserted_out) *inserted_out = tn;
        tn->Release();
        return S_OK;
    }

    /* D3D9 / D3D11 DXVA device manager propagation and sample copier insertion */
    void resolve_dxva(LoadCtx &ctx)
    {
        Topology *t = ctx.topo;
        UINT32 dxva_mode = 0; /* 0 = DEFAULT, 1 = NONE, 2 = FULL */
        t->GetUINT32(MF_TOPOLOGY_DXVA_MODE_, &dxva_mode);
        if (dxva_mode == 1) return; /* MFTOPOLOGY_DXVA_NONE: no D3D manager, no copier */

        std::vector<Node *> sinks;
        if (!tt::try_vec_grow(sinks, t->nodes_.size())) return;
        for (Node *n : t->nodes_) if (n->type_ == MF_TOPOLOGY_OUTPUT_NODE) sinks.push_back(n);

        for (Node *sink_node : sinks) {
            tt::CallRefs drefs;
            tt::IUnknown *sobj = nullptr;
            if (sink_node->GetObject(&sobj) < 0 || !sobj) continue;
            drefs.hold(sobj, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            if (!tt_probe_com_iface(sobj, 3, true)) continue;
            bool d3d11_aware = false, d3d9_aware = false;
            IMFAttributes_ *sattrs = nullptr;
            HRESULT qhr;
            qhr = mfs_qi(sobj, IID_IMFAttributes, (void **)&sattrs);
            if (qhr >= 0 && sattrs) {
                drefs.hold(sattrs, [](void *p) { tt::com_release_safe(static_cast<IMFAttributes_ *>(p)); });
                if (tt_probe_com_iface(sattrs, 33, true)) {
                    UINT32 v = 0;
                    HRESULT ahr;
                    ahr = mfs_get_u32(sattrs, MF_SA_D3D11_AWARE_, &v);
                    if (ahr >= 0 && v) d3d11_aware = true;
                    v = 0;
                    ahr = mfs_get_u32(sattrs, MF_SA_D3D_AWARE_, &v);
                    if (ahr >= 0 && v) d3d9_aware = true;
                }
                drefs.undo(sattrs);
            }
            tt::IUnknown *dm = nullptr;
            bool is_d3d11 = false;
            IMFGetService_ *gs = nullptr;
            if (d3d11_aware || d3d9_aware) {
                HRESULT ghr;
                ghr = mfs_qi(sobj, IID_IMFGetService, (void **)&gs);
                if (ghr >= 0 && gs) {
                    drefs.hold(gs, [](void *p) { tt::com_release_safe(static_cast<IMFGetService_ *>(p)); });
                    if (tt_probe_com_iface(gs, 4, true)) {
                        HRESULT shr = E_FAIL;
                        if (d3d11_aware) shr = mfs_get_service(gs, MR_VIDEO_ACCELERATION_SERVICE_, IID_IMFDXGIDeviceManager_, (void **)&dm);
                        if (shr >= 0 && dm) {
                            drefs.hold(dm, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                            is_d3d11 = true;
                        } else if (d3d9_aware) {
                            dm = nullptr;
                            shr = mfs_get_service(gs, MR_VIDEO_ACCELERATION_SERVICE_, IID_IDirect3DDeviceManager9_, (void **)&dm);
                            if (shr >= 0 && dm) {
                                drefs.hold(dm, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                                is_d3d11 = false;
                            } else {
                                dm = nullptr;
                            }
                        } else {
                            dm = nullptr;
                        }
                    }
                    drefs.undo(gs);
                }
            }
            drefs.undo(sobj);
            if (!dm) continue;

            /* Walk upstream from sink_node through contiguous D3D-aware transforms */
            std::vector<IMFTransform_ *> chain;
            std::vector<Node *> seen;
            if (!tt::try_vec_grow(seen, t->nodes_.size() + 1u) || !tt::try_vec_grow(chain, t->nodes_.size())) {
                drefs.undo(dm);
                continue;
            }
            seen.push_back(sink_node);
            sink_node->grab_ref();
            AutoRel<Node> cur_ref{ sink_node };
            Node *prev = nullptr;
            while (seen.size() <= t->nodes_.size() && cur_ref.p->get_input_ref(0, &prev, nullptr)) {
                AutoRel<Node> prev_ref{ prev };
                if (std::find(seen.begin(), seen.end(), prev) != seen.end()) break;
                seen.push_back(prev);
                if (prev->type_ != MF_TOPOLOGY_TRANSFORM_NODE) break;
                IMFTransform_ *pt = nullptr;
                if (get_node_transform(prev, &pt) < 0 || !pt) break;
                drefs.hold(pt, [](void *p) { tt::com_release_safe(static_cast<IMFTransform_ *>(p)); });
                bool aware = false;
                IMFAttributes_ *ta = nullptr;
                HRESULT ahr;
                { tt::AppCall app; ahr = pt->GetAttributes(&ta); }
                if (ahr >= 0 && ta) {
                    drefs.hold(ta, [](void *p) { tt::com_release_safe(static_cast<IMFAttributes_ *>(p)); });
                    if (tt_probe_com_iface(ta, 33, true)) {
                        UINT32 v = 0;
                        HRESULT uhr;
                        uhr = mfs_get_u32(ta, is_d3d11 ? MF_SA_D3D11_AWARE_ : MF_SA_D3D_AWARE_, &v);
                        if (uhr >= 0 && v) aware = true;
                    }
                    drefs.undo(ta);
                }
                if (!aware) { drefs.undo(pt); break; }
                chain.push_back(pt);
                cur_ref.reset(prev_ref.p);
                prev_ref.p = nullptr;
            }

            bool last_got_dm = false;
            if (dxva_mode == 2 /* MFTOPOLOGY_DXVA_FULL */) {
                for (size_t k = 0; k < chain.size(); k++) {
                    HRESULT hr;
                    { tt::AppCall app; hr = chain[k]->ProcessMessage(2 /* MFT_MESSAGE_SET_D3D_MANAGER */, (ULONG_PTR)dm); }
                    if (k == 0 && hr >= 0) last_got_dm = true;
                }
            }
            for (IMFTransform_ *pt : chain) drefs.undo(pt);
            drefs.undo(dm);

            /* Insert a sample copier before sink_node if preceding transform allocates samples without a D3D manager */
            Node *prev_sink = nullptr;
            DWORD prev_out = 0;
            if (!last_got_dm && sink_node->get_input_ref(0, &prev_sink, &prev_out)) {
                AutoRel<Node> prev_sink_ref{ prev_sink };
                Node *prev = prev_sink;
                if (prev->type_ == MF_TOPOLOGY_TRANSFORM_NODE) {
                    IMFTransform_ *pt = nullptr;
                    if (get_node_transform(prev, &pt) >= 0 && pt) {
                        drefs.hold(pt, [](void *p) { tt::com_release_safe(static_cast<IMFTransform_ *>(p)); });
                        MFT_OUTPUT_STREAM_INFO_ osi = {};
                        HRESULT ohr;
                        { tt::AppCall app; ohr = pt->GetOutputStreamInfo(prev_out, &osi); }
                        if (ohr >= 0 &&
                            (osi.dwFlags & 0x300u /* PROVIDES_SAMPLES | CAN_PROVIDE_SAMPLES */)) {
                            IMFMediaType_ *mt = nullptr;
                            HRESULT mhr;
                            { tt::AppCall app; mhr = pt->GetOutputCurrentType(prev_out, &mt); }
                            if (mhr >= 0 && mt) {
                                drefs.hold(mt, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                                IMFTransform_ *copier = nullptr;
                                if (tt_MFCreateSampleCopierMFT(&copier) >= 0 && copier) {
                                    if (copier->SetInputType(0, mt, 0) >= 0 && copier->SetOutputType(0, mt, 0) >= 0)
                                        insert(ctx, prev, prev_out, sink_node, 0, copier, nullptr, nullptr, false);
                                    else
                                        copier->Release();
                                }
                                drefs.undo(mt);
                            }
                        }
                        drefs.undo(pt);
                    }
                }
            }
        }
    }

public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFTopoLoader }); }
    HRESULT WINAPI Load(IMFTopology_ *in, IMFTopology_ **out, IMFTopology_ *current) override
    {
        (void)current;
        if (!in || !out || !tt::com_clear(out)) return E_POINTER;
        Topology *src = Topology::from(in);
        if (!src) return E_INVALIDARG;
        tt::CallRefs topo_refs;
        topo_refs.hold(src);
        Topology *t = Topology::create();
        if (!t) return E_OUTOFMEMORY;
        topo_refs.hold(t);
        HRESULT hr_clone = t->CloneFrom(in);
        if (hr_clone < 0) return hr_clone;
        LoadCtx ctx;
        ctx.topo = t;
        ctx.optional_rejected = false;
        UINT32 enable_xvp = 0;
        ctx.xvp_on = t->GetUINT32(MF_TOPOLOGY_ENABLE_XVP_FOR_PLAYBACK_, &enable_xvp) >= 0 && enable_xvp != 0;

        tt::BoxVec<Node *> sources_bv;
        if (!sources_bv.v || !tt::try_vec_grow(*sources_bv.v, t->nodes_.size())) return E_OUTOFMEMORY;
        auto &sources = *sources_bv.v;
        for (auto *n : t->nodes_) if (n->type_ == MF_TOPOLOGY_SOURCESTREAM_NODE) sources.push_back(n);
        HRESULT hr = sources.empty() ? MF_E_TOPO_UNSUPPORTED : S_OK;
        for (Node *n : sources) {
            if (hr < 0) break;
            tt::CallRefs lrefs;
            IMFPresentationDescriptor_ *pd = nullptr;
            IMFStreamDescriptor_ *sd = nullptr;
            if (mfs_get_unknown(n, MF_TOPONODE_PRESENTATION_DESCRIPTOR, IID_IMFPresentationDescriptor, (void **)&pd) < 0 || !pd) { hr = MF_E_TOPO_MISSING_PRESENTATION_DESCRIPTOR; break; }
            tt::com_release_safe(pd);
            if (mfs_get_unknown(n, MF_TOPONODE_STREAM_DESCRIPTOR, IID_IMFStreamDescriptor, (void **)&sd) < 0 || !sd) { hr = MF_E_TOPO_MISSING_STREAM_DESCRIPTOR; break; }
            lrefs.hold(sd, [](void *p) { if (!tt_unwind_ending) tt::com_release_safe(static_cast<IMFStreamDescriptor_ *>(p)); });
            UINT64 mstart = 0;
            if (n->GetUINT64(MF_TOPONODE_MEDIASTART, &mstart) < 0)
                n->SetUINT64(MF_TOPONODE_MEDIASTART, 0);
            IMFMediaTypeHandler_ *h = nullptr;
            HRESULT mhr = E_FAIL;
            if (tt_probe_com_slots(sd, { 34 })) { tt::AppCall app; mhr = sd->GetMediaTypeHandler(&h); }
            if (mhr >= 0 && h)
                lrefs.hold(h, [](void *p) { if (!tt_unwind_ending) tt::com_release_safe(static_cast<IMFMediaTypeHandler_ *>(p)); });
            lrefs.undo(sd);
            if (mhr < 0 || !h || !tt_probe_com_slots(h, { 5, 6, 7 })) {
                hr = MF_E_INVALIDMEDIATYPE;
                break;
            }

            UINT32 enum_src = 0;
            t->GetUINT32(MF_TOPOLOGY_ENUMERATE_SOURCE_TYPES_, &enum_src);
            UINT32 src_method = node_connect_method(n) & 0xFFFFu;

            tt::BoxVec<IMFMediaType_ *> cand_bv;
            if (!cand_bv.v) { hr = E_OUTOFMEMORY; break; }
            auto &cand_types = *cand_bv.v;
            if (enum_src) {
                for (DWORD i = 0; i < 64; i++) {
                    IMFMediaType_ *mt = nullptr;
                    HRESULT ghr;
                    { tt::AppCall app; ghr = h->GetMediaTypeByIndex(i, &mt); }
                    if (ghr < 0 || !mt) break;
                    lrefs.hold(mt, [](void *p) { if (!tt_unwind_ending) tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                    if (!tt::try_vec_grow(cand_types, cand_types.size() + 1u)) { hr = E_OUTOFMEMORY; break; }
                    cand_types.push_back(mt);
                }
                if (hr < 0) break;
            } else {
                IMFMediaType_ *mt = nullptr;
                HRESULT ghr;
                { tt::AppCall app; ghr = h->GetCurrentMediaType(&mt); }
                if (ghr >= 0 && mt) {
                    lrefs.hold(mt, [](void *p) { if (!tt_unwind_ending) tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                    if (!tt::try_vec_grow(cand_types, cand_types.size() + 1u)) { hr = E_OUTOFMEMORY; break; }
                    cand_types.push_back(mt);
                } else {
                    mt = nullptr;
                    { tt::AppCall app; ghr = h->GetMediaTypeByIndex(0, &mt); }
                    if (ghr >= 0 && mt) {
                        lrefs.hold(mt, [](void *p) { if (!tt_unwind_ending) tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                        { tt::AppCall app; h->SetCurrentMediaType(mt); }
                        if (!tt::try_vec_grow(cand_types, cand_types.size() + 1u)) { hr = E_OUTOFMEMORY; break; }
                        cand_types.push_back(mt);
                    }
                }
            }
            if (cand_types.empty()) { hr = MF_E_INVALIDMEDIATYPE; break; }

            Node::LinkVec outs_lv;
            if (!outs_lv.v) { hr = E_OUTOFMEMORY; break; }
            auto &outs = *outs_lv.v;
            n->snapshot_outputs(outs);
            bool any_out = false;
            for (const auto &lk : outs) if (lk.node) { any_out = true; break; }
            if (!any_out) {
                hr = MF_E_TOPO_UNSUPPORTED;
                break;
            }

            auto try_connect_all = [&](IMFMediaType_ *mt, bool direct_only) -> HRESULT {
                HRESULT r = S_OK;
                ctx.visiting.clear();
                if (!tt::try_vec_grow(ctx.visiting, 1u)) return E_OUTOFMEMORY;
                ctx.visiting.push_back(n);
                for (DWORD o = 0; o < outs.size() && r >= 0; o++)
                    if (outs[o].node) r = connect(ctx, n, o, mt, outs[o].node, outs[o].index, direct_only);
                ctx.visiting.clear();
                return r;
            };

            HRESULT branch_hr = MF_E_INVALIDMEDIATYPE;
            if (enum_src && src_method != MF_CONNECT_RESOLVE_INDEPENDENT_ && cand_types.size() > 1) {
                /* First try direct connection across all enumerated source types, then full resolution */
                for (IMFMediaType_ *mt : cand_types) {
                    branch_hr = try_connect_all(mt, true);
                    if (branch_hr >= 0) { { tt::AppCall app; h->SetCurrentMediaType(mt); } break; }
                }
                if (branch_hr < 0) {
                    for (IMFMediaType_ *mt : cand_types) {
                        branch_hr = try_connect_all(mt, false);
                        if (branch_hr >= 0) { { tt::AppCall app; h->SetCurrentMediaType(mt); } break; }
                    }
                }
            } else {
                for (IMFMediaType_ *mt : cand_types) {
                    branch_hr = try_connect_all(mt, false);
                    if (branch_hr >= 0) {
                        if (enum_src) { tt::AppCall app; h->SetCurrentMediaType(mt); }
                        break;
                    }
                }
            }
            if (branch_hr < 0 && enum_src && branch_hr == MF_E_INVALIDMEDIATYPE)
                branch_hr = MF_E_NO_MORE_TYPES;
            hr = branch_hr;
        }
        if (hr >= 0) resolve_dxva(ctx);
        if (hr < 0) return hr;
        t->SetUINT32(MF_TOPOLOGY_RESOLUTION_STATUS, ctx.optional_rejected ? 1u /* MF_OPTIONAL_NODE_REJECTED_MEDIA_TYPE */ : 0u /* MF_TOPOLOGY_RESOLUTION_SUCCEEDED */);
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IMFTopology_ *>(t))) return E_POINTER;
        topo_refs.give(t);
        return S_OK;
    }
};
}   /* namespace */

static WINAPI HRESULT tt_MFCreateTopoLoader(IMFTopoLoader_ **out)
{
    if (!tt::com_clear(out)) { tt_set_last_error(0); return E_POINTER; }
    TopoLoader *tl = new (std::nothrow) TopoLoader;
    return tt::com_publish_owned(out, static_cast<IMFTopoLoader_ *>(tl), tl);
}

/* ================================================================== clocks */

struct IMFTimer_ : tt::IUnknown {
    virtual HRESULT WINAPI SetTimer(DWORD flags, LONGLONG time, IMFAsyncCallback_ *cb, tt::IUnknown *state, tt::IUnknown **key) = 0;
    virtual HRESULT WINAPI CancelTimer(tt::IUnknown *key) = 0;
};

namespace {
/* the system time source: clock time runs from the offset of the last start at the set rate */
class SystemTimeSource;
class TimeSourceSink final : public tt::Com<TimeSourceSink, IMFClockStateSink_> {
public:
    SystemTimeSource *owner;
    explicit TimeSourceSink(SystemTimeSource *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI OnClockStart(LONGLONG system, LONGLONG offset) override;
    HRESULT WINAPI OnClockStop(LONGLONG system) override;
    HRESULT WINAPI OnClockPause(LONGLONG system) override;
    HRESULT WINAPI OnClockRestart(LONGLONG system) override;
    HRESULT WINAPI OnClockSetRate(LONGLONG system, float rate) override;
};
/* The system time source (MFCreateSystemTimeSource) advances with the system time, QueryPerformanceCounter:
 * through a host suspend too, as QPC does.
 * The audio renderer's time source (device_ set, tt_mf_audio_time_source) is what a media session plays by when
 * its topology has an audio renderer, as on Windows, where the streaming audio renderer is the presentation
 * time source: it advances on the audio device's time base, which stands still while the machine is suspended
 * (CLOCK_MONOTONIC, the clock the audio engine's period thread runs on; it does not follow the device position
 * sample by sample), so playback goes on after a resume where it stopped. Its correlated system time is QPC.
 * Bug (with QPC on CLOCK_BOOTTIME): every session ran on the system time source; after a resume the clock was
 * ahead by the suspended time, the renderers dropped every queued sample as late, and playback skipped that
 * much (a shorter clip just ended). */
class SystemTimeSource final : public tt::Com<SystemTimeSource, IMFPresentationTimeSource_> {
public:
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD state_ = MFCLOCK_STATE_INVALID;
    LONGLONG start_sys_ = 0, start_time_ = 0, paused_time_ = 0;   /* start_sys_: on base() */
    float rate_ = 1.0f;
    const bool device_;
    TimeSourceSink sink_{ this };
    explicit SystemTimeSource(bool device = false) : device_(device) {}
    /* the clock this source advances with; sys: the system time (QPC) of the same instant */
    LONGLONG base(LONGLONG sys) { return device_ ? sys - (LONGLONG)tt_suspend_bias_100ns() : sys; }
    LONGLONG time_at(LONGLONG sys)   /* sys: on base() */
    {
        if (state_ == MFCLOCK_STATE_RUNNING) return start_time_ + (LONGLONG)((double)(sys - start_sys_) * rate_);
        if (state_ == MFCLOCK_STATE_PAUSED) return paused_time_;
        return 0;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IMFClockStateSink) return tt::com_publish(out, static_cast<IMFClockStateSink_ *>(&sink_), this);
        return qi(*piid, out, { &IID_IMFClock, &IID_IMFPresentationTimeSource });
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetClockCharacteristics(DWORD *caps) override
    {
        return tt::com_poke_u32_ms(caps, (DWORD)(2 /* MFCLOCK_CHARACTERISTICS_FLAG_FREQUENCY_10MHZ */ | (device_ ? 0 : 8 /* IS_SYSTEM_CLOCK */))) ? S_OK : E_POINTER;
    }
    [[gnu::noinline]] HRESULT WINAPI TT_NOSP GetCorrelatedTime(DWORD reserved, LONGLONG *clock, LONGLONG *system) override
    {
        (void)reserved;
        if (!clock || !system || !tt_mem_writable(clock, sizeof(*clock)) || !tt_mem_writable(system, sizeof(*system))) return E_POINTER;
        LONGLONG sys, c;
        {
            tt::ScopedLock l(lock_);
            tt_clock_sample s = tt_clock_sample_now();
            sys = (LONGLONG)s.qpc;
            c = time_at(device_ ? sys - (LONGLONG)s.bias_100ns : sys);
        }
        if (!tt_poke_copy(system, &sys, sizeof(sys)) || !tt_poke_copy(clock, &c, sizeof(c))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetContinuityKey(DWORD *key) override { return tt::com_poke_u32_ms(key, 0u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetState(DWORD reserved, DWORD *state) override { (void)reserved; return tt::com_poke_u32_ms(state, state_) ? S_OK : E_POINTER; }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetProperties(MFCLOCK_PROPERTIES_ *p) override
    {
        if (!p) return E_POINTER;
        MFCLOCK_PROPERTIES_ prop{};
        prop.qwCorrelationRate = 0;
        prop.qwClockFrequency = 10000000;   /* MFCLOCK_FREQUENCY_HNS */
        prop.dwClockTolerance = 50000;       /* MFCLOCK_TOLERANCE_UNKNOWN */
        prop.dwClockJitter = 1;
        return tt_poke_copy(p, &prop, sizeof prop) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetUnderlyingClock(IMFClock_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        return tt::com_publish(out, static_cast<IMFClock_ *>(this), this);
    }
};
HRESULT WINAPI TimeSourceSink::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI TimeSourceSink::AddRef() { return owner->AddRef(); }
ULONG WINAPI TimeSourceSink::Release() { return owner->Release(); }
HRESULT WINAPI TimeSourceSink::OnClockStart(LONGLONG system, LONGLONG offset)
{
    tt::ScopedLock l(owner->lock_);
    system = owner->base(system);
    if (offset == PRESENTATION_CURRENT_POSITION) offset = owner->state_ == MFCLOCK_STATE_PAUSED ? owner->paused_time_ : owner->time_at(system);
    owner->state_ = MFCLOCK_STATE_RUNNING; owner->start_sys_ = system; owner->start_time_ = offset;
    return S_OK;
}
[[gnu::noinline]] HRESULT WINAPI TimeSourceSink::OnClockStop(LONGLONG)
{
    tt::ScopedLock l(owner->lock_);
    if (owner->state_ != MFCLOCK_STATE_INVALID) owner->state_ = MFCLOCK_STATE_STOPPED;
    return S_OK;
}
HRESULT WINAPI TimeSourceSink::OnClockPause(LONGLONG system)
{
    tt::ScopedLock l(owner->lock_);
    if (owner->state_ == MFCLOCK_STATE_PAUSED || owner->state_ == MFCLOCK_STATE_STOPPED)
        return MF_E_INVALIDREQUEST;
    owner->paused_time_ = owner->time_at(owner->base(system));
    owner->state_ = MFCLOCK_STATE_PAUSED;
    return S_OK;
}
HRESULT WINAPI TimeSourceSink::OnClockRestart(LONGLONG system)
{
    tt::ScopedLock l(owner->lock_);
    if (owner->state_ != MFCLOCK_STATE_PAUSED)
        return MF_E_INVALIDREQUEST;
    owner->start_time_ = owner->paused_time_; owner->start_sys_ = owner->base(system);
    owner->state_ = MFCLOCK_STATE_RUNNING;
    return S_OK;
}
HRESULT WINAPI TimeSourceSink::OnClockSetRate(LONGLONG system, float rate)
{
    tt::ScopedLock l(owner->lock_);
    system = owner->base(system);
    if (owner->state_ == MFCLOCK_STATE_RUNNING) { owner->start_time_ = owner->time_at(system); owner->start_sys_ = system; }
    owner->rate_ = rate;
    return S_OK;
}

struct ClockTimerKey;
static bool mf_same_com_object(tt::IUnknown *a, tt::IUnknown *b)
{
    if (!a || !b) return false;
    if (a == b) return true;
    if (!tt_probe_com_iface(a, 3, true) || !tt_probe_com_iface(b, 3, true)) return false;
    auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
    tt::CallRefs refs;
    tt::IUnknown *ua = nullptr, *ub = nullptr;
    HRESULT ha, hb;
    ha = mfs_qi(a, IID_IUnknown, (void **)&ua);
    if (ha >= 0 && ua) refs.hold(ua, rel_unk);
    hb = mfs_qi(b, IID_IUnknown, (void **)&ub);
    if (hb >= 0 && ub) refs.hold(ub, rel_unk);
    return (ha >= 0 && hb >= 0 && ua && ua == ub);
}

class PresentationClock;
struct IClock : IMFPresentationClock_ { PresentationClock *self; };
class PresentationClock final : public tt::Com<PresentationClock, IClock> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t poll_cond_ = PTHREAD_COND_INITIALIZER;
    tt::ComBox<IMFPresentationTimeSource_> source_;
    std::vector<tt::ComBox<IMFClockStateSink_>> sinks_;
    std::vector<ClockTimerKey *> timers_;
    DWORD state_ = MFCLOCK_STATE_INVALID;
    bool stopped_ = false;   /* the time source's view: a first Stop leaves the clock itself INVALID */
    bool is_sys_source_ = true;
    bool poll_running_ = false;
    bool poll_stop_ = false;
    bool has_poll_tid_ = false;
    uint64_t poll_tid_ = 0;
    LONGLONG last_start_offset_ = 0;
    uint64_t next_timer_order_ = 0;
    uint64_t poll_gen_ = 0;
    uint64_t poll_epoch_ = 0;
    float rate_ = 1.0f;
    LONG app_refs_ = 1, int_refs_ = 1;
    class Rate;
    friend class Rate;
    class Timer;
    friend class Timer;
    friend struct ClockTimerRelay;
    bool has_active_poll_work_locked() const
    {
        return !shutdown_ && state_ == MFCLOCK_STATE_RUNNING && source_ && !is_sys_source_ &&
               (rate_ > 0.0f || rate_ < 0.0f) && !timers_.empty();
    }
    void reschedule_timers();
    void stop_timers(bool clear_list);
    void untrack_timer(ClockTimerKey *k);
    void start_poll();
    void stop_poll();
    struct PollUnwind {
        PresentationClock *c;
        bool dropped;
    };
    static void poll_unwound_end(void *arg)
    {
        if (!arg) return;
        PollUnwind *u = static_cast<PollUnwind *>(arg);
        PresentationClock *c = u->c;
        tt_mutex_lock_plain(&c->lock_);
        LONG cur = __atomic_load_n(&c->int_refs_, __ATOMIC_ACQUIRE);
        while (cur > 1) {
            if (__atomic_compare_exchange_n(&c->int_refs_, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                u->dropped = true;
                break;
            }
        }
        c->has_poll_tid_ = false;
        c->poll_running_ = false;
        pthread_cond_broadcast(&c->poll_cond_);
        tt_mutex_unlock_plain(&c->lock_);
    }
    static void poll_unwound_ref(void *arg)
    {
        if (!arg) return;
        PollUnwind *u = static_cast<PollUnwind *>(arg);
        PresentationClock *c = u->c;
        bool dropped = u->dropped;
        delete u;
        if (!dropped && !__atomic_sub_fetch(&c->int_refs_, 1, __ATOMIC_ACQ_REL)) {
            tt_program_call prog;
            PresentationClock::destroy(c);
        }
    }
    static void poll_proc(void *arg);

    enum Op { START, STOP, PAUSE, RESTART, RATE };
    /* the time source first, then the sinks; no lock held while calling out */
    void notify(Op op, LONGLONG sys, LONGLONG offset, float rate, std::vector<IMFClockStateSink_ *> *ok_out = nullptr, tt::CallRefs *ok_refs = nullptr)
    {
        tt::CallRefs refs;
        tt::ComBox<IMFPresentationTimeSource_> src;
        std::vector<tt::ComBox<IMFClockStateSink_>> sinks;
        {
            tt::SysvScopedLock l(lock_);
            src = source_;
            if (tt::try_vec_grow(sinks, sinks_.size())) sinks = sinks_;
        }
        IMFPresentationTimeSource_ *src_p = hold_comref(refs, std::move(src));
        std::vector<IMFClockStateSink_ *> *sinks_p = hold_comrefs(refs, sinks);
        auto dispatch = [&](IMFClockStateSink_ *s) {
            HRESULT dhr = S_OK;
            {
                tt::AppCall app;
                switch (op) {
                case START: dhr = s->OnClockStart(sys, offset); break;
                case STOP: dhr = s->OnClockStop(sys); break;
                case PAUSE: dhr = s->OnClockPause(sys); break;
                case RESTART: dhr = s->OnClockRestart(sys); break;
                case RATE: dhr = s->OnClockSetRate(sys, rate); break;
                }
            }
            if (ok_out && ok_refs && dhr >= 0) {
                tt::ComBox<IMFClockStateSink_> r;
                if (tt::ComBox<IMFClockStateSink_>::retain(s, r)) {
                    IMFClockStateSink_ *p = hold_comref(*ok_refs, std::move(r));
                    if (p && tt::try_vec_grow(*ok_out, ok_out->size() + 1u)) ok_out->push_back(p);
                }
            }
        };
        IMFClockStateSink_ *ts = nullptr;
        if (src_p) {
            HRESULT qhr;
            qhr = mfs_qi(src_p, IID_IMFClockStateSink, (void **)&ts);
            if (qhr >= 0 && ts && tt_probe_com_iface(ts, 8, true)) {
                refs.hold(ts, [](void *p) { tt::com_release_safe(static_cast<IMFClockStateSink_ *>(p)); });
                dispatch(ts);
            } else {
                if (qhr >= 0 && ts && tt_probe_com_iface(ts, 3, true)) { tt::AppCall app; ts->Release(); }
                ts = nullptr;
            }
        }
        if (sinks_p) {
            for (IMFClockStateSink_ *s : *sinks_p) {
                if (ts && (s == ts || mf_same_com_object(s, ts))) continue;
                if (src_p && !ts && mf_same_com_object(s, src_p)) continue;
                dispatch(s);
            }
        }
    }
public:
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<PresentationClock *>(p);
        if (!self || tt_unwind_ending) return;
        self->stop_poll();
        tt::UnwindUndo retry(self, destroy);
        self->stop_timers(true);
        while (!self->sinks_.empty()) {
            auto *n = self->sinks_.back().detach();
            self->sinks_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (n) n->release();
        }
        if (auto *sn = self->source_.detach()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            sn->release();
        }
        retry.end();
        delete self;
    }
    void ref() { __atomic_add_fetch(&int_refs_, 1, __ATOMIC_ACQ_REL); }
    void unref() { if (!__atomic_sub_fetch(&int_refs_, 1, __ATOMIC_ACQ_REL)) destroy(this); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&app_refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI release_last_cold(PresentationClock *self)
    {
        tt::UnwindUndo unref_u(self, [](void *p) {
            if (p && !tt_unwind_ending) static_cast<PresentationClock *>(p)->unref();
        });
        self->stop_poll();
        self->stop_timers(true);
        unref_u.end();
        self->unref();
    }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&app_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) release_last_cold(this);
        return (ULONG)r;
    }
    void grab_ref() { AddRef(); }
    PresentationClock() { self = this; }
    ~PresentationClock()
    {
        pthread_cond_destroy(&poll_cond_);
        pthread_mutex_destroy(&lock_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI __attribute__((no_stack_protector)) GetClockCharacteristics(DWORD *caps) override
    {
        tt::CallRefs refs;
        tt::ComBox<IMFPresentationTimeSource_> src;
        { tt::ScopedLock l(lock_); src = source_; }
        IMFPresentationTimeSource_ *s = hold_comref(refs, std::move(src));
        if (!s) return MF_E_CLOCK_NO_TIME_SOURCE;
        if (!caps) return E_POINTER;
        tt::AppCall app;
        return s->GetClockCharacteristics(caps);
    }
    HRESULT WINAPI TT_NOSP GetCorrelatedTime(DWORD reserved, LONGLONG *clock, LONGLONG *system) override
    {
        tt::CallRefs refs;
        tt::ComBox<IMFPresentationTimeSource_> src;
        { tt::ScopedLock l(lock_); src = source_; }
        IMFPresentationTimeSource_ *s = hold_comref(refs, std::move(src));
        if (!s) return MF_E_CLOCK_NO_TIME_SOURCE;
        tt::AppCall app;
        return s->GetCorrelatedTime(reserved, clock, system);
    }
    HRESULT WINAPI GetContinuityKey(DWORD *key) override { return tt::com_poke_u32_ms(key, 0u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetState(DWORD reserved, DWORD *state) override { (void)reserved; return tt::com_poke_u32_ms(state, state_) ? S_OK : E_POINTER; }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetProperties(MFCLOCK_PROPERTIES_ *p) override
    {
        if (!p) return E_POINTER;
        tt::CallRefs refs;
        tt::ComBox<IMFPresentationTimeSource_> src;
        { tt::ScopedLock l(lock_); src = source_; }
        IMFPresentationTimeSource_ *s = hold_comref(refs, std::move(src));
        if (!s) return MF_E_CLOCK_NO_TIME_SOURCE;
        tt::AppCall app;
        return s->GetProperties(p);
    }
    HRESULT WINAPI SetTimeSource(IMFPresentationTimeSource_ *src) override
    {
        if (!tt_probe_com_iface(src, 9, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        grab_ref();
        refs.hold(this);
        DWORD caps = 0;
        { tt::AppCall app; src->GetClockCharacteristics(&caps); }
        bool is_sys = (caps & 8u /* MFCLOCK_CHARACTERISTICS_FLAG_IS_SYSTEM_CLOCK */) != 0;
        tt::ComBox<IMFPresentationTimeSource_> next, old;
        if (!tt::ComBox<IMFPresentationTimeSource_>::retain(src, next)) return E_OUTOFMEMORY;
        bool stop_old = false;
        {
            tt::SysvScopedLock l(lock_);
            old.swap(source_);
            source_.swap(next);
            is_sys_source_ = is_sys;
            poll_epoch_++;
            poll_gen_++;
            stop_old = poll_running_ && (!has_active_poll_work_locked() || old.get() != src);
        }
        hold_comref(refs, std::move(old));
        if (stop_old) stop_poll();
        start_poll();
        reschedule_timers();
        return S_OK;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetTimeSource(IMFPresentationTimeSource_ **src) override
    {
        if (!tt::com_clear(src)) return E_INVALIDARG;
        tt::ComBox<IMFPresentationTimeSource_> snap;
        { tt::ScopedLock l(lock_); snap = source_; }
        if (!snap) return MF_E_CLOCK_NO_TIME_SOURCE;
        return poke_comref(std::move(snap), src);
    }
    HRESULT WINAPI GetTime(LONGLONG *t) override
    {
        if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
        tt::CallRefs refs;
        tt::ComBox<IMFPresentationTimeSource_> src;
        { tt::SysvScopedLock l(lock_); src = source_; }
        IMFPresentationTimeSource_ *s = hold_comref(refs, std::move(src));
        if (!s) return MF_E_CLOCK_NO_TIME_SOURCE;
        LONGLONG ct = 0, sys = 0;
        HRESULT hr;
        { tt::AppCall app; hr = s->GetCorrelatedTime(0, &ct, &sys); }
        if (hr >= 0 && !tt_poke_copy(t, &ct, sizeof(ct))) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI AddClockStateSink(IMFClockStateSink_ *sink) override
    {
        if (!tt_probe_com_iface(sink, 8, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        grab_ref();
        refs.hold(this);
        tt::ComBox<IMFClockStateSink_> next;
        if (!tt::ComBox<IMFClockStateSink_>::retain(sink, next)) return E_OUTOFMEMORY;
        tt::ComBox<IMFPresentationTimeSource_> src;
        DWORD st = MFCLOCK_STATE_INVALID;
        bool stopped = false;
        LONGLONG start_off = 0;
        {
            tt::SysvScopedLock l(lock_);
            for (const auto &s : sinks_) if (s.get() == sink) return E_INVALIDARG;
            if (!tt::try_vec_grow(sinks_, sinks_.size() + 1u)) return E_OUTOFMEMORY;
            sinks_.push_back(next);
            src = source_;
            st = state_;
            stopped = stopped_;
            start_off = last_start_offset_;
        }
        IMFClockStateSink_ *sink_p = hold_comref(refs, std::move(next));
        IMFPresentationTimeSource_ *src_p = hold_comref(refs, std::move(src));
        if ((st != MFCLOCK_STATE_INVALID || stopped) && (!src_p || !mf_same_com_object(sink_p, src_p))) {
            LONGLONG sys = system_time();
            tt::AppCall app;
            if (st == MFCLOCK_STATE_RUNNING) sink_p->OnClockStart(sys, start_off);
            else if (st == MFCLOCK_STATE_PAUSED) sink_p->OnClockPause(sys);
            else sink_p->OnClockStop(sys);
        }
        return S_OK;
    }
    HRESULT WINAPI RemoveClockStateSink(IMFClockStateSink_ *sink) override
    {
        if (!sink) return E_INVALIDARG;
        tt::ComBox<IMFClockStateSink_> drop;
        {
            tt::ScopedLock l(lock_);
            for (size_t i = 0; i < sinks_.size(); i++) if (sinks_[i].get() == sink) { drop.swap(sinks_[i]); sinks_.erase(sinks_.begin() + (long)i); break; }
        }
        return S_OK;
    }
    HRESULT start_impl(LONGLONG offset, std::vector<IMFClockStateSink_ *> *ok_out, tt::CallRefs *ok_refs)
    {
        DWORD was;
        LONGLONG eff_off = 0;
        {
            tt::SysvScopedLock l(lock_);
            if (!source_) return MF_E_CLOCK_NO_TIME_SOURCE;
            if (state_ == MFCLOCK_STATE_RUNNING && offset == PRESENTATION_CURRENT_POSITION) return MF_E_CLOCK_STATE_ALREADY_SET;
            was = state_;
            state_ = MFCLOCK_STATE_RUNNING;
            stopped_ = false;
            eff_off = (offset == PRESENTATION_CURRENT_POSITION && was != MFCLOCK_STATE_PAUSED) ? 0 : offset;
            if (offset != PRESENTATION_CURRENT_POSITION) last_start_offset_ = offset;
            poll_epoch_++;
            poll_gen_++;
        }
        LONGLONG sys = system_time();
        if (was == MFCLOCK_STATE_PAUSED && offset == PRESENTATION_CURRENT_POSITION) notify(RESTART, sys, 0, 0, ok_out, ok_refs);
        else notify(START, sys, eff_off, 0, ok_out, ok_refs);
        start_poll();
        reschedule_timers();
        return S_OK;
    }
    HRESULT WINAPI Start(LONGLONG offset) override { return start_impl(offset, nullptr, nullptr); }
    HRESULT WINAPI Stop() override
    {
        {
            tt::SysvScopedLock l(lock_);
            if (!source_) return MF_E_CLOCK_NO_TIME_SOURCE;
            if (stopped_) return MF_E_CLOCK_STATE_ALREADY_SET;
            stopped_ = true;
            state_ = MFCLOCK_STATE_STOPPED;
        }
        stop_poll();
        stop_timers(true);
        notify(STOP, system_time(), 0, 0);
        return S_OK;
    }
    HRESULT WINAPI Pause() override
    {
        {
            tt::SysvScopedLock l(lock_);
            if (!source_) return MF_E_CLOCK_NO_TIME_SOURCE;
            if (state_ == MFCLOCK_STATE_PAUSED) return MF_E_CLOCK_STATE_ALREADY_SET;
            if (state_ != MFCLOCK_STATE_RUNNING) return MF_E_INVALIDREQUEST;
            state_ = MFCLOCK_STATE_PAUSED;
        }
        stop_poll();
        stop_timers(false);
        notify(PAUSE, system_time(), 0, 0);
        return S_OK;
    }
    [[gnu::noinline]] HRESULT set_rate(float rate)
    {
        {
            tt::SysvScopedLock l(lock_);
            if (!source_) return MF_E_CLOCK_NO_TIME_SOURCE;
            rate_ = rate;
            poll_epoch_++;
            poll_gen_++;
        }
        notify(RATE, system_time(), 0, rate);
        start_poll();
        reschedule_timers();
        return S_OK;
    }
    float rate() { return rate_; }
    bool shutdown_ = false;
    bool is_shutdown() { tt::ScopedLock l(lock_); return shutdown_; }
    HRESULT shutdown()
    {
        std::vector<tt::ComBox<IMFClockStateSink_>> drop_sinks;
        {
            tt::SysvScopedLock l(lock_);
            shutdown_ = true;
            state_ = MFCLOCK_STATE_STOPPED;
            drop_sinks.swap(sinks_);
        }
        stop_poll();
        stop_timers(true);
        return S_OK;
    }
    class ShutdownObj;
};
class PresentationClock::ShutdownObj final : public tt::Com<ShutdownObj, IMFShutdown_> {
public:
    PresentationClock *c;
    explicit ShutdownObj(PresentationClock *x) : c(x) { c->grab_ref(); }
    ~ShutdownObj() { c->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid != IID_IMFShutdown && *piid != IID_IUnknown) return c->QueryInterface(*piid, out);
        return qi(*piid, out, { &IID_IMFShutdown });
    }
    HRESULT WINAPI Shutdown() override { return c->shutdown(); }
    HRESULT WINAPI GetShutdownStatus(DWORD *status) override
    {
        if (!status || !tt_mem_writable(status, sizeof(*status))) return E_INVALIDARG;
        if (!c->is_shutdown()) return MF_E_INVALIDREQUEST;
        return tt::com_poke_u32_ms(status, 1u /* MFSHUTDOWN_COMPLETED */) ? S_OK : E_INVALIDARG;
    }
};
TT_GUID(IID_IMFTimer_, 0xe56e4cbd, 0x8f70, 0x49d8, 0xa0, 0xf8, 0xed, 0xb3, 0xd6, 0xab, 0x9b, 0xf2);
TT_GUID(IID_TtClockTimerKey_, 0x7a34b6c1, 0x42e9, 0x4891, 0x91, 0x5c, 0x20, 0xa1, 0x8e, 0x3b, 0x77, 0x11);
struct ClockTimerKey final : tt::Com<ClockTimerKey, tt::IUnknown> {
    LONG live_refs_ = 1;
    bool unreg_done_ = false;
    ULONGLONG wk = 0;
    LONGLONG target = 0;
    uint64_t order = 0;
    uint32_t seq = 0;
    bool cancelled = false;
    bool fired = false;
    bool relative = false;
    tt::ComBox<IMFAsyncCallback_> cb;
    tt::ComBox<tt::IUnknown> state;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ClockTimerKey *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->unreg_done_) {
            self->unreg_done_ = true;
            tt::SysvScopedLock l(g_mf_live_lock);
            g_live_timer_keys.erase(static_cast<tt::IUnknown *>(self));
        }
        if (self->cb || self->state) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *cn = self->cb.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                cn->release();
            }
            if (auto *sn = self->state.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                sn->release();
            }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&live_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy(this);
        return (ULONG)r;
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&live_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&live_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    static ClockTimerKey *try_acquire(tt::IUnknown *key)
    {
        if (!key) return nullptr;
        tt::SysvScopedLock l(g_mf_live_lock);
        if (g_live_timer_keys.find(static_cast<void *>(key)) == g_live_timer_keys.end()) return nullptr;
        auto *k = static_cast<ClockTimerKey *>(key);
        return k->try_addref() ? k : nullptr;
    }
    ClockTimerKey() = default;
    bool publish()
    {
        tt::SysvScopedLock l(g_mf_live_lock);
        if (!tt::try_hash_insert_probe(g_live_timer_keys)) return false;
        g_live_timer_keys.insert(static_cast<tt::IUnknown *>(this));
        return true;
    }
    ~ClockTimerKey()
    {
        if (!unreg_done_) {
            tt::SysvScopedLock l(g_mf_live_lock);
            g_live_timer_keys.erase(static_cast<tt::IUnknown *>(this));
        }
    }
    void grab_ref() { AddRef(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        return qi(*piid, out, { &IID_TtClockTimerKey_ });
    }
};
struct ClockTimerRelay final : tt::Com<ClockTimerRelay, IMFAsyncCallback_> {
    PresentationClock *clock;
    ClockTimerKey *key;
    uint32_t seq;
    ClockTimerRelay(PresentationClock *c, ClockTimerKey *k, uint32_t s) : clock(c), key(k), seq(s)
    {
        clock->grab_ref();
        key->AddRef();
    }
    ~ClockTimerRelay() { key->Release(); clock->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        return qi(*piid, out, { &IID_IMFAsyncCallback });
    }
    HRESULT WINAPI GetParameters(DWORD *flags, DWORD *queue) override
    {
        if ((flags && !tt_mem_writable(flags, sizeof(*flags))) ||
            (queue && !tt_mem_writable(queue, sizeof(*queue))))
            return E_POINTER;
        if (flags && !tt::com_poke_u32_ms(flags, 0u)) return E_POINTER;
        if (queue && !tt::com_poke_u32_ms(queue, 1u /* MFASYNC_CALLBACK_QUEUE_STANDARD */)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Invoke(IMFAsyncResult_ *res) override
    {
        if (__atomic_load_n(&key->cancelled, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&key->seq, __ATOMIC_ACQUIRE) != seq)
            return S_OK;
        if (__atomic_exchange_n(&key->fired, true, __ATOMIC_ACQ_REL)) return S_OK;
        __atomic_store_n(&key->wk, (ULONGLONG)0, __ATOMIC_RELEASE);
        clock->untrack_timer(key);
        tt::CallRefs refs;
        tt::ComBox<IMFAsyncCallback_> cb = key->cb;
        IMFAsyncCallback_ *cb_p = hold_comref(refs, std::move(cb));
        if (cb_p) { tt::AppCall app; return cb_p->Invoke(res); }
        return S_OK;
    }
};
static LONGLONG clock_timer_delay_ms(LONGLONG target, LONGLONG now, float rate)
{
    ULONGLONG delta = 0;
    double r = 1.0;
    if (rate < 0.0f) {
        if (target >= now) return 0;
        delta = (ULONGLONG)now - (ULONGLONG)target;
        r = -(double)rate;
    } else {
        if (target <= now) return 0;
        delta = (ULONGLONG)target - (ULONGLONG)now;
        r = rate > 0.0f ? (double)rate : 1.0;
    }
    double ms = (double)delta / (10000.0 * r);
    if (ms <= 0.0) return 0;
    if (ms > 86400000.0) ms = 86400000.0;
    return (LONGLONG)(ms + 0.999999);
}
void PresentationClock::untrack_timer(ClockTimerKey *k)
{
    ClockTimerKey *drop = nullptr;
    {
        tt::SysvScopedLock l(lock_);
        for (auto it = timers_.begin(); it != timers_.end(); ++it) {
            if (*it == k) {
                drop = *it;
                timers_.erase(it);
                if (poll_running_) { poll_gen_++; pthread_cond_broadcast(&poll_cond_); }
                break;
            }
        }
    }
    if (drop) drop->Release();
}
void PresentationClock::stop_timers(bool clear_list)
{
    if (clear_list) {
        for (;;) {
            ClockTimerKey *drop = nullptr;
            ULONGLONG wk = 0;
            {
                tt::SysvScopedLock l(lock_);
                if (timers_.empty()) break;
                drop = timers_.back();
                timers_.pop_back();
                __atomic_add_fetch(&drop->seq, 1u, __ATOMIC_ACQ_REL);
                wk = __atomic_exchange_n(&drop->wk, (ULONGLONG)0, __ATOMIC_ACQ_REL);
                __atomic_store_n(&drop->cancelled, true, __ATOMIC_RELEASE);
            }
            if (wk) tt_rtwq_cancel_work_item(wk);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            drop->Release();
        }
        return;
    }
    std::vector<uint64_t> cancel_wks;
    {
        tt::SysvScopedLock l(lock_);
        for (ClockTimerKey *k : timers_) {
            __atomic_add_fetch(&k->seq, 1u, __ATOMIC_ACQ_REL);
            ULONGLONG wk = __atomic_exchange_n(&k->wk, (ULONGLONG)0, __ATOMIC_ACQ_REL);
            if (wk && tt::try_vec_grow(cancel_wks, cancel_wks.size() + 1u)) cancel_wks.push_back(wk);
        }
    }
    for (uint64_t wk : cancel_wks) tt_rtwq_cancel_work_item(wk);
    for (;;) {
        ClockTimerKey *drop = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            for (auto it = timers_.begin(); it != timers_.end(); ++it) {
                ClockTimerKey *k = *it;
                if (__atomic_load_n(&k->cancelled, __ATOMIC_ACQUIRE) || __atomic_load_n(&k->fired, __ATOMIC_ACQUIRE)) {
                    drop = k;
                    timers_.erase(it);
                    break;
                }
            }
        }
        if (!drop) break;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        drop->Release();
    }
}
void PresentationClock::start_poll()
{
    tt::SysvScopedLock l(lock_);
    if (!has_active_poll_work_locked()) {
        if (poll_running_) { poll_gen_++; pthread_cond_broadcast(&poll_cond_); }
        return;
    }
    poll_stop_ = false;
    poll_gen_++;
    if (poll_running_) { pthread_cond_broadcast(&poll_cond_); return; }
    PollUnwind *u = new (std::nothrow) PollUnwind{ this, false };
    if (!u) return;
    poll_running_ = true;
    ref();
    if (!tt_mf_thread(poll_proc, u)) {
        delete u;
        poll_running_ = false;
        unref();
    }
}
void PresentationClock::stop_poll()
{
    tt::SysvScopedLock l(lock_);
    poll_stop_ = true;
    pthread_cond_broadcast(&poll_cond_);
    if (has_poll_tid_ && poll_tid_ == tt_fiber_id()) return;
    while (poll_running_ && poll_stop_ && !tt_process_only_exiter()) tt_cond_wait_look(&poll_cond_, &lock_);
}
void PresentationClock::poll_proc(void *arg)
{
    PollUnwind *u = static_cast<PollUnwind *>(arg);
    PresentationClock *c = u->c;
    tt::UnwindUndo ref_undo(u, poll_unwound_ref, /*at_end=*/false);
    tt::UnwindUndo poll_undo(u, poll_unwound_end, /*at_end=*/true);
    tt_own_thread own;
    constexpr int64_t MIN_WAIT_NS = 1000000LL;        /* 1 ms floor against stalled custom clocks / huge rates */
    constexpr int64_t MAX_WAIT_NS = 3600000000000LL;  /* 1 h cap so tv_sec never overflows 32-bit time_t on i386 */
    pthread_mutex_lock(&c->lock_);
    c->poll_tid_ = tt_fiber_id();
    c->has_poll_tid_ = true;
    while (!c->poll_stop_ && !c->shutdown_ && c->state_ == MFCLOCK_STATE_RUNNING && c->source_ && !c->is_sys_source_ && !tt_process_only_exiter()) {
        std::vector<ClockTimerKey *> to_release;
        for (auto it = c->timers_.begin(); it != c->timers_.end(); ) {
            ClockTimerKey *k = *it;
            if (__atomic_load_n(&k->cancelled, __ATOMIC_ACQUIRE) || __atomic_load_n(&k->fired, __ATOMIC_ACQUIRE)) {
                if (!tt::try_vec_grow(to_release, to_release.size() + 1u)) break;
                it = c->timers_.erase(it);
                to_release.push_back(k);
            } else {
                ++it;
            }
        }
        if (!to_release.empty()) {
            pthread_mutex_unlock(&c->lock_);
            {
                tt_program_call prog;
                tt::CallRefs refs;
                for (ClockTimerKey *k : to_release) refs.hold(k);
                std::vector<ClockTimerKey *>().swap(to_release);
            }
            pthread_mutex_lock(&c->lock_);
            continue;
        }
        if (c->timers_.empty() || !(c->rate_ > 0.0f || c->rate_ < 0.0f)) {
            /* Park indefinitely while idle or at rate 0: zero polling wakeups. */
            tt_cond_wait_look(&c->poll_cond_, &c->lock_);
            continue;
        }
        tt::ComBox<IMFPresentationTimeSource_> src = c->source_;
        float rate = c->rate_;
        uint64_t epoch = c->poll_epoch_;
        uint64_t gen = c->poll_gen_;
        pthread_mutex_unlock(&c->lock_);

        LONGLONG now = 0, sys = 0;
        HRESULT hr;
        {
            tt_program_call prog;
            tt::ComBoxNode<IMFPresentationTimeSource_> *sbox = src.detach();
            tt::UnwindUndo src_undo(sbox, [](void *p) { if (p && !tt_unwind_ending) static_cast<tt::ComBoxNode<IMFPresentationTimeSource_> *>(p)->release(); });
            { tt::AppCall app; hr = sbox->ptr->GetCorrelatedTime(0, &now, &sys); }
            src_undo.end();
            sbox->release();
        }

        std::vector<ClockTimerKey *> due;
        LONGLONG fwd_lim = (now <= INT64_MAX - 50000LL) ? (now + 50000LL) : INT64_MAX;
        LONGLONG rev_lim = (now >= INT64_MIN + 50000LL) ? (now - 50000LL) : INT64_MIN;
        bool has_pending = false;
        uint64_t min_rem_hns = UINT64_MAX;

        pthread_mutex_lock(&c->lock_);
        if (c->poll_stop_ || c->shutdown_ || c->state_ != MFCLOCK_STATE_RUNNING || !c->source_ || c->is_sys_source_)
            break;
        if (c->poll_epoch_ != epoch) continue;
        if (hr >= 0) {
            for (auto it = c->timers_.begin(); it != c->timers_.end(); ) {
                ClockTimerKey *k = *it;
                if (__atomic_load_n(&k->cancelled, __ATOMIC_ACQUIRE) || __atomic_load_n(&k->fired, __ATOMIC_ACQUIRE)) {
                    if (!tt::try_vec_grow(to_release, to_release.size() + 1u)) break;
                    it = c->timers_.erase(it);
                    to_release.push_back(k);
                    continue;
                }
                if (!k->relative && ((rate > 0.0f && k->target <= fwd_lim) || (rate < 0.0f && k->target >= rev_lim))) {
                    if (!tt::try_vec_grow(due, due.size() + 1u) ||
                        !tt::try_vec_grow(to_release, to_release.size() + 1u))
                        break;
                    if (!__atomic_exchange_n(&k->fired, true, __ATOMIC_ACQ_REL))
                        due.push_back(k);
                    else
                        to_release.push_back(k);
                    it = c->timers_.erase(it);
                    continue;
                }
                if (!k->relative) {
                    uint64_t rem = (rate > 0.0f)
                        ? ((uint64_t)k->target - (uint64_t)now)
                        : ((uint64_t)now - (uint64_t)k->target);
                    if (!has_pending || rem < min_rem_hns) {
                        min_rem_hns = rem;
                        has_pending = true;
                    }
                }
                ++it;
            }
        }
        if (!to_release.empty() || !due.empty()) {
            pthread_mutex_unlock(&c->lock_);
            {
                tt_program_call prog;
                tt::CallRefs refs;
                for (ClockTimerKey *k : due) refs.hold(k);
                tt::BoxVec<ClockTimerKey *> due_b;
                if (due_b.v && !due.empty()) due_b.v->swap(due);
                if (!to_release.empty()) {
                    tt::CallRefs drop_refs;
                    for (ClockTimerKey *k : to_release) drop_refs.hold(k);
                    std::vector<ClockTimerKey *>().swap(to_release);
                }
                auto &fire = (due_b.v && !due_b.v->empty()) ? *due_b.v : due;
                if (!fire.empty()) {
                    std::sort(fire.begin(), fire.end(), [rate](ClockTimerKey *a, ClockTimerKey *b) {
                        if (a->target != b->target) return rate < 0.0f ? (a->target > b->target) : (a->target < b->target);
                        return a->order < b->order;
                    });
                    for (ClockTimerKey *k : fire) {
                        if (!__atomic_load_n(&k->cancelled, __ATOMIC_ACQUIRE)) {
                            IMFAsyncCallback_ *cb = k->cb.get();
                            if (cb) {
                                IMFAsyncResult_ *res = nullptr;
                                if (tt_mf_create_async_result(nullptr, cb, k->state.get(), &res) >= 0 && res) {
                                    refs.hold(res);
                                    { tt::AppCall app; cb->Invoke(res); }
                                    refs.undo(res);
                                }
                            }
                        }
                        refs.undo(k);
                    }
                }
            }
            pthread_mutex_lock(&c->lock_);
            continue;
        }
        if (c->poll_gen_ != gen || (hr >= 0 && !has_pending)) continue;

        int64_t wait_ns = 15625000LL;
        if (hr >= 0 && has_pending) {
            double abs_rate = rate > 0.0f ? (double)rate : -(double)rate;
            double d = ((double)min_rem_hns * 100.0) / abs_rate;
            if (!(d >= (double)MIN_WAIT_NS)) wait_ns = MIN_WAIT_NS;
            else if (d >= (double)MAX_WAIT_NS) wait_ns = MAX_WAIT_NS;
            else wait_ns = (int64_t)d;
        }
        struct timespec now_ts;
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        int64_t deadline_ns = (int64_t)now_ts.tv_sec * 1000000000LL + now_ts.tv_nsec + wait_ns;
        for (;;) {
            if (!tt_cond_wait_look(&c->poll_cond_, &c->lock_, deadline_ns) ||
                c->poll_stop_ || c->shutdown_ || tt_process_only_exiter() ||
                c->state_ != MFCLOCK_STATE_RUNNING || !c->source_ || c->is_sys_source_ ||
                c->poll_gen_ != gen)
                break;
        }
    }
    /* the reference first: stop_poll waits for poll_running_, and after it the program's last Release has to be the end
     * of the clock and of what it holds of the program (the time source can be on the program's stack) */
    poll_undo.end();
    ref_undo.end();
    delete u;
    bool last = !__atomic_sub_fetch(&c->int_refs_, 1, __ATOMIC_ACQ_REL);
    c->has_poll_tid_ = false;
    c->poll_running_ = false;
    pthread_cond_broadcast(&c->poll_cond_);
    pthread_mutex_unlock(&c->lock_);
    if (last) { tt_program_call prog; PresentationClock::destroy(c); }
}
void PresentationClock::reschedule_timers()
{
    std::vector<ClockTimerKey *> snap;
    std::vector<uint64_t> cancel_wks;
    std::vector<ClockTimerKey *> drops;
    float rate = 1.0f;
    bool running = false;
    bool is_sys = true;
    {
        tt::SysvScopedLock l(lock_);
        running = !shutdown_ && source_ && state_ == MFCLOCK_STATE_RUNNING;
        is_sys = is_sys_source_;
        rate = rate_;
        for (auto it = timers_.begin(); it != timers_.end(); ) {
            ClockTimerKey *k = *it;
            if (__atomic_load_n(&k->cancelled, __ATOMIC_ACQUIRE) || __atomic_load_n(&k->fired, __ATOMIC_ACQUIRE)) {
                if (tt::try_vec_grow(drops, drops.size() + 1u)) {
                    drops.push_back(k);
                    it = timers_.erase(it);
                    continue;
                } else {
                    ++it;
                    continue;
                }
            }
            if (!k->relative) {
                __atomic_add_fetch(&k->seq, 1u, __ATOMIC_ACQ_REL);
                ULONGLONG wk = __atomic_exchange_n(&k->wk, (ULONGLONG)0, __ATOMIC_ACQ_REL);
                if (wk && tt::try_vec_grow(cancel_wks, cancel_wks.size() + 1u)) cancel_wks.push_back(wk);
                if (running && is_sys && (rate > 0.0f || rate < 0.0f) && tt::try_vec_grow(snap, snap.size() + 1u)) { k->grab_ref(); snap.push_back(k); }
            }
            ++it;
        }
    }
    for (uint64_t wk : cancel_wks) tt_rtwq_cancel_work_item(wk);
    for (ClockTimerKey *k : drops) k->Release();
    if (!snap.empty()) {
        LONGLONG now = 0, sys = 0;
        GetCorrelatedTime(0, &now, &sys);
        for (ClockTimerKey *k : snap) {
            if (!__atomic_load_n(&k->cancelled, __ATOMIC_ACQUIRE) && !__atomic_load_n(&k->fired, __ATOMIC_ACQUIRE)) {
                uint32_t seq = __atomic_load_n(&k->seq, __ATOMIC_ACQUIRE);
                ClockTimerRelay *rel = new (std::nothrow) ClockTimerRelay(this, k, seq);
                if (rel) {
                    LONGLONG delay_ms = clock_timer_delay_ms(k->target, now, rate);
                    ULONGLONG wk = 0;
                    if (tt_rtwq_schedule_work_item_cb(rel, k->state.get(), -delay_ms, &wk) >= 0) {
                        if (__atomic_load_n(&k->cancelled, __ATOMIC_ACQUIRE) || __atomic_load_n(&k->seq, __ATOMIC_ACQUIRE) != seq)
                            tt_rtwq_cancel_work_item(wk);
                        else
                            __atomic_store_n(&k->wk, wk, __ATOMIC_RELEASE);
                    }
                    rel->Release();
                }
            }
            k->Release();
        }
    }
}
class PresentationClock::Timer final : public tt::Com<Timer, IMFTimer_> {
public:
    PresentationClock *c;
    explicit Timer(PresentationClock *x) : c(x) { c->grab_ref(); }
    ~Timer() { c->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid != IID_IMFTimer_) return c->QueryInterface(*piid, out);
        return qi(*piid, out, { &IID_IMFTimer_ });
    }
    HRESULT WINAPI SetTimer(DWORD flags, LONGLONG time, IMFAsyncCallback_ *cb, tt::IUnknown *state, tt::IUnknown **key) override
    {
        if (key && !tt::com_clear(key)) return E_POINTER;
        if (!tt_probe_com_iface(cb, 5, true) || (state && !tt_probe_com_iface(state, 3, true))) return E_INVALIDARG;
        if (flags & ~1u /* MFTIMER_RELATIVE */) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        ClockTimerKey *k = new (std::nothrow) ClockTimerKey();
        if (!k) return E_OUTOFMEMORY;
        refs.hold(k);
        if (!k->publish()) return E_OUTOFMEMORY;
        k->target = time;
        k->relative = (flags & 1u) != 0;
        if (!tt::ComBox<IMFAsyncCallback_>::retain(cb, k->cb) || !tt::ComBox<tt::IUnknown>::retain(state, k->state))
            return E_OUTOFMEMORY;
        bool has_src = false;
        bool is_sys = true;
        DWORD st = MFCLOCK_STATE_INVALID;
        float rate = 1.0f;
        bool need_poll = false;
        {
            tt::SysvScopedLock l(c->lock_);
            has_src = (bool)c->source_ && !c->shutdown_;
            is_sys = c->is_sys_source_;
            st = c->state_;
            rate = c->rate_;
            k->order = ++c->next_timer_order_;
            if (has_src && !k->relative && (st == MFCLOCK_STATE_RUNNING || st == MFCLOCK_STATE_PAUSED)) {
                if (!tt::try_vec_grow(c->timers_, c->timers_.size() + 1)) return E_OUTOFMEMORY;
                k->grab_ref();
                c->timers_.push_back(k);
                c->poll_gen_++;
                need_poll = c->has_active_poll_work_locked();
            }
        }
        if (need_poll) c->start_poll();
        if (has_src && ((st == MFCLOCK_STATE_RUNNING && (rate > 0.0f || rate < 0.0f) && is_sys) || k->relative)) {
            LONGLONG delay_ms = 0;
            if (k->relative) {
                delay_ms = time > 0 ? (time / 10000 + (time % 10000 ? 1 : 0)) : 0;
            } else {
                LONGLONG now = 0, sys = 0;
                if (c->GetCorrelatedTime(0, &now, &sys) >= 0)
                    delay_ms = clock_timer_delay_ms(time, now, rate);
            }
            uint32_t seq = __atomic_load_n(&k->seq, __ATOMIC_ACQUIRE);
            ClockTimerRelay *rel = new (std::nothrow) ClockTimerRelay(c, k, seq);
            if (!rel) { c->untrack_timer(k); return E_OUTOFMEMORY; }
            ULONGLONG wk = 0;
            HRESULT hr = tt_rtwq_schedule_work_item_cb(rel, state, -delay_ms, &wk);
            rel->Release();
            if (hr < 0) { c->untrack_timer(k); return hr; }
            if (__atomic_load_n(&k->cancelled, __ATOMIC_ACQUIRE) || __atomic_load_n(&k->seq, __ATOMIC_ACQUIRE) != seq)
                tt_rtwq_cancel_work_item(wk);
            else
                __atomic_store_n(&k->wk, wk, __ATOMIC_RELEASE);
        }
        if (key) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(key), static_cast<tt::IUnknown *>(k))) {
                __atomic_add_fetch(&k->seq, 1u, __ATOMIC_ACQ_REL);
                ULONGLONG wk = __atomic_exchange_n(&k->wk, (ULONGLONG)0, __ATOMIC_ACQ_REL);
                __atomic_store_n(&k->cancelled, true, __ATOMIC_RELEASE);
                c->untrack_timer(k);
                if (wk) tt_rtwq_cancel_work_item(wk);
                return E_POINTER;
            }
            refs.give(k);
        }
        return S_OK;
    }
    HRESULT WINAPI CancelTimer(tt::IUnknown *key) override
    {
        if (!tt_probe_com_iface(key, 3, true)) return E_INVALIDARG;
        ClockTimerKey *k = ClockTimerKey::try_acquire(key);
        if (!k) return MF_E_NOT_FOUND;
        __atomic_add_fetch(&k->seq, 1u, __ATOMIC_ACQ_REL);
        ULONGLONG wk = __atomic_exchange_n(&k->wk, (ULONGLONG)0, __ATOMIC_ACQ_REL);
        bool was = __atomic_exchange_n(&k->cancelled, true, __ATOMIC_ACQ_REL);
        c->untrack_timer(k);
        k->Release();
        if (was) return MF_E_NOT_FOUND;
        if (wk) tt_rtwq_cancel_work_item(wk);
        return S_OK;
    }
};
/* IMFRateControl on the clock */
class PresentationClock::Rate final : public tt::Com<Rate, IMFRateControl_> {
public:
    PresentationClock *c;
    explicit Rate(PresentationClock *x) : c(x) { c->AddRef(); }
    ~Rate() { c->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid != IID_IMFRateControl && *piid != IID_IUnknown) return c->QueryInterface(*piid, out);
        return qi(*piid, out, { &IID_IMFRateControl });
    }
    HRESULT WINAPI SetRate(BOOL thin, float rate) override
    {
        if (thin) return MF_E_THINNING_UNSUPPORTED;
        return c->set_rate(rate);
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetRate(BOOL *thin, float *rate) override
    {
        if (!rate) return E_INVALIDARG;
        if (!tt_mem_writable(rate, sizeof(*rate)) || (thin && !tt_mem_writable(thin, sizeof(*thin)))) return E_POINTER;
        union { float f; uint32_t u; } r = { c->rate_ };
        if (thin && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(thin), 0u)) return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(rate), r.u)) return E_POINTER;
        return S_OK;
    }
};
HRESULT WINAPI TT_NOSP PresentationClock::QueryInterface(const GUID &iid, void **out)
{
    struct Cold {
        [[gnu::noinline, gnu::cold]] static HRESULT WINAPI tearoff(PresentationClock *self, int which, void **out)
        {
            if (which == 0) {
                Rate *r = new (std::nothrow) Rate(self);
                return tt::com_publish_owned(out, static_cast<IMFRateControl_ *>(r), r);
            }
            if (which == 1) {
                Timer *tm = new (std::nothrow) Timer(self);
                return tt::com_publish_owned(out, static_cast<IMFTimer_ *>(tm), tm);
            }
            ShutdownObj *sd = new (std::nothrow) ShutdownObj(self);
            return tt::com_publish_owned(out, static_cast<IMFShutdown_ *>(sd), sd);
        }
    };
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
    if (__builtin_expect(g == IID_IMFRateControl, 0)) return Cold::tearoff(this, 0, out);
    if (__builtin_expect(g == IID_IMFTimer_, 0)) return Cold::tearoff(this, 1, out);
    if (__builtin_expect(g == IID_IMFShutdown, 0)) return Cold::tearoff(this, 2, out);
    return qi(g, out, { &IID_IMFClock, &IID_IMFPresentationClock, &IID_TtPresentationClock });
}
}   /* namespace */

static WINAPI HRESULT tt_MFCreateSystemTimeSource(IMFPresentationTimeSource_ **out)
{
    if (!out) return E_POINTER;
    if (!tt::com_clear(out)) return E_POINTER;
    SystemTimeSource *s = new (std::nothrow) SystemTimeSource;
    return tt::com_publish_owned(out, static_cast<IMFPresentationTimeSource_ *>(s), s);
}
/* mfsinks.cpp: the audio renderer's presentation time source */
IMFPresentationTimeSource_ *tt_mf_audio_time_source(void) { return new (std::nothrow) SystemTimeSource(true); }
static WINAPI HRESULT tt_MFCreatePresentationClock(IMFPresentationClock_ **out)
{
    if (!tt_mf_started()) return MF_E_SHUTDOWN;
    if (!tt::com_clear(out)) return E_POINTER;
    PresentationClock *c = new (std::nothrow) PresentationClock;
    return tt::com_publish_owned(out, static_cast<IMFPresentationClock_ *>(c), c);
}

/* ================================================================== the media session */

namespace {
class Session;

/* Weak anchor shared between Session and its EventListeners so EventListener does not
 * form a COM refcount cycle with Session if released without Shutdown()/Close(). */
struct SessionAnchor {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t rearm_cond;
    Session *session = nullptr;
    int rearming = 0;   /* listeners between rearm decision and BeginGetEvent return */
    LONG refs = 1;
    explicit SessionAnchor(Session *s) : session(s)
    {
        pthread_condattr_t ca;
        pthread_condattr_init(&ca);
        pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
        pthread_cond_init(&rearm_cond, &ca);
        pthread_condattr_destroy(&ca);
    }
    ~SessionAnchor()
    {
        pthread_cond_destroy(&rearm_cond);
        pthread_mutex_destroy(&lock);
    }
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release() { if (!__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) delete this; }
};

/* routes one event generator's events to the session */
class EventListener final : public tt::Com<EventListener, IMFAsyncCallback_> {
    LONG own_refs_ = 1;
public:
    SessionAnchor *anchor;
    IMFMediaEventGenerator_ *gen;
    int kind;           /* 0 source, 1 stream, 2 stream sink */
    bool stopped = false; /* guarded by anchor->lock */
    bool dead = false;    /* guarded by anchor->lock: no BeginGetEvent pending */
    bool discarded = false; /* guarded by anchor->lock: session shutting down */
    uint64_t generation = 0; /* guarded by anchor->lock: incremented on park/reuse */
    std::deque<IMFMediaEvent_ *> parked_events; /* kind==2 sample requests buffered while parked */
    EventListener(SessionAnchor *a, IMFMediaEventGenerator_ *g, int k);
    ~EventListener();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    static void end_rearm_undo(void *p);
    void stop() { tt::SysvScopedLock lk(anchor->lock); stopped = true; generation++; }
    bool is_stopped_or_stale(uint64_t ev_gen) const { tt::SysvScopedLock lk(anchor->lock); return stopped || generation != ev_gen; }
    bool is_stale_or_discarded(uint64_t ev_gen) const { tt::SysvScopedLock lk(anchor->lock); return discarded || generation != ev_gen; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFAsyncCallback }); }
    HRESULT WINAPI GetParameters(DWORD *, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI Invoke(IMFAsyncResult_ *r) override;
};

struct Branch {
    Node *source_node = nullptr;
    IMFMediaSource_ *source = nullptr;
    DWORD stream_id = 0;
    tt::ComBox<IMFMediaStream_> stream;
    std::vector<IMFTransform_ *> transforms;
    std::vector<bool> drained;
    std::vector<bool> mft_waiting_input;
    std::vector<bool> async_mft;
    std::vector<int> mft_need_input;
    std::vector<int> mft_have_output;
    std::vector<bool> mft_drain_done;
    std::vector<tt::ComBox<IMFMediaEventGenerator_>> mft_evgen;
    IMFStreamSink_ *sink = nullptr;
    IMFMediaSink_ *media_sink = nullptr;
    bool is_tee = false;
    int tee_parent = -1;
    std::vector<size_t> tee_children;
    std::deque<IMFSample_ *> queued;   /* source samples not yet consumed */
    int sink_requests = 0, source_pending = 0;
    bool source_eos = false, marker_sent = false, done = false, failed = false, cut = false;
    LONGLONG stop_pos = 0;   /* the node's MF_TOPONODE_MEDIASTOP; 0: to the end. cut: ended there */
    bool has_markin = false, trim_active = false;
    LONGLONG trim_pos = 0;
    IMFSample_ *trim_held = nullptr;
    /* seeks sent to the source whose MEStreamSeeked (or MEStreamStarted) is still to come on the stream's
     * queue: samples and end-of-stream before it belong to the old position. The source's queue (that
     * completes the Start) is separate, so they can arrive after the session restarted the branch. */
    int await_start = 0;
    bool await_stop = false;
    bool await_sink_start = false;
    std::deque<IMFSample_ *> early;   /* the new position's samples that came before the Start completed */
    bool early_eos = false;
    static void drain_samples_vec(void *p)
    {
        auto *v = static_cast<std::vector<IMFSample_ *> *>(p);
        if (!v) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo self(v, drain_samples_vec, false);
            while (!v->empty()) {
                IMFSample_ *s = v->back();
                v->pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(s);
            }
            self.end();
        }
        delete v;
    }
    void reset()
    {
        trim_active = false;
        early_eos = false;
        source_pending = 0;
        source_eos = marker_sent = done = failed = cut = false;
        for (size_t i = 0; i < drained.size(); i++) {
            drained[i] = false;
            if (i < mft_waiting_input.size()) mft_waiting_input[i] = false;
            if (i < mft_need_input.size()) mft_need_input[i] = 0;
            if (i < mft_have_output.size()) mft_have_output[i] = 0;
            if (i < mft_drain_done.size()) mft_drain_done[i] = false;
        }
        size_t n1 = 0, total = 0;
        bool count_ok = tt::checked_add(queued.size(), early.size(), &n1) &&
                        tt::checked_add(n1, (size_t)(trim_held ? 1u : 0u), &total);
        if (count_ok && total == 0) return;
        auto *drop = count_ok ? new (std::nothrow) std::vector<IMFSample_ *>() : nullptr;
        if (drop && tt::try_vec_grow(*drop, total)) {
            tt::UnwindUndo drop_u(drop, drain_samples_vec);
            if (trim_held) { drop->push_back(trim_held); trim_held = nullptr; }
            for (auto it = early.rbegin(); it != early.rend(); ++it) drop->push_back(*it);
            early.clear();
            for (auto it = queued.rbegin(); it != queued.rend(); ++it) drop->push_back(*it);
            queued.clear();
            while (!drop->empty()) {
                IMFSample_ *s = drop->back();
                drop->pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(s);
            }
            drop_u.end();
            delete drop;
        } else {
            delete drop;
            while (!queued.empty()) {
                IMFSample_ *s = queued.front();
                queued.pop_front();
                tt::com_release_safe(s);
            }
            while (!early.empty()) {
                IMFSample_ *s = early.front();
                early.pop_front();
                tt::com_release_safe(s);
            }
            if (IMFSample_ *th = trim_held) {
                trim_held = nullptr;
                tt::com_release_safe(th);
            }
        }
    }
};

class Session final : public EventGen<Session, IMFMediaSession_> {
public:
    LONG srefs_ = 1;
    SessionAnchor *anchor_ = nullptr;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t drain_cond_ = PTHREAD_COND_INITIALIZER;
    enum State { NONE, STOPPED, STARTED, PAUSED, CLOSED, SHUTDOWN } state_ = NONE;
    State exec_state_ = NONE;
    PresentationClock *clock_;
    Topology *topo_ = nullptr;
    std::vector<Branch> branches_;
    std::vector<tt::ComBox<IMFMediaSource_>> sources_;
    std::vector<tt::ComBox<IMFMediaSink_>> sinks_;
    std::vector<tt::ComBox<IMFMediaSink_>> all_sinks_;
    std::vector<tt::ComBox<IMFActivate_>> all_acts_;
    std::vector<tt::ComBox<IMFShutdown_>> all_transforms_;
    std::vector<EventListener *> listeners_;
    std::vector<EventListener *> parked_;   /* stopped source listeners still pending BeginGetEvent */
    IMFAttributes_ *attrs_ = nullptr;
    IMFTopoLoader_ *custom_loader_ = nullptr;
    /* the command waiting for its sources */
    enum Pending { P_NONE, P_RATE_BEFORE_START, P_SEEK_STOP, P_START, P_PREROLL, P_SINK_START, P_PAUSE, P_STOP, P_CLOSE } pending_ = P_NONE;
    int pending_count_ = 0;
    int pending_stream_stops_ = 0;
    int preroll_count_ = 0;
    HRESULT pending_start_status_ = S_OK;
    LONGLONG start_pos_ = 0;
    PROPVARIANT pending_pos_ = {};
    bool seek_ = false, has_start_pos_ = false, first_start_ = true, ended_ = false, source_eop_ = false;
    bool notify_time_ = false;   /* a topology was set: its first start sends MESessionNotifyPresentationTime */
    bool attached_ = false, sinks_clocked_ = false, sinks_listening_ = false;
    bool pending_init_rate_ = false;
    float pending_init_rate_val_ = 1.0f;
    BOOL pending_init_thin_ = FALSE;
    float rate_ = 1.0f;
    BOOL thin_ = FALSE;
    struct Command { int op; IMFTopology_ *topo; DWORD flags; PROPVARIANT pos; float rate; BOOL thin; };
    struct EventItem { EventListener *l; uint64_t ev_gen; IMFMediaEvent_ *e; uint64_t seq; bool ready; bool shutdown_err; };
    uint64_t ev_seq_ = 0;
    std::deque<Command> commands_;
    std::deque<EventItem> pending_events_;
    bool draining_ = false;
    bool shutdown_requested_ = false;
    bool shutdown_done_ = false;
    uint64_t drain_tid_ = 0;
    bool drain_tid_set_ = false;

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&srefs_, 1, __ATOMIC_ACQ_REL); }
    static void destroy_cb(void *x)
    {
        auto *self = static_cast<Session *>(x);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb);
            if (self->anchor_) {
                { tt::SysvScopedLock l(self->anchor_->lock); self->anchor_->session = nullptr; }
                self->shutdown_sinks();
                SessionAnchor *a = self->anchor_;
                self->anchor_ = nullptr;
                a->release();
            }
            if (auto *c = self->clock_) { self->clock_ = nullptr; c->Release(); }
            if (auto *a = self->attrs_) { self->attrs_ = nullptr; a->Release(); }
            if (auto *cl = self->custom_loader_) { self->custom_loader_ = nullptr; tt::com_release_safe(cl); }
            while (!self->pending_events_.empty()) {
                auto ev = self->pending_events_.back();
                self->pending_events_.pop_back();
                tt::CallRefs erefs;
                if (ev.l) erefs.hold(ev.l);
                if (ev.e) erefs.hold(ev.e, [](void *p) { tt::com_release_safe(static_cast<IMFMediaEvent_ *>(p)); });
            }
            while (!self->commands_.empty()) {
                auto cmd = std::move(self->commands_.back());
                self->commands_.pop_back();
                tt::CallRefs crefs;
                if (cmd.topo) crefs.hold(cmd.topo);
                prop_clear(&cmd.pos);
            }
            if (auto *q = self->queue_) {
                self->queue_ = nullptr;
                tt::CallRefs qref;
                qref.hold(q);
                q->Shutdown();
            }
            cont.end();
        }
        auto detach_boxes = [](auto &vec) {
            for (auto &bx : vec) bx.detach();
            vec.clear();
        };
        detach_boxes(self->sources_);
        detach_boxes(self->sinks_);
        detach_boxes(self->all_sinks_);
        detach_boxes(self->all_acts_);
        detach_boxes(self->all_transforms_);
        for (auto &b : self->branches_) {
            b.stream.detach();
            detach_boxes(b.mft_evgen);
        }
        self->queue_ = nullptr;
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(Session *p) { destroy_cb(p); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&srefs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy_cold(this);
        return (ULONG)r;
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&srefs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&srefs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }

    Session(IMFAttributes_ *attrs)
    {
        ext_ = tt_mf_ifaces::new_session_ext_state(nullptr);
        anchor_ = new (std::nothrow) SessionAnchor(this);
        clock_ = new (std::nothrow) PresentationClock;
        if (tt_mf_create_attributes(&attrs_) < 0) attrs_ = nullptr;
        if (attrs && attrs_) {
            IMFTopoLoader_ *loader = nullptr;
            HRESULT lhr = E_FAIL;
            { tt::AppCall app; attrs->CopyAllItems(attrs_); }
            lhr = mfs_get_unknown(attrs, MF_SESSION_TOPOLOADER, IID_IMFTopoLoader, (void **)&loader);
            if (lhr >= 0 && loader) {
                if (tt_probe_com_iface(loader, 4, true)) custom_loader_ = loader;
                else tt::com_release_safe(loader);
            }
        }
    }
    bool init_ok() const { return anchor_ && clock_ && attrs_; }
    ~Session()
    {
        if (anchor_) {
            { tt::SysvScopedLock l(anchor_->lock); anchor_->session = nullptr; }
            anchor_->release();
        }
        tt_mf_ifaces::delete_session_ext_state(ext_);
        pthread_cond_destroy(&drain_cond_);
        pthread_mutex_destroy(&lock_);
    }
    void set_exec_state(State st)
    {
        exec_state_ = st;
        tt::SysvScopedLock l(lock_);
        if (state_ != SHUTDOWN) state_ = st;
    }
    tt_mf_ifaces::SessionExtState *ext_ = nullptr;

    /* ---- helpers ---- */
    void session_event(MediaEventType type, HRESULT hr, const PROPVARIANT *v = nullptr) { event(type, hr, v); }
    void topology_status(DWORD status)
    {
        IMFMediaEvent_ *e = nullptr;
        PROPVARIANT pv; memset(&pv, 0, sizeof pv);
        pv.vt = VT_UNKNOWN; pv.punkVal = topo_ ? (tt::IUnknown *)static_cast<IMFTopology_ *>(topo_) : nullptr;
        static const GUID null = {};
        if (tt_mf_create_media_event(MESessionTopologyStatus, null, S_OK, &pv, &e) >= 0 && e) {
            e->SetUINT32(MF_EVENT_TOPOLOGY_STATUS, status);
            queue_event(e);
            e->Release();
        }
    }
    bool has_live_listener(IMFMediaEventGenerator_ *g, int kind)
    {
        if (!g) return false;
        tt::SysvScopedLock lk(anchor_->lock);
        for (auto *l : listeners_)
            if (l->gen == g && l->kind == kind && !l->stopped && !l->dead && !l->discarded)
                return true;
        return false;
    }
    HRESULT listen(IMFMediaEventGenerator_ *g, int kind)
    {
        for (auto *l : listeners_) if (l->gen == g && l->kind == kind) return S_OK;
        if (!tt::try_vec_grow(listeners_, listeners_.size() + 1u)) return E_OUTOFMEMORY;
        if (kind == 0 || kind == 1 || kind == 2) {
            std::vector<EventListener *> drop;
            IMFMediaEvent_ *drop_ev[64];
            size_t n_drop_ev = 0;
            EventListener *reused = nullptr;
            size_t replayed = 0;
            {
                tt::SysvScopedLock lk_s(lock_);
                tt::SysvScopedLock lk(anchor_->lock);
                size_t w = 0;
                for (size_t i = 0; i < parked_.size(); i++) {
                    EventListener *p = parked_[i];
                    if (p->dead) {
                        if (tt::try_vec_grow(drop, drop.size() + 1u)) { drop.push_back(p); continue; }
                        parked_[w++] = p;
                        continue;
                    }
                    if (!reused && p->gen == g && p->kind == kind) {
                        p->stopped = false;
                        p->generation++;
                        uint64_t reused_gen = p->generation;
                        while (!p->parked_events.empty()) {
                            IMFMediaEvent_ *pe = p->parked_events.front();
                            p->parked_events.pop_front();
                            if (!tt::try_deque_push_ok(pending_events_)) {
                                if (n_drop_ev < 64) drop_ev[n_drop_ev++] = pe;
                                continue;
                            }
                            pending_events_.push_back({ p, reused_gen, pe, ++ev_seq_, true, false });
                            replayed++;
                        }
                        reused = p;
                        continue;
                    }
                    parked_[w++] = p;
                }
                parked_.resize(w);
            }
            for (size_t k = 0; k < n_drop_ev; k++) tt::com_release_safe(drop_ev[k]);
            for (auto *p : drop) p->Release();
            if (reused) {
                for (size_t k = 0; k < replayed; k++) reused->AddRef();
                listeners_.push_back(reused);
                return S_OK;
            }
        }
        constexpr size_t el_probe = sizeof(EventListener) + 512u + 32u * sizeof(void *);
        EventListener *l = tt::try_alloc_probe(el_probe) ? new (std::nothrow) EventListener(anchor_, g, kind) : nullptr;
        if (!l) return E_OUTOFMEMORY;
        listeners_.push_back(l);
        HRESULT bhr;
        { tt::AppCall app; bhr = g->BeginGetEvent(l, nullptr); }
        if (bhr < 0) {
            for (size_t i = 0; i < listeners_.size(); i++) {
                if (listeners_[i] == l) { listeners_.erase(listeners_.begin() + (long)i); break; }
            }
            { tt::SysvScopedLock lk(anchor_->lock); l->stopped = true; l->dead = true; }
            l->Release();
            return bhr;
        }
        return S_OK;
    }
    void teardown()
    {
        std::vector<EventListener *> drop;
        std::vector<EventListener *> extra_drop;
        {
            tt::SysvScopedLock lk(anchor_->lock);
            size_t w = 0;
            for (size_t i = 0; i < parked_.size(); i++) {
                if (parked_[i]->dead && tt::try_vec_grow(drop, drop.size() + 1u)) drop.push_back(parked_[i]);
                else parked_[w++] = parked_[i];
            }
            parked_.resize(w);
            size_t lw = 0;
            for (auto *l : listeners_) {
                l->stopped = true;
                l->generation++;
                if ((l->kind == 0 || l->kind == 1 || l->kind == 2) && !l->dead && tt::try_vec_grow(parked_, parked_.size() + 1u)) {
                    parked_.push_back(l);
                } else if (tt::try_vec_grow(drop, drop.size() + 1u)) {
                    drop.push_back(l);
                } else {
                    listeners_[lw++] = l;
                }
            }
            listeners_.resize(lw);
            if (lw) extra_drop.swap(listeners_);
        }
        {
            tt::CallRefs drop_refs;
            for (auto *l : drop) if (l) drop_refs.hold(l);
            for (auto *l : extra_drop) if (l) drop_refs.hold(l);
            drop.clear();
            drop.shrink_to_fit();
            extra_drop.clear();
            extra_drop.shrink_to_fit();
        }
        while (!branches_.empty()) {
            Branch &b = branches_.back();
            b.reset();
            while (!b.mft_evgen.empty()) {
                auto eg = std::move(b.mft_evgen.back());
                b.mft_evgen.pop_back();
                eg.reset();
            }
            while (!b.transforms.empty()) {
                IMFTransform_ *t = b.transforms.back();
                b.transforms.pop_back();
                if (t) tt::com_release_safe(t);
            }
            b.stream.reset();
            if (auto *sk = b.sink) { b.sink = nullptr; tt::com_release_safe(sk); }
            if (auto *ms = b.media_sink) { b.media_sink = nullptr; tt::com_release_safe(ms); }
            if (auto *sr = b.source) { b.source = nullptr; tt::com_release_safe(sr); }
            branches_.pop_back();
        }
        attached_ = false;
        sinks_clocked_ = false;
        sinks_listening_ = false;
        pending_init_rate_ = false;
        source_eop_ = notify_time_ = false;
        tt_mf_ifaces::session_ext_set_topology(ext_, nullptr);
        tt::CallRefs refs;
        std::vector<tt::ComBox<IMFMediaSource_>> old_sources;
        std::vector<tt::ComBox<IMFMediaSink_>> old_sinks;
        Topology *old_topo = nullptr;
        {
            tt::SysvScopedLock lk(lock_);
            old_sources.swap(sources_);
            old_sinks.swap(sinks_);
            old_topo = topo_;
            topo_ = nullptr;
        }
        if (old_topo) refs.hold(old_topo);
        hold_comrefs(refs, old_sources);
        std::vector<IMFMediaSink_ *> *sinks_p = hold_comrefs(refs, old_sinks);
        if (sinks_p) {
            for (IMFMediaSink_ *s : *sinks_p) {
                IMFClockStateSink_ *cs = nullptr;
                HRESULT qhr;
                qhr = mfs_qi(s, IID_IMFClockStateSink, (void **)&cs);
                if (qhr >= 0 && cs) {
                    refs.hold(cs, [](void *p) { tt::com_release_safe(static_cast<IMFClockStateSink_ *>(p)); });
                    if (tt_probe_com_iface(cs, 8, true)) clock_->RemoveClockStateSink(cs);
                    refs.undo(cs);
                }
            }
        }
    }
    void remember_sink(IMFMediaSink_ *s)
    {
        if (!s) return;
        for (const auto &k : all_sinks_) if (k.get() == s) return;
        if (!tt::try_vec_grow(all_sinks_, all_sinks_.size() + 1u)) return;
        tt::ComBox<IMFMediaSink_> r;
        if (tt::ComBox<IMFMediaSink_>::retain(s, r)) all_sinks_.push_back(std::move(r));
    }
    void remember_activate(IMFActivate_ *a)
    {
        if (!a) return;
        for (const auto &k : all_acts_) if (k.get() == a) return;
        if (!tt::try_vec_grow(all_acts_, all_acts_.size() + 1u)) return;
        tt::ComBox<IMFActivate_> r;
        if (tt::ComBox<IMFActivate_>::retain(a, r)) all_acts_.push_back(std::move(r));
    }
    void remember_transform(IMFTransform_ *t)
    {
        if (!t) return;
        IMFShutdown_ *sh = nullptr;
        HRESULT hr;
        hr = mfs_qi(t, IID_IMFShutdown, (void **)&sh);
        if (hr < 0 || !tt_probe_com_iface(sh, 5, true)) {
            if (hr >= 0 && tt_probe_com_iface(sh, 3, true)) { tt::AppCall app; sh->Release(); }
            return;
        }
        for (const auto &k : all_transforms_) if (k.get() == sh) { { tt::AppCall app; sh->Release(); } return; }
        if (!tt::try_vec_grow(all_transforms_, all_transforms_.size() + 1u)) { { tt::AppCall app; sh->Release(); } return; }
        tt::ComBox<IMFShutdown_> r;
        if (tt::ComBox<IMFShutdown_>::adopt(sh, r)) all_transforms_.push_back(std::move(r));
    }
    /* Shutdown: all media sinks, activates and shutdownable transforms ever added go down with the session */
    [[gnu::noinline]] void shutdown_sinks()
    {
        tt::CallRefs refs;
        std::vector<tt::ComBox<IMFActivate_>> acts;
        std::vector<tt::ComBox<IMFMediaSink_>> sinks;
        std::vector<tt::ComBox<IMFShutdown_>> transforms;
        acts.swap(all_acts_);
        sinks.swap(all_sinks_);
        transforms.swap(all_transforms_);
        auto *acts_p = hold_comrefs(refs, acts);
        auto *sinks_p = hold_comrefs(refs, sinks);
        auto *transforms_p = hold_comrefs(refs, transforms);
        teardown();
        tt_undo_left();   /* flush any jumped-out rearm pins on this stack before taking anchor_->lock */
        {
            tt::CallRefs drop_refs;
            {
                std::vector<EventListener *> drop;
                std::vector<IMFMediaEvent_ *> drop_ev;
                {
                    tt::SysvScopedLock lk(anchor_->lock);
                    drop.swap(parked_);
                    for (auto *p : drop) {
                        p->stopped = true;
                        p->discarded = true;
                        while (!p->parked_events.empty() && tt::try_vec_grow(drop_ev, drop_ev.size() + 1)) {
                            drop_ev.push_back(p->parked_events.front());
                            p->parked_events.pop_front();
                        }
                    }
                    /* PLY-5 (MF-R): wait for any listener on another thread that already decided to rearm
                     * before shutting down sinks / returning from Shutdown, excluding this thread's own pins. */
                    while (anchor_->rearming > (int)tt_pin_count(anchor_) && !tt_process_only_exiter())
                        tt_cond_wait_look(&anchor_->rearm_cond, &anchor_->lock);
                }
                /* Hold listeners first (LIFO: events release before listeners) and destroy drop/drop_ev
                 * before any Release/Shutdown AppCall so SEH/longjmp cannot leak stack containers or refs. */
                for (auto *p : drop) drop_refs.hold(p);
                for (auto *pe : drop_ev) drop_refs.hold(pe, [](void *x) { tt::com_release_safe(static_cast<IMFMediaEvent_ *>(x)); });
            }
        }
        if (acts_p) {
            for (IMFActivate_ *a : *acts_p) {
                tt::AppCall app;
                if (probe_com_slot(a, 34)) a->ShutdownObject();
            }
        }
        if (sinks_p) {
            for (IMFMediaSink_ *k : *sinks_p) { tt::AppCall app; k->Shutdown(); }
        }
        if (transforms_p) {
            for (IMFShutdown_ *tr : *transforms_p) { tt::AppCall app; tr->Shutdown(); }
        }
    }
    Branch *branch_of_stream(IMFMediaStream_ *s) { for (auto &b : branches_) if (b.stream.get() == s) return &b; return nullptr; }
    Branch *branch_of_sink(IMFStreamSink_ *s) { for (auto &b : branches_) if (b.sink == s) return &b; return nullptr; }

    /* builds the branches of a resolved topology (including arbitrary / nested MF_TOPOLOGY_TEE_NODE fan-outs) */
    int build_chain(Node *start_node, DWORD start_in_idx, int tee_parent,
                    Node *root_source_node, IMFMediaSource_ *root_src, DWORD root_stream_id, LONGLONG root_stop_pos,
                    std::vector<Node *> &visiting)
    {
        if (!tt::try_alloc_probe(2u * ((sizeof(IMFSample_ *) > 512u ? sizeof(IMFSample_ *) : 512u) + 16u * sizeof(void *)))) {
            if (tee_parent < 0 && root_src) tt::com_release_safe(root_src);
            return -1;
        }
        Branch b;
        b.tee_parent = tee_parent;
        if (tee_parent < 0) {
            b.source_node = root_source_node;
            b.source = root_src;
            b.stream_id = root_stream_id;
            b.stop_pos = root_stop_pos;
        }
        auto cleanup_branch = [&]() {
            b.mft_evgen.clear();
            for (auto *tr : b.transforms) { tt::AppCall app; tr->Release(); }
            if (b.sink) { tt::AppCall app; b.sink->Release(); }
            if (b.media_sink) { tt::AppCall app; b.media_sink->Release(); }
            if (b.source) { tt::AppCall app; b.source->Release(); }
        };

        start_node->grab_ref();
        AutoRel<Node> cur_ref{ start_node };
        DWORD in_idx = start_in_idx;
        bool advance_first = (tee_parent < 0);
        for (;;) {
            if (advance_first) {
                Node *nxt = nullptr;
                if (!cur_ref.p->get_output_ref(0, &nxt, &in_idx)) break;
                cur_ref.reset(nxt);
            }
            Node *cur = cur_ref.p;
            advance_first = true;
            if (!cur) break;
            if (std::find(visiting.begin(), visiting.end(), cur) != visiting.end()) break;

            if (cur->type_ == MF_TOPOLOGY_TEE_NODE) {
                if (!tt::try_vec_grow(visiting, visiting.size() + 1u) ||
                    !tt::try_vec_grow(branches_, branches_.size() + 1u)) {
                    cleanup_branch();
                    return -1;
                }
                visiting.push_back(cur);
                b.is_tee = true;
                for (auto *tr : b.transforms) { tt::AppCall app; tr->ProcessMessage(0x10000000 /* NOTIFY_BEGIN_STREAMING */, 0); }
                size_t tee_idx = branches_.size();
                branches_.push_back(std::move(b));
                std::vector<size_t> children;
                Node::LinkVec tee_outs_lv;
                if (tee_outs_lv.v) {
                    auto &tee_outs = *tee_outs_lv.v;
                    cur->snapshot_outputs(tee_outs);
                    for (size_t o = 0; o < tee_outs.size(); o++) {
                        Node *nxt = tee_outs[o].node;
                        if (!nxt) continue;
                        int ci = build_chain(nxt, tee_outs[o].index, (int)tee_idx,
                                             nullptr, nullptr, 0, 0, visiting);
                        if (ci >= 0 && tt::try_vec_grow(children, children.size() + 1u)) children.push_back((size_t)ci);
                    }
                }
                visiting.pop_back();
                if (children.empty()) {
                    /* Dead-end tee branch with no connected output sinks: release COM refs and pop */
                    Branch &dead = branches_[tee_idx];
                    dead.mft_evgen.clear();
                    for (auto *tr : dead.transforms) tt::com_release_safe(tr);
                    dead.transforms.clear();
                    if (dead.source) { tt::com_release_safe(dead.source); dead.source = nullptr; }
                    if (tee_idx + 1 == branches_.size()) branches_.pop_back();
                    return -1;
                }
                branches_[tee_idx].tee_children = std::move(children);
                if (tee_parent < 0 && branches_[tee_idx].source) {
                    bool have = false;
                    for (const auto &s : sources_) if (s.get() == branches_[tee_idx].source) have = true;
                    if (!have) {
                        tt::ComBox<IMFMediaSource_> sr;
                        if (tt::ComBox<IMFMediaSource_>::retain(branches_[tee_idx].source, sr)) {
                            tt::SysvScopedLock lk(lock_);
                            if (tt::try_vec_grow(sources_, sources_.size() + 1u)) sources_.push_back(std::move(sr));
                        }
                    }
                }
                return (int)tee_idx;
            }

            tt::IUnknown *obj = nullptr;
            cur->GetObject(&obj);
            if (!tt_probe_com_iface(obj, 3, true)) break;
            if (cur->type_ == MF_TOPOLOGY_TRANSFORM_NODE) {
                IMFTransform_ *tr = nullptr;
                HRESULT qhr;
                qhr = mfs_qi(obj, IID_IMFTransform, (void **)&tr);
                if (qhr >= 0 && tt_probe_com_iface(tr, 26, true)) {
                    bool is_async = TopoLoader::unlock_async_mft(tr);
                    remember_transform(tr);
                    tt::ComBox<IMFMediaEventGenerator_> eg;
                    if (is_async) {
                        IMFMediaEventGenerator_ *raw_eg = nullptr;
                        HRESULT ehr;
                        ehr = mfs_qi(tr, IID_IMFMediaEventGenerator, (void **)&raw_eg);
                        if (ehr >= 0 && tt_probe_com_iface(raw_eg, 7, true))
                            tt::ComBox<IMFMediaEventGenerator_>::adopt(raw_eg, eg);
                        else {
                            if (ehr >= 0 && tt_probe_com_iface(raw_eg, 3, true)) { tt::AppCall app; raw_eg->Release(); }
                            is_async = false;
                        }
                    }
                    static constexpr GUID kMarkIn = { 0x494bbd00, 0xb031, 0x4e38, { 0x97, 0xc4, 0xd5, 0x42, 0x2d, 0xd6, 0x18, 0xdc } };
                    UINT32 mi = 0;
                    if (cur->GetUINT32(kMarkIn, &mi) >= 0 && mi) b.has_markin = true;
                    size_t next_t = b.transforms.size() + 1u;
                    if (tt::try_vec_grow(b.transforms, next_t) &&
                        tt::try_vec_grow(b.drained, next_t) &&
                        tt::try_vec_grow(b.mft_waiting_input, next_t) &&
                        tt::try_vec_grow(b.async_mft, next_t) &&
                        tt::try_vec_grow(b.mft_need_input, next_t) &&
                        tt::try_vec_grow(b.mft_have_output, next_t) &&
                        tt::try_vec_grow(b.mft_drain_done, next_t) &&
                        tt::try_vec_grow(b.mft_evgen, next_t)) {
                        b.transforms.push_back(tr);
                        b.drained.push_back(false);
                        b.mft_waiting_input.push_back(false);
                        b.async_mft.push_back(is_async);
                        b.mft_need_input.push_back(0);
                        b.mft_have_output.push_back(0);
                        b.mft_drain_done.push_back(false);
                        b.mft_evgen.push_back(std::move(eg));
                    } else {
                        tt::com_release_safe(tr);
                    }
                } else if (qhr >= 0 && tt_probe_com_iface(tr, 3, true)) { tt::AppCall app; tr->Release(); }
            } else if (cur->type_ == MF_TOPOLOGY_OUTPUT_NODE) {
                IMFActivate_ *act = nullptr;
                if (mfs_get_unknown(cur, TT_TOPONODE_ACTIVATE, IID_IMFActivate, (void **)&act) >= 0 && act) {
                    remember_activate(act);
                    { tt::AppCall app; act->Release(); }
                }
                if (auto *old_sink = b.sink) { b.sink = nullptr; tt::com_release_safe(old_sink); }
                IMFStreamSink_ *ss = nullptr;
                HRESULT qhr;
                qhr = mfs_qi(obj, IID_IMFStreamSink, (void **)&ss);
                if (qhr >= 0 && ss) {
                    if (tt_probe_com_iface(ss, 13, true)) b.sink = ss;
                    else tt::com_release_safe(ss);
                }
                if (b.sink) {
                    IMFMediaType_ *pref = nullptr;
                    if (cur->GetInputPrefType(in_idx, &pref) >= 0 && pref) {
                        IMFMediaTypeHandler_ *h = nullptr;
                        HRESULT hhr;
                        { tt::AppCall app; hhr = b.sink->GetMediaTypeHandler(&h); }
                        if (hhr >= 0 && tt_probe_com_iface(h, 9, true)) {
                            tt::AppCall app;
                            h->SetCurrentMediaType(pref);
                            h->Release();
                        } else if (hhr >= 0 && tt_probe_com_iface(h, 3, true)) {
                            tt::AppCall app;
                            h->Release();
                        }
                        pref->Release();
                    }
                    if (auto *old_ms = b.media_sink) { b.media_sink = nullptr; tt::com_release_safe(old_ms); }
                    IMFMediaSink_ *ms = nullptr;
                    HRESULT mhr;
                    { tt::AppCall app; mhr = b.sink->GetMediaSink(&ms); }
                    if (mhr >= 0 && ms) {
                        if (tt_probe_com_iface(ms, 12, true)) b.media_sink = ms;
                        else tt::com_release_safe(ms);
                    }
                }
                { tt::AppCall app; obj->Release(); }
                break;
            }
            { tt::AppCall app; obj->Release(); }
        }
        if (!b.sink) {
            cleanup_branch();
            return -1;
        }
        if (b.source) {
            bool have = false;
            for (const auto &s : sources_) if (s.get() == b.source) have = true;
            if (!have) {
                tt::ComBox<IMFMediaSource_> sr;
                if (tt::ComBox<IMFMediaSource_>::retain(b.source, sr)) {
                    tt::SysvScopedLock lk(lock_);
                    if (tt::try_vec_grow(sources_, sources_.size() + 1u)) sources_.push_back(std::move(sr));
                }
            }
        }
        if (b.media_sink) {
            bool have = false;
            for (const auto &s : sinks_) if (s.get() == b.media_sink) have = true;
            if (!have) {
                remember_sink(b.media_sink);
                tt::ComBox<IMFMediaSink_> sr;
                if (tt::ComBox<IMFMediaSink_>::retain(b.media_sink, sr)) {
                    tt::SysvScopedLock lk(lock_);
                    if (tt::try_vec_grow(sinks_, sinks_.size() + 1u)) sinks_.push_back(std::move(sr));
                }
            }
        }
        for (auto *tr : b.transforms) { tt::AppCall app; tr->ProcessMessage(0x10000000 /* NOTIFY_BEGIN_STREAMING */, 0); }
        if (!tt::try_vec_grow(branches_, branches_.size() + 1u)) {
            cleanup_branch();
            return -1;
        }
        size_t idx = branches_.size();
        branches_.push_back(std::move(b));
        return (int)idx;
    }

    HRESULT build(Topology *t)
    {
        tt::CallRefs refs;
        tt::BoxVec<Node *> snap;
        if (!snap.v) return E_OUTOFMEMORY;
        {
            tt::CallLock tl(&t->mutex());
            if (!t->nodes_.empty() && !tt::try_vec_grow(*snap.v, t->nodes_.size()))
                return E_OUTOFMEMORY;
            for (auto *x : t->nodes_) {
                x->grab_ref();
                snap.v->push_back(x);
            }
        }
        for (auto *x : *snap.v) refs.hold(x);
        for (auto *n : *snap.v) {
            if (n->type_ != MF_TOPOLOGY_SOURCESTREAM_NODE) continue;
            tt::CallRefs irefs;
            IMFMediaSource_ *src = nullptr;
            HRESULT shr = mfs_get_unknown(n, MF_TOPONODE_SOURCE, IID_IMFMediaSource, (void **)&src);
            if (shr >= 0 && src) irefs.hold(src, [](void *p) { tt::com_release_safe(static_cast<IMFMediaSource_ *>(p)); });
            if (shr < 0 || !src || !tt_probe_com_iface(src, 13, true))
                return MF_E_TOPO_MISSING_SOURCE;
            IMFStreamDescriptor_ *sd = nullptr;
            HRESULT sdhr = mfs_get_unknown(n, MF_TOPONODE_STREAM_DESCRIPTOR, IID_IMFStreamDescriptor, (void **)&sd);
            if (sdhr >= 0 && sd) irefs.hold(sd, [](void *p) { tt::com_release_safe(static_cast<IMFStreamDescriptor_ *>(p)); });
            if (sdhr < 0 || !sd || !tt_probe_com_iface(sd, 35, true))
                return MF_E_TOPO_MISSING_STREAM_DESCRIPTOR;
            DWORD stream_id = 0;
            { tt::AppCall app; sd->GetStreamIdentifier(&stream_id); }
            irefs.undo(sd);
            LONGLONG stop_pos = 0;
            UINT64 stop = 0;
            if (n->GetUINT64(MF_TOPONODE_MEDIASTOP, &stop) >= 0) stop_pos = (LONGLONG)stop;
            tt::BoxVec<Node *> visiting;
            if (!visiting.v || !tt::try_vec_grow(*visiting.v, visiting.v->size() + 1)) return E_OUTOFMEMORY;
            visiting.v->push_back(n);
            irefs.give(src);
            build_chain(n, 0, -1, n, src, stream_id, stop_pos, *visiting.v);
        }
        bool any_sink = false;
        for (const auto &b : branches_) if (b.sink) { any_sink = true; break; }
        /* the presentation time source: the first media sink that is one (the audio renderer), else the
         * system time (a new source learns the clock's state with the next Start) */
        IMFPresentationTimeSource_ *ts = nullptr;
        for (const auto &k : sinks_) {
            HRESULT qhr;
            qhr = mfs_qi(k.get(), IID_IMFPresentationTimeSource, (void **)&ts);
            if (qhr >= 0 && ts) {
                if (tt_probe_com_iface(ts, 9, true)) {
                    refs.hold(ts, [](void *p) { tt::com_release_safe(static_cast<IMFPresentationTimeSource_ *>(p)); });
                    break;
                }
                tt::com_release_safe(ts);
            }
            ts = nullptr;
        }
        if (!ts) {
            ts = new (std::nothrow) SystemTimeSource;
            if (!ts) return E_OUTOFMEMORY;
            refs.hold(ts, [](void *p) { tt::com_release_safe(static_cast<IMFPresentationTimeSource_ *>(p)); });
        }
        clock_->SetTimeSource(ts);
        refs.undo(ts);
        attached_ = false;
        return any_sink ? S_OK : MF_E_TOPO_UNSUPPORTED;
    }

    /* ---- the data path ---- */
    enum Pull { GOT, PENDING, END, FAIL };
    void mark_tee_eos(size_t idx, bool is_fail, bool is_cut = false)
    {
        Branch &b = branches_[idx];
        if (is_fail) b.failed = true;
        else b.source_eos = true;
        if (is_cut) b.cut = true;
        b.source_pending = 0;
        for (size_t ci : b.tee_children) mark_tee_eos(ci, is_fail, is_cut);
    }
    Pull pull_tee(size_t tee_idx)
    {
        Branch &parent = branches_[tee_idx];
        IMFSample_ *s = nullptr;
        Pull p = pull(parent, parent.transforms.size(), &s);
        LONGLONG at = 0;
        bool was_cut = false;
        if (p == GOT && parent.stop_pos > 0 && s->GetSampleTime(&at) >= 0 && at >= parent.stop_pos) {
            { tt::AppCall app; s->Release(); }
            parent.source_eos = parent.cut = true;
            was_cut = true;
            p = END;
        }
        if (p == GOT && s) {
            for (size_t ci : parent.tee_children) {
                if (!tt::try_deque_push_ok(branches_[ci].queued)) continue;
                { tt::AppCall app; s->AddRef(); }
                branches_[ci].queued.push_back(s);
            }
            { tt::AppCall app; s->Release(); }
            return GOT;
        }
        if (p == END) {
            mark_tee_eos(tee_idx, false, was_cut);
            return END;
        }
        if (p == FAIL) {
            mark_tee_eos(tee_idx, true);
            return FAIL;
        }
        return PENDING;
    }
    Pull pull(Branch &b, size_t level, IMFSample_ **out)
    {
        *out = nullptr;
        if (level == 0) {
            if (!b.queued.empty()) { *out = b.queued.front(); b.queued.pop_front(); return GOT; }
            if (b.failed) return FAIL;
            if (b.source_eos) return END;
            if (b.tee_parent >= 0) {
                Pull tp = pull_tee((size_t)b.tee_parent);
                if (!b.queued.empty()) { *out = b.queued.front(); b.queued.pop_front(); return GOT; }
                return tp;
            }
            if (!b.source_pending && b.stream) {
                HRESULT hr;
                { tt::AppCall app; hr = b.stream.get()->RequestSample(nullptr); }
                if (hr == MF_E_END_OF_STREAM_) { b.source_eos = true; return END; }
                if (hr == MF_E_MEDIA_SOURCE_WRONGSTATE) return PENDING;
                if (hr < 0) return FAIL;
                b.source_pending++;
            }
            return PENDING;
        }
        auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
        IMFTransform_ *t = b.transforms[level - 1];
        if (b.async_mft[level - 1]) {
            if (b.mft_have_output[level - 1] > 0) {
                b.mft_have_output[level - 1]--;
                MFT_OUTPUT_STREAM_INFO_ info = {};
                { tt::AppCall app; t->GetOutputStreamInfo(0, &info); }
                MFT_OUTPUT_DATA_BUFFER_ buf = {};
                tt::CallRefs orefs;
                if (!(info.dwFlags & 0x300)) {
                    IMFMediaBuffer_ *mb = nullptr;
                    DWORD align = info.cbSize ? info.cbSize : 1u;
                    DWORD cb = info.cbSize >= 65536u ? info.cbSize : (65536u / align * align);
                    if (!cb) cb = align;
                    if (tt_mf_create_sample(&buf.pSample) < 0 || tt_mf_create_memory_buffer(cb, &mb) < 0) {
                        if (buf.pSample) buf.pSample->Release();
                        return FAIL;
                    }
                    buf.pSample->AddBuffer(mb);
                    mb->Release();
                    orefs.hold(buf.pSample, rel_unk);
                }
                IMFSample_ *pre_sample = buf.pSample;
                DWORD status = 0;
                HRESULT hr;
                { tt::AppCall app; hr = t->ProcessOutput(0, 1, &buf, &status); }
                if (buf.pSample != pre_sample) {
                    if (pre_sample) orefs.give(pre_sample);
                    if (buf.pSample) orefs.hold(buf.pSample, rel_unk);
                }
                if (buf.pEvents) rel_unk(buf.pEvents);
                if (hr >= 0 && buf.pSample) { orefs.give(buf.pSample); *out = buf.pSample; return GOT; }
                return PENDING;
            }
            if (b.mft_drain_done[level - 1]) return END;
            if (b.mft_need_input[level - 1] > 0 && !b.drained[level - 1]) {
                IMFSample_ *in = nullptr;
                Pull p = pull(b, level - 1, &in);
                if (p == GOT) {
                    b.mft_need_input[level - 1]--;
                    tt::CallRefs irefs;
                    irefs.hold(in, rel_unk);
                    HRESULT hr;
                    { tt::AppCall app; hr = t->ProcessInput(0, in, 0); }
                    irefs.undo(in);
                    if (hr < 0 && hr != MF_E_NOTACCEPTING) return FAIL;
                    return PENDING;
                }
                if (p == END) {
                    {
                        tt::AppCall app;
                        t->ProcessMessage(0x10000002 /* NOTIFY_END_OF_STREAM */, 0);
                        t->ProcessMessage(1 /* COMMAND_DRAIN */, 0);
                    }
                    b.drained[level - 1] = true;
                    return PENDING;
                }
                return p;
            }
            return PENDING;
        }
        for (int guard = 0; guard < 100000; guard++) {
            if (!b.mft_waiting_input[level - 1]) {
                MFT_OUTPUT_STREAM_INFO_ info = {};
                { tt::AppCall app; t->GetOutputStreamInfo(0, &info); }
                MFT_OUTPUT_DATA_BUFFER_ buf = {};
                tt::CallRefs orefs;
                if (!(info.dwFlags & 0x300 /* PROVIDES / CAN_PROVIDE_SAMPLES */)) {
                    IMFMediaBuffer_ *mb = nullptr;
                    DWORD align = info.cbSize ? info.cbSize : 1u;
                    DWORD cb = info.cbSize >= 65536u ? info.cbSize : (65536u / align * align);
                    if (!cb) cb = align;
                    if (tt_mf_create_sample(&buf.pSample) < 0 || tt_mf_create_memory_buffer(cb, &mb) < 0) {
                        if (buf.pSample) buf.pSample->Release();
                        return FAIL;
                    }
                    buf.pSample->AddBuffer(mb);
                    mb->Release();
                    orefs.hold(buf.pSample, rel_unk);
                }
                IMFSample_ *pre_sample = buf.pSample;
                DWORD status = 0;
                HRESULT hr;
                { tt::AppCall app; hr = t->ProcessOutput(0, 1, &buf, &status); }
                if (buf.pSample != pre_sample) {
                    if (pre_sample) orefs.give(pre_sample);
                    if (buf.pSample) orefs.hold(buf.pSample, rel_unk);
                }
                if (buf.pEvents) rel_unk(buf.pEvents);
                if (hr >= 0 && buf.pSample) { orefs.give(buf.pSample); *out = buf.pSample; return GOT; }
                if (buf.pSample) orefs.undo(buf.pSample);
                if (hr == MF_E_TRANSFORM_STREAM_CHANGE) {   /* keep the subtype, take the new geometry */
                    tt::CallRefs refs;
                    auto rel = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
                    GUID want = {}, sub = {};
                    IMFMediaTypeHandler_ *h = nullptr;
                    if (level == b.transforms.size() && b.sink) {
                        HRESULT hhr;
                        { tt::AppCall app; hhr = b.sink->GetMediaTypeHandler(&h); }
                        if (hhr >= 0 && h) {
                            refs.hold(h, rel);
                            if (tt_probe_com_iface(h, 9, true)) {
                                IMFMediaType_ *cur = nullptr;
                                HRESULT chr;
                                { tt::AppCall app; chr = h->GetCurrentMediaType(&cur); }
                                if (chr >= 0 && cur) {
                                    refs.hold(cur, rel);
                                    if (tt_probe_com_slots(cur, { 10 }))
                                        mfs_get_guid(cur, MF_MT_SUBTYPE, &want);
                                    refs.undo(cur);
                                }
                            } else {
                                refs.undo(h);
                                h = nullptr;
                            }
                        }
                    }
                    bool set = false;
                    for (DWORD i = 0; !set; i++) {
                        IMFMediaType_ *avail = nullptr;
                        HRESULT ghr;
                        { tt::AppCall app; ghr = t->GetOutputAvailableType(0, i, &avail); }
                        if (ghr < 0 || !avail) break;
                        refs.hold(avail, rel);
                        HRESULT shr = E_FAIL;
                        if (tt_probe_com_slots(avail, { 10 }))
                            shr = mfs_get_guid(avail, MF_MT_SUBTYPE, &sub);
                        if (shr >= 0 && (guid_eq(sub, want) || guid_eq(want, GUID{}))) {
                            { tt::AppCall app; set = t->SetOutputType(0, avail, 0) >= 0; }
                            if (set && h) {
                                IMFMediaType_ *full = nullptr;
                                HRESULT fhr;
                                { tt::AppCall app; fhr = t->GetOutputCurrentType(0, &full); }
                                if (fhr >= 0 && full) {
                                    refs.hold(full, rel);
                                    if (tt_probe_com_iface(full, 33, true)) {
                                        tt::AppCall app;
                                        h->SetCurrentMediaType(full);
                                    }
                                    refs.undo(full);
                                }
                            }
                        }
                        refs.undo(avail);
                    }
                    if (h) refs.undo(h);
                    if (!set) return FAIL;
                    continue;
                }
                if (hr != MF_E_TRANSFORM_NEED_MORE_INPUT) return FAIL;
                b.mft_waiting_input[level - 1] = true;
            }
            if (b.drained[level - 1]) return END;
            IMFSample_ *in = nullptr;
            Pull p = pull(b, level - 1, &in);
            if (p == GOT) {
                tt::CallRefs irefs;
                irefs.hold(in, rel_unk);
                HRESULT hr;
                { tt::AppCall app; hr = t->ProcessInput(0, in, 0); }
                irefs.undo(in);
                if (hr < 0 && hr != MF_E_NOTACCEPTING) return FAIL;
                b.mft_waiting_input[level - 1] = false;
                continue;
            }
            if (p == END) {
                {
                    tt::AppCall app;
                    t->ProcessMessage(0x10000002 /* NOTIFY_END_OF_STREAM */, 0);
                    t->ProcessMessage(1 /* COMMAND_DRAIN */, 0);
                }
                b.drained[level - 1] = true;
                b.mft_waiting_input[level - 1] = false;
                continue;
            }
            return p;
        }
        return FAIL;
    }
    void pump(Branch &b)
    {
        if (b.is_tee) {
            for (size_t ci : b.tee_children) pump(branches_[ci]);
            return;
        }
        if (!b.sink) return;
        if (pending_ != P_NONE && pending_ != P_PREROLL && pending_ != P_SINK_START &&
            !(pending_ == P_SEEK_STOP && b.source_eos)) return;
        if (exec_state_ != STARTED && exec_state_ != PAUSED && pending_ != P_PREROLL) return;
        auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
        while (b.sink_requests > 0 && !b.marker_sent) {
            IMFSample_ *s = nullptr;
            Pull p = pull(b, b.transforms.size(), &s);
            /* shortcut: ends with a whole sample; cut the last sound sample when the 50 ms of a wave file matter */
            if (p == GOT) {
                tt::CallRefs srefs;
                srefs.hold(s, rel_unk);
                LONGLONG at = 0;
                if (b.stop_pos > 0 && s->GetSampleTime(&at) >= 0 && at >= b.stop_pos) {
                    srefs.undo(s);
                    b.source_eos = b.cut = true;
                    p = END;
                } else {
                    if (b.trim_active) {
                        LONGLONG st = 0, sd = 0;
                        if (s->GetSampleTime(&st) >= 0 && st < b.trim_pos &&
                            s->GetSampleDuration(&sd) >= 0 && sd > 0) {
                            uint64_t dist = (uint64_t)b.trim_pos - (uint64_t)st;
                            if ((uint64_t)sd <= dist) {
                                if (auto *th = b.trim_held) { b.trim_held = nullptr; tt::com_release_safe(th); }
                                srefs.give(s);
                                b.trim_held = s;
                                continue;
                            }
                            s->SetSampleTime(b.trim_pos);
                            s->SetSampleDuration((LONGLONG)((uint64_t)sd - dist));
                        }
                        if (auto *th = b.trim_held) { b.trim_held = nullptr; tt::com_release_safe(th); }
                        b.trim_active = false;
                    }
                    b.sink_requests--;
                    { tt::AppCall app; b.sink->ProcessSample(s); }
                    srefs.undo(s);
                    continue;
                }
            }
            if (p == END && b.trim_active && b.trim_held) {
                IMFSample_ *last = b.trim_held;
                b.trim_held = nullptr;
                b.trim_active = false;
                b.sink_requests--;
                tt::CallRefs srefs;
                srefs.hold(last, rel_unk);
                { tt::AppCall app; b.sink->ProcessSample(last); }
                srefs.undo(last);
                continue;
            }
            if (p == END || p == FAIL) {
                if (p == FAIL) {
                    TT_TRACE("mf: media session: a branch failed, ending it\n");
                    b.failed = true;
                }
                b.marker_sent = true;
                { tt::AppCall app; b.sink->PlaceMarker(MFSTREAMSINK_MARKER_ENDOFSEGMENT, nullptr, nullptr); }
            }
            break;
        }
    }
    void check_end()
    {
        if (ended_ || exec_state_ != STARTED || pending_ != P_NONE || branches_.empty()) return;
        bool over = source_eop_;
        for (auto &b : branches_) {
            if (b.cut) over = true;
            if (b.is_tee || !b.sink) continue;
            if (!b.done) return;
            if (b.failed) over = true;
        }
        if (!over) return;
        ended_ = true;
        source_eop_ = false;
        session_event(MEEndOfPresentation, S_OK);
        topology_status(MF_TOPOSTATUS_ENDED);
        clock_->Stop();
        for (const auto &s : sources_) { tt::AppCall app; s.get()->Stop(); }
        for (auto &b : branches_) {
            for (auto *t : b.transforms) { tt::AppCall app; t->ProcessMessage(0 /* COMMAND_FLUSH */, 0); }
            b.reset();
            b.sink_requests = 0;
        }
        set_exec_state(STOPPED);
        first_start_ = true;
        session_event(MESessionEnded, S_OK);
    }

    /* ---- events from sources, streams, sinks ---- */
    /* Reserve a FIFO slot before BeginGetEvent re-arms so the re-arm always completes before
     * drain() dispatches this event, while keeping multi-event order strictly FIFO. */
    uint64_t reserve_event(EventListener *l, uint64_t ev_gen)
    {
        l->AddRef();
        uint64_t seq = 0;
        {
            tt::SysvScopedLock lk(lock_);
            if (state_ != SHUTDOWN && !shutdown_requested_ && !l->is_stopped_or_stale(ev_gen) &&
                tt::try_deque_push_ok(pending_events_)) {
                seq = ++ev_seq_;
                pending_events_.push_back({ l, ev_gen, nullptr, seq, false, false });
            }
        }
        if (!seq) l->Release();
        return seq;
    }
    void publish_event(uint64_t seq, IMFMediaEvent_ *e)
    {
        if (!seq) return;
        if (e) e->AddRef();
        bool kick = false, found = false;
        {
            tt::SysvScopedLock lk(lock_);
            for (auto &it : pending_events_) {
                if (it.seq == seq) {
                    it.e = e;
                    it.ready = true;
                    found = true;
                    break;
                }
            }
            if (found && state_ != SHUTDOWN && !shutdown_requested_) kick = claim_drain_locked();
        }
        if (!found && e) e->Release();
        if (kick) tt_mf_queue_work(run_drain, this);
    }
    void post_listener_shutdown(EventListener *l, uint64_t ev_gen)
    {
        l->AddRef();
        bool drop = false, kick = false;
        {
            tt::SysvScopedLock lk(lock_);
            if (state_ == SHUTDOWN || shutdown_requested_ || l->is_stale_or_discarded(ev_gen) ||
                !tt::try_deque_push_ok(pending_events_)) drop = true;
            else {
                pending_events_.push_back({ l, ev_gen, nullptr, ++ev_seq_, true, true });
                kick = claim_drain_locked();
            }
        }
        if (drop) l->Release();
        else if (kick) tt_mf_queue_work(run_drain, this);
    }
    void handle_event(EventListener *l, uint64_t ev_gen, IMFMediaEvent_ *e)
    {
        if (l->is_stopped_or_stale(ev_gen)) return;
        if (!tt_probe_com_iface(e, 37, true)) return;
        MediaEventType type = 0; HRESULT status = S_OK;
        PROPVARIANT v; memset(&v, 0, sizeof v);
        { tt::AppCall app; e->GetType(&type); e->GetStatus(&status); e->GetValue(&v); }
        tt::CallRefs refs;
        tt::IUnknown *v_unk = nullptr;
        if (v.vt == VT_UNKNOWN && v.punkVal) {
            v_unk = (tt::IUnknown *)v.punkVal;
            v.vt = VT_EMPTY;
            v.punkVal = nullptr;
            refs.hold(v_unk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        }
        tt::ComBoxNode<IMFMediaStream_> *new_stream_box = nullptr;
        IMFMediaSource_ *stream_src = nullptr;
        DWORD stream_id = 0;
        if ((type == MENewStream || type == MEUpdatedStream) && v_unk && tt_probe_com_iface(v_unk, 3, true)) {
            IMFMediaStream_ *raw = nullptr;
            HRESULT qhr;
            qhr = mfs_qi(v_unk, IID_IMFMediaStream, (void **)&raw);
            if (qhr >= 0 && raw) {
                refs.hold(raw, [](void *p) { tt::com_release_safe(static_cast<IMFMediaStream_ *>(p)); });
                if (tt_probe_com_iface(raw, 10, true)) {
                    IMFStreamDescriptor_ *sd = nullptr;
                    HRESULT sdhr;
                    { tt::AppCall app; sdhr = raw->GetStreamDescriptor(&sd); }
                    if (sdhr >= 0 && sd) {
                        refs.hold(sd, [](void *p) { tt::com_release_safe(static_cast<IMFStreamDescriptor_ *>(p)); });
                        if (tt_probe_com_iface(sd, 34, true)) { tt::AppCall app; sd->GetStreamIdentifier(&stream_id); }
                        refs.undo(sd);
                    }
                    HRESULT mshr;
                    { tt::AppCall app; mshr = raw->GetMediaSource(&stream_src); }
                    if (mshr < 0) stream_src = nullptr;
                    else if (stream_src) refs.hold(stream_src, [](void *p) { tt::com_release_safe(static_cast<IMFMediaSource_ *>(p)); });
                    tt::ComBox<IMFMediaStream_> tmp;
                    refs.give(raw);
                    if (tt::ComBox<IMFMediaStream_>::adopt(raw, tmp)) {
                        new_stream_box = tmp.detach();
                        if (new_stream_box) refs.hold(new_stream_box, [](void *p) { static_cast<tt::ComBoxNode<IMFMediaStream_> *>(p)->release(); });
                    }
                }
            }
        }
        switch (type) {
        case MENewStream: case MEUpdatedStream: {
            if (!new_stream_box || !new_stream_box->ptr || !stream_src) break;
            for (auto &b : branches_) {
                if (b.stream_id != stream_id || stream_src != b.source) continue;
                bool changed = (b.stream.get() != new_stream_box->ptr);
                if (changed) {
                    new_stream_box->pin();
                    b.stream = tt::ComBox<IMFMediaStream_>(new_stream_box);
                }
                if (type == MENewStream || changed) listen(new_stream_box->ptr, 1);
            }
            break;
        }
        case 217 /* MESourceRateChanged */:
            if (l->kind == 0 && pending_ == P_RATE_BEFORE_START && --pending_count_ <= 0) {
                pending_ = P_NONE;
                attach_sink_clocks();
                clock_->set_rate(pending_init_rate_val_);
                start_sources(pending_pos_);
            }
            break;
        case MESourceStarted: case MESourceSeeked:
            if (l->kind == 0 && pending_ == P_START && --pending_count_ <= 0) complete_pending(status);
            break;
        case MESourcePaused:
            if (l->kind == 0 && pending_ == P_PAUSE && --pending_count_ <= 0) complete_pending(status);
            break;
        case MESourceStopped:
            if (l->kind == 0 && (pending_ == P_STOP || pending_ == P_CLOSE) && --pending_count_ <= 0) complete_pending(status);
            else if (l->kind == 0 && pending_ == P_SEEK_STOP) {
                if (pending_count_ > 0) pending_count_--;
                if (status < 0) {
                    for (auto &b : branches_) {
                        if (static_cast<IMFMediaEventGenerator_ *>(b.source) == l->gen && b.await_stop) {
                            b.await_stop = false;
                            if (pending_stream_stops_ > 0) pending_stream_stops_--;
                        }
                    }
                }
                if (pending_count_ <= 0 && pending_stream_stops_ <= 0) complete_pending(status);
            }
            break;
        case MEEndOfPresentation:
            if (l->kind == 0 && pending_ != P_SEEK_STOP && pending_ != P_STOP &&
                (pending_ == P_PREROLL || pending_ == P_SINK_START || pending_ == P_START ||
                 exec_state_ == STARTED || exec_state_ == PAUSED)) {
                source_eop_ = true;
                check_end();
            }
            break;
        case MEStreamStarted: case MEStreamSeeked:
            for (auto &b : branches_) if (static_cast<IMFMediaEventGenerator_ *>(b.stream.get()) == l->gen && b.await_start) b.await_start--;
            break;
        case MEStreamStopped:   /* everything before it on the queue is gone: a start event a source skipped is owed no more */
            for (auto &b : branches_) {
                if (static_cast<IMFMediaEventGenerator_ *>(b.stream.get()) == l->gen) {
                    b.await_start = 0;
                    if (pending_ == P_SEEK_STOP && b.await_stop) {
                        b.await_stop = false;
                        if (pending_stream_stops_ > 0) pending_stream_stops_--;
                    }
                }
            }
            if (pending_ == P_SEEK_STOP && pending_count_ <= 0 && pending_stream_stops_ <= 0) complete_pending(S_OK);
            break;
        case MEMediaSample: {
            Branch *b = nullptr;
            for (auto &x : branches_) if (static_cast<IMFMediaEventGenerator_ *>(x.stream.get()) == l->gen) b = &x;
            IMFSample_ *s = nullptr;
            if (v_unk && tt_probe_com_iface(v_unk, 3, true)) {
                HRESULT qhr;
                qhr = mfs_qi(v_unk, IID_IMFSample, (void **)&s);
                if (qhr < 0) s = nullptr;
            }
            /* from before the seek, or from before a Stop (stopped, no start yet: every sample is old) */
            if (b && (b->await_start || (exec_state_ == STOPPED && pending_ != P_START && pending_ != P_PREROLL))) { if (s) tt::com_release_safe(s); break; }
            if (b && s && pending_ == P_START) {
                if (tt::try_deque_push_ok(b->early)) b->early.push_back(s);
                else tt::com_release_safe(s);
                break;
            }   /* the branch restarts first */
            if (b && s) {
                if (b->source_pending) b->source_pending--;
                if (tt::try_deque_push_ok(b->queued)) {
                    b->queued.push_back(s);
                    pump(*b);
                } else {
                    tt::com_release_safe(s);
                }
                if (pending_ == P_SINK_START && pending_count_ <= 0) maybe_emit_session_started();
            } else if (s) tt::com_release_safe(s);
            break;
        }
        case MEEndOfStream: {
            if (exec_state_ == STOPPED && pending_ != P_START && pending_ != P_PREROLL) break;   /* from before a Stop */
            for (auto &b : branches_) if (static_cast<IMFMediaEventGenerator_ *>(b.stream.get()) == l->gen && !b.await_start && pending_ == P_START) b.early_eos = true;
            for (auto &b : branches_) if (static_cast<IMFMediaEventGenerator_ *>(b.stream.get()) == l->gen && !b.await_start && pending_ != P_START) { b.source_eos = true; b.source_pending = 0; pump(b); }
            if (pending_ == P_SINK_START && pending_count_ <= 0) maybe_emit_session_started();
            break;
        }
        case MEStreamSinkStarted: {
            if (l->kind == 2 && pending_ == P_SINK_START) {
                for (auto &b : branches_) {
                    if (static_cast<IMFMediaEventGenerator_ *>(b.sink) == l->gen && b.await_sink_start) {
                        b.await_sink_start = false;
                        if (pending_count_ > 0) pending_count_--;
                    }
                }
                if (pending_count_ <= 0) maybe_emit_session_started();
            }
            break;
        }
        case MEStreamSinkRequestSample: {
            for (auto &b : branches_) if (static_cast<IMFMediaEventGenerator_ *>(b.sink) == l->gen) { b.sink_requests++; pump(b); }
            break;
        }
        case MEStreamSinkMarker: {
            for (auto &b : branches_) if (static_cast<IMFMediaEventGenerator_ *>(b.sink) == l->gen && b.marker_sent && status >= 0) b.done = true;
            check_end();
            break;
        }
        case MEStreamSinkPrerolled: {
            if (l->kind == 2 && pending_ == P_PREROLL && --preroll_count_ <= 0) {
                pending_ = P_NONE;
                finish_start(pending_start_status_);
            }
            break;
        }
        case 601 /* METransformNeedInput */: {
            for (auto &b : branches_) {
                for (size_t i = 0; i < b.mft_evgen.size(); i++) {
                    if (b.mft_evgen[i].get() == l->gen) {
                        b.mft_need_input[i]++;
                        if (exec_state_ == STARTED || exec_state_ == PAUSED || pending_ == P_PREROLL) {
                            IMFSample_ *in = nullptr;
                            Pull p = pull(b, i, &in);
                            if (p == GOT) {
                                b.mft_need_input[i]--;
                                tt::CallRefs irefs;
                                irefs.hold(in, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                                { tt::AppCall app; b.transforms[i]->ProcessInput(0, in, 0); }
                                irefs.undo(in);
                            } else if (p == END && !b.drained[i]) {
                                {
                                    tt::AppCall app;
                                    b.transforms[i]->ProcessMessage(0x10000002 /* NOTIFY_END_OF_STREAM */, 0);
                                    b.transforms[i]->ProcessMessage(1 /* COMMAND_DRAIN */, 0);
                                }
                                b.drained[i] = true;
                            }
                        }
                    }
                }
            }
            break;
        }
        case 602 /* METransformHaveOutput */: {
            for (auto &b : branches_) {
                for (size_t i = 0; i < b.mft_evgen.size(); i++) {
                    if (b.mft_evgen[i].get() == l->gen) {
                        b.mft_have_output[i]++;
                        pump(b);
                    }
                }
            }
            break;
        }
        case 603 /* METransformDrainComplete */: {
            for (auto &b : branches_) {
                for (size_t i = 0; i < b.mft_evgen.size(); i++) {
                    if (b.mft_evgen[i].get() == l->gen) {
                        b.mft_drain_done[i] = true;
                        pump(b);
                    }
                }
            }
            break;
        }
        case MEError_:
            session_event(MEError_, status);
            break;
        default: break;
        }
        prop_clear(&v);
    }

    /* ---- commands ---- */
    enum { C_SETTOPO, C_START, C_PAUSE, C_STOP, C_CLOSE, C_CLEAR, C_RATE };
    bool claim_drain_locked()
    {
        if (draining_) return false;
        draining_ = true;
        AddRef();
        return true;
    }
    HRESULT submit_cmd(const Command &c)
    {
        bool kick = false;
        {
            tt::SysvScopedLock l(lock_);
            if (state_ == SHUTDOWN) return MF_E_SHUTDOWN;
            if (!tt::try_deque_push_ok(commands_)) return E_OUTOFMEMORY;
            commands_.push_back(c);
            kick = claim_drain_locked();
        }
        if (kick) tt_mf_queue_work(run_drain, this);
        return S_OK;
    }
    static void unwind_drain(void *p)
    {
        if (!p) return;
        auto *self = (Session *)p;
        tt_mutex_lock_plain(&self->lock_);
        self->draining_ = false;
        self->drain_tid_set_ = false;
        pthread_cond_broadcast(&self->drain_cond_);
        tt_mutex_unlock_plain(&self->lock_);
    }
    static void unwind_drain_ref(void *p)
    {
        if (p && !tt_unwind_ending) ((Session *)p)->Release();
    }
    static void run_drain(void *p)
    {
        Session *s = (Session *)p;
        tt::UnwindUndo ref_undo((void *)s, unwind_drain_ref);
        s->drain();
        ref_undo.end();
        s->Release();
    }
    void finish_shutdown_unlocked()
    {
        {
            tt::SysvScopedLock lk(anchor_->lock);
            for (auto *l : listeners_) { l->stopped = true; l->discarded = true; l->generation++; }
            for (auto *p : parked_) { p->stopped = true; p->discarded = true; p->generation++; }
        }
        if (exec_state_ == STARTED || exec_state_ == PAUSED) {
            clock_->Stop();
            for (const auto &s : sources_) { tt::AppCall app; s.get()->Stop(); }
        }
        shutdown_sinks();
        exec_state_ = SHUTDOWN;
    }
    /* serializes all event/command/shutdown execution via draining_ strictly outside lock_ */
    void drain()
    {
        tt::UnwindUndo drain_undo((void *)this, unwind_drain, /*at_end=*/true);
        {
            tt::SysvScopedLock lk(lock_);
            drain_tid_ = tt_fiber_id();
            drain_tid_set_ = true;
        }
        for (;;) {
            EventItem ev = { nullptr, 0, nullptr, 0, false, false };
            Command cmd = {};
            bool have_ev = false, have_cmd = false, do_shutdown = false;
            {
                tt::SysvScopedLock lk(lock_);
                if (shutdown_requested_) {
                    do_shutdown = !shutdown_done_;
                    if (!do_shutdown) {
                        draining_ = false;
                        drain_tid_set_ = false;
                        drain_undo.end();
                        pthread_cond_broadcast(&drain_cond_);
                        return;
                    }
                } else if (!pending_events_.empty() && pending_events_.front().ready) {
                    ev = pending_events_.front();
                    pending_events_.pop_front();
                    have_ev = true;
                } else if (pending_events_.empty() && pending_ == P_NONE && !commands_.empty()) {
                    cmd = commands_.front();
                    commands_.pop_front();
                    have_cmd = true;
                } else {
                    draining_ = false;
                    drain_tid_set_ = false;
                    drain_undo.end();
                    pthread_cond_broadcast(&drain_cond_);
                    return;
                }
            }
            if (do_shutdown) {
                finish_shutdown_unlocked();
                tt::CallRefs drain_refs;
                {
                    std::vector<EventItem> leftover_ev;
                    std::vector<Command> leftover_cmd;
                    {
                        tt::SysvScopedLock lk(lock_);
                        shutdown_done_ = true;
                        while (!pending_events_.empty() && tt::try_vec_grow(leftover_ev, leftover_ev.size() + 1u)) {
                            leftover_ev.push_back(std::move(pending_events_.front()));
                            pending_events_.pop_front();
                        }
                        while (!commands_.empty() && tt::try_vec_grow(leftover_cmd, leftover_cmd.size() + 1u)) {
                            leftover_cmd.push_back(std::move(commands_.front()));
                            commands_.pop_front();
                        }
                        draining_ = false;
                        drain_tid_set_ = false;
                        drain_undo.end();
                        pthread_cond_broadcast(&drain_cond_);
                    }
                    for (auto &x : leftover_ev) {
                        if (x.l) drain_refs.hold(x.l, [](void *p) { static_cast<EventListener *>(p)->Release(); });
                        if (x.e) drain_refs.hold(x.e, [](void *p) { tt::com_release_safe(static_cast<IMFMediaEvent_ *>(p)); });
                    }
                    for (auto &x : leftover_cmd) {
                        if (x.topo) drain_refs.hold(x.topo, [](void *p) { tt::com_release_safe(static_cast<IMFTopology_ *>(p)); });
                        prop_clear(&x.pos);
                    }
                    leftover_ev.clear();
                    leftover_cmd.clear();
                    for (;;) {
                        EventItem ev_rem{}; bool got_ev = false;
                        Command cmd_rem{}; bool got_cmd = false;
                        {
                            tt::SysvScopedLock lk(lock_);
                            if (!pending_events_.empty()) { ev_rem = std::move(pending_events_.front()); pending_events_.pop_front(); got_ev = true; }
                            else if (!commands_.empty()) { cmd_rem = std::move(commands_.front()); commands_.pop_front(); got_cmd = true; }
                        }
                        if (!got_ev && !got_cmd) break;
                        if (got_ev) {
                            if (ev_rem.l) drain_refs.hold(ev_rem.l, [](void *p) { static_cast<EventListener *>(p)->Release(); });
                            if (ev_rem.e) drain_refs.hold(ev_rem.e, [](void *p) { tt::com_release_safe(static_cast<IMFMediaEvent_ *>(p)); });
                        } else {
                            if (cmd_rem.topo) drain_refs.hold(cmd_rem.topo, [](void *p) { tt::com_release_safe(static_cast<IMFTopology_ *>(p)); });
                            prop_clear(&cmd_rem.pos);
                        }
                    }
                }
                return;
            }
            if (have_ev) {
                if (ev.shutdown_err) {
                    if (!ev.l->is_stale_or_discarded(ev.ev_gen)) handle_listener_shutdown(ev.l);
                } else if (ev.e) {
                    handle_event(ev.l, ev.ev_gen, ev.e);
                    { tt::AppCall app; ev.e->Release(); }
                }
                ev.l->Release();
            } else if (have_cmd) {
                execute(cmd);
                if (cmd.topo) { tt::AppCall app; cmd.topo->Release(); }
                prop_clear(&cmd.pos);
            }
        }
    }
    void attach_sink_clocks()
    {
        for (const auto &k : sinks_) {
            IMFPresentationClock_ *cur_clk = nullptr;
            HRESULT ghr;
            { tt::AppCall app; ghr = k.get()->GetPresentationClock(&cur_clk); }
            if (ghr >= 0 && cur_clk && tt_probe_com_iface(cur_clk, 3, true)) {
                tt::AppCall app;
                cur_clk->Release();
            } else {
                cur_clk = nullptr;
            }
            if (!sinks_clocked_) {
                tt::AppCall app;
                k.get()->SetPresentationClock(clock_);
            }
        }
        sinks_clocked_ = true;
    }
    void query_sink_counts()
    {
        for (const auto &k : sinks_) {
            DWORD scnt = 0;
            { tt::AppCall app; k.get()->GetStreamSinkCount(&scnt); }
        }
    }
    void start_sources(const PROPVARIANT &pos)
    {
        pending_ = P_START;
        pending_count_ = (int)sources_.size();
        for (const auto &s : sources_) {
            tt::CallRefs pd_refs;
            IMFPresentationDescriptor_ *pd = nullptr;
            for (auto &b : branches_) if (b.source == s.get() && !pd) mfs_get_unknown(b.source_node, MF_TOPONODE_PRESENTATION_DESCRIPTOR, IID_IMFPresentationDescriptor, (void **)&pd);
            if (pd) pd_refs.hold(pd, [](void *p) { tt::com_release_safe(static_cast<IMFPresentationDescriptor_ *>(p)); });
            tt::StackGuid null_fmt(GUID{});
            HRESULT hr = !null_fmt ? E_OUTOFMEMORY : MF_E_TOPO_MISSING_PRESENTATION_DESCRIPTOR;
            if (pd && null_fmt) { tt::AppCall app; hr = s.get()->Start(pd, null_fmt.ptr(), &pos); }
            pd_refs.undo(pd);
            if (hr < 0) {
                pending_ = P_NONE;
                if (hr == MF_E_SHUTDOWN) hr = seek_ ? S_OK : MF_E_INVALIDREQUEST;
                session_event(MESessionStarted, hr);
                return;
            }
            /* a seek, or a restart after Stop, can leave old samples queued (events queue in pending_events_ until drain resumes) */
            for (auto &b : branches_) if (b.source == s.get() && (seek_ || (exec_state_ == STOPPED && b.stream))) b.await_start++;
        }
        if (!sinks_listening_) {
            for (auto &b : branches_) {
                if (b.sink) listen(b.sink, 2);
                for (auto &eg : b.mft_evgen) if (eg) listen(eg.get(), 3);
            }
            sinks_listening_ = true;
        }
    }
    void emit_session_started(HRESULT status)
    {
        pending_ = P_NONE;
        first_start_ = false;
        IMFMediaEvent_ *e = nullptr;
        static const GUID null = {};
        if (notify_time_ && status >= 0) {
            notify_time_ = false;
            if (tt_mf_create_media_event(MESessionNotifyPresentationTime, null, S_OK, nullptr, &e) >= 0 && e) {
                e->SetUINT64(MF_EVENT_START_PRESENTATION_TIME, (UINT64)start_pos_);
                e->SetUINT64(MF_EVENT_PRESENTATION_TIME_OFFSET, 0);
                e->SetUINT64(MF_EVENT_START_PRESENTATION_TIME_AT_OUTPUT_, (UINT64)start_pos_);
                queue_event(e);
                e->Release();
            }
        }
        e = nullptr;
        if (tt_mf_create_media_event(MESessionStarted, null, status, nullptr, &e) >= 0 && e) {
            e->SetUINT64(MF_EVENT_PRESENTATION_TIME_OFFSET, 0);
            queue_event(e);
            e->Release();
        }
        for (auto &b : branches_) pump(b);
        check_end();
    }
    void maybe_emit_session_started()
    {
        if (pending_ != P_SINK_START || pending_count_ > 0) return;
        if (first_start_ && rate_ == 0.0f) {
            for (auto &b : branches_) {
                if (b.sink_requests > 0 && b.source_pending > 0 && !b.source_eos) return;
            }
        }
        emit_session_started(pending_start_status_);
    }
    void handle_listener_shutdown(EventListener *l)
    {
        if (pending_ == P_RATE_BEFORE_START && l->kind == 0) {
            if (--pending_count_ <= 0) {
                pending_ = P_NONE;
                session_event(MESessionStarted, MF_E_INVALIDREQUEST);
            }
        } else if (pending_ == P_SEEK_STOP) {
            if (l->kind == 0) {
                pending_ = P_NONE;
                pending_count_ = 0;
                pending_stream_stops_ = 0;
                for (auto &b : branches_) b.await_stop = false;
                session_event(MESessionStarted, seek_ ? S_OK : MF_E_INVALIDREQUEST);
            } else if (l->kind == 1) {
                for (auto &b : branches_) {
                    if (static_cast<IMFMediaEventGenerator_ *>(b.stream.get()) == l->gen && b.await_stop) {
                        b.await_stop = false;
                        if (pending_stream_stops_ > 0) pending_stream_stops_--;
                    }
                }
                if (pending_count_ <= 0 && pending_stream_stops_ <= 0) complete_pending(S_OK);
            }
        } else if (pending_ == P_CLOSE && l->kind == 0) {
            pending_ = P_NONE;
            pending_count_ = 0;
            finish_close(MF_E_SHUTDOWN);
        } else if (pending_ == P_START && l->kind == 0) {
            pending_ = P_NONE;
            pending_count_ = 0;
            session_event(MESessionStarted, seek_ ? S_OK : MF_E_INVALIDREQUEST);
        } else if (pending_ == P_PREROLL) {
            if (l->kind == 2) {
                if (--preroll_count_ <= 0) {
                    pending_ = P_NONE;
                    finish_start(pending_start_status_);
                }
            } else if (l->kind == 0 || l->kind == 1) {
                pending_ = P_NONE;
                preroll_count_ = 0;
                session_event(MESessionStarted, seek_ ? S_OK : MF_E_INVALIDREQUEST);
            }
        } else if (pending_ == P_SINK_START) {
            if (l->kind == 2) {
                for (auto &b : branches_) {
                    if (static_cast<IMFMediaEventGenerator_ *>(b.sink) == l->gen && b.await_sink_start) {
                        b.await_sink_start = false;
                        if (pending_count_ > 0) pending_count_--;
                    }
                }
                if (pending_count_ <= 0) maybe_emit_session_started();
            } else if (l->kind == 0 || l->kind == 1) {
                for (size_t i = 0; i < branches_.size(); i++) {
                    auto &b = branches_[i];
                    if ((l->kind == 0 && static_cast<IMFMediaEventGenerator_ *>(b.source) == l->gen) ||
                        (l->kind == 1 && static_cast<IMFMediaEventGenerator_ *>(b.stream.get()) == l->gen)) {
                        mark_tee_eos(i, false);
                    }
                }
                if (pending_count_ <= 0) maybe_emit_session_started();
            }
        } else if (pending_ == P_PAUSE && l->kind == 0) {
            if (--pending_count_ <= 0) complete_pending(MF_E_SHUTDOWN);
        } else if (pending_ == P_STOP && l->kind == 0) {
            if (--pending_count_ <= 0) complete_pending(MF_E_SHUTDOWN);
        }
    }
    void finish_start(HRESULT status)
    {
        set_exec_state(STARTED);
        ended_ = false;
        tt::CallRefs refs;
        auto *ok_sinks = new (std::nothrow) std::vector<IMFClockStateSink_ *>();
        if (ok_sinks) refs.hold(ok_sinks, [](void *p) { delete static_cast<std::vector<IMFClockStateSink_ *> *>(p); });
        HRESULT chr = clock_->start_impl(has_start_pos_ || seek_ || first_start_ ? start_pos_ : PRESENTATION_CURRENT_POSITION, ok_sinks, &refs);
        int sink_wait = 0;
        for (auto &b : branches_) {
            b.await_sink_start = false;
            if (status >= 0 && chr >= 0 && b.media_sink && has_live_listener(b.sink, 2) && ok_sinks) {
                for (IMFClockStateSink_ *s : *ok_sinks) {
                    if (mf_same_com_object(b.media_sink, s)) {
                        b.await_sink_start = true;
                        sink_wait++;
                        break;
                    }
                }
            }
        }
        if (sink_wait > 0) {
            pending_ = P_SINK_START;
            pending_count_ = sink_wait;
            pending_start_status_ = status;
        }
        for (auto &b : branches_) pump(b);
        if (sink_wait == 0) emit_session_started(status);
    }
    void complete_pending(HRESULT status)
    {
        Pending p = pending_;
        pending_ = P_NONE;
        if (p == P_SEEK_STOP) {
            if (status < 0) {
                session_event(MESessionStarted, status == MF_E_SHUTDOWN ? S_OK : status);
                return;
            }
            for (auto &b : branches_) {
                for (auto *t : b.transforms) { tt::AppCall app; t->ProcessMessage(0 /* COMMAND_FLUSH */, 0); }
            }
            start_sources(pending_pos_);
            return;
        }
        if (p == P_START) {
            if (!sinks_clocked_) attach_sink_clocks();
            else {
                for (const auto &k : sinks_) {
                    IMFPresentationClock_ *cur_clk = nullptr;
                    HRESULT ghr;
                    { tt::AppCall app; ghr = k.get()->GetPresentationClock(&cur_clk); }
                    if (ghr >= 0 && cur_clk && tt_probe_com_iface(cur_clk, 3, true)) { tt::AppCall app; cur_clk->Release(); }
                }
            }
            for (auto &b : branches_) {
                {
                    auto *early = !b.early.empty() ? new (std::nothrow) std::vector<IMFSample_ *>() : nullptr;
                    tt::UnwindUndo early_u(early, Branch::drain_samples_vec);
                    while (!b.early.empty()) {
                        IMFSample_ *x = b.early.front();
                        b.early.pop_front();
                        if (early && tt::try_vec_grow(*early, early->size() + 1u)) early->push_back(x);
                        else { if (b.source_pending) b.source_pending--; tt::com_release_safe(x); }
                    }
                    bool eos = b.early_eos;
                    b.early_eos = false;
                    if (seek_) b.reset();
                    b.trim_pos = start_pos_;
                    b.trim_active = b.has_markin && has_start_pos_ && start_pos_ > 0;
                    if (early) {
                        for (IMFSample_ *&slot : *early) {
                            IMFSample_ *x = slot;
                            slot = nullptr;
                            __atomic_signal_fence(__ATOMIC_SEQ_CST);
                            if (b.source_pending) b.source_pending--;
                            if (tt::try_deque_push_ok(b.queued)) b.queued.push_back(x);
                            else tt::com_release_safe(x);
                        }
                        early_u.end();
                        delete early;
                    }
                    if (eos) { b.source_eos = true; b.source_pending = 0; }
                }
                if (seek_ && b.sink) {
                    { tt::AppCall app; b.sink->Flush(); }
                }
            }
            if (first_start_) {
                for (auto &b : branches_) for (auto *t : b.transforms) { tt::AppCall app; t->ProcessMessage(0x10000003 /* NOTIFY_START_OF_STREAM */, 0); }
                topology_status(MF_TOPOSTATUS_STARTED_SOURCE);
            }
            query_sink_counts();
            if (first_start_ && rate_ != 0.0f && status >= 0) {
                int pr_cnt = 0;
                for (const auto &k : sinks_) {
                    DWORD caps = 0;
                    HRESULT chr;
                    { tt::AppCall app; chr = k.get()->GetCharacteristics(&caps); }
                    if (chr >= 0 && (caps & 0x10 /* MEDIASINK_CAN_PREROLL */)) {
                        tt_mf_ifaces::IMFMediaSinkPreroll_ *pr = nullptr;
                        HRESULT qhr;
                        qhr = mfs_qi(k.get(), tt_mf_ifaces::IID_IMFMediaSinkPreroll, (void **)&pr);
                        if (qhr >= 0 && pr) {
                            tt::CallRefs prefs;
                            prefs.hold(pr, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                            if (tt_probe_com_iface(pr, 4, true)) {
                                HRESULT phr;
                                { tt::AppCall app; phr = pr->NotifyPreroll(start_pos_); }
                                prefs.undo(pr);
                                if (phr >= 0) {
                                    int matched = 0;
                                    for (const auto &b : branches_) if (b.media_sink == k.get()) matched++;
                                    pr_cnt += (matched > 0 ? matched : 1);
                                }
                            }
                        }
                    }
                }
                if (pr_cnt > 0) {
                    preroll_count_ = pr_cnt;
                    pending_ = P_PREROLL;
                    pending_start_status_ = status;
                    for (auto &b : branches_) pump(b);
                    return;
                }
            }
            finish_start(status);
        } else if (p == P_PAUSE) {
            session_event(MESessionPaused, status);
        } else if (p == P_STOP) {
            for (auto &b : branches_) {
                for (auto *t : b.transforms) { tt::AppCall app; t->ProcessMessage(0 /* COMMAND_FLUSH */, 0); }
                if (b.sink) { tt::AppCall app; b.sink->Flush(); }
                b.reset();
                b.sink_requests = 0;
            }
            source_eop_ = false;
            first_start_ = true;
            session_event(MESessionStopped, status);
        } else if (p == P_CLOSE) {
            finish_close(status);
        }
    }
    void finish_close(HRESULT close_hr)
    {
        /* Win11 IMFMediaSession::Close tears down the active topology without shutting down
         * sinks/activates (sinks stay alive until IMFMediaSession::Shutdown). */
        teardown();
        set_exec_state(CLOSED);
        session_event(MESessionClosed, close_hr);
    }
    void execute(const Command &c)
    {
        switch (c.op) {
        case C_SETTOPO: {
            if (!c.topo && (c.flags & 4 /* MFSESSION_SETTOPOLOGY_CLEAR_CURRENT */)) {
                if (exec_state_ == STARTED || exec_state_ == PAUSED) { clock_->Stop(); for (const auto &s : sources_) { tt::AppCall app; s.get()->Stop(); } }
                teardown();
                set_exec_state(NONE);
                pending_ = P_NONE;
                pending_count_ = 0;
                first_start_ = true;
                ended_ = false;
                PROPVARIANT pv; memset(&pv, 0, sizeof pv);
                session_event(MESessionTopologySet, S_OK, &pv);
                break;
            }
            tt::CallRefs erefs;
            IMFTopology_ *resolved = nullptr;
            HRESULT hr = S_OK;
            if (c.flags & 2 /* MFSESSION_SETTOPOLOGY_NORESOLUTION */) { resolved = c.topo; resolved->AddRef(); erefs.hold(resolved); }
            else {
                Topology *in = Topology::create();
                if (!in) { hr = E_OUTOFMEMORY; }
                else {
                    erefs.hold(in);
                    hr = in->CloneFrom(c.topo);
                    for (auto *n : in->nodes_) {
                        if (hr < 0) break;
                        if (n->type_ != MF_TOPOLOGY_OUTPUT_NODE) continue;
                        tt::IUnknown *raw_obj = nullptr;
                        if (n->GetObject(&raw_obj) < 0 || !raw_obj) { hr = E_FAIL; break; }
                        { tt::AppCall app; raw_obj->Release(); }
                        IMFStreamSink_ *ss = nullptr;
                        hr = bind_sink(n, &ss);
                        if (ss) tt::com_release_safe(ss);
                    }
                    if (hr >= 0) {
                        IMFTopoLoader_ *loader = custom_loader_ ? custom_loader_ : new (std::nothrow) TopoLoader;
                        if (!loader) hr = E_OUTOFMEMORY;
                        else {
                            if (custom_loader_) { tt::AppCall app; loader->AddRef(); }
                            erefs.hold(loader, [](void *p) { tt::com_release_safe(static_cast<IMFTopoLoader_ *>(p)); });
                            { tt::AppCall app; hr = loader->Load(in, &resolved, nullptr); }
                            if (hr >= 0 && resolved) erefs.hold(resolved, [](void *p) { tt::com_release_safe(static_cast<IMFTopology_ *>(p)); });
                            else resolved = nullptr;
                            erefs.undo(loader);
                        }
                    }
                    erefs.undo(in);
                }
            }
            Topology *t = resolved ? Topology::from(resolved) : nullptr;
            if (t) erefs.hold(t);
            if (hr >= 0 && !t) hr = MF_E_TOPO_UNSUPPORTED;
            if (hr >= 0) {
                if (exec_state_ == STARTED || exec_state_ == PAUSED) { clock_->Stop(); for (const auto &s : sources_) { tt::AppCall app; s.get()->Stop(); } }
                teardown();
                t->AddRef();
                { tt::SysvScopedLock lk(lock_); topo_ = t; }
                tt_mf_ifaces::session_ext_set_topology(ext_, t);
                hr = build(t);
                notify_time_ = hr >= 0;
                if (hr < 0) teardown();
            }
            PROPVARIANT pv; memset(&pv, 0, sizeof pv);
            pv.vt = VT_UNKNOWN; pv.punkVal = (tt::IUnknown *)(hr >= 0 ? resolved : c.topo);
            session_event(MESessionTopologySet, hr, &pv);
            if (resolved) erefs.undo(resolved);
            if (hr >= 0) {
                set_exec_state(STOPPED);
                first_start_ = true;
                topology_status(MF_TOPOSTATUS_READY);
                IMFMediaEvent_ *e = nullptr;
                static const GUID null = {};
                if (tt_mf_create_media_event(MESessionCapabilitiesChanged, null, S_OK, nullptr, &e) >= 0 && e) {
                    DWORD caps = 0; GetSessionCapabilities(&caps);
                    e->SetUINT32(MF_EVENT_SESSIONCAPS, caps);
                    e->SetUINT32(MF_EVENT_SESSIONCAPS_DELTA, caps);
                    queue_event(e);
                    e->Release();
                }
            }
            break;
        }
        case C_START: {
            if (!topo_ || exec_state_ == CLOSED) { session_event(MESessionStarted, MF_E_INVALIDREQUEST); break; }
            bool has_pos = c.pos.vt == VT_I8;
            has_start_pos_ = has_pos;
            seek_ = has_pos && (exec_state_ == STARTED || exec_state_ == PAUSED);
            start_pos_ = has_pos ? c.pos.hVal : 0;
            pending_pos_.vt = c.pos.vt;
            pending_pos_.hVal = c.pos.hVal;
            if (!attached_) {
                /* Deselect any streams in each source's PresentationDescriptor not present in topology branches */
                for (const auto &s : sources_) {
                    IMFPresentationDescriptor_ *pd = nullptr;
                    for (auto &b : branches_) if (b.source == s.get() && !pd) {
                        if (mfs_get_unknown(b.source_node, MF_TOPONODE_PRESENTATION_DESCRIPTOR, IID_IMFPresentationDescriptor, (void **)&pd) < 0) pd = nullptr;
                    }
                    if (pd) {
                        tt::CallRefs srefs;
                        auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
                        srefs.hold(pd, rel_unk);
                        DWORD nsd = 0;
                        { tt::AppCall app; pd->GetStreamDescriptorCount(&nsd); }
                        for (DWORD i = 0; i < nsd; i++) {
                            BOOL sel = FALSE; IMFStreamDescriptor_ *sd = nullptr;
                            HRESULT ghr;
                            { tt::AppCall app; ghr = pd->GetStreamDescriptorByIndex(i, &sel, &sd); }
                            if (ghr < 0 || !sd) continue;
                            srefs.hold(sd, rel_unk);
                            if (!tt_probe_com_iface(sd, 35, true)) { srefs.undo(sd); continue; }
                            DWORD sid = 0;
                            { tt::AppCall app; sd->GetStreamIdentifier(&sid); }
                            srefs.undo(sd);
                            bool used = false;
                            for (auto &b : branches_) if (b.source == s.get() && b.stream_id == sid) { used = true; break; }
                            if (sel && !used) { tt::AppCall app; pd->DeselectStream(i); }
                        }
                        srefs.undo(pd);
                    }
                }
                for (const auto &s : sources_) {
                    HRESULT lhr = listen(s.get(), 0);
                    if (lhr < 0) {
                        if (lhr == MF_E_SHUTDOWN) lhr = MF_E_INVALIDREQUEST;
                        session_event(MESessionStarted, lhr);
                        return;
                    }
                }
                attached_ = true;
                if (pending_init_rate_) {
                    pending_init_rate_ = false;
                    int rate_wait = 0;
                    for (const auto &s : sources_) {
                        IMFGetService_ *gs = nullptr;
                        HRESULT ghr;
                        ghr = mfs_qi(s.get(), IID_IMFGetService, (void **)&gs);
                        if (ghr >= 0 && gs) {
                            tt::CallRefs rrefs;
                            auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
                            rrefs.hold(gs, rel_unk);
                            if (tt_probe_com_iface(gs, 4, true)) {
                                IMFRateControl_ *rc = nullptr;
                                ghr = mfs_get_service(gs, MF_RATE_CONTROL_SERVICE, IID_IMFRateControl, (void **)&rc);
                                rrefs.undo(gs);
                                if (ghr >= 0 && rc) {
                                    rrefs.hold(rc, rel_unk);
                                    if (tt_probe_com_iface(rc, 5, true)) {
                                        HRESULT rhr;
                                        { tt::AppCall app; rhr = rc->SetRate(pending_init_thin_, pending_init_rate_val_); }
                                        rrefs.undo(rc);
                                        if (rhr >= 0) rate_wait++;
                                    }
                                }
                            }
                        }
                    }
                    if (rate_wait > 0) {
                        pending_ = P_RATE_BEFORE_START;
                        pending_count_ = rate_wait;
                        break;
                    }
                    attach_sink_clocks();
                    clock_->set_rate(pending_init_rate_val_);
                }
            }
            if (exec_state_ == STARTED && !has_pos) {
                for (const auto &k : sinks_) {
                    IMFPresentationClock_ *cur_clk = nullptr;
                    HRESULT ghr;
                    { tt::AppCall app; ghr = k.get()->GetPresentationClock(&cur_clk); }
                    if (ghr >= 0 && cur_clk && tt_probe_com_iface(cur_clk, 3, true)) { tt::AppCall app; cur_clk->Release(); }
                    DWORD scnt = 0;
                    { tt::AppCall app; k.get()->GetStreamSinkCount(&scnt); }
                }
                session_event(MESessionStarted, S_OK);
                break;
            }
            if (has_pos || exec_state_ == STOPPED || first_start_) source_eop_ = false;
            if (seek_) {
                pending_ = P_SEEK_STOP;
                pending_count_ = (int)sources_.size();
                pending_stream_stops_ = 0;
                for (auto &b : branches_) {
                    b.await_stop = b.stream && has_live_listener(b.stream.get(), 1);
                    if (b.await_stop) pending_stream_stops_++;
                }
                bool any_shutdown = false;
                for (const auto &s : sources_) {
                    HRESULT shr;
                    { tt::AppCall app; shr = s.get()->Stop(); }
                    if (shr < 0) {
                        if (shr == MF_E_SHUTDOWN) any_shutdown = true;
                        pending_count_--;
                        for (auto &b : branches_) {
                            if (b.source == s.get() && b.await_stop) {
                                b.await_stop = false;
                                if (pending_stream_stops_ > 0) pending_stream_stops_--;
                            }
                        }
                    }
                }
                if (pending_count_ <= 0 && pending_stream_stops_ <= 0) {
                    if (any_shutdown) {
                        pending_ = P_NONE;
                        session_event(MESessionStarted, S_OK);
                    } else {
                        complete_pending(S_OK);
                    }
                }
                break;
            }
            start_sources(pending_pos_);
            break;
        }
        case C_PAUSE: {
            if (exec_state_ != STARTED) { session_event(MESessionPaused, exec_state_ == PAUSED ? S_OK : topo_ ? MF_E_SESSION_PAUSEWHILESTOPPED : MF_E_INVALIDREQUEST); break; }
            clock_->Pause();
            set_exec_state(PAUSED);
            pending_ = P_PAUSE;
            pending_count_ = (int)sources_.size();
            for (const auto &s : sources_) { HRESULT phr; { tt::AppCall app; phr = s.get()->Pause(); } if (phr < 0) pending_count_--; }
            if (pending_count_ <= 0) complete_pending(S_OK);
            break;
        }
        case C_STOP: {
            if (exec_state_ != STARTED && exec_state_ != PAUSED) { session_event(MESessionStopped, topo_ ? S_OK : MF_E_INVALIDREQUEST); break; }
            clock_->Stop();
            set_exec_state(STOPPED);
            pending_ = P_STOP;
            pending_count_ = (int)sources_.size();
            for (const auto &s : sources_) { HRESULT shr; { tt::AppCall app; shr = s.get()->Stop(); } if (shr < 0) pending_count_--; }
            if (pending_count_ <= 0) complete_pending(S_OK);
            break;
        }
        case C_CLOSE: {
            HRESULT close_hr = S_OK;
            if ((exec_state_ == STARTED || exec_state_ == PAUSED) && !sources_.empty()) {
                clock_->Stop();
                pending_ = P_CLOSE;
                pending_count_ = (int)sources_.size();
                for (const auto &s : sources_) {
                    HRESULT shr;
                    { tt::AppCall app; shr = s.get()->Stop(); }
                    if (shr < 0) {
                        pending_count_--;
                        if (shr == MF_E_SHUTDOWN && close_hr >= 0) close_hr = shr;
                    }
                }
                if (pending_count_ <= 0) {
                    pending_ = P_NONE;
                    finish_close(close_hr);
                }
                break;
            }
            finish_close(close_hr);
            break;
        }
        case C_CLEAR:
            session_event(MESessionTopologiesCleared, exec_state_ == CLOSED ? MF_E_INVALIDREQUEST : S_OK);
            break;
        case C_RATE: {
            if (topo_) {
                if (exec_state_ == STARTED && c.rate == 0.0f) break;
                if (!attached_ && !c.thin && c.rate == 0.0f) {
                    pending_init_rate_ = true;
                    pending_init_rate_val_ = c.rate;
                    pending_init_thin_ = c.thin;
                    { tt::SysvScopedLock lk(lock_); rate_ = c.rate; thin_ = c.thin; }
                    break;
                }
                pending_init_rate_ = false;
                HRESULT rhr = S_OK;
                for (const auto &s : sources_) {
                    IMFGetService_ *gs = nullptr;
                    HRESULT ghr;
                    ghr = mfs_qi(s.get(), IID_IMFGetService, (void **)&gs);
                    if (ghr >= 0 && gs) {
                        tt::CallRefs rrefs;
                        auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
                        rrefs.hold(gs, rel_unk);
                        if (tt_probe_com_iface(gs, 4, true)) {
                            IMFRateControl_ *rc = nullptr;
                            ghr = mfs_get_service(gs, MF_RATE_CONTROL_SERVICE, IID_IMFRateControl, (void **)&rc);
                            rrefs.undo(gs);
                            if (ghr >= 0 && rc) {
                                rrefs.hold(rc, rel_unk);
                                if (tt_probe_com_iface(rc, 5, true)) {
                                    { tt::AppCall app; rhr = rc->SetRate(c.thin, c.rate); }
                                    rrefs.undo(rc);
                                    if (rhr < 0) break;
                                }
                            }
                        }
                    }
                }
                if (rhr < 0) {
                    session_event(MESessionRateChanged, rhr);
                    break;
                }
                { tt::SysvScopedLock lk(lock_); rate_ = c.rate; thin_ = c.thin; }
                for (const auto &k : sinks_) {
                    IMFPresentationClock_ *cur_clk = nullptr;
                    HRESULT ghr;
                    { tt::AppCall app; ghr = k.get()->GetPresentationClock(&cur_clk); }
                    if (ghr >= 0 && cur_clk && tt_probe_com_iface(cur_clk, 3, true)) { tt::AppCall app; cur_clk->Release(); }
                }
                clock_->set_rate(c.rate);
            } else {
                { tt::SysvScopedLock lk(lock_); rate_ = c.rate; thin_ = c.thin; }
            }
            PROPVARIANT pv; memset(&pv, 0, sizeof pv);
            pv.vt = VT_R4; pv.fltVal = c.rate;
            session_event(MESessionRateChanged, S_OK, &pv);
            break;
        }
        }
    }

    /* ---- IMFMediaSession ---- */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI SetTopology(DWORD flags, IMFTopology_ *topo) override
    {
        if (!topo) {
            if (!(flags & 4 /* MFSESSION_SETTOPOLOGY_CLEAR_CURRENT */)) return E_INVALIDARG;
            Command c = {}; c.op = C_SETTOPO; c.topo = nullptr; c.flags = flags;
            HRESULT hr = submit_cmd(c);
            if (hr < 0) return hr;
            tt_mf_ifaces::session_ext_set_topology(ext_, nullptr);
            return S_OK;
        }
        Topology *t = Topology::from(topo);
        if (!t) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        refs.hold(t);
        static auto drain_node_snap = [](void *p) {
            struct Drainer {
                static void run(void *x)
                {
                    auto *v = static_cast<std::vector<Node *> *>(x);
                    if (!v) return;
                    if (!tt_unwind_ending) {
                        tt::UnwindUndo cont(v, run);
                        while (!v->empty()) {
                            Node *n = v->back();
                            v->pop_back();
                            if (n) n->Release();
                        }
                        cont.end();
                    }
                    delete v;
                }
            };
            Drainer::run(p);
        };
        auto *snap = new (std::nothrow) std::vector<Node *>();
        if (!snap) return E_OUTOFMEMORY;
        refs.hold(snap, drain_node_snap);
        {
            tt::CallLock tl(&t->mutex());
            if (!t->nodes_.empty() && !tt::try_vec_grow(*snap, t->nodes_.size()))
                return E_OUTOFMEMORY;
            *snap = t->nodes_;
            for (auto *x : *snap) x->grab_ref();
        }
        for (auto *n : *snap) {   /* source nodes are checked at once */
            if (n->type_ != MF_TOPOLOGY_SOURCESTREAM_NODE) continue;
            tt::CallRefs irefs;
            tt::IUnknown *u = nullptr;
            IMFPresentationDescriptor_ *pd = nullptr;
            IMFStreamDescriptor_ *sd = nullptr;
            HRESULT uhr = mfs_get_unknown(n, MF_TOPONODE_SOURCE, IID_IMFMediaSource, (void **)&u);
            if (uhr >= 0 && u) irefs.hold(u, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            if (uhr < 0 || !u || !tt_probe_com_iface(u, 13, true))
                return MF_E_TOPO_MISSING_SOURCE;
            irefs.undo(u);
            HRESULT pdhr = mfs_get_unknown(n, MF_TOPONODE_PRESENTATION_DESCRIPTOR, IID_IMFPresentationDescriptor, (void **)&pd);
            if (pdhr >= 0 && pd) irefs.hold(pd, [](void *p) { tt::com_release_safe(static_cast<IMFPresentationDescriptor_ *>(p)); });
            if (pdhr < 0 || !pd || !tt_probe_com_iface(pd, 38, true))
                return MF_E_TOPO_MISSING_PRESENTATION_DESCRIPTOR;
            HRESULT sdhr = mfs_get_unknown(n, MF_TOPONODE_STREAM_DESCRIPTOR, IID_IMFStreamDescriptor, (void **)&sd);
            if (sdhr >= 0 && sd) irefs.hold(sd, [](void *p) { tt::com_release_safe(static_cast<IMFStreamDescriptor_ *>(p)); });
            if (sdhr < 0 || !sd || !tt_probe_com_iface(sd, 35, true))
                return MF_E_TOPO_MISSING_STREAM_DESCRIPTOR;
            DWORD id = 0, count = 0;
            bool selected = false;
            { tt::AppCall app; sd->GetStreamIdentifier(&id); }
            irefs.undo(sd);
            { tt::AppCall app; pd->GetStreamDescriptorCount(&count); }
            for (DWORD i = 0; i < count; i++) {
                BOOL sel = FALSE; IMFStreamDescriptor_ *x = nullptr; DWORD xid = 0;
                HRESULT bhr;
                { tt::AppCall app; bhr = pd->GetStreamDescriptorByIndex(i, &sel, &x); }
                if (bhr >= 0 && x) irefs.hold(x, [](void *p) { tt::com_release_safe(static_cast<IMFStreamDescriptor_ *>(p)); });
                if (bhr < 0 || !x || !tt_probe_com_iface(x, 35, true)) {
                    if (bhr >= 0 && x) irefs.undo(x);
                    continue;
                }
                { tt::AppCall app; x->GetStreamIdentifier(&xid); }
                irefs.undo(x);
                if (xid == id && sel) selected = true;
            }
            irefs.undo(pd);
            if (!selected) return MF_E_TOPO_STREAM_DESCRIPTOR_NOT_SELECTED;
        }
        topo->AddRef();
        Command c = {}; c.op = C_SETTOPO; c.topo = topo; c.flags = flags;
        if (HRESULT hr = submit_cmd(c); hr < 0) { topo->Release(); return hr; }
        tt_mf_ifaces::session_ext_set_topology(ext_, topo);
        return S_OK;
    }
    HRESULT WINAPI ClearTopologies() override
    {
        Command c = {}; c.op = C_CLEAR;
        return submit_cmd(c);
    }
    HRESULT WINAPI Start(const GUID *format, const PROPVARIANT *pos) override
    {
        static const GUID null = {};
        if (!pos) return E_POINTER;
        if (format && !guid_eq(*format, null)) return MF_E_UNSUPPORTED_TIME_FORMAT;
        if (pos->vt != VT_EMPTY && pos->vt != VT_I8) return MF_E_UNSUPPORTED_TIME_FORMAT;
        Command c = {}; c.op = C_START;
        c.pos.vt = pos->vt; c.pos.hVal = pos->hVal;
        return submit_cmd(c);
    }
    HRESULT simple(int op)
    {
        Command c = {}; c.op = op;
        return submit_cmd(c);
    }
    HRESULT WINAPI Pause() override { return simple(C_PAUSE); }
    HRESULT WINAPI Stop() override { return simple(C_STOP); }
    HRESULT WINAPI Close() override { return simple(C_CLOSE); }
    HRESULT WINAPI Shutdown() override
    {
        PresentationClock *clk = nullptr;
        bool run_here = false;
        bool wait_drain = false;
        tt::UnwindUndo clk_undo((void *)nullptr, [](void *p) { if (p && !tt_unwind_ending) ((PresentationClock *)p)->Release(); });
        tt::UnwindUndo drain_undo((void *)nullptr, unwind_drain, /*at_end=*/true);
        {
            tt::SysvScopedLock l(lock_);
            if (state_ == SHUTDOWN) return MF_E_SHUTDOWN;
            state_ = SHUTDOWN;
            shutdown_requested_ = true;
            if (clock_) { clk = clock_; clk->grab_ref(); clk_undo.held(clk); }
            uint64_t self = tt_fiber_id();
            if (!draining_) {
                draining_ = true;
                drain_tid_ = self;
                drain_tid_set_ = true;
                drain_undo.held(this);
                run_here = true;
            } else if (!(drain_tid_set_ && drain_tid_ == self)) {
                wait_drain = true;
            }
        }
        shutdown_queue();
        if (wait_drain) {
            tt::SysvScopedLock l(lock_);
            while (!shutdown_done_ && draining_ && !tt_process_only_exiter()) tt_cond_wait_look(&drain_cond_, &lock_);
            if (!shutdown_done_ && !draining_ && !tt_process_only_exiter()) {
                draining_ = true;
                drain_tid_ = tt_fiber_id();
                drain_tid_set_ = true;
                drain_undo.held(this);
                run_here = true;
            }
        }
        if (run_here) {
            finish_shutdown_unlocked();
            tt::CallRefs drain_refs;
            {
                std::vector<EventItem> leftover_ev;
                std::vector<Command> leftover_cmd;
                {
                    tt::SysvScopedLock l(lock_);
                    shutdown_done_ = true;
                    while (!pending_events_.empty() && tt::try_vec_grow(leftover_ev, leftover_ev.size() + 1u)) {
                        leftover_ev.push_back(std::move(pending_events_.front()));
                        pending_events_.pop_front();
                    }
                    while (!commands_.empty() && tt::try_vec_grow(leftover_cmd, leftover_cmd.size() + 1u)) {
                        leftover_cmd.push_back(std::move(commands_.front()));
                        commands_.pop_front();
                    }
                    draining_ = false;
                    drain_tid_set_ = false;
                    drain_undo.end();
                    pthread_cond_broadcast(&drain_cond_);
                }
                for (auto &x : leftover_ev) {
                    if (x.l) drain_refs.hold(x.l, [](void *p) { static_cast<EventListener *>(p)->Release(); });
                    if (x.e) drain_refs.hold(x.e, [](void *p) { tt::com_release_safe(static_cast<IMFMediaEvent_ *>(p)); });
                }
                for (auto &x : leftover_cmd) {
                    if (x.topo) drain_refs.hold(x.topo, [](void *p) { tt::com_release_safe(static_cast<IMFTopology_ *>(p)); });
                    prop_clear(&x.pos);
                }
                leftover_ev.clear();
                leftover_cmd.clear();
                for (;;) {
                    EventItem ev_rem{}; bool got_ev = false;
                    Command cmd_rem{}; bool got_cmd = false;
                    {
                        tt::SysvScopedLock l(lock_);
                        if (!pending_events_.empty()) { ev_rem = std::move(pending_events_.front()); pending_events_.pop_front(); got_ev = true; }
                        else if (!commands_.empty()) { cmd_rem = std::move(commands_.front()); commands_.pop_front(); got_cmd = true; }
                    }
                    if (!got_ev && !got_cmd) break;
                    if (got_ev) {
                        if (ev_rem.l) drain_refs.hold(ev_rem.l, [](void *p) { static_cast<EventListener *>(p)->Release(); });
                        if (ev_rem.e) drain_refs.hold(ev_rem.e, [](void *p) { tt::com_release_safe(static_cast<IMFMediaEvent_ *>(p)); });
                    } else {
                        if (cmd_rem.topo) drain_refs.hold(cmd_rem.topo, [](void *p) { tt::com_release_safe(static_cast<IMFTopology_ *>(p)); });
                        prop_clear(&cmd_rem.pos);
                    }
                }
            }
        }
        if (clk) { clk->shutdown(); clk_undo.end(); clk->Release(); }
        return S_OK;
    }
    HRESULT WINAPI GetClock(IMFClock_ **clock) override
    {
        if (!tt::com_clear(clock)) return E_POINTER;
        PresentationClock *clk = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (state_ == SHUTDOWN) return MF_E_SHUTDOWN;
            clk = clock_;
            clk->grab_ref();
        }
        return tt::com_publish_owned(clock, static_cast<IMFClock_ *>(clk), clk);
    }
    HRESULT WINAPI GetSessionCapabilities(DWORD *caps) override
    {
        if (!caps || !tt_mem_writable(caps, sizeof(*caps))) return E_POINTER;
        tt::CallRefs refs;
        bool has_topo = false;
        std::vector<tt::ComBox<IMFMediaSource_>> srcs;
        {
            tt::SysvScopedLock l(lock_);
            if (state_ == SHUTDOWN) return MF_E_SHUTDOWN;
            has_topo = (topo_ != nullptr);
            if (has_topo && tt::try_vec_grow(srcs, sources_.size())) srcs = sources_;
        }
        auto *srcs_p = hold_comrefs(refs, srcs);
        DWORD res = 1 /* START */ | 0x40 /* DOES_NOT_USE_NETWORK */;
        if (has_topo && srcs_p) {
            DWORD all = 6, c = 0;
            for (IMFMediaSource_ *s : *srcs_p) {
                HRESULT chr;
                { tt::AppCall app; chr = s->GetCharacteristics(&c); }
                if (chr >= 0) { if (!(c & 2)) all &= ~2u; if (!(c & 4)) all &= ~4u; }
            }
            res |= (all & 2 ? 2 /* SEEK */ : 0) | (all & 4 ? 4 /* PAUSE */ : 0) | 0x10 /* RATE_FORWARD */;
        }
        return tt::com_poke_u32_ms(caps, res) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetFullTopology(DWORD flags, ULONGLONG id, IMFTopology_ **topo) override
    {
        if (!tt::com_clear(topo)) return E_POINTER;
        Topology *t = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (state_ == SHUTDOWN) return MF_E_SHUTDOWN;
            if (!topo_ || (!(flags & 1 /* MFSESSION_GETFULLTOPOLOGY_CURRENT */) && topo_->id_ != id)) return MF_E_NOT_FOUND;
            t = topo_;
            t->grab_ref();
        }
        return tt::com_publish_owned(topo, static_cast<IMFTopology_ *>(t), t);
    }
};

void EventListener::end_rearm_undo(void *p)
{
    if (!p) return;
    EventListener *self = (EventListener *)p;
    tt_mutex_lock_plain(&self->anchor->lock);
    self->dead = true;
    tt_pin_drop(self->anchor);
    if (self->anchor->rearming > 0) self->anchor->rearming--;
    pthread_cond_broadcast(&self->anchor->rearm_cond);
    tt_mutex_unlock_plain(&self->anchor->lock);
}
static int g_mf_rearm_gap_ms = -1;
static WINAPI __attribute__((noinline, cold)) int mf_rearm_gap_init_cold()
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    int ms = 0;
    if (h && strcmp(h, "1") == 0) {
        const char *g = getenv("TITANIA_TEST_MF_REARM_GAP");
        if (g && g[0] && g[0] != '0') ms = 60;
    }
    __atomic_store_n(&g_mf_rearm_gap_ms, ms, __ATOMIC_RELAXED);
    return ms;
}
static int mf_rearm_gap_ms()
{
    int v = __atomic_load_n(&g_mf_rearm_gap_ms, __ATOMIC_RELAXED);
    return __builtin_expect(v >= 0, 1) ? v : mf_rearm_gap_init_cold();
}
EventListener::EventListener(SessionAnchor *a, IMFMediaEventGenerator_ *g, int k) : anchor(a), gen(g), kind(k)
{
    a->addref();
    g->AddRef();
}
EventListener::~EventListener() = default;
[[gnu::noinline, gnu::cold]] void EventListener::destroy(void *p)
{
    auto *self = static_cast<EventListener *>(p);
    if (!self || tt_unwind_ending) return;
    tt::UnwindUndo retry(self, destroy, false, true);
    while (!self->parked_events.empty()) {
        IMFMediaEvent_ *pe = self->parked_events.back();
        self->parked_events.pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (pe) tt::com_release_safe(pe);
    }
    if (IMFMediaEventGenerator_ *g = self->gen) {
        self->gen = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt::com_release_safe(g);
    }
    if (SessionAnchor *a = self->anchor) {
        self->anchor = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        a->release();
    }
    retry.end();
    delete self;
}
HRESULT WINAPI EventListener::Invoke(IMFAsyncResult_ *r)
{
    tt::CallRefs refs;
    AddRef();
    refs.hold(this);
    IMFMediaEvent_ *e = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = gen->EndGetEvent(r, &e); }
    if (hr >= 0 && e) {
        refs.hold(e, [](void *p) { tt::com_release_safe(static_cast<IMFMediaEvent_ *>(p)); });
        MediaEventType et = 0;
        if (tt_probe_com_iface(e, 34, true)) { tt::AppCall app; e->GetType(&et); }
        Session *s = nullptr;
        uint64_t ev_gen = 0;
        bool parked_keep = false;
        if (tt_probe_com_iface(e, 3, true)) { tt::AppCall app; e->AddRef(); }
        {
            tt::SysvScopedLock lk(anchor->lock);
            if (!stopped && anchor->session && anchor->session->try_addref()) {
                s = anchor->session;
                ev_gen = generation;
            } else if (stopped && !discarded && kind == 2 && et == MEStreamSinkRequestSample && anchor->session &&
                       parked_events.size() < 64 && tt::try_deque_push_ok(parked_events)) {
                parked_events.push_back(e);
                parked_keep = true;
            } else {
                stopped = true;
                dead = true;
            }
        }
        if (s) refs.hold(s);
        if (!parked_keep) tt::com_release_safe(e);
        uint64_t seq = s ? s->reserve_event(this, ev_gen) : 0;
        bool rearm = false;
        tt::UnwindUndo rearm_undo((void *)nullptr, EventListener::end_rearm_undo, /*at_end=*/true);
        {
            tt::SysvScopedLock lk(anchor->lock);
            rearm = (!stopped || parked_keep) && !dead && !discarded;
            if (!rearm || !tt_pin_add(anchor)) {
                rearm = false;
                dead = true;
            } else {
                anchor->rearming++;
                rearm_undo.held(this);
            }
        }
        HRESULT rhr = S_OK;
        if (rearm) {
            if (__builtin_expect(mf_rearm_gap_ms() != 0, 0) && kind == 2) usleep((useconds_t)mf_rearm_gap_ms() * 1000u);
            { tt::AppCall app; rhr = gen->BeginGetEvent(this, nullptr); }
            tt::SysvScopedLock lk(anchor->lock);
            if (rhr < 0) dead = true;
            tt_pin_drop(anchor);
            if (anchor->rearming > 0) anchor->rearming--;
            pthread_cond_broadcast(&anchor->rearm_cond);
            rearm_undo.end();
        }
        if (s) {
            s->publish_event(seq, e);
            if (rhr == MF_E_SHUTDOWN || (kind == 2 && rhr == MF_E_STREAMSINK_REMOVED))
                s->post_listener_shutdown(this, ev_gen);
            refs.undo(s);
        }
        refs.undo(e);
    } else {
        Session *s = nullptr;
        uint64_t ev_gen = 0;
        {
            tt::SysvScopedLock lk(anchor->lock);
            if (!stopped &&
                (((kind == 0 || kind == 1) && hr == MF_E_SHUTDOWN) ||
                 (kind == 2 && (hr == MF_E_SHUTDOWN || hr == MF_E_STREAMSINK_REMOVED))) &&
                anchor->session && anchor->session->try_addref()) {
                s = anchor->session;
                ev_gen = generation;
            }
            stopped = true; dead = true;
        }
        if (s) {
            refs.hold(s);
            s->post_listener_shutdown(this, ev_gen);
            refs.undo(s);
        }
    }
    return S_OK;
}

/* services: rate control and rate support, plus whatever the sinks offer (volume, video display) */
class SessionServices final : public tt::Com<SessionServices, IMFGetService_> {
public:
    Session *s;
    explicit SessionServices(Session *x) : s(x) { s->AddRef(); }
    ~SessionServices() { s->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFGetService }); }
    HRESULT WINAPI GetService(const GUID &service, const GUID &iid, void **out) override;
};
class SessionRate final : public tt::Com<SessionRate, IMFRateControl_> {
public:
    Session *s;
    explicit SessionRate(Session *x) : s(x) { s->AddRef(); }
    ~SessionRate() { s->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFRateControl }); }
    HRESULT WINAPI SetRate(BOOL thin, float rate) override
    {
        bool has_topo = false;
        {
            tt::SysvScopedLock l(s->lock_);
            if (s->state_ == Session::SHUTDOWN) return MF_E_SHUTDOWN;
            has_topo = (s->topo_ != nullptr);
        }
        if (!has_topo) {
            if (thin) return MF_E_THINNING_UNSUPPORTED;
            if (rate < 0) return MF_E_REVERSE_UNSUPPORTED;
            if (rate > 8.0f) return MF_E_UNSUPPORTED_RATE;
        }
        Session::Command c = {}; c.op = Session::C_RATE; c.rate = rate; c.thin = thin;
        return s->submit_cmd(c);
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetRate(BOOL *thin, float *rate) override
    {
        if (!rate || !tt_mem_writable(rate, sizeof(*rate))) return E_POINTER;
        if (thin && !tt_mem_writable(thin, sizeof(*thin))) return E_POINTER;
        BOOL th = FALSE;
        float r = 0.0f;
        {
            tt::ScopedLock l(s->lock_);
            th = s->thin_;
            r = s->rate_;
        }
        union { float f; uint32_t u; } rb = { r };
        if (thin && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(thin), (uint32_t)th)) return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(rate), rb.u)) return E_POINTER;
        return S_OK;
    }
};
class SessionRateSupport final : public tt::Com<SessionRateSupport, IMFRateSupport_> {
public:
    Session *s;
    explicit SessionRateSupport(Session *x) : s(x) { s->AddRef(); }
    ~SessionRateSupport() { s->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFRateSupport }); }
    HRESULT WINAPI GetSlowestRate(int dir, BOOL thin, float *rate) override
    {
        if (!rate || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(rate), 0u)) return E_POINTER;
        if (thin) return MF_E_THINNING_UNSUPPORTED;
        return dir ? MF_E_REVERSE_UNSUPPORTED : S_OK;
    }
    HRESULT WINAPI GetFastestRate(int dir, BOOL thin, float *rate) override
    {
        if (!rate || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(rate), 0u)) return E_POINTER;
        if (thin) return MF_E_THINNING_UNSUPPORTED;
        if (dir) return MF_E_REVERSE_UNSUPPORTED;
        union { float f; uint32_t u; } rb = { 8.0f };
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(rate), rb.u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI IsRateSupported(BOOL thin, float rate, float *nearest) override
    {
        if (nearest) {
            union { float f; uint32_t u; } rb = { rate < 0 ? 0.0f : rate > 8.0f ? 8.0f : rate };
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(nearest), rb.u)) return E_POINTER;
        }
        if (thin) return MF_E_THINNING_UNSUPPORTED;
        if (rate < 0) return MF_E_REVERSE_UNSUPPORTED;
        return rate > 8 ? MF_E_UNSUPPORTED_RATE : S_OK;
    }
};

[[gnu::noinline, gnu::cold]] static HRESULT WINAPI session_qi_tearoff_cold(Session *self, int which, void **out)
{
    if (which == 0) {
        SessionServices *sv = new (std::nothrow) SessionServices(self);
        return tt::com_publish_owned(out, static_cast<IMFGetService_ *>(sv), sv);
    }
    if (which == 1) {
        SessionRate *r = new (std::nothrow) SessionRate(self);
        return tt::com_publish_owned(out, static_cast<IMFRateControl_ *>(r), r);
    }
    SessionRateSupport *rs = new (std::nothrow) SessionRateSupport(self);
    return tt::com_publish_owned(out, static_cast<IMFRateSupport_ *>(rs), rs);
}
HRESULT WINAPI TT_NOSP Session::QueryInterface(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
    if (__builtin_expect(g == IID_IMFGetService, 0)) return session_qi_tearoff_cold(this, 0, out);
    if (__builtin_expect(g == IID_IMFRateControl, 0)) return session_qi_tearoff_cold(this, 1, out);
    if (__builtin_expect(g == IID_IMFRateSupport, 0)) return session_qi_tearoff_cold(this, 2, out);
    return qi(g, out, { &IID_IMFMediaEventGenerator, &IID_IMFMediaSession });
}
HRESULT WINAPI SessionServices::GetService(const GUID &service, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID svc_g{}, iid_g{};
    if (!tt_probe_guid_ref(service, &svc_g) || !tt_probe_guid_ref(iid, &iid_g)) return E_INVALIDARG;
    {
        tt::SysvScopedLock l(s->lock_);
        if (s->state_ == Session::SHUTDOWN) return MF_E_SHUTDOWN;
    }
    if (svc_g == MF_RATE_CONTROL_SERVICE) {
        if (iid_g == IID_IMFRateControl) {
            SessionRate *r = new (std::nothrow) SessionRate(s);
            return tt::com_publish_owned(out, static_cast<IMFRateControl_ *>(r), r);
        }
        if (iid_g == IID_IMFRateSupport) {
            SessionRateSupport *rs = new (std::nothrow) SessionRateSupport(s);
            return tt::com_publish_owned(out, static_cast<IMFRateSupport_ *>(rs), rs);
        }
        return E_NOINTERFACE;
    }
    tt::CallRefs refs;
    AddRef();
    refs.hold(this);
    std::vector<tt::ComBox<IMFMediaSink_>> sinks;
    {
        tt::SysvScopedLock l(s->lock_);
        if (s->state_ == Session::SHUTDOWN) return MF_E_SHUTDOWN;
        if (!tt::try_vec_grow(sinks, s->sinks_.size())) return E_OUTOFMEMORY;
        sinks = s->sinks_;
    }
    auto *sinks_p = hold_comrefs(refs, sinks);
    HRESULT hr = MF_E_UNSUPPORTED_SERVICE;
    if (sinks_p) {
        for (IMFMediaSink_ *k : *sinks_p) {
            if (hr >= 0) break;
            IMFGetService_ *gs = nullptr;
            HRESULT qhr;
            qhr = mfs_qi(k, IID_IMFGetService, (void **)&gs);
            if (qhr >= 0 && gs) {
                refs.hold(gs, [](void *p) { tt::com_release_safe(static_cast<IMFGetService_ *>(p)); });
                if (tt_probe_com_iface(gs, 4, true)) {
                    { tt::AppCall app; hr = gs->GetService(svc_g, iid_g, out); }
                    if (hr < 0) hr = MF_E_UNSUPPORTED_SERVICE;
                }
                refs.undo(gs);
            }
        }
    }
    if (hr < 0) {
        hr = tt_mf_ifaces::session_ext_get_service(s->ext_, this, svc_g, iid_g, out);
        if (hr == MF_E_UNSUPPORTED_SERVICE) {
            /* Known sink/renderer services return MF_E_UNSUPPORTED_SERVICE when no sink provides them;
             * unknown service GUIDs return E_NOINTERFACE (matching Windows 11 IMFMediaSession::GetService). */
            static constexpr GUID kMrVideoMixer   = { 0x073cd2fc, 0x6cf4, 0x40b7, { 0x88, 0x59, 0xe8, 0x95, 0x52, 0xc8, 0x41, 0xf8 } };
            static constexpr GUID kMrPolicyVol    = { 0x1abaa2ac, 0x9d3b, 0x47c6, { 0xab, 0x48, 0xc5, 0x95, 0x06, 0xde, 0x78, 0x4d } };
            static constexpr GUID kMrStreamVol    = { 0xf8b5fa2f, 0x32ef, 0x46f5, { 0xb1, 0x72, 0x13, 0x21, 0x21, 0x2f, 0xb2, 0xc4 } };
            static constexpr GUID kMrVideoAccel   = { 0xefef5175, 0x5c7d, 0x4ce2, { 0xbb, 0xbd, 0x34, 0xff, 0x8b, 0xca, 0x65, 0x54 } };
            if (!(svc_g == MR_VIDEO_RENDER_SERVICE || svc_g == kMrVideoMixer ||
                  svc_g == kMrPolicyVol || svc_g == kMrStreamVol || svc_g == kMrVideoAccel))
                hr = E_NOINTERFACE;
        }
    }
    return hr;
}
}   /* namespace */

static WINAPI HRESULT tt_MFCreateMediaSession(IMFAttributes_ *config, IMFMediaSession_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!tt_mf_started()) return MF_E_SHUTDOWN;
    if (config && !tt_probe_com_iface(config, 33, true)) return E_INVALIDARG;
    constexpr size_t sess_probe = sizeof(Session) + 2u * (512u + 32u * sizeof(void *));
    Session *s = tt::try_alloc_probe(sess_probe) ? new (std::nothrow) Session(config) : nullptr;
    if (!s || !s->init_ok()) { if (s) s->Release(); return E_OUTOFMEMORY; }
    return tt::com_publish_owned(out, static_cast<IMFMediaSession_ *>(s), s);
}

static WINAPI HRESULT tt_MFGetService(tt::IUnknown *obj, const GUID *service, const GUID *iid, void **out)
{
    if (!obj) return E_POINTER;
    void *qi_fn = nullptr;
    if (!tt_peek_com_slot(obj, 0, &qi_fn, true)) {
        if (out) tt::com_clear(out);
        return (!service || !iid) ? E_INVALIDARG : E_POINTER;
    }
    IMFGetService_ *gs = nullptr;
    HRESULT hr;
    {
        typedef HRESULT (WINAPI *qi_t)(tt::IUnknown *, const GUID &, void **);
        tt::StackGuid sg_gs(IID_IMFGetService);
        if (!sg_gs) return E_OUTOFMEMORY;
        tt::AppCall app;
        hr = reinterpret_cast<qi_t>(qi_fn)(obj, sg_gs, (void **)&gs);
    }
    if (hr < 0 || !gs) return hr < 0 ? hr : MF_E_UNSUPPORTED_SERVICE;
    tt::CallRefs refs;
    refs.hold(gs, [](void *p) { tt::com_release_safe(static_cast<IMFGetService_ *>(p)); });
    void *get_svc = nullptr;
    if (!tt_peek_com_slot(gs, 3, &get_svc, true)) return E_UNEXPECTED_;
    typedef HRESULT (WINAPI *get_svc_fn)(IMFGetService_ *, const GUID *, const GUID *, void **);
    {
        tt::AppCall app;
        hr = reinterpret_cast<get_svc_fn>(get_svc)(gs, service, iid, out);
    }
    return hr;
}
static WINAPI HRESULT tt_MFShutdownObject(tt::IUnknown *obj)
{
    if (!obj) return S_OK;
    if (!tt_probe_com_iface(obj, 3, true)) return E_INVALIDARG;
    IMFShutdown_ *s = nullptr;
    HRESULT qhr;
    qhr = mfs_qi(obj, IID_IMFShutdown, (void **)&s);
    if (qhr >= 0 && s) {
        tt::CallRefs refs;
        refs.hold(s, [](void *p) { tt::com_release_safe(static_cast<IMFShutdown_ *>(p)); });
        if (tt_probe_com_iface(s, 4, true)) { tt::AppCall app; s->Shutdown(); }
    }
    return S_OK;
}
static WINAPI HRESULT tt_MFRequireProtectedEnvironment(IMFPresentationDescriptor_ *pd)
{
    if (!pd) return E_POINTER;
    if (!tt_probe_com_iface(pd, 38, true)) return E_INVALIDARG;
    DWORD n = 0;
    { tt::AppCall app; pd->GetStreamDescriptorCount(&n); }
    tt::CallRefs refs;
    for (DWORD i = 0; i < n; i++) {
        BOOL sel = FALSE; IMFStreamDescriptor_ *sd = nullptr;
        HRESULT ghr;
        { tt::AppCall app; ghr = pd->GetStreamDescriptorByIndex(i, &sel, &sd); }
        if (ghr < 0 || !sd) continue;
        refs.hold(sd, [](void *p) { tt::com_release_safe(static_cast<IMFStreamDescriptor_ *>(p)); });
        if (!tt_probe_com_iface(sd, 35, true)) { refs.undo(sd); continue; }
        UINT prot = 0;
        mfs_get_u32(sd, MF_SD_PROTECTED, &prot);
        refs.undo(sd);
        if (prot) return S_OK;
    }
    return S_FALSE;
}

/* ---- device source enumeration (MFEnumDeviceSources / MFCreateDeviceSource) */

struct IClassFactory_mf : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};

namespace {
using IPropertyStore_mf = tt_wasapi::IPropertyStore;
using IMMDevice_mf = tt_wasapi::IMMDevice;
using IMMDeviceCollection_mf = tt_wasapi::IMMDeviceCollection;
using IMMDeviceEnumerator_mf = tt_wasapi::IMMDeviceEnumerator;
constexpr const GUID &CLSID_MMDeviceEnumerator_mf = tt_wasapi::CLSID_MMDeviceEnumerator;
constexpr const GUID &IID_IMMDeviceEnumerator_mf = tt_wasapi::IID_IMMDeviceEnumerator;
}   /* namespace */
static WINAPI HRESULT tt_MFCreateDeviceSource(IMFAttributes_ *attrs, IMFMediaSource_ **source);
namespace tt_mf_cam {
TT_GUID(MF_DEVSOURCE_ATTR_FRIENDLY_NAME, 0x60D0E559, 0x52F8, 0x4FA2, 0xBB, 0xCE, 0xAC, 0xDB, 0x34, 0xA8, 0xEC, 0x01);
TT_GUID(MF_DEVSOURCE_ATTR_SOURCE_TYPE, 0xC60AC5FE, 0x252A, 0x478F, 0xA0, 0xEF, 0xBC, 0x8F, 0xA5, 0xF7, 0xCA, 0xD3);
TT_GUID(MF_DEVSOURCE_ATTR_AUDCAP_GUID, 0x14DD9A1C, 0x7CFF, 0x41BE, 0xB1, 0xB9, 0xBA, 0x1A, 0xC6, 0xEC, 0xB5, 0x71);
TT_GUID(MF_DEVSOURCE_ATTR_VIDCAP_GUID, 0x8AC3587A, 0x4AE7, 0x42D8, 0x99, 0xE0, 0x0A, 0x60, 0x13, 0xEE, 0xF9, 0x0F);
TT_GUID(MF_DEVSOURCE_ATTR_AUDCAP_ENDPOINT_ID, 0x30DA9258, 0xFEB9, 0x47A7, 0xA4, 0x53, 0x76, 0x3A, 0x7A, 0x8E, 0x1C, 0x5F);
TT_GUID(MF_DEVSOURCE_ATTR_AUDCAP_ROLE, 0xBC9D118E, 0x8C67, 0x4A18, 0x85, 0xD4, 0x12, 0xD3, 0x00, 0x40, 0x05, 0x52);
TT_GUID(MF_DEVSOURCE_ATTR_AUDCAP_SYMLINK, 0x98D24B5E, 0x5930, 0x4614, 0xB5, 0xA1, 0xF6, 0x00, 0xF9, 0x35, 0x5A, 0x78);
TT_GUID(MF_DEVSOURCE_ATTR_VIDCAP_SYMLINK, 0x58F0AAD8, 0x22BF, 0x4F8A, 0xBB, 0x3D, 0xD2, 0xC4, 0x97, 0x8C, 0x6E, 0x2F);
TT_GUID(MF_DEVSOURCE_ATTR_VIDCAP_MAX_BUFFERS, 0x7DD9B730, 0x4F2D, 0x41D5, 0x8F, 0x95, 0x0C, 0xC9, 0xA9, 0x12, 0xBA, 0x26);
TT_GUID(MFSampleExtension_Token_cam, 0x8294DA66, 0xF328, 0x4805, 0xB5, 0x51, 0x00, 0xDE, 0xB4, 0xC5, 0x7A, 0x61);

static HRESULT create_vidcap_media_source(const tt_cam::CamDevice &dev, IMFMediaSource_ **out);

class WebcamMediaStream;
class WebcamMediaSource final : public tt::Com<WebcamMediaSource, IMFMediaSource_> {
    friend class WebcamMediaStream;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    tt_cam::CamDevice dev_;
    tt_cam::CamStream stream_;
    IMFMediaEventQueue_ *eq_ = nullptr;
    IMFPresentationDescriptor_ *pd_ = nullptr;
    IMFStreamDescriptor_ *sd_ = nullptr;
    WebcamMediaStream *media_stream_ = nullptr;
    bool shutdown_ = false;
    bool started_ = false;
    bool stream_announced_ = false;
    uint32_t cur_w_ = 320, cur_h_ = 240, cur_fmt_ = tt_cam::FMT_NV12;
    uint32_t fps_num_ = 30, fps_den_ = 1;

    static GUID mf_sub_of(uint32_t fmt)
    {
        switch (fmt) {
        case tt_cam::FMT_NV12:  return MFVideoFormat_NV12;
        case tt_cam::FMT_YUY2:  return MFVideoFormat_YUY2;
        case tt_cam::FMT_RGB32: return MFVideoFormat_RGB32;
        case tt_cam::FMT_RGB24: return MFVideoFormat_RGB24;
        default: return MFVideoFormat_NV12;
        }
    }
    static uint32_t cam_fmt_of(const GUID &sub)
    {
        if (guid_eq(sub, MFVideoFormat_NV12)) return tt_cam::FMT_NV12;
        if (guid_eq(sub, MFVideoFormat_YUY2)) return tt_cam::FMT_YUY2;
        if (guid_eq(sub, MFVideoFormat_RGB32) || guid_eq(sub, MFVideoFormat_ARGB32)) return tt_cam::FMT_RGB32;
        if (guid_eq(sub, MFVideoFormat_RGB24)) return tt_cam::FMT_RGB24;
        return tt_cam::FMT_NV12;
    }
    static IMFMediaType_ *make_cam_mt(uint32_t fmt, uint32_t w, uint32_t h, uint32_t fps_n, uint32_t fps_d)
    {
        IMFMediaType_ *mt = nullptr;
        if (tt_mf_create_media_type(&mt) < 0 || !mt) return nullptr;
        mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        mt->SetGUID(MF_MT_SUBTYPE, mf_sub_of(fmt));
        mt->SetUINT64(MF_MT_FRAME_SIZE, ((ULONGLONG)w << 32) | h);
        mt->SetUINT64(MF_MT_FRAME_RATE, ((ULONGLONG)(fps_n ? fps_n : 30) << 32) | (fps_d ? fps_d : 1));
        mt->SetUINT64(MF_MT_PIXEL_ASPECT_RATIO, ((ULONGLONG)1 << 32) | 1);
        mt->SetUINT32(MF_MT_INTERLACE_MODE, 2 /* MFVideoInterlace_Progressive */);
        mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
        size_t sz = tt_cam::output_frame_bytes(fmt, w, h);
        mt->SetUINT32(MF_MT_SAMPLE_SIZE, (UINT32)sz);
        UINT32 stride = fmt == tt_cam::FMT_NV12 ? w : fmt == tt_cam::FMT_YUY2 ? w * 2 : fmt == tt_cam::FMT_RGB24 ? w * 3 : w * 4;
        mt->SetUINT32(MF_MT_DEFAULT_STRIDE, stride);
        return mt;
    }

public:
    explicit WebcamMediaSource(const tt_cam::CamDevice &d) : dev_(d) {}
    ~WebcamMediaSource();
    HRESULT init();

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g;
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        return qi(g, out, { &IID_IMFMediaSource, &IID_IMFMediaEventGenerator });
    }
    HRESULT WINAPI GetEvent(DWORD flags, IMFMediaEvent_ **ev) override { return eq_ ? eq_->GetEvent(flags, ev) : MF_E_SHUTDOWN; }
    HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *st) override { return eq_ ? eq_->BeginGetEvent(cb, st) : MF_E_SHUTDOWN; }
    HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *res, IMFMediaEvent_ **ev) override { return eq_ ? eq_->EndGetEvent(res, ev) : MF_E_SHUTDOWN; }
    HRESULT WINAPI QueueEvent(DWORD type, const GUID &ext, HRESULT status, const PROPVARIANT *v) override
    { return eq_ ? eq_->QueueEventParamVar(type, ext, status, v) : MF_E_SHUTDOWN; }

    [[gnu::noinline]] HRESULT WINAPI TT_NOSP GetCharacteristics(DWORD *caps) override
    {
        if (!tt_probe_write_obj(caps)) return E_POINTER;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
        }
        return tt::com_poke_u32_ms(caps, 0x1u /* MFMEDIASOURCE_IS_LIVE */) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI CreatePresentationDescriptor(IMFPresentationDescriptor_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
        }
        if (!pd_) return E_UNEXPECTED_;
        IMFPresentationDescriptor_ *clone = nullptr;
        HRESULT hr = pd_->Clone(&clone);
        if (hr >= 0) return tt::com_publish_guest_owned(out, clone);
        return hr;
    }
    HRESULT WINAPI Start(IMFPresentationDescriptor_ *pd, const GUID *fmt, const PROPVARIANT *pos) override;
    HRESULT WINAPI Stop() override;
    HRESULT WINAPI Pause() override;
    HRESULT WINAPI Shutdown() override;
};

class WebcamMediaStream final : public tt::Com<WebcamMediaStream, IMFMediaStream_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    WebcamMediaSource *src_;
    IMFMediaEventQueue_ *eq_ = nullptr;
    bool shutdown_ = false;
public:
    explicit WebcamMediaStream(WebcamMediaSource *s) : src_(s) { src_->AddRef(); }
    ~WebcamMediaStream()
    {
        if (src_) {
            {
                tt::SysvScopedLock l(src_->lock_);
                if (src_->media_stream_ == this) src_->media_stream_ = nullptr;
            }
            src_->Release();
        }
        if (eq_) eq_->Release();
        pthread_mutex_destroy(&lock_);
    }
    HRESULT init() { return tt_mf_create_event_queue(&eq_); }
    void queue_state(DWORD ev)
    {
        PROPVARIANT pv = {};
        if (eq_) eq_->QueueEventParamVar(ev, GUID_NULL_, S_OK, &pv);
    }
    void mark_shutdown()
    {
        tt::SysvScopedLock l(lock_);
        shutdown_ = true;
        if (eq_) eq_->Shutdown();
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g;
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        return qi(g, out, { &IID_IMFMediaStream, &IID_IMFMediaEventGenerator });
    }
    HRESULT WINAPI GetEvent(DWORD flags, IMFMediaEvent_ **ev) override { return eq_ ? eq_->GetEvent(flags, ev) : MF_E_SHUTDOWN; }
    HRESULT WINAPI BeginGetEvent(IMFAsyncCallback_ *cb, tt::IUnknown *st) override { return eq_ ? eq_->BeginGetEvent(cb, st) : MF_E_SHUTDOWN; }
    HRESULT WINAPI EndGetEvent(IMFAsyncResult_ *res, IMFMediaEvent_ **ev) override { return eq_ ? eq_->EndGetEvent(res, ev) : MF_E_SHUTDOWN; }
    HRESULT WINAPI QueueEvent(DWORD type, const GUID &ext, HRESULT status, const PROPVARIANT *v) override
    { return eq_ ? eq_->QueueEventParamVar(type, ext, status, v) : MF_E_SHUTDOWN; }
    HRESULT WINAPI TT_NOSP GetMediaSource(IMFMediaSource_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        WebcamMediaSource *s = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_ || !src_) return MF_E_SHUTDOWN;
            s = src_;
        }
        return tt::com_publish(out, static_cast<IMFMediaSource_ *>(s), s);
    }
    HRESULT WINAPI GetStreamDescriptor(IMFStreamDescriptor_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        IMFStreamDescriptor_ *sd = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_ || !src_ || !src_->sd_) return MF_E_SHUTDOWN;
            sd = src_->sd_;
        }
        return tt::com_publish(out, sd);
    }
    HRESULT WINAPI RequestSample(tt::IUnknown *token) override
    {
        if (token && !tt_probe_com_iface(token, 3, true)) return E_INVALIDARG;
        std::vector<uint8_t> pixels;
        uint64_t ts_100ns = 0;
        uint32_t fps_n = 30, fps_d = 1;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_ || !src_) return MF_E_SHUTDOWN;
        }
        {
            tt::SysvScopedLock l(src_->lock_);
            if (src_->shutdown_) return MF_E_SHUTDOWN;
            if (!src_->started_ || !src_->stream_.is_open()) return MF_E_INVALIDREQUEST;
            fps_n = src_->fps_num_;
            fps_d = src_->fps_den_;
            if (!src_->stream_.grab_frame(pixels, 250, &ts_100ns)) return E_FAIL;
        }
        IMFMediaBuffer_ *buf = nullptr;
        HRESULT hr = tt_mf_create_memory_buffer((DWORD)pixels.size(), &buf);
        if (hr < 0 || !buf) return hr < 0 ? hr : E_OUTOFMEMORY;
        BYTE *dst = nullptr;
        if (buf->Lock(&dst, nullptr, nullptr) >= 0 && dst) {
            memcpy(dst, pixels.data(), pixels.size());
            buf->Unlock();
            buf->SetCurrentLength((DWORD)pixels.size());
        } else {
            buf->Release();
            return E_FAIL;
        }
        IMFSample_ *smp = nullptr;
        hr = tt_mf_create_sample(&smp);
        if (hr < 0 || !smp) { buf->Release(); return hr < 0 ? hr : E_OUTOFMEMORY; }
        smp->AddBuffer(buf);
        buf->Release();
        smp->SetSampleTime((LONGLONG)ts_100ns);
        LONGLONG dur = (LONGLONG)((10000000ull * (uint64_t)(fps_d ? fps_d : 1)) / (uint64_t)(fps_n ? fps_n : 30));
        smp->SetSampleDuration(dur);
        smp->SetUINT32(MFSampleExtension_CleanPoint, 1);
        if (token) smp->SetUnknown(MFSampleExtension_Token_cam, token);
        hr = eq_ ? eq_->QueueEventParamUnk(MEMediaSample, GUID_NULL_, S_OK, smp) : MF_E_SHUTDOWN;
        smp->Release();
        return hr;
    }
};

WebcamMediaSource::~WebcamMediaSource()
{
    stream_.close();
    if (pd_) pd_->Release();
    if (sd_) sd_->Release();
    if (eq_) eq_->Release();
    pthread_mutex_destroy(&lock_);
}

HRESULT WebcamMediaSource::init()
{
    HRESULT hr = tt_mf_create_event_queue(&eq_);
    if (hr < 0) return hr;
    uint32_t w = 320, h = 240, fn = 30, fd = 1;
    if (!dev_.formats.empty()) {
        w = dev_.formats[0].width;
        h = dev_.formats[0].height;
        fn = dev_.formats[0].fps_num;
        fd = dev_.formats[0].fps_den;
    }
    cur_w_ = w; cur_h_ = h; fps_num_ = fn; fps_den_ = fd; cur_fmt_ = tt_cam::FMT_NV12;
    IMFMediaType_ *mts[3] = {
        make_cam_mt(tt_cam::FMT_NV12, w, h, fn, fd),
        make_cam_mt(tt_cam::FMT_YUY2, w, h, fn, fd),
        make_cam_mt(tt_cam::FMT_RGB32, w, h, fn, fd),
    };
    DWORD nmt = 0;
    IMFMediaType_ *valid[3] = {};
    for (auto *m : mts) if (m) valid[nmt++] = m;
    if (!nmt) return E_OUTOFMEMORY;
    hr = tt_mf_create_stream_descriptor(0, nmt, valid, &sd_);
    if (hr >= 0 && sd_) {
        IMFMediaTypeHandler_ *th = nullptr;
        if (sd_->GetMediaTypeHandler(&th) >= 0 && th) {
            th->SetCurrentMediaType(valid[0]);
            th->Release();
        }
        hr = tt_mf_create_presentation_descriptor(1, &sd_, &pd_);
        if (hr >= 0 && pd_) pd_->SelectStream(0);
    }
    for (DWORD i = 0; i < nmt; i++) valid[i]->Release();
    return hr;
}

HRESULT WINAPI WebcamMediaSource::Start(IMFPresentationDescriptor_ *pd, const GUID *fmt, const PROPVARIANT *pos)
{
    (void)fmt; (void)pos;
    if (!pd || !tt_probe_com_iface(pd, 3, true)) return E_INVALIDARG;
    uint32_t want_fmt = tt_cam::FMT_NV12, want_w = 320, want_h = 240;
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        want_fmt = cur_fmt_; want_w = cur_w_; want_h = cur_h_;
    }
    /* Read current media type off-lock (sd_ is immutable once initialized) */
    if (sd_) {
        IMFMediaTypeHandler_ *th = nullptr;
        if (sd_->GetMediaTypeHandler(&th) >= 0 && th) {
            IMFMediaType_ *cmt = nullptr;
            if (th->GetCurrentMediaType(&cmt) >= 0 && cmt) {
                GUID sub = {};
                if (mfs_get_guid(cmt, MF_MT_SUBTYPE, &sub) >= 0) want_fmt = cam_fmt_of(sub);
                ULONGLONG fs = 0;
                if (mfs_get_u64(cmt, MF_MT_FRAME_SIZE, &fs) >= 0 && (UINT32)(fs >> 32) && (UINT32)fs) {
                    want_w = (UINT32)(fs >> 32);
                    want_h = (UINT32)fs;
                }
                cmt->Release();
            }
            th->Release();
        }
    }
    WebcamMediaStream *announce = nullptr;
    WebcamMediaStream *bad = nullptr;
    bool is_new = false;
    HRESULT lock_hr = S_OK;
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) {
            lock_hr = MF_E_SHUTDOWN;
        } else {
            cur_fmt_ = want_fmt; cur_w_ = want_w; cur_h_ = want_h;
            if (!stream_.is_open() && !stream_.open(dev_, cur_w_, cur_h_, cur_fmt_)) {
                lock_hr = E_FAIL;
            } else {
                if (!media_stream_ || !media_stream_->try_addref()) {
                    WebcamMediaStream *ns = new (std::nothrow) WebcamMediaStream(this);
                    if (!ns || ns->init() < 0) {
                        bad = ns;
                        lock_hr = E_OUTOFMEMORY;
                    } else {
                        media_stream_ = ns;
                        announce = ns; /* owns initial ref; non-owning media_stream_ cleared in ~WebcamMediaStream */
                    }
                } else {
                    announce = media_stream_;
                }
                if (lock_hr >= 0) {
                    is_new = !stream_announced_;
                    stream_announced_ = true;
                    started_ = true;
                }
            }
        }
    }
    if (bad) bad->Release();
    if (lock_hr < 0) return lock_hr;
    if (eq_) eq_->QueueEventParamUnk(is_new ? MENewStream : MEUpdatedStream, GUID_NULL_, S_OK, announce);
    PROPVARIANT pv = {};
    if (eq_) eq_->QueueEventParamVar(MESourceStarted, GUID_NULL_, S_OK, &pv);
    announce->queue_state(MEStreamStarted);
    announce->Release();
    return S_OK;
}

HRESULT WINAPI WebcamMediaSource::Stop()
{
    WebcamMediaStream *st = nullptr;
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        started_ = false;
        stream_.close();
        if (media_stream_ && media_stream_->try_addref()) st = media_stream_;
    }
    PROPVARIANT pv = {};
    if (eq_) eq_->QueueEventParamVar(MESourceStopped, GUID_NULL_, S_OK, &pv);
    if (st) { st->queue_state(MEStreamStopped); st->Release(); }
    return S_OK;
}

HRESULT WINAPI WebcamMediaSource::Pause()
{
    WebcamMediaStream *st = nullptr;
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        if (media_stream_ && media_stream_->try_addref()) st = media_stream_;
    }
    PROPVARIANT pv = {};
    if (eq_) eq_->QueueEventParamVar(MESourcePaused, GUID_NULL_, S_OK, &pv);
    if (st) { st->queue_state(MEStreamPaused); st->Release(); }
    return S_OK;
}

HRESULT WINAPI WebcamMediaSource::Shutdown()
{
    WebcamMediaStream *st = nullptr;
    {
        tt::SysvScopedLock l(lock_);
        if (shutdown_) return S_OK;
        shutdown_ = true;
        started_ = false;
        stream_.close();
        if (media_stream_ && media_stream_->try_addref()) st = media_stream_;
        media_stream_ = nullptr;
        if (eq_) eq_->Shutdown();
    }
    if (st) { st->mark_shutdown(); st->Release(); }
    return S_OK;
}

static HRESULT create_vidcap_media_source(const tt_cam::CamDevice &dev, IMFMediaSource_ **out)
{
    auto *src = new (std::nothrow) WebcamMediaSource(dev);
    if (!src) return E_OUTOFMEMORY;
    HRESULT hr = src->init();
    if (hr < 0) { src->Release(); return hr; }
    return tt::com_publish_owned(out, static_cast<IMFMediaSource_ *>(src), src);
}

class DeviceSourceActivate final : public Attributes<DeviceSourceActivate, IMFActivate_> {
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g;
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        return qi(g, out, { &IID_IMFActivate, &IID_IMFAttributes });
    }
    HRESULT WINAPI ActivateObject(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g;
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        IMFMediaSource_ *src = nullptr;
        HRESULT hr = ::tt_MFCreateDeviceSource(this, &src);
        if (hr < 0 || !src) return hr < 0 ? hr : E_FAIL;
        hr = src->QueryInterface(g, out);
        src->Release();
        return hr;
    }
    HRESULT WINAPI ShutdownObject() override { return S_OK; }
    HRESULT WINAPI DetachObject() override { return S_OK; }
};
}   /* namespace tt_mf_cam */
using namespace tt_mf_cam;

static WINAPI HRESULT tt_MFCreateDeviceSource(IMFAttributes_ *attrs, IMFMediaSource_ **source)
{
    if (!attrs || !source) { tt_set_last_error(0); return E_INVALIDARG; }
    if (!tt_probe_com_iface(attrs, 22, true)) return E_INVALIDARG;
    if (!tt_probe_out_ptr((void **)source)) return E_POINTER;
    GUID type = {};
    HRESULT hr;
    hr = mfs_get_guid(attrs, MF_DEVSOURCE_ATTR_SOURCE_TYPE, &type);
    if (hr < 0) return hr;
    if (guid_eq(type, MF_DEVSOURCE_ATTR_VIDCAP_GUID)) {
        auto devs = tt_cam::enumerate();
        if (devs.empty()) return E_NOTFOUND;
        std::string want_sym;
        WCHAR *wsym = nullptr;
        UINT32 wlen = 0;
        HRESULT shr;
        shr = mfs_get_alloc_str(attrs, MF_DEVSOURCE_ATTR_VIDCAP_SYMLINK, &wsym, &wlen);
        if (shr >= 0 && wsym) {
            std::u16string snap;
            if (tt_peek_guest_wstr(wsym, snap)) {
                size_t nul = snap.find(u'\0');
                if (nul != std::u16string::npos) snap.resize(nul);
                size_t use_len = wlen < snap.size() ? (size_t)wlen : snap.size();
                want_sym = tt_u16_to_utf8(snap.c_str(), use_len);
            }
            tt_CoTaskMemFree(wsym);
        }
        const tt_cam::CamDevice *chosen = nullptr;
        if (!want_sym.empty()) {
            for (const auto &d : devs) {
                if (d.symlink == want_sym || d.dev_path == want_sym) { chosen = &d; break; }
            }
            if (!chosen) return E_NOTFOUND;
        } else {
            chosen = &devs[0];
        }
        return create_vidcap_media_source(*chosen, source);
    }
    if (!guid_eq(type, MF_DEVSOURCE_ATTR_AUDCAP_GUID))
        return E_INVALIDARG;
    return E_NOTFOUND;
}

static WINAPI HRESULT tt_MFEnumDeviceSources(IMFAttributes_ *attrs, IMFActivate_ ***sources, UINT *count)
{
    if (!attrs || !sources || !count) { tt_set_last_error(0); return E_INVALIDARG; }
    if (!tt_probe_com_iface(attrs, 22, true)) return E_INVALIDARG;
    if (!tt_probe_write_obj(sources) || !tt_probe_write_obj(count)) return E_POINTER;
    GUID type = {};
    HRESULT hr;
    hr = mfs_get_guid(attrs, MF_DEVSOURCE_ATTR_SOURCE_TYPE, &type);
    if (hr < 0) return hr;

    if (guid_eq(type, MF_DEVSOURCE_ATTR_VIDCAP_GUID)) {
        if (!tt::com_clear(sources) || !tt::com_poke_u32_ms(count, 0u)) return E_POINTER;
        auto devs = tt_cam::enumerate();
        if (devs.empty()) return S_OK;
        IMFActivate_ **arr = (IMFActivate_ **)co_alloc(devs.size() * sizeof(IMFActivate_ *));
        if (!arr) return E_OUTOFMEMORY;
        UINT out_n = 0;
        for (const auto &d : devs) {
            auto *act = new (std::nothrow) DeviceSourceActivate();
            if (!act) {
                for (UINT k = 0; k < out_n; k++) arr[k]->Release();
                tt_CoTaskMemFree(arr);
                return E_OUTOFMEMORY;
            }
            act->SetGUID(MF_DEVSOURCE_ATTR_SOURCE_TYPE, MF_DEVSOURCE_ATTR_VIDCAP_GUID);
            std::u16string name_u16 = tt_utf8_to_u16(d.name);
            std::u16string sym_u16 = tt_utf8_to_u16(d.symlink);
            act->SetString(MF_DEVSOURCE_ATTR_FRIENDLY_NAME, (const WCHAR *)name_u16.c_str());
            act->SetString(MF_DEVSOURCE_ATTR_VIDCAP_SYMLINK, (const WCHAR *)sym_u16.c_str());
            act->SetUINT32(MF_DEVSOURCE_ATTR_VIDCAP_MAX_BUFFERS, 4);
            arr[out_n++] = act;
        }
        if (!tt::com_poke_u32_ms(count, out_n) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(sources), arr)) {
            tt::com_poke_u32_ms(count, 0u);
            for (UINT k = 0; k < out_n; k++) arr[k]->Release();
            tt_CoTaskMemFree(arr);
            return E_POINTER;
        }
        return S_OK;
    }
    if (!guid_eq(type, MF_DEVSOURCE_ATTR_AUDCAP_GUID)) return E_INVALIDARG;

    /* Enumerate active capture endpoints via mmdevapi so MF matches WASAPI 1:1. */
    typedef HRESULT (WINAPI *gco_t)(const GUID *, const GUID *, void **);
    static void *mm_gco_s;
    const gco_t mm_gco = (gco_t)tt_cached_builtin(&mm_gco_s, "mmdevapi", "DllGetClassObject");

    if (!tt::com_clear(sources) || !tt::com_poke_u32_ms(count, 0u)) return E_POINTER;
    if (!mm_gco) return S_OK;

    IClassFactory_mf *cf = nullptr;
    hr = mm_gco(&CLSID_MMDeviceEnumerator_mf, &IID_IClassFactory, (void **)&cf);
    if (hr < 0 || !cf) return S_OK;
    IMMDeviceEnumerator_mf *devenum = nullptr;
    hr = cf->CreateInstance(nullptr, IID_IMMDeviceEnumerator_mf, (void **)&devenum);
    cf->Release();
    if (hr < 0 || !devenum) return S_OK;

    tt::CallRefs enum_refs;
    enum_refs.hold(devenum);
    UINT role = 0;
    HRESULT rhr;
    rhr = mfs_get_u32(attrs, MF_DEVSOURCE_ATTR_AUDCAP_ROLE, &role);
    bool has_role = rhr >= 0;
    std::vector<IMMDevice_mf *> devs;
    if (has_role) {
        IMMDevice_mf *d = nullptr;
        if (devenum->GetDefaultAudioEndpoint(1 /* eCapture */, (int)role, &d) >= 0 && d) {
            if (tt::try_vec_grow(devs, devs.size() + 1u)) devs.push_back(d);
            else d->Release();
        }
    } else {
        IMMDeviceCollection_mf *col = nullptr;
        if (devenum->EnumAudioEndpoints(1 /* eCapture */, 1 /* DEVICE_STATE_ACTIVE */, &col) >= 0 && col) {
            UINT n = 0;
            col->GetCount(&n);
            for (UINT i = 0; i < n; i++) {
                IMMDevice_mf *d = nullptr;
                if (col->Item(i, &d) >= 0 && d) {
                    if (tt::try_vec_grow(devs, devs.size() + 1u)) devs.push_back(d);
                    else { d->Release(); break; }
                }
            }
            col->Release();
        }
    }
    enum_refs.undo(devenum);

    if (devs.empty()) return S_OK;
    IMFActivate_ **arr = (IMFActivate_ **)co_alloc(devs.size() * sizeof(IMFActivate_ *));
    if (!arr) { for (auto *d : devs) d->Release(); return E_OUTOFMEMORY; }

    UINT out_n = 0;
    const PROPERTYKEY &pkey_friendly = tt_wasapi::PKEY_Device_FriendlyName;
    for (size_t di = 0; di < devs.size(); di++) {
        IMMDevice_mf *d = devs[di];
        DeviceSourceActivate *act = new (std::nothrow) DeviceSourceActivate();
        if (!act) {
            for (UINT k = 0; k < out_n; k++) arr[k]->Release();
            tt_CoTaskMemFree(arr);
            for (size_t k = di; k < devs.size(); k++) devs[k]->Release();
            return E_OUTOFMEMORY;
        }
        act->SetGUID(MF_DEVSOURCE_ATTR_SOURCE_TYPE, MF_DEVSOURCE_ATTR_AUDCAP_GUID);
        if (has_role) act->SetUINT32(MF_DEVSOURCE_ATTR_AUDCAP_ROLE, role);
        WCHAR *id = nullptr;
        if (d->GetId(&id) >= 0 && id) {
            act->SetString(MF_DEVSOURCE_ATTR_AUDCAP_ENDPOINT_ID, id);
            std::u16string sym = u"\\\\?\\SWD#MMDEVAPI#";
            sym.append((const char16_t *)id, tt_wcslen(id));
            sym.append(u"#{2eef81be-33fa-4800-9670-1cd474972c3f}");
            act->SetString(MF_DEVSOURCE_ATTR_AUDCAP_SYMLINK, (const WCHAR *)sym.c_str());
            tt_CoTaskMemFree(id);
        }
        IPropertyStore_mf *ps = nullptr;
        if (d->OpenPropertyStore(0 /* STGM_READ */, &ps) >= 0 && ps) {
            PROPVARIANT pv = {};
            if (ps->GetValue(&pkey_friendly, &pv) >= 0) {
                if (pv.vt == VT_LPWSTR && pv.pwszVal) act->SetString(MF_DEVSOURCE_ATTR_FRIENDLY_NAME, pv.pwszVal);
                prop_clear(&pv);
            }
            ps->Release();
        }
        d->Release();
        arr[out_n++] = act;
    }
    if (!tt::com_poke_u32_ms(count, out_n) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(sources), arr)) {
        tt::com_poke_u32_ms(count, 0u);
        for (UINT k = 0; k < out_n; k++) arr[k]->Release();
        tt_CoTaskMemFree(arr);
        return E_POINTER;
    }
    return S_OK;
}

/* ================================================================== simple type handler */

namespace {
class SimpleTypeHandler final : public tt::Com<SimpleTypeHandler, IMFMediaTypeHandler_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBox<IMFMediaType_> type_;
public:
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SimpleTypeHandler *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->type_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *tn = self->type_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tn->release();
            }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy(this);
        return (ULONG)r;
    }
    ~SimpleTypeHandler() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFMediaTypeHandler }); }
    HRESULT WINAPI IsMediaTypeSupported(IMFMediaType_ *in, IMFMediaType_ **closest) override
    {
        if (closest && !tt::com_clear(closest)) return E_POINTER;
        tt::CallRefs refs;
        tt::ComBox<IMFMediaType_> snap;
        { tt::SysvScopedLock l(lock_); snap = type_; }
        IMFMediaType_ *s = hold_comref(refs, std::move(snap));
        if (!s) return MF_E_UNEXPECTED;
        if (!in || !tt_probe_com_iface(in, 32, true)) return E_INVALIDARG;
        GUID major_in = {};
        HRESULT ghr;
        ghr = mfs_get_guid(in, MF_MT_MAJOR_TYPE, &major_in);
        if (ghr < 0) return E_INVALIDARG;
        DWORD flags = 0;
        HRESULT hr;
        { tt::AppCall app; hr = s->IsEqual(in, &flags); }
        if (hr < 0) return hr;
        return (flags & 3) == 3 ? S_OK : E_FAIL;   /* MAJOR_TYPES | FORMAT_TYPES */
    }
    HRESULT WINAPI GetMediaTypeCount(DWORD *n) override
    {
        return tt::com_poke_u32_ms(n, 1u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetMediaTypeByIndex(DWORD i, IMFMediaType_ **type) override
    {
        if (!tt::com_clear(type)) return E_POINTER;
        if (i > 0) return MF_E_NO_MORE_TYPES;
        tt::ComBox<IMFMediaType_> snap;
        { tt::SysvScopedLock l(lock_); snap = type_; }
        return poke_comref(std::move(snap), type);
    }
    HRESULT WINAPI SetCurrentMediaType(IMFMediaType_ *type) override
    {
        if (type && !tt_probe_com_iface(type, 36, true)) return E_INVALIDARG;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        tt::ComBox<IMFMediaType_> next, old;
        if (!tt::ComBox<IMFMediaType_>::retain(type, next)) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(lock_);
            old.swap(type_);
            type_.swap(next);
        }
        return S_OK;
    }
    HRESULT WINAPI GetCurrentMediaType(IMFMediaType_ **type) override
    {
        if (!type || !tt_mem_writable(type, sizeof(*type))) return E_POINTER;
        tt::ComBox<IMFMediaType_> snap;
        { tt::SysvScopedLock l(lock_); snap = type_; }
        return poke_comref(std::move(snap), type);
    }
    HRESULT WINAPI GetMajorType(GUID *major) override
    {
        if (!major || !tt_mem_writable(major, sizeof(*major))) return E_POINTER;
        tt::CallRefs refs;
        tt::ComBox<IMFMediaType_> snap;
        { tt::SysvScopedLock l(lock_); snap = type_; }
        IMFMediaType_ *s = hold_comref(refs, std::move(snap));
        if (!s) return MF_E_NOT_INITIALIZED;
        GUID g{};
        HRESULT hr = mfs_get_guid(s, MF_MT_MAJOR_TYPE, &g);
        if (hr >= 0 && !tt_poke_copy(major, &g, sizeof(g))) return E_POINTER;
        return hr;
    }
};

/* ================================================================== sample copier MFT */

class SampleCopierMFT final : public tt::Com<SampleCopierMFT, IMFTransform_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    IMFAttributes_ *attrs_ = nullptr;
    tt::ComBox<IMFMediaType_> in_type_, out_type_;
    DWORD in_size_ = 0, out_size_ = 0;
    IMFSample_ *sample_ = nullptr;
    LONGLONG out_lower_ = 0, out_upper_ = 0;

    static HRESULT compute_size(IMFMediaType_ *t, UINT *size)
    {
        *size = 0;
        if (!tt_probe_com_iface(t, 34, true)) return E_INVALIDARG;
        GUID major = {};
        HRESULT hr;
        { tt::AppCall app; hr = t->GetMajorType(&major); }
        if (hr < 0) return hr;
        GUID sub = {};
        hr = mfs_get_guid(t, MF_MT_SUBTYPE, &sub);
        if (hr < 0) return hr;
        if (guid_eq(major, MFMediaType_Video)) {
            ULONGLONG fs = 0;
            hr = mfs_get_u64(t, MF_MT_FRAME_SIZE, &fs);
            if (hr < 0) return hr;
            typedef HRESULT (WINAPI *img_t)(const GUID *, UINT, UINT, UINT *);
            static void *calc_s;
            const img_t calc = (img_t)tt_cached_builtin(&calc_s, "mfplat", "MFCalculateImageSize");
            hr = calc ? calc(&sub, (UINT)(fs >> 32), (UINT)fs, size) : E_FAIL;
            if (hr < 0) {
                UINT ssz = 0;
                HRESULT shr;
                shr = mfs_get_u32(t, MF_MT_SAMPLE_SIZE, &ssz);
                if (shr >= 0 && ssz) { *size = ssz; return S_OK; }
            }
            return hr;
        }
        if (guid_eq(major, MFMediaType_Audio)) {
            UINT v = 0;
            if (mfs_get_u32(t, MF_MT_SAMPLE_SIZE, &v) >= 0 && v) *size = v;
            else if (mfs_get_u32(t, MF_MT_AUDIO_AVG_BYTES_PER_SECOND, &v) >= 0 && v) *size = v;
            else if (mfs_get_u32(t, MF_MT_AUDIO_BLOCK_ALIGNMENT, &v) >= 0 && v) *size = v;
            return S_OK;
        }
        UINT ssz = 0;
        if (mfs_get_u32(t, MF_MT_SAMPLE_SIZE, &ssz) >= 0) *size = ssz;
        return S_OK;
    }
    static HRESULT clone_type(IMFMediaType_ *src, IMFMediaType_ **dst)
    {
        if (!tt_probe_com_iface(src, 33, true)) return E_INVALIDARG;
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = tt_mf_create_media_type(&mt);
        if (hr < 0) return hr;
        tt::CallRefs refs;
        refs.hold(mt);
        { tt::AppCall app; hr = src->CopyAllItems(mt); }
        if (hr < 0) return hr;
        refs.give(mt);
        *dst = mt;
        return S_OK;
    }
    static HRESULT copy_sample_buffers(IMFSample_ *src, IMFSample_ *dst)
    {
        if (!tt_probe_com_iface(src, 47, true) || !tt_probe_com_iface(dst, 41, true)) return E_INVALIDARG;
        DWORD in_cnt = 0;
        HRESULT bhr;
        { tt::AppCall app; bhr = src->GetBufferCount(&in_cnt); }
        if (bhr < 0 || !in_cnt) return S_OK;
        tt::CallRefs refs;
        IMFMediaBuffer_ *out_buf = nullptr;
        { tt::AppCall app; bhr = dst->GetBufferByIndex(0, &out_buf); }
        if (bhr < 0 || !out_buf) return S_OK;
        refs.hold(out_buf, [](void *p) { tt::com_release_safe(static_cast<IMFMediaBuffer_ *>(p)); });
        if (!tt_probe_com_iface(out_buf, 8, true)) return E_INVALIDARG;
        HRESULT hr = S_OK;
        if (in_cnt == 1) {
            IMFMediaBuffer_ *in_buf = nullptr;
            HRESULT ihr;
            { tt::AppCall app; ihr = src->GetBufferByIndex(0, &in_buf); }
            if (ihr >= 0 && in_buf) {
                refs.hold(in_buf, [](void *p) { tt::com_release_safe(static_cast<IMFMediaBuffer_ *>(p)); });
                if (!tt_probe_com_iface(in_buf, 8, true)) return E_INVALIDARG;
                IMF2DBuffer2_ *in2d = nullptr, *out2d = nullptr;
                HRESULT i2hr, o2hr;
                i2hr = mfs_qi(in_buf, IID_IMF2DBuffer2, (void **)&in2d);
                if (i2hr < 0) in2d = nullptr;
                else if (in2d) refs.hold(in2d, [](void *p) { tt::com_release_safe(static_cast<IMF2DBuffer2_ *>(p)); });
                o2hr = mfs_qi(out_buf, IID_IMF2DBuffer2, (void **)&out2d);
                if (o2hr < 0) out2d = nullptr;
                else if (out2d) refs.hold(out2d, [](void *p) { tt::com_release_safe(static_cast<IMF2DBuffer2_ *>(p)); });
                if (in2d && !tt_probe_com_iface(in2d, 12, true)) { refs.undo(in2d); in2d = nullptr; }
                if (out2d && !tt_probe_com_iface(out2d, 11, true)) { refs.undo(out2d); out2d = nullptr; }
                if (in2d && out2d) {
                    { tt::AppCall app; hr = in2d->Copy2DTo(out2d); }
                    if (hr >= 0) {
                        DWORD clen = 0;
                        HRESULT lhr;
                        { tt::AppCall app; lhr = in2d->GetContiguousLength(&clen); }
                        if (lhr >= 0) { tt::AppCall app; out_buf->SetCurrentLength(clen); }
                    }
                } else if (in2d) {
                    DWORD clen = 0;
                    { tt::AppCall app; hr = in2d->GetContiguousLength(&clen); }
                    if (hr >= 0) {
                        BYTE *p = nullptr; DWORD max = 0;
                        { tt::AppCall app; hr = out_buf->Lock(&p, &max, nullptr); }
                        if (hr >= 0) {
                            refs.hold(out_buf, [](void *o) { tt::AppCall app; static_cast<IMFMediaBuffer_ *>(o)->Unlock(); });
                            if (max < clen) hr = MF_E_BUFFERTOOSMALL;
                            else { tt::AppCall app; hr = in2d->ContiguousCopyTo(p, max); }
                            refs.undo(out_buf);
                            if (hr >= 0) { tt::AppCall app; out_buf->SetCurrentLength(clen); }
                        }
                    }
                } else if (out2d) {
                    DWORD clen = 0, cur = 0;
                    HRESULT chr1, chr2;
                    { tt::AppCall app; chr1 = out2d->GetContiguousLength(&clen); }
                    { tt::AppCall app; chr2 = in_buf->GetCurrentLength(&cur); }
                    if (chr1 < 0) hr = chr1;
                    else if (chr2 < 0) hr = chr2;
                    else if (cur && cur >= clen) {
                        BYTE *p = nullptr;
                        { tt::AppCall app; hr = in_buf->Lock(&p, nullptr, &cur); }
                        if (hr >= 0) {
                            refs.hold(in_buf, [](void *o) { tt::AppCall app; static_cast<IMFMediaBuffer_ *>(o)->Unlock(); });
                            { tt::AppCall app; hr = out2d->ContiguousCopyFrom(p, cur); }
                            refs.undo(in_buf);
                            if (hr >= 0) { tt::AppCall app; out_buf->SetCurrentLength(clen); }
                        }
                    } else if (!cur) {
                        tt::AppCall app;
                        out_buf->SetCurrentLength(0);
                    } else {
                        tt::AppCall app;
                        hr = src->CopyToBuffer(out_buf);
                    }
                } else {
                    tt::AppCall app;
                    hr = src->CopyToBuffer(out_buf);
                }
            }
        } else {
            tt::AppCall app;
            hr = src->CopyToBuffer(out_buf);
        }
        return hr;
    }
public:
    HRESULT init()
    {
        HRESULT hr = tt_mf_create_attributes(&attrs_);
        if (hr < 0) return hr;
        attrs_->SetUINT32(MFT_SUPPORT_DYNAMIC_FORMAT_CHANGE, 1);
        return S_OK;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SampleCopierMFT *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->sample_ || self->in_type_ || self->out_type_ || self->attrs_) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *s = self->sample_) {
                self->sample_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(s);
            }
            if (auto *n = self->in_type_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
            if (auto *n = self->out_type_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
            if (auto *a = self->attrs_) {
                self->attrs_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(a);
            }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy(this);
        return (ULONG)r;
    }
    ~SampleCopierMFT() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMFTransform }); }
    HRESULT WINAPI GetStreamLimits(DWORD *in_min, DWORD *in_max, DWORD *out_min, DWORD *out_max) override
    {
        if (!in_min || !in_max || !out_min || !out_max ||
            !tt_mem_writable(in_min, sizeof(*in_min)) || !tt_mem_writable(in_max, sizeof(*in_max)) ||
            !tt_mem_writable(out_min, sizeof(*out_min)) || !tt_mem_writable(out_max, sizeof(*out_max)))
            return E_POINTER;
        if (!tt::com_poke_u32_ms(in_min, 1u) || !tt::com_poke_u32_ms(in_max, 1u) ||
            !tt::com_poke_u32_ms(out_min, 1u) || !tt::com_poke_u32_ms(out_max, 1u))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetStreamCount(DWORD *in, DWORD *out) override
    {
        if (!in || !out || !tt_mem_writable(in, sizeof(*in)) || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        if (!tt::com_poke_u32_ms(in, 1u) || !tt::com_poke_u32_ms(out, 1u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetStreamIDs(DWORD, DWORD *, DWORD, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetInputStreamInfo(DWORD id, MFT_INPUT_STREAM_INFO_ *info) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        if (!info || !tt_mem_writable(info, sizeof(*info))) return E_POINTER;
        MFT_INPUT_STREAM_INFO_ out{};
        {
            tt::ScopedLock l(lock_);
            out.cbSize = in_size_;
        }
        if (!tt_poke_copy(info, &out, sizeof(out))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) GetOutputStreamInfo(DWORD id, MFT_OUTPUT_STREAM_INFO_ *info) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        if (!info || !tt_mem_writable(info, sizeof(*info))) return E_POINTER;
        MFT_OUTPUT_STREAM_INFO_ out{};
        {
            tt::ScopedLock l(lock_);
            out.cbSize = out_size_ ? out_size_ : in_size_;
        }
        if (!tt_poke_copy(info, &out, sizeof(out))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetAttributes(IMFAttributes_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (!attrs_) return E_UNEXPECTED_;
        return tt::com_publish(out, attrs_);
    }
    HRESULT WINAPI GetInputStreamAttributes(DWORD, IMFAttributes_ **) override { return E_NOTIMPL; }
    HRESULT WINAPI GetOutputStreamAttributes(DWORD, IMFAttributes_ **) override { return E_NOTIMPL; }
    HRESULT WINAPI DeleteInputStream(DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI AddInputStreams(DWORD, DWORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetInputAvailableType(DWORD id, DWORD i, IMFMediaType_ **type) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        if (!tt::com_clear(type)) return E_POINTER;
        static const GUID *const majors[] = { &MFMediaType_Video, &MFMediaType_Audio };
        if (i >= 2) return MF_E_NO_MORE_TYPES;
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = tt_mf_create_media_type(&mt);
        if (hr < 0) return hr;
        hr = mt->SetGUID(MF_MT_MAJOR_TYPE, *majors[i]);
        if (hr < 0) { mt->Release(); return hr; }
        return tt::com_publish_owned(type, mt);
    }
    HRESULT WINAPI GetOutputAvailableType(DWORD id, DWORD i, IMFMediaType_ **type) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        if (!tt::com_clear(type)) return E_POINTER;
        if (i > 0) return MF_E_NO_MORE_TYPES;
        tt::CallRefs refs;
        tt::ComBox<IMFMediaType_> src;
        {
            tt::SysvScopedLock l(lock_);
            src = in_type_ ? in_type_ : out_type_;
        }
        IMFMediaType_ *s = hold_comref(refs, std::move(src));
        if (!s) return MF_E_NO_MORE_TYPES;
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = clone_type(s, &mt);
        if (hr < 0) return hr;
        return tt::com_publish_owned(type, mt);
    }
    HRESULT WINAPI SetInputType(DWORD id, IMFMediaType_ *type, DWORD flags) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        if (!type) {
            if (flags & 1 /* MFT_SET_TYPE_TEST_ONLY */) return S_OK;
            tt::ComBox<IMFMediaType_> old_in, old_out;
            IMFSample_ *old_sample = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                old_in.swap(in_type_);
                old_out.swap(out_type_);
                old_sample = sample_; sample_ = nullptr;
                in_size_ = out_size_ = 0;
            }
            hold_comref(refs, std::move(old_in));
            hold_comref(refs, std::move(old_out));
            if (old_sample) refs.hold(old_sample, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
            return S_OK;
        }
        UINT sz = 0;
        HRESULT hr = compute_size(type, &sz);
        if (hr < 0 || (flags & 1 /* MFT_SET_TYPE_TEST_ONLY */)) return hr;
        IMFMediaType_ *mt = nullptr;
        hr = clone_type(type, &mt);
        if (hr < 0) return hr;
        tt::ComBox<IMFMediaType_> next, old_in, old_out;
        if (!tt::ComBox<IMFMediaType_>::adopt(mt, next)) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(lock_);
            old_in.swap(in_type_); in_type_.swap(next);
            in_size_ = sz;
            old_out.swap(out_type_);
            out_size_ = 0;
        }
        hold_comref(refs, std::move(old_in));
        hold_comref(refs, std::move(old_out));
        return S_OK;
    }
    HRESULT WINAPI SetOutputType(DWORD id, IMFMediaType_ *type, DWORD flags) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        if (!type) {
            if (flags & 1 /* MFT_SET_TYPE_TEST_ONLY */) return S_OK;
            tt::ComBox<IMFMediaType_> old_out;
            {
                tt::SysvScopedLock l(lock_);
                old_out.swap(out_type_);
                out_size_ = 0;
            }
            hold_comref(refs, std::move(old_out));
            return S_OK;
        }
        UINT sz = 0;
        HRESULT hr = compute_size(type, &sz);
        if (hr < 0) return hr;
        tt::ComBox<IMFMediaType_> in_ref;
        {
            tt::SysvScopedLock l(lock_);
            in_ref = in_type_;
        }
        IMFMediaType_ *in_p = hold_comref(refs, std::move(in_ref));
        if (in_p) {
            DWORD eq = 0;
            HRESULT ehr;
            { tt::AppCall app; ehr = in_p->IsEqual(type, &eq); }
            bool ok = ehr >= 0 && (eq & 3) == 3;
            if (!ok) return MF_E_INVALIDMEDIATYPE;
        }
        if (flags & 1 /* MFT_SET_TYPE_TEST_ONLY */) return S_OK;
        IMFMediaType_ *mt = nullptr;
        hr = clone_type(type, &mt);
        if (hr < 0) return hr;
        tt::ComBox<IMFMediaType_> next, old_out;
        if (!tt::ComBox<IMFMediaType_>::adopt(mt, next)) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(lock_);
            old_out.swap(out_type_); out_type_.swap(next);
            out_size_ = sz;
        }
        hold_comref(refs, std::move(old_out));
        return S_OK;
    }
    HRESULT WINAPI GetInputCurrentType(DWORD id, IMFMediaType_ **type) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        if (!tt::com_clear(type)) return E_POINTER;
        tt::CallRefs refs;
        tt::ComBox<IMFMediaType_> src;
        {
            tt::SysvScopedLock l(lock_);
            src = in_type_;
        }
        IMFMediaType_ *s = hold_comref(refs, std::move(src));
        if (!s) return MF_E_TRANSFORM_TYPE_NOT_SET;
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = clone_type(s, &mt);
        if (hr < 0) return hr;
        return tt::com_publish_owned(type, mt);
    }
    HRESULT WINAPI GetOutputCurrentType(DWORD id, IMFMediaType_ **type) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        if (!tt::com_clear(type)) return E_POINTER;
        tt::CallRefs refs;
        tt::ComBox<IMFMediaType_> src;
        {
            tt::SysvScopedLock l(lock_);
            src = out_type_;
        }
        IMFMediaType_ *s = hold_comref(refs, std::move(src));
        if (!s) return MF_E_TRANSFORM_TYPE_NOT_SET;
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = clone_type(s, &mt);
        if (hr < 0) return hr;
        return tt::com_publish_owned(type, mt);
    }
    HRESULT WINAPI GetInputStatus(DWORD id, DWORD *flags) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        DWORD f;
        {
            tt::ScopedLock l(lock_);
            if (!in_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            f = sample_ ? 0 : 1 /* MFT_INPUT_STATUS_ACCEPT_DATA */;
        }
        return tt::com_poke_u32_ms(flags, f) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetOutputStatus(DWORD *flags) override
    {
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        DWORD f;
        {
            tt::ScopedLock l(lock_);
            if (!out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            f = sample_ ? 1 /* MFT_OUTPUT_STATUS_SAMPLE_READY */ : 0;
        }
        return tt::com_poke_u32_ms(flags, f) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetOutputBounds(LONGLONG lower, LONGLONG upper) override
    {
        tt::ScopedLock l(lock_);
        out_lower_ = lower;
        out_upper_ = upper;
        return S_OK;
    }
    HRESULT WINAPI ProcessEvent(DWORD, IMFMediaEvent_ *) override { return E_NOTIMPL; }
    HRESULT WINAPI ProcessMessage(DWORD msg, ULONG_PTR) override
    {
        IMFSample_ *old = nullptr;
        if (msg == 0 /* MFT_MESSAGE_COMMAND_FLUSH */) {
            tt::ScopedLock l(lock_);
            old = sample_;
            sample_ = nullptr;
        }
        tt::com_release_safe(old);
        return S_OK;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) ProcessInput(DWORD id, IMFSample_ *sample, DWORD) override
    {
        if (id) return MF_E_INVALIDSTREAMNUMBER;
        if (!sample) return E_POINTER;
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        {
            tt::ScopedLock l(lock_);
            if (!in_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            if (sample_) return MF_E_NOTACCEPTING;
        }
        if (!tt_probe_com_iface(sample, 47, true)) return E_INVALIDARG;
        if (!tt::com_addref_safe(sample)) return E_INVALIDARG;
        HRESULT hr = S_OK;
        {
            tt::ScopedLock l(lock_);
            if (!in_type_) hr = MF_E_TRANSFORM_TYPE_NOT_SET;
            else if (sample_) hr = MF_E_NOTACCEPTING;
            else sample_ = sample;
        }
        if (hr < 0) tt::com_release_safe(sample);
        return hr;
    }
    HRESULT WINAPI ProcessOutput(DWORD, DWORD n, MFT_OUTPUT_DATA_BUFFER_ *bufs, DWORD *status) override
    {
        if (!bufs || !status || !tt_mem_writable(bufs, sizeof(*bufs)) || !tt_mem_writable(status, sizeof(*status))) return E_POINTER;
        if (n != 1) return E_INVALIDARG;
        MFT_OUTPUT_DATA_BUFFER_ in_buf{};
        if (!tt_peek_copy(&in_buf, bufs, sizeof(in_buf))) return E_POINTER;
        if (in_buf.dwStreamID != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (!tt::com_poke_u32_ms(status, 0u) || !tt::com_poke_u32_ms(&bufs[0].dwStatus, 0u) || !tt::com_clear(&bufs[0].pEvents))
            return E_POINTER;
        IMFSample_ *dst = in_buf.pSample;
        bool dst_ok = dst && tt_probe_com_iface(dst, 41, true);
        IMFSample_ *in_sample = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (!in_type_ || !out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            if (!sample_) return MF_E_TRANSFORM_NEED_MORE_INPUT;
            if (!dst_ok) return E_INVALIDARG;
            in_sample = sample_;
            sample_ = nullptr;
        }
        tt::CallRefs refs;
        refs.hold(in_sample, [](void *p) { tt::com_release_safe(static_cast<IMFSample_ *>(p)); });
        HRESULT hr = S_OK;
        if (dst != in_sample) {
            {
                tt::AppCall app;
                in_sample->CopyAllItems(dst);
                LONGLONG t = 0; DWORD sf = 0;
                if (in_sample->GetSampleDuration(&t) >= 0) dst->SetSampleDuration(t);
                if (in_sample->GetSampleTime(&t) >= 0) dst->SetSampleTime(t);
                if (in_sample->GetSampleFlags(&sf) >= 0) dst->SetSampleFlags(sf);
            }
            hr = copy_sample_buffers(in_sample, dst);
        }
        return hr;
    }
};

/* ================================================================== standard quality manager */

class StandardQualityManager;
class QualityClockSink final : public IMFClockStateSink_ {
    StandardQualityManager *m_;
public:
    explicit QualityClockSink(StandardQualityManager *m) : m_(m) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI OnClockStart(LONGLONG, LONGLONG) override { return S_OK; }
    HRESULT WINAPI OnClockStop(LONGLONG) override { return S_OK; }
    HRESULT WINAPI OnClockPause(LONGLONG) override { return S_OK; }
    HRESULT WINAPI OnClockRestart(LONGLONG) override { return S_OK; }
    HRESULT WINAPI OnClockSetRate(LONGLONG, float) override { return S_OK; }
};

class StandardQualityManager final : public IMFQualityManager_ {
    LONG refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t clock_sync_cv_ = PTHREAD_COND_INITIALIZER;
    QualityClockSink sink_{ this };
    IMFTopology_ *topology_ = nullptr;
    IMFPresentationClock_ *clock_ = nullptr;
    IMFPresentationClock_ *sink_clock_ = nullptr;
    std::vector<IMFPresentationClock_ *> deferred_releases_;
    uint64_t clock_sync_owner_ = 0;
    bool clock_syncing_ = false;
    bool shutdown_ = false;

    static void unwind_clock_sync(void *p)
    {
        if (!p) return;
        auto *self = (StandardQualityManager *)p;
        tt_mutex_lock_plain(&self->lock_);
        self->clock_syncing_ = false;
        self->clock_sync_owner_ = 0;
        pthread_cond_broadcast(&self->clock_sync_cv_);
        tt_mutex_unlock_plain(&self->lock_);
    }
    static void drain_clock_vec(void *p)
    {
        auto *vec = static_cast<std::vector<IMFPresentationClock_ *> *>(p);
        if (!vec) return;
        if (!tt_unwind_ending && !vec->empty()) {
            tt::UnwindUndo retry(vec, drain_clock_vec, false, true);
            while (!vec->empty()) {
                IMFPresentationClock_ *c = vec->back();
                vec->pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(c);
            }
            retry.end();
        }
        delete vec;
    }
    void drain_deferred_releases_oom()
    {
        for (;;) {
            IMFPresentationClock_ *c = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                if (!deferred_releases_.empty()) { c = deferred_releases_.back(); deferred_releases_.pop_back(); }
            }
            if (!c) break;
            tt::com_release_safe(c);
        }
    }
    void sync_clock_sink()
    {
        uint64_t me = tt_fiber_id();
        auto *rel = new (std::nothrow) std::vector<IMFPresentationClock_ *>();
        tt::UnwindUndo rel_u(rel, drain_clock_vec, false, true);
        bool entered = false;
        bool busy = false;
        tt::UnwindUndo pin_undo((void *)nullptr, [](void *p) { if (p) static_cast<StandardQualityManager *>(p)->Release(); });
        tt::UnwindUndo sync_undo((void *)nullptr, unwind_clock_sync, /*at_end=*/true);
        {
            tt::SysvScopedLock l(lock_);
            while (clock_syncing_ && !tt_process_only_exiter()) {
                if (clock_sync_owner_ == me) { busy = true; break; }
                tt_cond_wait_look(&clock_sync_cv_, &lock_);
            }
            if (!busy && clock_syncing_) busy = true;
            if (!busy) {
                if (sink_clock_ == clock_) {
                    if (rel) rel->swap(deferred_releases_);
                } else {
                    clock_syncing_ = true;
                    clock_sync_owner_ = me;
                    AddRef();
                    pin_undo.held(this);
                    sync_undo.held(this);
                    entered = true;
                }
            }
        }
        if (busy) {
            if (rel) { rel_u.end(); delete rel; }
            return;
        }
        if (!entered) {
            if (rel) { rel_u.end(); drain_clock_vec(rel); }
            else drain_deferred_releases_oom();
            return;
        }
        for (;;) {
            IMFPresentationClock_ *detach = nullptr, *attach = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                if (sink_clock_ == clock_) {
                    clock_syncing_ = false;
                    clock_sync_owner_ = 0;
                    sync_undo.end();
                    if (rel) rel->swap(deferred_releases_);
                    pthread_cond_broadcast(&clock_sync_cv_);
                    break;
                }
                if (sink_clock_) {
                    detach = sink_clock_;
                    sink_clock_ = nullptr;
                } else {
                    attach = clock_;
                    sink_clock_ = attach;
                }
            }
            if (detach) { tt::AppCall app; detach->RemoveClockStateSink(&sink_); }
            else if (attach) { tt::AppCall app; attach->AddClockStateSink(&sink_); }
        }
        if (rel) { rel_u.end(); drain_clock_vec(rel); }
        else drain_deferred_releases_oom();
        pin_undo.end();
        Release();
    }
public:
    static void destroy_cb(void *x)
    {
        auto *self = static_cast<StandardQualityManager *>(x);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb);
            while (!self->deferred_releases_.empty()) {
                IMFPresentationClock_ *c = self->deferred_releases_.back();
                self->deferred_releases_.pop_back();
                if (c) tt::com_release_safe(c);
            }
            if (auto *c = self->clock_) { self->clock_ = nullptr; tt::com_release_safe(c); }
            if (auto *t = self->topology_) { self->topology_ = nullptr; tt::com_release_safe(t); }
            cont.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(StandardQualityManager *p) { destroy_cb(p); }
    ~StandardQualityManager()
    {
        pthread_cond_destroy(&clock_sync_cv_);
        pthread_mutex_destroy(&lock_);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_cold(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (guid_eq(*piid, IID_IMFClockStateSink))
            return tt::com_publish(out, static_cast<IMFClockStateSink_ *>(&sink_), this);
        HRESULT hr = tt_com_qi_check1(piid, out, &IID_IMFQualityManager, true);
        if (hr != S_OK) return hr;
        return tt::com_publish(out, static_cast<IMFQualityManager_ *>(this), this);
    }
    HRESULT WINAPI NotifyTopology(IMFTopology_ *topo) override
    {
        if (topo && !tt_probe_com_iface(topo, 3, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMFQualityManager_ *>(this));
        if (topo) {
            { tt::AppCall app; topo->AddRef(); }
            refs.hold(topo, [](void *p) { tt::com_release_safe(static_cast<IMFTopology_ *>(p)); });
        }
        IMFTopology_ *old = nullptr;
        bool shut = false;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) shut = true;
            else {
                old = topology_;
                topology_ = topo;
                if (topo) refs.give(topo);
            }
        }
        if (shut) return MF_E_SHUTDOWN;
        if (old) tt::com_release_safe(old);
        return S_OK;
    }
    HRESULT WINAPI NotifyPresentationClock(IMFPresentationClock_ *clock) override
    {
        if (clock && !tt_probe_com_iface(clock, 16, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IMFQualityManager_ *>(this));
        if (clock) {
            { tt::AppCall app; clock->AddRef(); }
            refs.hold(clock, [](void *p) { tt::com_release_safe(static_cast<IMFPresentationClock_ *>(p)); });
        }
        HRESULT hr = S_OK;
        bool need_sync = false;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) {
                hr = MF_E_SHUTDOWN;
            } else if (!clock) {
                hr = E_POINTER;
            } else if (clock_ == clock) {
                /* refs releases the extra AddRef */
            } else {
                if (clock_ && !tt::try_vec_grow(deferred_releases_, deferred_releases_.size() + 1u)) {
                    hr = E_OUTOFMEMORY;
                } else {
                    if (clock_) deferred_releases_.push_back(clock_);
                    clock_ = clock;
                    refs.give(clock);
                    need_sync = true;
                }
            }
        }
        if (need_sync) sync_clock_sink();
        return hr;
    }
    HRESULT WINAPI NotifyProcessInput(IMFTopologyNode_ *, LONG, IMFSample_ *) override
    {
        tt::ScopedLock l(lock_);
        return shutdown_ ? MF_E_SHUTDOWN : S_OK;
    }
    HRESULT WINAPI NotifyProcessOutput(IMFTopologyNode_ *, LONG, IMFSample_ *) override
    {
        tt::ScopedLock l(lock_);
        return shutdown_ ? MF_E_SHUTDOWN : S_OK;
    }
    HRESULT WINAPI NotifyQualityEvent(tt::IUnknown *, IMFMediaEvent_ *ev) override
    {
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        return ev ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Shutdown() override
    {
        IMFTopology_ *old_topo = nullptr;
        IMFPresentationClock_ *old_clock = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return S_OK;
            shutdown_ = true;
            old_topo = topology_;
            topology_ = nullptr;
            if (clock_) {
                if (tt::try_vec_grow(deferred_releases_, deferred_releases_.size() + 1u))
                    deferred_releases_.push_back(clock_);
                else
                    old_clock = clock_;
                clock_ = nullptr;
            }
        }
        sync_clock_sink();
        if (old_clock) { tt::AppCall app; old_clock->Release(); }
        if (old_topo) { tt::AppCall app; old_topo->Release(); }
        return S_OK;
    }
};

HRESULT WINAPI QualityClockSink::QueryInterface(const GUID &iid, void **out) { return m_->QueryInterface(iid, out); }
ULONG WINAPI QualityClockSink::AddRef() { return m_->AddRef(); }
ULONG WINAPI QualityClockSink::Release() { return m_->Release(); }

/* ================================================================== sequencer segment offset */

class SequencerSegmentOffset final : public Attributes<SequencerSegmentOffset, IMFAttributes_> {
public:
    DWORD id_;
    LONGLONG offset_;
    SequencerSegmentOffset(DWORD id, LONGLONG offset) : id_(id), offset_(offset)
    {
        SetUINT32(MF_TOPONODE_SEQUENCE_ELEMENTID, id);
        SetUINT64(MF_EVENT_PRESENTATION_TIME_OFFSET, (ULONGLONG)offset);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMFAttributes, &IID_TtSequencerSegmentOffset });
    }
};

/* ================================================================== supported MIME types & schemes */

WCHAR mf_wlower(WCHAR c) { return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + 32) : c; }
bool mf_u16_ieq(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) if (mf_wlower((WCHAR)a[i]) != mf_wlower((WCHAR)b[i])) return false;
    return true;
}
void mf_add_unique_wstr(std::vector<std::u16string> &vec, const WCHAR *s)
{
    if (!s || !*s) return;
    size_t n = tt_wcslen(s);
    std::u16string str;
    if (!tt::try_str_reserve(str, n)) return;
    str.assign((const char16_t *)s, n);
    for (const auto &e : vec) if (mf_u16_ieq(e, str)) return;
    if (!tt::try_vec_grow(vec, vec.size() + 1u)) return;
    vec.push_back(std::move(str));
}
void mf_collect_local_cb(const WCHAR *s, void *ctx)
{
    mf_add_unique_wstr(*(std::vector<std::u16string> *)ctx, s);
}
void mf_collect_registry_keys(const char *subkey, bool require_slash, std::vector<std::u16string> &out)
{
    tt_reg_system reg_sys_;
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *enum_t)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    static void *open_s, *enum_s, *close_s;
    const open_t open_k = (open_t)tt_cached_builtin(&open_s, "advapi32", "RegOpenKeyExW");
    const enum_t enum_k = (enum_t)tt_cached_builtin(&enum_s, "advapi32", "RegEnumKeyExW");
    const close_t close_k = (close_t)tt_cached_builtin(&close_s, "advapi32", "RegCloseKey");
    if (!open_k || !enum_k || !close_k) return;
    WCHAR *wpath = tt_u2w(subkey, -1);
    if (!wpath) return;
    static const ULONG_PTR roots[2] = { 0x80000001u /* HKCU */, 0x80000002u /* HKLM */ };
    for (ULONG_PTR root : roots) {
        HANDLE hk = nullptr;
        if (open_k((HANDLE)root, wpath, 0, 0x20019 /* KEY_READ */, &hk)) continue;
        for (DWORD i = 0;; i++) {
            WCHAR name[260]; DWORD n = 260;
            if (enum_k(hk, i, name, &n, nullptr, nullptr, nullptr, nullptr)) break;
            name[n < 260 ? n : 259] = 0;
            if (require_slash) {
                bool slash = false;
                for (DWORD j = 0; name[j]; j++) if (name[j] == '/') { slash = true; break; }
                if (!slash) continue;
            }
            mf_add_unique_wstr(out, name);
        }
        close_k(hk);
    }
    free(wpath);
}
HRESULT mf_build_string_vector_pv(const std::vector<std::u16string> &items, PROPVARIANT *dst)
{
    PROPVARIANT pv = {};
    pv.vt = VT_VECTOR | VT_LPWSTR;
    if (!items.empty()) {
        WCHAR **elems = (WCHAR **)co_alloc(items.size() * sizeof(WCHAR *));
        if (!elems) return E_OUTOFMEMORY;
        memset(elems, 0, items.size() * sizeof(WCHAR *));
        for (size_t i = 0; i < items.size(); i++) {
            elems[i] = tt_co_wcsdup((const WCHAR *)items[i].c_str());
            if (!elems[i]) {
                for (size_t j = 0; j < i; j++) tt_CoTaskMemFree(elems[j]);
                tt_CoTaskMemFree(elems);
                return E_OUTOFMEMORY;
            }
        }
        pv.blob.cbSize = (ULONG)items.size();
        pv.blob.pBlobData = (BYTE *)elems;
    }
    if (!tt_probe_poke_copy(dst, &pv, sizeof pv)) {
        if (pv.blob.pBlobData) {
            WCHAR **elems = (WCHAR **)pv.blob.pBlobData;
            for (ULONG i = 0; i < pv.blob.cbSize; i++) tt_CoTaskMemFree(elems[i]);
            tt_CoTaskMemFree(elems);
        }
        return E_POINTER;
    }
    return S_OK;
}

/* ================================================================== transcode audio output types */

HRESULT add_audio_type(IMFCollection_ *col, const GUID &sub, UINT ch, UINT rate, UINT bits, UINT avg_bytes, UINT block_align, bool aac)
{
    IMFMediaType_ *mt = nullptr;
    HRESULT hr = tt_mf_create_media_type(&mt);
    if (hr < 0) return hr;
    mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Audio);
    mt->SetGUID(MF_MT_SUBTYPE, sub);
    mt->SetUINT32(MF_MT_AUDIO_NUM_CHANNELS, ch);
    mt->SetUINT32(MF_MT_AUDIO_SAMPLES_PER_SECOND, rate);
    if (bits) mt->SetUINT32(MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
    if (avg_bytes) mt->SetUINT32(MF_MT_AUDIO_AVG_BYTES_PER_SECOND, avg_bytes);
    if (block_align) mt->SetUINT32(MF_MT_AUDIO_BLOCK_ALIGNMENT, block_align);
    if (aac) {
        mt->SetUINT32(MF_MT_AAC_PAYLOAD_TYPE, 0);
        mt->SetUINT32(MF_MT_AAC_AUDIO_PROFILE_LEVEL_INDICATION, 0x29);
    } else if (guid_eq(sub, MFAudioFormat_PCM) || guid_eq(sub, MFAudioFormat_Float)) {
        mt->SetUINT32(MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
    }
    hr = col->AddElement(mt);
    mt->Release();
    return hr;
}
}   /* namespace */

static WINAPI HRESULT tt_MFCreateSimpleTypeHandler(IMFMediaTypeHandler_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    SimpleTypeHandler *h = new (std::nothrow) SimpleTypeHandler;
    return tt::com_publish_owned(out, static_cast<IMFMediaTypeHandler_ *>(h), h);
}

static WINAPI HRESULT tt_MFCreateSampleCopierMFT(IMFTransform_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    SampleCopierMFT *mft = new (std::nothrow) SampleCopierMFT;
    if (!mft) return E_OUTOFMEMORY;
    HRESULT hr = mft->init();
    if (hr < 0) { mft->Release(); return hr; }
    return tt::com_publish_owned(out, static_cast<IMFTransform_ *>(mft), mft);
}

static WINAPI HRESULT tt_MFCreateStandardQualityManager(IMFQualityManager_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    StandardQualityManager *qm = new (std::nothrow) StandardQualityManager;
    return tt::com_publish_owned(out, static_cast<IMFQualityManager_ *>(qm), qm);
}

static WINAPI HRESULT tt_MFCreateSequencerSegmentOffset(DWORD id, LONGLONG offset, PROPVARIANT *out)
{
    PROPVARIANT empty = {};
    if (!out || !tt_probe_poke_copy(out, &empty, sizeof empty)) return E_POINTER;
    SequencerSegmentOffset *obj = new (std::nothrow) SequencerSegmentOffset(id, offset);
    if (!obj) return E_OUTOFMEMORY;
    PROPVARIANT pv = {};
    pv.vt = VT_UNKNOWN;
    pv.punkVal = static_cast<tt::IUnknown *>(obj);
    if (!tt_probe_poke_copy(out, &pv, sizeof pv)) { obj->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_MFGetSupportedMimeTypes(PROPVARIANT *dst)
{
    PROPVARIANT cur = {};
    if (!dst || !tt_probe_peek_copy(&cur, dst, sizeof cur) || !tt_mem_writable(dst, sizeof *dst)) return E_POINTER;
    if (cur.vt != 0 /* VT_EMPTY */) return (HRESULT)0xC00D36EAu /* MF_E_PROPERTY_NOT_EMPTY */;
    static const char16_t *const builtins[] = {
        u"audio/aac", u"audio/flac", u"audio/mp3", u"audio/mp4", u"audio/mpeg", u"audio/ogg",
        u"audio/wav", u"audio/webm", u"audio/x-ms-wma", u"audio/x-wav",
        u"video/3gpp", u"video/avi", u"video/mp4", u"video/mpeg", u"video/quicktime",
        u"video/webm", u"video/x-matroska", u"video/x-ms-asf", u"video/x-ms-wmv", u"video/x-msvideo",
    };
    std::vector<std::u16string> list;
    if (!tt::try_vec_grow(list, sizeof(builtins) / sizeof(builtins[0]))) return E_OUTOFMEMORY;
    for (const char16_t *m : builtins) {
        std::u16string s;
        size_t n = std::char_traits<char16_t>::length(m);
        if (!tt::try_str_reserve(s, n)) return E_OUTOFMEMORY;
        s.assign(m, n);
        list.push_back(std::move(s));
    }
    tt_mf_copy_local_handlers(false, mf_collect_local_cb, &list);
    mf_collect_registry_keys("Software\\Microsoft\\Windows Media Foundation\\ByteStreamHandlers", true, list);
    std::sort(list.begin(), list.end());
    return mf_build_string_vector_pv(list, dst);
}

static WINAPI HRESULT tt_MFGetSupportedSchemes(PROPVARIANT *dst)
{
    PROPVARIANT cur = {};
    if (!dst || !tt_probe_peek_copy(&cur, dst, sizeof cur) || !tt_mem_writable(dst, sizeof *dst)) return E_POINTER;
    if (cur.vt != 0 /* VT_EMPTY */) return (HRESULT)0xC00D36EAu /* MF_E_PROPERTY_NOT_EMPTY */;
    static const char16_t *const builtins[] = {
        u"file:", u"http:", u"https:", u"mms:", u"rtmp:", u"rtsp:",
    };
    std::vector<std::u16string> list;
    if (!tt::try_vec_grow(list, sizeof(builtins) / sizeof(builtins[0]))) return E_OUTOFMEMORY;
    for (const char16_t *s : builtins) {
        std::u16string str;
        size_t n = std::char_traits<char16_t>::length(s);
        if (!tt::try_str_reserve(str, n)) return E_OUTOFMEMORY;
        str.assign(s, n);
        list.push_back(std::move(str));
    }
    tt_mf_copy_local_handlers(true, mf_collect_local_cb, &list);
    mf_collect_registry_keys("Software\\Microsoft\\Windows Media Foundation\\SchemeHandlers", false, list);
    std::sort(list.begin(), list.end());
    return mf_build_string_vector_pv(list, dst);
}

static WINAPI HRESULT tt_MFTranscodeGetAudioOutputAvailableTypes(const GUID *subtype, DWORD flags, IMFAttributes_ *config, IMFCollection_ **out)
{
    (void)config;
    if (!tt::com_clear(out)) return E_POINTER;
    GUID sub;
    if (!subtype || !tt_probe_read_guid(subtype, &sub)) return E_INVALIDARG;
    if (flags & ~0x3FFu) { tt_set_last_error(0); return (HRESULT)0x800703ECu /* HRESULT_FROM_WIN32(ERROR_INVALID_FLAGS) */; }

    /* Query registered MFT_CATEGORY_AUDIO_ENCODER transforms first (matches Windows & Wine). */
    struct MFT_REG_TYPE_ { GUID major, sub; };
    typedef HRESULT (WINAPI *enum_t)(GUID, UINT32, const MFT_REG_TYPE_ *, const MFT_REG_TYPE_ *, IMFActivate_ ***, UINT32 *);
    static void *mft_enum_s;
    const enum_t mft_enum_ex = (enum_t)tt_cached_builtin(&mft_enum_s, "mfplat", "MFTEnumEx");
    if (mft_enum_ex) {
        MFT_REG_TYPE_ out_info = { MFMediaType_Audio, sub };
        IMFActivate_ **acts = nullptr; UINT32 count = 0;
        HRESULT hr = mft_enum_ex(MFT_CATEGORY_AUDIO_ENCODER, flags, nullptr, &out_info, &acts, &count);
        if (hr >= 0 && count > 0) {
            tt::CallRefs refs;
            refs.hold(acts, [](void *p) { tt_CoTaskMemFree(p); });
            for (UINT32 i = 0; i < count; i++)
                if (acts[i]) refs.hold(acts[i], [](void *p) { tt::com_release_safe(static_cast<IMFActivate_ *>(p)); });
            IMFCollection_ *col = nullptr;
            hr = tt_mf_create_collection(&col);
            if (hr >= 0 && col) refs.hold(col);
            IMFTransform_ *enc = nullptr;
            if (hr >= 0 && probe_activate(acts[0])) hr = mfs_activate(acts[0], IID_IMFTransform, (void **)&enc);
            else if (hr >= 0) hr = E_FAIL;
            if (hr >= 0 && enc) {
                refs.hold(enc, [](void *p) { tt::com_release_safe(static_cast<IMFTransform_ *>(p)); });
                if (tt_probe_com_iface(enc, 26, true)) {
                    for (DWORD idx = 0; idx < 1024; idx++) {
                        IMFMediaType_ *mt = nullptr;
                        HRESULT ghr;
                        { tt::AppCall app; ghr = enc->GetOutputAvailableType(0, idx, &mt); }
                        if (ghr != S_OK || !mt) break;
                        refs.hold(mt, [](void *p) { tt::com_release_safe(static_cast<IMFMediaType_ *>(p)); });
                        hr = col->AddElement(mt);
                        refs.undo(mt);
                        if (hr < 0) break;
                    }
                    tt_MFShutdownObject(enc);
                } else hr = E_FAIL;
                refs.undo(enc);
            } else if (hr >= 0) hr = E_FAIL;
            if (hr >= 0) {
                if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), col)) return E_POINTER;
                refs.give(col);
                return S_OK;
            }
            return hr;
        }
        if (acts) tt_CoTaskMemFree(acts);
    }

    /* Only fall back to built-in synchronous software types when caller allows MFT_ENUM_FLAG_SYNCMFT. */
    if ((flags & 0x3F) && !(flags & 1 /* MFT_ENUM_FLAG_SYNCMFT */)) {
        tt_set_last_error(0);
        return (HRESULT)0xC00D5212u /* MF_E_TOPO_CODEC_NOT_FOUND */;
    }

    /* Fall back to Titania's built-in transcode audio output types (FFmpeg sink writer codecs). */
    GUID wma9 = MFAudioFormat_PCM; wma9.d1 = 0x162;
    GUID wma_lossless = MFAudioFormat_PCM; wma_lossless.d1 = 0x163;
    bool is_aac = guid_eq(sub, MFAudioFormat_AAC);
    bool is_mp3 = guid_eq(sub, MFAudioFormat_MP3);
    bool is_pcm = guid_eq(sub, MFAudioFormat_PCM);
    bool is_flt = guid_eq(sub, MFAudioFormat_Float);
    bool is_wma = guid_eq(sub, MFAudioFormat_WMAudioV8) || guid_eq(sub, wma9) || guid_eq(sub, wma_lossless);
    bool is_flac = guid_eq(sub, MFAudioFormat_FLAC);
    bool is_opus = guid_eq(sub, MFAudioFormat_Opus);
    if (!is_aac && !is_mp3 && !is_pcm && !is_flt && !is_wma && !is_flac && !is_opus) {
        tt_set_last_error(0);
        return (HRESULT)0xC00D5212u /* MF_E_TOPO_CODEC_NOT_FOUND */;
    }

    IMFCollection_ *col = nullptr;
    HRESULT hr = tt_mf_create_collection(&col);
    if (hr < 0) return hr;
    static const UINT rates[2] = { 44100, 48000 };
    static const UINT chs[2] = { 1, 2 };
    if (is_aac) {
        static const UINT bytes[4] = { 12000, 16000, 20000, 24000 };
        for (UINT r : rates) for (UINT c : chs) for (UINT b : bytes)
            if ((hr = add_audio_type(col, sub, c, r, 16, b, 1, true)) < 0) goto fail;
    } else if (is_mp3) {
        static const UINT bytes[4] = { 16000, 24000, 32000, 40000 };
        for (UINT r : rates) for (UINT c : chs) for (UINT b : bytes)
            if ((hr = add_audio_type(col, sub, c, r, 0, b, 1, false)) < 0) goto fail;
    } else if (is_pcm) {
        for (UINT r : rates) for (UINT c : chs) {
            UINT ba = c * 2;
            if ((hr = add_audio_type(col, sub, c, r, 16, r * ba, ba, false)) < 0) goto fail;
        }
    } else if (is_flt) {
        for (UINT r : rates) for (UINT c : chs) {
            UINT ba = c * 4;
            if ((hr = add_audio_type(col, sub, c, r, 32, r * ba, ba, false)) < 0) goto fail;
        }
    } else if (is_wma) {
        static const UINT bytes[2] = { 16000, 24000 };
        for (UINT r : rates) for (UINT c : chs) for (UINT b : bytes)
            if ((hr = add_audio_type(col, sub, c, r, 16, b, 1, false)) < 0) goto fail;
    } else if (is_flac) {
        for (UINT r : rates) for (UINT c : chs)
            if ((hr = add_audio_type(col, sub, c, r, 16, 0, c * 2, false)) < 0) goto fail;
    } else {   /* Opus */
        for (UINT c : chs)
            if ((hr = add_audio_type(col, sub, c, 48000, 16, 16000, 1, false)) < 0) goto fail;
    }
    return tt::com_publish_owned(out, col);
fail:
    col->Release();
    return hr;
}

/* ================================================================== sequencer source & named property store */

namespace {
enum : DWORD { SEQUENCER_TOPOLOGY_FLAG_LAST = 0x1, MESequencerSourceTopologyUpdated_ = 222 };

class SequencerSource;
class SequencerTopoProvider final : public tt_mf_ifaces::IMFMediaSourceTopologyProvider_ {
    SequencerSource *owner_;
public:
    explicit SequencerTopoProvider(SequencerSource *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetMediaSourceTopology(IMFPresentationDescriptor_ *pd, IMFTopology_ **topology) override;
};

class SequencerSourceIface final : public IMFSequencerSource_ {
    SequencerSource *owner_;
public:
    explicit SequencerSourceIface(SequencerSource *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI AppendTopology(IMFTopology_ *pTopology, DWORD dwFlags, DWORD *pdwId) override;
    HRESULT WINAPI DeleteTopology(DWORD dwId) override;
    HRESULT WINAPI GetPresentationContext(IMFPresentationDescriptor_ *pPD, DWORD *pId, IMFTopology_ **ppTopology) override;
    HRESULT WINAPI UpdateTopology(DWORD dwId, IMFTopology_ *pTopology) override;
    HRESULT WINAPI UpdateTopologyFlags(DWORD dwId, DWORD dwFlags) override;
};

IMFPresentationDescriptor_ *extract_topology_pd(IMFTopology_ *topo)
{
    if (!topo || !tt_probe_com_iface(topo, 38, true)) return nullptr;
    WORD count = 0;
    HRESULT chr;
    { tt::AppCall app; chr = topo->GetNodeCount(&count); }
    if (chr < 0) return nullptr;
    tt::CallRefs refs;
    for (WORD i = 0; i < count; i++) {
        IMFTopologyNode_ *node = nullptr;
        HRESULT nhr;
        { tt::AppCall app; nhr = topo->GetNode(i, &node); }
        if (nhr < 0 || !node) continue;
        refs.hold(node, [](void *p) { tt::com_release_safe(static_cast<IMFTopologyNode_ *>(p)); });
        if (tt_probe_com_iface(node, 36, true)) {
            DWORD nt = 0;
            { tt::AppCall app; node->GetNodeType(&nt); }
            if (nt == MF_TOPOLOGY_SOURCESTREAM_NODE) {
                IMFPresentationDescriptor_ *src_pd = nullptr;
                HRESULT uhr;
                uhr = mfs_get_unknown(node, MF_TOPONODE_PRESENTATION_DESCRIPTOR, IID_IMFPresentationDescriptor, (void **)&src_pd);
                if (uhr >= 0 && src_pd) {
                    refs.hold(src_pd, [](void *p) { tt::com_release_safe(static_cast<IMFPresentationDescriptor_ *>(p)); });
                    IMFPresentationDescriptor_ *cloned = nullptr;
                    HRESULT hr = E_INVALIDARG;
                    if (tt_probe_com_iface(src_pd, 38, true)) { tt::AppCall app; hr = src_pd->Clone(&cloned); }
                    if (hr >= 0 && cloned) refs.hold(cloned, [](void *p) { tt::com_release_safe(static_cast<IMFPresentationDescriptor_ *>(p)); });
                    refs.undo(src_pd);
                    refs.undo(node);
                    if (hr >= 0 && cloned && tt_probe_com_iface(cloned, 38, true)) { refs.give(cloned); return cloned; }
                    return nullptr;
                }
            }
        }
        refs.undo(node);
    }
    return nullptr;
}

bool topology_has_pd(IMFTopology_ *topo, IMFPresentationDescriptor_ *target)
{
    if (!topo || !target || !tt_probe_com_iface(topo, 38, true)) return false;
    WORD count = 0;
    HRESULT chr;
    { tt::AppCall app; chr = topo->GetNodeCount(&count); }
    if (chr < 0) return false;
    tt::CallRefs refs;
    for (WORD i = 0; i < count; i++) {
        IMFTopologyNode_ *node = nullptr;
        HRESULT nhr;
        { tt::AppCall app; nhr = topo->GetNode(i, &node); }
        if (nhr < 0 || !node) continue;
        refs.hold(node, [](void *p) { tt::com_release_safe(static_cast<IMFTopologyNode_ *>(p)); });
        IMFPresentationDescriptor_ *src_pd = nullptr;
        bool match = false;
        if (tt_probe_com_iface(node, 18, true)) {
            HRESULT uhr;
            uhr = mfs_get_unknown(node, MF_TOPONODE_PRESENTATION_DESCRIPTOR, IID_IMFPresentationDescriptor, (void **)&src_pd);
            if (uhr >= 0 && src_pd) {
                match = (src_pd == target);
                tt::com_release_safe(src_pd);
            }
        }
        refs.undo(node);
        if (match) return true;
    }
    return false;
}

class EmptyPresentationDescriptor final : public Attributes<EmptyPresentationDescriptor, IMFPresentationDescriptor_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IMFAttributes, &IID_IMFPresentationDescriptor });
    }
    HRESULT WINAPI TT_NOSP GetStreamDescriptorCount(DWORD *n) override
    {
        return tt::com_poke_u32_ms(n, 0u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetStreamDescriptorByIndex(DWORD, BOOL *sel, IMFStreamDescriptor_ **out) override
    {
        if (!sel || !out || !tt_mem_writable(sel, sizeof(*sel)) || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(sel), 0u) || !zero_out(out)) return E_POINTER;
        return E_INVALIDARG;
    }
    HRESULT WINAPI SelectStream(DWORD) override { return E_INVALIDARG; }
    HRESULT WINAPI DeselectStream(DWORD) override { return E_INVALIDARG; }
    HRESULT WINAPI Clone(IMFPresentationDescriptor_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        EmptyPresentationDescriptor *c = new (std::nothrow) EmptyPresentationDescriptor;
        if (!c) return E_OUTOFMEMORY;
        CopyAllItems(c);
        return tt::com_publish_owned(out, static_cast<IMFPresentationDescriptor_ *>(c), c);
    }
};

class SequencerSource final : public EventGen<SequencerSource, IMFMediaSource_> {
public:
    struct Segment {
        DWORD id;
        tt::ComBox<IMFTopology_> topo;
        DWORD flags;
        tt::ComBox<IMFPresentationDescriptor_> pd;
    };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    SequencerSourceIface seq_iface_{ this };
    SequencerTopoProvider topo_provider_{ this };
    tt::ComBox<IMFMediaEventQueue_> qref_;
    std::vector<Segment> segments_;
    DWORD next_id_ = 1;
    bool shutdown_ = false;
    bool started_ = false;
    bool paused_ = false;

    SequencerSource() { tt::ComBox<IMFMediaEventQueue_>::retain(queue_, qref_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SequencerSource *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->segments_.empty() || self->qref_ || self->queue_) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->segments_.empty()) {
                auto *tn = self->segments_.back().topo.detach();
                auto *pn = self->segments_.back().pd.detach();
                self->segments_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::UnwindUndo pn_u(pn, [](void *x) {
                    if (x && !tt_unwind_ending) static_cast<tt::ComBoxNode<IMFPresentationDescriptor_> *>(x)->release();
                });
                if (tn) tn->release();
                pn_u.end();
                if (pn) pn->release();
            }
            if (auto *qn = self->qref_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                qn->release();
            }
            self->drain_queue();
            retry.end();
        }
        delete self;
    }
    ~SequencerSource()
    {
        pthread_mutex_destroy(&lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (guid_eq(*piid, IID_IMFSequencerSource))
            return tt::com_publish(out, static_cast<IMFSequencerSource_ *>(&seq_iface_), this);
        if (guid_eq(*piid, tt_mf_ifaces::IID_IMFMediaSourceTopologyProvider))
            return tt::com_publish(out, static_cast<tt_mf_ifaces::IMFMediaSourceTopologyProvider_ *>(&topo_provider_), this);
        return qi(*piid, out, { &IID_IMFMediaEventGenerator, &IID_IMFMediaSource });
    }

    /* ---- IMFMediaSource ---- */
    [[gnu::noinline]] HRESULT WINAPI GetCharacteristics(DWORD *caps) override
    {
        if (!caps || !tt_mem_writable(caps, sizeof(*caps))) return E_POINTER;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
        }
        DWORD v = 0x2 /* MFMEDIASOURCE_CAN_SEEK */ | 0x4 /* MFMEDIASOURCE_CAN_PAUSE */ |
                  0x10 /* MFMEDIASOURCE_HAS_MULTIPLE_PRESENTATIONS */ | 0x20 /* CAN_SKIPFORWARD */ | 0x40 /* CAN_SKIPBACKWARD */;
        return tt::com_poke_u32_ms(caps, v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI CreatePresentationDescriptor(IMFPresentationDescriptor_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        tt::CallRefs refs;
        DWORD seg_id = 0;
        tt::ComBox<IMFPresentationDescriptor_> src_pd;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (segments_.empty()) return MF_E_NOT_INITIALIZED;
            seg_id = segments_[0].id;
            src_pd = segments_[0].pd;
        }
        IMFPresentationDescriptor_ *sp = hold_comref(refs, std::move(src_pd));
        HRESULT hr = S_OK;
        IMFPresentationDescriptor_ *res = nullptr;
        if (sp) {
            { tt::AppCall app; hr = sp->Clone(&res); }
        } else {
            EmptyPresentationDescriptor *epd = new (std::nothrow) EmptyPresentationDescriptor;
            if (!epd) return E_OUTOFMEMORY;
            res = epd;
        }
        if (hr >= 0 && res) {
            refs.hold(res, [](void *p) { tt::com_release_safe(static_cast<IMFPresentationDescriptor_ *>(p)); });
            if (tt_probe_com_iface(res, 22, true)) mfs_set_u32(res, MF_PD_PLAYBACK_ELEMENT_ID, seg_id);
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), res)) return E_POINTER;
            refs.give(res);
        }
        return hr;
    }
    HRESULT WINAPI Start(IMFPresentationDescriptor_ *pd, const GUID *format, const PROPVARIANT *pos) override
    {
        tt::CallRefs self_pin;
        AddRef();
        self_pin.hold(this);
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
        }
        if (!pd || !pos) return E_INVALIDARG;
        GUID fmt_g = {};
        if (format && !tt_probe_read_guid(format, &fmt_g)) return E_POINTER;
        PROPVARIANT pos_c = {};
        if (!tt_peek_copy(&pos_c, pos, sizeof pos_c)) return E_POINTER;
        if (!tt_probe_com_iface(pd, 3, true)) return E_INVALIDARG;
        bool is_seg_offset = format && guid_eq(fmt_g, MF_TIME_FORMAT_SEGMENT_OFFSET);
        bool is_null_fmt = !format || guid_eq(fmt_g, GUID_NULL_);
        if (!is_seg_offset && !is_null_fmt) return MF_E_UNSUPPORTED_TIME_FORMAT;

        PROPVARIANT ev_pv = {};
        DWORD seg_id = 0;
        if (is_seg_offset) {
            if (pos_c.vt != VT_UNKNOWN || !pos_c.punkVal || !tt_probe_com_iface(pos_c.punkVal, 3, true)) return E_INVALIDARG;
            IMFAttributes_ *attrs = nullptr;
            HRESULT qhr = mfs_qi((tt::IUnknown *)pos_c.punkVal, IID_IMFAttributes, (void **)&attrs);
            if (qhr < 0 || !attrs) return E_INVALIDARG;
            tt::CallRefs refs;
            refs.hold(attrs, [](void *p) { tt::com_release_safe(static_cast<IMFAttributes_ *>(p)); });
            if (!tt_probe_com_iface(attrs, 9, true)) return E_INVALIDARG;
            UINT32 id32 = 0;
            ULONGLONG off64 = 0;
            HRESULT ahr;
            ahr = mfs_get_u32(attrs, MF_TOPONODE_SEQUENCE_ELEMENTID, &id32);
            mfs_get_u64(attrs, MF_EVENT_PRESENTATION_TIME_OFFSET, &off64);
            refs.undo(attrs);
            if (ahr < 0) return E_INVALIDARG;
            seg_id = id32;
            ev_pv.vt = VT_I8;
            ev_pv.hVal = (LONGLONG)off64;
        } else {
            if (pos_c.vt != VT_EMPTY && pos_c.vt != VT_I8) return E_INVALIDARG;
            ev_pv.vt = VT_I8;
            ev_pv.hVal = (pos_c.vt == VT_I8) ? pos_c.hVal : 0;
        }

        tt::ComBox<IMFMediaEventQueue_> q;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (is_seg_offset) {
                bool found = false;
                for (const auto &seg : segments_) if (seg.id == seg_id) { found = true; break; }
                if (!found) return MF_E_SEQUENCER_UNKNOWN_SEGMENT_ID;
            } else if (segments_.empty()) {
                return MF_E_NOT_INITIALIZED;
            }
            started_ = true;
            paused_ = false;
            q = qref_;
        }
        if (q) {
            static const GUID null = {};
            q.get()->QueueEventParamVar(MESourceStarted, null, S_OK, &ev_pv);
        }
        return S_OK;
    }
    HRESULT WINAPI Stop() override
    {
        tt::ComBox<IMFMediaEventQueue_> q;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            started_ = false;
            paused_ = false;
            q = qref_;
        }
        if (q) {
            static const GUID null = {};
            q.get()->QueueEventParamVar(MESourceStopped, null, S_OK, nullptr);
        }
        return S_OK;
    }
    HRESULT WINAPI Pause() override
    {
        tt::ComBox<IMFMediaEventQueue_> q;
        {
            tt::ScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (!started_) return MF_E_INVALID_STATE_TRANSITION;
            paused_ = true;
            q = qref_;
        }
        if (q) {
            static const GUID null = {};
            q.get()->QueueEventParamVar(MESourcePaused, null, S_OK, nullptr);
        }
        return S_OK;
    }
    HRESULT WINAPI Shutdown() override
    {
        std::vector<Segment> to_release;
        tt::ComBox<IMFMediaEventQueue_> q;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            shutdown_ = true;
            started_ = false;
            paused_ = false;
            to_release.swap(segments_);
            q = qref_;
        }
        if (q) q.get()->Shutdown();
        return S_OK;
    }

    /* ---- IMFSequencerSource backing methods ---- */
    HRESULT append_topology(IMFTopology_ *topo, DWORD flags, DWORD *out_id)
    {
        if (!topo || !out_id || !tt_mem_writable(out_id, sizeof(*out_id))) return E_POINTER;
        if (flags & ~SEQUENCER_TOPOLOGY_FLAG_LAST) return E_INVALIDARG;
        if (!tt_probe_com_iface(topo, 38, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::ComBox<IMFTopology_> topo_ref;
        if (!tt::ComBox<IMFTopology_>::retain(topo, topo_ref)) return E_OUTOFMEMORY;
        tt::ComBoxNode<IMFTopology_> *tbox = topo_ref.detach();
        if (tbox) refs.hold(tbox, [](void *p) { static_cast<tt::ComBoxNode<IMFTopology_> *>(p)->release(); });
        IMFPresentationDescriptor_ *raw_pd = extract_topology_pd(topo);
        tt::ComBox<IMFPresentationDescriptor_> pd_ref;
        if (raw_pd && !tt::ComBox<IMFPresentationDescriptor_>::adopt(raw_pd, pd_ref)) return E_OUTOFMEMORY;
        DWORD id = 0;
        HRESULT hr = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) hr = MF_E_SHUTDOWN;
            else {
                for (const auto &s : segments_) {
                    if (s.flags & SEQUENCER_TOPOLOGY_FLAG_LAST) { hr = MF_E_INVALIDREQUEST; break; }
                }
            }
            if (hr >= 0) {
                if (!tt::try_vec_grow(segments_, segments_.size() + 1u)) {
                    hr = E_OUTOFMEMORY;
                } else {
                    id = next_id_++;
                    if (tbox) refs.give(tbox);
                    segments_.push_back({ id, tt::ComBox<IMFTopology_>(tbox), flags, std::move(pd_ref) });
                }
            }
        }
        if (hr < 0) return hr;
        if (!tt::com_poke_u32_ms(out_id, id)) {
            delete_topology(id);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT delete_topology(DWORD id)
    {
        tt::ComBox<IMFTopology_> old_topo;
        tt::ComBox<IMFPresentationDescriptor_> old_pd;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            size_t pos = segments_.size();
            for (size_t i = 0; i < segments_.size(); i++) {
                if (segments_[i].id == id) { pos = i; break; }
            }
            if (pos == segments_.size()) return MF_E_SEQUENCER_UNKNOWN_SEGMENT_ID;
            old_topo.swap(segments_[pos].topo);
            old_pd.swap(segments_[pos].pd);
            segments_.erase(segments_.begin() + (long)pos);
        }
        return S_OK;
    }
    HRESULT get_presentation_context(IMFPresentationDescriptor_ *pd, DWORD *out_id, IMFTopology_ **out_topo)
    {
        if (out_id && !tt_mem_writable(out_id, sizeof(*out_id))) return E_POINTER;
        if (out_topo && !tt_mem_writable(out_topo, sizeof(*out_topo))) return E_POINTER;
        if (out_topo && !tt::com_clear(out_topo)) return E_POINTER;
        if (!pd) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
        }
        if (!tt_probe_com_iface(pd, 8, true)) return E_INVALIDARG;
        UINT32 eid = 0;
        HRESULT ehr;
        ehr = mfs_get_u32(pd, MF_PD_PLAYBACK_ELEMENT_ID, &eid);
        bool has_eid = (ehr >= 0);

        DWORD found_id = 0;
        tt::ComBox<IMFTopology_> found_topo;
        auto *snap = new (std::nothrow) std::vector<std::pair<DWORD, IMFTopology_ *>>();
        if (snap) refs.hold(snap, [](void *p) { delete static_cast<std::vector<std::pair<DWORD, IMFTopology_ *>> *>(p); });
        std::vector<std::pair<DWORD, tt::ComBox<IMFTopology_>>> raw_snap;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) return MF_E_SHUTDOWN;
            if (has_eid) {
                for (const auto &seg : segments_) {
                    if (seg.id == eid) {
                        found_id = seg.id;
                        found_topo = seg.topo;
                        break;
                    }
                }
            }
            if (!found_topo) {
                for (const auto &seg : segments_) {
                    if (seg.pd.get() == pd) {
                        found_id = seg.id;
                        found_topo = seg.topo;
                        break;
                    }
                }
            }
            if (!found_topo && snap && tt::try_vec_grow(raw_snap, segments_.size())) {
                for (const auto &seg : segments_) {
                    if (seg.topo) raw_snap.push_back({ seg.id, seg.topo });
                }
            }
        }
        IMFTopology_ *found_p = hold_comref(refs, std::move(found_topo));
        if (snap && tt::try_vec_grow(*snap, raw_snap.size())) {
            for (auto &item : raw_snap) {
                IMFTopology_ *tp = hold_comref(refs, std::move(item.second));
                if (tp) snap->push_back({ item.first, tp });
            }
        }
        std::vector<std::pair<DWORD, tt::ComBox<IMFTopology_>>>().swap(raw_snap);
        if (!found_p && snap) {
            for (const auto &item : *snap) {
                if (topology_has_pd(item.second, pd)) {
                    found_id = item.first;
                    found_p = item.second;
                    break;
                }
            }
        }
        if (!found_p) return MF_E_NOT_FOUND;
        if (out_topo) {
            if (!tt::com_addref_safe(found_p)) return E_FAIL;
            if (tt::com_publish_guest_owned(out_topo, found_p) < 0) return E_POINTER;
        }
        if (out_id && !tt::com_poke_u32_ms(out_id, found_id)) {
            if (out_topo) { tt::com_clear(out_topo); tt::com_release_safe(found_p); }
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT update_topology(DWORD id, IMFTopology_ *topo)
    {
        if (!topo) return E_POINTER;
        if (!tt_probe_com_iface(topo, 38, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::ComBox<IMFTopology_> topo_ref;
        if (!tt::ComBox<IMFTopology_>::retain(topo, topo_ref)) return E_OUTOFMEMORY;
        tt::ComBoxNode<IMFTopology_> *tbox = topo_ref.detach();
        if (tbox) refs.hold(tbox, [](void *p) { static_cast<tt::ComBoxNode<IMFTopology_> *>(p)->release(); });
        IMFPresentationDescriptor_ *raw_pd = extract_topology_pd(topo);
        tt::ComBox<IMFPresentationDescriptor_> new_pd;
        if (raw_pd && !tt::ComBox<IMFPresentationDescriptor_>::adopt(raw_pd, new_pd)) return E_OUTOFMEMORY;
        tt::ComBox<IMFTopology_> old_topo;
        tt::ComBox<IMFPresentationDescriptor_> old_pd;
        tt::ComBox<IMFMediaEventQueue_> q;
        HRESULT hr = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            if (shutdown_) hr = MF_E_SHUTDOWN;
            else {
                Segment *seg = nullptr;
                for (auto &s : segments_) if (s.id == id) { seg = &s; break; }
                if (!seg) hr = MF_E_SEQUENCER_UNKNOWN_SEGMENT_ID;
                else {
                    old_topo.swap(seg->topo);
                    old_pd.swap(seg->pd);
                    if (tbox) refs.give(tbox);
                    seg->topo = tt::ComBox<IMFTopology_>(tbox);
                    seg->pd.swap(new_pd);
                    q = qref_;
                }
            }
        }
        hold_comref(refs, std::move(old_topo));
        hold_comref(refs, std::move(old_pd));
        if (hr < 0) return hr;
        if (q) {
            static const GUID null = {};
            PROPVARIANT pv = {};
            pv.vt = VT_UI4;
            pv.ulVal = id;
            q.get()->QueueEventParamVar(MESequencerSourceTopologyUpdated_, null, S_OK, &pv);
        }
        return S_OK;
    }
    HRESULT update_topology_flags(DWORD id, DWORD flags)
    {
        if (flags & ~SEQUENCER_TOPOLOGY_FLAG_LAST) return E_INVALIDARG;
        tt::ScopedLock l(lock_);
        if (shutdown_) return MF_E_SHUTDOWN;
        for (auto &s : segments_) {
            if (s.id == id) { s.flags = flags; return S_OK; }
        }
        return MF_E_SEQUENCER_UNKNOWN_SEGMENT_ID;
    }
};

HRESULT WINAPI SequencerSourceIface::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI SequencerSourceIface::AddRef() { return owner_->AddRef(); }
ULONG WINAPI SequencerSourceIface::Release() { return owner_->Release(); }
HRESULT WINAPI SequencerSourceIface::AppendTopology(IMFTopology_ *pTopology, DWORD dwFlags, DWORD *pdwId)
{
    return owner_->append_topology(pTopology, dwFlags, pdwId);
}
HRESULT WINAPI SequencerSourceIface::DeleteTopology(DWORD dwId) { return owner_->delete_topology(dwId); }
HRESULT WINAPI SequencerSourceIface::GetPresentationContext(IMFPresentationDescriptor_ *pPD, DWORD *pId, IMFTopology_ **ppTopology)
{
    return owner_->get_presentation_context(pPD, pId, ppTopology);
}
HRESULT WINAPI SequencerSourceIface::UpdateTopology(DWORD dwId, IMFTopology_ *pTopology) { return owner_->update_topology(dwId, pTopology); }
HRESULT WINAPI SequencerSourceIface::UpdateTopologyFlags(DWORD dwId, DWORD dwFlags) { return owner_->update_topology_flags(dwId, dwFlags); }

HRESULT WINAPI SequencerTopoProvider::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI SequencerTopoProvider::AddRef() { return owner_->AddRef(); }
ULONG WINAPI SequencerTopoProvider::Release() { return owner_->Release(); }
HRESULT WINAPI SequencerTopoProvider::GetMediaSourceTopology(IMFPresentationDescriptor_ *pd, IMFTopology_ **topology)
{
    if (!topology) return E_POINTER;
    if (!tt::com_clear(topology)) return E_POINTER;
    if (!pd || !tt_probe_com_iface(pd, 35, true)) return E_POINTER;
    return owner_->get_presentation_context(pd, nullptr, topology);
}

class NamedPropertyStore final : public tt::Com<NamedPropertyStore, INamedPropertyStore_mf> {
    struct PropBox {
        LONG refs = 1;
        PROPVARIANT val = {};
        void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
        void unpin()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                PROPVARIANT v = val;
                delete this;
                if (!tt_unwind_ending) prop_clear(&v);
            }
        }
    };
    struct Entry {
        std::u16string name;
        PropBox *val;
    };
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<Entry> entries_;

    Entry *find_locked(const std::u16string &key)
    {
        for (auto &e : entries_) if (mf_u16_ieq(e.name, key)) return &e;
        return nullptr;
    }
    static bool copy_name(const WCHAR *pszName, std::u16string *out)
    {
        if (!tt_peek_guest_wstr(pszName, *out)) return false;
        size_t nul = out->find(u'\0');
        if (nul != std::u16string::npos) out->resize(nul);
        return true;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<NamedPropertyStore *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->entries_.empty()) {
                PropBox *b = self->entries_.back().val;
                self->entries_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (b) b->unpin();
            }
            retry.end();
        }
        delete self;
    }
public:
    ~NamedPropertyStore()
    {
        pthread_mutex_destroy(&lock_);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_INamedPropertyStore_mf });
    }
    HRESULT WINAPI GetNamedValue(const WCHAR *pszName, PROPVARIANT *ppropvar) override
    {
        if (!ppropvar || !tt_mem_writable(ppropvar, sizeof *ppropvar) || !tt_poke_zero(ppropvar, sizeof *ppropvar)) return E_POINTER;
        if (!pszName) return E_INVALIDARG;
        std::u16string key;
        if (!copy_name(pszName, &key)) return E_POINTER;
        PropBox *box = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            Entry *e = find_locked(key);
            if (!e) return S_OK;   /* missing property returns S_OK + VT_EMPTY */
            box = e->val;
            if (box) box->pin();
        }
        if (!box) return S_OK;
        PROPVARIANT tmp = {};
        HRESULT hr = prop_copy(&tmp, &box->val);
        box->unpin();
        if (hr < 0) return hr;
        if (!tt_poke_copy(ppropvar, &tmp, sizeof tmp)) {
            prop_clear(&tmp);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI SetNamedValue(const WCHAR *pszName, const PROPVARIANT *propvar) override
    {
        PROPVARIANT src = {};
        if (!propvar || !tt_mem_readable(propvar, sizeof *propvar) || !tt_peek_copy(&src, propvar, sizeof src)) return E_POINTER;
        if (!pszName) return E_INVALIDARG;
        std::u16string key;
        if (!copy_name(pszName, &key)) return E_POINTER;
        PropBox *nb = nullptr;
        if (src.vt != VT_EMPTY) {
            nb = new (std::nothrow) PropBox();
            if (!nb) return E_OUTOFMEMORY;
            HRESULT hr = prop_copy(&nb->val, &src);
            if (hr < 0) { delete nb; return hr; }
        }
        PropBox *old = nullptr;
        bool oom = false;
        {
            tt::SysvScopedLock l(lock_);
            Entry *e = find_locked(key);
            if (src.vt == VT_EMPTY) {
                if (e) {
                    old = e->val;
                    entries_.erase(entries_.begin() + (e - entries_.data()));
                }
            } else if (e) {
                old = e->val;
                e->val = nb;
            } else if (!tt::try_vec_grow(entries_, entries_.size() + 1u)) {
                oom = true;
            } else {
                entries_.push_back({ std::move(key), nb });
            }
        }
        if (oom) { if (nb) nb->unpin(); return E_OUTOFMEMORY; }
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT WINAPI GetNameCount(DWORD *pdwCount) override
    {
        if (!pdwCount || !tt_mem_writable(pdwCount, sizeof(*pdwCount))) return E_POINTER;
        DWORD count = 0;
        {
            tt::ScopedLock l(lock_);
            count = (DWORD)entries_.size();
        }
        return tt::com_poke_u32_ms(pdwCount, count) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetNameAt(DWORD iProp, WCHAR **pbstrName) override
    {
        if (!tt::com_clear(pbstrName)) return E_POINTER;
        std::u16string name;
        {
            tt::SysvScopedLock l(lock_);
            if (iProp >= entries_.size()) return E_INVALIDARG;
            if (!tt::try_str_reserve(name, entries_[iProp].name.size())) return E_OUTOFMEMORY;
            name = entries_[iProp].name;
        }
        WCHAR *b = tt_alloc_bstr(name);
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pbstrName), b)) {
            tt_SysFreeString(b);
            return E_POINTER;
        }
        return S_OK;
    }
};
}   /* namespace */

static WINAPI HRESULT tt_MFCreateSequencerSource(tt::IUnknown *pReserved, IMFSequencerSource_ **ppSequencerSource)
{
    if (!ppSequencerSource) return E_POINTER;
    if (!tt_mf_started()) return MF_E_SHUTDOWN;
    if (!tt::com_clear(ppSequencerSource)) return E_POINTER;
    if (pReserved) return E_INVALIDARG;
    SequencerSource *s = new (std::nothrow) SequencerSource;
    if (!s) return E_OUTOFMEMORY;
    HRESULT hr = s->QueryInterface(IID_IMFSequencerSource, (void **)ppSequencerSource);
    s->Release();
    return hr;
}

static WINAPI HRESULT tt_CreateNamedPropertyStore(INamedPropertyStore_mf **ppStore)
{
    if (!tt::com_clear(ppStore)) return E_POINTER;
    NamedPropertyStore *st = new (std::nothrow) NamedPropertyStore;
    return tt::com_publish_owned(ppStore, static_cast<INamedPropertyStore_mf *>(st), st);
}

TT_EXPORTS("mf", mf_session,
    TT_X(MFCreateTopology), TT_X(MFCreateTopologyNode), TT_X(MFCreateTopoLoader), TT_X(MFGetTopoNodeCurrentType),
    TT_X(MFCreatePresentationClock), TT_X(MFCreateMediaSession), TT_X(MFGetService), TT_X(MFShutdownObject),
    TT_X(MFRequireProtectedEnvironment), TT_X(MFEnumDeviceSources), TT_X(MFCreateDeviceSource),
    TT_X(MFCreateSimpleTypeHandler), TT_X(MFCreateSampleCopierMFT), TT_X(MFCreateStandardQualityManager),
    TT_X(MFCreateSequencerSegmentOffset), TT_X(MFGetSupportedMimeTypes), TT_X(MFGetSupportedSchemes),
    TT_X(MFTranscodeGetAudioOutputAvailableTypes), TT_X(MFCreateSequencerSource), TT_X(CreateNamedPropertyStore))
TT_EXPORTS("mfplat", mfplat_clock, TT_X(MFCreateSystemTimeSource), TT_X(MFGetSystemTime))
