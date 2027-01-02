/*
 * rpcrt4's call interpreters for /Oicf format strings: NdrClientCall2/3 (client stubs and stubless object
 * proxies, the ObjectStublessClient thunks), NdrStubCall2/3 and NdrServerCall2 (server stubs and interpreted
 * object stubs). A call is: parse the procedure header, size the [in] parameters (a dry run of marshalling),
 * get a buffer, marshal, send and receive through the binding (src/rpc_rt.cpp) or the object's channel
 * (IRpcChannelBuffer; out of process that is src/orpc.cpp), unmarshal the [out] parameters. The server half
 * unmarshals into a fresh frame, calls the routine (tt_orpc_invoke), marshals the reply and frees everything.
 *
 * Builtins cannot catch SEH exceptions: the cores return a status and only the exported entry points raise it,
 * after every allocation of theirs is gone. An exception a server routine raises is not turned into a fault
 * (it reaches the program's own handlers, as an unhandled one would).
 */
#include "ndr_engine.h"
#include "util/code_ptr.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <new>

extern "C" uintptr_t WINAPI tt_orpc_invoke(void *fn, const void *slots, size_t n);   /* src/orpc.cpp */
IRpcChannelBuffer_ *tt_ndr_proxy_channel(void *itf, const GUID **iid);             /* src/rpcproxy.cpp */
extern NDR_SCONTEXT_ *tt_rpc_sctx_unmarshal_ex(const uint8_t *wire20, bool in, DWORD *status, uint32_t flags);
struct tt_rpc_async_conn { void *binding; int fd; uint64_t tok_serial; uint32_t imp_level; bool reused; };
extern DWORD tt_rpc_async_send(void *handle, RPC_MESSAGE_ *msg, tt_rpc_async_conn *out);

namespace ndr {
namespace {

static inline uint16_t u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static inline uint32_t u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

enum : uint16_t { P_MUSTSIZE = 1, P_MUSTFREE = 2, P_PIPE = 4, P_IN = 8, P_OUT = 0x10, P_RETURN = 0x20, P_BASE = 0x40,
                  P_BYVALUE = 0x80, P_SIMPLEREF = 0x100 };
enum : uint8_t { OI_FULL_PTR = 1, OI_OBJECT = 4, OI_RPCFLAGS = 8, OI_COMM_FAULT = 0x20 };

constexpr unsigned MAX_PARAMS = 255;
struct Param { uint16_t attr, off; const uint8_t *type; uint8_t fc; };
struct Proc {
    uint8_t handle_type, oi_flags, oi2 = 0, flags2 = 0, nparams = 0;
    uint16_t procnum, stack;
    const uint8_t *handle = nullptr;   /* the explicit handle's description */
    const uint8_t *params = nullptr;
    Param p[MAX_PARAMS];
    int ret = -1;                      /* the return value's parameter */
};
const GUID NDR20 = { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } };

bool parse(const uint8_t *f, const uint8_t *types, Proc &pr)
{
    pr.handle_type = f[0];
    pr.oi_flags = f[1];
    const uint8_t *q;
    if (pr.oi_flags & OI_RPCFLAGS) { pr.procnum = u16(f + 6); pr.stack = u16(f + 8); q = f + 10; }
    else { pr.procnum = u16(f + 2); pr.stack = u16(f + 4); q = f + 6; }
    if (!pr.handle_type) {
        pr.handle = q;
        switch (q[0]) {
        case FC_BIND_PRIMITIVE: q += 4; break;
        case FC_BIND_GENERIC: case FC_BIND_CONTEXT: q += 6; break;
        default: return false;
        }
    }
    pr.oi2 = q[4];
    pr.nparams = q[5];
    q += 6;
    if (pr.oi2 & 0x40) { pr.flags2 = q[1]; q += q[0]; }   /* the extensions: their size first */
    if (pr.oi2 & 0x08) return false;                       /* pipes */
    if (pr.nparams > MAX_PARAMS) return false;
    pr.params = q;
    for (unsigned i = 0; i < pr.nparams; i++, q += 6) {
        Param &p = pr.p[i];
        p.attr = u16(q); p.off = u16(q + 2);
        if (p.attr & P_BASE) { p.fc = q[4]; p.type = q + 4; }
        else { p.fc = 0; p.type = types + u16(q + 4); }
        if (p.attr & P_RETURN) pr.ret = (int)i;
        if (p.attr & P_PIPE) return false;
        /* in the frame (review 153 L2): the server's frame is stack + 64 bytes, the client's the caller's arguments */
        if ((p.attr & P_RETURN) ? p.off > pr.stack + 56u : p.off + sizeof(void *) > pr.stack) return false;
    }
    return true;
}
uint8_t corr_increment(const Proc &pr)
{
    if (!(pr.oi2 & 0x40)) return 0;
    if (pr.flags2 & 0x40) return 12;   /* range on conformance: 6-byte descriptor + range */
    return (pr.flags2 & 0x01) ? 2 : 0; /* robust (6-byte) correlation descriptors */
}
/* x64 passes aggregates of 1, 2, 4 or 8 bytes in the slot, others by reference */
bool by_reference(Eng &e, const Param &p)
{
    if (!TT_64) return false;
    uint32_t n = e.memsize(p.type);
    return !(n == 1 || n == 2 || n == 4 || n == 8);
}

/* ---- context handles (the type format FC_BIND_CONTEXT: flags, rundown index, parameter number) ---- */
enum : uint8_t { CTX_CANNOT_BE_NULL = 0x01, CTX_SERIALIZE = 0x02, CTX_NOSERIALIZE = 0x04,
                 CTX_RET = 0x10, CTX_OUT = 0x20, CTX_IN = 0x40, CTX_VIA_PTR = 0x80 };

/* one call's state shared by the parameter loops */
struct Call {
    MIDL_STUB_MESSAGE_ m = {};
    RPC_MESSAGE_ msg = {};
    MIDL_STUB_DESC_ desc;
    Proc pr;
    uint8_t *frame = nullptr;
    void *binding = nullptr;
    NDR_SCONTEXT_ *sctx[MAX_PARAMS] = {};
    bool allocated[MAX_PARAMS] = {};   /* server: the parameter's memory is ours */
    FullPtr full;
    Caps caps;                         /* client: what the caller's memory holds (review 153 H1) */
    std::vector<LogEntry> log;         /* what unmarshalling produced (rollback) */
    std::vector<Check> checks;         /* heap-boxed in Call so unwind across AppCall never leaks */
    std::vector<Deferred> defer;       /* heap-boxed in Call so unwind across AppCall never leaks */
    IRpcChannelBuffer_ *unwind_chan = nullptr;
    uint8_t *unwind_heap_buf = nullptr;
    void *unwind_reply_buf = nullptr;
};

static inline bool ndr_buf_readable(const void *p, size_t n)
{
    if (!n) return true;
    return p && (uintptr_t)p <= UINTPTR_MAX - n && tt_mem_readable(p, n);
}
static inline bool ndr_buf_writable(void *p, size_t n)
{
    if (!n) return true;
    return p && (uintptr_t)p <= UINTPTR_MAX - n && tt_mem_writable(p, n);
}
static void server_call_sctx_cleanup(Call *cp)
{
    Proc &pr = cp->pr;
    for (unsigned i = 0; i < pr.nparams; i++) {
        NDR_SCONTEXT_ *sc = cp->sctx[i];
        if (!sc) continue;
        cp->sctx[i] = nullptr;
        if (!(pr.p[i].attr & P_IN)) {
            uint8_t wire[20];
            sc->userContext = nullptr;
            tt_rpc_sctx_marshal(sc, wire, nullptr);
        } else {
            tt_rpc_sctx_done(sc);
        }
    }
}
static void client_call_unwind(void *p)
{
    if (!p) return;
    Call *cp = static_cast<Call *>(p);
    if (cp->unwind_chan) {
        IRpcChannelBuffer_ *ch = cp->unwind_chan;
        cp->unwind_chan = nullptr;
        tt::AppCall app;
        ch->FreeBuffer(&cp->msg);
    }
    if (cp->unwind_heap_buf) {
        void *b = cp->unwind_heap_buf;
        cp->unwind_heap_buf = nullptr;
        tt_heap_free(b);
    }
    if (cp->unwind_reply_buf) {
        void *rb = cp->unwind_reply_buf;
        cp->unwind_reply_buf = nullptr;
        rpc_free_buf(rb);
    }
    delete cp;
}
static void server_call_unwind(void *p)
{
    if (!p) return;
    Call *cp = static_cast<Call *>(p);
    server_call_sctx_cleanup(cp);
    if (cp->frame) { tt_heap_free(cp->frame); cp->frame = nullptr; }
    delete cp;
}

/* a parameter's memory: the address of the value the walker reads or writes */
void ctx_param(Eng &e, Call &c, const Param &p, uint8_t *slot)
{
    const uint8_t *t = p.type;
    uint8_t flags = t[1];
    if (e.err) return;
    if (e.mode == M_FREE) return;
    void **var = (p.attr & P_SIMPLEREF) || (flags & CTX_VIA_PTR) ? *(void ***)slot : (void **)slot;
    uint8_t wire[20];
    if (e.m->IsClient) {
        if (e.mode == M_MARSHAL) {
            if (!var) { e.fail(RPC_X_NULL_REF_POINTER); return; }
            if (!*var && !(p.attr & P_OUT)) { e.fail(RPC_X_SS_IN_NULL_CONTEXT); return; }
            tt_rpc_cctx_marshal(*var, wire);
            e.align(4); e.put(wire, 20);
        } else {
            if (!var) { e.fail(RPC_X_NULL_REF_POINTER); return; }
            e.align(4);
            if (!e.get(wire, 20)) return;
            if (!(p.attr & P_IN)) *var = nullptr;   /* [out]-only: slot may hold uninitialized stack garbage */
            DWORD st = tt_rpc_cctx_unmarshal(var, c.binding, wire);
            if (st) e.fail(st);
        }
        return;
    }
    /* the server: the frame gets the user context (by value) or its address */
    unsigned i = (unsigned)(&p - c.pr.p);
    if (e.mode == M_UNMARSHAL) {
        DWORD st = 0;
        NDR_SCONTEXT_ *s;
        if (p.attr & P_IN) {
            e.align(4);
            if (!e.get(wire, 20)) return;
            s = tt_rpc_sctx_unmarshal_ex(wire, true, &st, flags & (CTX_SERIALIZE | CTX_NOSERIALIZE));
        } else s = tt_rpc_sctx_unmarshal_ex(nullptr, false, &st, 0);
        if (!s) { e.fail(st ? st : RPC_X_SS_CONTEXT_MISMATCH); return; }
        c.sctx[i] = s;   /* record before validation so cleanup releases unregistered SCtx on error */
        if (!s->userContext && (p.attr & P_IN) && !(p.attr & P_OUT) && (flags & CTX_CANNOT_BE_NULL)) { e.fail(RPC_X_SS_IN_NULL_CONTEXT); return; }
        if ((p.attr & P_SIMPLEREF) || (flags & CTX_VIA_PTR)) *(void **)slot = &s->userContext;
        else *(void **)slot = s->userContext;
        return;
    }
    /* M_MARSHAL of an [out] context handle: what the routine left in it */
    if (e.dry) { e.align(4); e.put(wire, 20); return; }
    NDR_SCONTEXT_ *s = c.sctx[i];
    if (!s && (p.attr & P_RETURN)) {
        DWORD st = 0;
        s = tt_rpc_sctx_unmarshal(nullptr, false, &st);
        if (!s) { e.fail(st ? st : RPC_S_OUT_OF_MEMORY); return; }
        s->userContext = *(void **)slot;
    }
    if (!s) { e.fail(RPC_S_INTERNAL_ERROR); return; }
    void (WINAPI *rundown)(void *) = c.desc.apfnNdrRundownRoutines ? c.desc.apfnNdrRundownRoutines[t[2]] : nullptr;
    tt_rpc_sctx_marshal(s, wire, rundown);
    c.sctx[i] = nullptr;   /* registered (or destroyed) */
    e.align(4); e.put(wire, 20);
}

/* top-level array/string params without P_BYVALUE decay to a reference pointer on the stack */
static bool is_ref_array_or_str(const Param &p)
{
    if ((p.attr & P_BYVALUE) || !p.type) return false;
    uint8_t fc = *p.type;
    return fc == FC_SMFARRAY || fc == FC_LGFARRAY || fc == FC_CARRAY || fc == FC_CVARRAY ||
           fc == FC_SMVARRAY || fc == FC_LGVARRAY || fc == FC_BOGUS_ARRAY ||
           fc == FC_C_CSTRING || fc == FC_C_WSTRING || fc == FC_CSTRING || fc == FC_WSTRING;
}

/* marshal (client [in], server [out]) or unmarshal (client [out], server [in]) one parameter; free (server) */
void do_param(Eng &e, Call &c, Param &p)
{
    if (e.err) return;
    uint8_t *slot = c.frame + p.off;
    uint8_t *ret_slot = slot;
    e.defer = nullptr;
    if (p.attr & P_BASE) {
        if (p.attr & P_SIMPLEREF) {
            uint8_t *ptr = *(uint8_t **)slot;
            if (e.mode == M_FREE) return;
            if (!ptr && e.mode == M_UNMARSHAL && !e.m->IsClient) {
                /* bug (comlocal): an [in] or [in,out] reference to a base type had no server memory */
                ptr = (uint8_t *)e.alloc(p.fc == FC_RANGE ? base_mem_size(p.type[1] & 0x0F) : base_mem_size(p.fc));
                if (!ptr) return;
                *(uint8_t **)slot = ptr;
                c.allocated[&p - c.pr.p] = true;
            }
            if (!ptr) { e.fail(RPC_X_NULL_REF_POINTER); return; }
            if (p.fc == FC_RANGE) e.range(ptr, p.type); else e.base(ptr, p.fc);
            return;
        }
        if (TT_64 && p.fc == FC_FLOAT && e.m->IsClient && e.mode == M_MARSHAL && c.m.uFlags2 & 0x8000) {
            /* NdrClientCall2's varargs carry a float as a double */
            double d; memcpy(&d, slot, 8);
            float fl = (float)d;
            e.base((uint8_t *)&fl, FC_FLOAT);
            return;
        }
        if (p.fc == FC_RANGE) e.range(ret_slot, p.type); else e.base(ret_slot, p.fc);
        return;
    }
    const uint8_t *t = p.type;
    if (*t == FC_BIND_CONTEXT) { ctx_param(e, c, p, slot); return; }
    if ((p.attr & P_SIMPLEREF) || is_ref_array_or_str(p)) {
        /* a reference pointer to the type: the slot holds the pointer, the type is the referent's */
        uint8_t *ptr = *(uint8_t **)slot;
        if (e.mode == M_FREE) {
            if (!ptr) return;
            e.walk(ptr, t);
            return;
        }
        if (!ptr) {
            if (e.mode == M_UNMARSHAL && !e.m->IsClient) {
                size_t n = e.wire_memsize(t);
                ptr = (uint8_t *)e.alloc(n);
                if (!ptr) return;
                *(uint8_t **)slot = ptr;
                c.allocated[&p - c.pr.p] = true;
            } else { e.fail(RPC_X_NULL_REF_POINTER); return; }
        }
        bool save_out = e.out_only;
        if (e.mode == M_UNMARSHAL && e.m->IsClient && !(p.attr & P_IN)) e.out_only = true;
        c.defer.clear();
        e.defer = &c.defer;
        e.walk(ptr, t);
        e.run_deferred(c.defer);
        c.defer.clear();
        e.defer = nullptr;
        e.out_only = save_out;
        return;
    }
    if (p.attr & P_BYVALUE) {
        uint8_t *mem = slot;
        if (by_reference(e, p)) {
            mem = *(uint8_t **)slot;
            if (!mem) {
                if (e.mode != M_UNMARSHAL || e.m->IsClient) { if (e.mode != M_FREE) e.fail(RPC_X_NULL_REF_POINTER); return; }
                mem = (uint8_t *)e.alloc(e.memsize(t));
                if (!mem) return;
                *(uint8_t **)slot = mem;
                c.allocated[&p - c.pr.p] = true;
            }
        }
        e.walk(mem, t);
        return;
    }
    if (*t >= FC_RP && *t <= FC_FP) {
        bool save_out = e.out_only;
        if (e.mode == M_UNMARSHAL && e.m->IsClient && !(p.attr & P_IN)) e.out_only = true;
        if (e.mode == M_UNMARSHAL && e.m->IsClient && !(p.attr & P_IN) && *t == FC_RP) {
            uint8_t *ptr = *(uint8_t **)slot;
            if (!ptr) { e.out_only = save_out; e.fail(RPC_X_NULL_REF_POINTER); return; }
            const uint8_t *target = (t[1] & FC_SIMPLE_POINTER) ? t + 2 : t + 2 + (int16_t)u16(t + 2);
            c.defer.clear();
            e.defer = &c.defer;
            if ((t[1] & FC_SIMPLE_POINTER) && base_wire_size(*target)) e.base(ptr, *target);
            else if (*target == FC_IP) { *(void **)ptr = nullptr; e.iface(ptr, target, true); }
            else {
                e.walk(ptr, target);
            }
            e.run_deferred(c.defer);
            c.defer.clear();
            e.defer = nullptr;
            e.out_only = save_out;
            return;
        }
        e.pointer(slot, t, true);
        if (e.mode == M_UNMARSHAL && !e.m->IsClient && *(void **)slot) c.allocated[&p - c.pr.p] = true;
        e.out_only = save_out;
        return;
    }
    if (*t == FC_IP) { e.iface(slot, t, true); return; }
    e.walk(slot, t);
}
/* the memory the server gives an [out]-only parameter before the call */
void alloc_out(Eng &e, Call &c, Param &p)
{
    uint8_t *slot = c.frame + p.off;
    unsigned i = (unsigned)(&p - c.pr.p);
    if (p.attr & P_BASE) {
        if (!(p.attr & P_SIMPLEREF)) return;
        void *m = e.alloc(8);
        *(void **)slot = m;
        c.allocated[i] = m != nullptr;
        return;
    }
    const uint8_t *t = p.type;
    if (*t == FC_BIND_CONTEXT) { Eng u(e.m, M_UNMARSHAL); ctx_param(u, c, p, slot); if (u.err) e.fail(u.err); return; }
    size_t n;
    if ((p.attr & P_SIMPLEREF) || is_ref_array_or_str(p)) {
        uint8_t fc = *t;
        if (fc == FC_CARRAY || fc == FC_CVARRAY || fc == FC_BOGUS_ARRAY || fc == FC_C_CSTRING || fc == FC_C_WSTRING) {
            /* sized by the [in] values that are in the frame now */
            uint64_t cnt;
            uint32_t es;
            if (fc == FC_C_CSTRING || fc == FC_C_WSTRING) {
                if (t[1] != FC_STRING_SIZED) { e.fail(RPC_X_BAD_STUB_DATA); return; }
                cnt = e.eval(t + 2, nullptr, nullptr, nullptr, nullptr); es = fc == FC_C_WSTRING ? 2 : 1;
            } else {
                bool none;
                cnt = e.eval(t + 4, nullptr, nullptr, &none, nullptr);
                if (none) cnt = u16(t + 2);
                es = fc == FC_BOGUS_ARRAY ? e.elem_memsize(t + 4 + 2 * e.corr_len()) : u16(t + 2);
            }
            if (e.err) return;
            uint64_t bytes = 0;
            if (__builtin_mul_overflow(cnt, (uint64_t)es, &bytes) || bytes > (uint64_t)SIZE_MAX) { e.fail(RPC_S_OUT_OF_MEMORY); return; }
            /* Conformant non-varying [out] array always marshals 4-byte max_count + all bytes on the wire;
             * fail early if it cannot fit in the Win11 2 GiB NDR wire message limit (0x7FFFFFF0u). */
            if (fc == FC_CARRAY && bytes > 0x7FFFFFF0u - 4u) { e.fail(RPC_S_OUT_OF_MEMORY); return; }
            n = (size_t)bytes;
        } else n = e.memsize(t);
    } else if (*t >= FC_RP && *t <= FC_FP) {
        const uint8_t *target = (t[1] & FC_SIMPLE_POINTER) ? t + 2 : t + 2 + (int16_t)u16(t + 2);
        n = (t[1] & FC_SIMPLE_POINTER) && base_wire_size(*target) ? base_mem_size(*target) : e.memsize(target);
    } else return;
    uint32_t hint = (p.attr >> 13) * 8u;
    if (hint > n) n = hint;
    if (e.err) return;
    void *m = e.alloc(n);
    *(void **)slot = m;
    c.allocated[i] = m != nullptr;
}

/* ---------------------------------------------------------------- the client */

struct Binding { void *h = nullptr; void *gen_obj = nullptr; const GENERIC_BINDING_ROUTINE_PAIR_ *gen = nullptr; };
struct GenBindCall { void *(WINAPI *bind)(void *); void *obj; void *out; };
struct GenUnbindCall { void (WINAPI *unbind)(void *, void *); void *obj; void *h; };
void gen_bind_tramp(void *arg) { GenBindCall *a = (GenBindCall *)arg; a->out = a->bind(a->obj); }
void gen_unbind_tramp(void *arg) { GenUnbindCall *a = (GenUnbindCall *)arg; a->unbind(a->obj, a->h); }
DWORD client_binding(Call &c, Binding &b)
{
    const Proc &pr = c.pr;
    uint8_t *frame = c.frame;
    switch (pr.handle_type) {
    case 0: {
        const uint8_t *h = pr.handle;
        uint8_t *slot = frame + u16(h + 2);
        switch (h[0]) {
        case FC_BIND_PRIMITIVE:
            b.h = (h[1] & 0x80) ? **(void ***)slot : *(void **)slot;
            break;
        case FC_BIND_GENERIC: {
            void *obj = (h[1] & 0x80) ? **(void ***)slot : *(void **)slot;
            if ((h[1] & 0x0F) < sizeof(void *) && !(h[1] & 0x80)) { obj = nullptr; memcpy(&obj, slot, h[1] & 0x0F); }
            const GENERIC_BINDING_ROUTINE_PAIR_ *g = c.desc.aGenericBindingRoutinePairs ? &c.desc.aGenericBindingRoutinePairs[h[4]] : nullptr;
            if (!g || !g->bind) return RPC_S_INTERNAL_ERROR;
            b.gen = g; b.gen_obj = obj;
            GenBindCall bc = { g->bind, obj, nullptr };
            DWORD code = 0;
            bool ok;
            { tt::AppCall app; ok = tt_seh_guard(gen_bind_tramp, &bc, nullptr, nullptr, &code); }
            if (!ok) { b.gen = nullptr; return code ? code : RPC_S_INVALID_BINDING; }
            b.h = bc.out;
            break;
        }
        case FC_BIND_CONTEXT: {
            void *ctx;
            if (h[1] & CTX_VIA_PTR) {
                void **var = *(void ***)slot;
                if (!var) return RPC_X_NULL_REF_POINTER;
                ctx = *var;
            } else ctx = *(void **)slot;
            if (!ctx) return RPC_X_SS_IN_NULL_CONTEXT;
            b.h = tt_rpc_cctx_binding(ctx);
            if (!b.h) return RPC_X_SS_CONTEXT_MISMATCH;
            break;
        }
        default: return RPC_S_INTERNAL_ERROR;
        }
        break;
    }
    case FC_AUTO_HANDLE: {
        void **auto_h = (void **)c.desc.implicit_handle;
        if (auto_h && *auto_h) { b.h = *auto_h; break; }
        DWORD st = tt_rpc_auto_binding(c.desc.RpcInterfaceInformation, &b.h);
        if (st) return st;
        if (auto_h) *auto_h = b.h;
        break;
    }
    case FC_BIND_PRIMITIVE: {
        void **h = (void **)c.desc.implicit_handle;
        b.h = h ? *h : nullptr;
        break;
    }
    case FC_BIND_GENERIC: {
        const GENERIC_BINDING_INFO_ *g = (const GENERIC_BINDING_INFO_ *)c.desc.implicit_handle;
        if (!g || !g->bind) return RPC_S_INTERNAL_ERROR;
        GenBindCall bc = { g->bind, g->pObj, nullptr };
        DWORD code = 0;
        bool ok;
        { tt::AppCall app; ok = tt_seh_guard(gen_bind_tramp, &bc, nullptr, nullptr, &code); }
        if (!ok) return code ? code : RPC_S_INVALID_BINDING;
        b.h = bc.out;
        break;
    }
    default: return RPC_S_CANNOT_SUPPORT;   /* FC_CALLBACK_HANDLE */
    }
    if (!b.h) return RPC_S_INVALID_BINDING;
    return 0;
}

/* client, before the reply: the capacity of an [out]-only parameter's own memory, from the [in] values (size_is(n));
 * the request's marshalling recorded the [in,out] ones */
void snap_out(Eng &e, Call &c, const Param &p)
{
    if ((p.attr & (P_IN | P_OUT | P_RETURN | P_BASE)) != P_OUT) return;
    const uint8_t *t = p.type;
    uint8_t *mem = *(uint8_t **)(c.frame + p.off);
    if (!mem) return;
    if (!(p.attr & P_SIMPLEREF) && !is_ref_array_or_str(p)) {
        if (*t != FC_RP || (t[1] & FC_SIMPLE_POINTER)) return;
        t = t + 2 + (int16_t)u16(t + 2);
    }
    const uint8_t *cd;
    switch (*t) {
    case FC_CARRAY: case FC_CVARRAY: case FC_BOGUS_ARRAY: cd = t + 4; break;
    case FC_C_CSTRING: case FC_C_WSTRING: if (t[1] != FC_STRING_SIZED) return; cd = t + 2; break;
    default: return;
    }
    bool none, known;
    e.err = 0;
    uint64_t n = e.eval(cd, mem, nullptr, &none, &known);
    if (none && *t == FC_BOGUS_ARRAY) { n = u16(t + 2); known = true; }
    else if (none) return;
    if (!e.err && known) e.record_cap(mem, n);
    e.err = 0;
}

/* [out] parameters a failed call leaves zeroed (NdrClearOutParameters) */
void clear_outs(Call &c)
{
    Eng e(&c.m, M_FREE);
    for (unsigned i = 0; i < c.pr.nparams; i++) {
        Param &p = c.pr.p[i];
        if ((p.attr & (P_IN | P_OUT | P_RETURN)) != P_OUT) continue;
        void *ptr = *(void **)(c.frame + p.off);
        if (!ptr) continue;
        uint32_t n;
        if (p.attr & P_BASE) n = p.fc == FC_RANGE ? base_mem_size(p.type[1] & 0x0F) : base_mem_size(p.fc);
        else if ((p.attr & P_SIMPLEREF) || is_ref_array_or_str(p)) { if (*p.type == FC_BIND_CONTEXT) continue; n = e.memsize(p.type); }
        else if (*p.type >= FC_RP && *p.type <= FC_FP) {
            const uint8_t *t = p.type;
            const uint8_t *target = (t[1] & FC_SIMPLE_POINTER) ? t + 2 : t + 2 + (int16_t)u16(t + 2);
            n = (t[1] & FC_SIMPLE_POINTER) && base_wire_size(*target) ? base_mem_size(*target) : e.memsize(target);
        } else continue;
        if (n && !e.err && tt_mem_writable(ptr, n)) memset(ptr, 0, n);
    }
}

ClientResult client_call(const MIDL_STUB_DESC_ *desc, const uint8_t *types, const uint8_t *f, uint8_t *frame, bool varargs)
{
    ClientResult res = { 0, false, 0 };
    Call *cp = new (std::nothrow) Call;
    if (!cp) { res.status = RPC_S_OUT_OF_MEMORY; return res; }
    Call &c = *cp;
    c.desc = *desc;
    c.desc.pFormatTypes = types;
    c.frame = frame;
    if (!parse(f, types, c.pr)) { delete cp; res.status = RPC_S_INTERNAL_ERROR; return res; }
    Proc &pr = c.pr;
    bool object = pr.oi_flags & OI_OBJECT;
    MIDL_STUB_MESSAGE_ &m = c.m;
    m.RpcMsg = &c.msg;
    m.StubDesc = &c.desc;
    m.pfnAllocate = c.desc.pfnAllocate;
    m.pfnFree = c.desc.pfnFree;
    m.IsClient = 1;
    m.StackTop = frame;
    m.CorrDespIncrement = corr_increment(pr);
    m.uFlags2 = varargs ? 0x8000 : 0;   /* (private) the arguments came through varargs */
    m.dwDestContext = 2;   /* MSHCTX_DIFFERENTMACHINE, as Windows for plain RPC; a channel says otherwise */
    c.msg.ProcNum = pr.procnum;
    c.msg.DataRepresentation = 0x10;
    c.msg.RpcInterfaceInformation = (void *)c.desc.RpcInterfaceInformation;
    uint64_t retslot = 0;
    Binding b;
    IRpcChannelBuffer_ *chan = nullptr;
    const GUID *iid = nullptr;
    DWORD st = 0;
    tt::UnwindUndo chan_undo(nullptr, [](void *p) { tt::com_release_safe(static_cast<IRpcChannelBuffer_ *>(p)); });
    tt::UnwindUndo cp_undo(cp, client_call_unwind);
    if (object) {
        chan = tt_ndr_proxy_channel(*(void **)frame, &iid);
        if (!chan) st = (DWORD)0x80010108;   /* RPC_E_DISCONNECTED */
        else if (!tt_probe_com_slots(chan, { 3, 4, 5, 6 })) { tt::com_release_safe(chan); chan = nullptr; st = (DWORD)E_INVALIDARG; }
        else { chan_undo.held(chan); tt::AppCall app; chan->GetDestCtx(&m.dwDestContext, &m.pvDestContext); }
    } else st = client_binding(c, b);
    c.binding = b.h;
    m.SavedHandle = b.h;
    c.msg.Handle = b.h;
    if (!st) {   /* a null [out] reference pointer fails before anything is sent */
        for (unsigned i = 0; i < pr.nparams && !st; i++) {
            Param &p = pr.p[i];
            if ((p.attr & P_OUT) && !(p.attr & P_RETURN) && ((p.attr & P_SIMPLEREF) || (!(p.attr & P_BASE) && (*p.type == FC_RP || is_ref_array_or_str(p)))) && !*(void **)(frame + p.off))
                st = RPC_X_NULL_REF_POINTER;
        }
    }
    /* size: a dry run of marshalling */
    size_t len = 0;
    if (!st) {
        Eng e(&m, M_MARSHAL);
        e.dry = true;
        c.full = FullPtr();
        if (pr.oi_flags & OI_FULL_PTR) e.full = &c.full;
        m.Buffer = (uint8_t *)0;
        for (unsigned i = 0; i < pr.nparams && !e.err; i++) if ((pr.p[i].attr & P_IN) && !(pr.p[i].attr & P_RETURN)) do_param(e, c, pr.p[i]);
        c.full = FullPtr();
        st = e.err;
        len = (size_t)(uintptr_t)m.Buffer;
    }
    uint8_t *buf = nullptr;
    if (!st) {
        if (len > 0x7FFFFFF0u || len > SIZE_MAX - 8) {
            st = RPC_S_OUT_OF_MEMORY;
        } else if (object) {
            c.msg.Buffer = nullptr;
            c.msg.BufferLength = (unsigned)len;
            c.msg.ProcNum = pr.procnum;
            HRESULT hr;
            { tt::AppCall app; hr = chan->GetBuffer(&c.msg, *iid); }
            if (hr < 0) {
                st = (DWORD)hr;
            } else {
                buf = (uint8_t *)c.msg.Buffer;
                if (len && (!buf || c.msg.BufferLength < len || !ndr_buf_writable(buf, len))) {
                    st = RPC_S_OUT_OF_MEMORY;
                    if (buf) { tt::AppCall app; chan->FreeBuffer(&c.msg); buf = nullptr; }
                } else if (buf) {
                    c.unwind_chan = chan;
                }
            }
        } else {
            buf = (uint8_t *)tt_heap_alloc(len + 8, true);
            if (!buf) st = RPC_S_OUT_OF_MEMORY;
            else c.unwind_heap_buf = buf;
            c.msg.Buffer = buf;
        }
    }
    bool outs = false;   /* the reply writes into the caller's memory */
    for (unsigned i = 0; i < pr.nparams; i++) if ((pr.p[i].attr & (P_OUT | P_RETURN | P_BASE)) == P_OUT) outs = true;
    if (!st) {
        Eng e(&m, M_MARSHAL);
        if (pr.oi_flags & OI_FULL_PTR) e.full = &c.full;
        if (outs) e.caps = &c.caps;
        m.Buffer = m.BufferStart = buf;
        m.BufferEnd = buf + len;
        for (unsigned i = 0; i < pr.nparams && !e.err; i++) if ((pr.p[i].attr & P_IN) && !(pr.p[i].attr & P_RETURN)) do_param(e, c, pr.p[i]);
        st = e.err;
        c.msg.BufferLength = (unsigned)(m.Buffer - buf);
        if (!st && outs) for (unsigned i = 0; i < pr.nparams; i++) snap_out(e, c, pr.p[i]);
    }
    bool sent = false;
    if (!st) {
        sent = true;
        if (object) {
            ULONG status = 0;
            HRESULT hr;
            { tt::AppCall app; hr = chan->SendReceive(&c.msg, &status); }
            if (hr < 0) { c.unwind_chan = nullptr; st = status ? status : (DWORD)hr; res.fault = status != 0; sent = false; }
        } else {
            DWORD fault = 0;
            st = tt_rpc_send_receive(b.h, &c.msg, &fault);
            c.unwind_heap_buf = nullptr;
            tt_heap_free(buf);
            if (!st && fault) { st = fault; res.fault = true; }
            if (st) sent = false;
            else c.unwind_reply_buf = c.msg.Buffer;
        }
    } else if (buf) {
        if (object) { c.unwind_chan = nullptr; tt::AppCall app; chan->FreeBuffer(&c.msg); }
        else { c.unwind_heap_buf = nullptr; tt_heap_free(buf); }
    }
    if (sent) {
        Eng e(&m, M_UNMARSHAL);
        c.checks.clear();
        e.checks = &c.checks;
        if (pr.oi_flags & OI_FULL_PTR) e.full = &c.full;
        if (outs) e.caps = &c.caps;
        e.log = &c.log;
        c.full = FullPtr();
        m.Buffer = m.BufferStart = (uint8_t *)c.msg.Buffer;
        if (!ndr_buf_readable(m.Buffer, c.msg.BufferLength)) {
            m.BufferEnd = m.Buffer;
            e.fail(RPC_X_BAD_STUB_DATA);
        } else {
            m.BufferEnd = m.Buffer + c.msg.BufferLength;
            if ((uintptr_t)m.Buffer & 7) e.fail(RPC_S_INTERNAL_ERROR);
        }
        for (unsigned i = 0; i < pr.nparams && !e.err; i++) {
            Param &p = pr.p[i];
            if (!(p.attr & P_OUT)) continue;
            if (p.attr & P_RETURN) {
                uint16_t off = p.off;
                p.off = 0;
                uint8_t *save = c.frame;
                c.frame = (uint8_t *)&retslot;
                do_param(e, c, p);
                c.frame = save;
                p.off = off;
            } else do_param(e, c, p);
        }
        e.finish_checks();
        c.checks.clear();
        st = e.err;
        if (st) e.rollback();   /* what the reply produced goes; the caller's own pointers come back (review 153 H2) */
        if (object) { c.unwind_chan = nullptr; tt::AppCall app; chan->FreeBuffer(&c.msg); }
        else { c.unwind_reply_buf = nullptr; rpc_free_buf(c.msg.Buffer); }
    }
    if (st) clear_outs(c);
    if (b.gen && b.gen->unbind) {
        GenUnbindCall uc = { b.gen->unbind, b.gen_obj, b.h };
        DWORD code = 0;
        bool ok;
        { tt::AppCall app; ok = tt_seh_guard(gen_unbind_tramp, &uc, nullptr, nullptr, &code); }
        if (!ok && !st) st = code ? code : RPC_S_CALL_FAILED;
    } else if (pr.handle_type == FC_BIND_GENERIC && b.h) {
        const GENERIC_BINDING_INFO_ *g = (const GENERIC_BINDING_INFO_ *)desc->implicit_handle;
        if (g && g->unbind) {
            GenUnbindCall uc = { g->unbind, g->pObj, b.h };
            DWORD code = 0;
            bool ok;
            { tt::AppCall app; ok = tt_seh_guard(gen_unbind_tramp, &uc, nullptr, nullptr, &code); }
            if (!ok && !st) st = code ? code : RPC_S_CALL_FAILED;
        }
    }
    chan_undo.end();
    tt::com_release_safe(chan);
    res.status = st;
    if (!st) res.ret = retslot;
    if (st && !object && (pr.oi_flags & OI_COMM_FAULT) && desc->CommFaultOffsets) {
        /* [comm_status]/[fault_status]: the error goes to the parameter (or the return value) */
        const COMM_FAULT_OFFSETS_ &o = desc->CommFaultOffsets[pr.procnum];
        short where = res.fault ? o.FaultOffset : o.CommOffset;
        if (where == -2) { res.ret = st; res.status = 0; }
        else if (where >= 0) {
            DWORD *ps = *(DWORD **)(frame + where);
            if (!ps) { res.status = 0; }
            else if (tt_mem_writable(ps, sizeof(DWORD))) { *ps = st; res.status = 0; }
        }
    }
    cp_undo.end();
    delete cp;
    return res;
}

/* the format of procedure n of a stubless proxy info (/Oicf, or the NDR20 syntax of NdrClientCall3's) */
bool proxy_format(const MIDL_STUBLESS_PROXY_INFO_ *info, unsigned n, const uint8_t **f, const uint8_t **types)
{
    if (!info) return false;
    if (info->pSyntaxInfo && info->nCount) {
        for (ULONG_PTR i = 0; i < info->nCount; i++) {
            const MIDL_SYNTAX_INFO_ &s = info->pSyntaxInfo[i];
            if (s.TransferSyntax.guid == NDR20) {
                *f = s.ProcString + s.FmtStringOffset[n];
                *types = s.TypeString ? s.TypeString : info->pStubDesc->pFormatTypes;
                return true;
            }
        }
        return false;   /* NDR64 only */
    }
    *f = info->ProcFormatString + info->FormatStringOffset[n];
    *types = info->pStubDesc->pFormatTypes;
    return true;
}

/* ---------------------------------------------------------------- the server */

DWORD server_call(MIDL_STUB_DESC_ const *desc, const uint8_t *types, const uint8_t *f, RPC_MESSAGE_ *msg, void *fn,
                  tt::IUnknown *object, IRpcChannelBuffer_ *chan, const GUID *iid)
{
    Call *cp = new (std::nothrow) Call;
    if (!cp) return RPC_S_OUT_OF_MEMORY;
    Call &c = *cp;
    c.desc = *desc;
    c.desc.pFormatTypes = types;
    if (!parse(f, types, c.pr)) { delete cp; return RPC_S_INTERNAL_ERROR; }
    Proc &pr = c.pr;
    size_t fsize = ((size_t)pr.stack + 15 + 64) & ~(size_t)7;
    c.frame = (uint8_t *)tt_heap_alloc(fsize, true);
    if (!c.frame) { delete cp; return RPC_S_OUT_OF_MEMORY; }
    tt::UnwindUndo cp_undo(cp, server_call_unwind);
    if (object) *(tt::IUnknown **)c.frame = object;
    MIDL_STUB_MESSAGE_ &m = c.m;
    m.RpcMsg = msg;
    m.StubDesc = &c.desc;
    m.pfnAllocate = c.desc.pfnAllocate;
    m.pfnFree = c.desc.pfnFree;
    m.IsClient = 0;
    m.StackTop = c.frame;
    m.CorrDespIncrement = corr_increment(pr);
    m.dwDestContext = 2;   /* MSHCTX_DIFFERENTMACHINE without a channel */
    m.pRpcChannelBuffer = chan;
    if (chan) {
        if (!tt_probe_com_slots(chan, { 3, 6 })) { cp_undo.end(); tt_heap_free(c.frame); delete cp; return (DWORD)E_INVALIDARG; }
        tt::AppCall app;
        chan->GetDestCtx(&m.dwDestContext, &m.pvDestContext);
    }
    DWORD st = 0;
    bool unmarshal_failed = false;
    void *in_buf = nullptr;
    unsigned in_len = 0;
    if (!tt_peek_copy(&in_buf, &msg->Buffer, sizeof(in_buf)) ||
        !tt_peek_copy(&in_len, &msg->BufferLength, sizeof(in_len)) ||
        !ndr_buf_readable(in_buf, in_len))
        st = RPC_X_BAD_STUB_DATA;
    else if ((uintptr_t)in_buf & 7) st = RPC_S_INTERNAL_ERROR;
    /* [in] parameters */
    if (!st) {
        Eng e(&m, M_UNMARSHAL);
        c.checks.clear();
        e.checks = &c.checks;
        e.log = &c.log;
        if (pr.oi_flags & OI_FULL_PTR) e.full = &c.full;
        m.Buffer = m.BufferStart = (uint8_t *)in_buf;
        m.BufferEnd = m.Buffer + in_len;
        /* an explicit primitive handle is the call's binding */
        if (pr.handle && pr.handle[0] == FC_BIND_PRIMITIVE) {
            void *h = nullptr;
            if (!tt_peek_copy(&h, &msg->Handle, sizeof(h))) e.fail(RPC_X_BAD_STUB_DATA);
            else *(void **)(c.frame + u16(pr.handle + 2)) = h;
        }
        for (unsigned i = 0; i < pr.nparams && !e.err; i++) if (pr.p[i].attr & P_IN) do_param(e, c, pr.p[i]);
        e.finish_checks();
        c.checks.clear();
        if (!e.err && m.Buffer != m.BufferEnd) e.fail(RPC_X_BAD_STUB_DATA);   /* bytes nothing accounts for */
        for (unsigned i = 0; i < pr.nparams && !e.err; i++) {
            Param &p = pr.p[i];
            if ((p.attr & (P_IN | P_OUT | P_RETURN)) == P_OUT) alloc_out(e, c, p);
        }
        st = e.err;
        /* refused: free exactly what was made, never walk the half-filled memory with values read from it (review 153 H2) */
        if (st) { e.rollback(); unmarshal_failed = true; }
        c.log.clear();
    }
    uint64_t ret = 0;
    if (!st) {
        unsigned nslots = TT_64 ? pr.stack / 8 : (pr.ret >= 0 ? pr.p[pr.ret].off : pr.stack) / 4;
        if (TT_64 && nslots < 4) nslots = 4;
        struct InvokeArg { void *fn; uint8_t *frame; unsigned nslots; uint64_t ret; } ia = { fn, c.frame, nslots, 0 };
        DWORD code = 0;
        bool ok;
        { tt::AppCall app; ok = tt_seh_guard([](void *arg) { InvokeArg *a = (InvokeArg *)arg; a->ret = tt_orpc_invoke(a->fn, a->frame, a->nslots); }, &ia, nullptr, nullptr, &code); }
        if (ok)
            ret = ia.ret;
        else
            st = code ? code : RPC_S_CALL_FAILED;
    }
    /* the reply */
    if (!st) {
        if (pr.ret >= 0) memcpy(c.frame + pr.p[pr.ret].off, &ret, sizeof(void *));
        Eng e(&m, M_MARSHAL);
        e.dry = true;
        c.full = FullPtr();
        if (pr.oi_flags & OI_FULL_PTR) e.full = &c.full;
        m.Buffer = (uint8_t *)0;
        for (unsigned i = 0; i < pr.nparams && !e.err; i++) if (pr.p[i].attr & P_OUT) do_param(e, c, pr.p[i]);
        c.full = FullPtr();
        st = e.err;
        size_t len = (size_t)(uintptr_t)m.Buffer;
        uint8_t *buf = nullptr;
        if (!st) {
            if (len > 0x7FFFFFF0u || len > SIZE_MAX - 8) {
                st = RPC_S_OUT_OF_MEMORY;
            } else if (chan) {
                msg->Buffer = nullptr;
                msg->BufferLength = (unsigned)len;
                HRESULT hr;
                { tt::AppCall app; hr = chan->GetBuffer(msg, *iid); }
                if (hr < 0) st = (DWORD)hr;
                else {
                    void *out_buf = nullptr;
                    unsigned out_len = 0;
                    if (!tt_peek_copy(&out_buf, &msg->Buffer, sizeof(out_buf)) ||
                        !tt_peek_copy(&out_len, &msg->BufferLength, sizeof(out_len)))
                        st = RPC_S_OUT_OF_MEMORY;
                    else {
                        buf = (uint8_t *)out_buf;
                        if (len && (!buf || out_len < len || !ndr_buf_writable(buf, len)))
                            st = RPC_S_OUT_OF_MEMORY;
                    }
                }
            } else {
                buf = (uint8_t *)rpc_alloc_buf(len + 8);
                if (!buf) st = RPC_S_OUT_OF_MEMORY;
                msg->Buffer = buf;
            }
        }
        if (!st) {
            Eng w(&m, M_MARSHAL);
            c.full = FullPtr();
            if (pr.oi_flags & OI_FULL_PTR) w.full = &c.full;
            m.Buffer = m.BufferStart = buf;
            m.BufferEnd = buf + len;
            for (unsigned i = 0; i < pr.nparams && !w.err; i++) if (pr.p[i].attr & P_OUT) do_param(w, c, pr.p[i]);
            st = w.err;
            msg->BufferLength = (unsigned)(m.Buffer - buf);
            if (st && !chan) { rpc_free_buf(buf); msg->Buffer = nullptr; msg->BufferLength = 0; }
        }
    }
    /* everything the call received or the routine returned belongs to the stub now */
    {
        Eng e(&m, M_FREE);
        c.full = FullPtr();
        if (pr.oi_flags & OI_FULL_PTR) e.full = &c.full;
        /* walk all parameters before releasing any top-level buffer: a later parameter's
         * size_is/length_is/switch_is expression may read an earlier [out] parameter (e.g. *count) */
        for (unsigned i = 0; i < pr.nparams && !unmarshal_failed; i++) {
            Param &p = pr.p[i];
            if (p.attr & (P_RETURN | P_BASE)) continue;
            e.err = 0;
            do_param(e, c, p);
        }
        for (unsigned i = 0; i < pr.nparams && !unmarshal_failed; i++) {
            Param &p = pr.p[i];
            if ((p.attr & P_RETURN) || !c.allocated[i]) continue;
            /* bug (found by the test): [ptr] parameters with one referent were freed once per parameter */
            void *top = *(void **)(c.frame + p.off);
            bool again = false;
            for (unsigned k = 0; k < i; k++) if (c.allocated[k] && !(pr.p[k].attr & P_RETURN) && *(void **)(c.frame + pr.p[k].off) == top) again = true;
            if (!again) e.release(top);
        }
        /* context handles the call opened but never marshalled (a failed call): no association keeps them */
        server_call_sctx_cleanup(cp);
    }
    cp_undo.end();
    tt_heap_free(c.frame);
    delete cp;
    return st;
}


struct AsyncNdrState {
    Call *cp = nullptr;
    std::vector<uint8_t> frame_copy;
    Binding b;
    uint8_t *unwind_buf = nullptr;
    uint8_t *unwind_reply_buf = nullptr;
    bool outs = false;
    bool has_ret = false;
    uint32_t ret_size = 0;
};

void async_unbind(AsyncNdrState *st_obj, DWORD *st)
{
    Call &c = *st_obj->cp;
    Binding &b = st_obj->b;
    if (b.gen && b.gen->unbind && b.h) {
        GenUnbindCall uc = { b.gen->unbind, b.gen_obj, b.h };
        b.gen = nullptr;
        b.h = nullptr;
        DWORD code = 0;
        bool ok;
        { tt::AppCall app; ok = tt_seh_guard(gen_unbind_tramp, &uc, nullptr, nullptr, &code); }
        if (!ok && !*st) *st = code ? code : RPC_S_CALL_FAILED;
    } else if (c.pr.handle_type == FC_BIND_GENERIC && b.h) {
        void *bh = b.h;
        b.h = nullptr;
        const GENERIC_BINDING_INFO_ *g = (const GENERIC_BINDING_INFO_ *)c.desc.implicit_handle;
        if (g && g->unbind) {
            GenUnbindCall uc = { g->unbind, g->pObj, bh };
            DWORD code = 0;
            bool ok;
            { tt::AppCall app; ok = tt_seh_guard(gen_unbind_tramp, &uc, nullptr, nullptr, &code); }
            if (!ok && !*st) *st = code ? code : RPC_S_CALL_FAILED;
        }
    }
}

void async_start_unwind(void *p)
{
    if (!p) return;
    auto *as = static_cast<AsyncNdrState *>(p);
    if (as->unwind_buf) {
        tt_heap_free(as->unwind_buf);
        as->unwind_buf = nullptr;
    }
    if (as->cp) {
        if (as->cp->frame) {
            clear_outs(*as->cp);
            as->cp->frame = nullptr;
            DWORD st = RPC_S_CALL_FAILED;
            async_unbind(as, &st);
        }
        delete as->cp;
        as->cp = nullptr;
    }
    delete as;
}

void async_finish_unwind(void *p)
{
    if (!p) return;
    auto *as = static_cast<AsyncNdrState *>(p);
    if (as->unwind_reply_buf) {
        rpc_free_buf(as->unwind_reply_buf);
        as->unwind_reply_buf = nullptr;
    }
    if (as->cp) {
        delete as->cp;
        as->cp = nullptr;
    }
    delete as;
}

} // namespace

DWORD tt_ndr_async_client_start(const MIDL_STUB_DESC_ *desc, const uint8_t *types, const uint8_t *f, uint8_t *frame,
                                bool varargs, void **state_out, tt_rpc_async_conn *conn_out)
{
    *state_out = nullptr;
    if (!desc || !f || !frame || !tt_mem_readable(desc, sizeof(*desc))) return RPC_S_INVALID_ARG;
    auto *as = new (std::nothrow) AsyncNdrState;
    if (!as) return RPC_S_OUT_OF_MEMORY;
    tt::UnwindUndo as_undo(as, async_start_unwind);
    as->cp = new (std::nothrow) Call;
    if (!as->cp) { as_undo.end(); delete as; return RPC_S_OUT_OF_MEMORY; }
    Call &c = *as->cp;
    if (!tt_peek_copy(&c.desc, desc, sizeof(c.desc))) { as_undo.end(); delete as->cp; delete as; return RPC_S_INVALID_ARG; }
    c.desc.pFormatTypes = types;
    if (!parse(f, types, c.pr)) { as_undo.end(); delete as->cp; delete as; return RPC_S_INTERNAL_ERROR; }
    Proc &pr = c.pr;
    if (pr.oi_flags & OI_OBJECT) { as_undo.end(); delete as->cp; delete as; return RPC_S_CANNOT_SUPPORT; }
    size_t fbytes = pr.stack ? (size_t)pr.stack : sizeof(void *);
    if (pr.handle && (size_t)u16(pr.handle + 2) + sizeof(void *) > fbytes) { as_undo.end(); delete as->cp; delete as; return RPC_S_INTERNAL_ERROR; }
    if (!tt_mem_readable(frame, fbytes)) { as_undo.end(); delete as->cp; delete as; return RPC_S_INVALID_ARG; }
    if (!tt::try_vec_grow(as->frame_copy, fbytes)) { as_undo.end(); delete as->cp; delete as; return RPC_S_OUT_OF_MEMORY; }
    as->frame_copy.resize(fbytes);
    if (!tt_peek_copy(as->frame_copy.data(), frame, fbytes)) { as_undo.end(); delete as->cp; delete as; return RPC_S_INVALID_ARG; }
    MIDL_STUB_MESSAGE_ &m = c.m;
    m.RpcMsg = &c.msg;
    m.StubDesc = &c.desc;
    m.pfnAllocate = c.desc.pfnAllocate;
    m.pfnFree = c.desc.pfnFree;
    m.IsClient = 1;
    m.StackTop = as->frame_copy.data();
    m.CorrDespIncrement = corr_increment(pr);
    m.uFlags2 = varargs ? 0x8000 : 0;
    m.dwDestContext = 2;
    c.msg.ProcNum = pr.procnum;
    c.msg.DataRepresentation = 0x10;
    c.msg.RpcInterfaceInformation = (void *)c.desc.RpcInterfaceInformation;
    c.frame = as->frame_copy.data();
    DWORD st = client_binding(c, as->b);
    c.binding = as->b.h;
    m.SavedHandle = as->b.h;
    c.msg.Handle = as->b.h;
    if (!st) {
        for (unsigned i = 0; i < pr.nparams && !st; i++) {
            Param &p = pr.p[i];
            if ((p.attr & P_OUT) && !(p.attr & P_RETURN) && ((p.attr & P_SIMPLEREF) || (!(p.attr & P_BASE) && (*p.type == FC_RP || is_ref_array_or_str(p)))) && !*(void **)(c.frame + p.off))
                st = RPC_X_NULL_REF_POINTER;
        }
    }
    size_t len = 0;
    if (!st) {
        Eng e(&m, M_MARSHAL);
        e.dry = true;
        c.full = FullPtr();
        if (pr.oi_flags & OI_FULL_PTR) e.full = &c.full;
        m.Buffer = (uint8_t *)0;
        for (unsigned i = 0; i < pr.nparams && !e.err; i++) if ((pr.p[i].attr & P_IN) && !(pr.p[i].attr & P_RETURN)) do_param(e, c, pr.p[i]);
        c.full = FullPtr();
        st = e.err;
        len = (size_t)(uintptr_t)m.Buffer;
    }
    uint8_t *buf = nullptr;
    if (!st) {
        if (len > 0x7FFFFFF0u || len > SIZE_MAX - 8) st = RPC_S_OUT_OF_MEMORY;
        else {
            buf = (uint8_t *)tt_heap_alloc(len + 8, true);
            if (!buf) st = RPC_S_OUT_OF_MEMORY;
            as->unwind_buf = buf;
            c.msg.Buffer = buf;
        }
    }
    for (unsigned i = 0; i < pr.nparams; i++) if ((pr.p[i].attr & (P_OUT | P_RETURN | P_BASE)) == P_OUT) as->outs = true;
    if (!st) {
        Eng e(&m, M_MARSHAL);
        if (pr.oi_flags & OI_FULL_PTR) e.full = &c.full;
        if (as->outs) e.caps = &c.caps;
        m.Buffer = m.BufferStart = buf;
        m.BufferEnd = buf + len;
        for (unsigned i = 0; i < pr.nparams && !e.err; i++) if ((pr.p[i].attr & P_IN) && !(pr.p[i].attr & P_RETURN)) do_param(e, c, pr.p[i]);
        st = e.err;
        c.msg.BufferLength = (unsigned)(m.Buffer - buf);
        if (!st && as->outs) for (unsigned i = 0; i < pr.nparams; i++) snap_out(e, c, pr.p[i]);
    }
    if (!st) {
        st = tt_rpc_async_send(as->b.h, &c.msg, conn_out);
        c.msg.Buffer = nullptr;
        c.msg.BufferLength = 0;
    }
    as->unwind_buf = nullptr;
    if (buf) tt_heap_free(buf);
    if (st) {
        clear_outs(c);
        c.frame = nullptr;
        async_unbind(as, &st);
        as_undo.end();
        delete as->cp;
        delete as;
        return st;
    }
    if (pr.ret >= 0) {
        as->has_ret = true;
        Param &rp = pr.p[pr.ret];
        if (rp.attr & P_BASE) as->ret_size = rp.fc == FC_RANGE ? base_mem_size(rp.type[1] & 0x0F) : base_mem_size(rp.fc);
        else as->ret_size = (uint32_t)sizeof(void *);
        if (!as->ret_size || as->ret_size > 8) as->ret_size = (uint32_t)sizeof(DWORD);
    }
    as_undo.end();
    *state_out = as;
    return 0;
}

DWORD tt_ndr_async_client_finish(void *state_ptr, DWORD wire_st, DWORD fault, uint8_t *reply_buf, uint32_t reply_len, void *reply_out)
{
    auto *as = (AsyncNdrState *)state_ptr;
    if (!as) return RPC_S_INTERNAL_ERROR;
    as->unwind_reply_buf = reply_buf;
    tt::UnwindUndo as_undo(as, async_finish_unwind);
    Call &c = *as->cp;
    Proc &pr = c.pr;
    MIDL_STUB_MESSAGE_ &m = c.m;
    uint64_t retslot = 0;
    DWORD st = wire_st ? wire_st : fault;
    bool is_fault = !wire_st && fault != 0;
    if (!st) {
        Eng e(&m, M_UNMARSHAL);
        c.checks.clear();
        e.checks = &c.checks;
        if (pr.oi_flags & OI_FULL_PTR) e.full = &c.full;
        if (as->outs) e.caps = &c.caps;
        e.log = &c.log;
        c.full = FullPtr();
        m.Buffer = m.BufferStart = reply_buf;
        m.BufferEnd = reply_buf ? reply_buf + reply_len : nullptr;
        if ((uintptr_t)m.Buffer & 7) e.fail(RPC_S_INTERNAL_ERROR);
        for (unsigned i = 0; i < pr.nparams && !e.err; i++) {
            Param &p = pr.p[i];
            if (!(p.attr & P_OUT)) continue;
            if (p.attr & P_RETURN) {
                uint16_t off = p.off;
                p.off = 0;
                uint8_t *save = c.frame;
                c.frame = (uint8_t *)&retslot;
                do_param(e, c, p);
                c.frame = save;
                p.off = off;
            } else do_param(e, c, p);
        }
        e.finish_checks();
        c.checks.clear();
        st = e.err;
        if (st) e.rollback();
    }
    as->unwind_reply_buf = nullptr;
    if (reply_buf) rpc_free_buf(reply_buf);
    if (st) clear_outs(c);
    async_unbind(as, &st);
    if (st && (pr.oi_flags & OI_COMM_FAULT) && c.desc.CommFaultOffsets) {
        const COMM_FAULT_OFFSETS_ &o = c.desc.CommFaultOffsets[pr.procnum];
        short where = is_fault ? o.FaultOffset : o.CommOffset;
        if (where == -2) { retslot = st; st = 0; }
        else if (where >= 0 && (size_t)where + sizeof(void *) <= as->frame_copy.size()) {
            DWORD *ps = *(DWORD **)(c.frame + where);
            if (ps && tt_mem_writable(ps, sizeof(DWORD))) *ps = st;
            st = 0;
        }
    }
    if (!st && reply_out && as->has_ret) {
        if (!tt_mem_writable(reply_out, as->ret_size)) st = RPC_S_INVALID_ARG;
        else memcpy(reply_out, &retslot, as->ret_size);
    }
    as_undo.end();
    delete as->cp;
    delete as;
    return st;
}

DWORD stub_call(void *stub_buffer, IRpcChannelBuffer_ *channel, RPC_MESSAGE_ *msg)
{
    const MIDL_SERVER_INFO_ *si;
    void *fn;
    tt::IUnknown *obj = nullptr;
    const GUID *iid = nullptr;
    if (stub_buffer) {
        /* CStdStubBuffer: { lpVtbl, RefCount, pvServerObject, ... }; its vtable follows the CInterfaceStubHeader */
        struct Hdr { const GUID *piid; const MIDL_SERVER_INFO_ *si; ULONG count; const void *dispatch; };
        size_t s_vtbl = 0, obj_w = 0;
        Hdr h{};
        if (!tt_peek_word((const size_t *)stub_buffer, &s_vtbl) || s_vtbl < sizeof(Hdr) ||
            !tt_peek_copy(&h, (const uint8_t *)s_vtbl - sizeof(Hdr), sizeof(Hdr)) ||
            !tt_peek_word((const size_t *)stub_buffer + 2, &obj_w))
            return (DWORD)0xC0000005u;
        si = h.si;
        iid = h.piid;
        obj = (tt::IUnknown *)obj_w;
        if (!obj) return (DWORD)0x80010108;   /* RPC_E_DISCONNECTED */
        if (msg->ProcNum >= h.count || msg->ProcNum < 3) return RPC_S_PROCNUM_OUT_OF_RANGE;
        if (!tt_peek_com_slot(obj, msg->ProcNum, &fn, false)) return (DWORD)0xC0000005u;
    } else {
        const RPC_INTERFACE_ *itf = (const RPC_INTERFACE_ *)msg->RpcInterfaceInformation;
        if (!itf || !itf->InterpreterInfo) return RPC_S_INTERNAL_ERROR;
        si = (const MIDL_SERVER_INFO_ *)itf->InterpreterInfo;
        if (!itf->DispatchTable || msg->ProcNum >= itf->DispatchTable->DispatchTableCount) return RPC_S_PROCNUM_OUT_OF_RANGE;
        fn = msg->ManagerEpv ? ((void **)msg->ManagerEpv)[msg->ProcNum] : si->DispatchTable[msg->ProcNum];
    }
    if (!si || !si->pStubDesc) return RPC_S_INTERNAL_ERROR;
    const uint8_t *f, *types = si->pStubDesc->pFormatTypes;
    if (si->pSyntaxInfo && si->nCount) {
        f = nullptr;
        for (ULONG_PTR i = 0; i < si->nCount; i++)
            if (si->pSyntaxInfo[i].TransferSyntax.guid == NDR20) {
                f = si->pSyntaxInfo[i].ProcString + si->pSyntaxInfo[i].FmtStringOffset[msg->ProcNum];
                if (si->pSyntaxInfo[i].TypeString) types = si->pSyntaxInfo[i].TypeString;
            }
        if (!f) return RPC_S_CANNOT_SUPPORT;
    } else f = si->ProcString + si->FmtStringOffset[msg->ProcNum];
    if (!fn) return RPC_S_PROCNUM_OUT_OF_RANGE;
    if (!tt_code_callable(fn)) return (DWORD)0xC0000005u;
    return server_call(si->pStubDesc, types, f, msg, fn, obj, channel, iid);
}

} // namespace ndr

using namespace ndr;

/* ---------------------------------------------------------------- exports */

static __attribute__((noinline)) void raise_status(DWORD st)
{
    static void *re;
    ((void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *))tt_cached_builtin(&re, "kernel32", "RaiseException"))(st, 0, 0, nullptr);
}
/* an object method's failure as its HRESULT (NdrProxyErrorHandler) */
static HRESULT proxy_error(DWORD st) { return (LONG)st < 0 ? (HRESULT)st : (HRESULT)(0x80070000u | (st & 0xFFFF)); }

static __attribute__((noinline)) uint64_t client_entry(const MIDL_STUB_DESC_ *desc, const uint8_t *types, const uint8_t *f, uint8_t *frame, bool varargs)
{
    if (!desc || !f) { raise_status(RPC_S_INTERNAL_ERROR); return 0; }
    ClientResult r = client_call(desc, types, f, frame, varargs);
    if (r.status) {
        if (f[1] & OI_OBJECT) return (uint64_t)(int64_t)proxy_error(r.status);
        raise_status(r.status);
    }
    return r.ret;
}
uint64_t tt_ndr_client_entry(const MIDL_STUB_DESC_ *desc, const uint8_t *types, const uint8_t *f, uint8_t *frame, bool varargs)
{
    return client_entry(desc, types, f, frame, varargs);
}
bool tt_ndr_proxy_format(const MIDL_STUBLESS_PROXY_INFO_ *info, unsigned n, const uint8_t **f, const uint8_t **types)
{
    return proxy_format(info, n, f, types);
}
#if TT_64
static WINAPI uint64_t tt_NdrClientCall2(const MIDL_STUB_DESC_ *desc, const uint8_t *f, ...)
{
    __builtin_ms_va_list ap;
    __builtin_ms_va_start(ap, f);
    uint8_t *frame = (uint8_t *)ap;   /* the arguments, spilled to their home slots */
    uint64_t r = client_entry(desc, desc ? desc->pFormatTypes : nullptr, f, frame, true);
    __builtin_ms_va_end(ap);
    return r;
}
static WINAPI uint64_t tt_NdrClientCall3(const MIDL_STUBLESS_PROXY_INFO_ *info, ULONG n, void *ret, ...)
{
    __builtin_ms_va_list ap;
    __builtin_ms_va_start(ap, ret);
    uint8_t *frame = (uint8_t *)ap;
    const uint8_t *f, *types;
    uint64_t r = 0;
    if (!proxy_format(info, n, &f, &types)) raise_status(RPC_S_CANNOT_SUPPORT);
    else r = client_entry(info->pStubDesc, types, f, frame, true);
    __builtin_ms_va_end(ap);
    if (ret) memcpy(ret, &r, 8);
    return r;
}
#else
/* i386: the stub passes the address of its own arguments */
static __attribute__((cdecl)) uint32_t tt_NdrClientCall2(const MIDL_STUB_DESC_ *desc, const uint8_t *f, ...)
{
    __builtin_va_list ap;
    __builtin_va_start(ap, f);
    uint8_t *frame = __builtin_va_arg(ap, uint8_t *);
    __builtin_va_end(ap);
    return (uint32_t)client_entry(desc, desc ? desc->pFormatTypes : nullptr, f, frame, false);
}
#endif

/* NdrStubCall2 / NdrStubCall3 / NdrServerCall2: the interpreted server; errors raise (the runtime calls the
 * core directly and turns them into faults) */
static WINAPI LONG tt_rpc_ndr_sbuf_call2(void *sbuf, IRpcChannelBuffer_ *chan, RPC_MESSAGE_ *msg, DWORD *phase)
{
    if (phase) *phase = 0;   /* STUB_UNMARSHAL */
    DWORD st = stub_call(sbuf, chan, msg);
    if (st) raise_status(st);
    if (phase) *phase = 2;   /* STUB_MARSHAL */
    return 0;
}
static WINAPI void tt_NdrServerCall2(RPC_MESSAGE_ *msg)
{
    DWORD st = stub_call(nullptr, nullptr, msg);
    if (st) raise_status(st);
}
#if TT_64
/* NDR64-capable stubs: the client always negotiates NDR20, so their DCE syntax is what runs */
static WINAPI LONG tt_rpc_ndr_sbuf_call3(void *sbuf, IRpcChannelBuffer_ *chan, RPC_MESSAGE_ *msg, DWORD *phase) { return tt_rpc_ndr_sbuf_call2(sbuf, chan, msg, phase); }
static WINAPI void tt_NdrServerCallAll(RPC_MESSAGE_ *msg) { tt_NdrServerCall2(msg); }
#endif

/* the stubless proxy methods: every vtable slot is a thunk that passes its index */
extern "C" char tt_ndr_thunks[];
#if TT_64
asm(".text\n.p2align 4\n.globl tt_ndr_thunks\ntt_ndr_thunks:\n"
    ".set i, 0\n.rept 1024\n.p2align 4\nmovl $i, %eax\njmp tt_ndr_proxy_entry\n.set i, i+1\n.endr\n"
    ".p2align 4\ntt_ndr_proxy_entry:\n"
    "movq %rcx, 8(%rsp)\nmovq %rdx, 16(%rsp)\nmovq %r8, 24(%rsp)\nmovq %r9, 32(%rsp)\n"
    "pushq %rbp\nmovq %rsp, %rbp\nsubq $64, %rsp\nandq $-16, %rsp\n"
    "movq %xmm0, -32(%rbp)\nmovq %xmm1, -24(%rbp)\nmovq %xmm2, -16(%rbp)\nmovq %xmm3, -8(%rbp)\n"
    "movl %eax, %ecx\nleaq 16(%rbp), %rdx\nleaq -32(%rbp), %r8\n"
    "call tt_ndr_proxy_call\nleave\nret\n");
#else
asm(".text\n.p2align 4\n.globl tt_ndr_thunks\ntt_ndr_thunks:\n"
    ".set i, 0\n.rept 1024\n.p2align 4\nmovl $i, %eax\njmp tt_ndr_proxy_entry\n.set i, i+1\n.endr\n"
    ".p2align 4\ntt_ndr_proxy_entry:\n"
    "pushl %ebp\nmovl %esp, %ebp\nsubl $8, %esp\nandl $-16, %esp\nsubl $4, %esp\n"
    "leal -4(%ebp), %ecx\npushl %ecx\nleal 8(%ebp), %ecx\npushl %ecx\npushl %eax\n"
    "call tt_ndr_proxy_call32\naddl $12, %esp\n"
    "movl -4(%ebp), %ecx\nleave\npopl %edx\naddl %ecx, %esp\njmp *%edx\n");
#endif
void *tt_ndr_thunk(unsigned i) { return i < 1024 ? tt_ndr_thunks + 16 * i : nullptr; }

/* the stubless proxy info sits before a stubless vtable (CInterfaceProxyHeader: info, IID) */
static uint64_t proxy_call(uint32_t idx, uint8_t *args, const uint64_t *fregs, uint32_t *pop)
{
    size_t self_w = 0, vtbl_w = 0, info_w = 0;
    if (!args || !tt_peek_word((const size_t *)args, &self_w) || !self_w ||
        !tt_peek_word((const size_t *)self_w, &vtbl_w) || vtbl_w < 2u * sizeof(void *) ||
        !tt_peek_word((const size_t *)(vtbl_w - 2u * sizeof(void *)), &info_w) || !info_w) {
        *pop = sizeof(void *);
        return (uint64_t)(int64_t)E_NOTIMPL;
    }
    const MIDL_STUBLESS_PROXY_INFO_ *info = (const MIDL_STUBLESS_PROXY_INFO_ *)info_w;
    if (!tt_mem_readable(info, sizeof(*info))) { *pop = sizeof(void *); return (uint64_t)(int64_t)E_NOTIMPL; }
    const uint8_t *f, *types;
    if (!proxy_format(info, idx, &f, &types)) { *pop = sizeof(void *); return (uint64_t)(int64_t)E_NOTIMPL; }
    Proc *pr = new (std::nothrow) Proc;
    if (!pr) { *pop = sizeof(void *); return (uint64_t)(int64_t)proxy_error(RPC_S_OUT_OF_MEMORY); }
    bool ok = parse(f, types, *pr);
    uint32_t ps = pr->stack;
    if (ok && pr->ret >= 0) ps = pr->p[pr->ret].off;
    *pop = ps;
    if (TT_64 && fregs && ok)   /* floating-point arguments in xmm1-3 */
        for (unsigned i = 0; i < pr->nparams; i++) {
            const Param &p = pr->p[i];
            if ((p.attr & P_BASE) && !(p.attr & (P_SIMPLEREF | P_RETURN)) && (p.fc == FC_FLOAT || p.fc == FC_DOUBLE) && p.off <= 24)
                memcpy(args + p.off, &fregs[p.off / 8], 8);
        }
    delete pr;
    if (!ok) return (uint64_t)(int64_t)proxy_error(RPC_S_INTERNAL_ERROR);
    ClientResult r = client_call(info->pStubDesc, types, f, args, false);
    if (r.status) return (uint64_t)(int64_t)proxy_error(r.status);
    return r.ret;
}
extern "C" {
#if TT_64
WINAPI uint64_t tt_ndr_proxy_call(uint32_t idx, uint8_t *args, uint64_t *fregs) { uint32_t pop; return proxy_call(idx, args, fregs, &pop); }
#else
__attribute__((cdecl, used)) uint32_t tt_ndr_proxy_call32(uint32_t idx, uint8_t *args, uint32_t *pop)
{
    uint32_t n = 4;
    uint32_t r = (uint32_t)proxy_call(idx, args, nullptr, &n);
    *pop = n ? n : 4;
    return r;
}
#endif
}

extern "C" const void *tt_builtin_thunk_target(const void *p);

/* the runtime's dispatch: NdrServerCall2 is interpreted here (its status is the fault); another dispatch
 * function (/Os stubs) is called as is */
/* fn, or what an import thunk (jmp [import address]) at fn jumps to: a DLL's tables hold its thunks */
void *ndr::through_thunk(void *fn)
{
    const uint8_t *b = (const uint8_t *)fn;
    uint8_t insn[6];
    if (b && tt_peek_copy(insn, b, sizeof insn) && insn[0] == 0xFF && insn[1] == 0x25) {
#if TT_64
        int32_t disp;
        memcpy(&disp, insn + 2, sizeof disp);
        void *target = nullptr;
        if (tt_peek_ptr(b + 6 + (intptr_t)disp, &target)) fn = target;
#else
        void *slot = nullptr;
        memcpy(&slot, insn + 2, sizeof slot);
        void *target = nullptr;
        if (slot && tt_peek_ptr(slot, &target)) fn = target;
#endif
    }
    return (void *)tt_builtin_thunk_target(fn);
}

DWORD ndr::dispatch(RPC_MESSAGE_ *msg, RPC_DISPATCH_FUNCTION_ fn)
{
    static void *mine, *all;
    void *t = through_thunk((void *)fn);
    if (!fn || t == tt_cached_builtin(&mine, "rpcrt4", "NdrServerCall2") || (TT_64 && t == tt_cached_builtin(&all, "rpcrt4", "NdrServerCallAll")))
        return stub_call(nullptr, nullptr, msg);
    struct DispArg { RPC_DISPATCH_FUNCTION_ fn; RPC_MESSAGE_ *msg; } da = { fn, msg };
    DWORD code = 0;
    bool ok;
    { tt::AppCall app; ok = tt_seh_guard([](void *arg) { DispArg *a = (DispArg *)arg; a->fn(a->msg); }, &da, nullptr, nullptr, &code); }
    if (!ok)
        return code ? code : RPC_S_CALL_FAILED;
    return 0;
}

TT_EXPORTS("rpcrt4", rpcrt4_ndrcall,
    TT_X(NdrClientCall2),
#if !TT_64
    { "NdrClientCall", (void *)tt_NdrClientCall2 },
#endif
#if TT_64
    TT_X(NdrClientCall3), { "NdrStubCall3", (void *)tt_rpc_ndr_sbuf_call3 }, TT_X(NdrServerCallAll),
#endif
    { "NdrStubCall2", (void *)tt_rpc_ndr_sbuf_call2 }, TT_X(NdrServerCall2))
