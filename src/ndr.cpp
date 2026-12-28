/*
 * rpcrt4's NDR engine: the NDR20 transfer syntax driven by MIDL's type format strings (/Oicf, /Os). One walker
 * per type class covers sizing (a dry run of marshalling), marshalling, unmarshalling and freeing; memory is
 * always "the address of the value" (a pointer field's address for pointers), so embedded and top-level
 * values share one path. Embedded pointers are deferred: a constructed type's referents follow it in the
 * stream in the order their pointers appear, each referent's own referents right after it (depth first).
 *
 * Input from the wire is hostile: every read is bounds-checked against BufferEnd, every count is checked
 * against the bytes that are left before anything is allocated, a conformant count the receiver can compute
 * (correlation descriptors) must match the one on the wire, strings must be terminated within their length,
 * union tags must name an arm, ranges are enforced, and data written into the caller's memory (client out
 * parameters) never goes past what the caller's own counts say it holds. A violation stops the walk with
 * RPC_X_BAD_STUB_DATA (or the specific status) and the call fails as a whole.
 *
 * The exported Ndr* routines (/Os stubs, user code) are thin entry points into the same walkers; the call
 * interpreters (NdrClientCall2, NdrStubCall2) are in src/ndr_call.cpp.
 */
#include "ndr_engine.h"
#include "istream.h"
#include "util/com_box.h"
#include "util/unwind_undo.h"

namespace ndr {

/* ------------------------------------------------------------------ format helpers */

uint32_t base_wire_size(uint8_t fc)
{
    switch (fc) {
    case FC_BYTE: case FC_CHAR: case FC_SMALL: case FC_USMALL: return 1;
    case FC_WCHAR: case FC_SHORT: case FC_USHORT: case FC_ENUM16: return 2;
    case FC_LONG: case FC_ULONG: case FC_FLOAT: case FC_ENUM32: case FC_ERROR_STATUS_T: case FC_IGNORE:
    case FC_INT3264: case FC_UINT3264: return 4;
    case FC_HYPER: case FC_DOUBLE: return 8;
    }
    return 0;
}
uint32_t base_mem_size(uint8_t fc)
{
    switch (fc) {
    case FC_ENUM16: return 4;   /* an enum is an int in memory */
    case FC_IGNORE: case FC_INT3264: case FC_UINT3264: return sizeof(void *);
    }
    return base_wire_size(fc);
}
static inline int16_t s16(const uint8_t *p) { int16_t v; memcpy(&v, p, 2); return v; }
static inline uint16_t u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static inline uint32_t u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
/* the target of a 2-byte relative offset at p */
static inline const uint8_t *rel(const uint8_t *p) { return p + s16(p); }

/* ------------------------------------------------------------------ buffer */

namespace {
struct AllocCall { void *(WINAPI *fn)(size_t); size_t n; void *out; };
struct FreeCall { void (WINAPI *fn)(void *); void *p; };
struct ExprCall { void (WINAPI *fn)(MIDL_STUB_MESSAGE_ *); MIDL_STUB_MESSAGE_ *m; };
struct UmCall {
    const USER_MARSHAL_ROUTINE_QUADRUPLE_ *q;
    USER_MARSHAL_CB_ *cb;
    ULONG start;
    uint8_t *buf;
    uint8_t *mem;
    ULONG out_size;
    uint8_t *out_buf;
    int kind;   /* 0 size, 1 marshal, 2 unmarshal, 3 free */
};
void alloc_tramp(void *arg) { AllocCall *a = (AllocCall *)arg; a->out = a->fn(a->n); }
void free_tramp(void *arg) { FreeCall *f = (FreeCall *)arg; f->fn(f->p); }
void expr_tramp(void *arg) { ExprCall *e = (ExprCall *)arg; e->fn(e->m); }
void um_call_tramp(void *arg)
{
    UmCall *u = (UmCall *)arg;
    if (u->kind == 0) u->out_size = u->q->size(&u->cb->Flags, u->start, u->mem);
    else if (u->kind == 1) u->out_buf = u->q->marshal(&u->cb->Flags, u->buf, u->mem);
    else if (u->kind == 2) u->out_buf = u->q->unmarshal(&u->cb->Flags, u->buf, u->mem);
    else if (u->q->free) u->q->free(&u->cb->Flags, u->mem);
}
}   /* namespace */

void Eng::fail(DWORD s, int line, const char *file) { if (!err) { err = s; TT_TRACE("ndr: proc %u (%s, %s) failed with %lu at %s:%d\n", m->RpcMsg ? m->RpcMsg->ProcNum : 0u, m->IsClient ? "client" : "server", mode == M_MARSHAL ? "marshal" : mode == M_UNMARSHAL ? "unmarshal" : "free", (unsigned long)s, file, line); } }
void Eng::align(uint32_t n)
{
    if (err) return;
    uintptr_t b = (uintptr_t)m->Buffer, a = (b + n - 1) & ~(uintptr_t)(n - 1);
    if (a < b) { fail(RPC_X_BAD_STUB_DATA); return; }
    if (mode == M_MARSHAL && !dry) {
        if (a > (uintptr_t)m->BufferEnd) { fail(RPC_S_INTERNAL_ERROR); return; }
        memset(m->Buffer, 0, a - b);
    } else if (mode == M_UNMARSHAL) {
        if (a > (uintptr_t)m->BufferEnd) { fail(RPC_X_BAD_STUB_DATA); return; }
    } else if (dry && a > 0x7FFFFFFFu) {
        fail(RPC_S_OUT_OF_MEMORY);
        return;
    }
    m->Buffer = (uint8_t *)a;
}
/* n: 64-bit, so a count times an element size cannot wrap on i386 */
void Eng::put(const void *p, uint64_t n)
{
    if (err) return;
    if (!dry) {
        if (m->Buffer > m->BufferEnd || (uint64_t)(m->BufferEnd - m->Buffer) < n) { fail(RPC_S_INTERNAL_ERROR); return; }
        if (n) memcpy(m->Buffer, p, (size_t)n);
        m->Buffer += (size_t)n;
    } else {
        if (n > 0x7FFFFFFFu || (uint64_t)(uintptr_t)m->Buffer > 0x7FFFFFFFu - n) { fail(RPC_S_OUT_OF_MEMORY); return; }
        m->Buffer = (uint8_t *)((uintptr_t)m->Buffer + (size_t)n);
    }
}
bool Eng::get(void *p, size_t n)
{
    if (err) { memset(p, 0, n); return false; }
    if (left() < n) { memset(p, 0, n); fail(RPC_X_BAD_STUB_DATA); return false; }
    memcpy(p, m->Buffer, n);
    m->Buffer += n;
    return true;
}
size_t Eng::left(void) const { return m->Buffer <= m->BufferEnd ? (size_t)(m->BufferEnd - m->Buffer) : 0; }
void *Eng::alloc(size_t n)
{
    if (err) return nullptr;
    void *p = nullptr;
    if (m->pfnAllocate) {
        AllocCall ac = { m->pfnAllocate, n ? n : 1, nullptr };
        DWORD code = 0;
        bool ok;
        { tt::AppCall app; ok = tt_seh_guard(alloc_tramp, &ac, nullptr, nullptr, &code); }
        if (!ok) { fail(code ? code : RPC_S_OUT_OF_MEMORY); return nullptr; }
        p = ac.out;
    } else p = tt_heap_alloc(n ? n : 1, false);
    if (!p) { fail(RPC_S_OUT_OF_MEMORY); return nullptr; }
    memset(p, 0, n);
    if (log) log->push_back({ LOG_MEM, p, nullptr, nullptr, nullptr });
    return p;
}
void Eng::release(void *p)
{
    if (!p) return;
    if (m->pfnFree) {
        FreeCall fc = { m->pfnFree, p };
        DWORD code = 0;
        { tt::AppCall app; tt_seh_guard(free_tramp, &fc, nullptr, nullptr, &code); }
    } else tt_heap_free(p);
}
/* the allocation just made went into slot (which held old) */
void Eng::note_slot(void **slot, void *old)
{
    if (log && !log->empty() && log->back().kind == LOG_MEM) { log->back().slot = slot; log->back().old = old; }
}
/* a failed unmarshalling: exactly what it produced goes, newest first (bug, review 153 H2: the free walk took counts,
 * union arms and pointers from the half-filled memory, so a hostile message chose what was freed). A slot that still
 * holds what was put there gets its previous value back (the caller's own pointer, or null). */
void Eng::rollback(void)
{
    if (!log) return;
    for (size_t i = log->size(); i-- > 0;) {
        LogEntry &l = (*log)[i];
        switch (l.kind) {
        case LOG_MEM:
            if (l.slot && *l.slot == l.p) *l.slot = l.old;
            release(l.p);
            break;
        case LOG_IFACE:
            if (l.slot && *l.slot == l.p) *l.slot = nullptr;
            tt::com_release_safe((tt::IUnknown *)l.p);
            break;
        case LOG_USER: {
            const USER_MARSHAL_ROUTINE_QUADRUPLE_ &q = m->StubDesc->aUserMarshalQuadruple[u16(l.f + 2)];
            USER_MARSHAL_CB_ cb = {};
            cb.Flags = (0x10u << 16) | (m->dwDestContext & 0xFFFF);
            cb.pStubMsg = m; cb.Signature = 0x55535243; cb.pFormat = l.f; cb.pTypeFormat = rel(l.f + 8); cb.CBType = 3;
            if (q.free) {
                DWORD code = 0;
                UmCall uc = { &q, &cb, 0, nullptr, (uint8_t *)l.p, 0, nullptr, 3 };
                tt::AppCall app;
                tt_seh_guard(um_call_tramp, &uc, nullptr, nullptr, &code);
            }
            memset(l.p, 0, u16(l.f + 4));
            break;
        }
        }
    }
    log->clear();
}
/* client marshalling: the caller's memory at mem holds n elements (or is a referent, UINT32_MAX); the smallest wins */
void Eng::record_cap(const void *mem, uint64_t n)
{
    if (!caps || mode != M_MARSHAL || !mem) return;
    uint32_t v = n > 0xFFFFFFFFull ? 0xFFFFFFFFu : (uint32_t)n;
    auto r = caps->emplace(mem, v);
    if (!r.second && v < r.first->second) r.first->second = v;
}
/* client unmarshalling n elements into mem: never more than the caller's memory held when the call was made (bug, review
 * 153 H1: the capacity came from memory the reply had just overwritten, or was not checked for [out] parameters). cd:
 * the conformance, for memory of the caller's the request did not describe. */
bool Eng::cap_ok(uint8_t *mem, uint64_t n, const uint8_t *cd, uint8_t *sbase)
{
    if (err || !m->IsClient) return !err;
    if (caps) {
        auto it = caps->find(mem);
        if (it != caps->end()) {
            if (n > it->second) { fail(RPC_X_BAD_STUB_DATA); return false; }
            return true;
        }
    }
    if (must_alloc || !cd) return true;
    bool known;
    uint64_t cap = eval(cd, mem, sbase, nullptr, &known);
    if (!err && known && n > cap) fail(RPC_X_BAD_STUB_DATA);
    return !err;
}
/* deep data (a linked list recurses once per node): fail before the thread's stack runs out (review 153 M1) */
bool Eng::stack_ok(void)
{
    if (!stack_floor && !tt_thread_has_teb()) stack_floor = 1;   /* (a native thread: unchecked) */
    if (!stack_floor) {
        uintptr_t lim = TEB_FIELD(uintptr_t, TEB_DeallocationStack);
        if (!lim) lim = TEB_FIELD(uintptr_t, TEB_StackLimit);
        uintptr_t base = TEB_FIELD(uintptr_t, TEB_StackBase);
        uintptr_t room = base > lim ? (base - lim) / 4 : 0;   /* 64 KB headroom, less on a small (fiber) stack */
        stack_floor = lim ? lim + (room < (64u << 10) ? room : (64u << 10)) : 1;
    }
    if ((uintptr_t)__builtin_frame_address(0) > stack_floor) return true;
    fail(mode == M_UNMARSHAL ? RPC_X_BAD_STUB_DATA : RPC_S_OUT_OF_RESOURCES);
    return false;
}

/* ------------------------------------------------------------------ correlation (size_is, length_is, switch_is) */

static int64_t read_var(const uint8_t *p, uint8_t fc, bool *ok)
{
    *ok = true;
    switch (fc) {
    case FC_SMALL: case FC_CHAR: return *(const int8_t *)p;
    case FC_BYTE: case FC_USMALL: return *p;
    case FC_SHORT: return s16(p);
    case FC_WCHAR: case FC_USHORT: return u16(p);
    case FC_LONG: case FC_ENUM32: case FC_ENUM16: return (int32_t)u32(p);
    case FC_ULONG: case FC_ERROR_STATUS_T: return u32(p);
    case FC_HYPER: { int64_t v; memcpy(&v, p, 8); return v; }
    case FC_INT3264: return *(const intptr_t *)p;
    case FC_UINT3264: return (int64_t)*(const uintptr_t *)p;
    }
    *ok = false;
    return 0;
}
/* the value a correlation descriptor names. cbase: FC_NORMAL_CONFORMANCE's base (the described item itself:
 * a conformant structure's array, an embedded union); sbase: the structure holding the pointer
 * (FC_POINTER_CONFORMANCE); top-level: the frame (StackTop). sw: a switch value (signed, any size). */
uint64_t Eng::eval(const uint8_t *d, uint8_t *cbase, uint8_t *sbase, bool *none, bool *known, bool sw, bool is_var)
{
    if (none) *none = false;
    if (known) *known = true;
    if (d[0] == 0xFF && d[1] == 0xFF) { if (none) *none = true; return 0; }
    uint8_t kind = d[0] & 0xF0, fc = d[0] & 0x0F, op = d[1];
    int16_t off = s16(d + 2);
    if (kind == 0x40) return (uint32_t)d[1] << 16 | u16(d + 2);   /* FC_CONSTANT_CONFORMANCE */
    uint8_t *b;
    if (kind == 0x20 || kind == 0x80) {
        b = m->StackTop;
        if (!b) return is_var ? m->ActualCount : m->MaxCount;     /* /Os stubs set MaxCount / ActualCount */
    } else if (kind == 0x10) b = sbase;
    else if (kind == 0x00) b = cbase;
    else { fail(RPC_X_BAD_STUB_DATA); return 0; }
    if (!b) { if (known) *known = false; return 0; }
    int64_t v;
    if (op == FC_CALLBACK) {
        if (!m->StubDesc || !m->StubDesc->apfnExprEval || !m->StubDesc->apfnExprEval[(uint16_t)off]) { fail(RPC_S_INTERNAL_ERROR); return 0; }
        uint8_t *top = m->StackTop;
        ULONG_PTR mc = m->MaxCount;
        m->StackTop = b;
        ExprCall ec = { m->StubDesc->apfnExprEval[(uint16_t)off], m };
        DWORD code = 0;
        bool ok;
        { tt::AppCall app; ok = tt_seh_guard(expr_tramp, &ec, nullptr, nullptr, &code); }
        v = (int64_t)m->MaxCount;
        m->StackTop = top;
        m->MaxCount = mc;
        if (!ok) { fail(code ? code : RPC_X_BAD_STUB_DATA); return 0; }
    } else {
        uint8_t *p = b + off;
        if (op == FC_DEREFERENCE) {
            p = *(uint8_t **)p;
            if (!p) { if (known) *known = false; return 0; }
        }
        bool ok;
        v = read_var(p, fc, &ok);
        if (!ok) { fail(RPC_X_BAD_STUB_DATA); return 0; }
        switch (op) {
        case 0: case FC_DEREFERENCE: break;
        case FC_DIV_2: v /= 2; break;
        case FC_MULT_2: v *= 2; break;
        case FC_ADD_1: v += 1; break;
        case FC_SUB_1: v -= 1; break;
        default: fail(RPC_X_BAD_STUB_DATA); return 0;
        }
    }
    if (sw) return (uint64_t)v;
    if (v < 0 || v > 0x7FFFFFFFll) { fail(RPC_X_INVALID_BOUND); return 0; }   /* size_is(-1): refused, not 4G elements */
    return (uint64_t)v;
}
/* a count (or switch value) from the wire must be what the receiver computes. Parameters may come later in
 * the stream (size_is(n) before n): those are compared once every parameter is in (finish_checks). */
void Eng::check_corr(const uint8_t *d, uint8_t *cbase, uint8_t *sbase, uint64_t wire, bool sw)
{
    if (err || mode != M_UNMARSHAL) return;
    uint8_t kind = d[0] & 0xF0;
    if (kind == 0x20 || kind == 0x80 || (checks && (kind == 0x00 || kind == 0x10))) {
        if (checks) checks->push_back({ d, cbase, sbase, wire, sw });
        return;
    }
    bool none, known;
    uint64_t v = eval(d, cbase, sbase, &none, &known, sw);
    if (err || none || !known) return;
    if (sw ? (uint32_t)v != (uint32_t)wire : v != wire) fail(RPC_X_BAD_STUB_DATA);
}
void Eng::finish_checks(void)
{
    if (!checks) return;
    for (const Check &c : *checks) {
        if (err) return;
        bool none, known;
        uint64_t v = eval(c.d, c.cbase, c.sbase, &none, &known, c.sw);
        if (!err && !none && known && (c.sw ? (uint32_t)v != (uint32_t)c.wire : v != c.wire)) fail(RPC_X_BAD_STUB_DATA);
    }
}

/* ------------------------------------------------------------------ memory sizes */

/* the memory size of a type without its conformant part */
uint32_t Eng::memsize(const uint8_t *f)
{
    uint8_t fc = f[0];
    if (uint32_t b = base_mem_size(fc)) return b;
    switch (fc) {
    case FC_RP: case FC_UP: case FC_OP: case FC_FP: case FC_IP: case FC_BIND_CONTEXT: case FC_BYTE_COUNT_POINTER: return sizeof(void *);
    case FC_STRUCT: case FC_PSTRUCT: case FC_CSTRUCT: case FC_CPSTRUCT: case FC_CVSTRUCT: case FC_BOGUS_STRUCT: case FC_HARD_STRUCT:
    case FC_SMFARRAY: case FC_SMVARRAY: case FC_CSTRING: return u16(f + 2);
    case FC_LGFARRAY: case FC_LGVARRAY: return u32(f + 2);
    case FC_WSTRING: return 2u * u16(f + 2);
    case FC_BOGUS_ARRAY: {
        const uint8_t *cd = f + 4;
        if (!(cd[0] == 0xFF && cd[1] == 0xFF)) return 0;
        return u16(f + 2) * elem_memsize(f + 4 + 2 * corr_len());
    }
    case FC_ENCAPSULATED_UNION: return (f[1] >> 4) + u16(f + 2);
    case FC_NON_ENCAPSULATED_UNION: return u16(rel(f + 2 + corr_len()));
    case FC_USER_MARSHAL: return u16(f + 4);
    case FC_RANGE: return base_mem_size(f[1] & 0x0F);
    case FC_C_CSTRING: case FC_C_WSTRING: case FC_CARRAY: case FC_CVARRAY: return 0;
    }
    fail(RPC_S_INTERNAL_ERROR);
    return 0;
}
/* an array element or member: a base type, FC_EMBEDDED_COMPLEX or a pointer description */
uint32_t Eng::elem_memsize(const uint8_t *el)
{
    if (*el == FC_EMBEDDED_COMPLEX) return memsize(rel(el + 2));
    if (*el == FC_RANGE) return base_mem_size(el[1] & 0x0F);
    if ((*el >= FC_RP && *el <= FC_FP) || *el == FC_IP) return sizeof(void *);
    return base_mem_size(*el);
}
/* the conformance at the (aligned) read position, not consumed */
bool Eng::peek_count(uint32_t *n)
{
    uintptr_t cur = (uintptr_t)m->Buffer;
    uintptr_t a = (cur + 3) & ~(uintptr_t)3;
    if (a < cur || a > (uintptr_t)m->BufferEnd || (uintptr_t)m->BufferEnd - a < 4) { fail(RPC_X_BAD_STUB_DATA); return false; }
    memcpy(n, (void *)a, 4);
    return true;
}
/* n elements of at least `wire` bytes each must still be in the buffer */
bool Eng::count_fits(uint64_t n, uint32_t wire)
{
    if (mode != M_UNMARSHAL) return true;
    uint64_t prod = 0;
    if (__builtin_mul_overflow(n, (uint64_t)(wire ? wire : 1), &prod) || prod > left()) { fail(RPC_X_BAD_STUB_DATA); return false; }
    return true;
}
/* the memory a referent needs: conformant ones from the count that comes first on the wire */
size_t Eng::wire_memsize(const uint8_t *f)
{
    uint8_t fc = f[0];
    uint32_t count = 0, esize = 1, fixed = 0, minwire = 1;
    const uint8_t *arr = f;
    switch (fc) {
    case FC_C_CSTRING: case FC_C_WSTRING: case FC_CARRAY: case FC_CVARRAY: break;
    case FC_CSTRUCT: case FC_CPSTRUCT: case FC_CVSTRUCT: fixed = u16(f + 2); arr = rel(f + 4); break;
    case FC_BOGUS_ARRAY:
        if (f[4] == 0xFF && f[5] == 0xFF) return memsize(f);
        break;
    case FC_BOGUS_STRUCT: case FC_HARD_STRUCT:
        if (!s16(f + 4)) return memsize(f);
        fixed = u16(f + 2); arr = f + 4 + s16(f + 4);
        break;
    default: return memsize(f);
    }
    switch (arr[0]) {
    case FC_C_CSTRING: esize = minwire = 1; break;
    case FC_C_WSTRING: esize = minwire = 2; break;
    case FC_CARRAY: case FC_CVARRAY: esize = u16(arr + 2); minwire = 1; break;
    case FC_BOGUS_ARRAY: esize = elem_memsize(arr + 4 + 2 * corr_len()); minwire = 1; break;
    default: fail(RPC_S_INTERNAL_ERROR); return 0;
    }
    if (!peek_count(&count)) return 0;
    /* Only truly non-varying arrays require count*minwire <= left() on the wire;
     * varying arrays/strings (FC_C_CSTRING, FC_C_WSTRING, FC_CVARRAY, and varying FC_BOGUS_ARRAY)
     * carry [max_count, offset, actual_count] + actual_count elements on the wire while max_count
     * sizes the allocation. Validate the varying header BEFORE sizing so truncated/hostile counts
     * fail with RPC_X_BAD_STUB_DATA instead of allocating 2 GiB on a 4-byte buffer. */
    bool is_varying = (arr[0] == FC_C_CSTRING || arr[0] == FC_C_WSTRING || arr[0] == FC_CVARRAY ||
                       (arr[0] == FC_BOGUS_ARRAY && !(arr[4 + corr_len()] == 0xFF && arr[5 + corr_len()] == 0xFF)));
    if (is_varying) {
        uintptr_t cur = (uintptr_t)m->Buffer;
        uintptr_t a = (cur + 3) & ~(uintptr_t)3;
        if (a < cur || a > (uintptr_t)m->BufferEnd) { fail(RPC_X_BAD_STUB_DATA); return 0; }
        size_t avail = (uintptr_t)m->BufferEnd - a;
        if (arr == f) {
            if (avail < 12) { fail(RPC_X_BAD_STUB_DATA); return 0; }
            uint32_t off = 0, act = 0;
            memcpy(&off, (const void *)(a + 4), 4);
            memcpy(&act, (const void *)(a + 8), 4);
            bool is_str = arr[0] == FC_C_CSTRING || arr[0] == FC_C_WSTRING;
            if (off != 0 || act > count || (is_str && !act) || (uint64_t)act * minwire > avail - 12) {
                fail(is_str ? RPC_S_INVALID_BOUND : RPC_X_BAD_STUB_DATA);
                return 0;
            }
            if (is_str) {
                const uint8_t *chars = (const uint8_t *)(a + 12);
                if (minwire == 1 ? chars[act - 1] : u16(chars + (size_t)2 * (act - 1))) {
                    fail(RPC_S_INVALID_BOUND);
                    return 0;
                }
            }
        } else {
            size_t min_hdr = (fc == FC_CSTRUCT || fc == FC_CPSTRUCT || fc == FC_CVSTRUCT)
                             ? (size_t)4 + (size_t)fixed + 8 : (size_t)12;
            if (avail < min_hdr) { fail(RPC_X_BAD_STUB_DATA); return 0; }
        }
    } else if ((uint64_t)count * minwire > left()) {
        fail(RPC_X_BAD_STUB_DATA);
        return 0;
    }
    /* in 64 bits (bug, review 153 H3: the size_t product wrapped on i386, a small block took count elements) */
    uint64_t arr_bytes = 0, total = 0;
    if (__builtin_mul_overflow((uint64_t)count, (uint64_t)esize, &arr_bytes) ||
        __builtin_add_overflow((uint64_t)fixed, arr_bytes, &total) ||
        total > 0x7FFFFFFFull || total > (uint64_t)SIZE_MAX) {
        bool is_str = arr[0] == FC_C_CSTRING || arr[0] == FC_C_WSTRING;
        fail(is_str ? RPC_S_INVALID_BOUND : RPC_S_OUT_OF_MEMORY);
        return 0;
    }
    return (size_t)total;
}

/* ------------------------------------------------------------------ base types */

void Eng::base(uint8_t *mem, uint8_t fc)
{
    if (err || mode == M_FREE) return;
    uint32_t w = base_wire_size(fc);
    if (!w) { fail(RPC_S_INTERNAL_ERROR); return; }
    align(w);
    if (mode == M_MARSHAL) {
        switch (fc) {
        case FC_ENUM16: {
            int v = *(int *)mem;
            if (v < 0 || v > 0x7FFF) { fail(RPC_X_ENUM_VALUE_OUT_OF_RANGE); return; }
            uint16_t s = (uint16_t)v; put(&s, 2); return;
        }
        case FC_IGNORE: { uint32_t z = 0; put(&z, 4); return; }
        case FC_INT3264: case FC_UINT3264: { uint32_t v = (uint32_t)*(uintptr_t *)mem; put(&v, 4); return; }
        default: put(mem, w); return;
        }
    }
    switch (fc) {
    case FC_ENUM16: {
        uint16_t s; get(&s, 2);
        if (s > 0x7FFF) { fail(RPC_X_ENUM_VALUE_OUT_OF_RANGE); return; }
        *(int *)mem = s; return;
    }
    case FC_IGNORE: { uint32_t z; get(&z, 4); return; }
    case FC_INT3264: { int32_t v; get(&v, 4); *(intptr_t *)mem = v; return; }
    case FC_UINT3264: { uint32_t v; get(&v, 4); *(uintptr_t *)mem = v; return; }
    default: get(mem, w); return;
    }
}
void Eng::range(uint8_t *mem, const uint8_t *f)
{
    uint8_t fc = f[1] & 0x0F;
    base(mem, fc);
    if (err || mode == M_FREE) return;
    bool ok;
    int64_t v = read_var(mem, fc, &ok);
    if (!ok) return;
    bool sign = fc == FC_SMALL || fc == FC_CHAR || fc == FC_SHORT || fc == FC_LONG || fc == FC_ENUM32 || fc == FC_ENUM16;
    int64_t lo = sign ? (int64_t)(int32_t)u32(f + 2) : (int64_t)u32(f + 2), hi = sign ? (int64_t)(int32_t)u32(f + 6) : (int64_t)u32(f + 6);
    if (v < lo || v > hi) fail(RPC_X_INVALID_BOUND);
}

/* ------------------------------------------------------------------ pointers */

uint32_t Eng::full_id(void *p, bool *first)
{
    if (!full) { *first = true; return ++unique_ids; }
    auto it = full->ids.find(p);
    if (it != full->ids.end()) { *first = false; return it->second; }
    uint32_t id = ++full->next;
    full->ids[p] = id;
    *first = true;
    return id;
}
/* A pointer whose referent is itself a pointer but lacks [pointer_deref] (hand-written format strings; MIDL always
 * sets the flag): Windows hands the same pointer value on, so the inner pointer lives in this very slot and
 * nothing is dereferenced or allocated in between (rpcrt4:ndr_marshall "rpup_char_onstack"). */
static bool same_slot(const uint8_t *target, uint8_t attr)
{
    /* an interface pointer likewise: the slot holds the interface itself, not a pointer to one (review 586 M8) */
    return !(attr & (FC_POINTER_DEREF | FC_SIMPLE_POINTER)) && ((*target >= FC_RP && *target <= FC_FP) || *target == FC_IP);
}
/* the pointer at slot (the pointer field's address) described at f (FC_RP .. FC_FP). top: a parameter's own
 * pointer: its referent follows at once and a ref pointer has no id on the wire. referent: a pointer another pointer
 * points at, marshalled like a parameter's (no ref id) but with memory of its own to free. */
void Eng::pointer(uint8_t *slot, const uint8_t *f, bool top, bool referent)
{
    if (err) return;
    uint8_t kind = f[0], attr = f[1];
    if (kind < FC_RP || kind > FC_FP) { fail(RPC_S_INTERNAL_ERROR); return; }
    const uint8_t *target = (attr & FC_SIMPLE_POINTER) ? f + 2 : rel(f + 2);
    void *p = *(void **)slot;
    if (mode == M_FREE) {
        if (!p) return;
        if (kind == FC_FP) {
            if (m->FullPtrXlatTables) { if (!fp_free(m->FullPtrXlatTables, p)) return; }
            else if (full) { if (full->freed.count(p)) return; full->freed[p] = 1; }
        }
        /* same slot: the inner pointer owns (and frees) the memory; Windows visits nothing under FC_DONT_FREE */
        if (same_slot(target, attr)) { if (!(attr & FC_DONT_FREE)) pointee(slot, target, attr); return; }
        pointee(slot, target, attr);
        if (!(attr & FC_DONT_FREE) && !top) release(p);
        return;
    }
    if (mode == M_MARSHAL) {
        bool first = true;
        if (kind == FC_RP) {
            if (!p) { fail(RPC_X_NULL_REF_POINTER); return; }
            if (!top && !referent) { align(4); uint32_t id = 0x20000 + 4 * ++unique_ids; put(&id, 4); }
        } else {
            uint32_t id = 0;
            if (p) {
                if (kind == FC_FP && m->FullPtrXlatTables) {
                    ULONG rid = 0;
                    first = !fp_query_ptr(m->FullPtrXlatTables, p, dry ? 0x04 : 0x01, &rid);
                    id = rid;
                } else {
                    id = kind == FC_FP ? full_id(p, &first) : 0x20000 + 4 * ++unique_ids;
                }
            }
            align(4);
            put(&id, 4);
            if (!p) return;
        }
        if (!first) return;
        if (!top && defer) defer->push_back({ target, slot, attr, kind, 0, cur_struct });
        else pointee(slot, target, attr);
        return;
    }
    uint32_t id = 1;
    if (kind != FC_RP || !(top || referent)) { align(4); get(&id, 4); }
    if (err) return;
    if (!id) {
        if (kind == FC_RP) { fail(RPC_X_NULL_REF_POINTER); return; }
        *(void **)slot = nullptr;   /* an [in,out] unique pointer may come back null (the caller's memory stays its own) */
        return;
    }
    if (!top && defer) defer->push_back({ target, slot, attr, kind, id, cur_struct });
    else unmarshal_pointee(slot, target, attr, kind, id);
}
static size_t str_len(const uint8_t *s, uint32_t cs);
/* allocate (unless the caller's memory is there) and unmarshal a referent */
void Eng::unmarshal_pointee(uint8_t *slot, const uint8_t *target, uint8_t attr, uint8_t kind, uint32_t id)
{
    if (err) return;
    if (kind == FC_FP) {
        if (!trial && m->FullPtrXlatTables) {
            void *known = nullptr;
            if (fp_query_refid(m->FullPtrXlatTables, id, 0x02 /* UNMARSHALLED */, &known)) {
                *(void **)slot = known;
                return;
            }
        } else if (full) {
            auto it = full->ptrs.find(id);
            if (it != full->ptrs.end()) {
                /* the same referent must be the same type (bug, review 153 M2: a long's 4 bytes became a structure) */
                const uint8_t *t0 = it->second.target;
                if (t0 != target && !(base_wire_size(*t0) && *t0 == *target)) { fail(RPC_X_BAD_STUB_DATA); return; }
                *(void **)slot = it->second.p;
                return;
            }
        }
    }
    if (same_slot(target, attr)) {
        pointee(slot, target, attr);
        if (kind == FC_FP && !err) {
            if (!trial && m->FullPtrXlatTables) fp_insert_refid(m->FullPtrXlatTables, id, *(void **)slot);
            else if (full) full->ptrs[id] = { *(void **)slot, target };
        }
        return;
    }
    void *p = must_alloc ? nullptr : *(void **)slot;
    /* the caller's memory is reused only where the request described it: a pointer field the request did not send
     * (another union arm, say) holds no memory of the caller's (review 153 H1). For client [out]-only params,
     * reuse pre-allocated caller memory when writable (Win11 MIDL memory rules) while refusing unmapped garbage. */
    if (p && m->IsClient && caps && !caps->count(p)) {
        bool unsized_str = (*target == FC_C_CSTRING || *target == FC_C_WSTRING) && target[1] != FC_STRING_SIZED;
        if (out_only && !unsized_str) {
            size_t need = (attr & FC_SIMPLE_POINTER) && base_wire_size(*target) ? base_mem_size(*target) : wire_memsize(target);
            if (err) return;
            if (!need || !tt_mem_writable(p, need)) p = nullptr;
        } else {
            p = nullptr;
        }
    }
    /* A server never unmarshals into memory it finds in the slot (Windows accepts an invalid pointer there,
     * rpcrt4:ndr_marshall test_pointer_marshal) but for an on-stack [pointer_deref] slot the stub itself provided. */
    if (p && !m->IsClient && !((attr & FC_POINTER_DEREF) && (attr & FC_ALLOCED_ON_STACK))) p = nullptr;
    void *old = *(void **)slot;
    bool fresh = false;
    if (p && m->IsClient && !out_only && (*target == FC_C_CSTRING || *target == FC_C_WSTRING) && target[1] != FC_STRING_SIZED) {
        /* an [in,out] unsized string: overwritten in place when the reply fits the caller's string, else
         * a new allocation (the caller's string stays its own) */
        size_t cs = *target == FC_C_WSTRING ? 2 : 1, need = wire_memsize(target);
        if (err) return;
        if (need > str_len((uint8_t *)p, (uint32_t)cs) * cs) p = nullptr;   /* str_len counts the NUL */
    }
    if (!p) {
        size_t n = (attr & FC_SIMPLE_POINTER) && base_wire_size(*target) ? base_mem_size(*target) : wire_memsize(target);
        if (err) return;
        if (mem_tally) {
            uint32_t ta = (attr & FC_SIMPLE_POINTER) && base_wire_size(*target) ? base_mem_size(*target) : 4u;
            if (ta > 1) *mem_tally = (*mem_tally + ta - 1) & ~(uint64_t)(ta - 1);
            *mem_tally += n;
        }
        p = alloc(n);
        if (!p) return;
        fresh = true;
        *(void **)slot = p;
        note_slot((void **)slot, old);
    }
    if (kind == FC_FP) {
        if (!trial && m->FullPtrXlatTables) fp_insert_refid(m->FullPtrXlatTables, id, p);
        else if (full) full->ptrs[id] = { p, target };
    }
    bool save = must_alloc;
    if (fresh) must_alloc = true;   /* nothing below new memory is the caller's */
    pointee(slot, target, attr);
    must_alloc = save;
}
void Eng::pointee(uint8_t *slot, const uint8_t *target, uint8_t attr)
{
    uint8_t *p = *(uint8_t **)slot;
    if (!stack_ok()) return;
    bool same = same_slot(target, attr);
    if (!same) record_cap(p, 0xFFFFFFFFu);   /* client: a referent of the caller's the reply may write into */
    std::vector<Deferred> local, *outer = defer;
    defer = &local;
    /* simple: the referent follows inline; a base type or (unsized) string */
    /* same slot: under the local list, so the inner referent follows its id at once as on Windows (review 586 M7a) */
    if (same) { if (*target == FC_IP) iface(slot, target, true); else pointer(slot, target, false, true); }
    else if ((attr & FC_SIMPLE_POINTER) && base_wire_size(*target)) base(p, *target);
    else if (attr & FC_POINTER_DEREF && *target == FC_IP) iface(p, target, true);
    else if (*target >= FC_RP && *target <= FC_FP) pointer(p, target, false, true);
    else walk(p, target);
    run_deferred(local);
    defer = outer;
}
void Eng::run_deferred(std::vector<Deferred> &list)
{
    uint8_t *save = cur_struct;
    for (size_t i = 0; i < list.size() && !err; i++) {
        Deferred d = list[i];
        cur_struct = d.sbase;
        if (d.kind == FC_IP) iface_data(d.slot, d.target, d.sbase);
        else if (d.kind == FC_USER_MARSHAL) user_marshal_data(d.slot, d.target);
        else if (mode == M_UNMARSHAL) unmarshal_pointee(d.slot, d.target, d.attr, d.kind, d.id);
        else pointee(d.slot, d.target, d.attr);
    }
    cur_struct = save;
}
void Eng::pointer_member(uint8_t *slot, const uint8_t *f, uint8_t *sbase)
{
    uint8_t *save = cur_struct;
    cur_struct = sbase;
    if (*f == FC_IP) iface(slot, f, false);
    else pointer(slot, f, false);
    cur_struct = save;
}

/* ------------------------------------------------------------------ interface pointers */

typedef HRESULT (WINAPI *marshal_fn)(IStream_ *, const GUID &, tt::IUnknown *, DWORD, void *, DWORD);
typedef HRESULT (WINAPI *sizemax_fn)(ULONG *, const GUID &, tt::IUnknown *, DWORD, void *, DWORD);
typedef HRESULT (WINAPI *unmarshal_fn)(IStream_ *, const GUID &, void **);
/* an interface pointer: a unique pointer's id, then (deferred when embedded) the MInterfacePointer */
void Eng::iface(uint8_t *slot, const uint8_t *f, bool top)
{
    if (err) return;
    tt::IUnknown *p = *(tt::IUnknown **)slot;
    if (mode == M_FREE) {
        if (p) { *(void **)slot = nullptr; tt::com_release_safe(p); }
        return;
    }
    uint32_t id;
    if (mode == M_MARSHAL) {
        id = p ? 0x20000 + 4 * ++unique_ids : 0;
        align(4); put(&id, 4);
        if (!p) return;
    } else {
        align(4); get(&id, 4);
        if (err) return;
        if (!id) {
            *(void **)slot = nullptr;
            if (p && m->IsClient && !must_alloc && !out_only) tt::com_release_safe(p);   /* [in,out]: the caller's reference is replaced */
            return;
        }
    }
    if (!top && defer) defer->push_back({ f, slot, 0, FC_IP, id, cur_struct });
    else iface_data(slot, f, cur_struct);
}
/* { ulong conformance; ulong size; byte data[size] } holding the OBJREF CoMarshalInterface writes */
void Eng::iface_data(uint8_t *slot, const uint8_t *f, uint8_t *sbase)
{
    if (err) return;
    GUID iid;
    if (f[1] == FC_CONSTANT_IID) memcpy(&iid, f + 2, 16);
    else {
        /* iid_is: a variable holding a pointer to the IID (REFIID) */
        const uint8_t *d = f + 2;
        uint8_t kind = d[0] & 0xF0;
        uint8_t *b = kind == 0x20 || kind == 0x80 ? m->StackTop : kind == 0x10 ? sbase : slot;
        if (!b) { fail(RPC_S_INTERNAL_ERROR); return; }
        uint8_t *a = b + s16(d + 2);
        const GUID *g = nullptr;
        if (d[1] == FC_DEREFERENCE) {
            const GUID *const *gp = nullptr;
            if (!tt_mem_readable(a, sizeof(gp))) { fail(RPC_X_BAD_STUB_DATA); return; }
            memcpy(&gp, a, sizeof(gp));
            if (!gp) { fail(RPC_X_NULL_REF_POINTER); return; }
            if (!tt_mem_readable(gp, sizeof(g))) { fail(RPC_X_BAD_STUB_DATA); return; }
            memcpy(&g, gp, sizeof(g));
        } else {
            if (!tt_mem_readable(a, sizeof(g))) { fail(RPC_X_BAD_STUB_DATA); return; }
            memcpy(&g, a, sizeof(g));
        }
        if (!g) { fail(RPC_X_NULL_REF_POINTER); return; }
        if (!tt_mem_readable(g, sizeof(GUID))) { fail(RPC_X_BAD_STUB_DATA); return; }
        memcpy(&iid, g, sizeof(GUID));
    }
    DWORD ctx = m->dwDestContext;
    if (mode == M_MARSHAL) {
        tt::IUnknown *p = *(tt::IUnknown **)slot;
        if (dry) {
            ULONG n = 0;
            static void *gsm;
            HRESULT hr = ((sizemax_fn)tt_cached_builtin(&gsm, "ole32", "CoGetMarshalSizeMax"))(&n, iid, p, ctx, m->pvDestContext, 0);
            if (hr < 0) { fail((DWORD)hr); return; }
            align(4);
            if (!err) {
                uint64_t need = 8ull + (uint64_t)n;
                if (need > 0x7FFFFFFFu || (uint64_t)(uintptr_t)m->Buffer > 0x7FFFFFFFu - need) { fail(RPC_S_OUT_OF_MEMORY); return; }
                m->Buffer = (uint8_t *)((uintptr_t)m->Buffer + (size_t)need);
            }
            return;
        }
        IStream_ *st = tt_create_memory_stream();
        if (!st) { fail(RPC_S_OUT_OF_MEMORY); return; }
        tt::UnwindUndo st_undo(st, [](void *x) { static_cast<IStream_ *>(x)->Release(); });
        static void *cmi;
        HRESULT hr = ((marshal_fn)tt_cached_builtin(&cmi, "ole32", "CoMarshalInterface"))(st, iid, p, ctx, m->pvDestContext, 0);
        uint64_t end = 0;
        if (hr >= 0) st->Seek(0, 1 /* STREAM_SEEK_CUR */, &end);
        if (hr >= 0 && end > 0x7FFFFFFF) hr = E_OUTOFMEMORY;
        if (hr < 0) { st_undo.end(); st->Release(); fail((DWORD)hr); return; }
        uint32_t n = (uint32_t)end;
        align(4); put(&n, 4); put(&n, 4);
        if (!err && left() < n) fail(RPC_S_INTERNAL_ERROR);
        if (!err) {
            st->Seek(0, 0, nullptr);
            ULONG got = 0;
            st->Read(m->Buffer, n, &got);
            m->Buffer += n;
        }
        st_undo.end();
        st->Release();
        return;
    }
    uint32_t conf, n;
    align(4); get(&conf, 4); get(&n, 4);
    if (err) return;
    if (conf != n || n > left() || n < 16) { fail(RPC_X_BAD_STUB_DATA); return; }
    IStream_ *st = tt_create_memory_stream();
    if (!st) { fail(RPC_S_OUT_OF_MEMORY); return; }
    tt::UnwindUndo st_undo(st, [](void *x) { static_cast<IStream_ *>(x)->Release(); });
    ULONG w = 0;
    st->Write(m->Buffer, n, &w);
    st->Seek(0, 0, nullptr);
    m->Buffer += n;
    if (trial) { st_undo.end(); st->Release(); return; }
    void *out = nullptr;
    static void *cui;
    HRESULT hr = ((unmarshal_fn)tt_cached_builtin(&cui, "ole32", "CoUnmarshalInterface"))(st, iid, &out);
    st_undo.end();
    st->Release();
    if (hr < 0) { fail(RPC_X_BAD_STUB_DATA); return; }
    tt::IUnknown *old = *(tt::IUnknown **)slot;
    *(void **)slot = out;
    if (log && out) log->push_back({ LOG_IFACE, out, (void **)slot, nullptr, nullptr });
    if (old && m->IsClient && !must_alloc && !out_only) tt::com_release_safe(old);   /* [in,out]: the caller's reference is replaced */
}

/* ------------------------------------------------------------------ user marshal */

void Eng::user_marshal_data(uint8_t *mem, const uint8_t *f)
{
    if (err) return;
    uint8_t flags = f[1];
    uint16_t idx = u16(f + 2), msize = u16(f + 4);
    const MIDL_STUB_DESC_ *d = m->StubDesc;
    if (!d || !d->aUserMarshalQuadruple) { fail(RPC_S_INTERNAL_ERROR); return; }
    const USER_MARSHAL_ROUTINE_QUADRUPLE_ &q = d->aUserMarshalQuadruple[idx];
    USER_MARSHAL_CB_ cb = {};
    cb.Flags = (0x10u << 16) | (m->dwDestContext & 0xFFFF);
    cb.pStubMsg = m;
    cb.Signature = 0x55535243;   /* 'USRC' */
    cb.pFormat = f;
    cb.pTypeFormat = rel(f + 8);
    uint32_t al = (flags & 0x0F) + 1u;
    align(al);
    if (err) return;
    DWORD code = 0;
    if (mode == M_MARSHAL) {
        if (dry) {
            if (!q.size) { fail(RPC_S_INTERNAL_ERROR); return; }
            if ((uintptr_t)m->Buffer > UINT32_MAX) { fail(RPC_X_BAD_STUB_DATA); return; }
            ULONG start = (ULONG)((uintptr_t)m->Buffer & 0xFFFFFFFFu);
            UmCall uc = { &q, &cb, start, nullptr, mem, 0, nullptr, 0 };
            bool ok;
            { tt::AppCall app; ok = tt_seh_guard(um_call_tramp, &uc, nullptr, nullptr, &code); }
            if (!ok) { fail(code ? code : RPC_X_BAD_STUB_DATA); return; }
            if (uc.out_size < start) { fail(RPC_S_INTERNAL_ERROR); return; }
            m->Buffer = (uint8_t *)(uintptr_t)uc.out_size;
            return;
        }
        if (!q.marshal) { fail(RPC_S_INTERNAL_ERROR); return; }
        cb.CBType = 1;
        UmCall uc = { &q, &cb, 0, m->Buffer, mem, 0, nullptr, 1 };
        bool ok;
        { tt::AppCall app; ok = tt_seh_guard(um_call_tramp, &uc, nullptr, nullptr, &code); }
        if (!ok) { fail(code ? code : RPC_X_BAD_STUB_DATA); return; }
        if (!uc.out_buf || uc.out_buf < m->Buffer || uc.out_buf > m->BufferEnd) { fail(RPC_S_INTERNAL_ERROR); return; }
        m->Buffer = uc.out_buf;
        return;
    }
    if (!q.unmarshal) { fail(RPC_S_INTERNAL_ERROR); return; }
    if (must_alloc || out_only) memset(mem, 0, msize);
    if (trial) { err = ERR_TRIAL_UNKNOWN; return; }   /* nothing unmarshalled: nothing for rollback to free */
    /* register LOG_USER before unmarshal so Eng::rollback frees partial allocations on mid-stream fault */
    if (log) log->push_back({ LOG_USER, mem, nullptr, nullptr, f });
    cb.CBType = 2;
    uint8_t *start = m->Buffer;
    UmCall uc = { &q, &cb, 0, m->Buffer, mem, 0, nullptr, 2 };
    bool ok;
    { tt::AppCall app; ok = tt_seh_guard(um_call_tramp, &uc, nullptr, nullptr, &code); }
    if (!ok) { fail(code ? code : RPC_X_BAD_STUB_DATA); return; }
    if (!uc.out_buf || uc.out_buf < start || uc.out_buf > m->BufferEnd) { fail(RPC_X_BAD_STUB_DATA); return; }
    m->Buffer = uc.out_buf;
}

void Eng::user_marshal(uint8_t *mem, const uint8_t *f)
{
    if (err) return;
    uint8_t flags = f[1];
    uint16_t idx = u16(f + 2), msize = u16(f + 4);
    const MIDL_STUB_DESC_ *d = m->StubDesc;
    if (!d || !d->aUserMarshalQuadruple) { fail(RPC_S_INTERNAL_ERROR); return; }
    const USER_MARSHAL_ROUTINE_QUADRUPLE_ &q = d->aUserMarshalQuadruple[idx];
    if (mode == M_FREE) {
        if (!q.free) return;
        USER_MARSHAL_CB_ cb = {};
        cb.Flags = (0x10u << 16) | (m->dwDestContext & 0xFFFF);
        cb.pStubMsg = m;
        cb.Signature = 0x55535243;
        cb.CBType = 3;
        cb.pFormat = f;
        cb.pTypeFormat = rel(f + 8);
        DWORD code = 0;
        UmCall uc = { &q, &cb, 0, nullptr, mem, 0, nullptr, 3 };
        { tt::AppCall app; tt_seh_guard(um_call_tramp, &uc, nullptr, nullptr, &code); }
        return;
    }
    bool unique = (flags & 0x80) != 0;   /* USER_MARSHAL_UNIQUE: nullable unique pointer on the wire */
    bool ptr = (flags & 0xC0) != 0;      /* USER_MARSHAL_UNIQUE/REF: referent ID precedes pointee */
    if (mode == M_MARSHAL) {
        if (ptr) { align(4); uint32_t id = 0x20000 + 4 * ++unique_ids; put(&id, 4); }
        if (err) return;
        if (ptr && defer) { defer->push_back({ f, mem, 0, FC_USER_MARSHAL, 0, cur_struct }); return; }
        user_marshal_data(mem, f);
        return;
    }
    if (ptr) {
        uint32_t id = 0;
        align(4);
        get(&id, 4);
        if (err) return;
        if (!id) {
            if (!unique) { fail(RPC_X_NULL_REF_POINTER); return; }
            if (!must_alloc && !out_only && q.free) {
                USER_MARSHAL_CB_ cb = {};
                cb.Flags = (0x10u << 16) | (m->dwDestContext & 0xFFFF);
                cb.pStubMsg = m;
                cb.Signature = 0x55535243;
                cb.CBType = 3;
                cb.pFormat = f;
                cb.pTypeFormat = rel(f + 8);
                DWORD code = 0;
                UmCall uc = { &q, &cb, 0, nullptr, mem, 0, nullptr, 3 };
                { tt::AppCall app; tt_seh_guard(um_call_tramp, &uc, nullptr, nullptr, &code); }
            }
            memset(mem, 0, msize);
            return;
        }
        if (defer) { defer->push_back({ f, mem, 0, FC_USER_MARSHAL, id, cur_struct }); return; }
    }
    user_marshal_data(mem, f);
}

/* ------------------------------------------------------------------ strings */

static size_t str_len(const uint8_t *s, uint32_t cs)
{
    size_t n = 0;
    if (cs == 1) return strlen((const char *)s) + 1;
    while (u16(s + 2 * n)) n++;
    return n + 1;
}
/* a conformant string (FC_C_CSTRING / FC_C_WSTRING) at mem: max, offset, actual, the characters with the NUL.
 * hoisted: the max went before the enclosing structure (mx). */
void Eng::cstring(uint8_t *mem, const uint8_t *f, uint8_t *sbase, bool hoisted, uint32_t mx)
{
    if (err || mode == M_FREE) return;
    uint32_t cs = f[0] == FC_C_WSTRING ? 2 : 1;
    bool sized = f[1] == FC_STRING_SIZED;
    if (mode == M_MARSHAL) {
        size_t len = str_len(mem, cs);
        uint64_t max = len;
        if (sized) {
            max = eval(f + 2, mem, sbase, nullptr, nullptr);
            if (err) return;
            if (len > max) { fail(RPC_X_INVALID_BOUND); return; }
        }
        if (len > 0x7FFFFFFF) { fail(RPC_S_STRING_TOO_LONG); return; }
        uint32_t m32 = (uint32_t)max, off = 0, act = (uint32_t)len;
        record_cap(mem, max);
        align(4);
        if (!hoisted) put(&m32, 4);
        put(&off, 4); put(&act, 4);
        put(mem, (uint64_t)act * cs);
        return;
    }
    uint32_t off, act;
    align(4);
    if (!hoisted) get(&mx, 4);
    get(&off, 4); get(&act, 4);
    if (err) return;
    if (off || act > mx || !act || (uint64_t)act * cs > left()) { fail(RPC_S_INVALID_BOUND); return; }
    if (sized) {
        check_corr(f + 2, mem, sbase, mx);
        cap_ok(mem, act, f + 2, sbase);   /* the caller's buffer holds size_is characters */
    } else if (m->IsClient) {
        auto it = caps ? caps->find(mem) : Caps::iterator();
        if (caps && it != caps->end()) { if (act > it->second) fail(RPC_S_INVALID_BOUND); }
        else if (!must_alloc && !out_only && act > str_len(mem, cs)) fail(RPC_S_INVALID_BOUND);   /* more than the caller's string holds */
    }
    if (err) return;
    /* terminated exactly at its length (a string without its NUL would run past the allocation) */
    if (cs == 1 ? m->Buffer[act - 1] : u16(m->Buffer + (size_t)2 * (act - 1))) { fail(RPC_S_INVALID_BOUND); return; }
    memcpy(mem, m->Buffer, (size_t)act * cs);
    m->Buffer += (size_t)act * cs;
}
/* a fixed-size string (FC_CSTRING / FC_WSTRING, the size in characters): offset, actual, characters */
void Eng::fstring(uint8_t *mem, const uint8_t *f)
{
    if (err || mode == M_FREE) return;
    uint32_t cs = f[0] == FC_WSTRING ? 2 : 1, size = u16(f + 2);
    if (mode == M_MARSHAL) {
        uint32_t len = 0;
        while (len < size && (cs == 1 ? mem[len] : u16(mem + 2 * len))) len++;
        if (len == size) { fail(RPC_X_INVALID_BOUND); return; }
        len++;
        uint32_t off = 0;
        align(4); put(&off, 4); put(&len, 4); put(mem, (uint64_t)len * cs);
        return;
    }
    uint32_t off, act;
    align(4); get(&off, 4); get(&act, 4);
    if (err) return;
    if (off || !act || act > size || !count_fits(act, cs)) { fail(RPC_X_BAD_STUB_DATA); return; }
    if (cs == 1 ? m->Buffer[act - 1] : u16(m->Buffer + 2 * (act - 1))) { fail(RPC_X_BAD_STUB_DATA); return; }
    memcpy(mem, m->Buffer, (size_t)act * cs);
    m->Buffer += (size_t)act * cs;
}

/* ------------------------------------------------------------------ pointer layouts (FC_PP) */

/* the pointers of a flat type (memory layout = wire layout but for the pointers): the copy just written or
 * read at wire gets their ids, the referents are deferred */
/* unmarshal a flat type with pointers (pp: its FC_PP layout, or null): the caller's [in,out] memory keeps its
 * pointers (bug: i386 FC_PSTRUCTs lost them, the referents went to new memory instead of the caller's) */
void Eng::get_flat(uint8_t *mem, size_t n, const uint8_t *pp, uint32_t count)
{
    if (left() < n) { fail(RPC_X_BAD_STUB_DATA); return; }
    uint8_t *w = m->Buffer;
    uint8_t *old = nullptr;
    bool keep = pp && !must_alloc && m->IsClient && n > 0;
    if (keep) {
        old = (uint8_t *)malloc(n);
        if (!old) { fail(RPC_S_OUT_OF_MEMORY); return; }
        memcpy(old, mem, n);
    }
    tt::UnwindUndo old_undo(old, free);
    get(mem, n);
    if (!err && pp) pointer_layout(pp, mem, w, count, keep ? old : nullptr, keep ? n : 0);
    old_undo.end();
    free(old);
}
void Eng::pointer_layout(const uint8_t *pp, uint8_t *mem, uint8_t *wire, uint32_t count, const uint8_t *old, size_t old_len)
{
    /* unmarshalling: every pointer field first gets the caller's pointer or null, so none keeps a sender's id when a
     * pointer before it fails (review 153 H2) */
    for (int pass = mode == M_UNMARSHAL ? 0 : 1; pass < 2; pass++) {
    const uint8_t *p = pp + 2;   /* FC_PP FC_PAD */
    while (*p != FC_END && !err) {
        uint32_t iters = 1, inc = 0, npointers = 1;
        const uint8_t *entries;
        if (*p == FC_NO_REPEAT) { entries = p + 2; p += 10; }
        else if (*p == FC_FIXED_REPEAT) { iters = u16(p + 2); inc = u16(p + 4); npointers = u16(p + 8); entries = p + 10; p = entries + 8 * npointers; }
        else if (*p == FC_VARIABLE_REPEAT) { iters = count; inc = u16(p + 2); npointers = u16(p + 6); entries = p + 8; p = entries + 8 * npointers; }
        else { fail(RPC_S_INTERNAL_ERROR); return; }
        for (uint32_t i = 0; i < iters && !err; i++)
            for (uint32_t k = 0; k < npointers && !err; k++) {
                const uint8_t *en = entries + 8 * k;
                size_t moff = (size_t)i * inc + u16(en);
                uint8_t *slot = mem + moff;
                if (!pass) {
                    /* the flat copy put the sender's id in the field: never memory of ours (the caller's own pointer then) */
                    *(void **)slot = (old && moff + sizeof(void *) <= old_len) ? *(void *const *)(old + moff) : nullptr;
                    continue;
                }
                uint8_t *save = m->Buffer;
                size_t woff = (size_t)i * inc + u16(en + 2);
                m->Buffer = dry ? (uint8_t *)((uintptr_t)wire + woff) : wire + woff;
                pointer_member(slot, en + 4, mem);
                m->Buffer = save;
            }
    }
    }
}
void Eng::free_layout(const uint8_t *pp, uint8_t *mem, uint32_t count)
{
    const uint8_t *p = pp + 2;
    while (*p != FC_END) {
        uint32_t iters = 1, inc = 0, npointers = 1;
        const uint8_t *entries;
        if (*p == FC_NO_REPEAT) { entries = p + 2; p += 10; }
        else if (*p == FC_FIXED_REPEAT) { iters = u16(p + 2); inc = u16(p + 4); npointers = u16(p + 8); entries = p + 10; p = entries + 8 * npointers; }
        else if (*p == FC_VARIABLE_REPEAT) { iters = count; inc = u16(p + 2); npointers = u16(p + 6); entries = p + 8; p = entries + 8 * npointers; }
        else return;
        for (uint32_t i = 0; i < iters; i++)
            for (uint32_t k = 0; k < npointers; k++) pointer_member(mem + (size_t)i * inc + u16(entries + 8 * k), entries + 8 * k + 4, mem);
    }
}

/* ------------------------------------------------------------------ structures */

/* the member layout of a bogus structure */
void Eng::members(uint8_t *mem, const uint8_t *p, const uint8_t *ptrs)
{
    uint32_t off = 0;
    while (*p != FC_END && !err) {
        uint8_t c = *p;
        if (c == FC_PAD) { p++; continue; }
        if (c == FC_ALIGNM2 || c == FC_ALIGNM4 || c == FC_ALIGNM8) {
            uint32_t a = c == FC_ALIGNM2 ? 2 : c == FC_ALIGNM4 ? 4 : 8; off = (off + a - 1) & ~(a - 1); p++; continue;
        }
        if (c >= FC_STRUCTPAD1 && c <= FC_STRUCTPAD7) { off += c - FC_STRUCTPAD1 + 1; p++; continue; }
        if (c == FC_POINTER) {
            if (!ptrs) { fail(RPC_S_INTERNAL_ERROR); return; }
            pointer_member(mem + off, ptrs, mem);
            ptrs += 4; off += sizeof(void *); p++;
            continue;
        }
        if (c == FC_EMBEDDED_COMPLEX) {
            off += p[1];
            const uint8_t *t = rel(p + 2);
            uint8_t *save = cur_struct;
            cur_struct = mem;
            walk(mem + off, t);
            cur_struct = save;
            off += memsize(t);
            p += 4;
            continue;
        }
        if ((c >= FC_RP && c <= FC_FP) || c == FC_IP) {
            pointer_member(mem + off, p, mem);
            off += sizeof(void *); p += 4;
            continue;
        }
        if (c == FC_RANGE) { range(mem + off, p); off += base_mem_size(p[1] & 0x0F); p += 10; continue; }
        uint32_t ms = base_mem_size(c);
        if (!ms) { fail(RPC_S_INTERNAL_ERROR); return; }
        off = (off + ms - 1) & ~(ms - 1);
        base(mem + off, c);
        off += ms;
        p++;
    }
}
/* a bogus structure's members (at p) embed a structure whose conformant array is arr */
bool Eng::embeds(const uint8_t *p, const uint8_t *arr)
{
    while (*p != FC_END) {
        uint8_t c = *p;
        if (c == FC_EMBEDDED_COMPLEX) {
            const uint8_t *t = rel(p + 2);
            if ((*t == FC_CSTRUCT || *t == FC_CPSTRUCT || *t == FC_CVSTRUCT) && rel(t + 4) == arr) return true;
            if ((*t == FC_BOGUS_STRUCT || *t == FC_HARD_STRUCT) && s16(t + 4) && t + 4 + s16(t + 4) == arr) return true;
            p += 4;
        } else if ((c >= FC_RP && c <= FC_FP) || c == FC_IP) p += 4;
        else if (c == FC_RANGE) p += 10;
        else p++;
    }
    return false;
}
/* the max count of the conformant array arr of the structure at mem: on the wire before the structure, or before the
 * enclosing one (hoist_arr: then written to hoist_pos, read from hoist_mx) */
bool Eng::hoisted_count(const uint8_t *arr, uint8_t *amem, uint8_t *mem, uint32_t *mx)
{
    bool in_outer = hoist_arr == arr;
    if (in_outer) hoist_arr = nullptr;   /* taken */
    *mx = 0;
    if (mode == M_UNMARSHAL) {
        if (in_outer) *mx = hoist_mx;
        else { align(4); get(mx, 4); }
        return !err;
    }
    uint64_t n = conformance_of(arr, amem, mem);
    if (err) return false;
    *mx = (uint32_t)n;
    if (mode != M_MARSHAL) return true;
    if (!in_outer) { align(4); put(mx, 4); }
    else if (hoist_pos) memcpy(hoist_pos, mx, 4);
    return !err;
}
void Eng::structure(uint8_t *mem, const uint8_t *f)
{
    if (err) return;
    uint8_t fc = f[0];
    uint32_t al = f[1] + 1u, size = u16(f + 2);
    std::vector<Deferred> local, *outer = defer;
    bool mine = !defer;
    if (mine) defer = &local;   /* the outermost constructed type collects the referents */
    uint8_t *save = cur_struct;
    cur_struct = mem;
    switch (fc) {
    case FC_STRUCT:
        if (mode == M_FREE) break;
        align(al);
        if (mode == M_MARSHAL) put(mem, size); else get(mem, size);
        break;
    case FC_PSTRUCT: {
        const uint8_t *pp = f + 4;
        if (mode == M_FREE) { free_layout(pp, mem, 1); break; }
        align(al);
        uint8_t *w = m->Buffer;
        if (mode == M_MARSHAL) { put(mem, size); if (!err) pointer_layout(pp, mem, w, 1); }
        else get_flat(mem, size, pp, 1);
        break;
    }
    case FC_CSTRUCT: case FC_CPSTRUCT: case FC_CVSTRUCT: {
        const uint8_t *arr = rel(f + 4), *pp = f + 6;
        bool haspp = *pp == FC_PP;
        uint8_t *amem = mem + size;
        uint32_t mx;   /* the array's max count first (or before the enclosing structure), the structure, the array */
        if (!hoisted_count(arr, amem, mem, &mx)) break;
        if (mode == M_FREE) {
            uint32_t act = mx;
            array(amem, arr, mem, true, mx, &act);
            if (haspp) free_layout(pp, mem, act);
            break;
        }
        align(al);
        uint8_t *w = m->Buffer;
        uint32_t act = mx;
        if (mode == M_MARSHAL) {
            put(mem, size);
            array(amem, arr, mem, true, mx, &act);
            if (!err && haspp) pointer_layout(pp, mem, w, act);
        } else {
            std::vector<uint8_t> old;
            bool keep = haspp && !must_alloc && m->IsClient;
            if (keep) old.assign(mem, mem + size);
            get(mem, size);
            array(amem, arr, mem, true, mx, &act, keep ? &old : nullptr);
            if (!err && haspp) pointer_layout(pp, mem, w, act, keep ? old.data() : nullptr, old.size());
        }
        break;
    }
    case FC_BOGUS_STRUCT: case FC_HARD_STRUCT: {
        int16_t co = s16(f + 4), po = s16(f + 6);
        const uint8_t *arr = co ? f + 4 + co : nullptr, *ptrs = po ? f + 6 + po : nullptr;
        uint8_t *amem = mem + size;
        uint32_t mx = 0;
        /* the conformant array is an embedded conformant structure's: it walks the array (at its own place in memory)
         * with the count that leads this structure (bug, review 153 H4: both read a count and walked the array, the
         * allocation sized from the first) */
        bool emb = arr && embeds(f + 8, arr);
        const uint8_t *save_arr = hoist_arr;
        if (arr && !emb) { if (!hoisted_count(arr, amem, mem, &mx)) break; }
        else if (emb && hoist_arr != arr) {
            /* the outermost: the count's place (marshalling: written by the embedded structure) */
            if (mode == M_MARSHAL) { align(4); hoist_pos = dry ? nullptr : m->Buffer; uint32_t z = 0; put(&z, 4); }
            else if (mode == M_UNMARSHAL) { align(4); get(&hoist_mx, 4); }
            hoist_arr = arr;
        }
        if (err) break;
        if (mode != M_FREE) align(al);
        members(mem, f + 8, ptrs);
        hoist_arr = save_arr;
        if (arr && !emb) array(amem, arr, mem, true, mx);
        break;
    }
    default: fail(RPC_S_INTERNAL_ERROR); break;
    }
    cur_struct = save;
    defer = outer;
    if (mine) run_deferred(local);
}
/* the max count a sender writes for a conformant array or string */
uint64_t Eng::conformance_of(const uint8_t *arr, uint8_t *amem, uint8_t *sbase)
{
    uint8_t fc = arr[0];
    if (fc == FC_C_CSTRING || fc == FC_C_WSTRING) {
        if (arr[1] == FC_STRING_SIZED) return eval(arr + 2, amem, sbase, nullptr, nullptr);
        return str_len(amem, fc == FC_C_WSTRING ? 2 : 1);
    }
    bool none;
    uint64_t v = eval(arr + 4, amem, sbase, &none, nullptr);
    if (none) return fc == FC_BOGUS_ARRAY ? u16(arr + 2) : 0;
    return v;
}

/* ------------------------------------------------------------------ arrays */

/* an array at mem described at f; sbase: the structure holding it or the pointer to it. hoisted: a conformant
 * structure's array whose max count (mx) went before the structure. */
void Eng::array(uint8_t *mem, const uint8_t *f, uint8_t *sbase, bool hoisted, uint32_t mx, uint32_t *out_act, std::vector<uint8_t> *save_old)
{
    if (err) return;
    uint8_t fc = f[0];
    uint32_t al = f[1] + 1u;
    if (fc == FC_C_CSTRING || fc == FC_C_WSTRING) { cstring(mem, f, sbase, hoisted, mx); return; }
    if (fc == FC_CSTRING || fc == FC_WSTRING) { fstring(mem, f); return; }
    std::vector<Deferred> local, *outer = defer;
    bool mine = !defer;
    if (mine) defer = &local;
    switch (fc) {
    case FC_SMFARRAY: case FC_LGFARRAY: {
        uint32_t size = fc == FC_SMFARRAY ? u16(f + 2) : u32(f + 2);
        const uint8_t *pp = f + (fc == FC_SMFARRAY ? 4 : 6);
        bool haspp = *pp == FC_PP;
        if (mode == M_FREE) { if (haspp) free_layout(pp, mem, 1); break; }
        align(al);
        uint8_t *w = m->Buffer;
        if (mode == M_MARSHAL) { put(mem, size); if (!err && haspp) pointer_layout(pp, mem, w, 1); }
        else get_flat(mem, size, haspp ? pp : nullptr, 1);
        break;
    }
    case FC_CARRAY: case FC_CVARRAY: case FC_SMVARRAY: case FC_LGVARRAY: {
        bool conf = fc == FC_CARRAY || fc == FC_CVARRAY, var = fc != FC_CARRAY;
        uint32_t esize, nel = 0;
        const uint8_t *cd = nullptr, *vd = nullptr, *pp;
        if (conf) { esize = u16(f + 2); cd = f + 4; vd = var ? cd + corr_len() : nullptr; pp = (vd ? vd : cd) + corr_len(); }
        else if (fc == FC_SMVARRAY) { nel = u16(f + 4); esize = u16(f + 6); vd = f + 8; pp = vd + corr_len(); }
        else { nel = u32(f + 6); esize = u16(f + 10); vd = f + 12; pp = vd + corr_len(); }
        bool haspp = *pp == FC_PP;
        uint32_t count = nel, off = 0, act;
        if (mode != M_UNMARSHAL) {
            if (conf) count = hoisted ? mx : (uint32_t)eval(cd, mem, sbase, nullptr, nullptr);
            act = var ? (uint32_t)eval(vd, mem, sbase, nullptr, nullptr, false, true) : count;
            if (var && !m->StackTop && ((vd[0] & 0xF0) == 0x20 || (vd[0] & 0xF0) == 0x80)) off = (uint32_t)m->Offset;
            if (err) break;
            if (act > count) { if (mode == M_FREE) act = count; else { fail(RPC_X_INVALID_BOUND); break; } }
            if (out_act) *out_act = act;
            if (mode == M_FREE) { if (haspp) free_layout(pp, mem, act); break; }
            if (conf) record_cap(mem, count);
            align(4);
            if (conf && !hoisted) put(&count, 4);
            if (var) { put(&off, 4); put(&act, 4); }
            align(al);
            uint8_t *w = m->Buffer;
            put(mem, (uint64_t)act * esize);
            if (!err && haspp) pointer_layout(pp, mem, w, act);
            break;
        }
        align(4);
        if (conf) { if (hoisted) count = mx; else get(&count, 4); }
        act = count;
        if (var) { get(&off, 4); get(&act, 4); }
        if (err) break;
        if (off || act > count || !count_fits(act, esize)) { fail(RPC_X_BAD_STUB_DATA); break; }
        if (out_act) *out_act = act;
        if (conf) check_corr(cd, mem, sbase, count);
        if (var) check_corr(vd, mem, sbase, act);
        if (conf && !cap_ok(mem, act, cd, sbase)) break;   /* the caller's memory: never more than its own count */
        if (err) break;
        align(al);
        if (save_old) save_old->insert(save_old->end(), mem, mem + (size_t)act * esize);
        get_flat(mem, (size_t)act * esize, haspp ? pp : nullptr, act);
        break;
    }
    case FC_BOGUS_ARRAY: {
        uint32_t fixed = u16(f + 2);
        const uint8_t *cd = f + 4, *vd = cd + corr_len(), *el = vd + corr_len();
        bool conf = !(cd[0] == 0xFF && cd[1] == 0xFF), var = !(vd[0] == 0xFF && vd[1] == 0xFF);
        uint32_t emem = elem_memsize(el), count = fixed, off = 0, act;
        if (mode != M_UNMARSHAL) {
            if (conf) count = hoisted ? mx : (uint32_t)eval(cd, mem, sbase, nullptr, nullptr);
            act = var ? (uint32_t)eval(vd, mem, sbase, nullptr, nullptr, false, true) : count;
            if (var && !m->StackTop && ((vd[0] & 0xF0) == 0x20 || (vd[0] & 0xF0) == 0x80)) off = (uint32_t)m->Offset;
            if (err) break;
            if (act > count) { if (mode == M_FREE) act = count; else { fail(RPC_X_INVALID_BOUND); break; } }
            if (mode == M_MARSHAL) {
                if (conf) record_cap(mem, count);
                if (conf && !hoisted) { align(4); put(&count, 4); }
                if (var) { align(4); put(&off, 4); put(&act, 4); }
                align(al);
            }
        } else {
            if (conf) { align(4); if (hoisted) count = mx; else get(&count, 4); }
            act = count;
            if (var) { align(4); get(&off, 4); get(&act, 4); }
            if (err) break;
            if (off || act > count || !count_fits(act, 1)) { fail(RPC_X_BAD_STUB_DATA); break; }
            if (conf) check_corr(cd, mem, sbase, count);
            if (var) check_corr(vd, mem, sbase, act);
            if (!cap_ok(mem, act, conf ? cd : nullptr, sbase)) break;
            align(al);
        }
        uint8_t *save = cur_struct;
        for (uint32_t i = 0; i < act && !err; i++) {
            uint8_t *e = mem + (size_t)i * emem;
            if ((*el >= FC_RP && *el <= FC_FP) || *el == FC_IP) pointer_member(e, el, sbase);
            else if (*el == FC_EMBEDDED_COMPLEX) { cur_struct = sbase; walk(e, rel(el + 2)); cur_struct = save; }
            else if (*el == FC_RANGE) range(e, el);
            else base(e, *el);
        }
        break;
    }
    default: fail(RPC_S_INTERNAL_ERROR); break;
    }
    defer = outer;
    if (mine) run_deferred(local);
}

/* ------------------------------------------------------------------ unions */

static int64_t switch_value(const uint8_t *mem, uint8_t fc)
{
    bool ok;
    int64_t v = read_var(mem, fc, &ok);
    return (int32_t)v;
}
/* the arm for tag: a simple type (FC in the low byte of 0x80nn), an offset to the arm's type, 0 (empty) */
void Eng::union_body(uint8_t *mem, const uint8_t *arms, int64_t tag)
{
    uint16_t n = u16(arms) & 0x0FFF;
    const uint8_t *p = arms + 2, *armtype = nullptr;
    for (uint16_t i = 0; i < n; i++, p += 6)
        if ((int32_t)u32(p) == (int32_t)tag) { armtype = p + 4; break; }
    if (!armtype) {
        armtype = p;   /* the default arm */
        if (u16(armtype) == 0xFFFF) { fail(RPC_S_INVALID_TAG); return; }
    }
    uint16_t a = u16(armtype);
    if ((a & 0xFF00) == 0x8000) { base(mem, (uint8_t)a); return; }
    if (!a) return;   /* an empty arm */
    const uint8_t *t = rel(armtype);
    if ((*t >= FC_RP && *t <= FC_FP) || *t == FC_IP) pointer_member(mem, t, mem);
    else walk(mem, t);
}
void Eng::union_(uint8_t *mem, const uint8_t *f)
{
    if (err) return;
    std::vector<Deferred> local, *outer = defer;
    bool mine = !defer;
    if (mine) defer = &local;
    if (f[0] == FC_ENCAPSULATED_UNION) {
        uint8_t sfc = f[1] & 0x0F;
        if (!base_wire_size(sfc)) fail(RPC_S_INTERNAL_ERROR);
        base(mem, sfc);   /* the discriminant is the union's first member */
        if (!err) union_body(mem + (f[1] >> 4), f + 4, switch_value(mem, sfc));
    } else {
        uint8_t sfc = f[1];
        const uint8_t *cd = f + 2, *arms = rel(cd + corr_len()) + 2;
        uint8_t tmp[8] = {};
        int64_t tag;
        if (mode == M_UNMARSHAL) {
            /* the discriminant travels with the union and must agree with the receiver's switch_is */
            base(tmp, sfc);
            tag = switch_value(tmp, sfc);
            check_corr(cd, mem, cur_struct, (uint64_t)tag, true);
        } else {
            tag = (int32_t)eval(cd, mem, cur_struct, nullptr, nullptr, true);
            if (mode == M_MARSHAL) {
                int32_t t32 = (int32_t)tag;
                switch (base_wire_size(sfc)) {
                case 1: tmp[0] = (uint8_t)t32; break;
                case 2: { int16_t s = (int16_t)t32; memcpy(tmp, &s, 2); break; }
                default: memcpy(tmp, &t32, 4); break;
                }
                base(tmp, sfc);
            }
        }
        if (!err) union_body(mem, arms, tag);
    }
    defer = outer;
    if (mine) run_deferred(local);
}

/* ------------------------------------------------------------------ the walker */

void Eng::walk(uint8_t *mem, const uint8_t *f)
{
    if (err) return;
    uint8_t fc = *f;
    if (base_wire_size(fc)) { base(mem, fc); return; }
    switch (fc) {
    case FC_RP: case FC_UP: case FC_OP: case FC_FP: pointer(mem, f, false); return;
    case FC_IP: iface(mem, f, false); return;
    case FC_STRUCT: case FC_PSTRUCT: case FC_CSTRUCT: case FC_CPSTRUCT: case FC_CVSTRUCT: case FC_BOGUS_STRUCT: case FC_HARD_STRUCT:
        structure(mem, f); return;
    case FC_SMFARRAY: case FC_LGFARRAY: case FC_CARRAY: case FC_CVARRAY: case FC_SMVARRAY: case FC_LGVARRAY: case FC_BOGUS_ARRAY:
    case FC_C_CSTRING: case FC_C_WSTRING: case FC_CSTRING: case FC_WSTRING:
        array(mem, f, cur_struct, false, 0); return;
    case FC_ENCAPSULATED_UNION: case FC_NON_ENCAPSULATED_UNION: union_(mem, f); return;
    case FC_USER_MARSHAL: user_marshal(mem, f); return;
    case FC_RANGE: range(mem, f); return;
    case FC_BYTE_COUNT_POINTER:
        /* [FC_BYTE_COUNT_POINTER, simple type or FC_PAD, byte count descriptor, (FC_PAD:) offset to the type] */
        if (f[1] != FC_PAD) base(mem, f[1]);
        else walk(mem, rel(f + 2 + corr_len()));
        return;
    }
    TT_TRACE("ndr: format character 0x%02x not supported\n", fc);
    fail(RPC_S_INTERNAL_ERROR);
}

} // namespace ndr
