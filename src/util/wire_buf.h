/*
 * Shared bounds- and fault-checked NDR user-marshal wire cursors (ole32_ext, combase_ext, usrmarshal).
 * Uses out-of-line tt_mem_readable / tt_mem_writable / tt_probe_peek_copy / tt_probe_poke_copy so
 * inline methods never emit COMDAT tt_peek_table relocations.
 */
#ifndef TT_WIRE_BUF_H
#define TT_WIRE_BUF_H

#include "ndr.h"
#include "guest_probe.h"
#include <stdint.h>
#include <string.h>

namespace tt {

static inline unsigned char *um_align(unsigned char *p, ULONG mask)
{
    return (unsigned char *)(((uintptr_t)p + mask) & ~(uintptr_t)mask);
}

static inline ULONG align_len_checked(ULONG n, ULONG a, DWORD *err)
{
    if (*err) return n;
    if (n > 0xFFFFFFFFu - a) { *err = ndr::RPC_S_INVALID_BOUND; return n; }
    return (n + a) & ~a;
}

static inline ULONG add_len_checked(ULONG n, uint64_t add, DWORD *err)
{
    if (*err) return n;
    if (add > 0xFFFFFFFFull - n) { *err = ndr::RPC_S_INVALID_BOUND; return n; }
    return n + (ULONG)add;
}

template <class T>
static inline void um_put(unsigned char *&p, T v)
{
    tt_probe_poke_copy(p, &v, sizeof v);
    p += sizeof v;
}

/* Bounds- and fault-checked wire read cursor enforcing BufferEnd from USER_MARSHAL_CB when available;
 * records error status without raising inside C++ frames so exported boundaries raise cleanly. */
struct Wire {
    unsigned char *p;
    unsigned char *end;
    int depth = 0;
    bool failed = false;
    DWORD err = 0;

    bool fail(DWORD code) { if (!err) err = code; failed = true; return false; }

    bool align(ULONG a)
    {
        if (!p) return fail(ndr::RPC_X_BAD_STUB_DATA);
        uintptr_t cur = (uintptr_t)p;
        uintptr_t next = (cur + a) & ~(uintptr_t)a;
        if (next < cur || (end && (unsigned char *)next > end)) return fail(ndr::RPC_X_BAD_STUB_DATA);
        p = (unsigned char *)next;
        return true;
    }

    bool need(size_t n)
    {
        if (!p) return fail(ndr::RPC_X_BAD_STUB_DATA);
        if (end) {
            if (p > end || (size_t)(end - p) < n) return fail(ndr::RPC_X_BAD_STUB_DATA);
        } else if (n > (~(uintptr_t)0) - (uintptr_t)p) {
            return fail(ndr::RPC_X_BAD_STUB_DATA);
        }
        if (n && !tt_mem_readable(p, n)) return fail(ndr::RPC_X_BAD_STUB_DATA);
        return true;
    }

    template <class T>
    bool get(T &v)
    {
        if (!need(sizeof v)) return false;
        if (!tt_probe_peek_copy(&v, p, sizeof v)) return fail(ndr::RPC_X_BAD_STUB_DATA);
        p += sizeof v;
        return true;
    }
};

/* Bounds- and fault-checked wire write cursor enforcing BufferEnd (zero-fills alignment padding, matching Win11 26100). */
struct WireWrite {
    unsigned char *p;
    unsigned char *end;
    int depth = 0;
    bool failed = false;
    DWORD err = 0;

    bool fail(DWORD code) { if (!err) err = code; failed = true; return false; }

    bool align(ULONG a)
    {
        if (!p) return fail(ndr::RPC_X_BAD_STUB_DATA);
        uintptr_t cur = (uintptr_t)p;
        uintptr_t next = (cur + a) & ~(uintptr_t)a;
        if (next < cur || (end && (unsigned char *)next > end)) return fail(ndr::RPC_X_BAD_STUB_DATA);
        size_t pad = (size_t)(next - cur);
        if (pad) {
            if (!tt_mem_writable(p, pad)) return fail(ndr::RPC_X_BAD_STUB_DATA);
            static const unsigned char zeros[16] = {};
            for (size_t off = 0; off < pad; ) {
                size_t chunk = (pad - off) < sizeof(zeros) ? (pad - off) : sizeof(zeros);
                if (!tt_probe_poke_copy(p + off, zeros, chunk)) return fail(ndr::RPC_X_BAD_STUB_DATA);
                off += chunk;
            }
        }
        p = (unsigned char *)next;
        return true;
    }

    bool need(size_t n)
    {
        if (!p) return fail(ndr::RPC_X_BAD_STUB_DATA);
        if (end) {
            if (p > end || (size_t)(end - p) < n) return fail(ndr::RPC_X_BAD_STUB_DATA);
        } else if (n > (~(uintptr_t)0) - (uintptr_t)p) {
            return fail(ndr::RPC_X_BAD_STUB_DATA);
        }
        if (n && !tt_mem_writable(p, n)) return fail(ndr::RPC_X_BAD_STUB_DATA);
        return true;
    }

    template <class T>
    bool put(T v)
    {
        if (!need(sizeof v)) return false;
        if (!tt_probe_poke_copy(p, &v, sizeof v)) return fail(ndr::RPC_X_BAD_STUB_DATA);
        p += sizeof v;
        return true;
    }

    bool write(const void *src, size_t n)
    {
        if (!need(n)) return false;
        if (n && !tt_probe_poke_copy(p, src, n)) return fail(ndr::RPC_X_BAD_STUB_DATA);
        p += n;
        return true;
    }
};

static inline bool read_user_marshal_cb(const ULONG *flags, USER_MARSHAL_CB_ *out)
{
    if (!flags || !tt_mem_readable(flags, sizeof(USER_MARSHAL_CB_))) return false;
    if (!tt_probe_peek_copy(out, flags, sizeof(*out))) return false;
    return out->Signature == 0x55535243u && out->pStubMsg &&
           tt_mem_readable(out->pStubMsg, sizeof(MIDL_STUB_MESSAGE_));
}

static inline unsigned char *buffer_end_of(const ULONG *flags, unsigned char *buf)
{
    USER_MARSHAL_CB_ cb;
    if (!buf || !read_user_marshal_cb(flags, &cb)) return nullptr;
    unsigned char *bs = nullptr, *be = nullptr;
    if (!tt_probe_peek_copy(&bs, &cb.pStubMsg->BufferStart, sizeof(bs)) ||
        !tt_probe_peek_copy(&be, &cb.pStubMsg->BufferEnd, sizeof(be)))
        return nullptr;
    if (!be || (bs && (be < bs || buf < bs))) return nullptr;
    return be;
}

static inline Wire make_wire(const ULONG *flags, unsigned char *buf)
{
    return Wire{ buf, buffer_end_of(flags, buf), 0, false, 0 };
}

static inline WireWrite make_wire_write(const ULONG *flags, unsigned char *buf)
{
    return WireWrite{ buf, buffer_end_of(flags, buf), 0, false, 0 };
}

static inline bool um_check_write(const ULONG *flags, unsigned char *raw_buf, unsigned char *aligned_buf, size_t need)
{
    unsigned char *end = buffer_end_of(flags, raw_buf);
    if (end && (aligned_buf > end || (size_t)(end - aligned_buf) < need)) return false;
    return tt_mem_writable(aligned_buf, need);
}

} // namespace tt

#endif
