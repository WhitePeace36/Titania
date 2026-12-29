#pragma once
/* Guest-safe COM IStream/ISequentialStream read-all and write-all helpers.
 * Stages the transfer chunk and ULONG byte count in <2 GiB tt_heap_alloc memory under
 * tt::UnwindUndo, keeps all host allocations outside tt::AppCall (no allocator-suspend
 * deadlock), boxes the growing output buffer under UnwindUndo (no SEH leak), and
 * propagates exact HRESULT failures with zero artificial size caps. */
#include "titania.h"
#include "com.h"
#include "box_vec.h"
#include "com_slots.h"
#include "try_alloc.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static inline HRESULT tt_istream_read_all(void *stm, tt::TryBuf &out, uint64_t max_bytes = ~0ull, bool append = false)
{
    if (!append) out.reset();
    if (!stm || !tt_probe_com_slots(stm, { 3 })) {
        if (append) out.reset();
        return E_POINTER;
    }
    if (max_bytes == 0) return S_OK;

    const void *vtbl = nullptr;
    memcpy(&vtbl, stm, sizeof(void *));
    using read_fn_t = HRESULT (WINAPI *)(void *, void *, ULONG, ULONG *);
    read_fn_t read_fn = nullptr;
    memcpy(&read_fn, static_cast<const uint8_t *>(vtbl) + 3 * sizeof(void *), sizeof(void *));

    tt::Box<tt::TryBuf> acc;
    if (!acc) {
        if (append) out.reset();
        return E_OUTOFMEMORY;
    }
    if (append && !out.empty()) acc->swap(out);

    constexpr size_t kChunk = 16384u;
    struct ReadStage {
        ULONG got;
        uint8_t buf[1];
    };
    const size_t chunk_cap = max_bytes < kChunk ? (size_t)max_bytes : kChunk;
    auto *st = static_cast<ReadStage *>(tt_heap_alloc(offsetof(ReadStage, buf) + chunk_cap, false));
    if (!st) return E_OUTOFMEMORY;
    tt::UnwindUndo st_undo(st, tt_heap_free);

    uint64_t done = 0;
    HRESULT res = S_OK;
    while (done < max_bytes) {
        uint64_t rem = max_bytes - done;
        ULONG want = rem < chunk_cap ? (ULONG)rem : (ULONG)chunk_cap;
        st->got = 0;
        HRESULT hr = E_FAIL;
        {
            tt::AppCall ac;
            hr = read_fn(stm, st->buf, want, &st->got);
        }
        if (hr < 0) { res = hr; break; }
        ULONG got = st->got;
        if (got > want) { res = E_FAIL; break; }
        if (got && !acc->append(st->buf, got)) { res = E_OUTOFMEMORY; break; }
        done += got;
        if (got == 0 || hr == S_FALSE) break;
    }

    st_undo.end();
    tt_heap_free(st);
    if (res >= 0) out.swap(*acc);
    return res;
}

static inline HRESULT tt_istream_write_all(void *stm, const void *data, size_t len, uint64_t *written_total = nullptr)
{
    if (!stm || !tt_probe_com_slots(stm, { 4 })) return E_POINTER;
    if (len == 0) return S_OK;

    const void *vtbl = nullptr;
    memcpy(&vtbl, stm, sizeof(void *));
    using write_fn_t = HRESULT (WINAPI *)(void *, const void *, ULONG, ULONG *);
    write_fn_t write_fn = nullptr;
    memcpy(&write_fn, static_cast<const uint8_t *>(vtbl) + 4 * sizeof(void *), sizeof(void *));

    constexpr size_t kChunk = 16384u;
    struct WriteStage {
        ULONG put;
        uint8_t buf[1];
    };
    const size_t chunk_cap = len < kChunk ? len : kChunk;
    auto *st = static_cast<WriteStage *>(tt_heap_alloc(offsetof(WriteStage, buf) + chunk_cap, false));
    if (!st) return E_OUTOFMEMORY;
    tt::UnwindUndo st_undo(st, tt_heap_free);

    const uint8_t *p = static_cast<const uint8_t *>(data);
    size_t off = 0;
    HRESULT res = S_OK;
    while (off < len) {
        ULONG n = (ULONG)((len - off) < chunk_cap ? (len - off) : chunk_cap);
        memcpy(st->buf, p + off, n);
        ULONG sub = 0;
        while (sub < n) {
            st->put = 0;
            HRESULT hr = E_FAIL;
            {
                tt::AppCall ac;
                hr = write_fn(stm, st->buf + sub, n - sub, &st->put);
            }
            if (hr < 0) { res = hr; break; }
            ULONG put = st->put;
            if (!put || put > n - sub) { res = E_FAIL; break; }
            sub += put;
            if (written_total) *written_total += put;
        }
        if (res < 0) break;
        off += n;
    }

    st_undo.end();
    tt_heap_free(st);
    return res;
}
