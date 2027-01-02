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
#include "guest_copy.h"
#include "try_alloc.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static inline HRESULT tt_istream_read_all(void *stm, tt::TryBuf &out, uint64_t max_bytes = ~0ull, bool append = false,
                                          size_t slot = 3, bool clamp_overread = false)
{
    if (!append) out.reset();
    void *fn_ptr = nullptr;
    if (!stm || !tt_peek_com_slot(stm, slot, &fn_ptr)) {
        if (append) out.reset();
        return E_POINTER;
    }
    if (max_bytes == 0) return S_OK;

    using read_fn_t = HRESULT (WINAPI *)(void *, void *, ULONG, ULONG *);
    auto read_fn = reinterpret_cast<read_fn_t>(fn_ptr);

    tt::Box<tt::TryBuf> acc;
    if (!acc) {
        if (append) out.reset();
        return E_OUTOFMEMORY;
    }
    if (append && !out.empty()) acc->swap(out);

    constexpr size_t kChunk = 16384u;
    const size_t chunk_cap = max_bytes < kChunk ? (size_t)max_bytes : kChunk;
    const size_t count_off = (chunk_cap + 7u) & ~(size_t)7u;
    auto *buf = static_cast<uint8_t *>(tt_heap_alloc(count_off + sizeof(ULONG), false));
    if (!buf) return E_OUTOFMEMORY;
    auto *got_p = reinterpret_cast<ULONG *>(buf + count_off);
    tt::UnwindUndo st_undo(buf, tt_heap_free);

    uint64_t done = 0;
    HRESULT res = S_OK;
    while (done < max_bytes) {
        uint64_t rem = max_bytes - done;
        ULONG want = rem < chunk_cap ? (ULONG)rem : (ULONG)chunk_cap;
        *got_p = 0;
        HRESULT hr = E_FAIL;
        {
            tt::AppCall ac;
            hr = read_fn(stm, buf, want, got_p);
        }
        if (hr < 0) { res = hr; break; }
        ULONG got = *got_p;
        if (got > want) {
            if (!clamp_overread) { res = E_FAIL; break; }
            got = want;
        }
        if (got && !acc->append(buf, got)) { res = E_OUTOFMEMORY; break; }
        done += got;
        if (got == 0 || hr == S_FALSE) break;
    }

    st_undo.end();
    tt_heap_free(buf);
    if (res >= 0) out.swap(*acc);
    return res;
}

static inline HRESULT tt_istream_write_all(void *stm, const void *data, size_t len, uint64_t *written_total = nullptr,
                                           size_t slot = 4)
{
    void *fn_ptr = nullptr;
    if (!stm || !tt_peek_com_slot(stm, slot, &fn_ptr)) return E_POINTER;
    if (len == 0) return S_OK;

    using write_fn_t = HRESULT (WINAPI *)(void *, const void *, ULONG, ULONG *);
    auto write_fn = reinterpret_cast<write_fn_t>(fn_ptr);

    constexpr size_t kChunk = 16384u;
    const size_t chunk_cap = len < kChunk ? len : kChunk;
    const size_t count_off = (chunk_cap + 7u) & ~(size_t)7u;
    auto *buf = static_cast<uint8_t *>(tt_heap_alloc(count_off + sizeof(ULONG), false));
    if (!buf) return E_OUTOFMEMORY;
    auto *put_p = reinterpret_cast<ULONG *>(buf + count_off);
    tt::UnwindUndo st_undo(buf, tt_heap_free);

    const uint8_t *p = static_cast<const uint8_t *>(data);
    size_t off = 0;
    HRESULT res = S_OK;
    while (off < len) {
        ULONG n = (ULONG)((len - off) < chunk_cap ? (len - off) : chunk_cap);
        memcpy(buf, p + off, n);
        ULONG sub = 0;
        while (sub < n) {
            *put_p = 0;
            HRESULT hr = E_FAIL;
            {
                tt::AppCall ac;
                hr = write_fn(stm, buf + sub, n - sub, put_p);
            }
            if (hr < 0) { res = hr; break; }
            ULONG put = *put_p;
            if (!put || put > n - sub) { res = E_FAIL; break; }
            sub += put;
            if (written_total) *written_total += put;
        }
        if (res < 0) break;
        off += n;
    }

    st_undo.end();
    tt_heap_free(buf);
    return res;
}

static inline HRESULT tt_istream_read_exact(void *stm, void *dst, size_t len, size_t *got_out = nullptr,
                                            HRESULT short_hr = E_FAIL, bool dst_is_guest = false,
                                            bool check_iunk = false, bool allow_partial_loop = true,
                                            size_t slot = 3, bool clamp_overread = false)
{
    if (got_out) *got_out = 0;
    void *fn_ptr = nullptr;
    if (!stm || !tt_peek_com_slot(stm, slot, &fn_ptr, check_iunk)) return E_POINTER;

    using read_fn_t = HRESULT (WINAPI *)(void *, void *, ULONG, ULONG *);
    auto read_fn = reinterpret_cast<read_fn_t>(fn_ptr);

    constexpr size_t kChunk = 16384u;
    const size_t chunk_cap = len == 0 ? 1u : (len < kChunk ? len : kChunk);
    const size_t count_off = (chunk_cap + 7u) & ~(size_t)7u;
    auto *buf = static_cast<uint8_t *>(tt_heap_alloc(count_off + sizeof(ULONG), false));
    if (!buf) return E_OUTOFMEMORY;
    auto *got_p = reinterpret_cast<ULONG *>(buf + count_off);
    tt::UnwindUndo st_undo(buf, tt_heap_free);

    size_t done = 0;
    HRESULT res = S_OK;
    const HRESULT bad_got_hr = short_hr < 0 ? short_hr : E_FAIL;
    if (len == 0) {
        *got_p = 0;
        HRESULT hr = E_FAIL;
        {
            tt::AppCall ac;
            hr = read_fn(stm, buf, 0, got_p);
        }
        if (hr < 0) res = hr;
        else if (*got_p != 0) res = bad_got_hr;
    } else {
        uint8_t *out = static_cast<uint8_t *>(dst);
        while (done < len) {
            size_t rem = len - done;
            ULONG want = (ULONG)(rem < chunk_cap ? rem : chunk_cap);
            *got_p = 0;
            HRESULT hr = E_FAIL;
            {
                tt::AppCall ac;
                hr = read_fn(stm, buf, want, got_p);
            }
            if (hr < 0) { res = hr; break; }
            ULONG got = *got_p;
            if (got > want) {
                if (!clamp_overread) { res = bad_got_hr; break; }
                got = want;
            }
            if (got) {
                if (dst_is_guest) {
                    if (!tt_poke_copy(out + done, buf, got)) { res = E_POINTER; break; }
                } else {
                    memcpy(out + done, buf, got);
                }
                done += got;
            }
            if (got == 0 || hr == S_FALSE || !allow_partial_loop) {
                if (done < len) res = short_hr;
                break;
            }
        }
    }
    if (got_out) *got_out = done;
    st_undo.end();
    tt_heap_free(buf);
    return res;
}

static inline HRESULT tt_istream_write_exact(void *stm, const void *src, size_t len, size_t *put_out = nullptr,
                                             HRESULT short_hr = E_FAIL, bool src_is_guest = false,
                                             bool check_iunk = false, size_t slot = 4,
                                             bool allow_partial_loop = true)
{
    if (put_out) *put_out = 0;
    void *fn_ptr = nullptr;
    if (!stm || !tt_peek_com_slot(stm, slot, &fn_ptr, check_iunk)) return E_POINTER;

    using write_fn_t = HRESULT (WINAPI *)(void *, const void *, ULONG, ULONG *);
    auto write_fn = reinterpret_cast<write_fn_t>(fn_ptr);

    constexpr size_t kChunk = 16384u;
    const size_t chunk_cap = len == 0 ? 1u : (len < kChunk ? len : kChunk);
    const size_t count_off = (chunk_cap + 7u) & ~(size_t)7u;
    auto *buf = static_cast<uint8_t *>(tt_heap_alloc(count_off + sizeof(ULONG), false));
    if (!buf) return E_OUTOFMEMORY;
    auto *put_p = reinterpret_cast<ULONG *>(buf + count_off);
    tt::UnwindUndo st_undo(buf, tt_heap_free);

    size_t done = 0;
    HRESULT res = S_OK;
    const HRESULT fail_short_hr = short_hr < 0 ? short_hr : E_FAIL;
    if (len == 0) {
        *put_p = 0;
        HRESULT hr = E_FAIL;
        {
            tt::AppCall ac;
            hr = write_fn(stm, buf, 0, put_p);
        }
        if (hr < 0) res = hr;
        else if (*put_p != 0) res = fail_short_hr;
    } else {
        const uint8_t *p = static_cast<const uint8_t *>(src);
        while (done < len) {
            ULONG n = (ULONG)((len - done) < chunk_cap ? (len - done) : chunk_cap);
            if (src_is_guest) {
                if (!tt_peek_copy(buf, p + done, n)) { res = E_POINTER; break; }
            } else {
                memcpy(buf, p + done, n);
            }
            ULONG sub = 0;
            bool stopped_short = false;
            while (sub < n) {
                *put_p = 0;
                HRESULT hr = E_FAIL;
                {
                    tt::AppCall ac;
                    hr = write_fn(stm, buf + sub, n - sub, put_p);
                }
                if (hr < 0) { res = hr; break; }
                ULONG put = *put_p;
                if (put > n - sub) { res = fail_short_hr; break; }
                sub += put;
                done += put;
                if (put == 0 || !allow_partial_loop) {
                    if (sub < n) { res = short_hr; stopped_short = true; }
                    break;
                }
            }
            if (res < 0 || stopped_short) break;
        }
    }
    if (put_out) *put_out = done;
    st_undo.end();
    tt_heap_free(buf);
    return res;
}

static inline HRESULT tt_istream_stat(void *stm, void *out, size_t out_sz, DWORD flags = 1 /* STATFLAG_NONAME */,
                                      bool check_iunk = false)
{
    void *fn_ptr = nullptr;
    if (!stm || !out || !out_sz || !tt_peek_com_slot(stm, 12, &fn_ptr, check_iunk)) return E_POINTER;

    using stat_fn_t = HRESULT (WINAPI *)(void *, void *, DWORD);
    auto stat_fn = reinterpret_cast<stat_fn_t>(fn_ptr);

    void *st = tt_heap_alloc(out_sz, true);
    if (!st) return E_OUTOFMEMORY;
    tt::UnwindUndo st_undo(st, tt_heap_free);
    HRESULT hr = E_FAIL;
    {
        tt::AppCall ac;
        hr = stat_fn(stm, st, flags);
    }
    if (hr >= 0) memcpy(out, st, out_sz);
    st_undo.end();
    tt_heap_free(st);
    return hr;
}

static inline HRESULT tt_istream_seek(void *stm, int64_t off, DWORD origin, uint64_t *newpos_out = nullptr,
                                      bool check_iunk = false)
{
    void *fn_ptr = nullptr;
    if (!stm || !tt_peek_com_slot(stm, 5, &fn_ptr, check_iunk)) return E_POINTER;

    using seek_fn_t = HRESULT (WINAPI *)(void *, int64_t, DWORD, uint64_t *);
    auto seek_fn = reinterpret_cast<seek_fn_t>(fn_ptr);

    if (!newpos_out) {
        tt::AppCall ac;
        return seek_fn(stm, off, origin, nullptr);
    }
    auto *st = static_cast<uint64_t *>(tt_heap_alloc(sizeof(uint64_t), true));
    if (!st) return E_OUTOFMEMORY;
    tt::UnwindUndo st_undo(st, tt_heap_free);
    HRESULT hr = E_FAIL;
    {
        tt::AppCall ac;
        hr = seek_fn(stm, off, origin, st);
    }
    if (hr >= 0) *newpos_out = *st;
    st_undo.end();
    tt_heap_free(st);
    return hr;
}

/* Guest-safe IMFByteStream helpers (vtable slot 9 = Read, slot 12 = Write). */
static inline HRESULT tt_bytestream_read_all(void *bs, tt::TryBuf &out, uint64_t max_bytes = ~0ull, bool append = false,
                                             bool clamp_overread = false)
{
    return tt_istream_read_all(bs, out, max_bytes, append, 9, clamp_overread);
}
static inline HRESULT tt_bytestream_write_all(void *bs, const void *data, size_t len, uint64_t *written_total = nullptr)
{
    return tt_istream_write_all(bs, data, len, written_total, 12);
}
static inline HRESULT tt_bytestream_read_exact(void *bs, void *dst, size_t len, size_t *got_out = nullptr,
                                               HRESULT short_hr = E_FAIL, bool dst_is_guest = false,
                                               bool check_iunk = false, bool allow_partial_loop = true,
                                               bool clamp_overread = false)
{
    return tt_istream_read_exact(bs, dst, len, got_out, short_hr, dst_is_guest, check_iunk, allow_partial_loop, 9,
                                 clamp_overread);
}
static inline HRESULT tt_bytestream_write_exact(void *bs, const void *src, size_t len, size_t *put_out = nullptr,
                                                HRESULT short_hr = E_FAIL, bool src_is_guest = false,
                                                bool check_iunk = false)
{
    return tt_istream_write_exact(bs, src, len, put_out, short_hr, src_is_guest, check_iunk, 12);
}
