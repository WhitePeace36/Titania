/*
 * ole32 structured storage on compound files (the engine: src/cfb.h).
 *
 *  - StgCreateDocfile, StgOpenStorage, StgCreateStorageEx / StgOpenStorageEx (STGFMT_STORAGE,
 *    STGFMT_DOCFILE, STGFMT_ANY; 512- or 4096-byte sectors), StgIsStorageFile, StgIsStorageILockBytes,
 *    StgCreateDocfileOnILockBytes / StgOpenStorageOnILockBytes, StgSetTimes.
 *  - IStorage / IStream / IEnumSTATSTG. One Doc per opened root: its lock serialises every call on
 *    the root and everything opened below it. A transacted storage is an Overlay (copy on write) of
 *    its element in the parent's view; Commit applies it, Revert drops it, and the root's Commit
 *    then writes the file's metadata. Direct mode writes stream data at once and the metadata on
 *    Commit or the root's last Release.
 *  - Object lifetime follows Windows: releasing a storage reverts everything opened below it
 *    (STG_E_REVERTED), as do destroying, overwriting or reverting the element; an element is open
 *    once at a time (STG_E_ACCESSDENIED); children open with STGM_SHARE_EXCLUSIVE and no more access
 *    than their parent.
 *  - Files: CreateFileW with the STGM share mode as the file's share mode, so STG_E_SHAREVIOLATION
 *    holds across handles and processes. STGM_DELETEONRELEASE deletes the file on the last Release,
 *    STGM_CONVERT wraps an existing file's bytes in a "\1CONTENTS" stream (STG_S_CONVERTED).
 */
#include "ole32_storage.h"
#include "util/box_vec.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/host_io.h"
#include "util/istream_read.h"
#include "util/keep_errno.h"
#include "util/live_com.h"
#include "util/fiber_tls.h"
#include "util/call_refs.h"
#include "util/unwind_undo.h"
#include "util/stream_copy.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include <linux/futex.h>
#include <pthread.h>
#include <string.h>
#include <sys/syscall.h>
#include <unordered_set>
#include <unistd.h>
extern bool tt_thread_tid_stopped(pid_t tid, bool suspended_too);
#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <list>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

using namespace tt_stg;
using cfb::ustr;

#define K32(name, ...) using name##_t = __VA_ARGS__; static void *name##_slot_; const name##_t name##_ = (name##_t)tt_cached_builtin(&name##_slot_, "kernel32", #name)

namespace {

struct OVERLAPPED_ { ULONG_PTR Internal, InternalHigh; DWORD Offset, OffsetHigh; HANDLE hEvent; };

HRESULT stg_from_win32(DWORD e)
{
    switch (e) {
    case 2: return cfb::STG_E_FILENOTFOUND;
    case 3: return cfb::STG_E_PATHNOTFOUND;
    case 5: return cfb::STG_E_ACCESSDENIED;
    case 32: return cfb::STG_E_SHAREVIOLATION;
    case 33: return cfb::STG_E_LOCKVIOLATION;
    case 80: case 183: return cfb::STG_E_FILEALREADYEXISTS;
    case 112: return cfb::STG_E_MEDIUMFULL;
    case 123: case 161: return cfb::STG_E_INVALIDNAME;
    case 8: case 14: return cfb::STG_E_INSUFFICIENTMEMORY;
    default: return e ? (HRESULT)(0x80030000u | (e & 0xFFFF)) : E_FAIL;
    }
}
DWORD last_error() { K32(GetLastError, DWORD (WINAPI *)()); return GetLastError_(); }

/* ------------------------------------------------------------------ backings */

struct FileBacking final : cfb::Backing {
    HANDLE h;
    DWORD ole_locks[8] = {};
    int n_ole_locks = 0;
    explicit FileBacking(HANDLE f) : h(f) {}
    ~FileBacking() override { close(); }
    void unlock_ole_locks()
    {
        if (!h || !n_ole_locks) { n_ole_locks = 0; return; }
        tt::KeepErrno keep_errno;
        K32(UnlockFileEx, BOOL (WINAPI *)(HANDLE, DWORD, DWORD, DWORD, OVERLAPPED_ *));
        for (int i = 0; i < n_ole_locks; i++) {
            OVERLAPPED_ ov = {};
            ov.Offset = ole_locks[i];
            UnlockFileEx_(h, 0, 1, 0, &ov);
        }
        n_ole_locks = 0;
    }
    /* Windows OLE structured storage byte-range locking (0x7FFFFF00..0x7FFFFFFF) */
    HRESULT acquire_ole_locks(DWORD mode)
    {
        tt::KeepErrno keep_errno;
        static constexpr DWORD L_PRIORITY    = 0x7FFFFF58u;
        static constexpr DWORD L_NOSNAPSHOT  = 0x7FFFFF6Cu;
        static constexpr DWORD L_COMMIT      = 0x7FFFFF80u;
        static constexpr DWORD L_PRIO_COMMIT = 0x7FFFFF81u;
        static constexpr DWORD L_READ        = 0x7FFFFF93u;
        static constexpr DWORD L_WRITE       = 0x7FFFFFA7u;
        static constexpr DWORD L_DENY_READ   = 0x7FFFFFBBu;
        static constexpr DWORD L_DENY_WRITE  = 0x7FFFFFCFu;
        static constexpr DWORD L_SLOTS       = 20u;
        K32(LockFileEx, BOOL (WINAPI *)(HANDLE, DWORD, DWORD, DWORD, DWORD, OVERLAPPED_ *));
        K32(UnlockFileEx, BOOL (WINAPI *)(HANDLE, DWORD, DWORD, DWORD, OVERLAPPED_ *));
        auto try_lock = [&](DWORD off, DWORD len, DWORD flags = 3 /* EXCLUSIVE | FAIL_IMMEDIATELY */) -> bool {
            OVERLAPPED_ ov = {};
            ov.Offset = off;
            return LockFileEx_(h, flags, 0, len, 0, &ov) != 0;
        };
        auto unlock_one = [&](DWORD off, DWORD len) {
            OVERLAPPED_ ov = {};
            ov.Offset = off;
            UnlockFileEx_(h, 0, len, 0, &ov);
        };
        /* (a shared lock: it finds the exclusive ones just the same, but others go on reading and looking meanwhile) */
        auto region_free = [&](DWORD off, DWORD len) -> bool {
            if (!try_lock(off, len, 1 /* FAIL_IMMEDIATELY */)) return false;
            unlock_one(off, len);
            return true;
        };
        auto take_slot = [&](DWORD off, DWORD len) -> bool {
            for (DWORD i = 0; i < len; i++) {
                if (try_lock(off + i, 1)) {
                    if (n_ole_locks < 8) ole_locks[n_ole_locks++] = off + i;
                    return true;
                }
            }
            return false;
        };
        auto conflict_hr = [&]() -> HRESULT {
            return !region_free(L_PRIORITY, L_SLOTS) ? cfb::STG_E_LOCKVIOLATION : cfb::STG_E_SHAREVIOLATION;
        };

        if (mode & 0x00040000u /* STGM_PRIORITY */) {
            if (!region_free(L_COMMIT, 1) || !region_free(L_DENY_READ, L_SLOTS)) return conflict_hr();
            if (!take_slot(L_PRIORITY, L_SLOTS) || !take_slot(L_READ, L_SLOTS)) {
                unlock_ole_locks();
                return cfb::STG_E_LOCKVIOLATION;
            }
            /* second concurrent STGM_PRIORITY shares the commit-block byte with the first */
            take_slot(L_PRIO_COMMIT, 1);
            return S_OK;
        }
        DWORD acc = mode & 3u;
        DWORD sh = mode & 0x70u;
        if (mode & 0x00200000u /* STGM_NOSNAPSHOT */) {
            if (sh == 0x30 /* DENY_READ */) sh = 0x10 /* EXCLUSIVE */;
            else if (sh != 0x10 /* EXCLUSIVE */) sh = 0x20 /* DENY_WRITE */;
        }
        bool want_read  = (acc == 0 || acc == 2);
        bool want_write = (acc == 1 || acc == 2);
        bool deny_read  = (sh == 0x10 /* EXCLUSIVE */ || sh == 0x30 /* DENY_READ */);
        bool deny_write = (sh == 0x10 /* EXCLUSIVE */ || sh == 0x20 /* DENY_WRITE */);
        if ((want_read  && !region_free(L_DENY_READ,  L_SLOTS)) ||
            (want_write && !region_free(L_DENY_WRITE, L_SLOTS)) ||
            (deny_read  && !region_free(L_READ,       L_SLOTS)) ||
            (deny_write && !region_free(L_WRITE,      L_SLOTS)))
            return conflict_hr();
        /* Direct STGM_READ | STGM_SHARE_DENY_WRITE relies on OS file sharing and holds no byte-range locks on Windows. */
        if (acc == 0 && sh == 0x20 && !(mode & STGM_TRANSACTED) && !(mode & 0x00200000u))
            return S_OK;
        if (acc == 0 && sh == 0x10) {
            /* Windows STGM_READ | STGM_SHARE_EXCLUSIVE checks the full lock region outside RANGELOCK_CHECKLOCKS (0x7FFFFF92) */
            if (!region_free(0u, 0x7FFFFF92u) || !region_free(0x7FFFFF93u, 0x6Du))
                return cfb::STG_E_LOCKVIOLATION;
        }
        if (((mode & 0x00200000u) && !take_slot(L_NOSNAPSHOT, L_SLOTS)) ||
            (want_read  && !take_slot(L_READ,       L_SLOTS)) ||
            (want_write && !take_slot(L_WRITE,      L_SLOTS)) ||
            (deny_read  && !take_slot(L_DENY_READ,  L_SLOTS)) ||
            (deny_write && !take_slot(L_DENY_WRITE, L_SLOTS))) {
            unlock_ole_locks();
            return cfb::STG_E_LOCKVIOLATION;
        }
        return S_OK;
    }
    void close() { tt::KeepErrno keep_errno; unlock_ole_locks(); K32(CloseHandle, BOOL (WINAPI *)(HANDLE)); if (h) CloseHandle_(h); h = nullptr; }
    HRESULT read(uint64_t off, void *buf, size_t n, size_t *got) override
    {
        tt::KeepErrno keep_errno;
        *got = 0;
        while (n) {
            OVERLAPPED_ ov = {}; ov.Offset = (DWORD)off; ov.OffsetHigh = (DWORD)(off >> 32);
            DWORD k = (DWORD)std::min<size_t>(n, 1u << 30), r = 0;
            if (!tt_file_read_host(h, buf, k, &r, &ov)) { DWORD e = last_error(); if (e == 38 /* ERROR_HANDLE_EOF */) return S_OK; return cfb::STG_E_READFAULT; }
            if (!r) return S_OK;
            *got += r; off += r; n -= r; buf = (uint8_t *)buf + r;
        }
        return S_OK;
    }
    HRESULT write(uint64_t off, const void *buf, size_t n) override
    {
        tt::KeepErrno keep_errno;
        while (n) {
            OVERLAPPED_ ov = {}; ov.Offset = (DWORD)off; ov.OffsetHigh = (DWORD)(off >> 32);
            DWORD k = (DWORD)std::min<size_t>(n, 1u << 30), w = 0;
            if (!tt_file_write_host(h, buf, k, &w, &ov) || !w) { DWORD e = last_error(); return e == 112 ? cfb::STG_E_MEDIUMFULL : e == 5 ? cfb::STG_E_ACCESSDENIED : cfb::STG_E_WRITEFAULT; }
            off += w; n -= w; buf = (const uint8_t *)buf + w;
        }
        return S_OK;
    }
    HRESULT size(uint64_t *n) override
    {
        tt::KeepErrno keep_errno;
        K32(GetFileSizeEx, BOOL (WINAPI *)(HANDLE, int64_t *));
        int64_t s = 0;
        if (!GetFileSizeEx_(h, &s)) return cfb::STG_E_READFAULT;
        *n = (uint64_t)s;
        return S_OK;
    }
    HRESULT set_size(uint64_t n) override
    {
        tt::KeepErrno keep_errno;
        K32(SetFilePointerEx, BOOL (WINAPI *)(HANDLE, int64_t, int64_t *, DWORD));
        K32(SetEndOfFile, BOOL (WINAPI *)(HANDLE));
        if (!SetFilePointerEx_(h, (int64_t)n, nullptr, 0) || !SetEndOfFile_(h)) return cfb::STG_E_MEDIUMFULL;
        return S_OK;
    }
    HRESULT flush() override
    {
        tt::KeepErrno keep_errno;
        /* a failed sync stops the commit before the header points at the new sectors */
        K32(FlushFileBuffers, BOOL (WINAPI *)(HANDLE));
        return FlushFileBuffers_(h) ? S_OK : cfb::STG_E_WRITEFAULT;
    }
};

struct LockBytesBacking final : cfb::Backing {
    ILockBytes *lb;
    bool own;   /* one of Titania's: the calls are none of the program */
    /* a call of the program is a tt::CallOut: a thread that was ended does not make it */
    template <class F> auto call(F f) { if (own) return f(); tt::CallOut app; return f(); }
    /* the program's end as Stat last said (refreshed whenever a read goes beyond it: it may grow); no ReadAt at or past
     * it, and none crossing it (bug: a FAT entry naming a sector past the end of the program's ILockBytes, or a short
     * last sector, read there; a program's ILockBytes over an array may assert on that, the Guild Wars 2 class) */
    uint64_t end = 0;
    bool end_known = false;
    bool locked = false;
    bool held = false;
    static bool lb_is_own(ILockBytes *l)
    {
        void *fn = nullptr;
        return tt_peek_com_slot(l, 3, &fn) && tt_code_is_titania(fn);
    }
    explicit LockBytesBacking(ILockBytes *l) : lb(l), own(lb_is_own(l))
    {
        if (own) { lb->AddRef(); held = true; }
        else held = tt::com_addref_safe(lb);
    }
    struct StageSlot { uint8_t *buf; uint64_t fiber; uintptr_t frame; };
    std::vector<StageSlot> io_stages;
    std::vector<StageSlot> stat_stages;
    uint8_t *acquire_stage(std::vector<StageSlot> &pool, size_t bytes, size_t *slot_idx, uintptr_t cur_frame)
    {
        uint64_t cur_fiber = tt_cur_fiber_id_get();
        for (size_t i = 0; i < pool.size(); i++) {
            if (pool[i].frame == 0 || pool[i].fiber != cur_fiber || pool[i].frame <= cur_frame) {
                pool[i].fiber = cur_fiber;
                pool[i].frame = cur_frame;
                *slot_idx = i;
                return pool[i].buf;
            }
        }
        if (!tt::try_vec_grow(pool, pool.size() + 1)) return nullptr;
        auto *buf = static_cast<uint8_t *>(tt_heap_alloc(bytes, false));
        if (!buf) return nullptr;
        *slot_idx = pool.size();
        pool.push_back({ buf, cur_fiber, cur_frame });
        return buf;
    }
    static void free_stages(std::vector<StageSlot> &pool)
    {
        for (auto &s : pool) if (s.buf) tt_heap_free(s.buf);
        pool.clear();
    }
    ~LockBytesBacking() override
    {
        free_stages(io_stages);
        free_stages(stat_stages);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<LockBytesBacking *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->locked || self->held) {
            tt::UnwindUndo retry(self, destroy);
            if (self->locked) {
                self->locked = false;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                self->call([&] { return self->lb->UnlockRegion(0x7FFFFF80ULL, 1, 2); });
            }
            if (self->held) {
                self->held = false;
                ILockBytes *l = self->lb;
                bool is_own = self->own;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (is_own) l->Release();
                else tt::com_release_safe(l);
            }
            retry.end();
        }
        delete self;
    }
    HRESULT stat_lb(STATSTG *out)
    {
        if (own) {
            STATSTG st = {};
            HRESULT hr = lb->Stat(&st, STATFLAG_NONAME);
            WCHAR *pwcs = hr >= 0 ? st.pwcsName : nullptr;
            if (hr >= 0) { *out = st; out->pwcsName = nullptr; }
            if (pwcs) tt_CoTaskMemFree(pwcs);
            return hr;
        }
        size_t slot = 0;
        auto *st = reinterpret_cast<STATSTG *>(acquire_stage(stat_stages, sizeof(STATSTG), &slot, (uintptr_t)__builtin_frame_address(0)));
        if (!st) return cfb::STG_E_INSUFFICIENTMEMORY;
        memset(st, 0, sizeof(STATSTG));
        HRESULT hr = call([&] { return lb->Stat(st, STATFLAG_NONAME); });
        WCHAR *pwcs = hr >= 0 ? st->pwcsName : nullptr;
        if (hr >= 0) { *out = *st; out->pwcsName = nullptr; }
        stat_stages[slot].frame = 0;
        if (pwcs) tt_CoTaskMemFree(pwcs);
        return hr;
    }
    HRESULT acquire_lock()
    {
        STATSTG st = {};
        if (stat_lb(&st) >= 0 && (st.grfLocksSupported & 2u /* LOCK_EXCLUSIVE */)) {
            HRESULT hr = call([&] { return lb->LockRegion(0x7FFFFF80ULL, 1, 2); });
            if (hr < 0) return hr;
            locked = true;
        }
        return S_OK;
    }
    bool supports_locking() const override { return locked; }
    HRESULT read(uint64_t off, void *buf, size_t n, size_t *got) override
    {
        *got = 0;
        if (!end_known || off > end || n > end - off) end_known = size(&end) >= 0;
        if (end_known) {
            if (off >= end) return S_OK;
            if (n > end - off) n = (size_t)(end - off);
        }
        if (!n) return S_OK;
        uint8_t *stage = nullptr;
        ULONG *stage_r = nullptr;
        size_t bcap = 0, slot = 0;
        if (!own) {
            bcap = 65536u;
            stage = acquire_stage(io_stages, bcap + sizeof(ULONG), &slot, (uintptr_t)__builtin_frame_address(0));
            if (!stage) return cfb::STG_E_INSUFFICIENTMEMORY;
            stage_r = reinterpret_cast<ULONG *>(stage + bcap);
        }
        HRESULT res = S_OK;
        while (n) {
            ULONG k = (ULONG)std::min<size_t>(n, own ? (size_t)(1u << 30) : bcap), r = 0;
            void *dst = own ? buf : (void *)stage;
            ULONG *pr = own ? &r : stage_r;
            *pr = 0;
            HRESULT hr = call([&] { return lb->ReadAt(off, dst, k, pr); });
            if (hr < 0) { res = hr; break; }
            r = *pr;
            if (r > k) r = k;
            if (!own && r) memcpy(buf, stage, r);
            *got += r; off += r; n -= r; buf = (uint8_t *)buf + r;
            if (!r || hr == S_FALSE || (!end_known && r < k)) break;   /* the end: no ReadAt at it (bug: one more, the Guild Wars 2 crash class) */
        }
        if (!own) io_stages[slot].frame = 0;
        return res;
    }
    HRESULT write(uint64_t off, const void *buf, size_t n) override
    {
        if (!n) return S_OK;
        uint8_t *stage = nullptr;
        ULONG *stage_w = nullptr;
        size_t bcap = 0, slot = 0;
        if (!own) {
            bcap = 65536u;
            stage = acquire_stage(io_stages, bcap + sizeof(ULONG), &slot, (uintptr_t)__builtin_frame_address(0));
            if (!stage) return cfb::STG_E_INSUFFICIENTMEMORY;
            stage_w = reinterpret_cast<ULONG *>(stage + bcap);
        }
        HRESULT res = S_OK;
        while (n) {
            ULONG k = (ULONG)std::min<size_t>(n, own ? (size_t)(1u << 30) : bcap), w = 0;
            if (!own) memcpy(stage, buf, k);
            const void *src = own ? buf : (const void *)stage;
            ULONG *pw = own ? &w : stage_w;
            *pw = 0;
            HRESULT hr = call([&] { return lb->WriteAt(off, src, k, pw); });
            if (hr < 0) { res = hr; break; }
            w = *pw;
            if (!w) { res = cfb::STG_E_WRITEFAULT; break; }
            if (w > k) w = k;
            off += w; n -= w; buf = (const uint8_t *)buf + w;
            if (end_known && off > end) end = off;
        }
        if (!own) io_stages[slot].frame = 0;
        return res;
    }
    HRESULT size(uint64_t *n) override
    {
        STATSTG st = {};
        HRESULT hr = stat_lb(&st);
        if (hr < 0) return hr;
        *n = st.cbSize;
        return S_OK;
    }
    HRESULT set_size(uint64_t n) override { end_known = false; return call([&] { return lb->SetSize(n); }); }
    HRESULT flush() override { return call([&] { return lb->Flush(); }); }
};

/* ------------------------------------------------------------------ documents, scopes */

/* writes through to b and can take them back (a full disk refuses only new sectors, so the old ones can be written) */
struct KeepOld final : cfb::Backing {
    struct Was { uint64_t off; std::vector<uint8_t> bytes; };
    cfb::File &f;
    cfb::Backing *b;
    std::vector<Was> was;
    uint64_t old_size = 0;   /* 0: nothing is kept (a commit to new sectors) */
    cfb::Overlay *ov;
    bool *broken;            /* Doc::broken */
    std::vector<uint32_t> gens = f.gens(), nodes = ov->saved();
    KeepOld(cfb::File &x, cfb::Overlay *o, bool *br) : f(x), b(x.bk), ov(o), broken(br) { f.bk = this; }
    /* the commit has failed: nothing half applied stays, the file holds the old version. Broken, everything is reverted, when
     * it cannot be read, or when the program's ILockBytes leaves this with an exception too */
    void undo()
    {
        *broken = true;
        f.bk = b;
        put_back();
        if (f.reload(gens) >= 0) { ov->undo(nodes); *broken = false; }
    }
    static void left(void *p)   /* the program's ILockBytes leaves the commit with an exception */
    {
        auto *k = static_cast<KeepOld *>(p);
        if (!k || tt_unwind_ending) return;   /* (the thread ends in the program's ILockBytes: the document is broken) */
        k->undo();
        delete k;
    }
    HRESULT keep(uint64_t off, uint64_t n)
    {
        if (off >= old_size || !n) return S_OK;
        size_t len = (size_t)std::min<uint64_t>(n, old_size - off);
        std::vector<uint8_t> v;
        if (!tt::try_vec_grow(v, len)) return cfb::STG_E_INSUFFICIENTMEMORY;
        v.resize(len);
        size_t got = 0;
        HRESULT hr = b->read(off, v.data(), v.size(), &got);
        if (hr < 0) return hr;
        v.resize(got);
        if (!tt::try_vec_grow(was, was.size() + 1)) return cfb::STG_E_INSUFFICIENTMEMORY;
        was.push_back({ off, std::move(v) });
        return S_OK;
    }
    void put_back()
    {
        if (was.empty()) return;
        for (; !was.empty(); was.pop_back()) if (!was.back().bytes.empty()) b->write(was.back().off, was.back().bytes.data(), was.back().bytes.size());
        b->flush();
    }
    HRESULT read(uint64_t off, void *buf, size_t n, size_t *got) override { return b->read(off, buf, n, got); }
    HRESULT write(uint64_t off, const void *buf, size_t n) override { HRESULT hr = keep(off, n); return hr < 0 ? hr : b->write(off, buf, n); }
    HRESULT size(uint64_t *n) override { return b->size(n); }
    HRESULT set_size(uint64_t n) override { HRESULT hr = n < old_size ? keep(n, old_size - n) : S_OK; return hr < 0 ? hr : b->set_size(n); }
    HRESULT flush() override { return b->flush(); }
    bool supports_locking() const override { return b->supports_locking(); }
};

/* a storage object's lifetime as its children see it: releasing (or reverting) a storage reverts what is below */
struct Scope {
    bool alive = true;
    std::shared_ptr<Scope> up;
    std::unique_ptr<cfb::Overlay> ov;   /* a transacted storage's view */
    cfb::Tree *at_tree = nullptr;       /* the storage's element in its parent's view */
    uint32_t at_node = 0;
    /* the scopes above that only this one keeps go one after the other: each in the destructor of the one below overflowed the stack */
    ~Scope() { while (up && up.use_count() == 1) up = std::shared_ptr<Scope>(std::move(up->up)); }
    bool ok() const { for (const Scope *s = this; s; s = s->up.get()) if (!s->alive) return false; return true; }
};

struct ElemRef {
    std::shared_ptr<Scope> in;        /* the parent's scope (null: a root) */
    cfb::Tree *tree = nullptr;        /* the element in the parent's view */
    uint32_t node = 0, gen = 0;
    bool valid() const { return (!in || in->ok()) && tree->alive(node, gen); }
};

class Storage;
struct Copied {
    ElemRef src;
    Storage *by;                        /* held */
    const void *thread = nullptr;       /* fiber token in the copy (null as soon as it ends) */
    pid_t tid = 0;                      /* originating OS TID (for same-thread cross-fiber & off-fiber exit checks) */
    void in(const void *t, pid_t owner_tid = 0)
    {
        __atomic_store_n(&tid, owner_tid, __ATOMIC_RELAXED);
        __atomic_store_n(&thread, t, __ATOMIC_SEQ_CST);
    }
    const void *in() const { return __atomic_load_n(&thread, __ATOMIC_SEQ_CST); }
    pid_t owner_tid() const { return __atomic_load_n(&tid, __ATOMIC_ACQUIRE); }
};
struct Doc {
    LONG refs = 1;
    tt::CallMutex lock;
    std::unique_ptr<cfb::Backing> bk;
    void (*bk_destroy)(void *) = nullptr;
    cfb::File file;
    ustr path;                          /* file-based: the full path */
    bool del_on_release = false, simple = false, closed = false;
    bool broken = false;                /* half changed for good (a failed commit could not read the file back, a thread was
                                         * ended in the program's ILockBytes): all is reverted */
    std::vector<ElemRef *> open;        /* opened elements (not roots) */
    std::list<Copied> copying;          /* through a program's IStorage, which may lead back into this file */
    uint32_t copies_ended = 0;          /* futex (Storage::after_copies) */
    Doc *next_retired = nullptr;
    void ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    static void retire_self_at_end(void *p);
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Doc *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->bk_destroy && self->bk) {
            tt::UnwindUndo retry(self, destroy);
            tt::UnwindUndo end_retire(nullptr, retire_self_at_end, /*at_end=*/true);
            void (*fn)(void *) = nullptr;
            void *raw = nullptr;
            {
                tt::NoStop ns;
                fn = self->bk_destroy;
                self->bk_destroy = nullptr;
                raw = self->bk.release();
                end_retire.held(self);
            }
            fn(raw);
            {
                tt::NoStop ns;
                end_retire.held(nullptr);
                end_retire.end();
                retry.end();
            }
        }
        delete self;
    }
    void unref()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) return;
        destroy(this);
    }
    bool is_open(cfb::Tree *t, uint32_t n)
    {
        for (ElemRef *e : open) if (e->tree == t && e->node == n && e->valid()) return true;
        return false;
    }
    void forget(ElemRef *e) { open.erase(std::remove(open.begin(), open.end(), e), open.end()); }
    ~Doc() = default;
};
static Doc *g_retired_docs = nullptr;
static WINAPI __attribute__((noinline, cold)) void ole32_drain_retired_docs_slow(void);
static inline void ole32_drain_retired_docs(void)
{
    if (__builtin_expect(__atomic_load_n(&g_retired_docs, __ATOMIC_ACQUIRE) != nullptr, 0))
        ole32_drain_retired_docs_slow();
}
static void doc_unref_at_end(void *x)
{
    auto *d = static_cast<Doc *>(x);
    if (!d) return;
    if (__atomic_sub_fetch(&d->refs, 1, __ATOMIC_ACQ_REL) != 0) return;
    Doc *head = __atomic_load_n(&g_retired_docs, __ATOMIC_RELAXED);
    do { d->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_docs, &head, d, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
void Doc::retire_self_at_end(void *p)
{
    auto *d = static_cast<Doc *>(p);
    if (!d || !tt_unwind_ending) return;
    Doc *head = __atomic_load_n(&g_retired_docs, __ATOMIC_RELAXED);
    do { d->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_docs, &head, d, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static void ole32_repush_docs(void *p)
{
    auto *list = static_cast<Doc *>(p);
    if (!list) return;
    Doc *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    Doc *head = __atomic_load_n(&g_retired_docs, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_docs, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static WINAPI __attribute__((noinline, cold)) void ole32_drain_retired_docs_slow(void)
{
    if (!__atomic_load_n(&g_retired_docs, __ATOMIC_ACQUIRE)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo repush_u(nullptr, ole32_repush_docs, /*at_end=*/true);
    Doc *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_docs, (Doc *)nullptr, __ATOMIC_ACQ_REL);
        repush_u.held(list);
    }
    while (list) {
        Doc *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush_u.held(list);
            cur->next_retired = nullptr;
        }
        Doc::destroy(cur);
    }
    repush_u.end();
}

/* A thread that is ended in a call finishes it first, the document is half changed until then. It cannot when it is in,
 * or gets to, a method of the program's ILockBytes: then the document is broken. */
void doc_drop(void *p)
{
    Doc *d = (Doc *)p;
    if (!d) return;
    if (tt_unwind_ending && tt::entry_marked()) d->broken = true;
    d->file.interrupted();
    tt::unlock_held(&d->lock);
}
struct Lock {
    Doc *d;
    tt::CallEntry entry;
    __attribute__((always_inline)) explicit Lock(Doc *x) : d(x), entry(doc_drop) { entry.lock(&x->lock, x); }
    __attribute__((always_inline)) ~Lock() { entry.unlock(&d->lock); }
    Lock(const Lock &) = delete;
    Lock &operator=(const Lock &) = delete;
};
/* two documents in address order (copies between files) */
struct Lock2 {
    Doc *d, *d2;   /* d2: null, one document */
    tt::CallEntry a, b;
    __attribute__((always_inline)) Lock2(Doc *x, Doc *y)
        : d(x < y ? x : y), d2(x == y ? nullptr : x < y ? y : x), a(doc_drop), b(doc_drop)
    {
        a.lock(&d->lock, d, false);   /* (nothing is changed before both are held) */
        b.lock(d2 ? &d2->lock : nullptr, d2);
        a.mark();
    }
    __attribute__((always_inline)) ~Lock2() { b.unlock(d2 ? &d2->lock : nullptr); a.unlock(&d->lock); }
    Lock2(const Lock2 &) = delete;
    Lock2 &operator=(const Lock2 &) = delete;
};

ustr wstr(const WCHAR *s) { ustr r; if (s) while (*s) r += (char16_t)*s++; return r; }
bool read_wstr_safe(const WCHAR *s, ustr &out)
{
    return tt_peek_guest_wstr(s, out);
}
bool read_snb_safe(SNB snb, std::vector<ustr> &out)
{
    out.clear();
    if (!snb) return true;
    for (size_t i = 0; ; i++) {
        WCHAR *p = nullptr;
        if (!tt_peek_ptr(snb + i, (void **)&p)) return false;
        if (!p) return true;
        ustr nm;
        if (!read_wstr_safe(p, nm)) return false;
        if (!tt::try_vec_grow(out, out.size() + 1)) return false;
        out.push_back(std::move(nm));
    }
}
WCHAR *co_name(const ustr &s)
{
    WCHAR *r = (WCHAR *)tt_CoTaskMemAlloc((s.size() + 1) * sizeof(WCHAR));
    if (!r) return nullptr;
    memcpy(r, s.data(), s.size() * sizeof(WCHAR));
    r[s.size()] = 0;
    return r;
}
FILETIME_ ft(uint64_t v) { FILETIME_ f = { (DWORD)v, (DWORD)(v >> 32) }; return f; }
uint64_t ft64(const FILETIME_ &f) { return f.lo | (uint64_t)f.hi << 32; }
DWORD access(DWORD mode) { return mode & 3; }
bool can_write(DWORD mode) { return access(mode) == STGM_WRITE || access(mode) == STGM_READWRITE; }
bool can_read(DWORD mode) { return access(mode) != STGM_WRITE; }

/* the grfMode bits Windows knows */
constexpr DWORD KNOWN = 0x3 | 0x70 | STGM_PRIORITY | STGM_CREATE | STGM_CONVERT | STGM_TRANSACTED | STGM_NOSCRATCH |
                        STGM_NOSNAPSHOT | STGM_SIMPLE | STGM_DIRECT_SWMR | STGM_DELETEONRELEASE;

/* ------------------------------------------------------------------ IStream */

class Storage;
tt::ComPtr<Storage> as_ours(IStorage *s);
tt::ComPtr<Storage> behind(IStorage *s);
/* our own objects answer this private interface with themselves (CopyTo/MoveElementTo between them work on the trees) */
TT_GUID(IID_TitaniaSelf, 0x7469746e, 0x6961, 0x5354, 0x47, 0x00, 0x53, 0x45, 0x4c, 0x46, 0x00, 0x01);
}   /* namespace */
namespace tt_stg_dwl {
TT_GUID(IID_IDirectWriterLock_, 0x0E6D4D92, 0x6738, 0x11CF, 0x96, 0x08, 0x00, 0xAA, 0x00, 0x68, 0x0D, 0xB4);
struct IDirectWriterLock_ : tt::IUnknown {
    virtual HRESULT WINAPI WaitForWriteAccess(DWORD dwTimeout) = 0;
    virtual HRESULT WINAPI ReleaseWriteAccess() = 0;
    virtual HRESULT WINAPI HaveWriteAccess() = 0;
};
}   /* namespace tt_stg_dwl */
namespace {

void *stream_vtbl;

class Stream final : public tt::LiveCom<Stream, IStream> {
    LONG own_refs_ = 1;
public:
    static constexpr uint32_t MAGIC = 0x6D727453;   /* 'Strm' */
    uint32_t magic = MAGIC;
    Doc *doc;
    ElemRef e;
    DWORD mode;
    uint64_t pos = 0;
    bool simple_created = false;
    Stream(Doc *d, const ElemRef &r, DWORD m, bool sc = false) : doc(d), e(r), mode(m), simple_created(sc)
    {
        __atomic_store_n(&stream_vtbl, *(void **)static_cast<IStream *>(this), __ATOMIC_RELEASE);
        doc->ref();
        doc->open.push_back(&e);
    }
    static Stream *create(Doc *d, const ElemRef &r, DWORD m, bool sc = false)
    {
        if (!tt::try_vec_grow(d->open, d->open.size() + 1)) return nullptr;
        return new (std::nothrow) Stream(d, r, m, sc);
    }
    ~Stream() = default;
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&own_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&own_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Stream *>(p);
        if (!self || tt_unwind_ending) return;
        self->unreg();
        if (Doc *d = self->doc) {
            tt::UnwindUndo retry(self, destroy);
            self->doc = nullptr;
            self->magic = 0;
            { Lock l(d); d->forget(&self->e); }
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            d->unref();
            retry.end();
        }
        delete self;
        ole32_drain_retired_docs();
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        ole32_drain_retired_docs();
        return (ULONG)r;
    }
    bool valid() const { return !doc->broken && e.valid(); }   /* (Stat and Seek work without: they only look at the element) */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IStream, &IID_ISequentialStream }); }

    HRESULT WINAPI Read(void *buf, ULONG n, ULONG *got) override
    {
        if (!buf) return cfb::STG_E_INVALIDPOINTER;
        if (got && !tt_mem_writable(got, sizeof(*got))) return cfb::STG_E_INVALIDPOINTER;
        if (n && !tt_mem_writable(buf, 1)) return cfb::STG_E_INVALIDPOINTER;
        HRESULT err = S_OK;
        size_t avail = 0;
        {
            Lock l(doc);
            if (!valid()) err = cfb::STG_E_REVERTED;
            else if (!can_read(mode)) err = cfb::STG_E_ACCESSDENIED;
            else if (n) {
                cfb::Info in;
                e.tree->info(e.node, in);
                avail = in.size > pos ? (size_t)std::min<uint64_t>(n, in.size - pos) : 0;
            }
        }
        if (err < 0 || !avail) {
            if (got && !tt::com_poke_u32_ms(got, 0)) return cfb::STG_E_INVALIDPOINTER;
            return err;
        }
        if (!tt_mem_writable(buf, avail)) return cfb::STG_E_INVALIDPOINTER;
        tt::TryBuf chunk;
        if (!chunk.resize(std::min<size_t>(avail, 65536))) return cfb::STG_E_INSUFFICIENTMEMORY;
        if (got && !tt::com_poke_u32_ms(got, 0)) return cfb::STG_E_INVALIDPOINTER;
        size_t total = 0;
        while (total < avail) {
            size_t want = std::min<size_t>(avail - total, chunk.size());
            size_t k = 0;
            {
                Lock l(doc);
                if (!valid()) return cfb::STG_E_REVERTED;
                if (!can_read(mode)) return cfb::STG_E_ACCESSDENIED;
                HRESULT hr = e.tree->read(e.node, pos, chunk.data(), want, &k);
                if (hr < 0) return hr;
                if (!k) break;
                pos += k;
            }
            if (!tt_poke_copy((uint8_t *)buf + total, chunk.data(), k)) return cfb::STG_E_INVALIDPOINTER;
            total += k;
            if (k < want) break;
        }
        if (got && !tt::com_poke_u32_ms(got, (ULONG)total)) return cfb::STG_E_INVALIDPOINTER;
        return S_OK;
    }
    HRESULT WINAPI Write(const void *buf, ULONG n, ULONG *put) override
    {
        if (!buf) return cfb::STG_E_INVALIDPOINTER;
        if (put && !tt_mem_writable(put, sizeof(*put))) return cfb::STG_E_INVALIDPOINTER;
        if (n && !tt_mem_readable(buf, n)) return cfb::STG_E_INVALIDPOINTER;
        if (!n) {
            HRESULT err = S_OK;
            {
                Lock l(doc);
                if (!valid()) err = cfb::STG_E_REVERTED;
                else if (!can_write(mode)) err = cfb::STG_E_ACCESSDENIED;
            }
            if (put && !tt::com_poke_u32_ms(put, 0)) return cfb::STG_E_INVALIDPOINTER;
            return err;
        }
        tt::TryBuf chunk;
        if (!chunk.resize(std::min<size_t>(n, 65536))) return cfb::STG_E_INSUFFICIENTMEMORY;
        if (put && !tt::com_poke_u32_ms(put, 0)) return cfb::STG_E_INVALIDPOINTER;
        size_t total = 0;
        while (total < n) {
            size_t want = std::min<size_t>(n - total, chunk.size());
            if (!tt_peek_copy(chunk.data(), (const uint8_t *)buf + total, want)) return cfb::STG_E_INVALIDPOINTER;
            {
                Lock l(doc);
                if (!valid()) return cfb::STG_E_REVERTED;
                if (!can_write(mode)) return cfb::STG_E_ACCESSDENIED;
                if (doc->file.shift == 9 && pos + (n - total) > 0xFFFFFFFFull) return cfb::STG_E_DOCFILETOOLARGE;
                HRESULT hr = e.tree->write(e.node, pos, chunk.data(), want);
                if (hr < 0) return hr;
                pos += want;
            }
            total += want;
        }
        if (put && !tt::com_poke_u32_ms(put, (ULONG)total)) return cfb::STG_E_INVALIDPOINTER;
        return S_OK;
    }
    HRESULT WINAPI Seek(int64_t move, DWORD origin, uint64_t *newpos) override
    {
        uint64_t zero = 0;
        if (newpos && (!tt_mem_writable(newpos, sizeof(*newpos)) || !tt_poke_copy(newpos, &zero, sizeof zero)))
            return cfb::STG_E_INVALIDPOINTER;
        uint64_t out_pos = 0;
        {
            Lock l(doc);
            if (!e.valid()) return cfb::STG_E_REVERTED;
            cfb::Info in;
            e.tree->info(e.node, in);
            int64_t base;
            switch (origin) {
            case 0: base = 0; break;
            case 1: base = (int64_t)pos; break;
            case 2: base = (int64_t)in.size; break;
            default: return cfb::STG_E_INVALIDFUNCTION;
            }
            int64_t np = 0;
            if (__builtin_add_overflow(base, move, &np) || np < 0) return cfb::STG_E_INVALIDFUNCTION;
            pos = (uint64_t)np;
            out_pos = pos;
        }
        if (newpos && !tt_poke_copy(newpos, &out_pos, sizeof out_pos)) return cfb::STG_E_INVALIDPOINTER;
        return S_OK;
    }
    HRESULT WINAPI SetSize(uint64_t n) override
    {
        Lock l(doc);
        if (!valid()) return cfb::STG_E_REVERTED;
        if (!can_write(mode)) return cfb::STG_E_ACCESSDENIED;
        if (doc->file.shift == 9 && n >> 32) return cfb::STG_E_INVALIDFUNCTION;
        if (simple_created && n < 4096) n = 4096;
        return e.tree->set_size(e.node, n);
    }
    /* Win11 26100: pieces of 8192 bytes with the one position, so it reads what it has written (a clone's bytes are all read
     * first); no more than there are at the start, and a piece that is cut short is a read fault */
    HRESULT copy_onto_itself(uint64_t n, uint64_t *rd, uint64_t *wr)
    {
        uint64_t at = 0, end = 0, done = 0;
        HRESULT hr;
        if ((hr = Seek(0, 1, &at)) < 0 || (hr = Seek(0, 2, &end)) < 0 || (hr = Seek((int64_t)at, 0, nullptr)) < 0) return hr;
        n = std::min(n, end > at ? end - at : 0);
        uint8_t *b = n ? (uint8_t *)malloc(8192) : nullptr;
        if (n && !b) return E_OUTOFMEMORY;
        for (; hr >= 0 && done < n;) {
            ULONG k = (ULONG)std::min<uint64_t>(n - done, 8192u), got = 0;
            if ((hr = Read(b, k, &got)) >= 0 && got < k) hr = cfb::STG_E_READFAULT;
            if (hr >= 0 && (hr = Write(b, k, nullptr)) >= 0) done += k;
        }
        free(b);
        if (rd) *rd = done;
        if (wr) *wr = done;
        return hr < 0 ? hr : S_OK;
    }
    HRESULT WINAPI CopyTo(IStream *dst, uint64_t n, uint64_t *rd, uint64_t *wr) override
    {
        if (!dst) return cfb::STG_E_INVALIDPOINTER;
        if ((rd && !tt_mem_writable(rd, sizeof(*rd))) || (wr && !tt_mem_writable(wr, sizeof(*wr))))
            return cfb::STG_E_INVALIDPOINTER;
        uint64_t zero = 0;
        if (rd && !tt_poke_copy(rd, &zero, sizeof zero)) return cfb::STG_E_INVALIDPOINTER;
        if (wr && !tt_poke_copy(wr, &zero, sizeof zero)) return cfb::STG_E_INVALIDPOINTER;
        tt::CallRefs refs; AddRef(); refs.hold(this);
        Stream *to_raw = nullptr;
        {
            tt::ComPtr<Stream> to = Stream::acquire(dst);
            if (to) { to_raw = to.get(); to_raw->AddRef(); refs.hold(to_raw); }
        }
        if (!to_raw) {
            void *dvt = nullptr;
            void *own = __atomic_load_n(&stream_vtbl, __ATOMIC_ACQUIRE);
            if (!tt_probe_com_iface(dst, 6, true) || !tt_peek_ptr(dst, &dvt) || (own && dvt == own))
                return cfb::STG_E_INVALIDPOINTER;
        }
        uint64_t dpos = 0;   /* Win11 asks the destination for its position first: a reverted one fails the copy */
        HRESULT dh = tt_istream_seek(dst, 0, 1 /* STREAM_SEEK_CUR */, &dpos);
        if (dh < 0) return dh;
        uint64_t total_r = 0, total_w = 0;
        HRESULT hr = S_OK;
        if (to_raw == this) {
            hr = copy_onto_itself(n, &total_r, &total_w);
        } else if (to_raw && to_raw->doc == doc && to_raw->e.tree == e.tree && to_raw->e.node == e.node) {
            hr = tt_copy_in_stream<IStream>(this, to_raw, n, &total_r, &total_w);
        } else {
            uint8_t *buf = n ? (uint8_t *)tt_heap_alloc(65536, false) : nullptr;
            if (n && !buf) return E_OUTOFMEMORY;
            tt::UnwindUndo buf_u(buf, tt_heap_free);
            while (n) {
                ULONG got = 0;
                if ((hr = Read(buf, (ULONG)std::min<uint64_t>(n, 65536u), &got)) < 0 || !got) break;
                total_r += got;
                size_t put = 0;
                hr = tt_istream_write_exact(dst, buf, got, &put, cfb::STG_E_WRITEFAULT);
                total_w += put;
                if (hr < 0) break;
                n -= got;
            }
            buf_u.end();
            if (buf) tt_heap_free(buf);
        }
        if ((rd && !tt_mem_writable(rd, sizeof(*rd))) || (wr && !tt_mem_writable(wr, sizeof(*wr))))
            return cfb::STG_E_INVALIDPOINTER;
        if (rd && !tt_poke_copy(rd, &total_r, sizeof total_r)) return cfb::STG_E_INVALIDPOINTER;
        if (wr && !tt_poke_copy(wr, &total_w, sizeof total_w)) return cfb::STG_E_INVALIDPOINTER;
        return hr < 0 ? hr : S_OK;
    }
    HRESULT WINAPI Commit(DWORD flags) override
    {
        if (flags & ~0xFu) return cfb::STG_E_INVALIDFLAG;
        Lock l(doc);
        if (!valid()) return cfb::STG_E_REVERTED;
        return S_OK;
    }
    HRESULT WINAPI Revert() override
    {
        Lock l(doc);
        if (!valid()) return cfb::STG_E_REVERTED;
        return S_OK;
    }
    HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) override { return cfb::STG_E_INVALIDFUNCTION; }
    HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) override { return cfb::STG_E_INVALIDFUNCTION; }
    HRESULT WINAPI Stat(STATSTG *st, DWORD flags) override
    {
        if (!st || !tt_mem_writable(st, sizeof *st)) return cfb::STG_E_INVALIDPOINTER;
        if (flags & ~(DWORD)STATFLAG_NONAME) return cfb::STG_E_INVALIDFLAG;   /* STATFLAG_NOOPEN too (Win11 26100) */
        STATSTG tmp = {};
        ustr name;
        {
            Lock l(doc);
            if (!e.valid()) return cfb::STG_E_REVERTED;
            cfb::Info in;
            e.tree->info(e.node, in);
            tmp.type = STGTY_STREAM;
            tmp.cbSize = simple_created ? pos : in.size;
            tmp.grfMode = mode;
            tmp.grfStateBits = in.state;
            memcpy(&tmp.clsid, in.clsid, 16);
            if (!(flags & STATFLAG_NONAME)) name = in.name;
        }
        if (!(flags & STATFLAG_NONAME) && !(tmp.pwcsName = co_name(name))) return cfb::STG_E_INSUFFICIENTMEMORY;
        if (!tt_poke_copy(st, &tmp, sizeof tmp)) {
            if (tmp.pwcsName) tt_CoTaskMemFree(tmp.pwcsName);
            return cfb::STG_E_INVALIDPOINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI Clone(IStream **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return cfb::STG_E_INVALIDPOINTER;
        if (!tt_poke(out, (IStream *)nullptr)) return cfb::STG_E_INVALIDPOINTER;
        Stream *s = nullptr;
        {
            Lock l(doc);
            if (!valid()) return cfb::STG_E_REVERTED;
            s = Stream::create(doc, e, mode);
            if (!s) return cfb::STG_E_INSUFFICIENTMEMORY;
            s->pos = pos;
        }
        s->publish();
        if (!tt_poke(out, static_cast<IStream *>(s))) {
            s->Release();
            return cfb::STG_E_INVALIDPOINTER;
        }
        return S_OK;
    }
};

IEnumSTATSTG *make_stat_enum(Storage *s);

/* ------------------------------------------------------------------ IStorage */

static tt::FiberVal<Storage *> asked;   /* the storage this fiber's last Stat went to (behind); only looked up, never followed */
static tt::FiberVal<uintptr_t> copy_owner_id;
static uintptr_t copy_owner_seq = 0;
static inline const void *copy_owner_token()
{
    uintptr_t id = copy_owner_id.get();
    if (!id) {
        id = __atomic_add_fetch(&copy_owner_seq, 1, __ATOMIC_RELAXED);
        if (!id) id = __atomic_add_fetch(&copy_owner_seq, 1, __ATOMIC_RELAXED);
        copy_owner_id.set(id);
    }
    return reinterpret_cast<const void *>(id);
}
/* negative guard: never invoke foreign COM calls on an unregistered pointer carrying our own vtable */
void *storage_vtbl;
pthread_mutex_t live_storage_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<const void *, Storage *> live_storages;

class Storage final : public IStorage {
    LONG refs_ = 1;
public:
    Doc *doc;
    ElemRef e;                          /* where it is in the parent's view (a root: the file, node 0) */
    std::shared_ptr<Scope> me;
    DWORD mode;
    bool root;
    /* the view children live in */
    cfb::Tree *vt = nullptr;
    uint32_t vn = 0;

    Storage(Doc *d, const ElemRef &r, DWORD m, bool is_root, std::unique_ptr<cfb::Overlay> ov, std::shared_ptr<Scope> sc)
        : doc(d), e(r), me(std::move(sc)), mode(m), root(is_root)
    {
        __atomic_store_n(&storage_vtbl, *(void **)static_cast<IStorage *>(this), __ATOMIC_RELEASE);
        doc->ref();
        me->up = e.in;
        me->at_tree = e.tree; me->at_node = e.node;
        if (ov) { me->ov = std::move(ov); vt = me->ov.get(); vn = 0; }
        else { vt = e.tree; vn = e.node; }
        if (!root) doc->open.push_back(&e);
    }
    static Storage *create(Doc *d, const ElemRef &r, DWORD m, bool is_root)
    {
        if (!is_root && !tt::try_vec_grow(d->open, d->open.size() + 1)) return nullptr;
        auto sc = tt::try_make_shared<Scope>();
        if (!sc) return nullptr;
        std::unique_ptr<cfb::Overlay> ov;
        if (m & STGM_TRANSACTED) {
            ov.reset(new (std::nothrow) cfb::Overlay(r.tree, r.node));
            if (!ov) return nullptr;
        }
        return new (std::nothrow) Storage(d, r, m, is_root, std::move(ov), std::move(sc));
    }
    bool publish()
    {
        tt::SysvScopedLock l(live_storage_lock);
        if (!tt::try_hash_insert_probe(live_storages)) return false;
        live_storages[static_cast<const void *>(static_cast<IStorage *>(this))] = this;
        return true;
    }
    void unpublish()
    {
        tt::SysvScopedLock l(live_storage_lock);
        live_storages.erase(static_cast<const void *>(static_cast<IStorage *>(this)));
    }
    bool try_addref()
    {
        if (__atomic_load_n(&destroying_, __ATOMIC_ACQUIRE)) return false;
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    /* references of its enumerators: they keep it open, but programs do not see them in the count */
    LONG held = 0;
    bool destroying_ = false;
    bool flush_started_ = false;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Storage *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        if (self->doc || __atomic_load_n(&self->propset_, __ATOMIC_ACQUIRE)) {
            tt::UnwindUndo retry(self, destroy);
            if (Doc *d = self->doc) {
                self->doc = nullptr;
                void *raw_bk = nullptr;
                void (*raw_bk_destroy)(void *) = nullptr;
                ustr del_path;
                bool do_del = false;
                {
                    Lock l(d);
                    if (self->root) {
                        bool do_flush = !self->flush_started_ && !d->closed && !d->broken && !(self->mode & STGM_TRANSACTED) && d->file.writable;
                        if (do_flush) {
                            self->flush_started_ = true;
                            self->doc = d;
                            d->file.flush();
                            self->doc = nullptr;
                        }
                        d->closed = true;
                        if (d->bk_destroy && d->bk) {
                            raw_bk = d->bk.release();
                            raw_bk_destroy = d->bk_destroy;
                            d->bk_destroy = nullptr;
                        } else {
                            d->bk_destroy = nullptr;
                            d->bk.reset();
                        }
                        if (d->del_on_release && !d->path.empty()) {
                            del_path = d->path;
                            do_del = true;
                            d->del_on_release = false;
                        }
                    } else {
                        d->forget(&self->e);
                    }
                    self->me->alive = false;
                    self->me->ov.reset();
                }
                tt::UnwindUndo d_unref_u(d, doc_unref_at_end, /*at_end=*/true);
                if (raw_bk_destroy && raw_bk) raw_bk_destroy(raw_bk);
                if (do_del) {
                    tt::KeepErrno keep_errno;
                    K32(DeleteFileW, BOOL (WINAPI *)(const WCHAR *));
                    DeleteFileW_((const WCHAR *)del_path.c_str());
                }
                {
                    tt::NoStop ns;
                    d_unref_u.end();
                    doc_unref_at_end(d);
                }
            }
            if (void *ps = __atomic_exchange_n(&self->propset_, nullptr, __ATOMIC_ACQ_REL)) {
                propset_destroy(ps);
            }
            retry.end();
        }
        delete self;
        ole32_drain_retired_docs();
    }
    ULONG drop_ref()
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r && !__atomic_exchange_n(&destroying_, true, __ATOMIC_ACQ_REL))
            TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    void hold() { __atomic_add_fetch(&held, 1, __ATOMIC_RELAXED); __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    void unhold() { __atomic_sub_fetch(&held, 1, __ATOMIC_RELAXED); drop_ref(); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG h = __atomic_load_n(&held, __ATOMIC_RELAXED);
        ULONG r = drop_ref();
        ole32_drain_retired_docs();
        return r > (ULONG)h ? r - (ULONG)h : 0;
    }
    void *propset_ = nullptr;
    ~Storage() { unpublish(); }
    bool valid() const
    {
        if (doc->closed || doc->broken) return false;
        if (root) return true;
        if (!e.in || !e.in->ok()) return false;
        return (mode & STGM_TRANSACTED) ? me->ov->base_alive() : e.tree->alive(e.node, e.gen);
    }
    struct WriterLockTearOff final : tt_stg_dwl::IDirectWriterLock_ {
        Storage *s;
        bool held = false;
        explicit WriterLockTearOff(Storage *p) : s(p) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return s->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return s->AddRef(); }
        ULONG WINAPI Release() override { return s->Release(); }
        HRESULT WINAPI WaitForWriteAccess(DWORD) override { held = true; return S_OK; }
        HRESULT WINAPI ReleaseWriteAccess() override { held = false; return S_OK; }
        HRESULT WINAPI HaveWriteAccess() override { return held ? S_OK : S_FALSE; }
    } dw_lock_{ this };

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        GUID giid{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &giid)) return E_POINTER;
        if (giid == IID_IPropertySetStorage) {
            void *ps = __atomic_load_n(&propset_, __ATOMIC_ACQUIRE);
            if (!ps) {
                Lock l(doc);
                ps = __atomic_load_n(&propset_, __ATOMIC_RELAXED);
                if (!ps) {
                    HRESULT hr = propset_create(this, &ps);
                    if (hr < 0) return hr;
                    __atomic_store_n(&propset_, ps, __ATOMIC_RELEASE);
                }
            }
            AddRef();
            if (!tt_poke(out, ps)) { Release(); return E_POINTER; }
            return S_OK;
        }
        if (giid == tt_stg_dwl::IID_IDirectWriterLock_ && root && (mode & STGM_DIRECT_SWMR) && can_write(mode)) {
            AddRef();
            if (!tt_poke(out, static_cast<void *>(static_cast<tt_stg_dwl::IDirectWriterLock_ *>(&dw_lock_)))) { Release(); return E_POINTER; }
            return S_OK;
        }
        if (giid == IID_TitaniaSelf || giid == IID_IUnknown || giid == IID_IStorage) {
            AddRef();
            if (!tt_poke(out, static_cast<void *>(static_cast<IStorage *>(this)))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    /* checks shared by Create/Open of children */
    HRESULT child_mode(DWORD m, bool storage, bool create = false)
    {
        if (m & ~KNOWN) return cfb::STG_E_INVALIDFLAG;
        if ((m & 0x70) != STGM_SHARE_EXCLUSIVE) return cfb::STG_E_INVALIDFLAG;
        if (access(m) == 3) return cfb::STG_E_INVALIDFLAG;
        if (m & (STGM_DELETEONRELEASE | STGM_PRIORITY | STGM_CONVERT)) return cfb::STG_E_INVALIDFUNCTION;
        if (!storage && (m & STGM_TRANSACTED)) return cfb::STG_E_INVALIDFUNCTION;
        if (!valid()) return cfb::STG_E_REVERTED;
        if (can_write(m) && !can_write(mode) && !(mode & STGM_TRANSACTED))
            return (storage || create) ? cfb::STG_E_ACCESSDENIED : cfb::STG_E_INVALIDFLAG;
        if (can_read(m) && !can_read(mode)) return cfb::STG_E_ACCESSDENIED;
        return S_OK;
    }
    ElemRef child(uint32_t n) { ElemRef r; r.in = me; r.tree = vt; r.node = n; r.gen = vt->gen(n); return r; }

    /* This storage lies in what this thread is just copying through a program's IStorage (or is it): that copy leads back into its
     * source, by a way that behind() does not see, a wrapper with its own Stat. Refused at the first element, as Windows does.
     * (A proxy that arrives on another thread is not told from a program that uses the source there: not refused) */
    bool in_a_copy() const
    {
        if (doc->copying.empty()) return false;
        uintptr_t id = copy_owner_id.get();
        const void *tok = id ? reinterpret_cast<const void *>(id) : nullptr;
        pid_t self_tid = tt_current()->tid;
        return std::any_of(doc->copying.begin(), doc->copying.end(),
                           [&](const Copied &c) {
                               const void *ct = c.in();
                               return ct && ((tok && ct == tok) || c.owner_tid() == self_tid) &&
                                      c.src.valid() && reaches(me.get(), vt, vn, c.src.tree, c.src.node);
                           });
    }
    /* This thread is in another call of a document, in a copy (then in the program's IStorage) or with a lock (in its ILockBytes): it must
     * not wait for a copy, which may want that lock or be the same one. The innermost entry is the Lock of the caller */
    static bool in_a_call()
    {
        for (unsigned i = 0; i + 1 < tt_unwind_locks.n; i++)
            if (tt_unwind_locks.e[i].drop == copied || tt_unwind_locks.e[i].drop == doc_drop) return true;
        return false;
    }
    /* an element of this storage is destroyed or replaced: not one that holds what is just being copied, or is part of it. By another thread:
     * when that copy has ended (after_copies) */
    static constexpr HRESULT IN_A_COPY = (HRESULT)0x8003FFFF;   /* (never seen outside) */
    HRESULT destroy_elem(uint32_t n)
    {
        if (in_a_copy()) return cfb::STG_E_ACCESSDENIED;
        uintptr_t id = copy_owner_id.get();
        const void *tok = id ? reinterpret_cast<const void *>(id) : nullptr;
        pid_t self_tid = tt_current()->tid;
        for (const Copied &c : doc->copying) {
            const void *ct = c.in();
            if (!ct || !c.src.valid() || !reaches(c.src.in.get(), c.src.tree, c.src.node, vt, n)) continue;
            pid_t ctid = c.owner_tid();
            if ((tok && ct == tok) || ctid == self_tid || in_a_call()) return cfb::STG_E_ACCESSDENIED;
            if (ctid && tt_thread_tid_stopped(ctid, false)) continue;
            return IN_A_COPY;
        }
        return vt->destroy(n);
    }
    /* A call that leads to destroy_elem. Windows holds one lock for a whole copy, so the call waits until it has ended (Win11 26100, sweep256
     * during.*.parent.DestroyElement(source)); here without a lock, so the thread can be ended or suspended, and a copy whose thread was ended counts as ended */
    template <class F> HRESULT after_copies(F call)
    {
        for (;;) {
            const uint32_t seen = __atomic_load_n(&doc->copies_ended, __ATOMIC_SEQ_CST);
            if (HRESULT hr = call(); hr != IN_A_COPY) return hr;
            struct timespec ts = { 0, 50000000 };
            { tt::KeepErrno keep_errno; syscall(SYS_futex, &doc->copies_ended, FUTEX_WAIT_PRIVATE, seen, &ts, nullptr, 0); }
        }
    }
    /* Windows takes an empty element name where it names a storage or is looked up (Win11 26100: CreateStorage(L"")
     * and CreateStream(L"") succeed, RenameElement(x, L"") of a missing x is FILENOTFOUND) */
    static bool elem_name_ok(const ustr &n) { return n.empty() || cfb::name_valid(n); }
    HRESULT create_elem(const ustr &nm, DWORD m, uint8_t type, uint32_t *out)
    {
        if (!elem_name_ok(nm)) return cfb::STG_E_INVALIDNAME;
        if (in_a_copy()) return cfb::STG_E_ACCESSDENIED;
        bool ro = !can_write(mode) && !(mode & STGM_TRANSACTED);
        uint32_t n;
        HRESULT hr;
        if (vt->find(vn, nm, &n) >= 0) {
            if (!(m & STGM_CREATE)) {
                if (doc->is_open(vt, n)) return cfb::STG_E_ACCESSDENIED;   /* Win11: open beats exists on FAILIFTHERE */
                return (ro && type != cfb::T_STORAGE) ? cfb::STG_E_ACCESSDENIED : cfb::STG_E_FILEALREADYEXISTS;
            }
            if (ro) return type == cfb::T_STORAGE ? cfb::STG_E_FILEALREADYEXISTS : cfb::STG_E_ACCESSDENIED;
            if (nm.empty() && type == cfb::T_STREAM) return cfb::STG_E_FILEALREADYEXISTS;   /* STGM_CREATE replaces no unnamed one */
            if ((hr = destroy_elem(n)) < 0) return hr;
        } else if (ro) return cfb::STG_E_ACCESSDENIED;
        return vt->create(vn, nm, type, out);
    }
    HRESULT WINAPI CreateStream(const WCHAR *name, DWORD m, DWORD r1, DWORD r2, IStream **out) override
    {
        if (r1 || r2) return cfb::STG_E_INVALIDPARAMETER;
        if (!out || !tt_poke(out, (IStream *)nullptr)) return cfb::STG_E_INVALIDPOINTER;
        if (!name) return cfb::STG_E_INVALIDNAME;
        ustr nm;
        if (!read_wstr_safe(name, nm)) return cfb::STG_E_INVALIDPOINTER;
        if (!elem_name_ok(nm)) return cfb::STG_E_INVALIDNAME;   /* Win11: before the mode */
        return after_copies([&] { return create_stream(nm, m, out); });
    }
    HRESULT create_stream(const ustr &nm, DWORD m, IStream **out)
    {
        Stream *st = nullptr;
        {
            Lock l(doc);
            HRESULT hr = child_mode(m, false, true);
            if (hr < 0) return hr;
            if (doc->simple && (m & STGM_CREATE)) return cfb::STG_E_INVALIDFLAG;
            uint32_t n;
            if ((hr = create_elem(nm, m, cfb::T_STREAM, &n)) < 0) return hr;
            st = Stream::create(doc, child(n), m & ~STGM_CREATE, doc->simple);
            if (!st) { vt->destroy(n); return cfb::STG_E_INSUFFICIENTMEMORY; }
        }
        st->publish();
        if (!tt_poke(out, static_cast<IStream *>(st))) { st->Release(); return cfb::STG_E_INVALIDPOINTER; }
        return S_OK;
    }
    HRESULT WINAPI OpenStream(const WCHAR *name, void *r1, DWORD m, DWORD r2, IStream **out) override
    {
        if (r1 || r2) return cfb::STG_E_INVALIDPARAMETER;
        if (!out || !tt_poke(out, (IStream *)nullptr)) return cfb::STG_E_INVALIDPOINTER;
        if (!name) return cfb::STG_E_INVALIDNAME;
        ustr nm;
        if (!read_wstr_safe(name, nm)) return cfb::STG_E_INVALIDPOINTER;
        if (!elem_name_ok(nm)) return cfb::STG_E_INVALIDNAME;   /* Win11: before the mode */
        if (m & STGM_CREATE) return cfb::STG_E_INVALIDFLAG;
        Stream *st = nullptr;
        {
            Lock l(doc);
            HRESULT hr = child_mode(m, false, false);
            if (hr < 0) return hr;
            uint32_t n;
            cfb::Info in;
            if (vt->find(vn, nm, &n) < 0) return cfb::STG_E_FILENOTFOUND;
            if (doc->is_open(vt, n)) return cfb::STG_E_ACCESSDENIED;   /* Win11: open beats the wrong type */
            if (vt->info(n, in) < 0 || in.type != cfb::T_STREAM) return cfb::STG_E_FILENOTFOUND;
            st = Stream::create(doc, child(n), m);
            if (!st) return cfb::STG_E_INSUFFICIENTMEMORY;
        }
        st->publish();
        if (!tt_poke(out, static_cast<IStream *>(st))) { st->Release(); return cfb::STG_E_INVALIDPOINTER; }
        return S_OK;
    }
    HRESULT WINAPI CreateStorage(const WCHAR *name, DWORD m, DWORD r1, DWORD r2, IStorage **out) override
    {
        if (r1 || r2) return cfb::STG_E_INVALIDPARAMETER;
        if (!out || !tt_poke(out, (IStorage *)nullptr)) return cfb::STG_E_INVALIDPOINTER;
        if (!name) return cfb::STG_E_INVALIDNAME;
        ustr nm;
        if (!read_wstr_safe(name, nm)) return cfb::STG_E_INVALIDPOINTER;
        if (!elem_name_ok(nm)) return cfb::STG_E_INVALIDNAME;   /* Win11: before the mode */
        return after_copies([&] { return create_storage(nm, m, out); });
    }
    HRESULT create_storage(const ustr &nm, DWORD m, IStorage **out)
    {
        Storage *s = nullptr;
        uint32_t created_n = 0, created_gen = 0;
        {
            Lock l(doc);
            if (doc->simple) return cfb::STG_E_INVALIDFUNCTION;
            HRESULT hr = child_mode(m, true, true);
            if (hr < 0) return hr;
            uint32_t n;
            if ((hr = create_elem(nm, m, cfb::T_STORAGE, &n)) < 0) return hr;
            s = Storage::create(doc, child(n), m & ~STGM_CREATE, false);
            if (!s) { vt->destroy(n); return cfb::STG_E_INSUFFICIENTMEMORY; }
            created_n = n;
            created_gen = vt->gen(n);
        }
        /* Publish and any rollback Release() strictly off Doc::lock (destroy re-acquires Doc::lock). */
        if (!s->publish()) {
            s->Release();
            Lock l(doc);
            if (valid() && vt->alive(created_n, created_gen)) vt->destroy(created_n);
            return cfb::STG_E_INSUFFICIENTMEMORY;
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IStorage *>(s))) { s->Release(); return cfb::STG_E_INVALIDPOINTER; }
        return S_OK;
    }
    HRESULT WINAPI OpenStorage(const WCHAR *name, IStorage *priority, DWORD m, SNB exclude, DWORD r, IStorage **out) override
    {
        if (r) return cfb::STG_E_INVALIDPARAMETER;
        if (!out || !tt_poke(out, (IStorage *)nullptr)) return cfb::STG_E_INVALIDPOINTER;
        if (!name) return cfb::STG_E_INVALIDNAME;
        ustr nm;
        if (!read_wstr_safe(name, nm)) return cfb::STG_E_INVALIDPOINTER;
        if (!elem_name_ok(nm)) return cfb::STG_E_INVALIDNAME;   /* Win11: before the mode */
        if (priority) return cfb::STG_E_INVALIDFUNCTION;
        if (m & STGM_CREATE) return cfb::STG_E_INVALIDFLAG;
        std::vector<ustr> excl;
        if (exclude && (m & STGM_TRANSACTED) && !read_snb_safe(exclude, excl)) return cfb::STG_E_INVALIDPOINTER;
        Storage *s = nullptr;
        {
            Lock l(doc);
            if (doc->simple) return cfb::STG_E_INVALIDFUNCTION;
            HRESULT hr = child_mode(m, true);
            if (hr < 0) return hr;
            uint32_t n;
            cfb::Info in;
            if (vt->find(vn, nm, &n) < 0) return cfb::STG_E_FILENOTFOUND;
            if (doc->is_open(vt, n)) return cfb::STG_E_ACCESSDENIED;   /* Win11: open beats the wrong type */
            if (vt->info(n, in) < 0 || in.type != cfb::T_STORAGE) return cfb::STG_E_FILENOTFOUND;
            /* only a transacted child can open with parts left out: in direct mode that would destroy them (Windows: must be NULL) */
            if (exclude && !(m & STGM_TRANSACTED)) return cfb::STG_E_INVALIDPARAMETER;
            s = Storage::create(doc, child(n), m, false);
            if (!s) return cfb::STG_E_INSUFFICIENTMEMORY;
            if (!excl.empty()) s->apply_exclude(excl);
        }
        if (!s->publish()) { s->Release(); return cfb::STG_E_INSUFFICIENTMEMORY; }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IStorage *>(s))) { s->Release(); return cfb::STG_E_INVALIDPOINTER; }
        return S_OK;
    }
    /* snbExclude: the named elements open empty */
    void apply_exclude(const std::vector<ustr> &excl)
    {
        for (const ustr &name : excl) {
            uint32_t n;
            cfb::Info in;
            if (vt->find(vn, name, &n) < 0 || vt->info(n, in) < 0) continue;
            if (in.type == cfb::T_STREAM) vt->set_size(n, 0);
            else { std::vector<uint32_t> k; vt->kids(n, k); for (uint32_t c : k) vt->destroy(c); }
        }
    }
    /* element src is copied through another implementation of IStorage, without Doc::lock, until copied(c). The
     * implementation is the program's and may leave the copy with an exception (tt_unwind_entry) */
    Copied *copying(const ElemRef &src)
    {
        Lock l(doc);
        if (!tt::try_alloc_probe(sizeof(Copied) + 2 * sizeof(void *) + 32u)) return nullptr;
        hold();
        return &doc->copying.emplace_back(Copied{ src, this });
    }
    static void left(Copied *c)   /* the last step of a copy or move: after_copies goes on. In the entry, so a thread that is ended here does it again */
    {
        c->in(nullptr, 0);
        __atomic_add_fetch(&c->by->doc->copies_ended, 1, __ATOMIC_SEQ_CST);
        { tt::KeepErrno keep_errno; syscall(SYS_futex, &c->by->doc->copies_ended, FUTEX_WAKE_PRIVATE, INT32_MAX, nullptr, nullptr, 0); }
    }
    static void copied(void *c)
    {
        Storage *s = static_cast<Copied *>(c)->by;
        left(static_cast<Copied *>(c));
        if (tt_unwind_ending) return;   /* (the last reference would call the program's ILockBytes) */
        { Lock l(s->doc); s->doc->copying.remove_if([c](const Copied &x) { return &x == c; }); }
        s->unhold();
    }
    struct SelfHold {
        Storage *s;
        tt::UnwindUndo u;
        static void drop(void *p) { if (p && !tt_unwind_ending) static_cast<Storage *>(p)->unhold(); }
        __attribute__((always_inline)) explicit SelfHold(Storage *p) : s(p), u(nullptr, drop) { s->hold(); u.held(s); }
        __attribute__((always_inline)) ~SelfHold() { u.end(); s->unhold(); }
        SelfHold(const SelfHold &) = delete;
        SelfHold &operator=(const SelfHold &) = delete;
    };
    enum class Over { no, replace, merge };   /* what a copy does to a storage of the same name; a stream is replaced by both */
    HRESULT copy_stream_foreign(const std::shared_ptr<Scope> &sc, cfb::Tree *t, uint32_t n, uint32_t n_gen,
                                IStorage *dst, const WCHAR *gas, Over over)
    {
        HRESULT hr;
        constexpr DWORD RW_EX = STGM_READWRITE | STGM_SHARE_EXCLUSIVE;
        IStream *s = nullptr;
        { tt::AppCall app; hr = dst->CreateStream(gas, (over != Over::no ? STGM_CREATE : 0u) | RW_EX, 0, 0, &s); }
        if (hr < 0) return hr;
        if (!s) return cfb::STG_E_INVALIDPOINTER;
        tt::CallRefs refs;
        refs.hold(s, [](void *p) { tt::com_release_safe(static_cast<IStream *>(p)); });
        if (!tt_probe_com_iface(s, 5, true)) {
            refs.undo(s);
            { tt::AppCall app; dst->DestroyElement(gas); }
            return cfb::STG_E_INVALIDPOINTER;
        }
        uint8_t *buf = (uint8_t *)tt_heap_alloc(65536, false);
        if (!buf) {
            refs.undo(s);
            { tt::AppCall app; dst->DestroyElement(gas); }
            return cfb::STG_E_INSUFFICIENTMEMORY;
        }
        refs.hold(buf, tt_heap_free);
        for (uint64_t off = 0;;) {
            size_t got = 0;
            {
                Lock l(doc);
                if (!valid() || !sc->ok() || !t->alive(n, n_gen)) { hr = cfb::STG_E_REVERTED; break; }
                hr = t->read(n, off, buf, 65536, &got);
            }
            if (hr < 0 || !got) break;
            hr = tt_istream_write_exact(s, buf, got, nullptr, cfb::STG_E_WRITEFAULT);
            if (hr < 0) break;   /* a move destroys the source after S_OK */
            off += got;
        }
        refs.undo(buf);
        refs.undo(s);
        if (hr < 0) { tt::AppCall app; dst->DestroyElement(gas); }   /* a cut element does not stay (Win11 26100) */
        return hr < 0 ? hr : S_OK;
    }
    static WCHAR *dup_guest_wstr(const WCHAR *as)
    {
        size_t alen = 0;
        while (as[alen]) alen++;
        WCHAR *gas = (WCHAR *)tt_heap_alloc((alen + 1) * sizeof(WCHAR), false);
        if (!gas) return nullptr;
        memcpy(gas, as, (alen + 1) * sizeof(WCHAR));
        return gas;
    }
    HRESULT copy_foreign(const std::shared_ptr<Scope> &sc, cfb::Tree *t, uint32_t root_from, uint32_t root_gen,
                         IStorage *root_dst, bool no_stg, bool no_stm, const std::vector<ustr> *skip_names)
    {
        struct ChildSnap { uint32_t node, gen; cfb::Info info; };
        struct Frame {
            uint32_t from, from_gen;
            IStorage *dst;
            bool owned_dst;
            IStorage *parent_dst;
            WCHAR *gas;
            bool made;
            bool entered = false;
            std::vector<ChildSnap> children;
            size_t next_child = 0;
        };
        struct CopyState {
            std::vector<Frame> frames;
            std::unordered_set<uint32_t> active;
            static void unwind(void *p) {
                auto *st = static_cast<CopyState *>(p);
                if (!st || tt_unwind_ending) return;
                tt::UnwindUndo retry(st, unwind, false, true);
                while (!st->frames.empty()) {
                    Frame &fr = st->frames.back();
                    WCHAR *gas = fr.gas;
                    IStorage *sub = fr.owned_dst ? fr.dst : nullptr;
                    fr.gas = nullptr;
                    fr.owned_dst = false;
                    fr.dst = nullptr;
                    st->frames.pop_back();
                    if (gas) tt_heap_free(gas);
                    if (sub) tt::com_release_safe(sub);
                }
                retry.end();
                delete st;
            }
        };
        auto *st = new (std::nothrow) CopyState();
        if (!st) return cfb::STG_E_INSUFFICIENTMEMORY;
        if (!tt::try_vec_grow(st->frames, 1) || !tt::try_hash_insert_probe(st->active)) {
            delete st;
            return cfb::STG_E_INSUFFICIENTMEMORY;
        }
        st->frames.push_back(Frame{ root_from, root_gen, root_dst, false, nullptr, nullptr, false, false, {}, 0 });
        st->active.insert(root_from);
        tt::UnwindUndo st_u(st, CopyState::unwind);

        constexpr DWORD RW_EX = STGM_READWRITE | STGM_SHARE_EXCLUSIVE;
        HRESULT hr = S_OK;
        auto pop_frame = [&](bool failed) {
            Frame &fr = st->frames.back();
            IStorage *sub = fr.owned_dst ? fr.dst : nullptr;
            fr.owned_dst = false;
            fr.dst = nullptr;
            if (sub) tt::com_release_safe(sub);
            if (failed && fr.made && fr.parent_dst && fr.gas) {
                fr.made = false;
                IStorage *pdst = fr.parent_dst;
                WCHAR *fgas = fr.gas;
                { tt::AppCall app; pdst->DestroyElement(fgas); }
            }
            WCHAR *fgas = fr.gas;
            fr.gas = nullptr;
            uint32_t fnode = fr.from;
            st->active.erase(fnode);
            st->frames.pop_back();
            if (fgas) tt_heap_free(fgas);
        };

        while (!st->frames.empty()) {
            if (hr < 0) {
                pop_frame(true);
                continue;
            }
            Frame &fr = st->frames.back();
            if (!fr.entered) {
                GUID c;
                DWORD state = 0;
                const bool is_root = st->frames.size() == 1;
                {
                    Lock l(doc);
                    if (!valid() || !sc->ok() || !t->alive(fr.from, fr.from_gen)) {
                        hr = cfb::STG_E_REVERTED;
                    } else {
                        cfb::Info in;
                        hr = t->info(fr.from, in);
                        if (hr >= 0) {
                            memcpy(&c, in.clsid, 16);
                            state = in.state;
                            std::vector<uint32_t> k;
                            hr = t->kids(fr.from, k);
                            if (hr >= 0) {
                                for (uint32_t n : k) {
                                    cfb::Info ci;
                                    if ((hr = t->info(n, ci)) < 0) break;
                                    if ((ci.type == cfb::T_STORAGE && no_stg) || (ci.type == cfb::T_STREAM && no_stm)) continue;
                                    if (is_root && skip_names) {
                                        bool skip = false;
                                        for (const ustr &sn : *skip_names) if (!cfb::name_cmp(sn, ci.name)) { skip = true; break; }
                                        if (skip) continue;
                                    }
                                    if (!tt::try_vec_grow(fr.children, fr.children.size() + 1)) {
                                        hr = cfb::STG_E_INSUFFICIENTMEMORY;
                                        break;
                                    }
                                    fr.children.push_back({ n, t->gen(n), std::move(ci) });
                                }
                            }
                        }
                    }
                }
                if (hr < 0) continue;
                { tt::AppCall app; hr = fr.dst->SetClass(c); }
                if (hr < 0) continue;
                { tt::AppCall app; fr.dst->SetStateBits(state, ~0u); }
                fr.entered = true;
            }
            if (fr.next_child >= fr.children.size()) {
                pop_frame(false);
                continue;
            }
            const ChildSnap &ch = fr.children[fr.next_child++];
            const uint32_t ch_node = ch.node;
            const uint32_t ch_gen = ch.gen;
            const uint8_t ch_type = ch.info.type;
            WCHAR *gas = dup_guest_wstr((const WCHAR *)ch.info.name.c_str());
            if (!gas) { hr = cfb::STG_E_INSUFFICIENTMEMORY; continue; }
            if (ch_type == cfb::T_STREAM) {
                tt::CallRefs name_refs;
                name_refs.hold(gas, tt_heap_free);
                hr = copy_stream_foreign(sc, t, ch_node, ch_gen, fr.dst, gas, Over::merge);
                continue;
            }
            if (st->active.count(ch_node)) {
                tt_heap_free(gas);
                hr = cfb::STG_E_ACCESSDENIED;
                continue;
            }
            IStorage *sub = nullptr;
            bool made = true;
            IStorage *cur_dst = fr.dst;
            {
                tt::CallRefs tmp_refs;
                tmp_refs.hold(gas, tt_heap_free);
                { tt::AppCall app; hr = cur_dst->CreateStorage(gas, RW_EX, 0, 0, &sub); }
                if (hr == cfb::STG_E_FILEALREADYEXISTS) {
                    { tt::AppCall app; hr = cur_dst->OpenStorage(gas, nullptr, RW_EX, nullptr, 0, &sub); }
                    made = hr == cfb::STG_E_FILENOTFOUND;
                    if (made) { tt::AppCall app; hr = cur_dst->CreateStorage(gas, STGM_CREATE | RW_EX, 0, 0, &sub); }
                }
                if (hr < 0) continue;
                if (!sub) { hr = cfb::STG_E_INVALIDPOINTER; continue; }
                tmp_refs.hold(sub, [](void *p) { tt::com_release_safe(static_cast<IStorage *>(p)); });
                if (!tt_probe_com_iface(sub, 17, true)) {
                    tmp_refs.undo(sub);
                    if (made) { tt::AppCall app; cur_dst->DestroyElement(gas); }
                    hr = cfb::STG_E_INVALIDPOINTER;
                    continue;
                }
                if (!tt::try_vec_grow(st->frames, st->frames.size() + 1) || !tt::try_hash_insert_probe(st->active)) {
                    tmp_refs.undo(sub);
                    if (made) { tt::AppCall app; cur_dst->DestroyElement(gas); }
                    hr = cfb::STG_E_INSUFFICIENTMEMORY;
                    continue;
                }
                tmp_refs.give(sub);
                tmp_refs.give(gas);
            }
            st->active.insert(ch_node);
            st->frames.push_back(Frame{ ch_node, ch_gen, sub, true, cur_dst, gas, made, false, {}, 0 });
        }
        st_u.end();
        delete st;
        return hr < 0 ? hr : S_OK;
    }
    /* a copy of this storage into d (both locked). What would write into the source, or put a stream in the place of a storage
     * that holds it, is refused before anything changes (Win11 26100) */
    HRESULT may_copy(Storage *d, const std::vector<ustr> &skip, bool no_stg, bool no_stm)
    {
        if (!valid() || !d->valid()) return cfb::STG_E_REVERTED;
        if (!can_write(d->mode) || d == this) return cfb::STG_E_ACCESSDENIED;
        if (d->doc != doc) return S_OK;
        const bool inside = reaches(d->me.get(), d->vt, d->vn, vt, vn);
        std::vector<uint32_t> k;
        if (HRESULT hr = vt->kids(vn, k); hr < 0) return hr;
        for (uint32_t c : k) {
            cfb::Info in;
            uint32_t x;
            if (vt->info(c, in) < 0 || (in.type == cfb::T_STORAGE ? no_stg : no_stm)) continue;
            if (std::any_of(skip.begin(), skip.end(), [&](const ustr &n) { return !cfb::name_cmp(n, in.name); })) continue;
            if (inside) {   /* refused at the first element: class and state are there already (Win11 26100, sweep256 inside.*) */
                cfb::InfoSet s;
                if (HRESULT hr = vt->info(vn, in); hr < 0) return hr;
                s.clsid = in.clsid; s.state_bits = in.state; s.state_mask = ~0u;
                HRESULT hr = d->vt->set_info(d->vn, s);
                return hr < 0 ? hr : cfb::STG_E_ACCESSDENIED;
            }
            if (d->vt->find(d->vn, in.name, &x) >= 0 && reaches(me.get(), vt, vn, d->vt, x))
                return in.type == cfb::T_STORAGE ? cfb::STG_E_ACCESSDENIED : cfb::STG_E_FILEALREADYEXISTS;
        }
        return S_OK;
    }
    /* element n copied or moved into d as nn: into itself, or in the place of what holds it? */
    bool onto_source(Storage *d, uint32_t n, const ustr &nn)
    {
        uint32_t x;
        return d->doc == doc && (reaches(d->me.get(), d->vt, d->vn, vt, n) ||
                                 (d->vt->find(d->vn, nn, &x) >= 0 && reaches(me.get(), vt, n, d->vt, x)));
    }
    HRESULT WINAPI CopyTo(DWORD niid, const GUID *iids, SNB exclude, IStorage *dst) override
    {
        if (!dst) return cfb::STG_E_INVALIDPOINTER;
        if (niid && !iids) return cfb::STG_E_INVALIDPOINTER;
        size_t ibytes = 0;
        if (niid && (!tt::checked_mul((size_t)niid, sizeof(GUID), &ibytes) || !tt_mem_readable(iids, ibytes)))
            return cfb::STG_E_INVALIDPOINTER;
        return copy_to_impl(niid, iids, exclude, dst);
    }
    [[gnu::noinline]] HRESULT WINAPI copy_to_impl(DWORD niid, const GUID *iids, SNB exclude, IStorage *dst)
    {
        bool no_stg = false, no_stm = false;
        for (DWORD i = 0; i < niid; i++) {
            GUID g;
            if (!tt_peek_copy(&g, iids + i, sizeof(g))) return cfb::STG_E_INVALIDPOINTER;
            if (g == IID_IStorage) no_stg = true;
            if (g == IID_IStream) no_stm = true;
        }
        if (dst == static_cast<IStorage *>(this)) return cfb::STG_E_ACCESSDENIED;
        std::vector<ustr> skip;
        if (exclude && !read_snb_safe(exclude, skip)) return cfb::STG_E_INVALIDPOINTER;
        tt::ComPtr<Storage> d = as_ours(dst);
        if (!d) {
            void *dvt = nullptr;
            void *own = __atomic_load_n(&storage_vtbl, __ATOMIC_ACQUIRE);
            if (!tt_probe_com_iface(dst, 18, true) || !tt_peek_ptr(dst, &dvt) || (own && dvt == own))
                return cfb::STG_E_INVALIDPOINTER;
            SelfHold pin(this);
            struct ForeignCopy { std::vector<ustr> skip; ElemRef src; };
            auto *fc = new (std::nothrow) ForeignCopy{ std::move(skip), {} };
            if (!fc) return cfb::STG_E_INSUFFICIENTMEMORY;
            tt::UnwindUndo fc_u(fc, [](void *p) { delete static_cast<ForeignCopy *>(p); });
            HRESULT hr = S_OK;
            if (tt::ComPtr<Storage> to = behind(dst)) {   /* (released before the copy, which can end with an exception) */
                Lock2 l(doc, to->doc);
                hr = may_copy(to.get(), fc->skip, no_stg, no_stm);
            }
            if (hr >= 0) {
                Lock l(doc);
                if (!valid()) hr = cfb::STG_E_REVERTED;
                else fc->src = child(vn);
            }
            if (hr >= 0) {
                /* (not known whose it is, a wrapper with its own Stat or a proxy: then the target refuses. In the source at the first element, not
                 * for a proxy to another thread (in_a_copy); around it when its class, its state and the elements before are set already) */
                Copied *c = copying(fc->src);
                if (!c) { hr = cfb::STG_E_INSUFFICIENTMEMORY; }
                else {
                    { tt_unwind_entry u(c, copied); c->in(copy_owner_token(), tt_current()->tid); hr = copy_foreign(fc->src.in, fc->src.tree, fc->src.node, fc->src.gen, dst, no_stg, no_stm, &fc->skip); left(c); }
                    copied(c);
                }
            }
            fc_u.end();
            delete fc;
            return hr;
        }
        Lock2 l(doc, d->doc);
        if (HRESULT hr = may_copy(d.get(), skip, no_stg, no_stm); hr < 0) return hr;
        return cfb::copy_element(vt, vn, d->vt, d->vn, &skip, no_stg, no_stm);
    }
    HRESULT WINAPI MoveElementTo(const WCHAR *name, IStorage *dst, const WCHAR *newname, DWORD flags) override
    {
        if (!name || !newname) return cfb::STG_E_INVALIDNAME;
        if (flags > 1) return cfb::STG_E_INVALIDFLAG;
        if (!dst) return cfb::STG_E_INVALIDPOINTER;
        ustr nm, nn;
        if (!read_wstr_safe(name, nm) || !read_wstr_safe(newname, nn)) return cfb::STG_E_INVALIDPOINTER;
        if (!elem_name_ok(nn)) return cfb::STG_E_INVALIDNAME;   /* L"" is one (Windows 11, sweep166 MoveElementTo_with_it.empty) */
        tt::ComPtr<Storage> d = as_ours(dst);
        if (!d) {
            void *dvt = nullptr;
            void *own = __atomic_load_n(&storage_vtbl, __ATOMIC_ACQUIRE);
            bool bad = !tt_probe_com_iface(dst, 18, true) || !tt_peek_ptr(dst, &dvt) || (own && dvt == own);
            /* another implementation: copy through its interface without holding Doc::lock */
            struct ForeignMove { ElemRef src; cfb::Info in; ustr nn; };
            auto *fm = new (std::nothrow) ForeignMove{ {}, {}, std::move(nn) };
            if (!fm) return cfb::STG_E_INSUFFICIENTMEMORY;
            uint32_t n = 0;
            HRESULT hr = S_OK;
            {
                Lock l(doc);
                if (!valid()) hr = cfb::STG_E_REVERTED;
                else if (vt->find(vn, nm, &n) < 0 || vt->info(n, fm->in) < 0) hr = cfb::STG_E_FILENOTFOUND;
                else {
                    fm->src = child(n);
                    /* (an open one may hold the target, and the copy would be destroyed with it) */
                    if (flags == 0 && (!can_write(mode) || doc->is_open(vt, n))) hr = cfb::STG_E_ACCESSDENIED;
                }
            }
            ustr().swap(nm);   /* release stack string before any foreign AppCall */
            if (hr < 0) { delete fm; return hr; }
            if (bad) { delete fm; return cfb::STG_E_INVALIDPOINTER; }   /* after the source, which may not be there */
            SelfHold pin(this);
            tt::UnwindUndo fm_u(fm, [](void *p) { delete static_cast<ForeignMove *>(p); });
            if (tt::ComPtr<Storage> to = behind(dst)) {
                Lock2 l(doc, to->doc);
                if (!valid() || !to->valid() || !fm->src.valid()) hr = cfb::STG_E_REVERTED;
                else if (onto_source(to.get(), n, fm->nn)) hr = cfb::STG_E_ACCESSDENIED;
            }
            if (hr >= 0) {
                Copied *c = copying(fm->src);
                if (!c) { hr = cfb::STG_E_INSUFFICIENTMEMORY; }
                else {
                    {
                        tt_unwind_entry u(c, copied);
                        c->in(copy_owner_token(), tt_current()->tid);
                        hr = copy_one_foreign(fm->src.in, fm->src.tree, n, fm->src.gen, fm->in, dst, (const WCHAR *)fm->nn.c_str(), flags == 1 ? Over::replace : Over::no);
                        if (hr >= 0 && flags == 0) {   /* before the others go on: one that destroyed the source first would make a whole move fail */
                            Lock l(doc);
                            hr = valid() && fm->src.valid() ? fm->src.tree->destroy(n) : cfb::STG_E_REVERTED;
                        }
                        left(c);
                    }
                    copied(c);
                }
            }
            fm_u.end();
            delete fm;
            return hr;
        }
        Lock2 l(doc, d->doc);
        if (!valid()) return cfb::STG_E_REVERTED;
        uint32_t n, x;
        cfb::Info in;
        if (vt->find(vn, nm, &n) < 0 || vt->info(n, in) < 0) return cfb::STG_E_FILENOTFOUND;
        if (!d->valid()) return cfb::STG_E_REVERTED;   /* after the source lookup (Win11 26100) */
        if (flags == 0 && !can_write(mode)) return cfb::STG_E_ACCESSDENIED;
        if (!can_write(d->mode)) return cfb::STG_E_ACCESSDENIED;
        if (onto_source(d.get(), n, nn)) return cfb::STG_E_ACCESSDENIED;   /* before "it is there already" (Win11 26100) */
        if (doc->is_open(vt, n)) return cfb::STG_E_ACCESSDENIED;
        HRESULT hr;
        if (d->vt->find(d->vn, nn, &x) >= 0) {
            if (flags == 0) return cfb::STG_E_FILEALREADYEXISTS;
            if ((hr = d->vt->destroy(x)) < 0) return hr;
        }
        if ((hr = d->vt->create(d->vn, nn, in.type, &x)) < 0) return hr;
        if ((hr = cfb::copy_element(vt, n, d->vt, x, nullptr, false, false)) < 0) { d->vt->destroy(x); return hr; }
        if (in.type == cfb::T_STORAGE) { cfb::InfoSet s; s.ctime = &in.ctime; s.mtime = &in.mtime; d->vt->set_info(x, s); }
        return flags == 0 ? vt->destroy(n) : S_OK;
    }
    HRESULT copy_one_foreign(const std::shared_ptr<Scope> &sc, cfb::Tree *t, uint32_t n, uint32_t n_gen,
                             const cfb::Info &in, IStorage *dst, const WCHAR *as, Over over,
                             bool no_stg = false, bool no_stm = false)
    {
        HRESULT hr;
        constexpr DWORD RW_EX = STGM_READWRITE | STGM_SHARE_EXCLUSIVE;
        WCHAR *gas = dup_guest_wstr(as);
        if (!gas) return cfb::STG_E_INSUFFICIENTMEMORY;
        tt::CallRefs name_refs;
        name_refs.hold(gas, tt_heap_free);
        if (in.type == cfb::T_STREAM)
            return copy_stream_foreign(sc, t, n, n_gen, dst, gas, over);
        IStorage *sub = nullptr;
        bool made = true;
        { tt::AppCall app; hr = dst->CreateStorage(gas, (over == Over::replace ? STGM_CREATE : 0u) | RW_EX, 0, 0, &sub); }
        if (over == Over::merge && hr == cfb::STG_E_FILEALREADYEXISTS) {
            /* documented: a storage that is there is not removed, it keeps what the source does not have */
            { tt::AppCall app; hr = dst->OpenStorage(gas, nullptr, RW_EX, nullptr, 0, &sub); }
            made = hr == cfb::STG_E_FILENOTFOUND;   /* a stream */
            if (made) { tt::AppCall app; hr = dst->CreateStorage(gas, STGM_CREATE | RW_EX, 0, 0, &sub); }
        }
        if (hr < 0) return hr;
        if (!sub) return cfb::STG_E_INVALIDPOINTER;
        tt::CallRefs refs;
        refs.hold(sub, [](void *p) { tt::com_release_safe(static_cast<IStorage *>(p)); });
        if (!tt_probe_com_iface(sub, 17, true)) {
            refs.undo(sub);
            if (made) { tt::AppCall app; dst->DestroyElement(gas); }
            return cfb::STG_E_INVALIDPOINTER;
        }
        hr = copy_foreign(sc, t, n, n_gen, sub, no_stg, no_stm, nullptr);
        refs.undo(sub);
        if (hr < 0 && made) { tt::AppCall app; dst->DestroyElement(gas); }
        return hr;
    }
    HRESULT WINAPI Commit(DWORD flags) override
    {
        if (flags & ~0xFu) return cfb::STG_E_INVALIDFLAG;
        Lock l(doc);
        if (!valid()) return cfb::STG_E_REVERTED;
        HRESULT hr = S_OK;
        if (!can_write(mode)) return cfb::STG_E_ACCESSDENIED;   /* direct mode too (Win11 26100) */
        if ((mode & STGM_TRANSACTED) && (root || e.tree == &doc->file)) return commit_to_file(flags);
        if (mode & STGM_TRANSACTED) {
            if ((hr = me->ov->commit()) < 0) return hr;
            return flags & 8 /* STGC_CONSOLIDATE */ ? (HRESULT)0x00030206 /* STG_S_CANNOTCONSOLIDATE */ : S_OK;   /* into another view: the file does not change */
        }
        /* the file's metadata once a change reaches it (the root, or anything in direct mode below a direct root) */
        if (doc->file.writable) hr = doc->file.flush();
        return hr;
    }
    /* a commit into the file (a transacted root, or a transacted storage below storages in direct mode) is all or
     * nothing: the file's new version goes to sectors the old one does not use and the header switches to it last; on
     * any error the file is read again */
    HRESULT commit_to_file(DWORD flags)
    {
        cfb::File &f = doc->file;
        cfb::Overlay *ov = me->ov.get();
        HRESULT hr;
        /* below a direct root: what was changed in direct mode is in the file first, for reading it again would lose it */
        if (!root && (hr = f.flush()) < 0) return hr;
        bool check_disk = root && doc->bk && doc->bk->supports_locking();
        if (check_disk) {
            static const uint8_t SIG[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
            uint8_t sig[8] = {};
            size_t got = 0;
            /* a header overwritten under us; a read fault goes on to the commit's own read-back handling */
            if (doc->bk->read(0, sig, 8, &got) >= 0 && (got != 8 || memcmp(sig, SIG, 8) != 0))
                return cfb::STG_E_INVALIDHEADER;
        }
        if (check_disk && f.changed_on_disk()) {
            /* another writer committed (STGM_SHARE_DENY_NONE): refuse, or replace its version with ours */
            if (flags & STGC_ONLYIFCURRENT) return cfb::STG_E_NOTCURRENT;
            if ((hr = ov->detach()) < 0) return hr;
            std::vector<uint32_t> g;
            if (!tt::try_vec_grow(g, g.size() + 1)) return cfb::STG_E_INSUFFICIENTMEMORY;
            g.push_back(f.gens()[0]);
            if ((hr = f.reload(g)) < 0) { doc->broken = true; return hr; }
        }
        auto *old = new (std::nothrow) KeepOld(f, ov, &doc->broken);
        if (!old) return cfb::STG_E_INSUFFICIENTMEMORY;
        {
            tt::CallEntry u(KeepOld::left);   /* (the program's ILockBytes may leave with an exception) */
            u.held(old);
            /* as the Lock around it: a thread that is ended here finishes the commit first. (TerminateThread and ExitProcess wait 250 ms
             * for it. After ExitProcess nothing goes on: a longer commit can leave old and new mixed in the file) */
            u.mark();
            /* STGC_OVERWRITE needs no room, for it writes over the old version; that is kept until the commit is done */
            if (flags & STGC_OVERWRITE) hr = f.bk->size(&old->old_size);
            else { f.begin_shadow(); hr = S_OK; }
            if (hr >= 0 && (hr = ov->apply()) >= 0) hr = f.flush();
            f.bk = old->b;
            if (hr < 0) old->undo();
        }
        delete old;
        if (hr < 0) return hr;
        ov->finish();
        return S_OK;
    }
    HRESULT WINAPI Revert() override
    {
        Lock l(doc);
        if (!valid()) return cfb::STG_E_REVERTED;
        if (!(mode & STGM_TRANSACTED)) return S_OK;
        /* objects opened below are reverted: a new scope for the new view */
        std::shared_ptr<Scope> fresh = tt::try_make_shared<Scope>();
        if (!fresh) return cfb::STG_E_INSUFFICIENTMEMORY;
        std::unique_ptr<cfb::Overlay> ov = std::move(me->ov);
        me->alive = false;
        fresh->up = me->up;
        fresh->at_tree = me->at_tree; fresh->at_node = me->at_node;
        fresh->ov = std::move(ov);
        fresh->ov->revert();
        me = fresh;
        vt = me->ov.get();
        return S_OK;
    }
    HRESULT WINAPI EnumElements(DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **out) override
    {
        if (!out || !tt_poke(out, (IEnumSTATSTG *)nullptr)) return cfb::STG_E_INVALIDPOINTER;
        if (r1 || r2 || r3) return cfb::STG_E_INVALIDPARAMETER;
        IEnumSTATSTG *en = nullptr;
        {
            Lock l(doc);
            if (!valid()) return cfb::STG_E_REVERTED;
            if (!can_read(mode)) return cfb::STG_E_ACCESSDENIED;
            en = make_stat_enum(this);
            if (!en) return cfb::STG_E_INSUFFICIENTMEMORY;
        }
        if (!tt_poke(out, en)) { en->Release(); return cfb::STG_E_INVALIDPOINTER; }
        return S_OK;
    }
    HRESULT WINAPI DestroyElement(const WCHAR *name) override
    {
        if (!name) return cfb::STG_E_INVALIDPOINTER;
        ustr nm;
        if (!read_wstr_safe(name, nm)) return cfb::STG_E_INVALIDPOINTER;
        if (!elem_name_ok(nm)) return cfb::STG_E_INVALIDNAME;   /* before the access check (Win11 26100) */
        return after_copies([&] { return destroy_element(nm); });
    }
    HRESULT destroy_element(const ustr &nm)
    {
        Lock l(doc);
        if (!valid()) return cfb::STG_E_REVERTED;
        if (doc->simple) return cfb::STG_E_INVALIDFUNCTION;
        if (!can_write(mode)) return cfb::STG_E_ACCESSDENIED;
        uint32_t n;
        if (vt->find(vn, nm, &n) < 0) return cfb::STG_E_FILENOTFOUND;
        return destroy_elem(n);
    }
    HRESULT WINAPI RenameElement(const WCHAR *from, const WCHAR *to) override
    {
        if (!from || !to) return cfb::STG_E_INVALIDNAME;
        ustr nf, nt;
        if (!read_wstr_safe(from, nf) || !read_wstr_safe(to, nt)) return cfb::STG_E_INVALIDPOINTER;
        if (!elem_name_ok(nf) || !elem_name_ok(nt)) return cfb::STG_E_INVALIDNAME;   /* an over-long old name too */
        Lock l(doc);
        if (!valid()) return cfb::STG_E_REVERTED;
        if (doc->simple) return cfb::STG_E_INVALIDFUNCTION;
        if (!can_write(mode)) return cfb::STG_E_ACCESSDENIED;
        uint32_t n, x;
        /* Win11 26100 checks the destination first: one that exists is denied, open or not */
        if (vt->find(vn, nt, &x) >= 0) return cfb::STG_E_ACCESSDENIED;
        if (vt->find(vn, nf, &n) < 0) return cfb::STG_E_FILENOTFOUND;
        if (doc->is_open(vt, n)) return cfb::STG_E_ACCESSDENIED;
        return vt->rename(n, nt);
    }
    HRESULT WINAPI SetElementTimes(const WCHAR *name, const FILETIME_ *c, const FILETIME_ *a, const FILETIME_ *m) override
    {
        FILETIME_ cf{}, af{}, mf{};
        if (c && !tt_peek_copy(&cf, c, sizeof(cf))) return cfb::STG_E_INVALIDPOINTER;
        if (a && !tt_peek_copy(&af, a, sizeof(af))) return cfb::STG_E_INVALIDPOINTER;
        if (m && !tt_peek_copy(&mf, m, sizeof(mf))) return cfb::STG_E_INVALIDPOINTER;
        ustr nm;
        if (name && !read_wstr_safe(name, nm)) return cfb::STG_E_INVALIDPOINTER;
        uint64_t cv = c ? ft64(cf) : 0, mv = m ? ft64(mf) : 0;
        Lock l(doc);
        if (!valid()) return cfb::STG_E_REVERTED;
        if (!can_write(mode)) return cfb::STG_E_ACCESSDENIED;
        uint32_t n = vn;
        if (name && vt->find(vn, nm, &n) < 0) return cfb::STG_E_FILENOTFOUND;
        cfb::Info in;
        vt->info(n, in);
        if (in.type == cfb::T_STREAM) return S_OK;   /* streams keep no times */
        cfb::InfoSet s;
        if (c) s.ctime = &cv;
        if (m) s.mtime = &mv;
        return vt->set_info(n, s);
    }
    HRESULT WINAPI SetClass(const GUID &clsid) override
    {
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(clsid), &g)) return cfb::STG_E_INVALIDPOINTER;
        Lock l(doc);
        if (!valid()) return cfb::STG_E_REVERTED;
        if (!can_write(mode)) return cfb::STG_E_ACCESSDENIED;
        cfb::InfoSet s;
        s.clsid = (const uint8_t *)&g;
        return vt->set_info(vn, s);
    }
    HRESULT WINAPI SetStateBits(DWORD bits, DWORD mask) override
    {
        Lock l(doc);
        if (!valid()) return cfb::STG_E_REVERTED;
        if (!can_write(mode)) return cfb::STG_E_ACCESSDENIED;
        cfb::InfoSet s;
        s.state_bits = bits; s.state_mask = mask;
        return vt->set_info(vn, s);
    }
    HRESULT WINAPI Stat(STATSTG *st, DWORD flags) override
    {
        if (!st || !tt_mem_writable(st, sizeof *st)) return cfb::STG_E_INVALIDPOINTER;
        if (flags & ~(DWORD)STATFLAG_NONAME) return cfb::STG_E_INVALIDFLAG;   /* STATFLAG_NOOPEN too (Win11 26100) */
        asked.set(this);
        STATSTG tmp = {};
        ustr name;
        bool need_name = false;
        {
            Lock l(doc);
            if (!valid()) return cfb::STG_E_REVERTED;
            cfb::Info in;
            vt->info(vn, in);
            tmp.type = STGTY_STORAGE;
            tmp.grfMode = mode;
            tmp.grfStateBits = in.state;
            memcpy(&tmp.clsid, in.clsid, 16);
            tmp.ctime = ft(in.ctime); tmp.mtime = ft(in.mtime);
            if (root && !doc->path.empty()) {
                tt::KeepErrno keep_errno;
                K32(GetFileTime, BOOL (WINAPI *)(HANDLE, FILETIME_ *, FILETIME_ *, FILETIME_ *));
                FileBacking *fb = static_cast<FileBacking *>(doc->bk.get());
                GetFileTime_(fb->h, &tmp.ctime, &tmp.atime, &tmp.mtime);
            }
            if (!(flags & STATFLAG_NONAME) && !(root && doc->path.empty())) {
                need_name = true;
                name = root ? doc->path : in.name;
            }
        }
        if (need_name && !(tmp.pwcsName = co_name(name))) return cfb::STG_E_INSUFFICIENTMEMORY;
        if (!tt_poke_copy(st, &tmp, sizeof tmp)) {
            if (tmp.pwcsName) tt_CoTaskMemFree(tmp.pwcsName);
            return cfb::STG_E_INVALIDPOINTER;
        }
        return S_OK;
    }

    /* is position (T, N) of view chain `sc` the element (at, anc) of view `at` or below it? A
     * transacted storage's view maps to its element in the parent's view, up to `at` */
    static bool reaches(Scope *sc, cfb::Tree *T, uint32_t N, cfb::Tree *at, uint32_t anc)
    {
        for (Scope *s = sc;;) {
            if (T == at) {
                for (uint32_t i = 0; i < 1u << 20 && N != cfb::NOSTREAM; i++) { if (N == anc) return true; N = T->up(N); }
                return false;
            }
            while (s && !(s->ov && s->ov.get() == T)) s = s->up.get();
            if (!s) return false;
            T = s->at_tree; N = s->at_node;
            s = s->up.get();
        }
    }
};

/* ------------------------------------------------------------------ IEnumSTATSTG */

/* Enumerates the storage as it is now, in directory order: the position is the name of the last element reported, so
 * elements made or destroyed meanwhile come or go. It keeps the storage open, but not in the storage's count. */
class StatEnum final : public tt::Com<StatEnum, IEnumSTATSTG> {
    LONG own_refs_ = 1;
    Storage *stg;
    cfb::ustr last;
    bool started = false;
    /* steps to the next element; false: no more (or OOM when *oom is set) */
    bool step(const std::vector<uint32_t> &kids, cfb::Info &in, bool *oom = nullptr)
    {
        if (oom) *oom = false;
        auto at = started
            ? std::partition_point(kids.begin(), kids.end(), [&](uint32_t c) { return stg->vt->info(c, in) >= 0 && cfb::name_cmp(in.name, last) <= 0; })
            : kids.begin();
        /* a damaged directory may be unsorted: names only ever go up, so that this ends */
        for (; at != kids.end(); ++at)
            if (stg->vt->info(*at, in) >= 0 && (!started || cfb::name_cmp(in.name, last) > 0)) {
                if (!tt::try_str_reserve(last, in.name.size())) { if (oom) *oom = true; return false; }
                last = in.name; started = true; return true;
            }
        return false;
    }
public:
    explicit StatEnum(Storage *s) : stg(s) { stg->hold(); }
    ~StatEnum() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<StatEnum *>(p);
        if (!self || tt_unwind_ending) return;
        if (Storage *s = self->stg) {
            tt::UnwindUndo retry(self, destroy);
            self->stg = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            s->unhold();
            retry.end();
        }
        delete self;
        ole32_drain_retired_docs();
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        ole32_drain_retired_docs();
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumSTATSTG }); }
    HRESULT WINAPI Next(ULONG n, STATSTG *out, ULONG *fetched) override
    {
        if (!out || (n != 1 && !fetched)) return cfb::STG_E_INVALIDPOINTER;
        if (fetched && !tt_mem_writable(fetched, sizeof(*fetched))) return cfb::STG_E_INVALIDPOINTER;
        if (n && !tt_probe_write_array(out, n, sizeof(*out))) return cfb::STG_E_INVALIDPOINTER;
        if (fetched && !tt::com_poke_u32_ms(fetched, 0)) return cfb::STG_E_INVALIDPOINTER;
        std::vector<cfb::Info> found;   /* out is written without the lock: it may fault */
        cfb::ustr orig_last;
        bool orig_started = false;
        {
            Lock l(stg->doc);
            if (!stg->valid()) return cfb::STG_E_REVERTED;
            if (!tt::try_str_reserve(orig_last, last.size())) return cfb::STG_E_INSUFFICIENTMEMORY;
            orig_last = last;
            orig_started = started;
            /* shortcut: each call lists all the children, so reading n elements one by one is O(n^2); a tree change counter would let the list be kept */
            std::vector<uint32_t> kids;
            HRESULT hr = stg->vt->kids(stg->vn, kids);
            if (hr < 0) return hr;
            cfb::Info in;
            while (found.size() < n) {
                if (!tt::try_vec_grow(found, found.size() + 1)) {
                    last = std::move(orig_last); started = orig_started;
                    return cfb::STG_E_INSUFFICIENTMEMORY;
                }
                bool oom = false;
                if (!step(kids, in, &oom)) {
                    if (oom) {
                        last = std::move(orig_last); started = orig_started;
                        return cfb::STG_E_INSUFFICIENTMEMORY;
                    }
                    break;
                }
                found.push_back(std::move(in));
            }
        }
        std::vector<WCHAR *> allocs;
        auto rollback = [&]() {
            for (WCHAR *w : allocs) if (w) tt_CoTaskMemFree(w);
            STATSTG z = {};
            for (size_t j = 0; j < allocs.size(); j++) (void)tt_probe_poke_copy(out + j, &z, sizeof(z));
            Lock l(stg->doc);
            last = std::move(orig_last); started = orig_started;
        };
        if (!found.empty() && !tt::try_vec_grow(allocs, found.size())) {
            Lock l(stg->doc);
            last = std::move(orig_last); started = orig_started;
            return cfb::STG_E_INSUFFICIENTMEMORY;
        }
        ULONG k = 0;
        for (; k < found.size(); k++) {
            const cfb::Info &in = found[k];
            STATSTG s = {};
            s.pwcsName = co_name(in.name);
            if (!s.pwcsName) { rollback(); return cfb::STG_E_INSUFFICIENTMEMORY; }
            allocs.push_back(s.pwcsName);
            s.type = in.type == cfb::T_STREAM ? STGTY_STREAM : STGTY_STORAGE;
            s.cbSize = in.type == cfb::T_STREAM ? in.size : 0;
            s.ctime = ft(in.ctime); s.mtime = ft(in.mtime);
            memcpy(&s.clsid, in.clsid, 16);
            s.grfStateBits = in.state;
            if (!tt_probe_poke_copy(out + k, &s, sizeof(s))) { rollback(); return cfb::STG_E_INVALIDPOINTER; }
        }
        if (k < n) {
            STATSTG z = {};
            if (!tt_probe_poke_copy(out + k, &z, sizeof(z))) { rollback(); return cfb::STG_E_INVALIDPOINTER; }
        }
        if (fetched && !tt::com_poke_u32_ms(fetched, k)) { rollback(); return cfb::STG_E_INVALIDPOINTER; }
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        Lock l(stg->doc);
        if (!stg->valid()) return cfb::STG_E_REVERTED;
        std::vector<uint32_t> kids;
        HRESULT hr = stg->vt->kids(stg->vn, kids);
        if (hr < 0) return hr;
        cfb::Info in;
        bool oom = false;
        while (n && step(kids, in, &oom)) n--;
        if (oom) return cfb::STG_E_INSUFFICIENTMEMORY;
        return n ? S_FALSE : S_OK;
    }
    HRESULT WINAPI Reset() override
    {
        Lock l(stg->doc);
        if (!stg->valid()) return cfb::STG_E_REVERTED;
        last.clear(); started = false;
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumSTATSTG **out) override
    {
        if (!out || !tt::com_clear(out)) return cfb::STG_E_INVALIDPOINTER;
        StatEnum *e = nullptr;
        bool ok_reserve = true;
        {
            Lock l(stg->doc);   /* (last) */
            e = new (std::nothrow) StatEnum(stg);
            if (!e) return cfb::STG_E_INSUFFICIENTMEMORY;
            if (!tt::try_str_reserve(e->last, last.size())) ok_reserve = false;
            else { e->last = last; e->started = started; }
        }
        if (!ok_reserve) { e->Release(); return cfb::STG_E_INSUFFICIENTMEMORY; }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IEnumSTATSTG *>(e))) { e->Release(); return cfb::STG_E_INVALIDPOINTER; }
        return S_OK;
    }
};
IEnumSTATSTG *make_stat_enum(Storage *s) { return new (std::nothrow) StatEnum(s); }

tt::ComPtr<Storage> as_ours(IStorage *s)
{
    if (!s) return {};
    tt::SysvScopedLock l(live_storage_lock);
    auto it = live_storages.find(static_cast<const void *>(s));
    if (it == live_storages.end()) return {};
    return it->second->try_addref() ? tt::ComPtr<Storage>(it->second) : tt::ComPtr<Storage>();
}
/* the storage a program's IStorage hands its calls on to, if it does so on this thread: Stat changes nothing and tells it */
tt::ComPtr<Storage> behind(IStorage *s)
{
    auto *st = static_cast<STATSTG *>(tt_heap_alloc(sizeof(STATSTG), true));
    if (!st) return {};
    tt::UnwindUndo st_u(st, tt_heap_free);
    asked.set(nullptr);
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = s->Stat(st, STATFLAG_NONAME); }
    WCHAR *pwcs = hr >= 0 ? st->pwcsName : nullptr;
    st_u.end();
    tt_heap_free(st);
    if (pwcs) tt_CoTaskMemFree(pwcs);
    return as_ours(asked.get());
}


/* ------------------------------------------------------------------ roots */

HRESULT check_create_mode(DWORD m)
{
    if (m & ~KNOWN) return cfb::STG_E_INVALIDFLAG;
    if (m & STGM_PRIORITY) return cfb::STG_E_INVALIDFLAG;
    if (access(m) == STGM_READ || access(m) == 3) return cfb::STG_E_INVALIDFLAG;
    DWORD sh = m & 0x70;
    if (sh > STGM_SHARE_DENY_NONE) return cfb::STG_E_INVALIDFLAG;
    if (m & STGM_DIRECT_SWMR) {
        if ((m & STGM_TRANSACTED) || access(m) != STGM_READWRITE || sh != STGM_SHARE_DENY_WRITE)
            return cfb::STG_E_INVALIDFLAG;
    } else if (!(m & STGM_TRANSACTED) && sh != STGM_SHARE_EXCLUSIVE) {
        return cfb::STG_E_INVALIDFLAG;
    }
    if ((m & STGM_CREATE) && (m & STGM_CONVERT)) return cfb::STG_E_INVALIDFLAG;
    if ((m & STGM_SIMPLE) && (m & STGM_TRANSACTED)) return cfb::STG_E_INVALIDFLAG;
    return S_OK;
}
HRESULT check_open_mode(DWORD m)
{
    if (m & ~KNOWN) return cfb::STG_E_INVALIDFLAG;
    if (m & (STGM_CREATE | STGM_CONVERT)) return cfb::STG_E_INVALIDFLAG;
    if (m & STGM_DELETEONRELEASE) return cfb::STG_E_INVALIDFUNCTION;
    if (access(m) == 3) return cfb::STG_E_INVALIDFLAG;
    DWORD sh = m & 0x70;
    if (sh > STGM_SHARE_DENY_NONE) return cfb::STG_E_INVALIDFLAG;
    if (m & STGM_PRIORITY) {
        if (access(m) != STGM_READ || (m & (STGM_TRANSACTED | STGM_SIMPLE | STGM_NOSCRATCH | STGM_NOSNAPSHOT))) return cfb::STG_E_INVALIDFLAG;
        return S_OK;
    }
    if ((m & STGM_SIMPLE) && (m & STGM_TRANSACTED)) return cfb::STG_E_INVALIDFLAG;
    if (m & STGM_DIRECT_SWMR) {
        if (m & STGM_TRANSACTED) return cfb::STG_E_INVALIDFLAG;
        bool ok_r = (access(m) == STGM_READ && sh == STGM_SHARE_DENY_NONE);
        bool ok_w = (access(m) == STGM_READWRITE && sh == STGM_SHARE_DENY_WRITE);
        if (!ok_r && !ok_w) return cfb::STG_E_INVALIDFLAG;
    } else if (!(m & STGM_TRANSACTED)) {
        if (access(m) == STGM_READ ? (sh != STGM_SHARE_EXCLUSIVE && sh != STGM_SHARE_DENY_WRITE) : sh != STGM_SHARE_EXCLUSIVE)
            return cfb::STG_E_INVALIDFLAG;
    }
    return S_OK;
}
DWORD file_share(DWORD m)
{
    if (m & STGM_PRIORITY) return 3;
    switch (m & 0x70) {
    case STGM_SHARE_EXCLUSIVE: return 1;    /* FILE_SHARE_READ; exclusivity enforced via OLE byte-range locks */
    case STGM_SHARE_DENY_WRITE: return 1;   /* FILE_SHARE_READ */
    case STGM_SHARE_DENY_READ: return 2;    /* FILE_SHARE_WRITE */
    default: return 3;
    }
}

static int8_t g_stg_hooks_on = -1;
static WINAPI __attribute__((noinline, cold)) bool stg_hooks_init_cold()
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    int8_t v = (h && h[0] == '1') ? 1 : 0;
    __atomic_store_n(&g_stg_hooks_on, v, __ATOMIC_RELAXED);
    return v != 0;
}

IStorage *make_root(Doc *doc, DWORD mode)
{
    ElemRef r;
    r.tree = &doc->file; r.node = 0; r.gen = doc->file.gen(0);
    doc->simple = (mode & STGM_SIMPLE) != 0;
    int8_t hv = __atomic_load_n(&g_stg_hooks_on, __ATOMIC_RELAXED);
    bool hooks_on = __builtin_expect(hv >= 0, 1) ? (hv != 0) : stg_hooks_init_cold();
    bool test_oom = false;
    if (__builtin_expect(hooks_on, 0)) {
        K32(GetEnvironmentVariableA, DWORD (WINAPI *)(const char *, char *, DWORD));
        char v[4] = {};
        test_oom = GetEnvironmentVariableA_("TT_TEST_STG_MAKE_ROOT_OOM", v, sizeof(v)) == 1 && v[0] == '1';
    }
    Storage *s = __builtin_expect(test_oom, 0) ? nullptr
        : Storage::create(doc, r, mode & ~(STGM_CREATE | STGM_CONVERT), true);
    doc->unref();   /* the root holds it now */
    if (s && !s->publish()) { s->Release(); return nullptr; }
    return s;
}

ustr full_path(const WCHAR *name)
{
    tt::KeepErrno keep_errno;
    K32(GetFullPathNameW, DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **));
    WCHAR buf[1024];
    DWORD n = GetFullPathNameW_(name, 1024, buf, nullptr);
    if (!n) return wstr(name);
    if (n < 1024) return ustr((const char16_t *)buf, n);
    for (int tries = 0; tries < 4; tries++) {
        ustr out;
        if (!tt::try_str_reset_resize(out, n)) return wstr(name);
        DWORD m = GetFullPathNameW_(name, n, (WCHAR *)&out[0], nullptr);
        if (!m) return wstr(name);
        if (m < n) { out.resize(m); return out; }
        n = m;
    }
    return wstr(name);
}

HANDLE open_file(const WCHAR *name, bool write, DWORD share, DWORD disp, HRESULT *hr)
{
    tt::KeepErrno keep_errno;
    K32(CreateFileW, HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    HANDLE h = CreateFileW_(name, 0x80000000u | (write ? 0x40000000u : 0), share, nullptr, disp, 0x80 /* NORMAL */, nullptr);
    if (h == (HANDLE)(intptr_t)-1) { *hr = stg_from_win32(last_error()); return nullptr; }
    *hr = S_OK;
    return h;
}

HRESULT create_docfile(const WCHAR *name, DWORD mode, int version, IStorage **out)
{
    tt::KeepErrno keep_errno;
    HRESULT hr = check_create_mode(mode);
    if (hr < 0) return hr;
    std::unique_ptr<WCHAR[]> tmp_buf;
    if (!name) {
        /* a temporary compound file with a unique name, gone after the last Release */
        K32(GetTempPathW, DWORD (WINAPI *)(DWORD, WCHAR *));
        K32(GetTempFileNameW, UINT (WINAPI *)(const WCHAR *, const WCHAR *, UINT, WCHAR *));
        static const WCHAR pfx[] = { 'S', 'T', 'O', 0 };
        ustr dir;
        DWORD cap = 1024;
        for (int tries = 0; tries < 4; tries++) {
            if (!tt::try_str_reset_resize(dir, cap)) return cfb::STG_E_INSUFFICIENTMEMORY;
            DWORD n = GetTempPathW_(cap, (WCHAR *)&dir[0]);
            if (!n) return cfb::STG_E_INSUFFICIENTMEMORY;
            if (n < cap) { dir.resize(n); break; }
            cap = n;
            if (tries == 3) return cfb::STG_E_INSUFFICIENTMEMORY;
        }
        size_t tmp_cap = std::max<size_t>(dir.size() + 48, 260);
        tmp_buf.reset(new (std::nothrow) WCHAR[tmp_cap]);
        if (!tmp_buf) return cfb::STG_E_INSUFFICIENTMEMORY;
        WCHAR *tmp = tmp_buf.get();
        if (!GetTempFileNameW_((const WCHAR *)dir.c_str(), pfx, 0, tmp)) {
            /* GetTempFileNameW is capped at MAX_PATH - 14 by Win32 ABI; create directly on long Z: TMP dirs. */
            if (!dir.empty() && dir.back() != u'\\' && dir.back() != u'/') dir.push_back(u'\\');
            K32(CreateFileW, HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
            K32(CloseHandle, BOOL (WINAPI *)(HANDLE));
            static uint32_t stg_tmp_seq = 0;
            static const char hex[] = "0123456789ABCDEF";
            bool ok = false;
            for (int tries = 0; tries < 64; tries++) {
                uint32_t seq = __atomic_add_fetch(&stg_tmp_seq, 1, __ATOMIC_RELAXED);
                uint32_t pid = (uint32_t)getpid();
                ustr cand = dir;
                cand.append(u"STO");
                for (int s = 28; s >= 0; s -= 4) cand.push_back((char16_t)hex[(pid >> s) & 15u]);
                cand.push_back(u'_');
                for (int s = 28; s >= 0; s -= 4) cand.push_back((char16_t)hex[(seq >> s) & 15u]);
                cand.append(u".tmp");
                HANDLE th = CreateFileW_((const WCHAR *)cand.c_str(), 0x40000000u, 0, nullptr, 1 /* CREATE_NEW */, 0x80, nullptr);
                if (th != (HANDLE)(intptr_t)-1) {
                    CloseHandle_(th);
                    if (cand.size() + 1 > tmp_cap) {
                        tmp_cap = cand.size() + 1;
                        tmp_buf.reset(new (std::nothrow) WCHAR[tmp_cap]);
                        if (!tmp_buf) return cfb::STG_E_INSUFFICIENTMEMORY;
                        tmp = tmp_buf.get();
                    }
                    memcpy(tmp, cand.c_str(), (cand.size() + 1) * sizeof(WCHAR));
                    ok = true;
                    break;
                }
            }
            if (!ok) return cfb::STG_E_INSUFFICIENTMEMORY;
        }
        name = tmp;
        mode |= STGM_CREATE | STGM_DELETEONRELEASE;
    } else if (!*name) return cfb::STG_E_INVALIDNAME;
    /* Open without truncating first so a blocked STGM_CREATE never wipes an active holder's file. */
    DWORD disp = (mode & (STGM_CREATE | STGM_CONVERT)) ? 4 /* OPEN_ALWAYS */ : 1 /* CREATE_NEW */;
    HANDLE h = open_file(name, true, file_share(mode), disp, &hr);
    if (!h) return hr;
    bool existed = last_error() == 183;
    FileBacking *fb = new (std::nothrow) FileBacking(h);
    if (!fb) { K32(CloseHandle, BOOL (WINAPI *)(HANDLE)); CloseHandle_(h); return cfb::STG_E_INSUFFICIENTMEMORY; }
    if ((hr = fb->acquire_ole_locks(mode)) < 0) { delete fb; return hr; }
    if ((mode & STGM_CREATE) && existed) {
        if ((hr = fb->set_size(0)) < 0) { delete fb; return hr; }
    }
    Doc *doc = new (std::nothrow) Doc();
    if (!doc) { delete fb; return cfb::STG_E_INSUFFICIENTMEMORY; }
    doc->bk.reset(fb);
    doc->path = full_path(name);
    doc->del_on_release = (mode & STGM_DELETEONRELEASE) != 0;
    /* STGM_CONVERT: the old bytes become the "\1CONTENTS" stream */
    cfb::Buf old;
    bool converted = false;
    if ((mode & STGM_CONVERT) && existed) {
        uint64_t n = 0;
        doc->bk->size(&n);
        if (!old.resize(n)) { doc->bk.reset(); delete doc; return cfb::STG_E_INSUFFICIENTMEMORY; }
        size_t got = 0;
        if (n && (hr = doc->bk->read(0, old.data(), (size_t)n, &got)) < 0) { doc->bk.reset(); delete doc; return hr; }
        converted = true;
    }
    if ((hr = doc->file.create(doc->bk.get(), version)) < 0) { doc->bk.reset(); delete doc; return hr; }
    if (converted) {
        static const char16_t contents[] = u"\1CONTENTS";
        uint32_t n;
        if ((hr = doc->file.create(0, contents, cfb::T_STREAM, &n)) >= 0 && old.size()) hr = doc->file.write(n, 0, old.data(), old.size());
        if (hr >= 0) hr = doc->file.flush();
        if (hr < 0) { doc->bk.reset(); delete doc; return hr; }
    }
    IStorage *s = make_root(doc, mode);
    if (!s) return cfb::STG_E_INSUFFICIENTMEMORY;
    if (!tt_poke(out, s)) { s->Release(); return cfb::STG_E_INVALIDPOINTER; }
    return converted ? cfb::STG_S_CONVERTED : S_OK;
}

HRESULT open_doc(Doc *doc, DWORD mode, SNB exclude, IStorage **out)
{
    tt::UnwindUndo doc_u(doc, Doc::destroy);
    std::vector<ustr> excl;
    if (exclude && !read_snb_safe(exclude, excl)) { doc_u.end(); Doc::destroy(doc); return cfb::STG_E_INVALIDPOINTER; }
    bool write = can_write(mode) && !(mode & STGM_PRIORITY);
    HRESULT hr = doc->file.open(doc->bk.get(), write);
    if (hr < 0) { doc_u.end(); Doc::destroy(doc); return hr; }
    doc_u.end();
    IStorage *s = make_root(doc, mode);
    if (!s) return cfb::STG_E_INSUFFICIENTMEMORY;
    if (!excl.empty()) static_cast<Storage *>(s)->apply_exclude(excl);
    if (!tt_poke(out, s)) { s->Release(); return cfb::STG_E_INVALIDPOINTER; }
    return S_OK;
}

HRESULT open_docfile(const WCHAR *name, DWORD mode, SNB exclude, IStorage **out)
{
    tt::KeepErrno keep_errno;
    if (!name) return cfb::STG_E_INVALIDNAME;
    HRESULT hr = check_open_mode(mode);
    if (hr < 0) return hr;
    if (exclude && !(mode & STGM_TRANSACTED) && !can_write(mode)) return cfb::STG_E_ACCESSDENIED;
    bool write = can_write(mode) && !(mode & STGM_PRIORITY);
    HANDLE h;
    if ((mode & (3 | 0x70 | STGM_PRIORITY)) == STGM_SHARE_EXCLUSIVE) {
        /* an exclusive reader needs the file to itself, also beside readers that hold no byte-range locks. Opened twice
         * because plain readers may come later (CreateFile, StgIsStorageFile: ole32:storage32), which share 0 would stop.
         * The gap: a deny-write reader that opens between the two is not noticed, both then read */
        if (!(h = open_file(name, false, 0, 3 /* OPEN_EXISTING */, &hr))) return hr;
        FileBacking unopened(h);
    }
    h = open_file(name, write, file_share(mode), 3 /* OPEN_EXISTING */, &hr);
    if (!h) return hr;
    FileBacking *fb = new (std::nothrow) FileBacking(h);
    if (!fb) { K32(CloseHandle, BOOL (WINAPI *)(HANDLE)); CloseHandle_(h); return cfb::STG_E_INSUFFICIENTMEMORY; }
    if ((hr = fb->acquire_ole_locks(mode)) < 0) { delete fb; return hr; }
    Doc *doc = new (std::nothrow) Doc();
    if (!doc) { delete fb; return cfb::STG_E_INSUFFICIENTMEMORY; }
    doc->bk.reset(fb);
    doc->path = full_path(name);
    return open_doc(doc, mode, exclude, out);
}

struct STGOPTIONS_ { USHORT usVersion, reserved; ULONG ulSectorSize; const WCHAR *pwcsTemplateFile; };
enum { STGFMT_STORAGE = 0, STGFMT_NATIVE = 1, STGFMT_FILE = 3, STGFMT_ANY = 4, STGFMT_DOCFILE = 5 };
/* FILE_FLAG_NO_BUFFERING, for a docfile (documented). (0x04000000 was let through in its place; what Windows says to it is not recorded) */
bool attrs_ok(DWORD attrs, DWORD fmt) { return !(attrs & ~(0x04000000u | (fmt == STGFMT_DOCFILE ? 0x20000000u : 0u))); }

/* the requested interface from a new root (StgCreateStorageEx / StgOpenStorageEx) */
HRESULT root_as(IStorage *s, HRESULT ok, const GUID *iid, void **out)
{
    if (!s) return cfb::STG_E_INSUFFICIENTMEMORY;
    HRESULT hr = s->QueryInterface(*iid, out);
    s->Release();
    return hr < 0 ? hr : ok;
}

} // namespace

static WINAPI HRESULT tt_StgCreateDocfile(const WCHAR *name, DWORD mode, DWORD reserved, IStorage **out)
{
    ole32_drain_retired_docs();
    if (!out || !tt_poke(out, (IStorage *)nullptr)) return cfb::STG_E_INVALIDPOINTER;
    ustr nm;
    if (name && !read_wstr_safe(name, nm)) return cfb::STG_E_INVALIDPOINTER;
    if (reserved) return cfb::STG_E_INVALIDPARAMETER;
    return create_docfile(name ? (const WCHAR *)nm.c_str() : nullptr, mode, 3, out);
}

static WINAPI HRESULT tt_StgOpenStorage(const WCHAR *name, IStorage *priority, DWORD mode, SNB exclude, DWORD reserved, IStorage **out)
{
    ole32_drain_retired_docs();
    if (!out || !tt_poke(out, (IStorage *)nullptr)) return cfb::STG_E_INVALIDPOINTER;
    ustr nm;
    bool has_name = (name != nullptr);
    if (has_name && !read_wstr_safe(name, nm)) return cfb::STG_E_INVALIDPOINTER;
    if (priority && !tt_probe_com_iface(priority, 18, true)) return cfb::STG_E_INVALIDPOINTER;
    if (reserved) return cfb::STG_E_INVALIDPARAMETER;
    if (!priority) return open_docfile(has_name ? (const WCHAR *)nm.c_str() : nullptr, mode, exclude, out);
    /* the file of an earlier STGM_PRIORITY open, which is closed by this */
    tt::Box<ustr> path_b;
    if (!path_b) return cfb::STG_E_INSUFFICIENTMEMORY;
    if (has_name) *path_b = std::move(nm);
    auto *st = static_cast<STATSTG *>(tt_heap_alloc(sizeof(STATSTG), true));
    if (!st) return cfb::STG_E_INSUFFICIENTMEMORY;
    tt::UnwindUndo st_u(st, tt_heap_free);
    HRESULT hr;
    { tt::AppCall app; hr = priority->Stat(st, 0 /* STATFLAG_DEFAULT */); }
    WCHAR *pwcs = hr >= 0 ? st->pwcsName : nullptr;
    st_u.end();
    tt_heap_free(st);
    if (hr < 0) return hr;
    bool have_path = has_name;
    if (pwcs) {
        bool ok = read_wstr_safe(pwcs, *path_b);
        tt_CoTaskMemFree(pwcs);
        if (!ok) {
            { tt::AppCall app; priority->Release(); }
            return cfb::STG_E_INVALIDPOINTER;
        }
        have_path = true;
    }
    { tt::AppCall app; priority->Release(); }
    return open_docfile(have_path ? (const WCHAR *)path_b->c_str() : nullptr, mode, exclude, out);
}

static WINAPI HRESULT tt_StgCreateStorageEx(const WCHAR *name, DWORD mode, DWORD fmt, DWORD attrs, STGOPTIONS_ *opt, void *sd, const GUID *iid, void **out)
{
    ole32_drain_retired_docs();
    if (!out || !tt_poke(out, (void *)nullptr)) return cfb::STG_E_INVALIDPOINTER;
    GUID giid{};
    if (!iid || !tt_probe_read_guid(iid, &giid)) return cfb::STG_E_INVALIDPOINTER;
    ustr nm;
    if (name && !read_wstr_safe(name, nm)) return cfb::STG_E_INVALIDPOINTER;
    STGOPTIONS_ opt_snap{};
    if (opt) {
        if (!tt_peek_copy(&opt_snap, opt, offsetof(STGOPTIONS_, pwcsTemplateFile))) return cfb::STG_E_INVALIDPOINTER;
        if (opt_snap.usVersion == 2 && !tt_peek_copy(&opt_snap, opt, sizeof(opt_snap))) return cfb::STG_E_INVALIDPOINTER;
    }
    if (sd) return cfb::STG_E_INVALIDPARAMETER;
    if (!attrs_ok(attrs, fmt)) return cfb::STG_E_INVALIDPARAMETER;
    if (fmt != STGFMT_STORAGE && fmt != STGFMT_DOCFILE && fmt != STGFMT_ANY) return cfb::STG_E_INVALIDPARAMETER;
    int version = 3;
    if (opt) {
        if (opt_snap.usVersion < 1 || opt_snap.usVersion > 2 || opt_snap.reserved) return cfb::STG_E_INVALIDPARAMETER;
        if (opt_snap.ulSectorSize == 4096) { if (fmt != STGFMT_DOCFILE) return cfb::STG_E_INVALIDPARAMETER; version = 4; }
        else if (opt_snap.ulSectorSize != 512) return cfb::STG_E_INVALIDPARAMETER;
        if (opt_snap.usVersion == 2 && opt_snap.pwcsTemplateFile) return cfb::STG_E_INVALIDPARAMETER;
    }
    if (giid != IID_IStorage && giid != IID_IPropertySetStorage && giid != IID_IUnknown) return E_NOINTERFACE;
    IStorage *s = nullptr;
    HRESULT hr = create_docfile(name ? (const WCHAR *)nm.c_str() : nullptr, mode, version, &s);
    if (hr < 0) return hr;
    return root_as(s, hr, &giid, out);
}

static WINAPI HRESULT tt_StgOpenStorageEx(const WCHAR *name, DWORD mode, DWORD fmt, DWORD attrs, STGOPTIONS_ *opt, void *sd, const GUID *iid, void **out)
{
    ole32_drain_retired_docs();
    if (!out || !tt_poke(out, (void *)nullptr)) return cfb::STG_E_INVALIDPOINTER;
    GUID giid{};
    if (!iid || !tt_probe_read_guid(iid, &giid)) return cfb::STG_E_INVALIDPOINTER;
    ustr nm;
    if (name && !read_wstr_safe(name, nm)) return cfb::STG_E_INVALIDPOINTER;
    STGOPTIONS_ opt_snap{};
    if (opt) {
        if (!tt_peek_copy(&opt_snap, opt, offsetof(STGOPTIONS_, pwcsTemplateFile))) return cfb::STG_E_INVALIDPOINTER;
        if (opt_snap.usVersion == 2 && !tt_peek_copy(&opt_snap, opt, sizeof(opt_snap))) return cfb::STG_E_INVALIDPOINTER;
    }
    if (sd) return cfb::STG_E_INVALIDPARAMETER;
    if (!attrs_ok(attrs, fmt)) return cfb::STG_E_INVALIDPARAMETER;
    if (fmt != STGFMT_STORAGE && fmt != STGFMT_DOCFILE && fmt != STGFMT_ANY) return cfb::STG_E_INVALIDPARAMETER;
    if (opt && (opt_snap.usVersion < 1 || opt_snap.usVersion > 2 || opt_snap.reserved)) return cfb::STG_E_INVALIDPARAMETER;
    if (giid != IID_IStorage && giid != IID_IPropertySetStorage && giid != IID_IUnknown) return E_NOINTERFACE;
    IStorage *s = nullptr;
    HRESULT hr = open_docfile(name ? (const WCHAR *)nm.c_str() : nullptr, mode, nullptr, &s);
    if (hr < 0) return hr;
    return root_as(s, hr, &giid, out);
}

static WINAPI HRESULT tt_StgIsStorageFile(const WCHAR *name)
{
    tt::KeepErrno keep_errno;
    ole32_drain_retired_docs();
    if (!name) return cfb::STG_E_INVALIDNAME;
    ustr nm;
    if (!read_wstr_safe(name, nm)) return cfb::STG_E_INVALIDPOINTER;
    HRESULT hr;
    HANDLE h = open_file((const WCHAR *)nm.c_str(), false, 3, 3, &hr);
    if (!h) return hr;
    FileBacking b(h);
    uint8_t sig[8] = {};
    size_t got = 0;
    static const uint8_t SIG[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    if ((hr = b.read(0, sig, 8, &got)) < 0) return hr;
    return got == 8 && !memcmp(sig, SIG, 8) ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_StgIsStorageILockBytes(ILockBytes *lb)
{
    ole32_drain_retired_docs();
    if (!lb || !tt_probe_com_iface(lb, 10, true)) return cfb::STG_E_INVALIDPOINTER;
    static const uint8_t SIG[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    struct Stage { STATSTG st; uint8_t sig[8]; ULONG got; };
    auto *sg = static_cast<Stage *>(tt_heap_alloc(sizeof(Stage), true));
    if (!sg) return cfb::STG_E_INSUFFICIENTMEMORY;
    tt::UnwindUndo sg_u(sg, tt_heap_free);
    HRESULT shr;
    { tt::AppCall app; shr = lb->Stat(&sg->st, STATFLAG_NONAME); }
    WCHAR *pwcs = shr >= 0 ? sg->st.pwcsName : nullptr;
    if (pwcs) tt_CoTaskMemFree(pwcs);
    if (shr >= 0 && sg->st.cbSize < 8) {   /* no Read past the program's end */
        sg_u.end();
        tt_heap_free(sg);
        return S_FALSE;
    }
    ULONG off = 0;
    HRESULT hr = S_OK;
    while (off < 8) {
        sg->got = 0;
        { tt::AppCall app; hr = lb->ReadAt(off, sg->sig + off, 8 - off, &sg->got); }
        if (hr < 0) break;
        ULONG got = sg->got;
        if (got == 0 || got > 8 - off || (shr < 0 && got < 8 - off)) break;
        off += got;
    }
    bool match = (hr >= 0 && off == 8 && !memcmp(sg->sig, SIG, 8));
    sg_u.end();
    tt_heap_free(sg);
    if (hr < 0) return hr;
    return match ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_StgCreateDocfileOnILockBytes(ILockBytes *lb, DWORD mode, DWORD reserved, IStorage **out)
{
    ole32_drain_retired_docs();
    if (!out || !tt_poke(out, (IStorage *)nullptr)) return cfb::STG_E_INVALIDPOINTER;
    if (!lb || !tt_probe_com_iface(lb, 10, true)) return cfb::STG_E_INVALIDPOINTER;
    if (reserved) return cfb::STG_E_INVALIDPARAMETER;
    /* Win11 26100 creates a read-only root on an ILockBytes (the header is written; the root denies writes) */
    HRESULT hr = check_create_mode(access(mode) == STGM_READ ? mode | STGM_READWRITE : mode);
    if (hr < 0) return hr;
    if (mode & STGM_DELETEONRELEASE) return cfb::STG_E_INVALIDFLAG;
    /* an ILockBytes always exists, even empty: without STGM_CREATE it is STG_E_FILEALREADYEXISTS (Win11 26100) */
    if (!(mode & (STGM_CREATE | STGM_CONVERT))) return cfb::STG_E_FILEALREADYEXISTS;
    auto *b = new (std::nothrow) LockBytesBacking(lb);
    if (!b) return cfb::STG_E_INSUFFICIENTMEMORY;
    tt::UnwindUndo b_u(b, LockBytesBacking::destroy);
    if (!b->held) { b_u.end(); LockBytesBacking::destroy(b); return cfb::STG_E_INVALIDPOINTER; }
    if ((hr = b->acquire_lock()) < 0) { b_u.end(); LockBytesBacking::destroy(b); return hr; }
    Doc *doc = new (std::nothrow) Doc();
    if (!doc) { b_u.end(); LockBytesBacking::destroy(b); return cfb::STG_E_INSUFFICIENTMEMORY; }
    doc->bk.reset(b);
    doc->bk_destroy = LockBytesBacking::destroy;
    b_u.end();
    {
        tt::UnwindUndo doc_u(doc, Doc::destroy);
        if ((hr = doc->file.create(doc->bk.get(), 3, (mode & STGM_TRANSACTED) != 0)) < 0) {
            doc_u.end();
            Doc::destroy(doc);
            return hr;
        }
        doc_u.end();
    }
    IStorage *s = make_root(doc, mode);
    if (!s) return cfb::STG_E_INSUFFICIENTMEMORY;
    if (!tt_poke(out, s)) { s->Release(); return cfb::STG_E_INVALIDPOINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_StgOpenStorageOnILockBytes(ILockBytes *lb, IStorage *priority, DWORD mode, SNB exclude, DWORD reserved, IStorage **out)
{
    ole32_drain_retired_docs();
    if (!out || !tt_poke(out, (IStorage *)nullptr)) return cfb::STG_E_INVALIDPOINTER;
    if (!lb || !tt_probe_com_iface(lb, 10, true)) return cfb::STG_E_INVALIDPOINTER;
    if (priority && !tt_probe_com_iface(priority, 18, true)) return cfb::STG_E_INVALIDPOINTER;
    if (reserved) return cfb::STG_E_INVALIDPARAMETER;
    HRESULT hr = check_open_mode(mode);
    if (hr < 0) return hr;
    if (exclude && !(mode & STGM_TRANSACTED) && !can_write(mode)) return cfb::STG_E_ACCESSDENIED;
    if (priority) { tt::AppCall app; priority->Release(); }
    auto *bk = new (std::nothrow) LockBytesBacking(lb);
    if (!bk) return cfb::STG_E_INSUFFICIENTMEMORY;
    tt::UnwindUndo bk_u(bk, LockBytesBacking::destroy);
    if (!bk->held) { bk_u.end(); LockBytesBacking::destroy(bk); return cfb::STG_E_INVALIDPOINTER; }
    DWORD sh = mode & 0x70u;
    bool need_lock = can_write(mode) || sh == STGM_SHARE_EXCLUSIVE || (mode & STGM_PRIORITY) != 0;
    if (need_lock && (hr = bk->acquire_lock()) < 0) { bk_u.end(); LockBytesBacking::destroy(bk); return hr; }
    Doc *doc = new (std::nothrow) Doc();
    if (!doc) { bk_u.end(); LockBytesBacking::destroy(bk); return cfb::STG_E_INSUFFICIENTMEMORY; }
    doc->bk.reset(bk);
    doc->bk_destroy = LockBytesBacking::destroy;
    bk_u.end();
    return open_doc(doc, mode, exclude, out);
}

/* StgSetTimes: the times of the file itself */
static WINAPI HRESULT tt_StgSetTimes(const WCHAR *name, const FILETIME_ *c, const FILETIME_ *a, const FILETIME_ *m)
{
    tt::KeepErrno keep_errno;
    ole32_drain_retired_docs();
    if (!name) return cfb::STG_E_INVALIDNAME;
    ustr nm;
    if (!read_wstr_safe(name, nm)) return cfb::STG_E_INVALIDPOINTER;
    FILETIME_ cs{}, as{}, ms{};
    if (c && !tt_peek_copy(&cs, c, sizeof cs)) return cfb::STG_E_INVALIDPOINTER;
    if (a && !tt_peek_copy(&as, a, sizeof as)) return cfb::STG_E_INVALIDPOINTER;
    if (m && !tt_peek_copy(&ms, m, sizeof ms)) return cfb::STG_E_INVALIDPOINTER;
    HRESULT hr;
    K32(CreateFileW, HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    HANDLE h = CreateFileW_((const WCHAR *)nm.c_str(), 0x100 /* FILE_WRITE_ATTRIBUTES */, 3, nullptr, 3, 0x80, nullptr);
    if (h == (HANDLE)(intptr_t)-1) return stg_from_win32(last_error());
    K32(SetFileTime, BOOL (WINAPI *)(HANDLE, const FILETIME_ *, const FILETIME_ *, const FILETIME_ *));
    hr = SetFileTime_(h, c ? &cs : nullptr, a ? &as : nullptr, m ? &ms : nullptr) ? S_OK : stg_from_win32(last_error());
    K32(CloseHandle, BOOL (WINAPI *)(HANDLE));
    CloseHandle_(h);
    return hr;
}

TT_EXPORTS("ole32", ole32_storage, TT_X(StgCreateDocfile), TT_X(StgOpenStorage), TT_X(StgCreateStorageEx), TT_X(StgOpenStorageEx),
           TT_X(StgIsStorageFile), TT_X(StgIsStorageILockBytes), TT_X(StgCreateDocfileOnILockBytes),
           TT_X(StgOpenStorageOnILockBytes), TT_X(StgSetTimes))
