/* Unwind-safe dynamic guest-addressable (< 2 GiB on non-LAA i386) byte scratch buffer.
 * Allocates via tt_heap_alloc(n, true) and registers tt::UnwindUndo(ptr, free_buf) so
 * SEH/longjmp unwinds across Win32/NT hooks or guest callbacks never leak the buffer. */
#pragma once
#include "unwind_undo.h"

namespace tt {

struct GuestScratchBuf {
    BYTE *ptr = nullptr;
    size_t cap = 0;
    UnwindUndo u_;

    static void free_buf(void *p) noexcept
    {
        if (p) tt_heap_free(p);
    }

    [[gnu::always_inline]] GuestScratchBuf() noexcept : u_(nullptr, free_buf) {}
    [[gnu::always_inline]] explicit GuestScratchBuf(size_t n) noexcept
        : ptr(n ? static_cast<BYTE *>(tt_heap_alloc(n, true)) : nullptr),
          cap(ptr ? n : 0),
          u_(ptr, free_buf) {}
    [[gnu::always_inline]] ~GuestScratchBuf() noexcept
    {
        u_.end();
        if (ptr) tt_heap_free(ptr);
    }
    [[gnu::always_inline]] bool alloc(size_t n) noexcept
    {
        if (ptr) {
            u_.held(nullptr);
            tt_heap_free(ptr);
            ptr = nullptr;
            cap = 0;
        }
        if (!n) return false;
        ptr = static_cast<BYTE *>(tt_heap_alloc(n, true));
        if (!ptr) return false;
        cap = n;
        u_.held(ptr);
        return true;
    }
    GuestScratchBuf(const GuestScratchBuf &) = delete;
    GuestScratchBuf &operator=(const GuestScratchBuf &) = delete;
    explicit operator bool() const noexcept { return ptr != nullptr; }
    BYTE *get() const noexcept { return ptr; }
};

} /* namespace tt */
