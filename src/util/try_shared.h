/* Non-throwing shared_ptr and unique_ptr factories for -fno-exceptions builds.
 * Unlike std::make_shared, std::make_unique, and std::shared_ptr<T>(new (std::nothrow) T),
 * these never invoke throwing ::operator new (including for the libstdc++ control block)
 * and return an empty smart pointer on OOM without leaking the object. */
#pragma once
#include <cstddef>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

namespace tt {
namespace detail {

/* Covers libstdc++ _Sp_counted_deleter (32 B on x64, 20 B on i386) plus small deleters. */
inline constexpr size_t kTrySharedCtrlSize = 64;

template <typename U>
struct TrySharedCtrlAlloc {
    using value_type = U;
    void *prealloc = nullptr;

    TrySharedCtrlAlloc() noexcept = default;
    explicit TrySharedCtrlAlloc(void *p) noexcept : prealloc(p) {}
    template <typename V>
    TrySharedCtrlAlloc(const TrySharedCtrlAlloc<V> &o) noexcept : prealloc(o.prealloc) {}

    U *allocate(size_t n) noexcept
    {
        static_assert(sizeof(U) <= kTrySharedCtrlSize,
                      "shared_ptr control block exceeds preallocated buffer");
        static_assert(alignof(U) <= alignof(std::max_align_t),
                      "shared_ptr control block alignment exceeds max_align_t");
        if (n == 1 && prealloc) {
            void *p = prealloc;
            prealloc = nullptr;
            return static_cast<U *>(p);
        }
        __builtin_trap();
    }
    void deallocate(U *p, size_t) noexcept { ::operator delete(p); }
    template <typename V>
    bool operator==(const TrySharedCtrlAlloc<V> &) const noexcept { return true; }
};

} // namespace detail

template <typename T, typename Deleter = std::default_delete<T>>
std::shared_ptr<T> try_wrap_shared(std::remove_extent_t<T> *raw, Deleter del = {}) noexcept
{
    if (!raw) return {};
    void *ctrl = ::operator new(detail::kTrySharedCtrlSize, std::nothrow);
    if (!ctrl) {
        del(raw);
        return {};
    }
    return std::shared_ptr<T>(raw, std::move(del), detail::TrySharedCtrlAlloc<char>{ ctrl });
}

template <typename T, typename... Args,
          std::enable_if_t<!std::is_array_v<T>, int> = 0>
std::shared_ptr<T> try_make_shared(Args &&...args) noexcept
{
    using MutT = std::remove_const_t<T>;
    void *ctrl = ::operator new(detail::kTrySharedCtrlSize, std::nothrow);
    if (!ctrl) return {};
    MutT *raw = new (std::nothrow) MutT(std::forward<Args>(args)...);
    if (!raw) {
        ::operator delete(ctrl);
        return {};
    }
    return std::shared_ptr<T>(raw, std::default_delete<T>{}, detail::TrySharedCtrlAlloc<char>{ ctrl });
}

template <typename T, std::enable_if_t<std::is_unbounded_array_v<T>, int> = 0>
std::shared_ptr<T> try_make_shared(size_t n) noexcept
{
    using MutElem = std::remove_const_t<std::remove_extent_t<T>>;
    void *ctrl = ::operator new(detail::kTrySharedCtrlSize, std::nothrow);
    if (!ctrl) return {};
    MutElem *raw = new (std::nothrow) MutElem[n]();
    if (!raw) {
        ::operator delete(ctrl);
        return {};
    }
    return std::shared_ptr<T>(raw, std::default_delete<T>{}, detail::TrySharedCtrlAlloc<char>{ ctrl });
}

template <typename T, typename... Args,
          std::enable_if_t<!std::is_array_v<T>, int> = 0>
std::unique_ptr<T> try_make_unique(Args &&...args) noexcept
{
    using MutT = std::remove_const_t<T>;
    return std::unique_ptr<T>(new (std::nothrow) MutT(std::forward<Args>(args)...));
}

template <typename T, std::enable_if_t<std::is_unbounded_array_v<T>, int> = 0>
std::unique_ptr<T> try_make_unique(size_t n) noexcept
{
    using MutElem = std::remove_const_t<std::remove_extent_t<T>>;
    return std::unique_ptr<T>(new (std::nothrow) MutElem[n]());
}

} // namespace tt
