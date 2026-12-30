/* Heap-boxed object or vector that lives across a call into the program, under an UnwindUndo so an exception the
 * program raises (no destructor runs) does not leak it. Declare on the stack of the function that calls the program;
 * p / v is nullptr when out of memory. Optional Drop(T *) runs on non-null p before delete p. */
#pragma once
#include "unwind_undo.h"
#include <new>
#include <type_traits>
#include <utility>
#include <vector>

extern __thread bool tt_unwind_ending;

namespace tt {

template <class T, void (*Drop)(T *) = nullptr> struct Box {
    T *p;
    UnwindUndo u;
    static void free_mem(void *q) noexcept {
        if constexpr (alignof(T) > __STDCPP_DEFAULT_NEW_ALIGNMENT__)
            ::operator delete(q, std::align_val_t(alignof(T)));
        else
            ::operator delete(q);
    }
    static void drop(void *q) {
        T *t = static_cast<T *>(q);
        if (!t) return;
        if constexpr (Drop != nullptr) {
            if (!tt_unwind_ending) {
                UnwindUndo retry(t, drop, false, true);
                Drop(t);
                retry.end();
            }
            ::delete t;
        } else if constexpr (!std::is_trivially_destructible_v<T>) {
            if (!tt_unwind_ending) {
                UnwindUndo mem_u(t, free_mem, false, true);
                t->~T();
                mem_u.end();
                free_mem(t);
            }
        } else {
            ::delete t;
        }
    }
    [[gnu::always_inline]] Box(bool record = true)
        : p(::new (std::nothrow) T()), u(p, drop, false, record) {}
    [[gnu::always_inline]] ~Box() {
        if (p) {
            if constexpr (Drop != nullptr) {
                Drop(p);
                u.end();
                ::delete p;
            } else if constexpr (!std::is_trivially_destructible_v<T>) {
                u.end();
                UnwindUndo mem_u(p, free_mem, false, true);
                p->~T();
                mem_u.end();
                free_mem(p);
            } else {
                u.end();
                ::delete p;
            }
        } else {
            u.end();
        }
    }
    explicit operator bool() const noexcept { return p != nullptr; }
    T *operator->() const noexcept { return p; }
    T &operator*() const noexcept { return *p; }
    Box(const Box &) = delete;
    Box &operator=(const Box &) = delete;
};

template <class T> struct BoxVec {
    std::vector<T> *v;
    UnwindUndo u;
    static void drain(std::vector<T> *vec) {
        while (!vec->empty()) {
            if constexpr (std::is_move_constructible_v<T>) {
                T cur(std::move(vec->back()));
                vec->pop_back();
            } else {
                vec->pop_back();
            }
        }
    }
    static void drop(void *p) {
        auto *vec = static_cast<std::vector<T> *>(p);
        if (!vec) return;
        if constexpr (!std::is_trivially_destructible_v<T>) {
            if (tt_unwind_ending) return;
            if (!vec->empty()) {
                UnwindUndo retry(vec, drop, false, true);
                drain(vec);
                retry.end();
            }
        }
        delete vec;
    }
    [[gnu::always_inline]] BoxVec(bool record = true)
        : v(new (std::nothrow) std::vector<T>()), u(v, drop, false, record) {}
    [[gnu::always_inline]] ~BoxVec() {
        if (v) {
            if constexpr (!std::is_trivially_destructible_v<T>) drain(v);
        }
        u.end();
        delete v;
    }
    BoxVec(const BoxVec &) = delete;
    BoxVec &operator=(const BoxVec &) = delete;
};

}
