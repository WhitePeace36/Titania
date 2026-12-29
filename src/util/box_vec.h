/* Heap-boxed object or vector that lives across a call into the program, under an UnwindUndo so an exception the
 * program raises (no destructor runs) does not leak it. Declare on the stack of the function that calls the program;
 * p / v is nullptr when out of memory. Optional Drop(T *) runs on non-null p before delete p. */
#pragma once
#include "unwind_undo.h"
#include <new>
#include <vector>

namespace tt {

template <class T, void (*Drop)(T *) = nullptr> struct Box {
    T *p;
    UnwindUndo u;
    static void drop(void *q) {
        T *t = static_cast<T *>(q);
        if (!t) return;
        if constexpr (Drop != nullptr) Drop(t);
        delete t;
    }
    __attribute__((always_inline)) Box(bool record = true)
        : p(new (std::nothrow) T()), u(p, drop, false, record) {}
    __attribute__((always_inline)) ~Box() { u.end(); drop(p); }
    explicit operator bool() const noexcept { return p != nullptr; }
    T *operator->() const noexcept { return p; }
    T &operator*() const noexcept { return *p; }
    Box(const Box &) = delete;
    Box &operator=(const Box &) = delete;
};

template <class T> struct BoxVec {
    std::vector<T> *v;
    UnwindUndo u;
    __attribute__((always_inline)) BoxVec(bool record = true) : v(new (std::nothrow) std::vector<T>()),
        u(v, [](void *p) { delete static_cast<std::vector<T> *>(p); }, false, record) {}
    __attribute__((always_inline)) ~BoxVec() { u.end(); delete v; }
    BoxVec(const BoxVec &) = delete;
    BoxVec &operator=(const BoxVec &) = delete;
};

}
