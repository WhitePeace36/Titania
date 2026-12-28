/* A vector that lives across a call into the program: on the heap under an UnwindUndo, so an exception the program
 * raises (no destructor runs) does not leak its buffer. Declare it on the stack of the function that calls the program;
 * v is nullptr when out of memory. */
#pragma once
#include "unwind_undo.h"
#include <new>
#include <vector>

namespace tt {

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
