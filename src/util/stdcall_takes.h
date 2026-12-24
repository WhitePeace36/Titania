#pragma once
/* TT_TAKES(stub, n): the stub (a WINAPI function without arguments that answers "not implemented") as an export that takes
 * n stack words. On x86 the callee removes its arguments: one that removes none moves the caller's stack pointer. x64: the
 * stub itself. n is Windows' number: tests/conformance/windows-26100-i386-pops.tsv. */
#include "titania.h"
#if TT_64
#define TT_TAKES(stub, n) stub
#else
#include <utility>
namespace tt {
template <size_t> using stack_word = uint32_t;
template <auto Stub, typename Words> struct takes;
template <auto Stub, size_t... I> struct takes<Stub, std::index_sequence<I...>> {
    static WINAPI uint32_t call(stack_word<I>...) { return (uint32_t)Stub(); }
};
}
#define TT_TAKES(stub, n) tt::takes<stub, std::make_index_sequence<n>>::call
#endif
