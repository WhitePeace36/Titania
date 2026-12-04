/*
 * Throwing MSVC C++ exceptions from builtin code (x86-64): the msvcrt.dll/ucrtbase C++ support
 * (src/msvcrt_cxx.cpp, src/vcruntime.cpp) raises bad_cast, bad_typeid, __non_rtti_object with
 * MSVC RTTI descriptors for its objects.
 *
 * Titania frames have no unwind information, so an exception raised in a builtin function must
 * start its stack walk in the PE frame that called the export. Exports that may throw are wrapped
 * (CXX_GUARDED): the implementation asks for a throw with throw_later() and returns; the wrapper
 * sees the request, captures its caller's context and calls a builder, which constructs the
 * exception object in the raising frame.
 */
#pragma once
#ifdef __x86_64__
#include "titania.h"

namespace cxxthrow {

constexpr DWORD CXX_EXCEPTION = 0xE06D7363;

/* image-relative MSVC RTTI and throw descriptors (x64) */
struct rtti_type { const void *vtable; char *undecorated; char mangled[64]; };
struct this_ptr_offsets { int this_offset, vbase_descr, vbase_offset; };
struct cxx_type_info { UINT flags; UINT type_info; this_ptr_offsets offsets; UINT size; UINT copy_ctor; };
struct cxx_exception_type { UINT flags; UINT destructor; UINT custom_handler; UINT type_info_table; };
struct col_t { UINT signature; int offset; UINT cd_offset; UINT type_descriptor; UINT hierarchy; UINT self; };
struct hierarchy_t { UINT signature, attributes, count; UINT bases; };
struct base_desc_t { UINT type_descriptor, num_contained; this_ptr_offsets where; UINT attributes; UINT hierarchy; };

/* One class with single inheritance. Descriptors are filled on first use (init): RVAs are
 * relative to Titania's own ELF image, which holds every descriptor. vtable (optional) is the
 * class's vftable array with the complete object locator in slot 0. */
struct rtti_class {
    const char *mangled;
    rtti_class *base;
    UINT size;
    void *copy_ctor, *dtor;
    const void **vtable;
    rtti_type td;
    cxx_type_info cti;
    base_desc_t bd;
    hierarchy_t hier; UINT bases[8];
    col_t col;
    struct { UINT count; UINT info[8]; } cta;
    cxx_exception_type ti;
    rtti_class *next;
};
void rtti_register(rtti_class *c);               /* from constructors: only links c into a list */

void init_slow();
extern int init_done;
static inline void init() { if (__builtin_expect(!__atomic_load_n(&init_done, __ATOMIC_ACQUIRE), 0)) init_slow(); }
ULONG_PTR image_base();

/* ---- throwing ---- */
typedef const cxx_exception_type *(WINAPI *builder_t)(void *obj, ULONG_PTR a0, ULONG_PTR a1);
/* the builder fills obj (at most 256 bytes) and returns the throw descriptor */
/* sym calls impl (at most four register arguments); a throw requested during the call is raised
 * from sym's caller */
#define CXX_GUARDED(sym, impl)                                                                   \
    extern "C" WINAPI void sym(void);                                                            \
    __asm__(".text\n\t.globl " #sym "\n\t.type " #sym ",@function\n" #sym ":\n\t"               \
            "pushq %rbp\n\tmovq %rsp, %rbp\n\tandq $-16, %rsp\n\tsubq $0x30, %rsp\n\t"           \
            "call " #impl "\n\tmovq %rax, 0x20(%rsp)\n\t"                                        \
            "call tt_cxxthrow_take_pending\n\ttestq %rax, %rax\n\tjnz 1f\n\t"                    \
            "movq 0x20(%rsp), %rax\n\tmovq %rbp, %rsp\n\tpopq %rbp\n\tret\n"                     \
            "1:\n\tmovq %rbp, %rsp\n\tpopq %rbp\n\tjmp tt_cxxthrow_entry\n");
void throw_later(builder_t b, ULONG_PTR a0, ULONG_PTR a1);     /* inside a CXX_GUARDED call */

} // namespace cxxthrow
#endif
