/*
 * Shared pieces of the builtin msvcp140 (x86-64 only): MSVC RTTI descriptors for the objects Titania
 * creates (exceptions, facets, streams), throwing MSVC C++ exceptions from builtin code, and the MSVC
 * std::string layout.
 *
 * Throwing from builtin code: Titania frames have no unwind information, so an exception raised in a
 * builtin function must start its stack walk in the PE frame that called the export. Exports that
 * always throw are tiny assembly entries (MSVCP_THROWER) that capture the caller's context and call
 * a builder, which constructs the exception object in the raising frame. Exports that throw only
 * sometimes are wrapped (MSVCP_GUARDED): the implementation asks for a throw with msvcp_throw_later()
 * and returns; the wrapper sees the request and raises with the caller's context.
 */
#pragma once
#ifdef __x86_64__
#include "titania.h"

namespace msvcp {

constexpr DWORD CXX_EXCEPTION = 0xE06D7363;
constexpr UINT CLASS_IS_SIMPLE_TYPE = 1, CLASS_HAS_VIRTUAL_BASE_CLASS = 4;

/* image-relative MSVC RTTI and throw descriptors (x64) */
struct rtti_type { const void *vtable; char *undecorated; char mangled[64]; };
struct this_ptr_offsets { int this_offset, vbase_descr, vbase_offset; };
struct cxx_type_info { UINT flags; UINT type_info; this_ptr_offsets offsets; UINT size; UINT copy_ctor; };
struct cxx_exception_type { UINT flags; UINT destructor; UINT custom_handler; UINT type_info_table; };
struct col_t { UINT signature; int offset; UINT cd_offset; UINT type_descriptor; UINT hierarchy; UINT self; };
struct hierarchy_t { UINT signature, attributes, count; UINT bases; };
struct base_desc_t { UINT type_descriptor, num_contained; this_ptr_offsets where; UINT attributes; UINT hierarchy; };

/* One class with single inheritance. Descriptors are filled on first use (msvcp_init): RVAs are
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
#define MSVCP_RTTI(c) __attribute__((constructor)) static void reg_##c(void) { msvcp::rtti_register(&c); }

void init_slow();
extern int init_done;
static inline void init() { if (__builtin_expect(!__atomic_load_n(&init_done, __ATOMIC_ACQUIRE), 0)) init_slow(); }
ULONG_PTR image_base();

/* an object of class c (vtable set) */
inline const void *vptr_of(const rtti_class &c) { return &c.vtable[1]; }

/* ---- throwing ---- */
typedef const cxx_exception_type *(WINAPI *builder_t)(void *obj, ULONG_PTR a0, ULONG_PTR a1);
/* the builder fills obj (at most 256 bytes) and returns the throw descriptor */
#define MSVCP_THROWER(sym, builder)                                                              \
    extern "C" WINAPI void sym(void);                                                            \
    __asm__(".text\n\t.globl " #sym "\n\t.type " #sym ",@function\n" #sym ":\n\t"               \
            "leaq " #builder "(%rip), %rax\n\tjmp tt_msvcp_throw_entry\n");
/* sym calls impl (at most four register arguments); a throw requested during the call is raised
 * from sym's caller */
#define MSVCP_GUARDED(sym, impl)                                                                 \
    extern "C" WINAPI void sym(void);                                                            \
    __asm__(".text\n\t.globl " #sym "\n\t.type " #sym ",@function\n" #sym ":\n\t"               \
            "subq $0x28, %rsp\n\tcall " #impl "\n\tmovq %rax, 0x20(%rsp)\n\t"                    \
            "call tt_msvcp_take_pending\n\ttestq %rax, %rax\n\tjnz 1f\n\t"                       \
            "movq 0x20(%rsp), %rax\n\taddq $0x28, %rsp\n\tret\n"                                  \
            "1:\n\taddq $0x28, %rsp\n\tjmp tt_msvcp_throw_entry\n");
void throw_later(builder_t b, ULONG_PTR a0, ULONG_PTR a1);     /* inside a MSVCP_GUARDED call */
bool throw_pending();

/* exception objects (MSVC layouts) */
struct exception_obj { const void *vptr; const char *what; bool do_free; };
struct error_code { int value; const void *category; };
struct system_error_obj : exception_obj { error_code code; };
void exception_init(exception_obj *e, const rtti_class &c, const char *msg, bool copy);
/* the predefined error categories */
const void *generic_category();
const void *system_category();
const void *iostream_category();
extern rtti_class rtti_runtime_error, rtti_system_error, rtti_bad_cast;
/* builders for builtin code (with throw_later): a0 = message */
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_runtime_error(void *obj, ULONG_PTR msg, ULONG_PTR);
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_bad_cast(void *obj, ULONG_PTR msg, ULONG_PTR);

/* ---- MSVC std::basic_string (x64 release layout) ---- */
template <class C> struct basic_string {
    union { C buf[16 / sizeof(C)]; C *ptr; };
    size_t size, res;
    const C *data() const { return res >= 16 / sizeof(C) ? ptr : buf; }
};
void *string_alloc(size_t bytes);                    /* std::allocator's scheme (big blocks aligned, back pointer) */
void string_free(void *p, size_t bytes);
template <class C> void string_init(basic_string<C> *s, const C *p, size_t n)
{
    const size_t sso = 16 / sizeof(C) - 1;
    if (n <= sso) { s->res = sso; for (size_t i = 0; i < n; i++) s->buf[i] = p[i]; s->buf[n] = 0; }
    else {
        size_t cap = n | (16 / sizeof(C) - 1);
        s->ptr = (C *)string_alloc((cap + 1) * sizeof(C));
        for (size_t i = 0; i < n; i++) s->ptr[i] = p[i];
        s->ptr[n] = 0; s->res = cap;
    }
    s->size = n;
}
template <class C> void string_destroy(basic_string<C> *s)
{
    if (s->res >= 16 / sizeof(C)) string_free(s->ptr, (s->res + 1) * sizeof(C));
    s->res = 16 / sizeof(C) - 1; s->size = 0; s->buf[0] = 0;
}

/* builtin functions of other DLLs */
template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

} // namespace msvcp
#endif
