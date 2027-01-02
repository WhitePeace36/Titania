/* Throwing MSVC C++ exceptions from builtin code (x86-64): see src/cxx_throw.h. Used by the C++
 * support of msvcrt.dll and the UCRT (src/msvcrt_cxx.cpp, src/vcruntime.cpp). */
#ifdef __x86_64__
#include "cxx_throw.h"
#include <stdio.h>
#include <stdlib.h>

using namespace cxxthrow;

extern "C" const char __ehdr_start[];     /* Titania's ELF header: the base of every RVA below */
extern "C" WINAPI void tt_raise_exception_impl(DWORD code, DWORD flags, DWORD nargs, const ULONG_PTR *args, CONTEXT *ctx);

/* ------------------------------------------------------------------ RTTI descriptors */
namespace cxxthrow {
int init_done;
static rtti_class *rtti_list;
static pthread_once_t init_once = PTHREAD_ONCE_INIT;
ULONG_PTR image_base() { return (ULONG_PTR)__ehdr_start; }
static UINT rva(const void *p) { return p ? (UINT)((ULONG_PTR)p - image_base()) : 0; }
void rtti_register(rtti_class *c) { c->next = rtti_list; rtti_list = c; }

static void fill(rtti_class *c, const void *ti_vtable)
{
    c->td.vtable = ti_vtable;
    c->td.undecorated = nullptr;
    snprintf(c->td.mangled, sizeof c->td.mangled, "%s", c->mangled);
    rtti_class *chain[8]; UINT n = 0;
    for (rtti_class *k = c; k && n < 8; k = k->base) chain[n++] = k;
    c->cti = { 0, rva(&c->td), { 0, -1, 0 }, c->size, rva(c->copy_ctor) };
    c->bd = { rva(&c->td), n - 1, { 0, -1, 0 }, 0x40 /* BCD_HASPCHD */, rva(&c->hier) };
    c->hier = { 0, 0, n, rva(c->bases) };
    for (UINT i = 0; i < n; i++) { c->bases[i] = rva(&chain[i]->bd); c->cta.info[i] = rva(&chain[i]->cti); }
    c->cta.count = n;
    c->ti = { 0, rva(c->dtor), 0, rva(&c->cta) };
    c->col = { 1, 0, 0, rva(&c->td), rva(&c->hier), rva(&c->col) };
    if (c->vtable) c->vtable[0] = &c->col;
}
static void init_all()
{
    const void *tiv = tt_builtin_lookup("msvcrt", "??_7type_info@@6B@");
    for (rtti_class *c = rtti_list; c; c = c->next) fill(c, tiv);
    __atomic_store_n(&init_done, 1, __ATOMIC_RELEASE);
}
__attribute__((noinline)) void init_slow() { pthread_once(&init_once, init_all); }
} // namespace cxxthrow

/* ------------------------------------------------------------------ raising */
/* entered by jmp from an export with %rax = builder and the export's caller's registers intact */
__asm__(".macro CXXTHROW_SAVE_REGS\n\t"
        "movq %rbx, 0x90(%rax)\n\tmovq %rbp, 0xa0(%rax)\n\tmovq %rsi, 0xa8(%rax)\n\tmovq %rdi, 0xb0(%rax)\n\t"
        "movq %r12, 0xd8(%rax)\n\tmovq %r13, 0xe0(%rax)\n\tmovq %r14, 0xe8(%rax)\n\tmovq %r15, 0xf0(%rax)\n\t"
        "movq %rcx, 0x80(%rax)\n\tmovq %rdx, 0x88(%rax)\n\tmovq %r8, 0xb8(%rax)\n\tmovq %r9, 0xc0(%rax)\n\t"
        "movq $0, 0x78(%rax)\n\tmovq $0, 0xc8(%rax)\n\tmovq $0, 0xd0(%rax)\n\t"
        "fxsave 0x100(%rax)\n\tstmxcsr 0x34(%rax)\n\tmovl $0x10000f, 0x30(%rax)\n\t"
        "movw %cs, 0x38(%rax)\n\tmovw %ds, 0x3a(%rax)\n\tmovw %es, 0x3c(%rax)\n\tmovw %fs, 0x3e(%rax)\n\tmovw %gs, 0x40(%rax)\n\tmovw %ss, 0x42(%rax)\n\tpushfq\n\tpopq %r10\n\tmovl %r10d, 0x44(%rax)\n"
        ".endm\n"
        ".text\n\t.globl tt_cxxthrow_entry\n\t.type tt_cxxthrow_entry,@function\n"
        "tt_cxxthrow_entry:\n\t"
        ".cfi_startproc\n\t"
        "pushq %rbp\n\t.cfi_def_cfa_offset 16\n\t.cfi_offset %rbp, -16\n\t"
        "movq %rsp, %rbp\n\t.cfi_def_cfa_register %rbp\n\tandq $-16, %rsp\n\tsubq $0x6a0, %rsp\n\t"   /* room for the XSTATE (tt_xstate_raise) */
        "movq %rax, %r11\n\t"
        "leaq 0x30(%rsp), %rax\n\t"
        "CXXTHROW_SAVE_REGS\n\t"
        "movq (%rbp), %r10\n\tmovq %r10, 0xa0(%rax)\n\t"
        "leaq 16(%rbp), %r10\n\tmovq %r10, 0x98(%rax)\n\t"        /* the caller's rsp after the return */
        "movq 8(%rbp), %r10\n\tmovq %r10, 0xf8(%rax)\n\t"         /* rip: the return address */
        "movq %rax, %r8\n\tmovq %r11, %r9\n\t"
        "call tt_cxxthrow_impl\n\tud2\n\t"
        ".cfi_endproc\n\t.size tt_cxxthrow_entry, .-tt_cxxthrow_entry\n");

namespace {
void __attribute__((noreturn)) raise_cxx(void *obj, const cxx_exception_type *ti, ULONG_PTR base, CONTEXT *ctx)
{
    ULONG_PTR args[4] = { 0x19930520, (ULONG_PTR)obj, (ULONG_PTR)ti, base };
    tt_raise_exception_impl(CXX_EXCEPTION, 1 /* EXCEPTION_NONCONTINUABLE */, 4, args, ctx);
    abort();
}
struct pending_throw { builder_t b; ULONG_PTR a0, a1; };
__thread pending_throw pending;
extern "C" WINAPI const cxx_exception_type *pending_builder(void *obj, ULONG_PTR, ULONG_PTR)
{
    pending_throw p = pending;
    pending.b = nullptr;
    return p.b(obj, p.a0, p.a1);
}
} // namespace
extern "C" WINAPI void tt_cxx_throw_impl(void *object, const void *type, CONTEXT *ctx);
extern "C" WINAPI void __attribute__((noreturn)) tt_cxxthrow_impl(ULONG_PTR a0, ULONG_PTR a1, CONTEXT *ctx, builder_t b)
{
    init();
    alignas(16) char obj[256];
    const cxx_exception_type *ti = b(obj, a0, a1);
    if (!ti) { tt_cxx_throw_impl(nullptr, nullptr, ctx); abort(); }   /* throw; */
    raise_cxx(obj, ti, image_base(), ctx);
}
extern "C" WINAPI builder_t tt_cxxthrow_take_pending(void) { return pending.b ? pending_builder : nullptr; }
namespace cxxthrow {
void throw_later(builder_t b, ULONG_PTR a0, ULONG_PTR a1) { if (!pending.b) pending = { b, a0, a1 }; }
}
#endif
