/* crt_o.cpp: ucrtbase.dll's "_o_" names (api-ms-win-crt-private: Windows' own DLLs, Steam). See crt_o.h.
 * "_o_X" is a stub that calls the body of X with the thread's errno exchanged; the bodies know nothing of it, but for the ones that look for
 * a handler (msvcrt.cpp). */
#include "titania.h"
#include "msvcrt_internal.h"
#include "crt_o.h"
#include <algorithm>
#include <errno.h>
#include <iterator>

__thread tt_crt_o_state tt_crt_o;

static void exchange(void) { std::swap(errno, tt_crt_o.other); }
tt_crt_o_pause::tt_crt_o_pause() : frame_(tt_crt_in_o() ? tt_crt_o.frame : 0) { if (frame_) { exchange(); tt_crt_o.frame = 0; } }
tt_crt_o_pause::~tt_crt_o_pause() { if (frame_) { exchange(); tt_crt_o.frame = frame_; } }
extern "C" void tt_crt_o_unwind(uintptr_t sp, bool (*left)(uintptr_t, uintptr_t))
{
    if (tt_crt_o.frame && left(tt_crt_o.frame, sp)) { exchange(); tt_crt_o.frame = 0; }
}

/* ---- the state itself: these are no stubs */
static CDECL int *o__errno(void) { return tt_crt_in_o() ? tt_crt::tt__errno() : &tt_crt_o.other; }
/* with nothing set a refused call comes back quietly; set to NULL it ends the program as a plain one does */
static CDECL void o_quiet(const WCHAR *, const WCHAR *, const WCHAR *, unsigned, uintptr_t) {}
void *tt_crt_o_handler = (void *)o_quiet;
static CDECL void *o__set_invalid_parameter_handler(void *h) { return __atomic_exchange_n(&tt_crt_o_handler, h, __ATOMIC_ACQ_REL); }
static CDECL void *o__get_invalid_parameter_handler(void) { return __atomic_load_n(&tt_crt_o_handler, __ATOMIC_ACQUIRE); }
static CDECL void *o__set_thread_local_invalid_parameter_handler(void *h) { return std::exchange(tt_crt_o.handler, h); }
static CDECL void *o__get_thread_local_invalid_parameter_handler(void) { return tt_crt_o.handler; }

/* ---- the stubs */
#if TT_64
#define TT_EAT_ONLY64(n) n,
#define TT_EAT_ONLY32(n)
#else
#define TT_EAT_ONLY64(n)
#define TT_EAT_ONLY32(n) n,
#endif
static const char *const names[] = {
#define TT_EAT_UCRT_O
#include "eat_shared_names.inc"
#undef TT_EAT_UCRT_O
};
#define STUBS 1088
static_assert(std::size(names) <= STUBS);
extern "C" __attribute__((visibility("hidden"))) const char tt_crt_o_stubs[][16];
extern "C" { __attribute__((visibility("hidden"), used)) void *tt_crt_o_bodies[STUBS]; }
/* The body gets copies of the arguments on the stack, as many as _splitpath_s has. A call inside another "_o_" call (frame deeper than this
 * one) goes straight on; a frame that lies above (left by a jump nobody reported) has the errnos exchanged already. */
#define XSTR(x) #x
#define STR(x) XSTR(x)
#ifdef __x86_64__
static_assert(offsetof(tt_crt_o_state, other) == 8);
__asm__(R"(
    .text
    .balign 16
    .type tt_crt_o_call, @function
    .cfi_startproc
9:  jmp *%r11
    .cfi_endproc
    .balign 16
tt_crt_o_call:                             /* r11d: the stub's number; ms_abi */
    .cfi_startproc
    leaq tt_crt_o_bodies(%rip), %rax
    movq (%rax,%r11,8), %r11
    movq %fs:tt_crt_o@tpoff, %rax
    cmpq %rsp, %rax
    ja 9b
    pushq %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    subq $0x60, %rsp                       /* home, arguments 5 to 10; -8(%rbp): the body */
    movq %r11, -8(%rbp)
    movups 0x30(%rbp), %xmm4
    movups 0x40(%rbp), %xmm5
    movups %xmm4, 0x20(%rsp)
    movups %xmm5, 0x30(%rsp)
    movups 0x50(%rbp), %xmm4
    movups %xmm4, 0x40(%rsp)
    testq %rax, %rax
    movq %rbp, %fs:tt_crt_o@tpoff
    jnz 2f
    movq %fs:_ZN6tt_crt9tls_errnoE@tpoff, %r10
    testq %r10, %r10
    jz 3f
1:  movl (%r10), %eax
    movl %fs:tt_crt_o@tpoff+8, %r11d
    movl %eax, %fs:tt_crt_o@tpoff+8
    movl %r11d, (%r10)
2:  call *-8(%rbp)
    movq %fs:_ZN6tt_crt9tls_errnoE@tpoff, %r10
    movl (%r10), %ecx
    movl %fs:tt_crt_o@tpoff+8, %edx
    movl %ecx, %fs:tt_crt_o@tpoff+8
    movl %edx, (%r10)
    movq $0, %fs:tt_crt_o@tpoff
    leave
    .cfi_remember_state
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_restore_state
3:  subq $0x80, %rsp                       /* this thread's first use of errno */
    movq %rcx, 0x20(%rsp)
    movq %rdx, 0x28(%rsp)
    movq %r8, 0x30(%rsp)
    movq %r9, 0x38(%rsp)
    movaps %xmm0, 0x40(%rsp)
    movaps %xmm1, 0x50(%rsp)
    movaps %xmm2, 0x60(%rsp)
    movaps %xmm3, 0x70(%rsp)
    call _ZN6tt_crt9tt__errnoEv
    movq %rax, %r10
    movq 0x20(%rsp), %rcx
    movq 0x28(%rsp), %rdx
    movq 0x30(%rsp), %r8
    movq 0x38(%rsp), %r9
    movaps 0x40(%rsp), %xmm0
    movaps 0x50(%rsp), %xmm1
    movaps 0x60(%rsp), %xmm2
    movaps 0x70(%rsp), %xmm3
    addq $0x80, %rsp
    jmp 1b
    .cfi_endproc
    .size tt_crt_o_call, .-tt_crt_o_call
    .set tt_crt_o_n, 0
    .balign 16
tt_crt_o_stubs:
    .cfi_startproc
    .rept )" STR(STUBS) R"(
    movl $tt_crt_o_n, %r11d
    jmp tt_crt_o_call
    .balign 16, 0xCC
    .set tt_crt_o_n, tt_crt_o_n + 1
    .endr
    .cfi_endproc
)");
#else
static_assert(offsetof(tt_crt_o_state, other) == 4);
__asm__(R"(
    .text
    .balign 16
    .type tt_crt_o_call, @function
tt_crt_o_call:                             /* eax: the stub's number; cdecl. The x87 stack may hold arguments too (_CIacos) */
    .cfi_startproc
    pushl %ebp
    .cfi_def_cfa_offset 8
    .cfi_offset %ebp, -8
    movl %esp, %ebp
    .cfi_def_cfa_register %ebp
    pushl %ebx
    .cfi_offset %ebx, -12
    pushl %esi
    .cfi_offset %esi, -16
    call 5f
5:  popl %ecx
    movl tt_crt_o_bodies-5b(%ecx,%eax,4), %esi
    movl %gs:tt_crt_o@ntpoff, %ecx
    cmpl %ebp, %ecx
    ja 9f
    subl $0x30, %esp                       /* 12 words of arguments */
    andl $-16, %esp
    movups 0x08(%ebp), %xmm7
    movups %xmm7, 0x00(%esp)
    movups 0x18(%ebp), %xmm7
    movups %xmm7, 0x10(%esp)
    movups 0x28(%ebp), %xmm7
    movups %xmm7, 0x20(%esp)
    movl %ebp, %gs:tt_crt_o@ntpoff
    testl %ecx, %ecx
    jnz 2f
    movl %gs:_ZN6tt_crt9tls_errnoE@ntpoff, %eax
    testl %eax, %eax
    jz 3f
1:  movl (%eax), %ecx
    movl %gs:tt_crt_o@ntpoff+4, %edx
    movl %ecx, %gs:tt_crt_o@ntpoff+4
    movl %edx, (%eax)
2:  call *%esi
    movl %gs:_ZN6tt_crt9tls_errnoE@ntpoff, %ebx
    movl (%ebx), %ecx
    movl %gs:tt_crt_o@ntpoff+4, %esi
    movl %ecx, %gs:tt_crt_o@ntpoff+4
    movl %esi, (%ebx)
    movl $0, %gs:tt_crt_o@ntpoff
    leal -8(%ebp), %esp
    popl %esi
    popl %ebx
    popl %ebp
    .cfi_remember_state
    .cfi_def_cfa %esp, 4
    ret
    .cfi_restore_state
3:  subl $0x20, %esp                       /* this thread's first use of errno: keep SSE2 args across PLT/glibc */
    movaps %xmm0, 0x00(%esp)
    movaps %xmm1, 0x10(%esp)
    call _ZN6tt_crt9tt__errnoEv
    movaps 0x00(%esp), %xmm0
    movaps 0x10(%esp), %xmm1
    addl $0x20, %esp
    jmp 1b
9:  movl %esi, %eax
    popl %esi
    popl %ebx
    popl %ebp
    .cfi_def_cfa %esp, 4
    jmp *%eax
    .cfi_endproc
    .size tt_crt_o_call, .-tt_crt_o_call
    .set tt_crt_o_n, 0
    .balign 16
tt_crt_o_stubs:
    .cfi_startproc
    .rept )" STR(STUBS) R"(
    movl $tt_crt_o_n, %eax
    jmp tt_crt_o_call
    .balign 16, 0xCC
    .set tt_crt_o_n, tt_crt_o_n + 1
    .endr
    .cfi_endproc
)");
#endif

/* The functions that call the program back (their arguments are all words): once nothing is left to refuse, its code sees the plain errno and
 * handlers as before. Which ones Windows shows it: not asked (windows-questions-26 39) */
static const char *const callback[] = { "qsort", "qsort_s", "_lfind", "_lfind_s", "_lsearch", "_lsearch_s", "bsearch", "bsearch_s" };
static void *callback_body[std::size(callback)];
template <size_t K> static CDECL uintptr_t call_back(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d, uintptr_t e, uintptr_t f)
{
    const auto body = (uintptr_t (CDECL *)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t))__atomic_load_n(&callback_body[K], __ATOMIC_ACQUIRE);
    /* bsearch (K == 6) permits key == NULL and passes it to cmp; bsearch_s (K == 7) refuses key == NULL under _o_ */
    if ((K != 6 && !a) || !b || !c || !d || (K > 1 && !e)) return body(a, b, c, d, e, f);
    tt_crt_o_pause pause;
    return body(a, b, c, d, e, f);
}
template <size_t... K> static void *call_back_at(size_t k, std::index_sequence<K...>) { void *const f[] = { (void *)call_back<K>... }; return f[k]; }

/* The names that touch errno only when something is wrong and are called all the time: what is right goes straight on, the rest through the
 * stub as every other name. A failed attempt has changed nothing: HeapAlloc keeps errno. tolower and toupper: a byte only reads a table. raise: a signal's
 * number runs the program's handler, which needs the plain state (sweep344 calls.ucrtbase.raise(99): errno 22 and the handler) */
extern WINAPI void *tt_heap_alloc_ms(size_t n, bool zero);   /* kernel32_heap.cpp */
static const char *const quick[] = { "malloc", "_malloc_base", "calloc", "_calloc_base", "tolower", "toupper", "raise" };
extern "C" { __attribute__((visibility("hidden"), used)) void *tt_crt_o_quick_stub[std::size(quick)], *tt_crt_o_quick_body[std::size(quick)]; }
template <size_t K> static CDECL __attribute__((no_stack_protector)) void *o_malloc(size_t n)
{
    void *p = tt_heap_alloc_ms(n ? n : 1, false);
    return __builtin_expect(p != nullptr, 1) ? p : ((void *(CDECL *)(size_t))tt_crt_o_quick_stub[K])(n);
}
template <size_t K> static CDECL __attribute__((no_stack_protector)) void *o_calloc(size_t a, size_t b)
{
    size_t n;
    if (__builtin_expect(__builtin_mul_overflow(a, b, &n), 0)) n = (size_t)-1;   /* as much as nobody has: the same answer */
    void *p = tt_heap_alloc_ms(n ? n : 1, true);
    return __builtin_expect(p != nullptr, 1) ? p : ((void *(CDECL *)(size_t, size_t))tt_crt_o_quick_stub[K])(n, 1);
}
extern "C" { __attribute__((visibility("hidden"))) extern const char tt_crt_o_tolower[], tt_crt_o_toupper[], tt_crt_o_raise[]; }
#ifdef __x86_64__   /* (GCC gives a function that only jumps on a stack frame) */
#define O_CASE(name, at, most) __asm__(".text\n .balign 16\n .type " #name ", @function\n" #name ": cmpl $" #most ", %ecx\n ja 1f\n" \
    " jmp *tt_crt_o_quick_body+8*" #at "(%rip)\n1: jmp *tt_crt_o_quick_stub+8*" #at "(%rip)\n .size " #name ", .-" #name)
#else
#define O_CASE(name, at, most) __asm__(".text\n .balign 16\n .type " #name ", @function\n" #name ": call 5f\n5: popl %ecx\n cmpl $" #most ", 4(%esp)\n ja 1f\n" \
    " jmp *tt_crt_o_quick_body+4*" #at "-5b(%ecx)\n1: jmp *tt_crt_o_quick_stub+4*" #at "-5b(%ecx)\n .size " #name ", .-" #name)
#endif
O_CASE(tt_crt_o_tolower, 4, 255); O_CASE(tt_crt_o_toupper, 5, 255); O_CASE(tt_crt_o_raise, 6, 31);
static const void *const quick_fn[] = { (void *)o_malloc<0>, (void *)o_malloc<1>, (void *)o_calloc<2>, (void *)o_calloc<3>, tt_crt_o_tolower, tt_crt_o_toupper, tt_crt_o_raise };
static_assert(std::size(quick_fn) == std::size(quick));

/* no stub, so as fast as the plain name: bodies that touch neither errno nor a handler (test_crt_o_1440 plain calls each one with bad arguments, and
 * no recorded row of Windows shows one of them doing it), and what runs the program's code or does not come back */
static const char *const plain[] = {
    "___lc_codepage_func", "___lc_collate_cp_func", "___lc_locale_name_func", "___mb_cur_max_func", "__acrt_iob_func", "__daylight", "__dstbias",
    "__p___argc", "__p___argv", "__p___wargv", "__p__acmdln", "__p__commode", "__p__environ", "__p__fmode", "__p__mbcasemap", "__p__mbctype",
    "__p__pgmptr", "__p__wcmdln", "__p__wenviron", "__p__wpgmptr", "__pctype_func", "__pwctype_func", "__timezone", "__tzname", "_aligned_free",
    "_callnewh", "_cexit", "_endthread", "_endthreadex", "_execute_onexit_table", "_exit", "_fpclass", "_fpclassf", "_free_base", "_get_terminate",
    "_getmbcp", "_isctype", "_isctype_l", "_isleadbyte_l", "_ismbbalnum", "_ismbbalnum_l", "_ismbbalpha", "_ismbbalpha_l", "_ismbbblank",
    "_ismbbblank_l", "_ismbbgraph", "_ismbbgraph_l", "_ismbbkalnum", "_ismbbkalnum_l", "_ismbbkana", "_ismbbkana_l", "_ismbbkprint",
    "_ismbbkprint_l", "_ismbbkpunct", "_ismbbkpunct_l", "_ismbblead", "_ismbblead_l", "_ismbbprint", "_ismbbprint_l", "_ismbbpunct", "_ismbbpunct_l",
    "_ismbbtrail", "_ismbbtrail_l", "_ismbcalnum", "_ismbcalnum_l", "_ismbcalpha", "_ismbcalpha_l", "_ismbcblank", "_ismbcblank_l", "_ismbcdigit",
    "_ismbcdigit_l", "_ismbcgraph", "_ismbcgraph_l", "_ismbchira", "_ismbchira_l", "_ismbckata", "_ismbckata_l", "_ismbcl0", "_ismbcl0_l",
    "_ismbcl1", "_ismbcl1_l", "_ismbcl2", "_ismbcl2_l", "_ismbclegal", "_ismbclegal_l", "_ismbclower", "_ismbclower_l", "_ismbcprint",
    "_ismbcprint_l", "_ismbcpunct", "_ismbcpunct_l", "_ismbcspace", "_ismbcspace_l", "_ismbcsymbol", "_ismbcsymbol_l", "_ismbcupper",
    "_ismbcupper_l", "_iswctype_l", "_lock_file", "_makepath", "_mbbtombc", "_mbbtombc_l", "_mbctohira", "_mbctohira_l", "_mbctokata",
    "_mbctokata_l", "_mbctombb", "_mbctombb_l", "_purecall", "_seh_filter_dll", "_seh_filter_exe", "_tolower", "_toupper", "_towlower_l",
    "_towupper_l", "_unlock_file", "_wcsnset", "_wcsset", "_wmakepath", "abort", "ceil", "ceilf", "exit", "fabs", "floor", "floorf", "free",
    "is_wctype", "isalnum", "isalpha", "isblank", "iscntrl", "isdigit", "isgraph", "isleadbyte", "islower", "isprint", "ispunct", "isspace",
    "isupper", "iswalnum", "iswalpha", "iswascii", "iswblank", "iswcntrl", "iswctype", "iswdigit", "iswgraph", "iswlower", "iswprint", "iswpunct",
    "iswspace", "iswupper", "iswxdigit", "isxdigit", "memset", "nearbyint", "nearbyintf", "nearbyintl", "rand", "rint", "rintf", "round",
    "roundf", "set_terminate", "srand", "terminate", "towlower", "towupper", "wcscpy" };
static bool less(const char *a, const char *b) { return strcmp(a, b) < 0; }
extern "C" void *tt_crt_o_fn(const char *name, void *fn)
{
    static const struct { const char *name; void *fn; } own[] = {
        { "_errno", (void *)o__errno },
        { "_set_invalid_parameter_handler", (void *)o__set_invalid_parameter_handler }, { "_get_invalid_parameter_handler", (void *)o__get_invalid_parameter_handler },
        { "_set_thread_local_invalid_parameter_handler", (void *)o__set_thread_local_invalid_parameter_handler },
        { "_get_thread_local_invalid_parameter_handler", (void *)o__get_thread_local_invalid_parameter_handler } };
    const auto at = std::lower_bound(std::begin(names), std::end(names), name, less);
    if (at == std::end(names) || strcmp(*at, name)) return nullptr;
    for (const auto &o : own) if (!strcmp(o.name, name)) return o.fn;
    if (std::binary_search(std::begin(plain), std::end(plain), name, less)) return fn;
    if (!TT_64 && strstr(name, "_libm_sse2_")) return fn;   /* arguments in xmm0 and xmm1, no errno */
    const size_t i = at - names;
    void *none = nullptr;
    for (size_t k = 0; k < std::size(callback); k++) if (!strcmp(callback[k], name)) {
        __atomic_compare_exchange_n(&callback_body[k], &none, fn, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
        fn = call_back_at(k, std::make_index_sequence<std::size(callback)>());
        none = nullptr;
    }
    __atomic_compare_exchange_n(&tt_crt_o_bodies[i], &none, fn, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    for (size_t k = 0; k < std::size(quick); k++) if (!strcmp(quick[k], name)) {
        __atomic_store_n(&tt_crt_o_quick_body[k], __atomic_load_n(&tt_crt_o_bodies[i], __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
        __atomic_store_n(&tt_crt_o_quick_stub[k], (void *)tt_crt_o_stubs[i], __ATOMIC_RELEASE);
        return (void *)quick_fn[k];
    }
    return (void *)tt_crt_o_stubs[i];
}
