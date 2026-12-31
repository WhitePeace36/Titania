/*
 * msvcrt's x86 exception-handling helpers (32-bit runtime only). Programs built with MSVC against
 * the system msvcrt.dll import them; newer ones link their own copies (vcruntime) or use DW2.
 *
 * SEH (__try/__except/__finally), VC6 frame layout, registration record at ebp-0x10:
 *   [ebp-0x18] saved esp  [ebp-0x14] EXCEPTION_POINTERS*  [ebp-0x10] Next  [ebp-0xC] handler
 *   [ebp-0x08] scope table (eh4: XOR security cookie)  [ebp-0x04] try level  [ebp] caller's ebp
 *   - _except_handler3 / _except_handler4_common: walk the scope table from the current try level;
 *     a filter runs with the function's ebp; EXECUTE_HANDLER unwinds globally (RtlUnwind) and
 *     locally (__finally blocks of inner levels), then jumps into the __except block with the
 *     function's esp and ebp. Top level is -1 (eh3) / -2 (eh4).
 *   - _local_unwind2/4, _global_unwind2, _abnormal_termination, _EH_prolog.
 *
 * C++ (/EH): the compiler's thunk loads the function's FuncInfo into eax and jumps to
 * __CxxFrameHandler(3). Frame: registration record, try level (+8), the function's ebp (+12);
 * the saved esp is at frame-4.
 *   - A thrown object arrives as exception 0xE06D7363 { magic, object, ThrowInfo }. The handler
 *     finds a try block covering the current level and a catch whose type matches one of the
 *     thrown type's catchable types (by mangled name, honouring const/volatile and references;
 *     catch(...) takes anything, also SEH exceptions unless the function is /EHs-synchronous),
 *     copies the object into the catch variable (memcpy, copy constructor, virtual bases),
 *     unwinds globally and locally (destructors of the unwind map), runs the catch block with
 *     the function's ebp, destroys the object unless it was rethrown, and continues at the
 *     address the catch block returned.
 *   - _CxxThrowException, rethrow (throw;), __CxxDetectRethrow, __CxxExceptionFilter,
 *     __CxxQueryExceptionSize, and msvcrt's type_info members and vtable.
 */
#ifndef __x86_64__
#include "titania.h"
#include "com.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/same_stack.h"
#include "util/unwind_undo.h"
#include <limits.h>
#include <sys/mman.h>

#define EH_NONCONTINUABLE 0x01
#define EH_UNWINDING      0x02
#define EH_EXIT_UNWIND    0x04
#define CXX_EXCEPTION     0xE06D7363u
#define CXX_MAGIC_1       0x19930520u
#define CXX_MAGIC_2       0x19930521u
#define CXX_MAGIC_3       0x19930522u
#define TYPE_FLAG_CONST     1
#define TYPE_FLAG_VOLATILE  2
#define TYPE_FLAG_REFERENCE 8
#define TYPE_FLAG_WINRT     16
#define CLASS_IS_SIMPLE_TYPE          1
#define CLASS_HAS_VIRTUAL_BASE_CLASS  4
#define FUNC_DESCR_SYNCHRONOUS 1
#define FUNC_DESCR_NOEXCEPT    4

extern "C" WINAPI void tt_RtlUnwind(void *, void *, EXCEPTION_RECORD *, void *);
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

/* ------------------------------------------------------------------ assembly helpers */

extern "C" DWORD call_ebp_func(void *func, void *ebp);
extern "C" void __attribute__((noreturn)) jump_to_handler(void *handler, void *ebp, void *esp);
extern "C" void __attribute__((noreturn)) continue_after_catch(void *frame, void *addr);
__asm__(
    ".text\n"
    /* DWORD call_ebp_func(void *func, void *ebp): call a code block of a function with its ebp */
    ".globl call_ebp_func\n"
    "call_ebp_func:\n"
    "    pushl %ebp\n"
    "    pushl %ebx\n"
    "    pushl %esi\n"
    "    pushl %edi\n"
    "    movl 20(%esp), %eax\n"
    "    movl 24(%esp), %ebp\n"
    "    call *%eax\n"
    "    popl %edi\n"
    "    popl %esi\n"
    "    popl %ebx\n"
    "    popl %ebp\n"
    "    ret\n"
    /* noreturn jump_to_handler(handler, ebp, esp) */
    ".globl jump_to_handler\n"
    "jump_to_handler:\n"
    "    movl 4(%esp), %eax\n"
    "    movl 12(%esp), %ecx\n"
    "    movl 8(%esp), %ebp\n"
    "    movl %ecx, %esp\n"
    "    jmp *%eax\n"
    /* noreturn continue_after_catch(frame, addr): esp = frame[-1], ebp = &frame->ebp */
    ".globl continue_after_catch\n"
    "continue_after_catch:\n"
    "    movl 4(%esp), %edx\n"
    "    movl 8(%esp), %eax\n"
    "    movl -4(%edx), %esp\n"
    "    leal 12(%edx), %ebp\n"
    "    jmp *%eax\n"
    /* __CxxFrameHandler(rec, frame, ctx, dispatch) with the FuncInfo in eax; realign stack to 16 bytes for C */
    ".globl tt___CxxFrameHandler\n"
    ".type tt___CxxFrameHandler, @function\n"
    "tt___CxxFrameHandler:\n"
    "    .cfi_startproc\n"
    "    pushl %ebp\n"
    "    .cfi_def_cfa_offset 8\n"
    "    .cfi_offset %ebp, -8\n"
    "    movl %esp, %ebp\n"
    "    .cfi_def_cfa_register %ebp\n"
    "    andl $-16, %esp\n"
    "    subl $12, %esp\n"
    "    pushl %eax\n"
    "    pushl 20(%ebp)\n"
    "    pushl 16(%ebp)\n"
    "    pushl 12(%ebp)\n"
    "    pushl 8(%ebp)\n"
    "    call cxx_frame_handler\n"
    "    movl %ebp, %esp\n"
    "    popl %ebp\n"
    "    .cfi_def_cfa %esp, 4\n"
    "    ret\n"
    "    .cfi_endproc\n"
    ".size tt___CxxFrameHandler, .-tt___CxxFrameHandler\n"
    /* _EH_prolog: the standard frame setup helper of older MSVC code (eax: handler) */
    ".globl tt__EH_prolog\n"
    "tt__EH_prolog:\n"
    "    pushl $-1\n"
    "    pushl %eax\n"
    "    movl %fs:0, %eax\n"
    "    pushl %eax\n"
    "    movl 12(%esp), %eax\n"
    "    movl %esp, %fs:0\n"
    "    movl %ebp, 12(%esp)\n"
    "    leal 12(%esp), %ebp\n"
    "    pushl %eax\n"
    "    ret\n");
extern "C" EXCEPTION_DISPOSITION tt___CxxFrameHandler(EXCEPTION_RECORD *, void *, CONTEXT *, void *);
extern "C" void tt__EH_prolog(void);

/* ------------------------------------------------------------------ SEH: _except_handler3/4 */

struct scope_entry { int prev; void *filter; void *handler; };
struct seh_frame { EXCEPTION_REGISTRATION_RECORD reg; void *scopetable; int trylevel; DWORD ebp; };
struct eh4_scopetable { DWORD gs_off, gs_xor, eh_off, eh_xor; scope_entry rec[1]; };

static inline void *frame_ebp(seh_frame *f) { return &f->ebp; }
static inline void *frame_esp(seh_frame *f) { return *(void **)((char *)f - 8); }   /* [ebp-0x18] */

/* AbnormalTermination(): as Windows' _local_unwind2, a marker registration record at the head of the chain while
 * __finally blocks run from an unwind (exception, return/goto/break out of __try, longjmp); a __finally running
 * on fall-through is called by the function itself, the head is its own record. TRUE only while the frame is
 * still at the level the marker left it: a __try nested inside the __finally (another level of the same frame)
 * or one in a function it calls (another record on top) sees FALSE, as on Windows (bug: always FALSE). */
struct unwind_marker { EXCEPTION_REGISTRATION_RECORD r; seh_frame *f; int level; };
static EXCEPTION_DISPOSITION CDECL unwind_marker_handler(EXCEPTION_RECORD *, EXCEPTION_REGISTRATION_RECORD *, CONTEXT *, void *)
{
    return ExceptionContinueSearch;   /* only a marker: exceptions and unwinds pass through */
}
static EXCEPTION_REGISTRATION_RECORD **chain_slot(void) { return (EXCEPTION_REGISTRATION_RECORD **)(tt_teb() + TEB_ExceptionList); }
/* run the __finally blocks from the current level down to (excluding) 'stop' */
static void local_unwind(seh_frame *f, const scope_entry *table, int stop, int top)
{
    unwind_marker m;
    m.r.Next = *chain_slot(); m.r.Handler = unwind_marker_handler; m.f = f; m.level = f->trylevel;
    *chain_slot() = &m.r;
    while (f->trylevel != top && f->trylevel != stop) {
        const scope_entry *e = &table[f->trylevel];
        f->trylevel = m.level = e->prev;
        void *handler = e->handler;
        if (!e->filter && handler && tt_code_callable(handler)) {
            tt::AppCall app;
            call_ebp_func(handler, frame_ebp(f));
        }
    }
    *chain_slot() = m.r.Next;
}
extern "C" void tt_cxx_destroy_thrown(const EXCEPTION_RECORD *rec);
/* eh4: _except_handler4 destroys a C++ exception object before it unwinds to an __except; _except_handler3 does not */
static EXCEPTION_DISPOSITION seh_handler(EXCEPTION_RECORD *rec, seh_frame *f, CONTEXT *ctx, const scope_entry *table, int top, bool eh4)
{
    if (rec->ExceptionFlags & (EH_UNWINDING | EH_EXIT_UNWIND)) { local_unwind(f, table, top, top); return ExceptionContinueSearch; }
    EXCEPTION_POINTERS ep = { rec, ctx };
    /* GetExceptionInformation(): the filters run below (while ep lives); the slot is stale afterwards, as on Windows */
#if __GNUC__ >= 12
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdangling-pointer"
#endif
    *(EXCEPTION_POINTERS **)((char *)f - 4) = &ep;
#if __GNUC__ >= 12
#pragma GCC diagnostic pop
#endif
    extern bool tt_trace_budget(unsigned *n, const char *what);
    static unsigned eh3_trace_n;
    if (tt_debug > 1 && tt_trace_budget(&eh3_trace_n, "except_handler3")) TT_TRACE("except_handler3: code %#x frame %p trylevel %d\n", rec->ExceptionCode, (void *)f, f->trylevel);
    for (int level = f->trylevel; level != top; level = table[level].prev) {
        const scope_entry *e = &table[level];
        void *filter = e->filter;
        if (!filter || !tt_code_callable(filter)) continue;   /* a __finally or non-callable filter */
        LONG r;
        {
            tt::AppCall app;
            r = (LONG)call_ebp_func(filter, frame_ebp(f));
        }
        if (tt_debug > 1 && tt_trace_budget(&eh3_trace_n, "except_handler3")) TT_TRACE("except_handler3: level %d filter %p -> %d\n", level, filter, (int)r);
        if (r < 0) return ExceptionContinueExecution;   /* EXCEPTION_CONTINUE_EXECUTION */
        if (r > 0) {                                    /* EXCEPTION_EXECUTE_HANDLER */
            void *handler = e->handler;
            if (!tt_code_callable(handler)) continue;
            if (eh4) tt_cxx_destroy_thrown(rec);
            tt_RtlUnwind(&f->reg, NULL, rec, NULL);
            local_unwind(f, table, level, top);
            f->trylevel = e->prev;
            jump_to_handler(handler, frame_ebp(f), frame_esp(f));
        }
    }
    return ExceptionContinueSearch;
}
static CDECL EXCEPTION_DISPOSITION tt__except_handler3(EXCEPTION_RECORD *rec, seh_frame *f, CONTEXT *ctx, void *dispatch)
{
    (void)dispatch;
    return seh_handler(rec, f, ctx, (const scope_entry *)f->scopetable, -1, false);
}
static CDECL EXCEPTION_DISPOSITION tt__except_handler4_common(ULONG_PTR *cookie, void (*check)(ULONG_PTR), EXCEPTION_RECORD *rec,
                                                              seh_frame *f, CONTEXT *ctx, void *dispatch)
{
    (void)check; (void)dispatch;
    const eh4_scopetable *t = (const eh4_scopetable *)((ULONG_PTR)f->scopetable ^ *cookie);
    return seh_handler(rec, f, ctx, t->rec, -2, true);
}
static CDECL void tt__local_unwind2(seh_frame *f, int trylevel) { local_unwind(f, (const scope_entry *)f->scopetable, trylevel, -1); }
static CDECL void tt__local_unwind4(ULONG_PTR *cookie, seh_frame *f, int trylevel)
{
    const eh4_scopetable *t = (const eh4_scopetable *)((ULONG_PTR)f->scopetable ^ *cookie);
    local_unwind(f, t->rec, trylevel, -2);
}
static CDECL void tt__global_unwind2(EXCEPTION_REGISTRATION_RECORD *f) { tt_RtlUnwind(f, NULL, NULL, NULL); }
static CDECL int tt__abnormal_termination(void)
{
    const unwind_marker *m = (const unwind_marker *)*chain_slot();
    void *h;   /* the head is the program's: peek it; with our handler it is our marker */
    return (uintptr_t)m != (uintptr_t)-1 && tt_peek_ptr(&m->r.Handler, &h) && h == (void *)unwind_marker_handler && m->f->trylevel == m->level;
}

/* ------------------------------------------------------------------ C++ */

struct type_info_ { const void *vtable; char *name; char mangled[1]; };
struct this_ptr_offsets { int this_offset, vbase_descr, vbase_offset; };
struct cxx_type_info { UINT flags; const type_info_ *type_info; this_ptr_offsets offsets; UINT size; void *copy_ctor; };
struct cxx_type_info_table { UINT count; const cxx_type_info *info[3]; };
struct cxx_exception_type { UINT flags; void *destructor; void *custom_handler; const cxx_type_info_table *type_info_table; };
struct unwind_info { int prev; void *handler; };
struct catchblock_info { UINT flags; const type_info_ *type_info; int offset; void *handler; };
struct tryblock_info { int start_level, end_level, catch_level; UINT catchblock_count; const catchblock_info *catchblock; };
struct cxx_function_descr { UINT magic, unwind_count; const unwind_info *unwind_table; UINT tryblock_count; const tryblock_info *tryblock;
                            UINT ipmap_count; const void *ipmap; const void *expect_list; UINT flags; };
struct cxx_frame { EXCEPTION_REGISTRATION_RECORD reg; int trylevel; DWORD ebp; };

typedef void (__attribute__((thiscall)) *copy_ctor_t)(void *dst, const void *src);
typedef void (__attribute__((thiscall)) *copy_ctor_vb_t)(void *dst, const void *src, int vbase);
typedef void (__attribute__((thiscall)) *dtor_t)(void *obj);

/* _set_se_translator: called for non-C++ exceptions in frames with try blocks (/EHa) */
typedef void (CDECL *se_translator_t)(unsigned, EXCEPTION_POINTERS *);
/* UCRT thread storage layout: __current_exception()[-2] == se_translator, +2 == __processing_throw() */
struct CrtEhTls32 {
    se_translator_t se_translator;
    void *unused_pad;
    EXCEPTION_RECORD *cur_rec;
    CONTEXT *cur_ctx;
    int processing_throw;
};
static_assert(offsetof(CrtEhTls32, cur_rec) == 2 * sizeof(void *), "CrtEhTls32 cur_rec offset");
static_assert(offsetof(CrtEhTls32, processing_throw) == 4 * sizeof(void *), "CrtEhTls32 processing_throw offset");
static __thread CrtEhTls32 eh_tls;

static void *get_this_pointer(const this_ptr_offsets *off, void *object)
{
    if (!object) return NULL;
    char *o = (char *)object;
    if (off->vbase_descr >= 0) {
        o += off->vbase_descr;
        o += *(int *)(*(char **)o + off->vbase_offset);
    }
    return o + off->this_offset;
}
static bool is_cxx(const EXCEPTION_RECORD *rec)
{
    return rec->ExceptionCode == CXX_EXCEPTION && rec->NumberParameters == 3 &&
           rec->ExceptionInformation[0] >= CXX_MAGIC_1 && rec->ExceptionInformation[0] <= CXX_MAGIC_3;
}
static const cxx_type_info *find_caught_type(const cxx_exception_type *exc, const catchblock_info *cb)
{
    cxx_exception_type ev = {};
    if (!exc || !tt_peek_copy(&ev, exc, sizeof ev) || !ev.type_info_table) return NULL;
    UINT count = 0;
    if (!tt_peek_copy(&count, &ev.type_info_table->count, sizeof count) || count > 4096) return NULL;
    for (UINT i = 0; i < count; i++) {
        const cxx_type_info *t = NULL;
        if (!tt_peek_copy(&t, &ev.type_info_table->info[i], sizeof t) || !t) continue;
        cxx_type_info tv = {};
        if (!tt_peek_copy(&tv, t, sizeof tv)) continue;
        if (!cb->type_info) return t;   /* catch(...) */
        if (!tv.type_info) continue;
        if (cb->type_info != tv.type_info) {
            size_t l1 = 0, l2 = 0;
            if (!tt_peek_len(tv.type_info->mangled, &l1) ||
                !tt_peek_len(cb->type_info->mangled, &l2) ||
                l1 != l2)
                continue;
            bool eq = true;
            for (size_t off = 0; off < l1; ) {
                size_t chunk = (l1 - off) < 64 ? (l1 - off) : 64;
                char b1[64], b2[64];
                if (!tt_peek_copy(b1, tv.type_info->mangled + off, chunk) ||
                    !tt_peek_copy(b2, cb->type_info->mangled + off, chunk) ||
                    memcmp(b1, b2, chunk)) {
                    eq = false;
                    break;
                }
                off += chunk;
            }
            if (!eq) continue;
        }
        /* a const/volatile object cannot bind to a less qualified catch */
        if ((cb->flags & TYPE_FLAG_CONST) < (ev.flags & TYPE_FLAG_CONST)) continue;
        if ((cb->flags & TYPE_FLAG_VOLATILE) < (ev.flags & TYPE_FLAG_VOLATILE)) continue;
        return t;
    }
    return NULL;
}
static void __attribute__((noreturn)) crt_terminate(void);
/* a C++ exception leaving a destructor that runs while an exception unwinds, and any exception (ANY) leaving the copy constructor of a catch
 * variable, terminates, as with vcruntime's guards around them (recorded: run27 copy_raises_E0001239 and copy_faults; bugs: the next catch
 * further out got it; EHR-9, EMR-2). The guard is a registration record in the
 * stack frame of the call: the search for a handler meets it, and whoever leaves the call takes it off the chain (bugs, FIR-1, FIR-6,
 * FIS-1: a list of the thread kept entries of calls left by a longjmp or a structured exception) */
struct call_guard { EXCEPTION_REGISTRATION_RECORD r; bool over; };
template <bool ANY> static EXCEPTION_DISPOSITION CDECL call_guard_handler(EXCEPTION_RECORD *rec, EXCEPTION_REGISTRATION_RECORD *frame, CONTEXT *, void *)
{
    call_guard *g = (call_guard *)frame;
    if ((!ANY && rec->ExceptionCode != CXX_EXCEPTION) || (rec->ExceptionFlags & (EH_UNWINDING | EH_EXIT_UNWIND)) || g->over) return ExceptionContinueSearch;
    g->over = true;   /* once: what the terminate handler throws goes on */
    tt_log("exception thrown by a destructor during unwinding or by a catch variable's copy constructor: terminate\n");
    crt_terminate();
}
template <bool ANY, class F> static inline void guarded(F call)
{
    call_guard g = { { *chain_slot(), call_guard_handler<ANY> }, false };
    *chain_slot() = &g.r;
    call();
    *chain_slot() = g.r.Next;   /* asked anew: the call may have switched fibers and gone on on another thread */
}
static void copy_exception_to(void *object, void **dest, UINT flags, const cxx_type_info *t, bool use_guard)
{
    if (flags & TYPE_FLAG_REFERENCE) *dest = get_this_pointer(&t->offsets, object);
    else if (t->flags & CLASS_IS_SIMPLE_TYPE) {
        memmove(dest, object, t->size);
        if (t->size == sizeof(void *)) *dest = get_this_pointer(&t->offsets, *dest);   /* a pointer: adjust to the base */
    } else if (void *ctor = t->copy_ctor) {
        if (!tt_code_callable(ctor)) return;
        void *src = get_this_pointer(&t->offsets, object);
        auto invoke = [=] {
            tt::AppCall app;
            if (t->flags & CLASS_HAS_VIRTUAL_BASE_CLASS) ((copy_ctor_vb_t)ctor)(dest, src, 1);
            else ((copy_ctor_t)ctor)(dest, src);
        };
        if (use_guard) guarded<true>(invoke);
        else invoke();
    } else memmove(dest, get_this_pointer(&t->offsets, object), t->size);
}
static void copy_exception(void *object, cxx_frame *f, const catchblock_info *cb, const cxx_type_info *t)
{
    if (!cb->type_info || !cb->type_info->mangled[0] || !cb->offset) return;
    copy_exception_to(object, (void **)((char *)&f->ebp + cb->offset), cb->flags, t, true);
}
/* the per-thread active catch blocks, innermost last (as src/cxx_eh64.cpp). The records are copies: the
 * originals live in dispatch frames that a catch further out abandons (bug: the running catch kept a pointer
 * to its record in its handler's frame, which dangled once a rethrow left that catch; the next "throw;" read
 * the dead stack and crashed) */
struct catch_entry {
    EXCEPTION_RECORD rec;
    CONTEXT *ctx;                             /* the dispatch's, below the running catch block */
    uintptr_t frame;                          /* the catching function's registration record */
    const cxx_function_descr *d;              /* and its FuncInfo */
    int start_level, end_level, catch_level;  /* its try block */
    bool rethrown;                            /* "throw;" passed the object on to another catch */
    void *saved_esp;                          /* the frame's saved-esp slot at its start (see cxx_frame_handler) */
};
/* as src/cxx_eh64.cpp: a block reserved at a thread's first catch, committed as deeper catches touch it, never
 * moved, unmapped at thread exit (bug: a fixed 24 entries, terminate at the 25th catch block running at once) */
constexpr int MAX_CATCH = 4096;   /* 448 KiB of address space; a 1 MiB stack ends far earlier */
static __thread catch_entry *cstack;
static __thread int cdepth;
struct tmark_entry { uintptr_t lo, hi; };
static __thread tmark_entry *tmarks;
static __thread int tdepth, tcap;
static pthread_key_t cstack_key, tmarks_key;
__attribute__((constructor)) static void cstack_key_init()
{
    pthread_key_create(&cstack_key, [](void *p) {
        tt_vm_unhide_range(p, MAX_CATCH * sizeof(catch_entry));
        munmap(p, MAX_CATCH * sizeof(catch_entry));
        cstack = nullptr;
    });
    pthread_key_create(&tmarks_key, [](void *p) { free(p); tmarks = nullptr; tdepth = tcap = 0; });
}
static bool catch_room()
{
    if (cdepth >= MAX_CATCH) return false;
    if (__builtin_expect(cstack != nullptr, 1)) return true;
    void *p = mmap(nullptr, MAX_CATCH * sizeof(catch_entry), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) return false;
    tt_vm_hide_range(p, MAX_CATCH * sizeof(catch_entry));
    cstack = (catch_entry *)p;
    pthread_setspecific(cstack_key, p);
    return true;
}
static EXCEPTION_RECORD *current_rec(void) { return cdepth ? &cstack[cdepth - 1].rec : NULL; }
static void destroy_object(const EXCEPTION_RECORD *r)
{
    if (!is_cxx(r) || !r->ExceptionInformation[1] || !r->ExceptionInformation[2]) return;
    const cxx_exception_type *t = (const cxx_exception_type *)r->ExceptionInformation[2];
    UINT flags = 0;
    void *dtor = nullptr;
    if (!tt_peek_u32(&t->flags, &flags) || !tt_peek_ptr(&t->destructor, &dtor)) return;
    void *obj = (void *)r->ExceptionInformation[1];
    if (dtor) {
        if (tt_code_callable(dtor)) { tt::AppCall app; ((dtor_t)dtor)(obj); }
    } else if (flags & TYPE_FLAG_WINRT) {
        void *unk_raw = nullptr, *vt = nullptr, *rel = nullptr;
        if (tt_peek_ptr(obj, &unk_raw) && unk_raw && tt_peek_ptr(unk_raw, &vt) && vt &&
            tt_peek_ptr((void **)vt + 2, &rel) && tt_code_callable(rel)) {
            tt::AppCall app;
            ((ULONG (WINAPI *)(void *))rel)(unk_raw);   /* C++/CX: the object is an interface pointer */
        }
    }
}
static bool object_shared(int skip, ULONG_PTR obj)
{
    for (int i = 0; i < cdepth; i++) if (i != skip && is_cxx(&cstack[i].rec) && cstack[i].rec.ExceptionInformation[1] == obj) return true;
    return false;
}
/* an __except catches a thrown object; one an active catch block holds dies with that catch */
extern "C" void tt_cxx_destroy_thrown(const EXCEPTION_RECORD *rec)
{
    uint32_t w;   /* the throw information is read here only: what cannot be read (RaiseException with a made-up record) is no reason to fault */
    if (is_cxx(rec) && !object_shared(-1, rec->ExceptionInformation[1]) && tt_peek_u32((void *)rec->ExceptionInformation[2], &w) && tt_peek_u32((char *)rec->ExceptionInformation[2] + 4, &w)) destroy_object(rec);
}
/* a catch ends (or was left by an exception caught further out): its object is destroyed unless it was
 * rethrown or another active catch holds it (bug: a catch in a function called from a catch block, of the
 * same object rethrown by "throw;", destroyed it under the outer catch) */
static void drop_entry(int i)
{
    catch_entry e = cstack[i];
    for (int k = i; k + 1 < cdepth; k++) cstack[k] = cstack[k + 1];
    cdepth--;
    if (!e.rethrown && !object_shared(-1, e.rec.ExceptionInformation[1])) destroy_object(&e.rec);
}
/* a catch block begins in frame for the try block starting at start_level with the object obj: entries of
 * frames that are gone are dead (on this stack: another one's may be suspended in its catch). obj now belongs to the new catch: a dead entry's copy of it is not destroyed,
 * and a live (outer) catch that rethrew it owns it again, since the rethrow was caught again (bug: "throw;" in
 * a function called from a catch block and caught there leaked the object) */
static void retire_dead(uintptr_t frame, int start_level, ULONG_PTR obj)
{
    for (int i = cdepth - 1; i >= 0; i--) {
        catch_entry &e = cstack[i];
        bool nested_in_it = e.frame == frame && start_level > e.end_level && start_level <= e.catch_level;
        bool mine = obj && e.rec.ExceptionInformation[1] == obj;
        if (e.frame < frame ? tt_same_stack(frame, e.frame) : e.frame == frame && !nested_in_it) {
            if (mine) e.rethrown = true;
            drop_entry(i);
        } else if (mine) e.rethrown = false;
    }
}
/* see src/cxx_eh64.cpp */
static void catch_done(uintptr_t frame, int start_level)
{
    int mine = cdepth - 1;
    while (mine >= 0 && (cstack[mine].frame != frame || cstack[mine].start_level != start_level)) mine--;
    if (mine < 0) return;
    for (int i = cdepth - 1; i > mine; i--) if (tt_same_stack(frame, cstack[i].frame)) drop_entry(i);
    drop_entry(mine);
}
/* catches of this frame and deeper ones are left by an unwind that is no catch of this runtime (__except,
 * longjmp, another runtime's catch), but not those around the state it goes on in (-1: none): their objects are destroyed now,
 * while their frames are intact, as the __finally of Windows' CallCatchBlock (bug: the entries stayed, and the next catch destroyed the
 * objects on dead stack). A catch further out of this frame keeps them: RtlUnwind never calls the target frame's handler.
 * d: frame's function goes on (NULL: it ends): the catch block wrote its own esp into the frame's slot, and after a jump out of it nobody
 * else puts the old one back (EHV-1; the outermost block's is the last written). Not from an old entry of another function (d) */
static void catches_left(uintptr_t frame, int state, const cxx_function_descr *d)
{
    for (int i = cdepth - 1; i >= 0; i--) {
        const catch_entry &e = cstack[i];
        if (e.frame <= frame && !(e.frame == frame && state > e.end_level && state <= e.catch_level) && tt_same_stack(frame, e.frame)) {
            if (d && e.frame == frame && e.d == d) ((void **)frame)[-1] = e.saved_esp;
            drop_entry(i);
        }
    }
}
static void __attribute__((noinline)) cxx_local_unwind(cxx_frame *f, const cxx_function_descr *d, int last)
{
    /* destructors run by any unwind (C++ catch, catch(...) of a structured exception, __except, longjmp)
     * see __uncaught_exception TRUE, as Windows counts in __FrameUnwindToState (bug: only C++ catches).
     * noinline keeps UnwindUndo's frame strictly below guarded<false>'s call_guard on %fs:0. */
    {
        tt::UnwindUndo undo(nullptr, [](void *) { if (eh_tls.processing_throw > 0) eh_tls.processing_throw--; });
        eh_tls.processing_throw++;
        int level = f->trylevel;
        while (level != last && level >= 0 && (UINT)level < d->unwind_count) {
            const unwind_info *u = &d->unwind_table[level];
            level = u->prev;
            f->trylevel = level;
            void *handler = u->handler;
            if (handler && tt_code_callable(handler)) { tt::AppCall app; call_ebp_func(handler, &f->ebp); }
        }
        f->trylevel = last;
    }
    if (eh_tls.processing_throw > 0) eh_tls.processing_throw--;
}
/* the translator's mark stack (see src/cxx_eh64.cpp): registration frames from the host stack pointer of each
 * active translator call up to the frame whose handler called it */
static bool tmark_push(uintptr_t lo, uintptr_t hi)
{
    if (tdepth >= tcap) {
        if (tcap < 0 || tcap > INT_MAX / 2) return false;
        int ncap = tcap ? tcap * 2 : 8;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)ncap, sizeof(tmark_entry), &bytes)) return false;
        auto *np = (tmark_entry *)realloc(tmarks, bytes);
        if (!np) return false;
        tmarks = np; tcap = ncap;
        pthread_setspecific(tmarks_key, np);
    }
    tmarks[tdepth++] = { lo, hi };
    return true;
}
static void tmark_pop_to(void *arg)
{
    int target = (int)(uintptr_t)arg;
    if (tdepth > target) tdepth = target;
}
static void __attribute__((noinline)) call_se_translator(EXCEPTION_RECORD *rec, CONTEXT *ctx, uintptr_t frame)
{
    se_translator_t t = eh_tls.se_translator;
    if (!t || !tt_code_callable((const void *)t)) return;
    EXCEPTION_POINTERS ep = { rec, ctx };
    int saved = 0;
    {
        tt::UnwindUndo undo([&]() -> void * {
            saved = tdepth;
            return (void *)(uintptr_t)saved;
        }, tmark_pop_to);
        if (tmark_push((uintptr_t)__builtin_frame_address(0), frame)) {
            tt::AppCall app;
            t(rec->ExceptionCode, &ep);
        }
    }
    if (tdepth > saved) tdepth = saved;
}
/* shortcut: msvcrt.dll's terminate (exit 3) also for ucrtbase's exported copy of this EH runtime (Windows: 0xC0000409);
 * UCRT programs throw through Microsoft's vcruntime140, which calls ucrtbase's terminate. Upgrade if a program
 * imports the frame handlers from ucrtbase itself. */
static void __attribute__((noreturn)) crt_terminate(void)
{
    static void *s_term = nullptr;
    void (CDECL *t)(void) = (void (CDECL *)(void))tt_cached_builtin(&s_term, "msvcrt", "terminate");
    if (t) t();
    tt_exit_process(3);
}
static void __attribute__((noinline)) unwind_guarded(cxx_frame *f, const cxx_function_descr *d, int last) { guarded<false>([=] { cxx_local_unwind(f, d, last); }); }

extern "C" EXCEPTION_DISPOSITION cxx_frame_handler(EXCEPTION_RECORD *rec, cxx_frame *f, CONTEXT *ctx, void *dispatch,
                                                   const cxx_function_descr *d)
{
    (void)dispatch;
    UINT magic = d->magic & 0x1FFFFFFF;
    if (magic < CXX_MAGIC_1 || magic > CXX_MAGIC_3) return ExceptionContinueSearch;
    if (__builtin_expect(tdepth > 0, 0)) {
        const tmark_entry &m = tmarks[tdepth - 1];
        if ((uintptr_t)f > m.lo && (uintptr_t)f <= m.hi && tt_same_stack((uintptr_t)f, m.hi)) {
            if (rec->ExceptionFlags & (EH_UNWINDING | EH_EXIT_UNWIND)) { if ((uintptr_t)f == m.hi) tdepth--; }
            else if (!is_cxx(rec)) {   /* a structured exception out of the translator: terminate, once */
                tt_log("structured exception %#x raised in an exception translator: terminate\n", (unsigned)rec->ExceptionCode);
                tdepth--;
                crt_terminate();
            }
        }
    }
    if (rec->ExceptionFlags & (EH_UNWINDING | EH_EXIT_UNWIND)) {
        if (cdepth) catches_left((uintptr_t)f, -1, NULL);
        if (d->unwind_count) unwind_guarded(f, d, -1);
        return ExceptionContinueSearch;
    }
    bool cxx = is_cxx(rec);
    /* a throw leaving a noexcept function terminates before anything is unwound (bug: unwound and caught
     * further out, or terminated only by the unwind funclet after the frames below were unwound) */
    bool noexcept_fn = cxx && magic >= CXX_MAGIC_3 && (d->flags & FUNC_DESCR_NOEXCEPT);
    if (!d->tryblock_count) { if (noexcept_fn) crt_terminate(); return ExceptionContinueSearch; }
    if (cxx && !rec->ExceptionInformation[2]) {   /* a rethrow raised by other code ("throw;" of another runtime) */
        if (!cdepth) return ExceptionContinueSearch;   /* none: it propagates, as vcruntime (bug: terminated) */
        cstack[cdepth - 1].rethrown = true;
        *rec = cstack[cdepth - 1].rec;
    }
    const cxx_exception_type *exc = cxx ? (const cxx_exception_type *)rec->ExceptionInformation[2] : NULL;
    if (cxx && !exc) return ExceptionContinueSearch;
    if (!cxx && magic >= CXX_MAGIC_3 && (d->flags & FUNC_DESCR_SYNCHRONOUS)) return ExceptionContinueSearch;   /* /EHs */
    /* a structured exception: the translator may turn it into a C++ exception. Its throw is dispatched
     * from the original registration chain, which reaches this frame again with the C++ exception. Not
     * for breakpoints and managed exceptions, as Windows. */
    if (!cxx && eh_tls.se_translator && rec->ExceptionCode != 0x80000003 /* STATUS_BREAKPOINT */ &&
        rec->ExceptionCode != 0xE0434F4Du && rec->ExceptionCode != 0xE0434352u) {
        call_se_translator(rec, ctx, (uintptr_t)f);
    }
    int trylevel = f->trylevel;
    for (UINT i = 0; i < d->tryblock_count; i++) {
        const tryblock_info *tb = &d->tryblock[i];
        if (trylevel < tb->start_level || trylevel > tb->end_level) continue;
        for (UINT j = 0; j < tb->catchblock_count; j++) {
            const catchblock_info *cb = &tb->catchblock[j];
            const cxx_type_info *t = NULL;
            if (cxx) { if (!(t = find_caught_type(exc, cb))) continue; }
            else if (cb->type_info) continue;   /* SEH exceptions: only catch(...) */
            void *handler = cb->handler;
            if (!handler || !tt_code_callable(handler)) continue;
            void *object = cxx ? (void *)rec->ExceptionInformation[1] : NULL;
            if (cxx) copy_exception(object, f, cb, t);
            while (tdepth && tmarks[tdepth - 1].hi <= (uintptr_t)f && tt_same_stack((uintptr_t)f, tmarks[tdepth - 1].hi)) tdepth--;   /* caught at or above the translator's frame */
            tt_RtlUnwind(&f->reg, NULL, rec, NULL);
            unwind_guarded(f, d, tb->start_level);
            f->trylevel = tb->end_level + 1;
            /* catch funclets (clang's, MSVC's nested handling) store their own esp in the saved-esp slot; like
             * MSVC's CallCatchBlock, put the one of the catch's context back before continuing there. A catch of
             * this frame left by this exception (a rethrow from a catch block caught by an outer try of the same
             * function) left its funclet's esp in the slot: the outermost such catch saved the right one (bug:
             * the continuation ran on the dead funclet's esp and the function returned through a stale slot) */
            void *saved_esp = ((void **)f)[-1];
            for (int i = cdepth - 1; i >= 0; i--) {
                const catch_entry &o = cstack[i];
                if (o.frame == (uintptr_t)f && o.d == d && !(tb->start_level > o.end_level && tb->start_level <= o.catch_level)) saved_esp = o.saved_esp;
            }
            retire_dead((uintptr_t)f, tb->start_level, cxx ? (ULONG_PTR)object : 0);
            if (!catch_room()) crt_terminate();
            catch_entry &e = cstack[cdepth++];
            e.rec = *rec; e.ctx = ctx; e.frame = (uintptr_t)f; e.d = d; e.rethrown = false; e.saved_esp = saved_esp;
            e.start_level = tb->start_level; e.end_level = tb->end_level; e.catch_level = tb->catch_level;
            void *addr;
            {
                tt::AppCall app;
                addr = (void *)(uintptr_t)call_ebp_func(handler, &f->ebp);
            }
            ((void **)f)[-1] = saved_esp;
            catch_done((uintptr_t)f, tb->start_level);
            continue_after_catch(f, addr);
        }
    }
    if (noexcept_fn) crt_terminate();
    return ExceptionContinueSearch;
}

static WINAPI void tt__CxxThrowException(void *object, const cxx_exception_type *type)
{
    if (!type) {   /* throw; */
        if (!cdepth) { tt_log("throw; outside a catch block: terminate\n"); crt_terminate(); }
        catch_entry &e = cstack[cdepth - 1];
        e.rethrown = true;
        tt_RaiseException(e.rec.ExceptionCode, e.rec.ExceptionFlags, e.rec.NumberParameters, e.rec.ExceptionInformation);
        return;
    }
    ULONG_PTR args[3] = { CXX_MAGIC_1, (ULONG_PTR)object, (ULONG_PTR)type };
    tt_RaiseException(CXX_EXCEPTION, EH_NONCONTINUABLE, 3, args);
}
static CDECL BOOL tt___CxxDetectRethrow(EXCEPTION_POINTERS *ep)
{
    if (!ep || !ep->ExceptionRecord || !is_cxx(ep->ExceptionRecord)) return FALSE;
    EXCEPTION_RECORD *cur_rec = current_rec();
    if (!ep->ExceptionRecord->ExceptionInformation[2] && cur_rec) { *ep->ExceptionRecord = *cur_rec; return TRUE; }
    return cur_rec && cur_rec->ExceptionInformation[1] == ep->ExceptionRecord->ExceptionInformation[1];
}
/* /EHa filters: does the exception match catch type 'ti' (NULL: any)? */
static CDECL int tt___CxxExceptionFilter(EXCEPTION_POINTERS *ep, const type_info_ *ti, int flags, void **copy)
{
    if (!ep || !ep->ExceptionRecord) return 0;
    EXCEPTION_RECORD *rec = ep->ExceptionRecord;
    if (rec->ExceptionCode == CXX_EXCEPTION && rec->NumberParameters == 3 &&
        !rec->ExceptionInformation[1] && !rec->ExceptionInformation[2] && cdepth)
        rec = &cstack[cdepth - 1].rec;
    if (!is_cxx(rec)) return 0;
    if (!ti) return 1;
    const cxx_exception_type *exc = (const cxx_exception_type *)rec->ExceptionInformation[2];
    if (!exc) return 0;
    catchblock_info cb = { (UINT)flags, ti, 0, NULL };
    const cxx_type_info *t = find_caught_type(exc, &cb);
    if (!t) return 0;
    if (copy) copy_exception_to((void *)rec->ExceptionInformation[1], copy, (UINT)flags, t, false);
    return 1;   /* EXCEPTION_EXECUTE_HANDLER */
}
/* all of this belongs to the fiber (recorded for the translator: sweep299; bug, FSB-1 and EHR-3: it was the thread's, and a catch
 * on another fiber destroyed the object of the catch block this one had been switched away in). As src/cxx_eh64.cpp */
struct cxx_eh_fiber_state {
    bool used;   /* false: no catch block, unwind or translator of the fiber's in progress or set; cstack may be there, empty */
    catch_entry *cstack;
    int cdepth;
    CrtEhTls32 eh_tls;
    tmark_entry *tmarks;
    int tdepth, tcap;
};
static __attribute__((noinline)) cxx_eh_fiber_state *cxx_eh_swap_used(cxx_eh_fiber_state *slot, bool used)
{
    cxx_eh_fiber_state lost = {};   /* no memory */
    cxx_eh_fiber_state *s = slot ? slot : (slot = (cxx_eh_fiber_state *)calloc(1, sizeof *slot)) ? slot : &lost;
    if (cdepth || s->cdepth) {   /* (bug, FIR-2: with a translator set every fiber that caught once kept 448 KB of its own) */
        std::swap(s->cstack, cstack);
        std::swap(s->cdepth, cdepth);
        pthread_setspecific(cstack_key, cstack);
    }
    std::swap(s->eh_tls, eh_tls);
    if (tdepth || s->tdepth) {
        std::swap(s->tmarks, tmarks);
        std::swap(s->tdepth, tdepth);
        std::swap(s->tcap, tcap);
        pthread_setspecific(tmarks_key, tmarks);
    }
    s->used = used;
    return slot;
}
extern "C" void *tt_cxx_eh_fiber_swap(void *to)
{
    auto *slot = (cxx_eh_fiber_state *)to;
    /* (cur_rec and cur_ctx are written anew at each question) */
    const bool used = cdepth || tdepth || eh_tls.processing_throw || eh_tls.se_translator;
    if (__builtin_expect(used || (slot && slot->used), 0)) slot = cxx_eh_swap_used(slot, used);
    return slot;
}
extern "C" void tt_cxx_eh_fiber_free(void *raw)
{
    auto *s = (cxx_eh_fiber_state *)raw;
    if (s->cstack) {
        tt_vm_unhide_range(s->cstack, MAX_CATCH * sizeof(catch_entry));
        munmap(s->cstack, MAX_CATCH * sizeof(catch_entry));
    }
    free(s->tmarks);
    free(s);
}
static CDECL unsigned tt___CxxQueryExceptionSize(void) { return sizeof(EXCEPTION_RECORD) + sizeof(void *); }
/* exceptions thrown and not yet caught: true while destructors run during unwinding (bug: always FALSE) */
static CDECL BOOL tt___uncaught_exception(void) { return eh_tls.processing_throw > 0; }
static CDECL int tt___uncaught_exceptions(void) { return eh_tls.processing_throw; }
static CDECL int *tt___processing_throw(void) { return &eh_tls.processing_throw; }
/* the current exception, for exception_ptr and the CRT (programs may write the slots) */
static CDECL void **tt___current_exception(void) { eh_tls.cur_rec = current_rec(); return (void **)&eh_tls.cur_rec; }
static CDECL void **tt___current_exception_context(void) { eh_tls.cur_ctx = cdepth ? cstack[cdepth - 1].ctx : NULL; return (void **)&eh_tls.cur_ctx; }
static CDECL void tt___DestructExceptionObject(EXCEPTION_RECORD *rec) { if (rec) destroy_object(rec); }
static CDECL se_translator_t tt__set_se_translator(se_translator_t f) { se_translator_t o = eh_tls.se_translator; eh_tls.se_translator = f; return o; }
/* see src/cxx_eh64.cpp */
static CDECL int tt___FrameUnwindFilter(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep && ep->ExceptionRecord ? ep->ExceptionRecord->ExceptionCode : 0;
    if (code == CXX_EXCEPTION) { eh_tls.processing_throw = 0; tt_log("C++ exception thrown during unwinding: terminate\n"); crt_terminate(); }
    if ((code == 0xE0434F4Du || code == 0xE0434352u) && eh_tls.processing_throw > 0) eh_tls.processing_throw--;
    return 0;
}
static CDECL void *tt___GetPlatformExceptionInfo(int *bad_alloc)
{
    if (bad_alloc && !tt_poke(bad_alloc, 0)) return NULL;
    EXCEPTION_RECORD *cur_rec = current_rec();
    EXCEPTION_RECORD rec = {};
    if (!cur_rec || !bad_alloc || !tt_peek_copy(&rec, cur_rec, sizeof rec) ||
        !is_cxx(&rec) || !rec.ExceptionInformation[2])
        return NULL;
    cxx_exception_type ev = {};
    if (!tt_peek_copy(&ev, (const void *)rec.ExceptionInformation[2], sizeof ev) || !ev.type_info_table)
        return NULL;
    UINT count = 0;
    if (!tt_peek_copy(&count, &ev.type_info_table->count, sizeof count) || count > 4096)
        return NULL;
    static constexpr char kBadAlloc[] = ".?AVbad_alloc@std@@";
    for (UINT i = 0; i < count; i++) {
        const cxx_type_info *ti = NULL;
        if (!tt_peek_copy(&ti, &ev.type_info_table->info[i], sizeof ti) || !ti) continue;
        cxx_type_info tv = {};
        if (!tt_peek_copy(&tv, ti, sizeof tv) || !tv.type_info) continue;
        size_t mlen = 0;
        if (tt_safe_cstrnlen(tv.type_info->mangled, sizeof(kBadAlloc), &mlen) &&
            mlen == sizeof(kBadAlloc) - 1) {
            char buf[sizeof(kBadAlloc)];
            if (tt_peek_copy(buf, tv.type_info->mangled, sizeof(kBadAlloc)) &&
                memcmp(buf, kBadAlloc, sizeof(kBadAlloc)) == 0) {
                (void)tt_poke(bad_alloc, 1);
                break;
            }
        }
    }
    return NULL;
}
/* longjmp out of frames with C++ objects or __finally blocks (bug: longjmp only dropped the registration
 * records, _setjmp3 ignored the compiler's unwind arguments, and __CxxLongjmpUnwind was never called):
 * the frames registered after setjmp are unwound globally, then the buffer's UnwindFunc unwinds the
 * setjmp frame itself to the try level it had at setjmp (__CxxLongjmpUnwind for C++ frames,
 * _seh_longjmp_unwind(4) for __try frames). Buffers without the "VC20" cookie (_setjmp) only drop the
 * records, as before. */
struct jump_buffer32 { DWORD Ebp, Ebx, Edi, Esi, Esp, Eip, Registration, TryLevel, Cookie, UnwindFunc, UnwindData[6]; };
constexpr DWORD JMP_COOKIE = 0x56433230;   /* "VC20" */
static WINAPI void tt___CxxLongjmpUnwind(const jump_buffer32 *buf)
{
    if (!buf || buf->Cookie != JMP_COOKIE || !buf->Registration || !buf->UnwindData[0]) return;
    /* a setjmp inside the catch block that runs: on Windows its buffer names the registration of the block's call, not the function's, and
     * this unwind of it ends the process (recorded: run27 longjmp_to_a_setjmp_in_the_catch_block; bug, EMR-8: the block went on) */
    if (cdepth) {
        const catch_entry &e = cstack[cdepth - 1];
        if (e.frame == buf->Registration && (int)buf->TryLevel > e.end_level && (int)buf->TryLevel <= e.catch_level) crt_terminate();
    }
    catches_left(buf->Registration, (int)buf->TryLevel, (const cxx_function_descr *)buf->UnwindData[0]);   /* (bug, EMK-1: a jump out of a catch block into its own function left it to the next catch) */
    unwind_guarded((cxx_frame *)buf->Registration, (const cxx_function_descr *)buf->UnwindData[0], (int)buf->TryLevel);
}
static WINAPI void tt__seh_longjmp_unwind(const jump_buffer32 *buf)
{
    if (buf && buf->Registration) tt__local_unwind2((seh_frame *)buf->Registration, (int)buf->TryLevel);
}
static WINAPI void tt__seh_longjmp_unwind4(const jump_buffer32 *buf)
{
    /* UnwindData[0]: the module's security cookie, which the EH4 scope table pointer is XORed with */
    if (buf && buf->Registration && buf->UnwindData[0]) tt__local_unwind4((ULONG_PTR *)buf->UnwindData[0], (seh_frame *)buf->Registration, (int)buf->TryLevel);
}
extern "C" void tt_seh_frames_left(uintptr_t sp);   /* src/seh32.cpp */
extern "C" void tt_longjmp_unwind(const jump_buffer32 *buf)
{
    tt_seh_frames_left(buf->Esp);
    DWORD cur;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(cur));
    { tt_thread *t = tt_current(); if (t->sock_pins || (t->sio & 3)) tt_sock_unwound(t, buf->Esp); }   /* Winsock calls in the frames it leaves end */
    if (buf->Cookie != JMP_COOKIE) return;
    if (buf->Registration && cur != buf->Registration) tt_RtlUnwind((void *)buf->Registration, NULL, NULL, NULL);
    void *unwind_fn = (void *)buf->UnwindFunc;
    if (buf->Registration && unwind_fn && tt_code_callable(unwind_fn)) {
        tt::AppCall app;
        ((void (WINAPI *)(const jump_buffer32 *))unwind_fn)(buf);
    }
}
/* a throw from Titania's own code (src/msvcrt_cxx.cpp): the dispatch walks the registration chain, so
 * the host frames in between are simply abandoned */
extern "C" void tt_cxx_throw32(void *obj, const void *throw_info) { tt__CxxThrowException(obj, (const cxx_exception_type *)throw_info); }

TT_EXPORTS("msvcrt", eh32,
    TT_X(_except_handler3), { "_except_handler2", (void *)tt__except_handler3 }, TT_X(_except_handler4_common),
    TT_X(_local_unwind2), TT_X(_local_unwind4), TT_X(_global_unwind2), TT_X(_abnormal_termination),
    { "__intrinsic_abnormal_termination", (void *)tt__abnormal_termination }, TT_X(_EH_prolog),
    TT_X(_CxxThrowException), TT_X(__CxxFrameHandler), { "__CxxFrameHandler2", (void *)tt___CxxFrameHandler },
    { "__CxxFrameHandler3", (void *)tt___CxxFrameHandler }, TT_X(__CxxDetectRethrow), TT_X(__CxxExceptionFilter),
    TT_X(__CxxQueryExceptionSize), TT_X(__uncaught_exception), TT_X(__uncaught_exceptions), TT_X(__processing_throw),
    TT_X(__current_exception), TT_X(__current_exception_context), TT_X(__DestructExceptionObject),
    TT_X(__FrameUnwindFilter), TT_X(__GetPlatformExceptionInfo), TT_X(__CxxLongjmpUnwind), { "__CxxLongjmpUnwind@4", (void *)tt___CxxLongjmpUnwind },
    TT_X(_seh_longjmp_unwind), { "_seh_longjmp_unwind@4", (void *)tt__seh_longjmp_unwind }, TT_X(_seh_longjmp_unwind4),
    { "_seh_longjmp_unwind4@4", (void *)tt__seh_longjmp_unwind4 },
    TT_X(_set_se_translator), { "?_set_se_translator@@YAP6AXIPAU_EXCEPTION_POINTERS@@@ZP6AXI0@Z@Z", (void *)tt__set_se_translator })
#endif
