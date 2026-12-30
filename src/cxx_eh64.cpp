/*
 * MSVC C++ exceptions on x86-64: _CxxThrowException, __CxxFrameHandler3 (also __CxxFrameHandler and
 * __CxxFrameHandler2) and __CxxFrameHandler4 (vcruntime140_1's compressed metadata), with the helpers
 * vcruntime140 exports around them, in the msvcrt group: C++ exceptions of programs built against
 * msvcrt.dll (mingw's clang/MSVC ABI) and of Titania's own code (vcruntime140.dll itself is Microsoft's,
 * from the VC++ redistributable: Titania has no builtin of it).
 *
 * The model is Windows': a throw raises 0xE06D7363 with {magic, object, ThrowInfo, image base}; a frame
 * handler maps the instruction pointer to a state, finds a try block whose range holds it and a catch
 * whose type the thrown object converts to (by the CatchableType list, honouring const/volatile and
 * references), copies the object into the catch variable (copy constructor, pointer adjustment,
 * virtual bases) and unwinds to the frame with a consolidated unwind (STATUS_UNWIND_CONSOLIDATE) whose
 * callback runs the catch funclet and returns where to continue. Unwind funclets/destructors run state
 * by state on the way.
 *
 * Titania is built without C++ exceptions and has no __try, so the bookkeeping Windows does with
 * nested exception filters is a per-thread stack of active catch blocks: it provides the current
 * exception (rethrow, __current_exception), resumes a parent frame at its catch level when an
 * exception leaves one of its catch blocks, and destroys exception objects exactly once (after a catch
 * completes, or when a catch left by an exception is found dead as an outer catch begins), never when
 * they were rethrown.
 */
#ifdef __x86_64__
#include "titania.h"
#include "com.h"
#include "module_lookup.h"
#include "util/same_stack.h"
#include "util/guest_probe.h"
#include "util/unwind_undo.h"
#include <limits.h>
#include <sys/mman.h>

extern __thread uint8_t tt_pe_new;   /* process_suspend.cpp */
namespace {

constexpr DWORD CXX_EXCEPTION = 0xE06D7363, STATUS_UNWIND_CONSOLIDATE = 0x80000029, STATUS_LONGJUMP = 0x80000026;
constexpr DWORD MAGIC_VC6 = 0x19930520, MAGIC_VC8 = 0x19930522;
constexpr UINT TYPE_FLAG_CONST = 1, TYPE_FLAG_VOLATILE = 2, TYPE_FLAG_REFERENCE = 8, TYPE_FLAG_WINRT = 16;
constexpr UINT CLASS_IS_SIMPLE_TYPE = 1, CLASS_HAS_VIRTUAL_BASE_CLASS = 4;
constexpr UINT FUNC_DESCR_SYNCHRONOUS = 1, FUNC_DESCR_NOEXCEPT = 4;

struct type_info_ { const void *vtable; char *name; char mangled[1]; };
struct this_ptr_offsets { int this_offset, vbase_descr, vbase_offset; };
struct cxx_type_info { UINT flags; UINT type_info; this_ptr_offsets offsets; UINT size; UINT copy_ctor; };
struct cxx_type_info_table { UINT count; UINT info[1]; };
struct cxx_exception_type { UINT flags; UINT destructor; UINT custom_handler; UINT type_info_table; };

/* FH3 metadata */
struct unwind_info { int prev; UINT handler; };
struct catchblock_info { UINT flags; UINT type_info; int offset; UINT handler; UINT frame; };
struct tryblock_info { int start_level, end_level, catch_level; UINT catchblock_count; UINT catchblock; };
struct ipmap_info { UINT ip; int state; };
struct cxx_function_descr { UINT magic; UINT unwind_count; UINT unwind_table; UINT tryblock_count; UINT tryblock; UINT ipmap_count; UINT ipmap; int unwind_help; UINT expect_list; UINT flags; };

template <class T> T *rva(ULONG64 base, UINT r) { return (T *)(base + r); }

bool peek_bytes(const void *p, void *out, size_t n)
{
    if (!n) return true;
    if (!p || (uintptr_t)p + n < (uintptr_t)p) return false;
    uint8_t *dst = (uint8_t *)out;
    const uint8_t *src = (const uint8_t *)p;
    size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        uint32_t v = 0;
        if (!tt_peek_u32(src + i, &v)) return false;
        memcpy(dst + i, &v, 4);
    }
    for (; i < n; i++) {
        if (!tt_peek_u8(src + i, dst + i)) return false;
    }
    return true;
}
template <class T> bool peek_val(const void *p, T *out) { return peek_bytes(p, out, sizeof(T)); }
size_t image_size(ULONG64 base)
{
    if (!base) return 0;
    return tt::with_module_by_addr((void *)base, [base](tt_module *m) -> size_t {
        return (m && (ULONG64)m->base == base) ? m->size : 0;
    });
}
bool rva_ok(ULONG64 base, size_t mod_sz, uint64_t off, size_t len)
{
    if (!base) return false;
    if (base + off < base || base + off + len < base + off) return false;
    if (mod_sz && (off > mod_sz || len > mod_sz - off)) return false;
    return true;
}

/* fn(a, b, c). Funclets: b = establisher frame (as Windows calls them). guarded: an exception that leaves the call terminates (ENDS_CXX: a C++ one,
 * ENDS_ANY: a structured one, too). That is noted
 * in the call's own stack frame, which the search for a handler passes (tt_cxx_left_call), so nothing is left behind however the call
 * ends (bugs, FIR-1, FIR-6, FIS-1, FIS-2: a list of the thread kept entries of calls left by a longjmp, an outer __except, another stack) */
enum : ULONG64 { ENDS_NONE, ENDS_CXX, ENDS_ANY };
extern "C" WINAPI void *tt_cxx_call_funclet(void *a, ULONG64 b, void *c, void *fn, uintptr_t *low, ULONG64 guarded);
extern "C" WINAPI void tt_pe_look(void);   /* seh.cpp */
/* seh.cpp dstack_low: where this handler's calls into the program start, and who called it */
extern "C" uintptr_t *tt_eh_low(void);
extern "C" void tt_eh_entered(const void *ret, uintptr_t sp);
__asm__(".globl tt_cxx_call_funclet\n"
        "tt_cxx_call_funclet:\n\t"
        ".cfi_startproc\n\t"
        "movq 0x28(%rsp), %rax\n\t"
        "movq 0x30(%rsp), %r10\n\t"
        "subq $0x28, %rsp\n\t"
        ".cfi_adjust_cfa_offset 0x28\n\t"
        "movq %rsp, (%rax)\n\t"
        "movq %r10, 0x20(%rsp)\n\t"
        "callq *%r9\n"
        ".globl tt_cxx_call_funclet_ret\n.hidden tt_cxx_call_funclet_ret\n"
        "tt_cxx_call_funclet_ret:\n\t"
        "addq $0x28, %rsp\n\t"
        ".cfi_adjust_cfa_offset -0x28\n\t"
        "ret\n\t"
        ".cfi_endproc\n");

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
/* shortcut: msvcrt.dll's terminate (exit 3) also for ucrtbase's exported copy of this EH runtime (Windows: 0xC0000409);
 * UCRT programs throw through Microsoft's vcruntime140, which calls ucrtbase's terminate. Upgrade if a program
 * imports the frame handlers from ucrtbase itself. */
void __attribute__((noreturn)) terminate_now()
{
    auto t = api<void (CDECL *)(void)>("msvcrt", "terminate");
    if (t) t();
    abort();
}
/* the search for a handler left a call of tt_cxx_call_funclet (seh.cpp; sp: its frame): a destructor that runs
 * while an exception unwinds, or the copy constructor of a catch variable (as vcruntime's __FrameUnwindFilter and its guard around
 * the copy, which takes any exception: recorded, run27 copy_raises_E0001239 and copy_faults; bugs: the next catch or __except further
 * out got the exception; EMR-2) */
extern "C" void tt_cxx_left_call(ULONG64 sp, DWORD code)
{
    ULONG64 *guarded = (ULONG64 *)(sp + 0x20);
    if (*guarded != ENDS_ANY && (!*guarded || code != CXX_EXCEPTION)) return;
    *guarded = 0;   /* once: what the terminate handler throws goes on */
    tt_log("exception thrown by a destructor during unwinding or by a catch variable's copy constructor: terminate\n");
    terminate_now();
}

/* ---- the per-thread active catch blocks ---- */
struct catch_entry {
    EXCEPTION_RECORD rec;      /* the exception being handled (a copy: the original lives on the dispatcher stack) */
    CONTEXT ctx;
    ULONG64 at;                /* the frame its try block is in: the function's, or that of the catch block around it (a funclet) */
    int start_level, catch_level;   /* FH4: the states of that frame */
    bool rethrown, fh4;
};
/* Windows' only limit on catch blocks running at once is stack space (bug: terminate at the 25th, e.g. a
 * script engine's error handler calling back into script that throws and catches again). The entries live
 * in a block reserved at a thread's first catch (MAP_NORESERVE: pages are committed as deeper catches touch
 * them), not in static TLS (carved out of every thread stack: build/titania's TLS limit). The block never
 * moves: __current_exception hands out pointers into it. mmap takes no lock, so the catch path may map it
 * wherever an exception is dispatched; the key's destructor unmaps it at thread exit. cstack is valid
 * whenever cdepth > 0. */
constexpr int MAX_CATCH = 4096;   /* under 6 MiB of address space; a 1 MiB stack ends far earlier */
__thread catch_entry *cstack;
__thread int cdepth;
struct translator_mark { ULONG64 lo, hi; };
__thread translator_mark *tmarks;
__thread int tdepth, tcap;
pthread_key_t cstack_key, tmarks_key;
__attribute__((constructor)) void cstack_key_init()
{
    pthread_key_create(&cstack_key, [](void *p) {
        tt_vm_unhide_range(p, MAX_CATCH * sizeof(catch_entry));
        munmap(p, MAX_CATCH * sizeof(catch_entry));
        cstack = nullptr;
    });
    pthread_key_create(&tmarks_key, [](void *p) { free(p); tmarks = nullptr; tdepth = tcap = 0; });
}
/* room for one more entry; false: none (the stack is full, or the block cannot be mapped) */
bool catch_room()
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
struct CrtEhTls64 {
    void *se_translator;
    void *unused_pad;
    EXCEPTION_RECORD *cur_rec;
    CONTEXT *cur_ctx;
    int processing_throw;
};
static_assert(offsetof(CrtEhTls64, cur_rec) == 2 * sizeof(void *), "CrtEhTls64 cur_rec offset");
static_assert(offsetof(CrtEhTls64, processing_throw) == 4 * sizeof(void *), "CrtEhTls64 processing_throw offset");
__thread CrtEhTls64 eh_tls;
/* _set_se_translator: a structured exception reaching a frame with try blocks goes to the translator
 * first (as vcruntime's FindHandlerForForeignException; not breakpoints, not managed exceptions). A throw
 * from it is dispatched as a nested exception: the walk reaches this handler's host frame, resumes at the
 * original raise point and finds this frame again, now with the C++ exception (bug: the translator was
 * stored and never called). A structured exception the translator does not handle itself ends in
 * terminate(), once, as Windows' guard around the translator call does ("translator threw something
 * unintelligible"): while the translator runs, the frames from the faulting one up to this one are
 * marked [host stack pointer, frame]; one of them seeing a structured exception means the translator
 * raised it. Frames of the translator itself lie below the mark and handle their own exceptions as
 * usual, where the translator is called again (bug: such a fault re-entered the translator endlessly). */
bool tmark_push(ULONG64 lo, ULONG64 hi)
{
    if (tdepth >= tcap) {
        if (tcap < 0 || tcap > INT_MAX / 2) return false;
        int ncap = tcap ? tcap * 2 : 8;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)ncap, sizeof(translator_mark), &bytes)) return false;
        auto *np = (translator_mark *)realloc(tmarks, bytes);
        if (!np) return false;
        tmarks = np; tcap = ncap;
        pthread_setspecific(tmarks_key, np);
    }
    tmarks[tdepth++] = { lo, hi };
    return true;
}
void tmark_pop_to(void *arg)
{
    int target = (int)(uintptr_t)arg;
    if (tdepth > target) tdepth = target;
}
bool is_managed(DWORD code) { return code == 0xE0434F4D || code == 0xE0434352; }
void __attribute__((noinline)) call_se_translator(EXCEPTION_RECORD *rec, CONTEXT *ctx, ULONG64 frame)
{
    void *t = eh_tls.se_translator;
    if (!t || rec->ExceptionCode == CXX_EXCEPTION || rec->ExceptionCode == 0x80000003 /* STATUS_BREAKPOINT */ ||
        rec->ExceptionCode == STATUS_UNWIND_CONSOLIDATE || rec->ExceptionCode == STATUS_LONGJUMP || is_managed(rec->ExceptionCode) ||
        !tt_code_callable(t))
        return;
    EXCEPTION_POINTERS ep = { rec, ctx };
    int saved = 0;
    {
        tt::UnwindUndo undo([&]() -> void * {
            saved = tdepth;
            return (void *)(uintptr_t)saved;
        }, tmark_pop_to);
        if (tmark_push((ULONG64)__builtin_frame_address(0), frame)) {
            tt::AppCall app;
            ((void (WINAPI *)(unsigned, EXCEPTION_POINTERS *))t)(rec->ExceptionCode, &ep);
        }
    }
    if (tdepth > saved) tdepth = saved;
}
static WINAPI __attribute__((noinline, cold, noreturn)) void translator_mark_fatal(DWORD code)
{
    tt_log("structured exception %#x raised in an exception translator: terminate\n", code);
    if (tdepth > 0) tdepth--;
    terminate_now();
}
/* a structured exception raised inside the translator, reaching a marked frame (the translator's own
 * frames are below the mark) */
static inline __attribute__((always_inline)) void check_translator_mark(const EXCEPTION_RECORD *rec, ULONG64 frame)
{
    if (__builtin_expect(!tdepth, 1)) return;
    const translator_mark &m = tmarks[tdepth - 1];
    if (__builtin_expect(frame <= m.lo || frame > m.hi || !tt_same_stack(frame, m.hi), 1)) return;
    if (rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) { if (frame == m.hi) tdepth--; return; }   /* the frame is left */
    if (rec->ExceptionCode == CXX_EXCEPTION || rec->ExceptionCode == STATUS_UNWIND_CONSOLIDATE) return;
    translator_mark_fatal(rec->ExceptionCode);
}

void set_current()
{
    eh_tls.cur_rec = cdepth ? &cstack[cdepth - 1].rec : nullptr;
    eh_tls.cur_ctx = cdepth ? &cstack[cdepth - 1].ctx : nullptr;
}
bool is_cxx(const EXCEPTION_RECORD *r)
{
    return r->ExceptionCode == CXX_EXCEPTION && r->NumberParameters >= 3 && r->ExceptionInformation[0] >= MAGIC_VC6 && r->ExceptionInformation[0] <= MAGIC_VC8;
}
void destroy_object(const EXCEPTION_RECORD *r)
{
    if (!is_cxx(r) || !r->ExceptionInformation[1] || !r->ExceptionInformation[2]) return;
    const cxx_exception_type *t = (const cxx_exception_type *)r->ExceptionInformation[2];
    UINT flags = 0, dtor_rva = 0;
    if (!tt_peek_u32(&t->flags, &flags) || !tt_peek_u32(&t->destructor, &dtor_rva)) return;
    ULONG64 base = r->NumberParameters >= 4 ? r->ExceptionInformation[3] : 0;
    void *obj = (void *)r->ExceptionInformation[1];
    if (dtor_rva) {
        if (base + dtor_rva >= base) {
            void *fn = (void *)(base + dtor_rva);
            if (tt_code_callable(fn)) { tt::AppCall app; ((void (WINAPI *)(void *))fn)(obj); }
        }
    } else if (flags & TYPE_FLAG_WINRT) {
        void *unk_raw = nullptr, *vt = nullptr, *rel = nullptr;
        if (tt_peek_ptr(obj, &unk_raw) && unk_raw && tt_peek_ptr(unk_raw, &vt) && vt &&
            tt_peek_ptr((void **)vt + 2, &rel) && tt_code_callable(rel)) {
            tt::AppCall app;
            ((ULONG (WINAPI *)(void *))rel)(unk_raw);   /* C++/CX: the object is an interface pointer */
        }
    }
}
bool object_shared(int skip, ULONG_PTR obj)
{
    for (int i = 0; i < cdepth; i++) if (i != skip && cstack[i].rec.ExceptionInformation[1] == obj) return true;
    return false;
}
void drop_entry(int i)
{
    catch_entry &e = cstack[i];
    if (!e.rethrown && !object_shared(i, e.rec.ExceptionInformation[1])) {
        e.rethrown = true;   /* once, also when the destructor raises and the unwind comes here again */
        destroy_object(&e.rec);
    }
    for (int k = i; k + 1 < cdepth; k++) cstack[k] = cstack[k + 1];
    cdepth--;
}
/* a catch block begins for a try block in the frame at, with the object obj: those of deeper frames and of the same one are gone (on this
 * stack: another one's may be suspended in its catch; bug, FIR-4: states were compared, which FH4 counts anew in each catch block).
 * obj itself now belongs to the new catch: a dead entry's copy of it is not destroyed, and
 * a live (outer) catch that rethrew it no longer counts as rethrowing, since the rethrow was caught again
 * (bug: "throw;" in a function called from a catch block, caught there, leaked the object; the usual
 * exception-to-error mapper `try { throw; } catch (E &) {...}`) */
void retire_dead(ULONG64 at, ULONG_PTR obj)
{
    for (int i = cdepth - 1; i >= 0; i--) {
        catch_entry &e = cstack[i];
        bool mine = obj && e.rec.ExceptionInformation[1] == obj;
        if (e.at <= at && tt_same_stack(at, e.at)) {
            if (mine) e.rethrown = true;
            drop_entry(i);
        } else if (mine) e.rethrown = false;
    }
}
__thread ULONG64 jumped_into;   /* the frame of the last longjmp into a catch block that took the block's exception away (catches_left) */
/* the catch block of the try block in the frame at completed: it and the entries above it on this stack (inner catches left by
 * exceptions) are done. Not found by its place: a stack switched to by hand may have entered or ended catches since */
void catch_done(ULONG64 at)
{
    int mine = cdepth - 1;
    while (mine >= 0 && cstack[mine].at != at) mine--;
    if (mine < 0) {
        if (at <= jumped_into && tt_same_stack(at, jumped_into)) terminate_now();   /* as Windows' CallCatchBlock, whose record is gone, too (EMR-8) */
        return;
    }
    for (int i = cdepth - 1; i > mine; i--) if (cstack[i].at == ~0ull || tt_same_stack(at, cstack[i].at)) drop_entry(i);
    drop_entry(mine);
}
catch_entry *active_for(ULONG64 frame)
{
    for (int i = cdepth - 1; i >= 0; i--) if (cstack[i].at == frame) return &cstack[i];
    return nullptr;
}

/* ---- type matching and copying ---- */
void *this_pointer(const this_ptr_offsets *off, void *obj)
{
    if (!obj) return nullptr;
    char *p = (char *)obj;
    if (off->vbase_descr >= 0) {
        int *vbtable = *(int **)(p + off->vbase_descr);
        p += off->vbase_descr + vbtable[off->vbase_offset / (int)sizeof(int)];
    }
    return p + off->this_offset;
}
const cxx_type_info *find_caught_type(const cxx_exception_type *exc, ULONG64 exc_base, const type_info_ *catch_ti, UINT catch_flags)
{
    cxx_exception_type exc_v = {};
    if (!exc || !peek_val(exc, &exc_v) || !exc_v.type_info_table) return nullptr;
    size_t exc_sz = image_size(exc_base);
    if (!rva_ok(exc_base, exc_sz, exc_v.type_info_table, sizeof(UINT))) return nullptr;
    const cxx_type_info_table *tbl = rva<cxx_type_info_table>(exc_base, exc_v.type_info_table);
    UINT count = 0;
    if (!tt_peek_u32(&tbl->count, &count) || count > 4096) return nullptr;
    if (!rva_ok(exc_base, exc_sz, (uint64_t)exc_v.type_info_table + offsetof(cxx_type_info_table, info), (uint64_t)count * sizeof(UINT))) return nullptr;
    std::string catch_mangled;
    if (catch_ti && !tt_peek_guest_astr(catch_ti->mangled, catch_mangled)) return nullptr;
    for (UINT i = 0; i < count; i++) {
        UINT info_rva = 0;
        if (!tt_peek_u32(&tbl->info[i], &info_rva)) return nullptr;
        if (!rva_ok(exc_base, exc_sz, info_rva, sizeof(cxx_type_info))) return nullptr;
        const cxx_type_info *t = rva<cxx_type_info>(exc_base, info_rva);
        cxx_type_info tv = {};
        if (!peek_val(t, &tv)) return nullptr;
        if (!catch_ti) return t;                                            /* catch (...) */
        if (!rva_ok(exc_base, exc_sz, tv.type_info, offsetof(type_info_, mangled) + 1)) continue;
        const type_info_ *ti = rva<type_info_>(exc_base, tv.type_info);
        std::string ti_mangled;
        if (!tt_peek_guest_astr(ti->mangled, ti_mangled)) continue;
        if (ti != catch_ti && ti_mangled != catch_mangled) continue;
        if ((exc_v.flags & TYPE_FLAG_CONST) && !(catch_flags & TYPE_FLAG_CONST)) continue;     /* const object, non-const catch */
        if ((exc_v.flags & TYPE_FLAG_VOLATILE) && !(catch_flags & TYPE_FLAG_VOLATILE)) continue;
        return t;
    }
    return nullptr;
}
/* guarded: for a catch variable (not for a filter that asks): any exception out of the copy constructor terminates (recorded: RUN24 GQ 5; bug, EHR-9) */
void copy_exception(void *obj, void **dest, UINT catch_flags, const cxx_type_info *t, ULONG64 exc_base, bool guarded = true)
{
    if (catch_flags & TYPE_FLAG_REFERENCE) { *dest = this_pointer(&t->offsets, obj); return; }
    if (t->flags & CLASS_IS_SIMPLE_TYPE) {
        memmove(dest, obj, t->size);
        if (t->size == sizeof(void *)) *dest = this_pointer(&t->offsets, *dest);   /* catching a pointer */
        return;
    }
    void *src = this_pointer(&t->offsets, obj);
    if (!t->copy_ctor) { memmove(dest, src, t->size); return; }
    if (exc_base + t->copy_ctor < exc_base) return;
    void *fn = (void *)(exc_base + t->copy_ctor);
    if (!tt_code_callable(fn)) return;
    uintptr_t none;
    tt_cxx_call_funclet(dest, (ULONG64)src, (void *)1 /* virtual bases, too */, fn, guarded ? tt_eh_low() : &none, guarded ? ENDS_ANY : ENDS_NONE);
}

typedef void (WINAPI *unwind_ex_t)(void *, void *, EXCEPTION_RECORD *, void *, CONTEXT *, void *);
typedef RUNTIME_FUNCTION *(WINAPI *lookup_t)(DWORD64, DWORD64 *, void *);
unwind_ex_t unwind_ex() { static unwind_ex_t f; if (!f) f = api<unwind_ex_t>("kernel32", "RtlUnwindEx"); return f; }
/* a program's hook on ntdll!RtlUnwindEx gets a CONTEXT, as from Microsoft's frame handlers (ours passes none) */
static __attribute__((noinline, cold)) void unwind_hooked(void *h, void *frame, void *ip, EXCEPTION_RECORD *rec, CONTEXT *ctx)
{
    CONTEXT scratch;
    ((unwind_ex_t)h)(frame, ip, rec, nullptr, ctx ? ctx : &scratch, nullptr);
}
/* RtlUnwindEx: a program's inline hook on ntdll's export runs, as kernel32's stubs jump there (zero cost while ntdll is
 * unpatched) */
static void call_unwind_ex(void *frame, void *ip, EXCEPTION_RECORD *rec, CONTEXT *ctx)
{
    static void *s_hk;
    if (void *h = tt_ntdll_hooked(&s_hk, "RtlUnwindEx")) unwind_hooked(h, frame, ip, rec, ctx);
    else unwind_ex()(frame, ip, rec, nullptr, ctx, nullptr);
}
/* a program's inline hook on ntdll's export runs, as kernel32's stubs jump there */
lookup_t lookup_fn()
{
    static void *s_hk;
    if (void *h = tt_ntdll_hooked(&s_hk, "RtlLookupFunctionEntry")) return (lookup_t)h;
    static lookup_t f; if (!f) f = api<lookup_t>("kernel32", "RtlLookupFunctionEntry"); return f;
}

/* the catch block callback of a consolidated unwind: runs the funclet, finishes the exception */
enum { CB_FH3 = 0x46483343, CB_FH4 = 0x46483443 };   /* parameter [10]: which handler built the record */
void *WINAPI call_catch_block(EXCEPTION_RECORD *rec)
{
    ULONG64 frame = rec->ExceptionInformation[1];
    const EXCEPTION_RECORD *orig = (const EXCEPTION_RECORD *)rec->ExceptionInformation[6];
    const CONTEXT *ctx = (const CONTEXT *)rec->ExceptionInformation[7];
    bool fh4 = rec->ExceptionInformation[10] == CB_FH4;
    const ULONG64 at = rec->ExceptionInformation[9];
    retire_dead(at, is_cxx(orig) ? orig->ExceptionInformation[1] : 0);
    while (tdepth && tmarks[tdepth - 1].hi <= at && tt_same_stack(at, tmarks[tdepth - 1].hi)) tdepth--;   /* caught at or above the translator's frame: it was left */
    if (!catch_room()) terminate_now();
    catch_entry &e = cstack[cdepth++];
    e.rec = *orig;
    if (ctx) e.ctx = *ctx; else memset(&e.ctx, 0, sizeof e.ctx);
    e.at = at; e.start_level = (int)rec->ExceptionInformation[3]; e.catch_level = fh4 ? (int)rec->ExceptionInformation[2] : 0;
    e.rethrown = false; e.fh4 = fh4;
    set_current();
    void *fn = (void *)rec->ExceptionInformation[5];
    if (!tt_code_callable(fn)) terminate_now();
    void *ret = tt_cxx_call_funclet(fn, frame, nullptr, fn, tt_eh_low(), false);
    catch_done(at);
    set_current();
    if (fh4) {
        ULONG_PTR r0 = rec->ExceptionInformation[8], r1 = rec->ExceptionInformation[4];
        if (r1) return (void *)((ULONG_PTR)ret ? r1 : r0);                  /* two continuation addresses, chosen by the funclet */
        return r0 ? (void *)r0 : ret;
    }
    const cxx_function_descr *descr = (const cxx_function_descr *)rec->ExceptionInformation[2];
    int unwind_help_off = 0;
    if (descr && peek_val(&descr->unwind_help, &unwind_help_off)) {
        int *unwind_help = (int *)(frame + unwind_help_off);
        if (tt_mem_writable(unwind_help, 2 * sizeof(int))) {
            unwind_help[0] = -2;
            unwind_help[1] = -1;
        }
    }
    return ret;
}
bool is_consolidate(const EXCEPTION_RECORD *rec, int kind)
{
    return rec->ExceptionCode == STATUS_UNWIND_CONSOLIDATE && rec->NumberParameters == 11 &&
           rec->ExceptionInformation[0] == (ULONG_PTR)call_catch_block && rec->ExceptionInformation[10] == (ULONG_PTR)kind;
}
/* An unwind that is no catch of this runtime (__except, longjmp, another runtime's catch) leaves the catch blocks of frame and of deeper
 * ones: their objects are destroyed now, while their memory is there, as the
 * __finally of Windows' CallCatchBlock does and src/msvcrt_eh32.cpp (bug, FIS-3: at the next catch, on dead stack).
 * A longjmp to a setjmp inside a catch block: which frame the setjmp named decides, as on Windows (recorded: run27
 * longjmp_to_a_setjmp_in_the_catch_block). cl's names the catch block's own: the unwind ends below at. clang's names the function's, and
 * the unwind passes the call of the block: the object dies, the block runs on and the process ends with it (bug, EMR-8: both went on) */
void catches_left(const EXCEPTION_RECORD *rec, ULONG64 frame, const DISPATCHER_CONTEXT *dc)
{
    if (is_consolidate(rec, CB_FH3) || is_consolidate(rec, CB_FH4)) return;
    RUNTIME_FUNCTION f;
    if (rec->ExceptionCode == STATUS_LONGJUMP && (rec->ExceptionFlags & EXCEPTION_TARGET_UNWIND) && peek_val(dc->FunctionEntry, &f) &&
        dc->TargetIp - dc->ImageBase - f.BeginAddress >= f.EndAddress - f.BeginAddress) jumped_into = frame;
    for (int i = cdepth - 1; i >= 0; i--) if (cstack[i].at <= frame && tt_same_stack(frame, cstack[i].at)) drop_entry(i);
}
/* a rethrow ("throw;") raised by other code: the current exception */
void resolve_rethrow(EXCEPTION_RECORD *rec)
{
    if (rec->ExceptionCode != CXX_EXCEPTION || rec->ExceptionInformation[1] || rec->ExceptionInformation[2]) return;
    if (!cdepth) terminate_now();
    cstack[cdepth - 1].rethrown = true;
    *rec = cstack[cdepth - 1].rec;
}

/* ================================================================== FH3 */
int ip_to_state3(const cxx_function_descr *d, ULONG64 ip, ULONG64 base, size_t mod_sz)
{
    if (!d->ipmap_count || !d->ipmap || d->ipmap_count > (1u << 20)) return -1;
    if (!rva_ok(base, mod_sz, d->ipmap, (uint64_t)d->ipmap_count * sizeof(ipmap_info))) return -1;
    const ipmap_info *m = rva<ipmap_info>(base, d->ipmap);
    int st = -1;
    for (UINT i = 0; i < d->ipmap_count; i++) {
        ipmap_info ent = {};
        if (!peek_val(&m[i], &ent)) return -1;
        if (base + ent.ip > ip) break;
        st = ent.state;
    }
    return st;
}
[[gnu::noinline]] void local_unwind3(ULONG64 frame, DISPATCHER_CONTEXT *dc, const cxx_function_descr *d, int last, size_t mod_sz)
{
    int *help = (int *)(frame + d->unwind_help);
    if (!tt_mem_writable(help, sizeof(int))) terminate_now();
    int level = help[0];
    if (level == -2) level = ip_to_state3(d, dc->ControlPc, dc->ImageBase, mod_sz);
    if (level <= last) { help[0] = level; return; }
    if (!d->unwind_count || !d->unwind_table || d->unwind_count > (1u << 20) ||
        !rva_ok(dc->ImageBase, mod_sz, d->unwind_table, (uint64_t)d->unwind_count * sizeof(unwind_info)))
        terminate_now();
    const unwind_info *tab = rva<unwind_info>(dc->ImageBase, d->unwind_table);
    while (level > last) {
        if (level < 0 || level >= (int)d->unwind_count) terminate_now();
        unwind_info ui = {};
        if (!peek_val(&tab[level], &ui)) terminate_now();
        int prev = ui.prev;
        if (prev >= level) terminate_now();
        help[0] = prev;   /* before the destructor, as vcruntime: a collided unwind (it raised) goes on after it */
        if (ui.handler) {
            if (!rva_ok(dc->ImageBase, mod_sz, ui.handler, 1)) terminate_now();
            void *fn = rva<void>(dc->ImageBase, ui.handler);
            if (!tt_code_callable(fn)) terminate_now();
            tt_cxx_call_funclet(fn, frame, nullptr, fn, tt_eh_low(), ENDS_CXX);
        }
        level = prev;
    }
    help[0] = level;
}
void find_catch3(EXCEPTION_RECORD *rec, CONTEXT *ctx, ULONG64 frame, DISPATCHER_CONTEXT *dc, const cxx_function_descr *d,
                 const cxx_function_descr *d_guest, const cxx_exception_type *info, ULONG64 orig_frame, size_t mod_sz)
{
    ULONG64 exc_base = rec->NumberParameters >= 4 ? rec->ExceptionInformation[3] : 0, base = dc->ImageBase;
    void *object = (void *)rec->ExceptionInformation[1];
    int level = ip_to_state3(d, dc->ControlPc, base, mod_sz);
    if (!d->tryblock_count || !d->tryblock || d->tryblock_count > (1u << 16) ||
        !rva_ok(base, mod_sz, d->tryblock, (uint64_t)d->tryblock_count * sizeof(tryblock_info)))
        return;
    const tryblock_info *tb = rva<tryblock_info>(base, d->tryblock);
    tryblock_info in_catch_buf = {};
    bool has_in_catch = false;
    for (UINT i = d->tryblock_count; i > 0; i--) {
        tryblock_info tv = {};
        if (!peek_val(&tb[i - 1], &tv)) return;
        if (level > tv.end_level && level <= tv.catch_level) { in_catch_buf = tv; has_in_catch = true; break; }
    }
    int *help = (int *)(orig_frame + d->unwind_help);
    if (!tt_mem_writable(help, 2 * sizeof(int))) return;
    if (level > help[1]) help[0] = help[1] = level; else level = help[1];
    {
        tt::UnwindUndo undo(nullptr, [](void *) { if (eh_tls.processing_throw > 0) eh_tls.processing_throw--; });
        eh_tls.processing_throw++;
        for (UINT i = 0; i < d->tryblock_count; i++) {
            tryblock_info t = {};
            if (!peek_val(&tb[i], &t)) break;
            if (level < t.start_level || level > t.end_level) continue;
            if (has_in_catch && (t.start_level <= in_catch_buf.end_level || t.end_level > in_catch_buf.catch_level)) continue;
            if (!t.catchblock_count || !t.catchblock || t.catchblock_count > (1u << 16) ||
                !rva_ok(base, mod_sz, t.catchblock, (uint64_t)t.catchblock_count * sizeof(catchblock_info)))
                continue;
            const catchblock_info *cb = rva<catchblock_info>(base, t.catchblock);
            for (UINT j = 0; j < t.catchblock_count; j++) {
                catchblock_info cbv = {};
                if (!peek_val(&cb[j], &cbv)) break;
                const type_info_ *cti = nullptr;
                const cxx_type_info *ty = nullptr;
                if (info) {
                    if (cbv.type_info) {
                        if (!rva_ok(base, mod_sz, cbv.type_info, offsetof(type_info_, mangled) + 1)) continue;
                        cti = rva<type_info_>(base, cbv.type_info);
                    }
                    ty = find_caught_type(info, exc_base, cti, cbv.flags);
                    if (!ty) continue;
                } else if (cbv.type_info) continue;                          /* not a C++ exception: catch (...) only */
                if (!cbv.handler || !rva_ok(base, mod_sz, cbv.handler, 1)) continue;
                void *handler = rva<void>(base, cbv.handler);
                if (!tt_code_callable(handler)) continue;
                if (info) {
                    uint8_t m0 = 0;
                    if (cti && tt_peek_u8(&cti->mangled[0], &m0) && m0 && cbv.offset) copy_exception(object, (void **)(orig_frame + cbv.offset), cbv.flags, ty, exc_base);
                }
                EXCEPTION_RECORD cr = {};
                cr.ExceptionCode = STATUS_UNWIND_CONSOLIDATE;
                cr.ExceptionFlags = 1 /* EXCEPTION_NONCONTINUABLE */;
                cr.NumberParameters = 11;
                cr.ExceptionInformation[0] = (ULONG_PTR)call_catch_block;
                cr.ExceptionInformation[1] = orig_frame;
                cr.ExceptionInformation[2] = (ULONG_PTR)d_guest;
                cr.ExceptionInformation[3] = (ULONG_PTR)(LONG_PTR)t.start_level;
                cr.ExceptionInformation[5] = (ULONG_PTR)handler;
                cr.ExceptionInformation[6] = (ULONG_PTR)rec;                    /* programs expect the record here */
                cr.ExceptionInformation[7] = (ULONG_PTR)ctx;
                cr.ExceptionInformation[9] = frame;
                cr.ExceptionInformation[10] = CB_FH3;
                undo.end();
                if (eh_tls.processing_throw > 0) eh_tls.processing_throw--;
                *tt_eh_low() = 1;   /* no more calls into the program from here */
                call_unwind_ex((void *)frame, (void *)dc->ControlPc, &cr, nullptr /* our own RtlUnwindEx: 1.2 KB of stack less */);
                return;
            }
        }
    }
    if (eh_tls.processing_throw > 0) eh_tls.processing_throw--;
}
EXCEPTION_DISPOSITION frame_handler3(EXCEPTION_RECORD *rec, ULONG64 frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    if (!rec || !dc || !dc->HandlerData || !dc->ImageBase) return ExceptionContinueSearch;
    UINT descr_rva = 0;
    if (!tt_peek_u32(dc->HandlerData, &descr_rva)) return ExceptionContinueSearch;
    size_t mod_sz = image_size(dc->ImageBase);
    if (!rva_ok(dc->ImageBase, mod_sz, descr_rva, sizeof(cxx_function_descr))) return ExceptionContinueSearch;
    const cxx_function_descr *d_guest = rva<cxx_function_descr>(dc->ImageBase, descr_rva);
    cxx_function_descr d_val = {};
    if (!peek_val(d_guest, &d_val)) return ExceptionContinueSearch;
    const cxx_function_descr *d = &d_val;
    if (d->magic < MAGIC_VC6 || d->magic > MAGIC_VC8) return ExceptionContinueSearch;
    check_translator_mark(rec, frame);                                      /* also for /EHs: the mark ends here */
    if (cdepth && (rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND))) catches_left(rec, frame, dc);
    if (d->magic >= MAGIC_VC8 && (d->flags & FUNC_DESCR_SYNCHRONOUS) && rec->ExceptionCode != CXX_EXCEPTION &&
        !is_consolidate(rec, CB_FH3) && rec->ExceptionCode != STATUS_LONGJUMP)
        return ExceptionContinueSearch;                                     /* /EHs: C++ exceptions only */
    int level = ip_to_state3(d, dc->ControlPc, dc->ImageBase, mod_sz), unwind_level = -1;
    ULONG64 orig_frame = frame;
    /* inside a catch funclet: the parent function's frame is saved at catchblock.frame */
    if (d->tryblock_count && d->tryblock && d->tryblock_count <= (1u << 16) &&
        rva_ok(dc->ImageBase, mod_sz, d->tryblock, (uint64_t)d->tryblock_count * sizeof(tryblock_info))) {
        const tryblock_info *tb = rva<tryblock_info>(dc->ImageBase, d->tryblock);
        void *funclet = nullptr;
        for (UINT i = d->tryblock_count; i > 0; i--) {
            tryblock_info t = {};
            if (!peek_val(&tb[i - 1], &t)) break;
            if (!(level > t.end_level && level <= t.catch_level)) continue;
            if (!funclet) {
                DWORD64 b = 0;
                RUNTIME_FUNCTION *f = lookup_fn()(dc->ControlPc, &b, nullptr);
                uint32_t fbeg = 0;
                funclet = (f && tt_peek_u32(&f->BeginAddress, &fbeg)) ? (void *)(b + fbeg) : nullptr;
            }
            if (!t.catchblock_count || !t.catchblock || t.catchblock_count > (1u << 16) ||
                !rva_ok(dc->ImageBase, mod_sz, t.catchblock, (uint64_t)t.catchblock_count * sizeof(catchblock_info)))
                continue;
            const catchblock_info *cb = rva<catchblock_info>(dc->ImageBase, t.catchblock);
            for (UINT j = 0; j < t.catchblock_count; j++) {
                catchblock_info cbv = {};
                if (!peek_val(&cb[j], &cbv)) break;
                if (rva<void>(dc->ImageBase, cbv.handler) == funclet) {
                    ULONG64 saved = 0;
                    if (peek_val((const void *)(frame + cbv.frame), &saved)) { unwind_level = t.end_level; orig_frame = saved; }
                }
            }
        }
    }
    if (rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) {
        /* destructors run by any unwind (including consolidated) count processing_throw with UnwindUndo so SEH/longjmp escape cannot leak */
        bool consol = is_consolidate(rec, CB_FH3);
        int last = (rec->ExceptionFlags & EXCEPTION_TARGET_UNWIND) ? (consol ? (int)rec->ExceptionInformation[3] : level) : unwind_level;
        {
            tt::UnwindUndo undo(nullptr, [](void *) { if (eh_tls.processing_throw > 0) eh_tls.processing_throw--; });
            eh_tls.processing_throw++;
            local_unwind3(orig_frame, dc, d, last, mod_sz);
        }
        if (eh_tls.processing_throw > 0) eh_tls.processing_throw--;
        return ExceptionContinueSearch;
    }
    if (d->tryblock_count) {
        resolve_rethrow(rec);
        call_se_translator(rec, ctx, frame);
        const cxx_exception_type *info = is_cxx(rec) ? (const cxx_exception_type *)rec->ExceptionInformation[2] : nullptr;
        find_catch3(rec, ctx, frame, dc, d, d_guest, info, orig_frame, mod_sz);
    }
    /* nobody here catches it (bug, EHR-10: asked only in a function without a try block) */
    if (orig_frame == frame && rec->ExceptionCode == CXX_EXCEPTION && d->magic >= MAGIC_VC8 && (d->flags & FUNC_DESCR_NOEXCEPT)) terminate_now();
    return ExceptionContinueSearch;
}

/* ================================================================== FH4 */
struct descr4 { BYTE header; UINT unwind_count, unwind_map, tryblock_count, tryblock_map, ip_count, ip_map, frame; };
enum { F4_IS_CATCH = 1, F4_IS_SEPARATED = 2, F4_BBT = 4, F4_UNWIND_MAP = 8, F4_TRYBLOCK_MAP = 0x10, F4_EHS = 0x20, F4_NO_EXCEPT = 0x40 };
bool read_u8_safe(const BYTE **b, const BYTE *end, BYTE *out)
{
    if ((end && *b >= end) || !tt_peek_u8(*b, out)) return false;
    (*b)++;
    return true;
}
bool read_u32_safe(const BYTE **b, const BYTE *end, UINT *out)
{
    if ((end && (*b > end || (size_t)(end - *b) < 4)) || !tt_peek_u32(*b, out)) return false;
    *b += 4;
    return true;
}
bool decode_uint_safe(const BYTE **b, const BYTE *end, UINT *out)
{
    const BYTE *p = *b;
    BYTE b0 = 0, b1 = 0, b2 = 0, b3 = 0;
    if (!read_u8_safe(&p, end, &b0)) return false;
    UINT r = 0;
    if (!(b0 & 1)) {
        r = b0 >> 1;
    } else if ((b0 & 3) == 1) {
        if (!read_u8_safe(&p, end, &b1)) return false;
        r = (b0 >> 2) + ((UINT)b1 << 6);
    } else if ((b0 & 7) == 3) {
        if (!read_u8_safe(&p, end, &b1) || !read_u8_safe(&p, end, &b2)) return false;
        r = (b0 >> 3) + ((UINT)b1 << 5) + ((UINT)b2 << 13);
    } else if ((b0 & 15) == 7) {
        if (!read_u8_safe(&p, end, &b1) || !read_u8_safe(&p, end, &b2) || !read_u8_safe(&p, end, &b3)) return false;
        r = (b0 >> 4) + ((UINT)b1 << 4) + ((UINT)b2 << 12) + ((UINT)b3 << 20);
    } else {
        if (!read_u32_safe(&p, end, &r)) return false;
    }
    *b = p;
    *out = r;
    return true;
}
struct unwind4 { UINT type; const BYTE *prev; UINT handler, object; };
bool read_unwind4(const BYTE **b, const BYTE *end, unwind4 *u)
{
    const BYTE *start = *b;
    UINT raw = 0;
    if (!decode_uint_safe(b, end, &raw)) return false;
    UINT delta = raw >> 2;
    if (delta > (uintptr_t)start) return false;
    u->prev = start - delta;
    u->type = raw & 3;
    u->handler = u->object = 0;
    if (u->type == 1 || u->type == 2) {
        if (!read_u32_safe(b, end, &u->handler) || !decode_uint_safe(b, end, &u->object)) return false;
    } else if (u->type == 3) {
        if (!read_u32_safe(b, end, &u->handler)) return false;
    }
    return true;
}
struct try4 { int start_level, end_level, catch_level; UINT catchblock_count; UINT catchblock; };
bool read_try4(const BYTE **b, const BYTE *end, try4 *t, ULONG64 base, size_t mod_sz)
{
    UINT sl = 0, el = 0, cl = 0;
    if (!decode_uint_safe(b, end, &sl) || !decode_uint_safe(b, end, &el) || !decode_uint_safe(b, end, &cl) ||
        !read_u32_safe(b, end, &t->catchblock))
        return false;
    t->start_level = (int)sl; t->end_level = (int)el; t->catch_level = (int)cl;
    t->catchblock_count = 0;
    if (t->catchblock) {
        if (!rva_ok(base, mod_sz, t->catchblock, 1)) return false;
        const BYTE *c = rva<BYTE>(base, t->catchblock), *ce = c;
        if (!decode_uint_safe(&ce, end, &t->catchblock_count) || t->catchblock_count > (1u << 16)) return false;
        t->catchblock += (UINT)(ce - c);
    }
    return true;
}
struct catch4 { BYTE header; UINT flags, type_info; int offset; UINT handler, ret_addr[2]; };
bool read_catch4(const BYTE **b, const BYTE *end, catch4 *c, DWORD func_rva)
{
    memset(c, 0, sizeof *c);
    if (!read_u8_safe(b, end, &c->header)) return false;
    if (c->header & ~0x3Fu) return false;
    BYTE ra = c->header & 0x30;
    if (ra == 0x30) return false;
    if ((c->header & 1) && !decode_uint_safe(b, end, &c->flags)) return false;
    if ((c->header & 2) && !read_u32_safe(b, end, &c->type_info)) return false;
    if (c->header & 4) {
        UINT off = 0;
        if (!decode_uint_safe(b, end, &off)) return false;
        c->offset = (int)off;
    }
    if (!read_u32_safe(b, end, &c->handler)) return false;
    if (c->header & 8) {                                                    /* separated: RVAs */
        if ((ra == 0x10 || ra == 0x20) && !read_u32_safe(b, end, &c->ret_addr[0])) return false;
        if (ra == 0x20 && !read_u32_safe(b, end, &c->ret_addr[1])) return false;
    } else {
        UINT r0 = 0, r1 = 0;
        if (ra == 0x10 || ra == 0x20) { if (!decode_uint_safe(b, end, &r0)) return false; c->ret_addr[0] = r0 + func_rva; }
        if (ra == 0x20) { if (!decode_uint_safe(b, end, &r1)) return false; c->ret_addr[1] = r1 + func_rva; }
    }
    return true;
}
int ip_to_state4(const descr4 *d, DISPATCHER_CONTEXT *dc, ULONG64 ip, size_t mod_sz)
{
    uint32_t fn_beg = 0;
    if (!d->ip_count || d->ip_count > (1u << 20) || !dc->FunctionEntry || !tt_peek_u32(&dc->FunctionEntry->BeginAddress, &fn_beg)) return -1;
    if (!rva_ok(dc->ImageBase, mod_sz, d->ip_map, 1)) return -1;
    const BYTE *m = rva<BYTE>(dc->ImageBase, d->ip_map);
    const BYTE *end = mod_sz ? (const BYTE *)(dc->ImageBase + mod_sz) : nullptr;
    ULONG64 at = dc->ImageBase + fn_beg;
    int r = -1;
    for (UINT i = 0; i < d->ip_count; i++) {
        UINT d_ip = 0, d_st = 0;
        if (!decode_uint_safe(&m, end, &d_ip) || !decode_uint_safe(&m, end, &d_st)) break;
        at += d_ip;
        int st = (int)d_st - 1;
        if (ip < at) break;
        r = st;
    }
    return r;
}
/* FH4 has no state slot in the frame: the progress of an unwind is kept in dc->ScopeIndex (position in the unwind
 * map + 2), which a collided unwind (a destructor raised) hands back, so it goes on after that destructor */
[[gnu::noinline]] void local_unwind4(ULONG64 frame, DISPATCHER_CONTEXT *dc, const descr4 *d, int level, int last, bool collided, size_t mod_sz)
{
    bool resume = collided && dc->ScopeIndex;
    if (!resume) {
        if (level == -2) level = ip_to_state4(d, dc, dc->ControlPc, mod_sz);
        if (level < -1 || level >= (int)d->unwind_count) terminate_now();
        if (level <= last) return;
    } else {
        if (dc->ScopeIndex == 1) return;
        level = last + 1;
        if (level < 0 || level > (int)d->unwind_count) terminate_now();
    }
    if (!d->unwind_map || !rva_ok(dc->ImageBase, mod_sz, d->unwind_map, 1)) terminate_now();
    const BYTE *map = rva<BYTE>(dc->ImageBase, d->unwind_map), *data = map, *stop = map - 1;
    const BYTE *end = mod_sz ? (const BYTE *)(dc->ImageBase + mod_sz) : nullptr;
    unwind4 u;
    for (int i = 0; i < level; i++) {
        const BYTE *at = data;
        if (!read_unwind4(&data, end, &u)) terminate_now();
        if (i == last) stop = at;
    }
    if (resume) {
        data = map + (dc->ScopeIndex - 2);
        if (data < map || (end && data >= end)) terminate_now();
    }
    while (data > stop) {
        if (data < map || (end && data >= end)) terminate_now();
        const BYTE *cur = data;
        if (!read_unwind4(&data, end, &u) || u.prev >= cur) terminate_now();
        data = u.prev;
        if (!u.handler) continue;
        if (!rva_ok(dc->ImageBase, mod_sz, u.handler, 1)) terminate_now();
        void *fn = (void *)(dc->ImageBase + u.handler);
        if (!tt_code_callable(fn)) terminate_now();
        dc->ScopeIndex = data < map ? 1 : (DWORD)(data - map + 2);     /* MSVC's state -1 is map-1 or map-2 (bug: 0, no resume) */
        void *obj = (void *)(frame + u.object);
        if (u.type == 2) {
            void *deref = nullptr;
            if (!tt_peek_ptr(obj, &deref)) terminate_now();
            obj = deref;
        }
        if (__builtin_expect(tt_pe_new, 0)) tt_pe_look();
        tt_cxx_call_funclet(obj, frame, nullptr, fn, tt_eh_low(), ENDS_CXX);
    }
}
void find_catch4(EXCEPTION_RECORD *rec, CONTEXT *ctx, ULONG64 frame, DISPATCHER_CONTEXT *dc, const descr4 *d,
                 const cxx_exception_type *info, ULONG64 orig_frame, int level, size_t mod_sz)
{
    ULONG64 exc_base = rec->NumberParameters >= 4 ? rec->ExceptionInformation[3] : 0, base = dc->ImageBase;
    uint32_t fn_beg = 0;
    if (!dc->FunctionEntry || !tt_peek_u32(&dc->FunctionEntry->BeginAddress, &fn_beg)) return;
    if (!d->tryblock_count || d->tryblock_count > (1u << 16) || !rva_ok(base, mod_sz, d->tryblock_map, 1)) return;
    if (level == -2) level = ip_to_state4(d, dc, dc->ControlPc, mod_sz);
    {
        tt::UnwindUndo undo(nullptr, [](void *) { if (eh_tls.processing_throw > 0) eh_tls.processing_throw--; });
        eh_tls.processing_throw++;
        const BYTE *tm = rva<BYTE>(base, d->tryblock_map);
        const BYTE *end = mod_sz ? (const BYTE *)(base + mod_sz) : nullptr;
        for (UINT i = 0; i < d->tryblock_count; i++) {
            try4 t;
            if (!read_try4(&tm, end, &t, base, mod_sz)) break;
            if (level < t.start_level || level > t.end_level) continue;
            if (!t.catchblock_count || !t.catchblock || !rva_ok(base, mod_sz, t.catchblock, 1)) continue;
            const BYTE *cbp = rva<BYTE>(base, t.catchblock);
            for (UINT j = 0; j < t.catchblock_count; j++) {
                catch4 c;
                if (!read_catch4(&cbp, end, &c, fn_beg)) break;
                const type_info_ *cti = nullptr;
                const cxx_type_info *ty = nullptr;
                if (info) {
                    if (c.type_info) {
                        if (!rva_ok(base, mod_sz, c.type_info, offsetof(type_info_, mangled) + 1)) continue;
                        cti = rva<type_info_>(base, c.type_info);
                    }
                    ty = find_caught_type(info, exc_base, cti, c.flags);
                    if (!ty) continue;
                } else if (c.type_info) continue;
                if (!c.handler || !rva_ok(base, mod_sz, c.handler, 1)) continue;
                void *handler = rva<void>(base, c.handler);
                if (!tt_code_callable(handler)) continue;
                if (info) {
                    uint8_t m0 = 0;
                    if (cti && tt_peek_u8(&cti->mangled[0], &m0) && m0 && c.offset) copy_exception((void *)rec->ExceptionInformation[1], (void **)(orig_frame + c.offset), c.flags, ty, exc_base);
                }
                EXCEPTION_RECORD cr = {};
                cr.ExceptionCode = STATUS_UNWIND_CONSOLIDATE;
                cr.ExceptionFlags = 1;
                cr.NumberParameters = 11;
                cr.ExceptionInformation[0] = (ULONG_PTR)call_catch_block;
                cr.ExceptionInformation[1] = orig_frame;
                cr.ExceptionInformation[2] = (ULONG_PTR)(LONG_PTR)t.catch_level;
                cr.ExceptionInformation[3] = (ULONG_PTR)(LONG_PTR)t.start_level;
                cr.ExceptionInformation[4] = c.ret_addr[1] ? (ULONG_PTR)rva<void>(base, c.ret_addr[1]) : 0;
                cr.ExceptionInformation[5] = (ULONG_PTR)handler;
                cr.ExceptionInformation[6] = (ULONG_PTR)rec;
                cr.ExceptionInformation[7] = (ULONG_PTR)ctx;
                cr.ExceptionInformation[8] = c.ret_addr[0] ? (ULONG_PTR)rva<void>(base, c.ret_addr[0]) : 0;
                cr.ExceptionInformation[9] = frame;
                cr.ExceptionInformation[10] = CB_FH4;
                undo.end();
                if (eh_tls.processing_throw > 0) eh_tls.processing_throw--;
                *tt_eh_low() = 1;   /* no more calls into the program from here */
                call_unwind_ex((void *)frame, (void *)dc->ControlPc, &cr, nullptr /* our own RtlUnwindEx: 1.2 KB of stack less */);
                return;
            }
        }
    }
    if (eh_tls.processing_throw > 0) eh_tls.processing_throw--;
}
bool parse_descr4(DISPATCHER_CONTEXT *dc, descr4 *d, size_t mod_sz)
{
    memset(d, 0, sizeof *d);
    if (!dc || !dc->HandlerData || !dc->ImageBase) return false;
    UINT descr_rva = 0;
    if (!tt_peek_u32(dc->HandlerData, &descr_rva) || !rva_ok(dc->ImageBase, mod_sz, descr_rva, 1)) return false;
    const BYTE *p = rva<BYTE>(dc->ImageBase, descr_rva);
    const BYTE *end = mod_sz ? (const BYTE *)(dc->ImageBase + mod_sz) : nullptr;
    if (!read_u8_safe(&p, end, &d->header)) return false;
    if (d->header & 0x80) return false;
    if (d->header & F4_BBT) {
        UINT bbt = 0;
        if (!decode_uint_safe(&p, end, &bbt)) return false;
    }
    if (d->header & F4_UNWIND_MAP) {
        if (!read_u32_safe(&p, end, &d->unwind_map) || !rva_ok(dc->ImageBase, mod_sz, d->unwind_map, 1)) return false;
        const BYTE *c = rva<BYTE>(dc->ImageBase, d->unwind_map), *ce = c;
        if (!decode_uint_safe(&ce, end, &d->unwind_count) || d->unwind_count > (1u << 20)) return false;
        d->unwind_map += (UINT)(ce - c);
    }
    if (d->header & F4_TRYBLOCK_MAP) {
        if (!read_u32_safe(&p, end, &d->tryblock_map) || !rva_ok(dc->ImageBase, mod_sz, d->tryblock_map, 1)) return false;
        const BYTE *c = rva<BYTE>(dc->ImageBase, d->tryblock_map), *ce = c;
        if (!decode_uint_safe(&ce, end, &d->tryblock_count) || d->tryblock_count > (1u << 16)) return false;
        d->tryblock_map += (UINT)(ce - c);
    }
    if (!read_u32_safe(&p, end, &d->ip_map)) return false;
    if (d->header & F4_IS_SEPARATED) {                                      /* one ip map per funclet */
        uint32_t fn_beg = 0;
        if (!dc->FunctionEntry || !tt_peek_u32(&dc->FunctionEntry->BeginAddress, &fn_beg)) return false;
        if (!rva_ok(dc->ImageBase, mod_sz, d->ip_map, 1)) return false;
        const BYTE *m = rva<BYTE>(dc->ImageBase, d->ip_map);
        UINT n = 0, i = 0;
        if (!decode_uint_safe(&m, end, &n) || n > (1u << 16)) return false;
        for (; i < n; i++) {
            UINT func = 0, map = 0;
            if (!read_u32_safe(&m, end, &func) || !read_u32_safe(&m, end, &map)) return false;
            if (func == fn_beg) { d->ip_map = map; break; }
        }
        if (i == n) return false;
    }
    if (!rva_ok(dc->ImageBase, mod_sz, d->ip_map, 1)) return false;
    const BYTE *c = rva<BYTE>(dc->ImageBase, d->ip_map), *ce = c;
    if (!decode_uint_safe(&ce, end, &d->ip_count) || d->ip_count > (1u << 20)) return false;
    d->ip_map += (UINT)(ce - c);
    if ((d->header & F4_IS_CATCH) && !decode_uint_safe(&p, end, &d->frame)) return false;
    return true;
}
EXCEPTION_DISPOSITION frame_handler4(EXCEPTION_RECORD *rec, ULONG64 frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    if (!rec || !dc || !dc->ImageBase) return ExceptionContinueSearch;
    size_t mod_sz = image_size(dc->ImageBase);
    descr4 d;
    if (!parse_descr4(dc, &d, mod_sz)) return ExceptionContinueSearch;
    check_translator_mark(rec, frame);
    ULONG64 orig_frame = frame;
    int level = -2;
    if ((d.header & F4_IS_CATCH) && !peek_val((const void *)(frame + d.frame), &orig_frame)) return ExceptionContinueSearch;
    /* leaving one of this frame's catch blocks (bug, EMR-1: not asked when the frame is a catch block itself: its address is still in
     * the try block, which caught the exception of its own catch block again and again) */
    if (catch_entry *e = active_for(frame); e && e->fh4) {
        level = (rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) ? e->start_level : e->catch_level;
    }
    if (cdepth && (rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND))) catches_left(rec, frame, dc);
    if ((d.header & F4_EHS) && rec->ExceptionCode != CXX_EXCEPTION && !is_consolidate(rec, CB_FH4) && rec->ExceptionCode != STATUS_LONGJUMP)
        return ExceptionContinueSearch;
    if (rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) {
        int last = -1;
        if ((rec->ExceptionFlags & EXCEPTION_TARGET_UNWIND) && is_consolidate(rec, CB_FH4)) last = (int)rec->ExceptionInformation[3];
        else if ((rec->ExceptionFlags & EXCEPTION_TARGET_UNWIND) && rec->ExceptionCode == STATUS_LONGJUMP) {
            DISPATCHER_CONTEXT t = *dc; t.ControlPc = dc->TargetIp;
            last = ip_to_state4(&d, &t, dc->TargetIp, mod_sz);
        }
        {
            tt::UnwindUndo undo(nullptr, [](void *) { if (eh_tls.processing_throw > 0) eh_tls.processing_throw--; });
            eh_tls.processing_throw++;
            local_unwind4(orig_frame, dc, &d, level, last, rec->ExceptionFlags & EXCEPTION_COLLIDED_UNWIND, mod_sz);
        }
        if (eh_tls.processing_throw > 0) eh_tls.processing_throw--;
        return ExceptionContinueSearch;
    }
    if (!d.tryblock_map) {
        if (!(d.header & F4_IS_CATCH) && rec->ExceptionCode == CXX_EXCEPTION && (d.header & F4_NO_EXCEPT)) terminate_now();
        return ExceptionContinueSearch;
    }
    resolve_rethrow(rec);
    call_se_translator(rec, ctx, frame);
    const cxx_exception_type *info = is_cxx(rec) ? (const cxx_exception_type *)rec->ExceptionInformation[2] : nullptr;
    find_catch4(rec, ctx, frame, dc, &d, info, orig_frame, level, mod_sz);
    if (!(d.header & F4_IS_CATCH) && rec->ExceptionCode == CXX_EXCEPTION && (d.header & F4_NO_EXCEPT)) terminate_now();
    return ExceptionContinueSearch;
}

} // namespace

/* ================================================================== exports */

/* _CxxThrowException (seh_asm.S) captured the caller's context: raise from there */
extern "C" WINAPI void tt_raise_exception_impl(DWORD code, DWORD flags, DWORD nargs, const ULONG_PTR *args, CONTEXT *ctx);
extern "C" CDECL void tt__CxxThrowException(void *object, const cxx_exception_type *type);
extern "C" WINAPI void tt_cxx_throw_impl(void *object, const cxx_exception_type *type, CONTEXT *ctx)
{
    if (!object && !type) {                                                 /* throw; - the current exception */
        if (!cdepth) terminate_now();
        catch_entry &e = cstack[cdepth - 1];
        e.rethrown = true;
        tt_raise_exception_impl(e.rec.ExceptionCode, e.rec.ExceptionFlags, e.rec.NumberParameters, e.rec.ExceptionInformation, ctx);
        terminate_now();
    }
    ULONG_PTR mod_base = type ? tt::with_module_by_addr(type, [](tt_module *m) -> ULONG_PTR {
        return m ? (ULONG_PTR)m->base : 0;
    }) : 0;
    ULONG_PTR args[4] = { MAGIC_VC6, (ULONG_PTR)object, (ULONG_PTR)type, mod_base };
    tt_raise_exception_impl(CXX_EXCEPTION, 1 /* EXCEPTION_NONCONTINUABLE */, 4, args, ctx);
    terminate_now();
}
static CDECL EXCEPTION_DISPOSITION tt___CxxFrameHandler3(EXCEPTION_RECORD *rec, ULONG64 frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc) { tt_eh_entered(__builtin_return_address(0), (uintptr_t)__builtin_dwarf_cfa()); return frame_handler3(rec, frame, ctx, dc); }
static CDECL EXCEPTION_DISPOSITION tt___CxxFrameHandler4(EXCEPTION_RECORD *rec, ULONG64 frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc) { tt_eh_entered(__builtin_return_address(0), (uintptr_t)__builtin_dwarf_cfa()); return frame_handler4(rec, frame, ctx, dc); }
/* __C_specific_handler (seh.cpp): an __except frame above a translator that is running terminates
 * as an FH frame does (vcruntime's guards catch it first; bug: the __except caught it) */
extern "C" WINAPI __attribute__((no_stack_protector)) void tt_cxx_check_marks(const EXCEPTION_RECORD *rec, ULONG64 frame) { check_translator_mark(rec, frame); }

/* the current exception, for exception_ptr (Microsoft's msvcp140) and the CRT */
static CDECL void **tt___current_exception(void) { set_current(); return (void **)&eh_tls.cur_rec; }
static CDECL void **tt___current_exception_context(void) { set_current(); return (void **)&eh_tls.cur_ctx; }
static CDECL int *tt___processing_throw(void) { return &eh_tls.processing_throw; }
static CDECL BOOL tt___uncaught_exception(void) { return eh_tls.processing_throw > 0; }
static CDECL int tt___uncaught_exceptions(void) { return eh_tls.processing_throw; }
/* a filter that tells whether ptrs is a C++ exception "type" catches (__CxxExceptionFilter) */
static CDECL int tt___CxxExceptionFilter(EXCEPTION_POINTERS *ptrs, const type_info_ *ti, int flags, void **copy)
{
    if (!ptrs || !ptrs->ExceptionRecord) return 0;
    EXCEPTION_RECORD *rec = ptrs->ExceptionRecord;
    if (rec->ExceptionCode == CXX_EXCEPTION && !rec->ExceptionInformation[1] && !rec->ExceptionInformation[2] && cdepth) rec = &cstack[cdepth - 1].rec;
    if (!is_cxx(rec)) return 0;
    if (!ti) return 1;
    const cxx_exception_type *t = (const cxx_exception_type *)rec->ExceptionInformation[2];
    ULONG64 base = rec->NumberParameters >= 4 ? rec->ExceptionInformation[3] : 0;
    const cxx_type_info *ty = find_caught_type(t, base, ti, (UINT)flags);
    if (!ty) return 0;
    if (copy) copy_exception((void *)rec->ExceptionInformation[1], copy, (UINT)flags, ty, base, false);
    return 1;
}
static CDECL BOOL tt___CxxDetectRethrow(EXCEPTION_POINTERS *ptrs)
{
    if (!ptrs || !ptrs->ExceptionRecord) return FALSE;
    EXCEPTION_RECORD *rec = ptrs->ExceptionRecord;
    if (rec->ExceptionCode == CXX_EXCEPTION && rec->NumberParameters >= 3 && rec->ExceptionInformation[0] == MAGIC_VC6 && !rec->ExceptionInformation[2]) {
        if (cdepth) { cstack[cdepth - 1].rethrown = true; ptrs->ExceptionRecord = &cstack[cdepth - 1].rec; }
        return TRUE;
    }
    return cdepth && cstack[cdepth - 1].rec.ExceptionInformation[1] == rec->ExceptionInformation[1] && is_cxx(rec);
}
static CDECL unsigned int tt___CxxQueryExceptionSize(void) { return sizeof(void *) * 8 + 8; }   /* cxx_exception_frame: an opaque buffer */
/* an __except catches a thrown C++ object (seh.cpp); one an active catch block holds dies with that catch */
extern "C" void tt_cxx_destroy_thrown(const EXCEPTION_RECORD *rec)
{
    uint32_t w;   /* the throw information is read here only: what cannot be read (RaiseException with a made-up record) is no reason to fault */
    if (is_cxx(rec) && !object_shared(-1, rec->ExceptionInformation[1]) && tt_peek_u32((void *)rec->ExceptionInformation[2], &w) && tt_peek_u32((char *)rec->ExceptionInformation[2] + 4, &w)) destroy_object(rec);
}
static CDECL void tt___DestructExceptionObject(EXCEPTION_RECORD *rec) { if (rec) destroy_object(rec); }
static CDECL void *tt___AdjustPointer(void *obj, const this_ptr_offsets *off) { return off ? this_pointer(off, obj) : obj; }
static CDECL BOOL tt__IsExceptionObjectToBeDestroyed(const void *obj)
{
    for (int i = 0; i < cdepth; i++) if ((const void *)cstack[i].rec.ExceptionInformation[1] == obj && !cstack[i].rethrown) return FALSE;
    return TRUE;
}
/* the active catch frame list programs maintain through these: kept as a no-op chain */
struct frame_info_ { void *object; frame_info_ *next; };
static __thread frame_info_ *frame_chain;
struct cxx_eh_fiber_state {
    bool used;   /* false: no catch block, unwind or translator of the fiber's in progress or set; cstack may be there, empty */
    catch_entry *cstack;
    int cdepth;
    CrtEhTls64 eh_tls;
    translator_mark *tmarks;
    int tdepth, tcap;
    frame_info_ *frame_chain;
};
static __attribute__((noinline)) cxx_eh_fiber_state *cxx_eh_swap_used(cxx_eh_fiber_state *slot, bool used)
{
    if (!slot) slot = (cxx_eh_fiber_state *)calloc(1, sizeof *slot);
    auto swap = [](cxx_eh_fiber_state *s) __attribute__((always_inline)) {
        if (cdepth || s->cdepth) {   /* (bug, FIR-2: with a translator set every fiber that caught once kept 6 MB of addresses of its own) */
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
        std::swap(s->frame_chain, frame_chain);
    };
    if (slot) { swap(slot); slot->used = used; }
    else { cxx_eh_fiber_state lost = {}; swap(&lost); free(lost.tmarks); }   /* no memory */
    return slot;
}
extern "C" void *tt_cxx_eh_fiber_swap(void *to)   /* as tt_seh_fiber_swap (seh.cpp) */
{
    auto *slot = (cxx_eh_fiber_state *)to;
    const bool used = cdepth || tdepth || frame_chain || eh_tls.processing_throw || eh_tls.se_translator || eh_tls.cur_rec || eh_tls.cur_ctx;
    if (__builtin_expect(used || (slot && slot->used), 0)) slot = cxx_eh_swap_used(slot, used);
    return slot;
}
extern "C" void tt_cxx_eh_fiber_free(void *raw)
{
    auto *s = (cxx_eh_fiber_state *)raw;
    if (!s) return;
    if (s->cstack) {
        tt_vm_unhide_range(s->cstack, MAX_CATCH * sizeof(catch_entry));
        munmap(s->cstack, MAX_CATCH * sizeof(catch_entry));
    }
    free(s->tmarks);
    free(s);
}
static CDECL frame_info_ *tt__CreateFrameInfo(frame_info_ *fi, void *obj) { fi->object = obj; fi->next = frame_chain; frame_chain = fi; return fi; }
static CDECL void tt__FindAndUnlinkFrame(frame_info_ *fi)
{
    for (frame_info_ **p = &frame_chain; *p; p = &(*p)->next) if (*p == fi) { *p = fi->next; return; }
    terminate_now();
}
static CDECL BOOL tt___CxxRegisterExceptionObject(EXCEPTION_POINTERS *ep, void *frame_info)
{
    if (!ep || !ep->ExceptionRecord || !frame_info || !catch_room()) return FALSE;
    catch_entry &e = cstack[cdepth++];
    memset(&e, 0, sizeof e);
    e.rec = *ep->ExceptionRecord;
    if (ep->ContextRecord) e.ctx = *ep->ContextRecord;
    e.at = ~0ull;
    *(void **)frame_info = (void *)(ULONG_PTR)cdepth;
    set_current();
    return TRUE;
}
static CDECL void tt___CxxUnregisterExceptionObject(void *frame_info, BOOL in_use)
{
    if (!frame_info || !cdepth) return;
    int idx = (int)(ULONG_PTR)*(void **)frame_info - 1;
    if (idx < 0 || idx >= cdepth) return;
    if (in_use) cstack[idx].rethrown = true;
    while (cdepth > idx) drop_entry(cdepth - 1);
    set_current();
}
static CDECL void *tt__set_se_translator(void *f) { void *o = eh_tls.se_translator; eh_tls.se_translator = f; return o; }
static CDECL BOOL tt__is_exception_typeof(const type_info_ *ti, EXCEPTION_POINTERS *ep)
{
    if (!ep || !ep->ExceptionRecord || !is_cxx(ep->ExceptionRecord)) return FALSE;
    const EXCEPTION_RECORD *r = ep->ExceptionRecord;
    return find_caught_type((const cxx_exception_type *)r->ExceptionInformation[2], r->NumberParameters >= 4 ? r->ExceptionInformation[3] : 0, ti, 0) != nullptr;
}
static CDECL EXCEPTION_DISPOSITION tt___C_specific_handler_noexcept(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    auto h = api<EXCEPTION_DISPOSITION (CDECL *)(EXCEPTION_RECORD *, void *, CONTEXT *, DISPATCHER_CONTEXT *)>("msvcrt", "__C_specific_handler");
    EXCEPTION_DISPOSITION r = h(rec, frame, ctx, dc);
    if (r == ExceptionContinueSearch && !(rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) && rec->ExceptionCode == CXX_EXCEPTION) terminate_now();
    return r;
}
/* vcruntime's filter around unwind funclets: a C++ exception escaping a destructor during unwinding
 * terminates; a managed one ends the throw in progress */
static CDECL int tt___FrameUnwindFilter(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep && ep->ExceptionRecord ? ep->ExceptionRecord->ExceptionCode : 0;
    if (code == CXX_EXCEPTION) { eh_tls.processing_throw = 0; terminate_now(); }
    if ((code == 0xE0434F4D || code == 0xE0434352) && eh_tls.processing_throw > 0) eh_tls.processing_throw--;
    return 0;   /* EXCEPTION_CONTINUE_SEARCH */
}
/* C++/CX's platform exception of the current exception; Titania throws no WinRT exceptions, so NULL, with
 * *bad_alloc telling whether the current exception is a std::bad_alloc */
static CDECL void *tt___GetPlatformExceptionInfo(int *bad_alloc)
{
    if (bad_alloc) *bad_alloc = 0;
    if (!cdepth || !bad_alloc) return nullptr;
    const EXCEPTION_RECORD *r = &cstack[cdepth - 1].rec;
    if (!is_cxx(r) || !r->ExceptionInformation[2]) return nullptr;
    const cxx_exception_type *t = (const cxx_exception_type *)r->ExceptionInformation[2];
    ULONG64 base = r->NumberParameters >= 4 ? r->ExceptionInformation[3] : 0;
    cxx_exception_type tv = {};
    size_t mod_sz = image_size(base);
    if (!peek_val(t, &tv) || !tv.type_info_table || !rva_ok(base, mod_sz, tv.type_info_table, sizeof(UINT))) return nullptr;
    const cxx_type_info_table *tbl = rva<cxx_type_info_table>(base, tv.type_info_table);
    UINT count = 0;
    if (!tt_peek_u32(&tbl->count, &count) || count > 4096 ||
        !rva_ok(base, mod_sz, (uint64_t)tv.type_info_table + offsetof(cxx_type_info_table, info), (uint64_t)count * sizeof(UINT)))
        return nullptr;
    for (UINT i = 0; i < count; i++) {
        UINT info_rva = 0;
        cxx_type_info ci = {};
        if (!tt_peek_u32(&tbl->info[i], &info_rva) || !rva_ok(base, mod_sz, info_rva, sizeof(ci)) ||
            !peek_val(rva<cxx_type_info>(base, info_rva), &ci))
            break;
        if (!rva_ok(base, mod_sz, ci.type_info, offsetof(type_info_, mangled) + 1)) continue;
        const type_info_ *ti = rva<type_info_>(base, ci.type_info);
        std::string mangled;
        if (tt_peek_guest_astr(ti->mangled, mangled) && mangled == ".?AVbad_alloc@std@@") *bad_alloc = 1;
    }
    return nullptr;
}
static CDECL void tt___NLG_Dispatch2(void) {}
static CDECL void tt___NLG_Return2(void) {}
static CDECL void tt__local_unwind(void *frame, void *target)
{
    CONTEXT scratch;
    call_unwind_ex(frame, target, nullptr, &scratch);
}

TT_EXPORTS("msvcrt", cxx_eh64,
    TT_X(_CxxThrowException), { "__CxxFrameHandler", (void *)tt___CxxFrameHandler3 }, { "__CxxFrameHandler2", (void *)tt___CxxFrameHandler3 },
    TT_X(__CxxFrameHandler3), TT_X(__CxxFrameHandler4), TT_X(__current_exception), TT_X(__current_exception_context), TT_X(__processing_throw),
    TT_X(__uncaught_exception), TT_X(__uncaught_exceptions), TT_X(__CxxExceptionFilter), TT_X(__CxxDetectRethrow), TT_X(__CxxQueryExceptionSize),
    TT_X(__DestructExceptionObject), TT_X(__AdjustPointer), TT_X(_IsExceptionObjectToBeDestroyed), TT_X(_CreateFrameInfo), TT_X(_FindAndUnlinkFrame),
    TT_X(__CxxRegisterExceptionObject), TT_X(__CxxUnregisterExceptionObject), TT_X(_set_se_translator), { "?_set_se_translator@@YAP6AXIPEAU_EXCEPTION_POINTERS@@@ZP6AXI0@Z@Z", (void *)tt__set_se_translator }, TT_X(_is_exception_typeof),
    TT_X(__C_specific_handler_noexcept), TT_X(__FrameUnwindFilter), TT_X(__GetPlatformExceptionInfo), TT_X(__NLG_Dispatch2), TT_X(__NLG_Return2), { "_NLG_Dispatch2", (void *)tt___NLG_Dispatch2 },
    { "_NLG_Return2", (void *)tt___NLG_Return2 }, TT_X(_local_unwind))
TT_EXPORTS("kernel32", cxx_eh64_k32, TT_X(_local_unwind))
#endif
