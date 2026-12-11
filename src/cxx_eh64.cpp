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
#include <sys/mman.h>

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

/* funclets: rdx = establisher frame (as Windows calls them) */
extern "C" WINAPI void *tt_cxx_call_funclet(void *handler, ULONG64 frame, UINT flags);
__asm__(".globl tt_cxx_call_funclet\n"
        "tt_cxx_call_funclet:\n\t"
        "subq $0x28, %rsp\n\t"
        "movq %rcx, 0x0(%rsp)\n\t"
        "movl %r8d, 0x8(%rsp)\n\t"
        "movq %rdx, 0x10(%rsp)\n\t"
        "callq *%rcx\n\t"
        "addq $0x28, %rsp\n\t"
        "ret\n");

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
void __attribute__((noreturn)) terminate_now()
{
    auto t = api<void (CDECL *)(void)>("msvcrt", "terminate");
    if (t) t();
    abort();
}

/* ---- the per-thread active catch blocks ---- */
struct catch_entry {
    EXCEPTION_RECORD rec;      /* the exception being handled (a copy: the original lives on the dispatcher stack) */
    CONTEXT ctx;
    ULONG64 orig_frame;
    int start_level, end_level, catch_level;
    bool rethrown, fh4;
};
constexpr int MAX_CATCH = 24;
/* the entries live in a block mapped at a thread's first catch, not in static TLS (34 KiB of it, carved
 * out of every thread stack: build/titania's TLS limit). mmap takes no lock, so the catch path may map it
 * wherever an exception is dispatched; the key's destructor unmaps it at thread exit. cstack is valid
 * whenever cdepth > 0. */
__thread catch_entry *cstack;
__thread int cdepth;
pthread_key_t cstack_key;
__attribute__((constructor)) void cstack_key_init()
{
    pthread_key_create(&cstack_key, [](void *p) { munmap(p, MAX_CATCH * sizeof(catch_entry)); cstack = nullptr; });
}
/* room for one more entry; false: none (the stack is full, or the block cannot be mapped) */
bool catch_room()
{
    if (cdepth >= MAX_CATCH) return false;
    if (__builtin_expect(cstack != nullptr, 1)) return true;
    void *p = mmap(nullptr, MAX_CATCH * sizeof(catch_entry), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return false;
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
struct translator_mark { ULONG64 lo, hi; };
__thread translator_mark tmark;
bool is_managed(DWORD code) { return code == 0xE0434F4D || code == 0xE0434352; }
void call_se_translator(EXCEPTION_RECORD *rec, CONTEXT *ctx, ULONG64 frame)
{
    void *t = eh_tls.se_translator;
    if (!t || rec->ExceptionCode == CXX_EXCEPTION || rec->ExceptionCode == 0x80000003 /* STATUS_BREAKPOINT */ ||
        rec->ExceptionCode == STATUS_UNWIND_CONSOLIDATE || rec->ExceptionCode == STATUS_LONGJUMP || is_managed(rec->ExceptionCode))
        return;
    EXCEPTION_POINTERS ep = { rec, ctx };
    translator_mark prev = tmark;
    tmark = { (ULONG64)__builtin_frame_address(0), frame };
    ((void (WINAPI *)(unsigned, EXCEPTION_POINTERS *))t)(rec->ExceptionCode, &ep);
    tmark = prev;
}
/* a structured exception raised inside the translator, reaching a marked frame (the translator's own
 * frames are below the mark) */
void check_translator_mark(const EXCEPTION_RECORD *rec, ULONG64 frame)
{
    if (!tmark.hi || frame <= tmark.lo || frame > tmark.hi) return;
    if (rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) { if (frame == tmark.hi) tmark = {}; return; }   /* the frame is left */
    if (rec->ExceptionCode == CXX_EXCEPTION || rec->ExceptionCode == STATUS_UNWIND_CONSOLIDATE) return;
    tt_log("structured exception %#x raised in an exception translator: terminate\n", rec->ExceptionCode);
    tmark = {};
    terminate_now();
}

/* vcruntime calls unwind funclets inside __try/__except(__FrameUnwindFilter): a C++ exception leaving a
 * destructor that runs while an exception unwinds terminates (bug: it was caught by the next catch further
 * out). While a frame handler unwinds its frame, [handler's host frame, establisher frame] is marked; a
 * C++ exception searched for in a frame above the mark left the destructor (the destructor's own frames lie
 * below it and catch their exceptions as usual). An unwind reaching the marked frame (an SEH exception
 * left the destructor and is caught further out: a collided unwind) ends the mark and restores the one of
 * an unwind further out (a destructor's own unwind nests a mark; bug: the collision cleared them all).
 * __except frames (__C_specific_handler) check the marks too, as every frame of /EHs functions does. */
struct unwind_mark { ULONG64 lo, hi; };
__thread unwind_mark umarks[8];
__thread unsigned umark_n;
void check_unwind_mark(const EXCEPTION_RECORD *rec, ULONG64 frame)
{
    if (!umark_n || frame <= umarks[umark_n - 1].lo) return;
    if (rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) {
        while (umark_n && frame >= umarks[umark_n - 1].hi) umark_n--;
        return;
    }
    if (rec->ExceptionCode != CXX_EXCEPTION) return;
    tt_log("C++ exception thrown by a destructor during unwinding: terminate\n");
    umark_n = 0;
    terminate_now();
}
/* marks [lo, frame] while a frame handler unwinds; returns what to restore umark_n to (no mark past 8 nested) */
unsigned push_unwind_mark(ULONG64 lo, ULONG64 frame)
{
    unsigned n = umark_n;
    if (n < 8) { umarks[n] = { lo, frame }; umark_n = n + 1; }
    return n;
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
    ULONG64 base = r->NumberParameters >= 4 ? r->ExceptionInformation[3] : 0;
    void *obj = (void *)r->ExceptionInformation[1];
    if (t->destructor) ((void (WINAPI *)(void *))(base + t->destructor))(obj);
    else if ((t->flags & TYPE_FLAG_WINRT) && *(tt::IUnknown **)obj) (*(tt::IUnknown **)obj)->Release();   /* C++/CX: the object is an interface pointer */
}
bool object_shared(int skip, ULONG_PTR obj)
{
    for (int i = 0; i < cdepth; i++) if (i != skip && cstack[i].rec.ExceptionInformation[1] == obj) return true;
    return false;
}
void drop_entry(int i)
{
    catch_entry &e = cstack[i];
    if (!e.rethrown && !object_shared(i, e.rec.ExceptionInformation[1])) destroy_object(&e.rec);
    for (int k = i; k + 1 < cdepth; k++) cstack[k] = cstack[k + 1];
    cdepth--;
}
/* a catch block begins in orig_frame for the try block [start, end] with the object obj: entries of frames that
 * are gone are dead. obj itself now belongs to the new catch: a dead entry's copy of it is not destroyed, and
 * a live (outer) catch that rethrew it no longer counts as rethrowing, since the rethrow was caught again
 * (bug: "throw;" in a function called from a catch block, caught there, leaked the object; the usual
 * exception-to-error mapper `try { throw; } catch (E &) {...}`) */
void retire_dead(ULONG64 orig_frame, int start_level, ULONG_PTR obj)
{
    for (int i = cdepth - 1; i >= 0; i--) {
        catch_entry &e = cstack[i];
        bool nested_in_it = e.orig_frame == orig_frame && start_level > e.end_level && start_level <= e.catch_level;
        bool mine = obj && e.rec.ExceptionInformation[1] == obj;
        if (e.orig_frame < orig_frame || (e.orig_frame == orig_frame && !nested_in_it)) {
            if (mine) e.rethrown = true;
            drop_entry(i);
        } else if (mine) e.rethrown = false;
    }
}
catch_entry *active_for(ULONG64 frame)
{
    for (int i = cdepth - 1; i >= 0; i--) if (cstack[i].orig_frame == frame) return &cstack[i];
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
    const cxx_type_info_table *tbl = rva<cxx_type_info_table>(exc_base, exc->type_info_table);
    for (UINT i = 0; i < tbl->count; i++) {
        const cxx_type_info *t = rva<cxx_type_info>(exc_base, tbl->info[i]);
        if (!catch_ti) return t;                                            /* catch (...) */
        const type_info_ *ti = rva<type_info_>(exc_base, t->type_info);
        if (ti != catch_ti && strcmp(ti->mangled, catch_ti->mangled)) continue;
        if ((exc->flags & TYPE_FLAG_CONST) && !(catch_flags & TYPE_FLAG_CONST)) continue;     /* const object, non-const catch */
        if ((exc->flags & TYPE_FLAG_VOLATILE) && !(catch_flags & TYPE_FLAG_VOLATILE)) continue;
        return t;
    }
    return nullptr;
}
void copy_exception(void *obj, void **dest, UINT catch_flags, const cxx_type_info *t, ULONG64 exc_base)
{
    if (catch_flags & TYPE_FLAG_REFERENCE) { *dest = this_pointer(&t->offsets, obj); return; }
    if (t->flags & CLASS_IS_SIMPLE_TYPE) {
        memmove(dest, obj, t->size);
        if (t->size == sizeof(void *)) *dest = this_pointer(&t->offsets, *dest);   /* catching a pointer */
        return;
    }
    void *src = this_pointer(&t->offsets, obj);
    if (!t->copy_ctor) { memmove(dest, src, t->size); return; }
    if (t->flags & CLASS_HAS_VIRTUAL_BASE_CLASS) ((void (WINAPI *)(void *, void *, int))(exc_base + t->copy_ctor))(dest, src, 1);
    else ((void (WINAPI *)(void *, void *))(exc_base + t->copy_ctor))(dest, src);
}

typedef void (WINAPI *unwind_ex_t)(void *, void *, EXCEPTION_RECORD *, void *, CONTEXT *, void *);
typedef RUNTIME_FUNCTION *(WINAPI *lookup_t)(DWORD64, DWORD64 *, void *);
unwind_ex_t unwind_ex() { static unwind_ex_t f; if (!f) f = api<unwind_ex_t>("kernel32", "RtlUnwindEx"); return f; }
lookup_t lookup_fn() { static lookup_t f; if (!f) f = api<lookup_t>("kernel32", "RtlLookupFunctionEntry"); return f; }

/* the catch block callback of a consolidated unwind: runs the funclet, finishes the exception */
enum { CB_FH3 = 0x46483343, CB_FH4 = 0x46483443 };   /* parameter [10]: which handler built the record */
void *WINAPI call_catch_block(EXCEPTION_RECORD *rec)
{
    ULONG64 frame = rec->ExceptionInformation[1];
    const EXCEPTION_RECORD *orig = (const EXCEPTION_RECORD *)rec->ExceptionInformation[6];
    const CONTEXT *ctx = (const CONTEXT *)rec->ExceptionInformation[7];
    bool fh4 = rec->ExceptionInformation[10] == CB_FH4;
    int start = (int)rec->ExceptionInformation[3];
    int catch_level = fh4 ? (int)rec->ExceptionInformation[2] : (int)(rec->ExceptionInformation[9] >> 32);
    int end = fh4 ? (int)rec->ExceptionInformation[9] : (int)(int32_t)(rec->ExceptionInformation[9] & 0xFFFFFFFF);
    retire_dead(frame, start, is_cxx(orig) ? orig->ExceptionInformation[1] : 0);
    if (tmark.hi && frame >= tmark.hi) tmark = {};                         /* caught at or above the translator's frame: it was left */
    if (!catch_room()) terminate_now();
    catch_entry &e = cstack[cdepth++];
    e.rec = *orig;
    if (ctx) e.ctx = *ctx; else memset(&e.ctx, 0, sizeof e.ctx);
    e.orig_frame = frame; e.start_level = start; e.end_level = end; e.catch_level = catch_level;
    e.rethrown = false; e.fh4 = fh4;
    int mine = cdepth - 1;
    set_current();
    eh_tls.processing_throw--;
    void *ret = tt_cxx_call_funclet((void *)rec->ExceptionInformation[5], frame, 0x100);
    /* the catch completed: entries above ours (inner catches left by exceptions) and ours are done */
    while (cdepth > mine) drop_entry(cdepth - 1);
    set_current();
    if (fh4) {
        ULONG_PTR r0 = rec->ExceptionInformation[8], r1 = rec->ExceptionInformation[4];
        if (r1) return (void *)((ULONG_PTR)ret ? r1 : r0);                  /* two continuation addresses, chosen by the funclet */
        return r0 ? (void *)r0 : ret;
    }
    const cxx_function_descr *descr = (const cxx_function_descr *)rec->ExceptionInformation[2];
    int *unwind_help = (int *)(frame + descr->unwind_help);
    unwind_help[0] = -2;
    unwind_help[1] = -1;
    return ret;
}
bool is_consolidate(const EXCEPTION_RECORD *rec, int kind)
{
    return rec->ExceptionCode == STATUS_UNWIND_CONSOLIDATE && rec->NumberParameters == 11 &&
           rec->ExceptionInformation[0] == (ULONG_PTR)call_catch_block && rec->ExceptionInformation[10] == (ULONG_PTR)kind;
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
int ip_to_state3(const cxx_function_descr *d, ULONG64 ip, ULONG64 base)
{
    const ipmap_info *m = rva<ipmap_info>(base, d->ipmap);
    UINT i = 0;
    for (; i < d->ipmap_count; i++) if (base + m[i].ip > ip) break;
    return i ? m[i - 1].state : -1;
}
void local_unwind3(ULONG64 frame, DISPATCHER_CONTEXT *dc, const cxx_function_descr *d, int last)
{
    const unwind_info *tab = rva<unwind_info>(dc->ImageBase, d->unwind_table);
    int *help = (int *)(frame + d->unwind_help);
    int level = help[0];
    if (level == -2) level = ip_to_state3(d, dc->ControlPc, dc->ImageBase);
    while (level > last) {
        if (level < 0 || level >= (int)d->unwind_count) terminate_now();
        int prev = tab[level].prev;
        help[0] = prev;   /* before the destructor, as vcruntime: a collided unwind (it raised) goes on after it */
        if (tab[level].handler) tt_cxx_call_funclet(rva<void>(dc->ImageBase, tab[level].handler), frame, 0x100);
        level = prev;
    }
    help[0] = level;
}
void find_catch3(EXCEPTION_RECORD *rec, CONTEXT *ctx, ULONG64 frame, DISPATCHER_CONTEXT *dc, const cxx_function_descr *d,
                 const cxx_exception_type *info, ULONG64 orig_frame)
{
    ULONG64 exc_base = rec->NumberParameters >= 4 ? rec->ExceptionInformation[3] : 0, base = dc->ImageBase;
    void *object = (void *)rec->ExceptionInformation[1];
    int level = ip_to_state3(d, dc->ControlPc, base);
    const tryblock_info *tb = rva<tryblock_info>(base, d->tryblock), *in_catch = nullptr;
    for (UINT i = d->tryblock_count; i > 0; i--)
        if (level > tb[i - 1].end_level && level <= tb[i - 1].catch_level) { in_catch = &tb[i - 1]; break; }
    int *help = (int *)(orig_frame + d->unwind_help);
    if (level > help[1]) help[0] = help[1] = level; else level = help[1];
    eh_tls.processing_throw++;
    for (UINT i = 0; i < d->tryblock_count; i++) {
        const tryblock_info &t = tb[i];
        if (level < t.start_level || level > t.end_level) continue;
        if (in_catch && (t.start_level <= in_catch->end_level || t.end_level > in_catch->catch_level)) continue;
        const catchblock_info *cb = rva<catchblock_info>(base, t.catchblock);
        for (UINT j = 0; j < t.catchblock_count; j++) {
            if (info) {
                const type_info_ *cti = cb[j].type_info ? rva<type_info_>(base, cb[j].type_info) : nullptr;
                const cxx_type_info *ty = find_caught_type(info, exc_base, cti, cb[j].flags);
                if (!ty) continue;
                if (cti && cti->mangled[0] && cb[j].offset) copy_exception(object, (void **)(orig_frame + cb[j].offset), cb[j].flags, ty, exc_base);
            } else if (cb[j].type_info) continue;                          /* not a C++ exception: catch (...) only */
            EXCEPTION_RECORD cr = {};
            cr.ExceptionCode = STATUS_UNWIND_CONSOLIDATE;
            cr.ExceptionFlags = 1 /* EXCEPTION_NONCONTINUABLE */;
            cr.NumberParameters = 11;
            cr.ExceptionInformation[0] = (ULONG_PTR)call_catch_block;
            cr.ExceptionInformation[1] = orig_frame;
            cr.ExceptionInformation[2] = (ULONG_PTR)d;
            cr.ExceptionInformation[3] = (ULONG_PTR)(LONG_PTR)t.start_level;
            cr.ExceptionInformation[5] = (ULONG_PTR)rva<void>(base, cb[j].handler);
            cr.ExceptionInformation[6] = (ULONG_PTR)rec;                    /* programs expect the record here */
            cr.ExceptionInformation[7] = (ULONG_PTR)ctx;
            cr.ExceptionInformation[9] = (ULONG_PTR)(uint32_t)t.end_level | (ULONG_PTR)(uint32_t)t.catch_level << 32;
            cr.ExceptionInformation[10] = CB_FH3;
            CONTEXT scratch;
            unwind_ex()((void *)frame, (void *)dc->ControlPc, &cr, nullptr, &scratch, nullptr);
        }
    }
    eh_tls.processing_throw--;
}
EXCEPTION_DISPOSITION frame_handler3(EXCEPTION_RECORD *rec, ULONG64 frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    const cxx_function_descr *d = rva<cxx_function_descr>(dc->ImageBase, *(const UINT *)dc->HandlerData);
    if (d->magic < MAGIC_VC6 || d->magic > MAGIC_VC8) return ExceptionContinueSearch;
    check_translator_mark(rec, frame);                                      /* also for /EHs: the mark ends here */
    check_unwind_mark(rec, frame);
    if (d->magic >= MAGIC_VC8 && (d->flags & FUNC_DESCR_SYNCHRONOUS) && rec->ExceptionCode != CXX_EXCEPTION &&
        !is_consolidate(rec, CB_FH3) && rec->ExceptionCode != STATUS_LONGJUMP)
        return ExceptionContinueSearch;                                     /* /EHs: C++ exceptions only */
    int level = ip_to_state3(d, dc->ControlPc, dc->ImageBase), unwind_level = -1;
    ULONG64 orig_frame = frame;
    /* inside a catch funclet: the parent function's frame is saved at catchblock.frame */
    const tryblock_info *tb = rva<tryblock_info>(dc->ImageBase, d->tryblock);
    void *funclet = nullptr;
    for (UINT i = d->tryblock_count; i > 0; i--) {
        const tryblock_info &t = tb[i - 1];
        if (!(level > t.end_level && level <= t.catch_level)) continue;
        if (!funclet) {
            DWORD64 b = 0;
            RUNTIME_FUNCTION *f = lookup_fn()(dc->ControlPc, &b, nullptr);
            funclet = f ? (void *)(b + f->BeginAddress) : nullptr;
        }
        const catchblock_info *cb = rva<catchblock_info>(dc->ImageBase, t.catchblock);
        for (UINT j = 0; j < t.catchblock_count; j++)
            if (rva<void>(dc->ImageBase, cb[j].handler) == funclet) { unwind_level = t.end_level; orig_frame = *(ULONG64 *)(frame + cb[j].frame); }
    }
    if (rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) {
        /* destructors run by an unwind see __uncaught_exception TRUE, also for __except and longjmp unwinds
         * (bug: only a C++ catch counted); find_catch3 counts the throw of its own consolidated unwind */
        bool count = !is_consolidate(rec, CB_FH3);
        if (count) eh_tls.processing_throw++;
        unsigned prev = push_unwind_mark((ULONG64)__builtin_frame_address(0), frame);
        if (rec->ExceptionFlags & EXCEPTION_TARGET_UNWIND)
            local_unwind3(orig_frame, dc, d, is_consolidate(rec, CB_FH3) ? (int)rec->ExceptionInformation[3] : level);
        else local_unwind3(orig_frame, dc, d, unwind_level);
        umark_n = prev;
        if (count) eh_tls.processing_throw--;
        return ExceptionContinueSearch;
    }
    if (!d->tryblock_count) {
        if (orig_frame == frame && rec->ExceptionCode == CXX_EXCEPTION && d->magic >= MAGIC_VC8 && (d->flags & FUNC_DESCR_NOEXCEPT)) terminate_now();
        return ExceptionContinueSearch;
    }
    resolve_rethrow(rec);
    call_se_translator(rec, ctx, frame);
    const cxx_exception_type *info = is_cxx(rec) ? (const cxx_exception_type *)rec->ExceptionInformation[2] : nullptr;
    find_catch3(rec, ctx, frame, dc, d, info, orig_frame);
    return ExceptionContinueSearch;
}

/* ================================================================== FH4 */
struct descr4 { BYTE header; UINT unwind_count, unwind_map, tryblock_count, tryblock_map, ip_count, ip_map, frame; };
enum { F4_IS_CATCH = 1, F4_IS_SEPARATED = 2, F4_BBT = 4, F4_UNWIND_MAP = 8, F4_TRYBLOCK_MAP = 0x10, F4_EHS = 0x20, F4_NO_EXCEPT = 0x40 };
UINT decode_uint(const BYTE **b)
{
    const BYTE *p = *b;
    UINT r;
    if (!(p[0] & 1)) { r = p[0] >> 1; p += 1; }
    else if ((p[0] & 3) == 1) { r = (p[0] >> 2) + ((UINT)p[1] << 6); p += 2; }
    else if ((p[0] & 7) == 3) { r = (p[0] >> 3) + ((UINT)p[1] << 5) + ((UINT)p[2] << 13); p += 3; }
    else if ((p[0] & 15) == 7) { r = (p[0] >> 4) + ((UINT)p[1] << 4) + ((UINT)p[2] << 12) + ((UINT)p[3] << 20); p += 4; }
    else { memcpy(&r, p + 1, 4); p += 5; }                                  /* 0xF: a full 32-bit value follows */
    *b = p;
    return r;
}
UINT read_u32(const BYTE **b) { UINT r; memcpy(&r, *b, 4); *b += 4; return r; }
struct unwind4 { UINT type; const BYTE *prev; UINT handler, object; };
void read_unwind4(const BYTE **b, unwind4 *u)
{
    const BYTE *start = *b;
    u->type = decode_uint(b);
    u->prev = start - (u->type >> 2);
    u->type &= 3;
    u->handler = u->object = 0;
    if (u->type == 1 || u->type == 2) { u->handler = read_u32(b); u->object = decode_uint(b); }
    else if (u->type == 3) u->handler = read_u32(b);
}
struct try4 { int start_level, end_level, catch_level; UINT catchblock_count; UINT catchblock; };
void read_try4(const BYTE **b, try4 *t, ULONG64 base)
{
    t->start_level = (int)decode_uint(b); t->end_level = (int)decode_uint(b); t->catch_level = (int)decode_uint(b);
    t->catchblock = read_u32(b);
    t->catchblock_count = 0;
    if (t->catchblock) {
        const BYTE *c = rva<BYTE>(base, t->catchblock), *ce = c;
        t->catchblock_count = decode_uint(&ce);
        t->catchblock += (UINT)(ce - c);
    }
}
struct catch4 { BYTE header; UINT flags, type_info; int offset; UINT handler, ret_addr[2]; };
bool read_catch4(const BYTE **b, catch4 *c, DWORD func_rva)
{
    memset(c, 0, sizeof *c);
    c->header = *(*b)++;
    if (c->header & ~0x3Fu) return false;
    BYTE ra = c->header & 0x30;
    if (ra == 0x30) return false;
    if (c->header & 1) c->flags = decode_uint(b);
    if (c->header & 2) c->type_info = read_u32(b);
    if (c->header & 4) c->offset = (int)decode_uint(b);
    c->handler = read_u32(b);
    if (c->header & 8) {                                                    /* separated: RVAs */
        if (ra == 0x10 || ra == 0x20) c->ret_addr[0] = read_u32(b);
        if (ra == 0x20) c->ret_addr[1] = read_u32(b);
    } else {
        if (ra == 0x10 || ra == 0x20) c->ret_addr[0] = decode_uint(b) + func_rva;
        if (ra == 0x20) c->ret_addr[1] = decode_uint(b) + func_rva;
    }
    return true;
}
int ip_to_state4(const descr4 *d, DISPATCHER_CONTEXT *dc, ULONG64 ip)
{
    const BYTE *m = rva<BYTE>(dc->ImageBase, d->ip_map);
    ULONG64 at = dc->ImageBase + dc->FunctionEntry->BeginAddress;
    int r = -1;
    for (UINT i = 0; i < d->ip_count; i++) {
        at += decode_uint(&m);
        int st = (int)decode_uint(&m) - 1;
        if (ip < at) break;
        r = st;
    }
    return r;
}
/* FH4 has no state slot in the frame: the progress of an unwind is kept in dc->ScopeIndex (position in the unwind
 * map + 2), which a collided unwind (a destructor raised) hands back, so it goes on after that destructor */
void local_unwind4(ULONG64 frame, DISPATCHER_CONTEXT *dc, const descr4 *d, int level, int last, bool collided)
{
    const BYTE *map = rva<BYTE>(dc->ImageBase, d->unwind_map), *data = map, *stop = map - 1;
    bool resume = collided && dc->ScopeIndex;
    if (!resume) {
        if (level == -2) level = ip_to_state4(d, dc, dc->ControlPc);
        if (level < -1 || level >= (int)d->unwind_count) terminate_now();
        if (level <= last) return;
    } else level = last + 1;
    unwind4 u;
    for (int i = 0; i < level; i++) { const BYTE *at = data; read_unwind4(&data, &u); if (i == last) stop = at; }
    if (resume) data = map + dc->ScopeIndex - 2;
    while (data > stop) {
        read_unwind4(&data, &u);
        data = u.prev;
        if (!u.handler) continue;
        dc->ScopeIndex = data < map ? 1 : (DWORD)(data - map + 2);     /* MSVC's state -1 is map-1 or map-2 (bug: 0, no resume) */
        void *obj = (void *)(frame + u.object);
        if (u.type == 2) obj = *(void **)obj;
        ((void (WINAPI *)(void *, ULONG64))(dc->ImageBase + u.handler))(obj, frame);
    }
}
void find_catch4(EXCEPTION_RECORD *rec, CONTEXT *ctx, ULONG64 frame, DISPATCHER_CONTEXT *dc, const descr4 *d,
                 const cxx_exception_type *info, ULONG64 orig_frame, int level)
{
    ULONG64 exc_base = rec->NumberParameters >= 4 ? rec->ExceptionInformation[3] : 0, base = dc->ImageBase;
    if (level == -2) level = ip_to_state4(d, dc, dc->ControlPc);
    eh_tls.processing_throw++;
    const BYTE *tm = rva<BYTE>(base, d->tryblock_map);
    for (UINT i = 0; i < d->tryblock_count; i++) {
        try4 t;
        read_try4(&tm, &t, base);
        if (level < t.start_level || level > t.end_level) continue;
        const BYTE *cbp = rva<BYTE>(base, t.catchblock);
        for (UINT j = 0; j < t.catchblock_count; j++) {
            catch4 c;
            if (!read_catch4(&cbp, &c, dc->FunctionEntry->BeginAddress)) break;
            if (info) {
                const type_info_ *cti = c.type_info ? rva<type_info_>(base, c.type_info) : nullptr;
                const cxx_type_info *ty = find_caught_type(info, exc_base, cti, c.flags);
                if (!ty) continue;
                if (cti && cti->mangled[0] && c.offset) copy_exception((void *)rec->ExceptionInformation[1], (void **)(orig_frame + c.offset), c.flags, ty, exc_base);
            } else if (c.type_info) continue;
            EXCEPTION_RECORD cr = {};
            cr.ExceptionCode = STATUS_UNWIND_CONSOLIDATE;
            cr.ExceptionFlags = 1;
            cr.NumberParameters = 11;
            cr.ExceptionInformation[0] = (ULONG_PTR)call_catch_block;
            cr.ExceptionInformation[1] = orig_frame;
            cr.ExceptionInformation[2] = (ULONG_PTR)(LONG_PTR)t.catch_level;
            cr.ExceptionInformation[3] = (ULONG_PTR)(LONG_PTR)t.start_level;
            cr.ExceptionInformation[4] = c.ret_addr[1] ? (ULONG_PTR)rva<void>(base, c.ret_addr[1]) : 0;
            cr.ExceptionInformation[5] = (ULONG_PTR)rva<void>(base, c.handler);
            cr.ExceptionInformation[6] = (ULONG_PTR)rec;
            cr.ExceptionInformation[7] = (ULONG_PTR)ctx;
            cr.ExceptionInformation[8] = c.ret_addr[0] ? (ULONG_PTR)rva<void>(base, c.ret_addr[0]) : 0;
            cr.ExceptionInformation[9] = (ULONG_PTR)(LONG_PTR)t.end_level;
            cr.ExceptionInformation[10] = CB_FH4;
            CONTEXT scratch;
            unwind_ex()((void *)frame, (void *)dc->ControlPc, &cr, nullptr, &scratch, nullptr);
        }
    }
    eh_tls.processing_throw--;
}
bool parse_descr4(DISPATCHER_CONTEXT *dc, descr4 *d)
{
    memset(d, 0, sizeof *d);
    const BYTE *p = rva<BYTE>(dc->ImageBase, *(const UINT *)dc->HandlerData);
    d->header = *p++;
    if (d->header & 0x80) return false;
    if (d->header & F4_BBT) decode_uint(&p);
    if (d->header & F4_UNWIND_MAP) {
        d->unwind_map = read_u32(&p);
        const BYTE *c = rva<BYTE>(dc->ImageBase, d->unwind_map), *ce = c;
        d->unwind_count = decode_uint(&ce);
        d->unwind_map += (UINT)(ce - c);
    }
    if (d->header & F4_TRYBLOCK_MAP) {
        d->tryblock_map = read_u32(&p);
        const BYTE *c = rva<BYTE>(dc->ImageBase, d->tryblock_map), *ce = c;
        d->tryblock_count = decode_uint(&ce);
        d->tryblock_map += (UINT)(ce - c);
    }
    d->ip_map = read_u32(&p);
    if (d->header & F4_IS_SEPARATED) {                                      /* one ip map per funclet */
        const BYTE *m = rva<BYTE>(dc->ImageBase, d->ip_map);
        UINT n = decode_uint(&m), i = 0;
        for (; i < n; i++) {
            UINT func = read_u32(&m), map = read_u32(&m);
            if (func == dc->FunctionEntry->BeginAddress) { d->ip_map = map; break; }
        }
        if (i == n) return false;
    }
    const BYTE *c = rva<BYTE>(dc->ImageBase, d->ip_map), *ce = c;
    d->ip_count = decode_uint(&ce);
    d->ip_map += (UINT)(ce - c);
    if (d->header & F4_IS_CATCH) d->frame = decode_uint(&p);
    return true;
}
EXCEPTION_DISPOSITION frame_handler4(EXCEPTION_RECORD *rec, ULONG64 frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    descr4 d;
    if (!parse_descr4(dc, &d)) return ExceptionContinueSearch;
    check_translator_mark(rec, frame);
    check_unwind_mark(rec, frame);
    if ((d.header & F4_EHS) && rec->ExceptionCode != CXX_EXCEPTION && !is_consolidate(rec, CB_FH4) && rec->ExceptionCode != STATUS_LONGJUMP)
        return ExceptionContinueSearch;
    ULONG64 orig_frame = frame;
    int level = -2;
    if (d.header & F4_IS_CATCH) orig_frame = *(ULONG64 *)(frame + d.frame);
    else if (catch_entry *e = active_for(frame); e && e->fh4) {               /* leaving one of this frame's catch blocks */
        level = (rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) ? e->start_level : e->catch_level;
    }
    if (rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) {
        bool count = !is_consolidate(rec, CB_FH4);
        int last = -1;
        if ((rec->ExceptionFlags & EXCEPTION_TARGET_UNWIND) && is_consolidate(rec, CB_FH4)) last = (int)rec->ExceptionInformation[3];
        else if ((rec->ExceptionFlags & EXCEPTION_TARGET_UNWIND) && rec->ExceptionCode == STATUS_LONGJUMP) {
            DISPATCHER_CONTEXT t = *dc; t.ControlPc = dc->TargetIp;
            last = ip_to_state4(&d, &t, dc->TargetIp);
        }
        if (count) eh_tls.processing_throw++;
        unsigned prev = push_unwind_mark((ULONG64)__builtin_frame_address(0), frame);
        local_unwind4(orig_frame, dc, &d, level, last, rec->ExceptionFlags & EXCEPTION_COLLIDED_UNWIND);
        umark_n = prev;
        if (count) eh_tls.processing_throw--;
        return ExceptionContinueSearch;
    }
    if (!d.tryblock_map) {
        if (!(d.header & F4_IS_CATCH) && rec->ExceptionCode == CXX_EXCEPTION && (d.header & F4_NO_EXCEPT)) terminate_now();
        return ExceptionContinueSearch;
    }
    resolve_rethrow(rec);
    call_se_translator(rec, ctx, frame);
    const cxx_exception_type *info = is_cxx(rec) ? (const cxx_exception_type *)rec->ExceptionInformation[2] : nullptr;
    find_catch4(rec, ctx, frame, dc, &d, info, orig_frame, level);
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
static CDECL EXCEPTION_DISPOSITION tt___CxxFrameHandler3(EXCEPTION_RECORD *rec, ULONG64 frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc) { return frame_handler3(rec, frame, ctx, dc); }
static CDECL EXCEPTION_DISPOSITION tt___CxxFrameHandler4(EXCEPTION_RECORD *rec, ULONG64 frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc) { return frame_handler4(rec, frame, ctx, dc); }
/* __C_specific_handler (seh.cpp): an __except frame above a destructor or translator that is running terminates
 * as an FH frame does (vcruntime's guards catch it first; bug: the __except caught it) */
extern "C" void tt_cxx_check_marks(const EXCEPTION_RECORD *rec, ULONG64 frame) { check_translator_mark(rec, frame); check_unwind_mark(rec, frame); }

/* the current exception, for exception_ptr (Microsoft's msvcp140) and the CRT */
static CDECL void **tt___current_exception(void) { set_current(); return (void **)&eh_tls.cur_rec; }
static CDECL void **tt___current_exception_context(void) { set_current(); return (void **)&eh_tls.cur_ctx; }
static CDECL int *tt___processing_throw(void) { return &eh_tls.processing_throw; }
static CDECL BOOL tt___uncaught_exception(void) { return eh_tls.processing_throw > 0; }
static CDECL int tt___uncaught_exceptions(void) { return eh_tls.processing_throw; }
/* a filter that tells whether ptrs is a C++ exception "type" catches (__CxxExceptionFilter) */
static CDECL int tt___CxxExceptionFilter(EXCEPTION_POINTERS *ptrs, const type_info_ *ti, int flags, void **copy)
{
    if (!ptrs) return 0;
    EXCEPTION_RECORD *rec = ptrs->ExceptionRecord;
    if (rec->ExceptionCode == CXX_EXCEPTION && !rec->ExceptionInformation[1] && !rec->ExceptionInformation[2] && cdepth) rec = &cstack[cdepth - 1].rec;
    if (!is_cxx(rec)) return 0;
    if (!ti) return 1;
    const cxx_exception_type *t = (const cxx_exception_type *)rec->ExceptionInformation[2];
    ULONG64 base = rec->NumberParameters >= 4 ? rec->ExceptionInformation[3] : 0;
    const cxx_type_info *ty = find_caught_type(t, base, ti, (UINT)flags);
    if (!ty) return 0;
    if (copy) copy_exception((void *)rec->ExceptionInformation[1], copy, (UINT)flags, ty, base);
    return 1;
}
static CDECL BOOL tt___CxxDetectRethrow(EXCEPTION_POINTERS *ptrs)
{
    if (!ptrs) return FALSE;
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
    e.orig_frame = ~0ull;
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
    const cxx_type_info_table *tbl = rva<cxx_type_info_table>(base, t->type_info_table);
    for (UINT i = 0; i < tbl->count; i++)
        if (!strcmp(rva<type_info_>(base, rva<cxx_type_info>(base, tbl->info[i])->type_info)->mangled, ".?AVbad_alloc@std@@")) *bad_alloc = 1;
    return nullptr;
}
static CDECL void tt___NLG_Dispatch2(void) {}
static CDECL void tt___NLG_Return2(void) {}
static CDECL void tt__local_unwind(void *frame, void *target)
{
    CONTEXT scratch;
    unwind_ex()(frame, target, nullptr, nullptr, &scratch, nullptr);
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
