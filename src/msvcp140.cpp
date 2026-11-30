/*
 * Builtin msvcp140 (x86-64): the parts of Microsoft's C++ standard library DLL that programs import
 * besides locales and iostreams (src/msvcp_locale.cpp, src/msvcp_ios.cpp):
 *   - the exception throwers of the STL headers (_Xlength_error, _Xout_of_range, _Xbad_alloc, ...,
 *     _Throw_Cpp_error, _Throw_C_error, _Throw_future_error) with MSVC-compatible exception objects,
 *     vftables and RTTI, so programs catch them by type and call what() as usual;
 *   - std::exception_ptr (__ExceptionPtr*), uncaught_exception(s);
 *   - error categories, _Syserror_map, _Winerror_map, _Winerror_message;
 *   - the C threads layer under std::mutex/condition_variable/thread (_Mtx_*, _Cnd_*, _Thrd_*), with
 *     the layouts that VS 2022's constexpr std::mutex initialises inline, xtime and the performance
 *     counter, _Lockit and _Init_locks, call_once (_Execute_once), random_device;
 *   - Concurrency::details for <future>/PPL tasks (thread pool chores);
 *   - the floating-point constants and helpers of <ymath.h>/<complex> (_Inf, _Dtest, _Exp, ...) and
 *     the _Sto* conversions.
 * msvcp140 is a fallback builtin: a msvcp140.dll shipped with the program is loaded instead.
 */
#ifdef __x86_64__
#include "msvcp.h"
#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <sys/random.h>
#include <vector>

using namespace msvcp;

extern "C" const char __ehdr_start[];     /* Titania's ELF header: the base of every RVA below */
extern "C" WINAPI void tt_raise_exception_impl(DWORD code, DWORD flags, DWORD nargs, const ULONG_PTR *args, CONTEXT *ctx);

/* ------------------------------------------------------------------ kernel32 entry points */
namespace {
struct k32_fns {
    void (WINAPI *AcquireSRWLockExclusive)(void *);
    void (WINAPI *ReleaseSRWLockExclusive)(void *);
    BOOLEAN (WINAPI *TryAcquireSRWLockExclusive)(void *);
    BOOL (WINAPI *SleepConditionVariableSRW)(void *, void *, DWORD, ULONG);
    void (WINAPI *WakeConditionVariable)(void *);
    void (WINAPI *WakeAllConditionVariable)(void *);
    void (WINAPI *Sleep)(DWORD);
    BOOL (WINAPI *SwitchToThread)(void);
    void (WINAPI *EnterCriticalSection)(void *);
    void (WINAPI *LeaveCriticalSection)(void *);
    void (WINAPI *GetSystemTimePreciseAsFileTime)(uint64_t *);
    BOOL (WINAPI *QueryPerformanceCounter)(int64_t *);
    BOOL (WINAPI *QueryPerformanceFrequency)(int64_t *);
};
k32_fns k32;
int k32_ready;
__attribute__((noinline)) WINAPI void k32_init()
{
#define K(n) k32.n = api<decltype(k32.n)>("kernel32", #n)
    K(AcquireSRWLockExclusive); K(ReleaseSRWLockExclusive); K(TryAcquireSRWLockExclusive); K(SleepConditionVariableSRW);
    K(WakeConditionVariable); K(WakeAllConditionVariable); K(Sleep); K(SwitchToThread); K(EnterCriticalSection);
    K(LeaveCriticalSection); K(GetSystemTimePreciseAsFileTime); K(QueryPerformanceCounter); K(QueryPerformanceFrequency);
#undef K
    __atomic_store_n(&k32_ready, 1, __ATOMIC_RELEASE);
}
inline const k32_fns &kern() { if (__builtin_expect(!__atomic_load_n(&k32_ready, __ATOMIC_ACQUIRE), 0)) k32_init(); return k32; }
inline DWORD thread_id() { return (DWORD)*(ULONG_PTR *)(tt_teb() + TEB_ClientId + sizeof(ULONG_PTR)); }
void *crt_malloc(size_t n) { return tt_heap_alloc(n ? n : 1, false); }
void crt_free(void *p) { tt_heap_free(p); }
char *dup_string(const char *s)
{
    size_t n = strlen(s) + 1;
    char *d = (char *)crt_malloc(n);
    if (d) memcpy(d, s, n);
    return d;
}
} // namespace

/* ------------------------------------------------------------------ RTTI descriptors */
namespace msvcp {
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
} // namespace msvcp

/* ------------------------------------------------------------------ raising */
/* entered by jmp from an export with %rax = builder and the export's caller's registers intact */
__asm__(".macro MSVCP_SAVE_REGS\n\t"
        "movq %rbx, 0x90(%rax)\n\tmovq %rbp, 0xa0(%rax)\n\tmovq %rsi, 0xa8(%rax)\n\tmovq %rdi, 0xb0(%rax)\n\t"
        "movq %r12, 0xd8(%rax)\n\tmovq %r13, 0xe0(%rax)\n\tmovq %r14, 0xe8(%rax)\n\tmovq %r15, 0xf0(%rax)\n\t"
        "movq %rcx, 0x80(%rax)\n\tmovq %rdx, 0x88(%rax)\n\tmovq %r8, 0xb8(%rax)\n\tmovq %r9, 0xc0(%rax)\n\t"
        "movq $0, 0x78(%rax)\n\tmovq $0, 0xc8(%rax)\n\tmovq $0, 0xd0(%rax)\n\t"
        "fxsave 0x100(%rax)\n\tstmxcsr 0x34(%rax)\n\tmovl $0x10000f, 0x30(%rax)\n\t"
        "movw %cs, 0x38(%rax)\n\tmovw %ss, 0x42(%rax)\n\tpushfq\n\tpopq %r10\n\tmovl %r10d, 0x44(%rax)\n"
        ".endm\n"
        ".text\n\t.globl tt_msvcp_throw_entry\n\t.type tt_msvcp_throw_entry,@function\n"
        "tt_msvcp_throw_entry:\n\t"
        "subq $0x508, %rsp\n\t"
        "movq %rax, %r11\n\t"
        "leaq 0x30(%rsp), %rax\n\t"
        "MSVCP_SAVE_REGS\n\t"
        "leaq 0x510(%rsp), %r10\n\tmovq %r10, 0x98(%rax)\n\t"      /* the caller's rsp after the return */
        "movq 0x508(%rsp), %r10\n\tmovq %r10, 0xf8(%rax)\n\t"      /* rip: the return address */
        "movq %rax, %r8\n\tmovq %r11, %r9\n\t"
        "call tt_msvcp_throw_impl\n\tud2\n");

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
extern "C" WINAPI void __attribute__((noreturn)) tt_msvcp_throw_impl(ULONG_PTR a0, ULONG_PTR a1, CONTEXT *ctx, builder_t b)
{
    init();
    alignas(16) char obj[256];
    const cxx_exception_type *ti = b(obj, a0, a1);
    if (!ti) { tt_cxx_throw_impl(nullptr, nullptr, ctx); abort(); }   /* throw; */
    raise_cxx(obj, ti, image_base(), ctx);
}
extern "C" WINAPI builder_t tt_msvcp_take_pending(void) { return pending.b ? pending_builder : nullptr; }
namespace msvcp {
void throw_later(builder_t b, ULONG_PTR a0, ULONG_PTR a1) { if (!pending.b) pending = { b, a0, a1 }; }
bool throw_pending() { return pending.b != nullptr; }
}

/* ------------------------------------------------------------------ std::allocator's blocks */
namespace msvcp {
/* blocks of 4 KiB and more are 32-byte aligned with the real pointer stored before them, as
 * std::allocator<T>::deallocate in the program expects */
void *string_alloc(size_t bytes)
{
    if (bytes < 4096) return crt_malloc(bytes);
    char *raw = (char *)crt_malloc(bytes + 8 + 31);
    if (!raw) return nullptr;
    char *p = (char *)(((ULONG_PTR)raw + 8 + 31) & ~(ULONG_PTR)31);
    ((void **)p)[-1] = raw;
    return p;
}
void string_free(void *p, size_t bytes)
{
    if (!p) return;
    if (bytes >= 4096) p = ((void **)p)[-1];
    crt_free(p);
}
}

/* ------------------------------------------------------------------ exception classes */
namespace {
struct regex_error_obj : exception_obj { int err; };
struct bad_alloc_tag {};

WINAPI void exc_dtor(exception_obj *e)
{
    if (e->do_free) crt_free((void *)e->what);
    e->what = nullptr; e->do_free = false;
}
WINAPI void *exc_vdtor(exception_obj *e, unsigned flags)
{
    exc_dtor(e);
    if (flags & 1) crt_free(e);
    return e;
}
WINAPI const char *exc_what(const exception_obj *e) { return e->what ? e->what : "Unknown exception"; }
void copy_exc(exception_obj *dst, const exception_obj *src, size_t size)
{
    memcpy((void *)dst, (const void *)src, size);
    if (src->do_free && src->what) { dst->what = dup_string(src->what); dst->do_free = dst->what != nullptr; }
}
const char *future_message(int code)
{
    switch (code) {
    case 1: return "broken promise";
    case 2: return "future already retrieved";
    case 3: return "promise already satisfied";
    case 4: return "no state";
    }
    return nullptr;   /* Microsoft's _Future_error_map: future_error::what() is NULL for other codes */
}
WINAPI const char *future_what(const system_error_obj *e) { return future_message(e->code.value); }
} // namespace

/* a class: its vftable (deleting destructor, what), copy constructor and descriptors */
#define EXC_CLASS(id, mangled, basep, objtype, whatfn)                                                   \
    static const void *id##_vtable[3] = { nullptr, (const void *)exc_vdtor, (const void *)whatfn };   \
    static WINAPI void *id##_copy(objtype *d, const objtype *s)                                        \
    { copy_exc(d, s, sizeof(objtype)); d->vptr = &id##_vtable[1]; return d; }                          \
    namespace msvcp { rtti_class rtti_##id = { mangled, basep, sizeof(objtype), (void *)id##_copy, (void *)exc_dtor, id##_vtable }; } \
    MSVCP_RTTI(rtti_##id)

EXC_CLASS(exception, ".?AVexception@std@@", nullptr, exception_obj, exc_what)
EXC_CLASS(bad_alloc, ".?AVbad_alloc@std@@", &msvcp::rtti_exception, exception_obj, exc_what)
EXC_CLASS(bad_exception, ".?AVbad_exception@std@@", &msvcp::rtti_exception, exception_obj, exc_what)
EXC_CLASS(bad_function_call, ".?AVbad_function_call@std@@", &msvcp::rtti_exception, exception_obj, exc_what)
EXC_CLASS(bad_cast, ".?AVbad_cast@std@@", &msvcp::rtti_exception, exception_obj, exc_what)
EXC_CLASS(logic_error, ".?AVlogic_error@std@@", &msvcp::rtti_exception, exception_obj, exc_what)
EXC_CLASS(length_error, ".?AVlength_error@std@@", &msvcp::rtti_logic_error, exception_obj, exc_what)
EXC_CLASS(out_of_range, ".?AVout_of_range@std@@", &msvcp::rtti_logic_error, exception_obj, exc_what)
EXC_CLASS(invalid_argument, ".?AVinvalid_argument@std@@", &msvcp::rtti_logic_error, exception_obj, exc_what)
EXC_CLASS(future_error, ".?AVfuture_error@std@@", &msvcp::rtti_logic_error, system_error_obj, future_what)
EXC_CLASS(runtime_error, ".?AVruntime_error@std@@", &msvcp::rtti_exception, exception_obj, exc_what)
EXC_CLASS(overflow_error, ".?AVoverflow_error@std@@", &msvcp::rtti_runtime_error, exception_obj, exc_what)
EXC_CLASS(regex_error, ".?AVregex_error@std@@", &msvcp::rtti_runtime_error, regex_error_obj, exc_what)
EXC_CLASS(_System_error, ".?AV_System_error@std@@", &msvcp::rtti_runtime_error, system_error_obj, exc_what)
EXC_CLASS(system_error, ".?AVsystem_error@std@@", &msvcp::rtti__System_error, system_error_obj, exc_what)
EXC_CLASS(failure, ".?AVfailure@ios_base@std@@", &msvcp::rtti_system_error, system_error_obj, exc_what)

namespace msvcp {
void exception_init(exception_obj *e, const rtti_class &c, const char *msg, bool copy)
{
    e->vptr = vptr_of(c);
    e->what = msg; e->do_free = false;
    if (copy && msg) { e->what = dup_string(msg); e->do_free = e->what != nullptr; }
}
}

/* ------------------------------------------------------------------ error categories */
namespace {
struct category { const void *vptr; ULONG_PTR addr; };
enum : ULONG_PTR { FUTURE_ADDR = 1, GENERIC_ADDR = 3, IOSTREAM_ADDR = 5, SYSTEM_ADDR = 7 };

/* the messages of the Microsoft STL: errc's names, for the Microsoft CRT's errno values */
const struct { int err; const char *str; } syserror_map[] = {
    { 102, "address family not supported" }, { 100, "address in use" }, { 101, "address not available" }, { 113, "already connected" },
    { 7, "argument list too long" }, { 33, "argument out of domain" }, { 14, "bad address" }, { 9, "bad file descriptor" },
    { 104, "bad message" }, { 32, "broken pipe" }, { 106, "connection aborted" }, { 103, "connection already in progress" },
    { 107, "connection refused" }, { 108, "connection reset" }, { 18, "cross device link" }, { 109, "destination address required" },
    { 16, "device or resource busy" }, { 41, "directory not empty" }, { 8, "executable format error" }, { 17, "file exists" },
    { 27, "file too large" }, { 38, "filename too long" }, { 40, "function not supported" }, { 110, "host unreachable" },
    { 111, "identifier removed" }, { 42, "illegal byte sequence" }, { 25, "inappropriate io control operation" }, { 4, "interrupted" },
    { 22, "invalid argument" }, { 29, "invalid seek" }, { 5, "io error" }, { 21, "is a directory" }, { 115, "message size" },
    { 116, "network down" }, { 117, "network reset" }, { 118, "network unreachable" }, { 119, "no buffer space" },
    { 10, "no child process" }, { 121, "no link" }, { 39, "no lock available" }, { 120, "no message available" }, { 122, "no message" },
    { 123, "no protocol option" }, { 28, "no space on device" }, { 124, "no stream resources" }, { 6, "no such device or address" },
    { 19, "no such device" }, { 2, "no such file or directory" }, { 3, "no such process" }, { 20, "not a directory" },
    { 128, "not a socket" }, { 125, "not a stream" }, { 126, "not connected" }, { 12, "not enough memory" }, { 129, "not supported" },
    { 105, "operation canceled" }, { 112, "operation in progress" }, { 1, "operation not permitted" }, { 130, "operation not supported" },
    { 140, "operation would block" }, { 133, "owner dead" }, { 13, "permission denied" }, { 134, "protocol error" },
    { 135, "protocol not supported" }, { 30, "read only file system" }, { 36, "resource deadlock would occur" },
    { 11, "resource unavailable try again" }, { 34, "result out of range" }, { 127, "state not recoverable" }, { 137, "stream timeout" },
    { 139, "text file busy" }, { 138, "timed out" }, { 23, "too many files open in system" }, { 24, "too many files open" },
    { 31, "too many links" }, { 114, "too many symbolic link levels" }, { 132, "value too large" }, { 136, "wrong protocol type" },
};
/* Windows error -> errno value of the Microsoft CRT, sorted by Windows error */
const struct { int winerr, err; } winerror_map[] = {
    { 1, 40 }, { 2, 2 }, { 3, 2 }, { 4, 24 }, { 5, 13 }, { 6, 22 }, { 8, 12 }, { 12, 13 }, { 14, 12 }, { 15, 19 }, { 16, 13 },
    { 17, 18 }, { 19, 13 }, { 20, 19 }, { 21, 11 }, { 25, 5 }, { 29, 5 }, { 30, 5 }, { 32, 13 }, { 33, 39 }, { 39, 28 },
    { 50, 129 }, { 55, 19 }, { 80, 17 }, { 82, 13 }, { 87, 22 }, { 110, 5 }, { 111, 38 }, { 112, 28 }, { 123, 2 }, { 131, 22 },
    { 142, 16 }, { 145, 41 }, { 170, 16 }, { 183, 17 }, { 212, 39 }, { 267, 22 }, { 995, 105 }, { 998, 13 }, { 1009, 5 },
    { 1011, 5 }, { 1013, 5 }, { 1237, 11 }, { 2401, 16 }, { 2404, 16 }, { 4392, 22 },
    { 10004, 4 }, { 10009, 9 }, { 10013, 13 }, { 10014, 14 }, { 10022, 22 }, { 10024, 24 }, { 10035, 140 }, { 10036, 112 },
    { 10037, 103 }, { 10038, 128 }, { 10039, 109 }, { 10040, 115 }, { 10041, 136 }, { 10042, 123 }, { 10043, 135 },
    { 10045, 130 }, { 10047, 102 }, { 10048, 100 }, { 10049, 101 }, { 10050, 116 }, { 10051, 118 }, { 10052, 117 },
    { 10053, 106 }, { 10054, 108 }, { 10055, 119 }, { 10056, 113 }, { 10057, 126 }, { 10060, 138 }, { 10061, 107 },
    { 10063, 38 }, { 10065, 110 },
};
} // namespace

static WINAPI const char *tt_Syserror_map(int err)
{
    for (const auto &e : syserror_map) if (e.err == err) return e.str;
    return "unknown error";
}
static WINAPI int tt_Winerror_map(int err)
{
    int lo = 0, hi = (int)(sizeof winerror_map / sizeof winerror_map[0]) - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (winerror_map[mid].winerr == err) return winerror_map[mid].err;
        if (winerror_map[mid].winerr < err) lo = mid + 1; else hi = mid - 1;
    }
    return 0;
}
/* the system message's length without its trailing line break (which stays in the buffer: no NUL is
 * written at that length, as in Microsoft's msvcp140); 0 when there is none */
static WINAPI ULONG tt_Winerror_message(ULONG err, char *buf, ULONG size)
{
    auto fmt = api<DWORD (WINAPI *)(DWORD, const void *, DWORD, DWORD, char *, DWORD, void *)>("kernel32", "FormatMessageA");
    if (!buf || !size) return 0;
    DWORD n = fmt(0x1000 /* FROM_SYSTEM */ | 0x200 /* IGNORE_INSERTS */, nullptr, err, 0, buf, size, nullptr);
    while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) n--;
    return n;
}

namespace {
extern category cat_generic;

WINAPI void *cat_vdtor(category *c, unsigned) { return c; }
WINAPI const char *cat_name_generic(const category *) { return "generic"; }
WINAPI const char *cat_name_system(const category *) { return "system"; }
WINAPI const char *cat_name_iostream(const category *) { return "iostream"; }
WINAPI const char *cat_name_future(const category *) { return "future"; }
WINAPI basic_string<char> *cat_msg_generic(const category *, basic_string<char> *ret, int ev)
{
    const char *s = tt_Syserror_map(ev);
    string_init(ret, s, strlen(s));
    return ret;
}
WINAPI basic_string<char> *cat_msg_system(const category *, basic_string<char> *ret, int ev)
{
    char buf[512];
    ULONG n = tt_Winerror_message((ULONG)ev, buf, sizeof buf);
    if (!n) { strcpy(buf, "unknown error"); n = (ULONG)strlen(buf); }
    string_init(ret, buf, n);
    return ret;
}
WINAPI basic_string<char> *cat_msg_iostream(const category *c, basic_string<char> *ret, int ev)
{
    if (ev == 1 /* io_errc::stream */) { string_init(ret, "iostream stream error", 21); return ret; }
    return cat_msg_generic(c, ret, ev);
}
WINAPI basic_string<char> *cat_msg_future(const category *, basic_string<char> *ret, int ev)
{
    const char *s = future_message(ev);
    if (!s) return cat_msg_generic(nullptr, ret, ev);   /* _Future_error_map, else _Syserror_map */
    string_init(ret, s, strlen(s));
    return ret;
}
WINAPI error_code *cat_cond_default(const category *c, error_code *ret, int ev) { ret->value = ev; ret->category = c; return ret; }
WINAPI error_code *cat_cond_system(const category *c, error_code *ret, int ev)
{
    int posix = tt_Winerror_map(ev);
    if (posix) { ret->value = posix; ret->category = &cat_generic; }
    else { ret->value = ev; ret->category = c; }
    return ret;
}
/* MSVC lays out overloaded virtual functions in reverse order: equivalent(code, int) comes first */
WINAPI bool cat_equiv_cond(const category *c, int ev, const error_code *cond)
{
    error_code d;
    ((error_code *(WINAPI *)(const category *, error_code *, int))(((const void *const *)c->vptr)[3]))(c, &d, ev);
    return d.value == cond->value && ((const category *)d.category)->addr == ((const category *)cond->category)->addr;
}
WINAPI bool cat_equiv_code(const category *c, const error_code *code, int ev)
{
    return ((const category *)code->category)->addr == c->addr && code->value == ev;
}
const void *vt_generic[7] = { nullptr, (const void *)cat_vdtor, (const void *)cat_name_generic, (const void *)cat_msg_generic, (const void *)cat_cond_default, (const void *)cat_equiv_code, (const void *)cat_equiv_cond };
const void *vt_system[7] = { nullptr, (const void *)cat_vdtor, (const void *)cat_name_system, (const void *)cat_msg_system, (const void *)cat_cond_system, (const void *)cat_equiv_code, (const void *)cat_equiv_cond };
const void *vt_iostream[7] = { nullptr, (const void *)cat_vdtor, (const void *)cat_name_iostream, (const void *)cat_msg_iostream, (const void *)cat_cond_default, (const void *)cat_equiv_code, (const void *)cat_equiv_cond };
const void *vt_future[7] = { nullptr, (const void *)cat_vdtor, (const void *)cat_name_future, (const void *)cat_msg_future, (const void *)cat_cond_default, (const void *)cat_equiv_code, (const void *)cat_equiv_cond };
} // namespace
namespace msvcp {
rtti_class rtti_error_category = { ".?AVerror_category@std@@", nullptr, sizeof(category), nullptr, nullptr, nullptr };
rtti_class rtti_generic_category = { ".?AV_Generic_error_category@std@@", &rtti_error_category, sizeof(category), nullptr, nullptr, vt_generic };
rtti_class rtti_system_category = { ".?AV_System_error_category@std@@", &rtti_generic_category, sizeof(category), nullptr, nullptr, vt_system };
rtti_class rtti_iostream_category = { ".?AV_Iostream_error_category2@std@@", &rtti_generic_category, sizeof(category), nullptr, nullptr, vt_iostream };
rtti_class rtti_future_category = { ".?AV_Future_error_category2@std@@", &rtti_generic_category, sizeof(category), nullptr, nullptr, vt_future };
}
MSVCP_RTTI(rtti_error_category) MSVCP_RTTI(rtti_generic_category) MSVCP_RTTI(rtti_system_category)
MSVCP_RTTI(rtti_iostream_category) MSVCP_RTTI(rtti_future_category)
namespace {
category cat_generic = { &vt_generic[1], GENERIC_ADDR }, cat_system = { &vt_system[1], SYSTEM_ADDR };
category cat_iostream = { &vt_iostream[1], IOSTREAM_ADDR };
}
namespace msvcp {
const void *generic_category() { return &cat_generic; }
const void *system_category() { return &cat_system; }
const void *iostream_category() { return &cat_iostream; }
}

/* ------------------------------------------------------------------ throwing exports */
namespace {
/* system_error(code, msg): what() is "msg: message" (just the message without msg) */
void system_error_init(system_error_obj *e, const rtti_class &c, int value, const void *cat, const char *msg)
{
    basic_string<char> m;
    const category *k = (const category *)cat;
    ((basic_string<char> *(WINAPI *)(const category *, basic_string<char> *, int))(((const void *const *)k->vptr)[2]))(k, &m, value);
    size_t ml = msg ? strlen(msg) : 0, n = ml + (ml ? 2 : 0) + m.size;
    char *s = (char *)crt_malloc(n + 1);
    if (s) {
        if (ml) { memcpy(s, msg, ml); memcpy(s + ml, ": ", 2); }
        memcpy(s + (ml ? ml + 2 : 0), m.data(), m.size);
        s[n] = 0;
    }
    string_destroy(&m);
    e->vptr = vptr_of(c);
    e->what = s; e->do_free = s != nullptr;
    e->code.value = value; e->code.category = cat;
}
const char *const cpp_error_msgs[] = { "device or resource busy", "invalid argument", "no such process", "not enough memory",
    "operation not permitted", "resource deadlock would occur", "resource unavailable try again" };
const int cpp_error_codes[] = { 16 /* EBUSY */, 22 /* EINVAL */, 3 /* ESRCH */, 12 /* ENOMEM */, 1 /* EPERM */, 36 /* EDEADLK */, 11 /* EAGAIN */ };
const char *regex_message(int code)
{
    static const char *const msgs[] = {
        "regex_error(error_collate): The expression contained an invalid collating element name.",
        "regex_error(error_ctype): The expression contained an invalid character class name.",
        "regex_error(error_escape): The expression contained an invalid escaped character, or a trailing escape.",
        "regex_error(error_backref): The expression contained an invalid back reference.",
        "regex_error(error_brack): The expression contained mismatched [ and ].",
        "regex_error(error_paren): The expression contained mismatched ( and ).",
        "regex_error(error_brace): The expression contained mismatched { and }.",
        "regex_error(error_badbrace): The expression contained an invalid range in a { expression }.",
        "regex_error(error_range): The expression contained an invalid character range, such as [b-a] in most encodings.",
        "regex_error(error_space): There was insufficient memory to convert the expression into a finite state machine.",
        "regex_error(error_badrepeat): One of *?+{ was not preceded by a valid regular expression.",
        "regex_error(error_complexity): The complexity of an attempted match against a regular expression exceeded a pre-set level.",
        "regex_error(error_stack): There was insufficient memory to determine whether the regular expression could match the specified character sequence.",
        "regex_error(error_parse)", "regex_error(error_syntax)" };
    return code >= 0 && code < (int)(sizeof msgs / sizeof msgs[0]) ? msgs[code] : "regex_error";
}
} // namespace

#define MSG_BUILDER(id)                                                                              \
    extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_##id(void *obj, ULONG_PTR msg, ULONG_PTR) \
    { exception_init((exception_obj *)obj, rtti_##id, (const char *)msg, true); return &rtti_##id.ti; }
MSG_BUILDER(length_error) MSG_BUILDER(out_of_range) MSG_BUILDER(invalid_argument) MSG_BUILDER(runtime_error)
MSG_BUILDER(overflow_error) MSG_BUILDER(bad_cast)
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_bad_alloc(void *obj, ULONG_PTR, ULONG_PTR)
{ exception_init((exception_obj *)obj, rtti_bad_alloc, "bad allocation", false); return &rtti_bad_alloc.ti; }
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_bad_function_call(void *obj, ULONG_PTR, ULONG_PTR)
{ exception_init((exception_obj *)obj, rtti_bad_function_call, "bad function call", false); return &rtti_bad_function_call.ti; }
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_bad_exception(void *obj, ULONG_PTR, ULONG_PTR)
{ exception_init((exception_obj *)obj, rtti_bad_exception, "bad exception", false); return &rtti_bad_exception.ti; }
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_regex_error(void *obj, ULONG_PTR code, ULONG_PTR)
{
    regex_error_obj *e = (regex_error_obj *)obj;
    exception_init(e, rtti_regex_error, regex_message((int)code), true);
    e->err = (int)code;
    return &rtti_regex_error.ti;
}
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_cpp_error(void *obj, ULONG_PTR code, ULONG_PTR)
{
    system_error_init((system_error_obj *)obj, rtti_system_error, cpp_error_codes[code], &cat_generic, cpp_error_msgs[code]);
    return &rtti_system_error.ti;
}
/* ios_base::failure(msg): io_errc::stream in the iostream category */
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_failure(void *obj, ULONG_PTR msg, ULONG_PTR)
{
    system_error_init((system_error_obj *)obj, rtti_failure, 1, &cat_iostream, (const char *)msg);
    return &rtti_failure.ti;
}
/* rethrows the exception being handled */
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_rethrow(void *, ULONG_PTR, ULONG_PTR) { return nullptr; }
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_future_error(void *obj, ULONG_PTR code_ptr, ULONG_PTR)
{
    system_error_obj *e = (system_error_obj *)obj;
    exception_init(e, rtti_future_error, "", true);
    e->code = *(const error_code *)code_ptr;
    return &rtti_future_error.ti;
}

MSVCP_THROWER(tt_Xbad_alloc, tt_msvcp_build_bad_alloc)
MSVCP_THROWER(tt_Xlength_error, tt_msvcp_build_length_error)
MSVCP_THROWER(tt_Xout_of_range, tt_msvcp_build_out_of_range)
MSVCP_THROWER(tt_Xinvalid_argument, tt_msvcp_build_invalid_argument)
MSVCP_THROWER(tt_Xruntime_error, tt_msvcp_build_runtime_error)
MSVCP_THROWER(tt_Xoverflow_error, tt_msvcp_build_overflow_error)
MSVCP_THROWER(tt_Xbad_function_call, tt_msvcp_build_bad_function_call)
MSVCP_THROWER(tt_Xregex_error, tt_msvcp_build_regex_error)
MSVCP_THROWER(tt_Throw_future_error, tt_msvcp_build_future_error)
/* _XGetLastError: system_error(GetLastError(), system_category()) */
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_last_error(void *obj, ULONG_PTR, ULONG_PTR)
{
    int err = (int)tt_get_last_error();
    system_error_init((system_error_obj *)obj, rtti_system_error, err, &cat_system, nullptr);
    return &rtti_system_error.ti;
}
MSVCP_THROWER(tt_XGetLastError, tt_msvcp_build_last_error)

/* _Throw_Cpp_error(code): codes outside the table end the process as the STL's table lookup would fault */
static WINAPI void cpp_error_check(ULONG_PTR code)
{
    if (code > 6) { tt_log("msvcp140: _Throw_Cpp_error(%lu): invalid code\n", (unsigned long)code); abort(); }
}
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_cpp_error_checked(void *obj, ULONG_PTR code, ULONG_PTR a1)
{
    cpp_error_check(code);
    return tt_msvcp_build_cpp_error(obj, code, a1);
}
MSVCP_THROWER(tt_Throw_Cpp_error, tt_msvcp_build_cpp_error_checked)
/* _Throw_C_error(result of a _Mtx/_Cnd/_Thrd call) */
extern "C" WINAPI const cxx_exception_type *tt_msvcp_build_c_error(void *obj, ULONG_PTR code, ULONG_PTR a1)
{
    switch ((int)code) {
    case 1: case 2: return tt_msvcp_build_cpp_error(obj, 6, a1);     /* _Thrd_nomem, _Thrd_timedout: resource unavailable */
    case 3: return tt_msvcp_build_cpp_error(obj, 0, a1);             /* _Thrd_busy */
    case 4: return tt_msvcp_build_cpp_error(obj, 1, a1);             /* _Thrd_error */
    }
    tt_log("msvcp140: _Throw_C_error(%d)\n", (int)code);
    abort();
}
MSVCP_THROWER(tt_Throw_C_error, tt_msvcp_build_c_error)

/* ------------------------------------------------------------------ exception_ptr */
namespace {
struct eptr_block { LONG refs; EXCEPTION_RECORD rec; };
struct exception_ptr { eptr_block *block; void *unused; };

bool is_cxx(const EXCEPTION_RECORD *r)
{
    return r->ExceptionCode == CXX_EXCEPTION && r->NumberParameters >= 3 && r->ExceptionInformation[0] >= 0x19930520 && r->ExceptionInformation[0] <= 0x19930522;
}
const cxx_type_info *first_type(const cxx_exception_type *ti, ULONG_PTR base)
{
    const UINT *table = (const UINT *)(base + ti->type_info_table);
    return table[0] ? (const cxx_type_info *)(base + table[1]) : nullptr;
}
/* copies a thrown object as the runtime does when it is caught by value */
void copy_object(void *dst, const void *src, const cxx_type_info *t, ULONG_PTR base)
{
    if ((t->flags & CLASS_IS_SIMPLE_TYPE) || !t->copy_ctor) { memcpy(dst, src, t->size); return; }
    if (t->flags & CLASS_HAS_VIRTUAL_BASE_CLASS) ((void (WINAPI *)(void *, const void *, int))(base + t->copy_ctor))(dst, src, 1);
    else ((void (WINAPI *)(void *, const void *))(base + t->copy_ctor))(dst, src);
}
void destroy_object(EXCEPTION_RECORD *r)
{
    if (!is_cxx(r) || !r->ExceptionInformation[1]) return;
    const cxx_exception_type *ti = (const cxx_exception_type *)r->ExceptionInformation[2];
    ULONG_PTR base = r->NumberParameters >= 4 ? r->ExceptionInformation[3] : 0;
    if (ti && ti->destructor) ((void (WINAPI *)(void *))(base + ti->destructor))((void *)r->ExceptionInformation[1]);
    crt_free((void *)r->ExceptionInformation[1]);
}
void eptr_release(eptr_block *b)
{
    if (!b || __atomic_sub_fetch(&b->refs, 1, __ATOMIC_ACQ_REL)) return;
    destroy_object(&b->rec);
    crt_free(b);
}
eptr_block *eptr_ref(eptr_block *b) { if (b) __atomic_add_fetch(&b->refs, 1, __ATOMIC_RELAXED); return b; }
/* a block holding its own copy of the thrown object */
eptr_block *eptr_from_record(const EXCEPTION_RECORD *rec)
{
    eptr_block *b = (eptr_block *)crt_malloc(sizeof *b);
    if (!b) return nullptr;
    b->refs = 1;
    b->rec = *rec;
    b->rec.ExceptionRecord = nullptr;
    b->rec.ExceptionFlags &= ~(DWORD)(0x2 | 0x4 | 0x20);         /* not unwinding */
    if (is_cxx(rec) && rec->ExceptionInformation[1] && rec->ExceptionInformation[2]) {
        ULONG_PTR base = rec->NumberParameters >= 4 ? rec->ExceptionInformation[3] : 0;
        const cxx_type_info *t = first_type((const cxx_exception_type *)rec->ExceptionInformation[2], base);
        void *copy = t ? crt_malloc(t->size) : nullptr;
        if (!copy) { crt_free(b); return nullptr; }
        copy_object(copy, (const void *)rec->ExceptionInformation[1], t, base);
        b->rec.ExceptionInformation[1] = (ULONG_PTR)copy;
    }
    return b;
}
} // namespace

static WINAPI void tt___ExceptionPtrCreate(exception_ptr *p) { p->block = nullptr; p->unused = nullptr; }
static WINAPI void tt___ExceptionPtrDestroy(exception_ptr *p) { eptr_release(p->block); p->block = nullptr; }
static WINAPI void tt___ExceptionPtrCopy(exception_ptr *d, const exception_ptr *s) { d->block = eptr_ref(s->block); d->unused = nullptr; }
static WINAPI void tt___ExceptionPtrAssign(exception_ptr *d, const exception_ptr *s)
{
    if (d == s) return;
    eptr_block *old = d->block;
    d->block = eptr_ref(s->block);
    eptr_release(old);
}
static WINAPI bool tt___ExceptionPtrCompare(const exception_ptr *a, const exception_ptr *b) { return a->block == b->block; }
static WINAPI bool tt___ExceptionPtrToBool(const exception_ptr *p) { return p->block != nullptr; }
static WINAPI void tt___ExceptionPtrSwap(exception_ptr *a, exception_ptr *b) { eptr_block *t = a->block; a->block = b->block; b->block = t; }
static WINAPI void tt___ExceptionPtrCurrentException(exception_ptr *p)
{
    auto cur = api<EXCEPTION_RECORD **(CDECL *)(void)>("msvcrt", "__current_exception");
    EXCEPTION_RECORD *rec = cur ? *cur() : nullptr;
    p->unused = nullptr;
    p->block = rec ? eptr_from_record(rec) : nullptr;
}
static WINAPI void tt___ExceptionPtrCopyException(exception_ptr *p, const void *obj, const cxx_exception_type *ti)
{
    eptr_release(p->block);
    p->block = nullptr;
    if (!ti) return;
    tt_module *m = tt_find_module_by_addr(ti);
    EXCEPTION_RECORD rec = { CXX_EXCEPTION, 1, nullptr, nullptr, 4, { 0x19930520, (ULONG_PTR)obj, (ULONG_PTR)ti, m ? (ULONG_PTR)m->base : 0 } };
    p->block = eptr_from_record(&rec);
}
/* rethrow: a fresh copy of the stored object, in the raising frame (the catch destroys it) */
extern "C" WINAPI void __attribute__((noreturn)) tt_msvcp_rethrow_impl(ULONG_PTR ptr, ULONG_PTR release, CONTEXT *ctx, builder_t)
{
    init();
    const exception_ptr *p = (const exception_ptr *)ptr;
    eptr_block *b = p->block;
    if (!b) {
        alignas(16) char obj[64];
        const cxx_exception_type *ti = tt_msvcp_build_bad_exception(obj, 0, 0);
        raise_cxx(obj, ti, image_base(), ctx);
    }
    EXCEPTION_RECORD rec = b->rec;
    if (release) eptr_release(b);                   /* _Rethrow_future_exception owns its by-value argument */
    if (is_cxx(&rec) && rec.ExceptionInformation[1]) {
        ULONG_PTR base = rec.NumberParameters >= 4 ? rec.ExceptionInformation[3] : 0;
        const cxx_type_info *t = first_type((const cxx_exception_type *)rec.ExceptionInformation[2], base);
        void *obj = __builtin_alloca(t->size + 16);
        copy_object(obj, (const void *)rec.ExceptionInformation[1], t, base);
        raise_cxx(obj, (const cxx_exception_type *)rec.ExceptionInformation[2], base, ctx);
    }
    tt_raise_exception_impl(rec.ExceptionCode, rec.ExceptionFlags, rec.NumberParameters, rec.ExceptionInformation, ctx);
    abort();
}
/* the release flag of _Rethrow_future_exception arrives in rdx */
__asm__(".text\n\t.globl tt___ExceptionPtrRethrow\n\t.type tt___ExceptionPtrRethrow,@function\n"
        "tt___ExceptionPtrRethrow:\n\txorl %edx, %edx\n\tleaq tt_msvcp_rethrow_impl(%rip), %rax\n\tjmp tt_msvcp_rethrow_entry\n"
        "\t.globl tt_Rethrow_future_exception\n\t.type tt_Rethrow_future_exception,@function\n"
        "tt_Rethrow_future_exception:\n\tmovl $1, %edx\n\tjmp tt_msvcp_rethrow_entry\n"
        "tt_msvcp_rethrow_entry:\n\t"
        "subq $0x508, %rsp\n\tleaq 0x30(%rsp), %rax\n\tMSVCP_SAVE_REGS\n\t"
        "leaq 0x510(%rsp), %r10\n\tmovq %r10, 0x98(%rax)\n\tmovq 0x508(%rsp), %r10\n\tmovq %r10, 0xf8(%rax)\n\t"
        "movq %rax, %r8\n\txorl %r9d, %r9d\n\tcall tt_msvcp_rethrow_impl\n\tud2\n");
extern "C" WINAPI void tt___ExceptionPtrRethrow(void);
extern "C" WINAPI void tt_Rethrow_future_exception(void);

static WINAPI bool tt_uncaught_exception(void) { return api<int (CDECL *)(void)>("msvcrt", "__uncaught_exceptions")() > 0; }
static WINAPI int tt_uncaught_exceptions(void) { return api<int (CDECL *)(void)>("msvcrt", "__uncaught_exceptions")(); }

/* ------------------------------------------------------------------ time */
namespace {
struct xtime { int64_t sec; int32_t nsec; };
constexpr int64_t EPOCH_DIFF = 116444736000000000ll;          /* 1601 -> 1970 in 100 ns */
int64_t ticks_now()
{
    uint64_t ft;
    kern().GetSystemTimePreciseAsFileTime(&ft);
    return (int64_t)ft - EPOCH_DIFF;
}
void time_now(xtime *t) { int64_t v = ticks_now(); t->sec = v / 10000000; t->nsec = (int32_t)(v % 10000000) * 100; }
} // namespace
static WINAPI int64_t tt_Xtime_get_ticks(void) { return ticks_now(); }
static WINAPI int tt_xtime_get(xtime *t, int base)
{
    if (!t || base != 1 /* TIME_UTC */) return 0;
    time_now(t);
    return base;
}
/* t1 - t2 in milliseconds, rounded up; 0 when t1 is not after t2 */
static WINAPI int32_t tt_Xtime_diff_to_millis2(const xtime *t1, const xtime *t2)
{
    int64_t sec = t1->sec - t2->sec, nsec = (int64_t)t1->nsec - t2->nsec;
    if (nsec < 0) { sec--; nsec += 1000000000; }
    if (sec < 0 || (sec == 0 && nsec <= 0)) return 0;
    int64_t ms = sec * 1000 + (nsec + 999999) / 1000000;
    return ms > 0x7fffffff ? 0x7fffffff : (int32_t)ms;
}
static WINAPI int32_t tt_Xtime_diff_to_millis(const xtime *t) { xtime now; time_now(&now); return tt_Xtime_diff_to_millis2(t, &now); }
static WINAPI int64_t tt_Query_perf_counter(void) { int64_t v; kern().QueryPerformanceCounter(&v); return v; }
static WINAPI int64_t tt_Query_perf_frequency(void) { int64_t v; kern().QueryPerformanceFrequency(&v); return v; }

/* ------------------------------------------------------------------ mutexes and condition variables */
namespace {
/* _Mtx_internal_imp_t: VS 2022 initialises it inline (constexpr std::mutex): the SRW lock at 16 */
struct mtx_t { int type; int pad; void *unused; void *srw; char cs_rest[48]; int32_t thread_id; int count; };
struct cnd_t { void *unused; void *cv; char rest[56]; };
static_assert(sizeof(mtx_t) == 80 && __builtin_offsetof(mtx_t, thread_id) == 72, "_Mtx_internal_imp_t layout");
static_assert(sizeof(cnd_t) == 72, "_Cnd_internal_imp_t layout");
enum { MTX_PLAIN = 1, MTX_TRY = 2, MTX_TIMED = 4, MTX_RECURSIVE = 0x100 };
enum { THRD_SUCCESS = 0, THRD_NOMEM = 1, THRD_TIMEDOUT = 2, THRD_BUSY = 3, THRD_ERROR = 4 };

bool time_passed(const xtime *t)
{
    xtime now; time_now(&now);
    return now.sec > t->sec || (now.sec == t->sec && now.nsec >= t->nsec);
}
int mtx_do_lock(mtx_t *m, const xtime *target)
{
    int32_t me = (int32_t)thread_id();
    const k32_fns &k = kern();
    if ((m->type & ~MTX_RECURSIVE) == MTX_PLAIN) {
        if (m->thread_id != me) { k.AcquireSRWLockExclusive(&m->srw); m->thread_id = me; }
        m->count++;
        return THRD_SUCCESS;
    }
    bool got;
    if (!target) {
        if (m->thread_id != me) k.AcquireSRWLockExclusive(&m->srw);
        got = true;
    } else if (target->sec < 0 || (target->sec == 0 && target->nsec <= 0)) {
        got = m->thread_id == me || k.TryAcquireSRWLockExclusive(&m->srw);
    } else {
        got = false;
        for (unsigned spin = 0;; spin++) {
            if (m->thread_id == me || k.TryAcquireSRWLockExclusive(&m->srw)) { got = true; break; }
            if (time_passed(target)) break;
            if (spin < 16) k.SwitchToThread(); else k.Sleep(1);
        }
    }
    if (got) {
        if (++m->count > 1) {
            if (!(m->type & MTX_RECURSIVE)) { m->count--; got = false; }
        } else m->thread_id = me;
    }
    if (got) return THRD_SUCCESS;
    return !target || (target->sec == 0 && target->nsec == 0) ? THRD_BUSY : THRD_TIMEDOUT;
}
} // namespace
static WINAPI void tt_Mtx_init_in_situ(mtx_t *m, int type)
{
    memset((void *)m, 0, sizeof *m);
    m->type = type;
    m->thread_id = -1;
}
static WINAPI int tt_Mtx_init(mtx_t **pm, int type)
{
    *pm = (mtx_t *)crt_malloc(sizeof(mtx_t));
    if (!*pm) return THRD_NOMEM;
    tt_Mtx_init_in_situ(*pm, type);
    return THRD_SUCCESS;
}
static WINAPI void tt_Mtx_destroy_in_situ(mtx_t *m) { (void)m; }
static WINAPI void tt_Mtx_destroy(mtx_t *m) { if (m) crt_free(m); }
static WINAPI int tt_Mtx_lock(mtx_t *m) { return mtx_do_lock(m, nullptr); }
static WINAPI int tt_Mtx_trylock(mtx_t *m) { xtime t = { 0, 0 }; return mtx_do_lock(m, &t); }
static WINAPI int tt_Mtx_timedlock(mtx_t *m, const xtime *t) { return mtx_do_lock(m, t); }
static WINAPI int tt_Mtx_unlock(mtx_t *m)
{
    if (--m->count == 0) { m->thread_id = -1; kern().ReleaseSRWLockExclusive(&m->srw); }
    return THRD_SUCCESS;
}
static WINAPI int tt_Mtx_current_owns(mtx_t *m) { return m->count != 0 && m->thread_id == (int32_t)thread_id(); }
static WINAPI void *tt_Mtx_getconcrtcs(mtx_t *m) { return &m->unused; }
static WINAPI void tt_Mtx_clear_owner(mtx_t *m) { m->thread_id = -1; m->count--; }
static WINAPI void tt_Mtx_reset_owner(mtx_t *m) { m->thread_id = (int32_t)thread_id(); m->count++; }

static WINAPI void tt_Cnd_init_in_situ(cnd_t *c) { memset((void *)c, 0, sizeof *c); }
static WINAPI int tt_Cnd_init(cnd_t **pc)
{
    *pc = (cnd_t *)crt_malloc(sizeof(cnd_t));
    if (!*pc) return THRD_NOMEM;
    tt_Cnd_init_in_situ(*pc);
    return THRD_SUCCESS;
}
static WINAPI void tt_Cnd_destroy_in_situ(cnd_t *c) { (void)c; }
static WINAPI void tt_Cnd_destroy(cnd_t *c) { if (c) { kern().WakeAllConditionVariable(&c->cv); crt_free(c); } }
static WINAPI int tt_Cnd_wait(cnd_t *c, mtx_t *m)
{
    tt_Mtx_clear_owner(m);
    kern().SleepConditionVariableSRW(&c->cv, &m->srw, INFINITE, 0);
    tt_Mtx_reset_owner(m);
    return THRD_SUCCESS;
}
static WINAPI int tt_Cnd_timedwait(cnd_t *c, mtx_t *m, const xtime *t)
{
    tt_Mtx_clear_owner(m);
    BOOL ok = kern().SleepConditionVariableSRW(&c->cv, &m->srw, (DWORD)tt_Xtime_diff_to_millis(t), 0);
    tt_Mtx_reset_owner(m);
    return ok || !time_passed(t) ? THRD_SUCCESS : THRD_TIMEDOUT;
}
static WINAPI int tt_Cnd_signal(cnd_t *c) { kern().WakeConditionVariable(&c->cv); return THRD_SUCCESS; }
static WINAPI int tt_Cnd_broadcast(cnd_t *c) { kern().WakeAllConditionVariable(&c->cv); return THRD_SUCCESS; }

/* std::notify_all_at_thread_exit */
namespace {
struct at_exit_entry { cnd_t *cnd; mtx_t *mtx; int *flag; DWORD tid; };
std::vector<at_exit_entry> at_exit_list;
pthread_mutex_t at_exit_lock = PTHREAD_MUTEX_INITIALIZER;
}
static WINAPI void tt_Cnd_register_at_thread_exit(cnd_t *c, mtx_t *m, int *flag)
{
    pthread_mutex_lock(&at_exit_lock);
    at_exit_list.push_back({ c, m, flag, thread_id() });
    pthread_mutex_unlock(&at_exit_lock);
}
static WINAPI void tt_Cnd_unregister_at_thread_exit(mtx_t *m)
{
    pthread_mutex_lock(&at_exit_lock);
    for (size_t i = 0; i < at_exit_list.size();)
        if (at_exit_list[i].mtx == m) at_exit_list.erase(at_exit_list.begin() + (long)i); else i++;
    pthread_mutex_unlock(&at_exit_lock);
}
static WINAPI void tt_Cnd_do_broadcast_at_thread_exit(void)
{
    DWORD me = thread_id();
    std::vector<at_exit_entry> mine;
    pthread_mutex_lock(&at_exit_lock);
    for (size_t i = 0; i < at_exit_list.size();)
        if (at_exit_list[i].tid == me) { mine.push_back(at_exit_list[i]); at_exit_list.erase(at_exit_list.begin() + (long)i); } else i++;
    pthread_mutex_unlock(&at_exit_lock);
    for (auto &e : mine) {
        if (e.flag) *e.flag = 1;
        tt_Mtx_unlock(e.mtx);
        tt_Cnd_broadcast(e.cnd);
    }
}

/* ------------------------------------------------------------------ threads */
namespace {
struct thrd_t { HANDLE hnd; unsigned id; };                   /* passed by reference: 16 bytes */
typedef int (CDECL *thrd_start_t)(void *);
typedef unsigned (WINAPI *thrd_start_win_t)(void *);
struct thrd_wrap { thrd_start_t fn; void *arg; };
WINAPI unsigned thrd_trampoline(void *p)
{
    thrd_wrap w = *(thrd_wrap *)p;
    crt_free(p);
    return (unsigned)w.fn(w.arg);
}
} // namespace
static WINAPI int tt_Thrd_start(thrd_t *t, thrd_start_win_t fn, void *arg)
{
    auto begin = api<uintptr_t (CDECL *)(void *, unsigned, thrd_start_win_t, void *, unsigned, unsigned *)>("msvcrt", "_beginthreadex");
    unsigned id = 0;
    uintptr_t h = begin(nullptr, 0, fn, arg, 0, &id);
    if (!h) return THRD_ERROR;
    t->hnd = (HANDLE)h; t->id = id;
    return THRD_SUCCESS;
}
static WINAPI int tt_Thrd_create(thrd_t *t, thrd_start_t fn, void *arg)
{
    thrd_wrap *w = (thrd_wrap *)crt_malloc(sizeof *w);
    if (!w) return THRD_NOMEM;
    w->fn = fn; w->arg = arg;
    int r = tt_Thrd_start(t, thrd_trampoline, w);
    if (r != THRD_SUCCESS) crt_free(w);
    return r;
}
static WINAPI int tt_Thrd_join(const thrd_t *t, int *code)
{
    auto wait = api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject");
    auto get = api<BOOL (WINAPI *)(HANDLE, DWORD *)>("kernel32", "GetExitCodeThread");
    auto close = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    if (wait(t->hnd, INFINITE) != 0) return THRD_ERROR;
    DWORD c = 0;
    if (code) { if (!get(t->hnd, &c)) return THRD_ERROR; *code = (int)c; }
    return close(t->hnd) ? THRD_SUCCESS : THRD_ERROR;
}
static WINAPI int tt_Thrd_detach(const thrd_t *t) { return api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(t->hnd) ? THRD_SUCCESS : THRD_ERROR; }
static WINAPI thrd_t *tt_Thrd_current(thrd_t *ret)
{
    ret->hnd = (HANDLE)(LONG_PTR)-2;                          /* GetCurrentThread() */
    ret->id = thread_id();
    return ret;
}
static WINAPI int tt_Thrd_equal(const thrd_t *a, const thrd_t *b) { return a->id == b->id; }
static WINAPI unsigned tt_Thrd_id(void) { return thread_id(); }
static WINAPI void tt_Thrd_exit(int code) { api<void (CDECL *)(unsigned)>("msvcrt", "_endthreadex")((unsigned)code); }
static WINAPI void tt_Thrd_abort(const char *msg) { tt_log("%s\n", msg ? msg : ""); abort(); }
static WINAPI void tt_Thrd_yield(void) { kern().SwitchToThread(); }
static WINAPI void tt_Thrd_sleep(const xtime *t)
{
    const k32_fns &k = kern();
    do k.Sleep((DWORD)tt_Xtime_diff_to_millis(t));
    while (!time_passed(t));
}
static WINAPI unsigned tt_Thrd_hardware_concurrency(void) { return (unsigned)tt_ncpus(); }

/* ------------------------------------------------------------------ _Lockit, _Init_locks, call_once, random_device */
namespace {
constexpr int MAX_LOCK = 8;
struct crit_section { void *debug; LONG lock_count, recursion; HANDLE owner, sem; ULONG_PTR spin; };
crit_section lockit_cs[MAX_LOCK] = {
    { nullptr, -1, 0, nullptr, nullptr, 0 }, { nullptr, -1, 0, nullptr, nullptr, 0 }, { nullptr, -1, 0, nullptr, nullptr, 0 },
    { nullptr, -1, 0, nullptr, nullptr, 0 }, { nullptr, -1, 0, nullptr, nullptr, 0 }, { nullptr, -1, 0, nullptr, nullptr, 0 },
    { nullptr, -1, 0, nullptr, nullptr, 0 }, { nullptr, -1, 0, nullptr, nullptr, 0 } };
struct lockit { int type; };
inline crit_section *lockit_lock(int kind) { return &lockit_cs[(unsigned)kind < MAX_LOCK ? kind : 0]; }
LONG init_locks_refs;
} // namespace
static WINAPI void tt_Lockit_ctor_static(int kind) { kern().EnterCriticalSection(lockit_lock(kind)); }
static WINAPI void tt_Lockit_dtor_static(int kind) { kern().LeaveCriticalSection(lockit_lock(kind)); }
namespace msvcp {
WINAPI void lockit_enter(int kind) { tt_Lockit_ctor_static(kind); }
WINAPI void lockit_leave(int kind) { tt_Lockit_dtor_static(kind); }
__attribute__((noinline)) WINAPI void *lookup_slow(void **slot, const char *dll, const char *name)
{
    void *f = tt_builtin_lookup(dll, name);
    __atomic_store_n(slot, f, __ATOMIC_RELAXED);
    return f;
}
}
static WINAPI void tt_Lockit_ctor_kind(lockit *l, int kind) { l->type = (unsigned)kind < MAX_LOCK ? kind : 0; tt_Lockit_ctor_static(l->type); }
static WINAPI void tt_Lockit_ctor_this(lockit *l) { tt_Lockit_ctor_kind(l, 0); }
static WINAPI void tt_Lockit_dtor_this(lockit *l) { tt_Lockit_dtor_static(l->type); }
static WINAPI lockit *tt_Lockit_ctor(lockit *l) { tt_Lockit_ctor_kind(l, 0); return l; }
static WINAPI lockit *tt_Lockit_ctor_int(lockit *l, int kind) { tt_Lockit_ctor_kind(l, kind); return l; }
static WINAPI void tt_Lockit_dtor(lockit *l) { tt_Lockit_dtor_this(l); }
static WINAPI void tt_Init_locks_ctor_static(void *) { __atomic_add_fetch(&init_locks_refs, 1, __ATOMIC_RELAXED); }
static WINAPI void tt_Init_locks_dtor_static(void *) { __atomic_sub_fetch(&init_locks_refs, 1, __ATOMIC_RELAXED); }
static WINAPI void *tt_Init_locks_ctor(void *self) { tt_Init_locks_ctor_static(self); return self; }
static WINAPI void tt_Init_locks_dtor(void *self) { tt_Init_locks_dtor_static(self); }
static WINAPI void *tt_Init_locks_assign(void *self, const void *) { return self; }

/* call_once: once_flag is an INIT_ONCE; the callback reports failure (an exception it caught) by returning 0 */
static WINAPI int tt_Execute_once(void *flag, BOOL (WINAPI *cb)(void *, void *, void **), void *arg)
{
    return api<BOOL (WINAPI *)(void *, void *, void *, void **)>("kernel32", "InitOnceExecuteOnce")(flag, (void *)cb, arg, nullptr);
}
static WINAPI unsigned tt_Random_device(void)
{
    unsigned v = 0;
    while (getrandom(&v, sizeof v, 0) != (ssize_t)sizeof v) {}
    return v;
}

/* ------------------------------------------------------------------ Concurrency::details */
namespace {
struct threadpool_chore { void *work; void (CDECL *callback)(void *); void *data; };
WINAPI void chore_callback(void *instance, void *ctx, void *work)
{
    (void)instance; (void)work;
    threadpool_chore *c = (threadpool_chore *)ctx;
    if (c->callback) c->callback(c->data);
}
LONG next_async_id;
}
static WINAPI int32_t tt_Concurrency_GetCurrentThreadId(void) { return (int32_t)thread_id(); }
static WINAPI unsigned tt_Concurrency_GetNextAsyncId(void) { return (unsigned)__atomic_add_fetch(&next_async_id, 1, __ATOMIC_RELAXED); }
/* CaptureCallstack(frames, skip, count): a tail call into RtlCaptureStackBackTrace(skip, count, frames,
 * NULL), so the walk starts in the calling PE frame (builtin frames have no unwind information) */
extern "C" WINAPI void *tt_msvcp_capture_fn(void) { return tt_builtin_lookup("kernel32", "RtlCaptureStackBackTrace"); }
extern "C" WINAPI void tt_Concurrency_CaptureCallstack(void);
__asm__(".text\n\t.globl tt_Concurrency_CaptureCallstack\n\t.type tt_Concurrency_CaptureCallstack,@function\n"
        "tt_Concurrency_CaptureCallstack:\n\t"
        "pushq %rcx\n\tpushq %rdx\n\tpushq %r8\n\tsubq $0x20, %rsp\n\t"
        "call tt_msvcp_capture_fn\n\taddq $0x20, %rsp\n\t"
        "popq %rdx\n\tpopq %rcx\n\tpopq %r8\n\txorl %r9d, %r9d\n\tjmp *%rax\n");
static WINAPI int tt_Schedule_chore(threadpool_chore *c)
{
    auto create = api<void *(WINAPI *)(void *, void *, void *)>("kernel32", "CreateThreadpoolWork");
    auto submit = api<void (WINAPI *)(void *)>("kernel32", "SubmitThreadpoolWork");
    c->work = create((void *)chore_callback, c, nullptr);     /* new work every time, as Windows */
    if (!c->work) return -1;
    submit(c->work);
    return 0;
}
static WINAPI int tt_Reschedule_chore(const threadpool_chore *c)
{
    if (!c->work) return -1;
    api<void (WINAPI *)(void *)>("kernel32", "SubmitThreadpoolWork")(c->work);
    return 0;
}
static WINAPI void tt_Release_chore(threadpool_chore *c)
{
    if (!c->work) return;
    api<void (WINAPI *)(void *)>("kernel32", "CloseThreadpoolWork")(c->work);
    c->work = nullptr;
}
static WINAPI bool tt_IsNonBlockingThread(void) { return false; }
static WINAPI void tt_TaskEventLogger_log(void *self) { (void)self; }           /* ETW task events: nobody listens */
static WINAPI void tt_TaskEventLogger_log_schedule(void *self, bool continuation) { (void)self; (void)continuation; }
static WINAPI void tt_ExceptionHolder_ReportUnhandledError(void *self) { (void)self; }   /* only WinRT exceptions are reported */
static WINAPI void tt_ReportUnobservedException(void)
{
    tt_log("msvcp140: a PPL task's exception was never observed\n");
    abort();
}
static WINAPI void *tt_task_continuation_context_ctor(void *self) { memset(self, 0, 16); return self; }   /* default context: any thread */
/* _ContextCallback: PPL continuations run in the apartment they were captured in. Outside a
 * single-threaded apartment there is no context to capture, and the callback runs directly. */
static WINAPI void tt_ContextCallback_Assign(void *self, void *ctx) { (void)self; (void)ctx; }
static WINAPI void tt_ContextCallback_Capture(void *self) { (void)self; }
static WINAPI void tt_ContextCallback_Reset(void *self) { (void)self; }
static WINAPI bool tt_ContextCallback_IsCurrentOriginSTA(void) { return false; }
/* the std::function<void()> argument arrives by reference to the caller's copy, which this function
 * owns: its _Impl pointer is the last of eight pointers, _Do_call is vftable slot 2 and
 * _Delete_this(bool on_heap) slot 4 */
static WINAPI void tt_ContextCallback_CallInContext(const void *self, void *func, bool ignore_cancel)
{
    (void)self; (void)ignore_cancel;
    void *impl = ((void **)func)[7];
    if (!impl) return;
    vcall<void>(impl, 2);
    vcall<void>(impl, 4, impl != func);
}

/* ------------------------------------------------------------------ <ymath.h> and <complex> helpers */
namespace {
union dconst { unsigned short w[8]; float f; double d; };
constexpr dconst mk_d(uint64_t bits) { dconst c{}; c.d = __builtin_bit_cast(double, bits); return c; }
constexpr dconst mk_f(uint32_t bits) { dconst c{}; c.f = __builtin_bit_cast(float, bits); return c; }
enum { DENORM = -2, FINITE = -1, ZERO = 0, INFCODE = 1, NANCODE = 2 };
short classify(double v)
{
    switch (fpclassify(v)) {
    case FP_NAN: return NANCODE;
    case FP_INFINITE: return INFCODE;
    case FP_ZERO: return ZERO;
    case FP_SUBNORMAL: return DENORM;
    }
    return FINITE;
}
} // namespace
static dconst tt_Denorm = mk_d(1), tt_Hugeval = mk_d(0x7ff0000000000000ull), tt_Inf = mk_d(0x7ff0000000000000ull);
static dconst tt_Nan = mk_d(0x7ff8000000000000ull), tt_Snan = mk_d(0x7ff4000000000000ull);
static dconst tt_FDenorm = mk_f(1), tt_FInf = mk_f(0x7f800000), tt_FNan = mk_f(0x7fc00000), tt_FSnan = mk_f(0x7fa00000);
static dconst tt_LDenorm = mk_d(1), tt_LInf = mk_d(0x7ff0000000000000ull), tt_LNan = mk_d(0x7ff8000000000000ull), tt_LSnan = mk_d(0x7ff4000000000000ull);
static const int64_t tt_BADOFF = -1;

static WINAPI short tt_Dtest(const double *p) { return classify(*p); }
static WINAPI short tt_LDtest(const double *p) { return classify(*p); }        /* long double is double */
static WINAPI short tt_FDtest(const float *p) { return classify(*p); }
/* *px = y * e^(*px) * 2^eoff; the classification of the result */
static WINAPI short tt_Exp(double *px, double y, short eoff)
{
    double r = ldexp(y * exp(*px), eoff);
    *px = r;
    short c = classify(r);
    return c == DENORM ? (short)FINITE : c;
}
static WINAPI short tt_LExp(double *px, double y, short eoff) { return tt_Exp(px, y, eoff); }
static WINAPI short tt_FExp(float *px, float y, short eoff)
{
    double d = *px;
    short c = tt_Exp(&d, y, eoff);
    *px = (float)d;
    return isinf(*px) ? (short)INFCODE : *px == 0 && d != 0 ? (short)ZERO : c;
}
static WINAPI double tt_Cosh(double x, double y) { return y * cosh(x); }
static WINAPI double tt_LCosh(double x, double y) { return y * cosh(x); }
static WINAPI float tt_FCosh(float x, float y) { return y * coshf(x); }
static WINAPI double tt_Sinh(double x, double y) { return y * sinh(x); }
static WINAPI double tt_LSinh(double x, double y) { return y * sinh(x); }
static WINAPI float tt_FSinh(float x, float y) { return y * sinhf(x); }

/* _Sto*: strto* scaled by 10^pten; the x variants report range errors in *perr instead of errno */
namespace {
/* one correctly rounded operation where the power of ten is exact (up to 1e22) */
template <class T> T scale10(T v, int32_t pten)
{
    if (!pten) return v;
    if (pten > 0 && pten <= 22) return (T)((double)v * pow(10.0, pten));
    if (pten < 0 && pten >= -22) return (T)((double)v / pow(10.0, -pten));
    return (T)((double)v * pow(10.0, pten));
}
int &crt_errno() { return *api<int *(CDECL *)(void)>("msvcrt", "_errno")(); }
template <class T, class F> T sto_x(F f, const char *s, char **end, int32_t pten, int *perr)
{
    errno = 0;
    T v = scale10(f(s, end), pten);
    int e = errno == ERANGE || (pten && !isfinite((double)v)) ? 34 /* ERANGE */ : 0;
    if (perr) *perr = e; else if (e) crt_errno() = e;
    return v;
}
template <class T, class F> T stoi_x(F f, const char *s, char **end, int base, int *perr)
{
    errno = 0;
    T v = f(s, end, base);
    int e = errno == ERANGE ? 34 : 0;
    if (perr) *perr = e; else if (e) crt_errno() = e;
    return v;
}
double strtod_(const char *s, char **e) { return strtod(s, e); }
float strtof_(const char *s, char **e) { return strtof(s, e); }
} // namespace
static WINAPI double tt_Stodx(const char *s, char **e, int32_t p, int *err) { return sto_x<double>(strtod_, s, e, p, err); }
static WINAPI double tt_Stod(const char *s, char **e, int32_t p) { return sto_x<double>(strtod_, s, e, p, nullptr); }
static WINAPI float tt_Stofx(const char *s, char **e, int32_t p, int *err) { return sto_x<float>(strtof_, s, e, p, err); }
static WINAPI float tt_Stof(const char *s, char **e, int32_t p) { return sto_x<float>(strtof_, s, e, p, nullptr); }
static WINAPI double tt_Stoldx(const char *s, char **e, int32_t p, int *err) { return sto_x<double>(strtod_, s, e, p, err); }
static WINAPI double tt_Stold(const char *s, char **e, int32_t p) { return sto_x<double>(strtod_, s, e, p, nullptr); }
/* the integer forms take 32-bit long (LLP64) */
namespace {
int32_t strtol32(const char *s, char **e, int b)
{
    long long v = strtoll(s, e, b);
    if (v > INT32_MAX) { errno = ERANGE; return INT32_MAX; }
    if (v < INT32_MIN) { errno = ERANGE; return INT32_MIN; }
    return (int32_t)v;
}
uint32_t strtoul32(const char *s, char **e, int b)
{
    const char *p = s; while (*p == ' ' || (*p >= '\t' && *p <= '\r')) p++;
    bool neg = *p == '-';
    unsigned long long v = strtoull(s, e, b);
    if (errno != ERANGE && !neg && v > UINT32_MAX) { errno = ERANGE; return UINT32_MAX; }
    if (errno != ERANGE && neg && (unsigned long long)-(long long)v > UINT32_MAX) { errno = ERANGE; return UINT32_MAX; }
    return errno == ERANGE ? UINT32_MAX : (uint32_t)v;
}
long long strtoll_(const char *s, char **e, int b) { return strtoll(s, e, b); }
unsigned long long strtoull_(const char *s, char **e, int b) { return strtoull(s, e, b); }
}
static WINAPI int32_t tt_Stolx(const char *s, char **e, int b, int *err) { return stoi_x<int32_t>(strtol32, s, e, b, err); }
static WINAPI uint32_t tt_Stoulx(const char *s, char **e, int b, int *err) { return stoi_x<uint32_t>(strtoul32, s, e, b, err); }
static WINAPI uint32_t tt_Stoul(const char *s, char **e, int b) { return stoi_x<uint32_t>(strtoul32, s, e, b, nullptr); }
static WINAPI long long tt_Stollx(const char *s, char **e, int b, int *err) { return stoi_x<long long>(strtoll_, s, e, b, err); }
static WINAPI long long tt_Stoll(const char *s, char **e, int b) { return stoi_x<long long>(strtoll_, s, e, b, nullptr); }
static WINAPI unsigned long long tt_Stoullx(const char *s, char **e, int b, int *err) { return stoi_x<unsigned long long>(strtoull_, s, e, b, err); }
static WINAPI unsigned long long tt_Stoull(const char *s, char **e, int b) { return stoi_x<unsigned long long>(strtoull_, s, e, b, nullptr); }

#define U(n) { "_" #n, (void *)tt_##n }
TT_EXPORTS("msvcp140", msvcp140_core,
    /* throwers */
    { "?_Xbad_alloc@std@@YAXXZ", (void *)tt_Xbad_alloc }, { "?_Xlength_error@std@@YAXPEBD@Z", (void *)tt_Xlength_error },
    { "?_Xout_of_range@std@@YAXPEBD@Z", (void *)tt_Xout_of_range }, { "?_Xinvalid_argument@std@@YAXPEBD@Z", (void *)tt_Xinvalid_argument },
    { "?_Xruntime_error@std@@YAXPEBD@Z", (void *)tt_Xruntime_error }, { "?_Xoverflow_error@std@@YAXPEBD@Z", (void *)tt_Xoverflow_error },
    { "?_Xbad_function_call@std@@YAXXZ", (void *)tt_Xbad_function_call },
    { "?_Xregex_error@std@@YAXW4error_type@regex_constants@1@@Z", (void *)tt_Xregex_error },
    { "?_Throw_Cpp_error@std@@YAXH@Z", (void *)tt_Throw_Cpp_error }, { "?_Throw_C_error@std@@YAXH@Z", (void *)tt_Throw_C_error },
    { "?_Throw_future_error@std@@YAXAEBVerror_code@1@@Z", (void *)tt_Throw_future_error },
    { "?_XGetLastError@std@@YAXXZ", (void *)tt_XGetLastError },
    { "?_Rethrow_future_exception@std@@YAXVexception_ptr@1@@Z", (void *)tt_Rethrow_future_exception },
    { "?_Syserror_map@std@@YAPEBDH@Z", (void *)tt_Syserror_map }, { "?_Winerror_map@std@@YAHH@Z", (void *)tt_Winerror_map },
    { "?_Winerror_message@std@@YAKKPEADK@Z", (void *)tt_Winerror_message },
    { "?uncaught_exception@std@@YA_NXZ", (void *)tt_uncaught_exception }, { "?uncaught_exceptions@std@@YAHXZ", (void *)tt_uncaught_exceptions },
    /* exception_ptr */
    { "?__ExceptionPtrCreate@@YAXPEAX@Z", (void *)tt___ExceptionPtrCreate }, { "?__ExceptionPtrDestroy@@YAXPEAX@Z", (void *)tt___ExceptionPtrDestroy },
    { "?__ExceptionPtrCopy@@YAXPEAXPEBX@Z", (void *)tt___ExceptionPtrCopy }, { "?__ExceptionPtrAssign@@YAXPEAXPEBX@Z", (void *)tt___ExceptionPtrAssign },
    { "?__ExceptionPtrCompare@@YA_NPEBX0@Z", (void *)tt___ExceptionPtrCompare }, { "?__ExceptionPtrToBool@@YA_NPEBX@Z", (void *)tt___ExceptionPtrToBool },
    { "?__ExceptionPtrSwap@@YAXPEAX0@Z", (void *)tt___ExceptionPtrSwap }, { "?__ExceptionPtrCurrentException@@YAXPEAX@Z", (void *)tt___ExceptionPtrCurrentException },
    { "?__ExceptionPtrCopyException@@YAXPEAXPEBX1@Z", (void *)tt___ExceptionPtrCopyException },
    { "?__ExceptionPtrRethrow@@YAXPEBX@Z", (void *)tt___ExceptionPtrRethrow },
    /* time */
    U(Xtime_get_ticks), TT_X(xtime_get), U(Xtime_diff_to_millis), U(Xtime_diff_to_millis2), U(Query_perf_counter), U(Query_perf_frequency),
    /* C threads */
    U(Mtx_init_in_situ), U(Mtx_init), U(Mtx_destroy_in_situ), U(Mtx_destroy), U(Mtx_lock), U(Mtx_trylock), U(Mtx_timedlock),
    U(Mtx_unlock), U(Mtx_current_owns), U(Mtx_getconcrtcs), U(Mtx_clear_owner), U(Mtx_reset_owner),
    U(Cnd_init_in_situ), U(Cnd_init), U(Cnd_destroy_in_situ), U(Cnd_destroy), U(Cnd_wait), U(Cnd_timedwait), U(Cnd_signal),
    U(Cnd_broadcast), U(Cnd_register_at_thread_exit), U(Cnd_unregister_at_thread_exit), U(Cnd_do_broadcast_at_thread_exit),
    U(Thrd_start), U(Thrd_create), U(Thrd_join), U(Thrd_detach), U(Thrd_current), U(Thrd_equal), U(Thrd_id), U(Thrd_exit),
    U(Thrd_abort), U(Thrd_yield), U(Thrd_sleep), U(Thrd_hardware_concurrency),
    /* locks, call_once, random_device */
    { "??0_Lockit@std@@QEAA@XZ", (void *)tt_Lockit_ctor }, { "??0_Lockit@std@@QEAA@H@Z", (void *)tt_Lockit_ctor_int }, { "??1_Lockit@std@@QEAA@XZ", (void *)tt_Lockit_dtor },
    { "?_Lockit_ctor@_Lockit@std@@SAXH@Z", (void *)tt_Lockit_ctor_static }, { "?_Lockit_dtor@_Lockit@std@@SAXH@Z", (void *)tt_Lockit_dtor_static },
    { "?_Lockit_ctor@_Lockit@std@@CAXPEAV12@@Z", (void *)tt_Lockit_ctor_this }, { "?_Lockit_ctor@_Lockit@std@@CAXPEAV12@H@Z", (void *)tt_Lockit_ctor_kind },
    { "?_Lockit_dtor@_Lockit@std@@CAXPEAV12@@Z", (void *)tt_Lockit_dtor_this },
    { "??0_Init_locks@std@@QEAA@XZ", (void *)tt_Init_locks_ctor }, { "??1_Init_locks@std@@QEAA@XZ", (void *)tt_Init_locks_dtor },
    { "??4_Init_locks@std@@QEAAAEAV01@AEBV01@@Z", (void *)tt_Init_locks_assign },
    { "?_Init_locks_ctor@_Init_locks@std@@CAXPEAV12@@Z", (void *)tt_Init_locks_ctor_static }, { "?_Init_locks_dtor@_Init_locks@std@@CAXPEAV12@@Z", (void *)tt_Init_locks_dtor_static },
    { "?_Execute_once@std@@YAHAEAUonce_flag@1@P6AHPEAX1PEAPEAX@Z1@Z", (void *)tt_Execute_once }, { "?_Random_device@std@@YAIXZ", (void *)tt_Random_device },
    /* Concurrency::details */
    { "?GetCurrentThreadId@platform@details@Concurrency@@YAJXZ", (void *)tt_Concurrency_GetCurrentThreadId },
    { "?GetNextAsyncId@platform@details@Concurrency@@YAIXZ", (void *)tt_Concurrency_GetNextAsyncId },
    { "?CaptureCallstack@platform@details@Concurrency@@YA_KPEAPEAX_K1@Z", (void *)tt_Concurrency_CaptureCallstack },
    { "?_Schedule_chore@details@Concurrency@@YAHPEAU_Threadpool_chore@12@@Z", (void *)tt_Schedule_chore },
    { "?_Reschedule_chore@details@Concurrency@@YAHPEBU_Threadpool_chore@12@@Z", (void *)tt_Reschedule_chore },
    { "?_Release_chore@details@Concurrency@@YAXPEAU_Threadpool_chore@12@@Z", (void *)tt_Release_chore },
    { "?_IsNonBlockingThread@_Task_impl_base@details@Concurrency@@SA_NXZ", (void *)tt_IsNonBlockingThread },
    { "?_LogCancelTask@_TaskEventLogger@details@Concurrency@@QEAAXXZ", (void *)tt_TaskEventLogger_log },
    { "?_LogScheduleTask@_TaskEventLogger@details@Concurrency@@QEAAX_N@Z", (void *)tt_TaskEventLogger_log_schedule },
    { "?_LogTaskCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ", (void *)tt_TaskEventLogger_log },
    { "?_LogTaskExecutionCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ", (void *)tt_TaskEventLogger_log },
    { "?_LogWorkItemCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ", (void *)tt_TaskEventLogger_log },
    { "?_LogWorkItemStarted@_TaskEventLogger@details@Concurrency@@QEAAXXZ", (void *)tt_TaskEventLogger_log },
    { "?ReportUnhandledError@_ExceptionHolder@details@Concurrency@@AEAAXXZ", (void *)tt_ExceptionHolder_ReportUnhandledError },
    { "?_ReportUnobservedException@details@Concurrency@@YAXXZ", (void *)tt_ReportUnobservedException },
    { "??0task_continuation_context@Concurrency@@AEAA@XZ", (void *)tt_task_continuation_context_ctor },
    { "?_Assign@_ContextCallback@details@Concurrency@@AEAAXPEAX@Z", (void *)tt_ContextCallback_Assign },
    { "?_Capture@_ContextCallback@details@Concurrency@@AEAAXXZ", (void *)tt_ContextCallback_Capture },
    { "?_Reset@_ContextCallback@details@Concurrency@@AEAAXXZ", (void *)tt_ContextCallback_Reset },
    { "?_IsCurrentOriginSTA@_ContextCallback@details@Concurrency@@CA_NXZ", (void *)tt_ContextCallback_IsCurrentOriginSTA },
    { "?_CallInContext@_ContextCallback@details@Concurrency@@QEBAXV?$function@$$A6AXXZ@std@@_N@Z", (void *)tt_ContextCallback_CallInContext },
    /* <ymath.h> */
    { "_Denorm", (void *)&tt_Denorm }, { "_Hugeval", (void *)&tt_Hugeval }, { "_Inf", (void *)&tt_Inf }, { "_Nan", (void *)&tt_Nan }, { "_Snan", (void *)&tt_Snan }, { "_FDenorm", (void *)&tt_FDenorm }, { "_FInf", (void *)&tt_FInf }, { "_FNan", (void *)&tt_FNan }, { "_FSnan", (void *)&tt_FSnan },
    { "_LDenorm", (void *)&tt_LDenorm }, { "_LInf", (void *)&tt_LInf }, { "_LNan", (void *)&tt_LNan }, { "_LSnan", (void *)&tt_LSnan }, { "?_BADOFF@std@@3_JB", (void *)&tt_BADOFF },
    U(Dtest), U(FDtest), U(LDtest), U(Exp), U(FExp), U(LExp), U(Cosh), U(FCosh), U(LCosh),
    U(Sinh), U(FSinh), U(LSinh),
    U(Stod), U(Stodx), U(Stof), U(Stofx), U(Stold), U(Stoldx), U(Stolx), U(Stoul), U(Stoulx),
    U(Stoll), U(Stollx), U(Stoull), U(Stoullx))
#endif
