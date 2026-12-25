/* MSVC-ABI C++ exceptions on x64 through Titania's builtin frame handlers (src/cxx_eh64.cpp), in both
 * formats: built by clang for x86_64-pc-windows-msvc (FH3, __CxxFrameHandler3) and rewritten to FH4
 * (__CxxFrameHandler4, compressed FuncInfo4, per-funclet and separated ip maps, continuation addresses) by
 * tests/fh4conv.py. The same objects link against msvcrt.dll (Titania's builtin handlers) or against
 * Microsoft's vcruntime140/vcruntime140_1 (tests/vcredist_native.sh), so both runtimes run the same code.
 * Each throw path is checked by its side effects: the catch reached, the value caught, which destructors
 * ran (and in which order, how often), the thrown object's lifetime.
 *   cxxeh64.exe           all checks, prints CXXEH64 OK
 *   cxxeh64.exe noexcept  a throw leaving a noexcept function: terminate (prints CXXEH64 TERMINATE)
 *   cxxeh64.exe dtorthrow a C++ exception leaving a destructor during unwinding: terminate
 *   cxxeh64.exe sehdtorthrow     the same with an __except below the destructor's frame
 *   cxxeh64.exe nesteddtorthrow  the same after a collided unwind inside the destructor
 *   cxxeh64.exe nxtry     a throw leaving a noexcept function that has a try block: terminate
 *   cxxeh64.exe copythrow a copy constructor that throws while the catch variable is made: terminate
 *   cxxeh64.exe left      catch blocks left by a structured exception or a longjmp (prints CXXEH64 LEFT OK)
 *   cxxeh64.exe used      what a throw and its catch use of the stack (x64, prints CXXEH64 USED OK)
 *   cxxeh64.exe jumps     destructors and copy constructors left without a return, stacks switched in them (prints CXXEH64 JUMPS OK)
 *   cxxeh64.exe ends      what ends the process, each in a process of its own (prints CXXEH64 ENDS OK)
 *   cxxeh64.exe stacks    catch blocks on several fibers and on stacks switched by hand (prints CXXEH64 STACKS OK)
 *   cxxeh64.exe unwindhook  a program's inline hook on ntdll!RtlUnwindEx runs for a catch and gets a CONTEXT (x64,
 *                           prints CXXEH64 UNWINDHOOK OK) */
extern "C" {
int __cdecl printf(const char *, ...);
void __cdecl free(void *);
void *__cdecl malloc(decltype(sizeof 0));
const char *__cdecl strstr(const char *, const char *);
typedef void (__cdecl *terminate_fn)(void);
terminate_fn __cdecl set_terminate(terminate_fn);
__declspec(dllimport) void __stdcall RaiseException(unsigned long, unsigned long, unsigned long, const unsigned long long *);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) const char *__stdcall GetCommandLineA(void);
__declspec(dllimport) int __stdcall EnumSystemLocalesEx(int (__stdcall *)(wchar_t *, unsigned long, decltype(sizeof 0)), unsigned long, decltype(sizeof 0), void *);
struct EXCEPTION_RECORD_ { unsigned long code, flags; EXCEPTION_RECORD_ *rec; void *addr; unsigned long n; decltype(sizeof 0) info[15]; };
void **__cdecl __current_exception(void);               /* vcruntime140's; x86 msvcrt.dll has none */
void **__cdecl __current_exception_context(void);
int *__cdecl __processing_throw(void);   /* what std::uncaught_exceptions reads */
#ifdef _WIN64
void __cdecl _CxxThrowException(void *, const void *);
#endif
}
extern "C" int __cdecl __std_type_info_compare(const void *, const void *);
extern "C" const void *type_info_vftable[2] __asm__("??_7type_info@@6B@") = { 0, 0 };
class type_info {
public:
    virtual ~type_info();
    bool operator==(const type_info &o) const { return __std_type_info_compare(&data, &o.data) == 0; }
private:
    mutable void *data; char name[1];
};
namespace std { using ::type_info; }
static int news, deletes;
void *operator new(decltype(sizeof 0) n) { news++; return malloc(n); }
void operator delete(void *p) { deletes++; free(p); }
void operator delete(void *p, decltype(sizeof 0)) { deletes++; free(p); }
extern "C" int _fltused = 0;
#define GetExceptionCode _exception_code
#define NOINLINE __declspec(noinline)

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

#include "cxxeh64.h"

/* ---- catch by type, base, reference, value, pointer, ellipsis; the thrown object's lifetime ---- */
static int thrower_dtors;
struct Local { ~Local() { thrower_dtors++; } };
static Derived g_derived(3);
static Multi g_multi;
NOINLINE void thrower(int kind)
{
    Local l;
    if (kind == 1) throw 42;
    if (kind == 2) throw Err(7);
    if (kind == 3) throw Derived(5);
    if (kind == 4) throw "text";
    if (kind == 5) throw &g_multi;                     /* a pointer: Base * at an offset inside Multi */
    if (kind == 6) throw 2.5;
}
static void catch_kinds()
{
    int v = 0;
    thrower_dtors = 0;
    try { thrower(1); } catch (int i) { v = i; }
    CHECK(v == 42 && thrower_dtors == 1);
    err_live = err_copies = 0;
    try { thrower(2); } catch (const Err &e) { v = e.code; CHECK(err_live == 1); }
    CHECK(v == 7 && err_copies == 0 && err_live == 0);   /* destroyed once, after the catch */
    try { thrower(2); } catch (Err e) { v = e.code; CHECK(err_live == 2); }
    CHECK(v == 1007 && err_copies == 1 && err_live == 0);
    try { thrower(3); } catch (Base &b) { v = b.b; }
    CHECK(v == 5);
    try { thrower(3); } catch (Other &) { v = -1; } catch (const Base *) { v = -2; } catch (Derived &d) { v = d.d; }
    CHECK(v == 10);                                       /* the first matching handler in order */
    try { thrower(4); } catch (const char *s) { v = s[0]; }
    CHECK(v == 't');
    try { thrower(5); } catch (Base *b) { v = (b == static_cast<Base *>(&g_multi) && (void *)b != (void *)&g_multi) ? 1 : -1; }
    CHECK(v == 1);                                        /* pointer adjusted to the base subobject */
    try { thrower(6); } catch (int) { v = -1; } catch (...) { v = 99; }
    CHECK(v == 99);
    try { thrower(6); } catch (double d) { v = (int)(d * 2); }
    CHECK(v == 5);
    try { try { thrower(1); } catch (Err &) { v = -1; } } catch (int i) { v = i + 1; }
    CHECK(v == 43);                                       /* no match inside: the outer try */
    CHECK(thrower_dtors == 10);
}

/* ---- rethrow, a new exception from a catch, nested try in a catch, locals of the enclosing scope ---- */
static int scope_dtors;
struct Scope { int tag; Scope(int t) : tag(t) {} ~Scope() { scope_dtors++; } };
NOINLINE int rethrow_it()
{
    Scope s(1);
    try { thrower(1); } catch (int) { Scope in(2); throw; }
    return 0;
}
NOINLINE int throw_from_catch()
{
    Scope s(1);
    try { Scope t(2); thrower(1); } catch (int) { Scope c(3); thrower(2); }
    return 0;
}
NOINLINE int nested_in_catch(int inner)
{
    Scope s(1);
    int r = 0;
    try { thrower(1); }
    catch (int i) {
        Scope c(2);
        try { Scope d(3); thrower(inner); } catch (Err &e) { r = i + e.code; } catch (int j) { r = i * 1000 + j; }
        r += 100;
    }
    return r;
}
/* "throw;" outside the lexical catch, in a function the catch calls (the usual exception-to-error mapper) */
NOINLINE int classify()
{
    try { throw; } catch (Err &e) { return e.code; } catch (int i) { return i; } catch (...) { return -1; }
}
NOINLINE void classify_rethrow()
{
    try { throw; } catch (Err &) { throw; }
}
/* catch blocks running at once, each inside the one before (bug: terminate at the 25th); the innermost sees every
 * object alive, each is destroyed once when its catch ends */
NOINLINE int deep_catch(int n)
{
    try { thrower(2); } catch (Err &e) { return n ? deep_catch(n - 1) + e.code - 6 : err_live; }
    return -1;
}
static void rethrows()
{
    int v = 0;
    scope_dtors = 0;
    try { rethrow_it(); } catch (int i) { v = i; }
    CHECK(v == 42 && scope_dtors == 2);
    scope_dtors = 0; err_live = 0;
    try { throw_from_catch(); } catch (int) { v = -1; } catch (Err &e) { v = e.code; CHECK(err_live == 1); }
    CHECK(v == 7 && scope_dtors == 3 && err_live == 0);  /* s, t, c each once (the int is gone) */
    scope_dtors = 0;
    CHECK(nested_in_catch(2) == 149 && scope_dtors == 3);
    scope_dtors = 0;
    CHECK(nested_in_catch(1) == 42142 && scope_dtors == 3);
    scope_dtors = 0;                                      /* the nested throw is not caught inside */
    try { nested_in_catch(3); } catch (Base &b) { v = b.b; }
    CHECK(v == 5 && scope_dtors == 3);
    err_live = 0;
    try { thrower(2); } catch (...) { v = classify(); CHECK(err_live == 1); }   /* the inner catch must not destroy it */
    CHECK(v == 7 && err_live == 0);
    try { thrower(1); } catch (...) { v = classify() + classify(); }
    CHECK(v == 84);
    err_live = 0;                                         /* rethrown again past the first catch: still alive there */
    try { try { thrower(2); } catch (...) { classify(); classify_rethrow(); } } catch (Err &e) { v = e.code; CHECK(err_live == 1); }
    CHECK(v == 7 && err_live == 0);
    int n = 0;                                            /* many throws: no growth in catch bookkeeping */
    for (int i = 0; i < 300; i++) { try { rethrow_it(); } catch (int) { n++; } }
    CHECK(n == 300);
    err_live = 0;
    CHECK(deep_catch(40) == 41 + 40 && err_live == 0);
    CHECK(deep_catch(3) == 4 + 3 && err_live == 0);   /* the deep entries were released */
}

/* ---- partially constructed objects: members, arrays, new ---- */
static int order[256], norder;
struct S {
    int i;
    S(int v, int fail) : i(v) { if (v == fail) throw v; }
    NOINLINE ~S() { if (norder < 256) order[norder++] = i; }   /* a call: FH4 DtorWithObj entries (fh4sep) */
};
struct Whole {
    S a, b, c, d;
    Whole(int fail) : a(1, fail), b(2, fail), c(3, fail), d(4, fail) {}
};
struct WithBody : S {
    S m;
    WithBody(int fail) : S(10, fail), m(11, fail) { if (fail == 12) throw 12; }
};
static void partial()
{
    int v = 0;
    norder = 0;
    try { Whole w(3); } catch (int i) { v = i; }
    CHECK(v == 3 && norder == 2 && order[0] == 2 && order[1] == 1);
    norder = 0;
    try { WithBody w(12); } catch (int i) { v = i; }      /* the body throws: members, then the base */
    CHECK(v == 12 && norder == 2 && order[0] == 11 && order[1] == 10);
    norder = 0; news = deletes = 0;
    try { Whole *p = new Whole(4); delete p; } catch (int i) { v = i; }
    CHECK(v == 4 && norder == 3 && order[0] == 3 && news == 1 && deletes == 1);   /* the storage is freed */
    norder = 0;
    try { struct Arr { S s[6]; Arr() : s{ {0, 4}, {1, 4}, {2, 4}, {3, 4}, {4, 4}, {5, 4} } {} } a; } catch (int i) { v = i; }
    CHECK(v == 4 && norder == 4 && order[0] == 3 && order[3] == 0);
}

/* ---- many states: FH4 encodes them (and the ip map deltas) in two bytes ---- */
#define S5(p, n) S p##0(n + 0, at), p##1(n + 1, at), p##2(n + 2, at), p##3(n + 3, at), p##4(n + 4, at);
#define S25(p, n) S5(p##a, n) S5(p##b, n + 5) S5(p##c, n + 10) S5(p##d, n + 15) S5(p##e, n + 20)
NOINLINE int many(int at)
{
    int r = -1;
    try {
        S25(a, 0) S25(b, 25) S25(c, 50) S25(d, 75) S25(e, 100) S25(f, 125) S25(g, 150)
        r = 1000;
    } catch (int i) { r = i; }
    return r;
}
static void many_states()
{
    for (int at = 0; at <= 175; at += 35) {
        norder = 0;
        int r = many(at), ok = 1;
        int want = at < 175 ? at : 175;                   /* 175: nothing throws, all 175 destroyed normally */
        for (int k = 0; k < norder && k < want; k++) ok &= order[k] == want - 1 - k;
        CHECK(r == (at < 175 ? at : 1000) && norder == want && ok);
    }
}

/* ---- continuation addresses: a catch that returns from the function or falls through ---- */
NOINLINE int two_ways(int kind)
{
    int r = 0;
    try { thrower(kind); }
    catch (int v) { if (v == 42 && kind == 1) return 10; r = 20; }
    catch (...) { r = 30; }
    return r + 1;
}
NOINLINE int in_loop(int n)
{
    int r = 0, errs = 0;
    for (int i = 0; i < n; i++) {
        try { thrower(i % 3 == 0 ? 1 : 2); } catch (int) { r += 1; continue; } catch (Err &) { if (++errs == 5) break; r += 100; }
        r += 10000;
    }
    return r;
}
static void continuations()
{
    CHECK(two_ways(1) == 10);
    CHECK(two_ways(2) == 31);
    CHECK(in_loop(4) == 2 + 200 + 20000);                 /* 0,3: int (continue); 1,2: Err (falls through) */
    CHECK(in_loop(12) == 3 + 400 + 40000);                /* the fifth Err (i = 7) breaks out of the loop */
}

/* ---- the current exception, uncaught exceptions, exception_ptr's primitives ---- */
static int unc_in_dtor = -1;
struct Probe { ~Probe() { unc_in_dtor = *__processing_throw(); } };
NOINLINE void probe_throw() { Probe p; thrower(1); }
static void current()
{
    int v = 0;
    try { probe_throw(); }
    catch (int i) {
#ifdef _WIN64
        EXCEPTION_RECORD_ *r = *(EXCEPTION_RECORD_ **)__current_exception();
        v = r && r->code == 0xE06D7363 && r->n >= 4 && *(int *)r->info[1] == i && *__current_exception_context() ? i : -1;
#else
        v = i;
#endif
        CHECK(*__processing_throw() == 0);
    }
    CHECK(v == 42 && unc_in_dtor == 1);
#ifdef _WIN64
    /* std::rethrow_exception: msvcp140 keeps a copy of the object and throws it with its ThrowInfo */
    Err *saved = nullptr; const void *info = nullptr;
    err_live = 0;
    try { thrower(2); }
    catch (Err &e) {
        EXCEPTION_RECORD_ *r = *(EXCEPTION_RECORD_ **)__current_exception();
        saved = new Err(e); info = (const void *)r->info[2];
    }
    CHECK(saved && info && err_live == 1);
    v = 0;
    try { _CxxThrowException(saved, info); } catch (Err &e) { v = e.code; CHECK(&e == saved); }
    CHECK(v == 1007 && err_live == 0);                    /* the runtime destroyed it with ThrowInfo's destructor */
    operator delete(saved);
#endif
}

/* ---- exceptions across a DLL boundary ---- */
extern "C" __declspec(dllimport) void dll_throw(int kind);
extern "C" __declspec(dllimport) int dll_call(void (*cb)(int), int kind);
extern "C" __declspec(dllimport) int dll_dtors(void);
static void cb(int kind) { Local l; if (kind == 1) throw Err(1); if (kind == 2) throw Derived(8); }
static void across_dlls()
{
    int v = 0, d0 = dll_dtors();
    try { dll_throw(1); } catch (Base &b) { v = b.b; }   /* DLL's Derived (its own type descriptors), caught by Base & */
    CHECK(v == 21 && dll_dtors() == d0 + 1);
    try { dll_throw(2); } catch (int i) { v = i; }
    CHECK(v == 22 && dll_dtors() == d0 + 2);
    err_live = 0;
    try { v = dll_call(cb, 1); } catch (Err &e) { v = e.code; }   /* through the DLL's frames */
    CHECK(v == 1 && dll_dtors() == d0 + 3 && err_live == 0);
    v = dll_call(cb, 2);                                  /* the DLL catches the program's Derived */
    CHECK(v == 16 && dll_dtors() == d0 + 4);
    CHECK(dll_call(cb, 0) == -1);
}

/* ---- through an API's frames: a callback throws, the caller of the API catches (bug, x64: the process ended) ---- */
static int locale_calls, locale_nested;
static int __stdcall on_locale(wchar_t *, unsigned long, decltype(sizeof 0) kind)
{
    Local l;
    locale_calls++;
    if (kind == 1) throw Err(3);
    if (kind == 2) {                                      /* API in API: caught in the outer callback, then thrown on */
        try { EnumSystemLocalesEx(on_locale, 0, 1, nullptr); } catch (Err &e) { locale_nested = e.code; throw; }
    }
    return 0;
}
static void across_api()
{
    for (int kind = 1; kind <= 2; kind++) {
        int v = 0, d0 = thrower_dtors;
        err_live = 0; locale_calls = 0;
        try { EnumSystemLocalesEx(on_locale, 0, (unsigned)kind, nullptr); } catch (Err &e) { v = e.code; }
        CHECK(v == 3 && err_live == 0);
        CHECK(locale_calls == kind && thrower_dtors == d0 + kind);
    }
    CHECK(locale_nested == 3);
    locale_calls = 0;
    CHECK(EnumSystemLocalesEx(on_locale, 0, 0, nullptr) && locale_calls == 1);
}

extern "C" int eha_collided(void);   /* tests/cxxeh64_eha.cpp (/EHa) */
NOINLINE void thrower(int kind);

/* ---- a destructor running during unwinding throws and catches inside itself: no terminate ---- */
static int dtor_inner;
struct CatchInDtor { ~CatchInDtor() { try { thrower(2); } catch (Err &e) { dtor_inner += e.code; } } };
NOINLINE void catch_in_dtor() { CatchInDtor c; thrower(1); }
static void dtor_catches()
{
    int v = 0;
    dtor_inner = 0; err_live = 0;
    try { catch_in_dtor(); } catch (int i) { v = i; }
    CHECK(v == 42 && dtor_inner == 7 && err_live == 0);
}

/* ---- /EHs: an SEH exception leaving a destructor during a C++ unwind, caught by an __except further out;
 * the next throw is caught as usual (bug: the /EHs frame kept its unwind mark: terminate) ---- */
struct RaiseS { ~RaiseS() noexcept(false) { RaiseException(0xE0001237, 0, 0, nullptr); } };
NOINLINE void ehs_inner() { RaiseS r; thrower(1); }
NOINLINE int ehs_mid() { __try { ehs_inner(); } __except (GetExceptionCode() == 0xE0001237) { return 1; } return 0; }
static void ehs_collided()
{
    int v = 0, r = 0;
    try { r = ehs_mid(); } catch (int) { v = -1; }
    CHECK(r == 1 && v == 0);
    try { throw 2; } catch (int i) { v = i; }
    CHECK(v == 2);
}

/* ---- terminate cases (separate runs) ---- */
static void __cdecl on_terminate(void)
{
    printf("CXXEH64 TERMINATE %d\n", thrower_dtors);
    ExitProcess(fails ? 1 : 3);
}
NOINLINE void nx_leak() noexcept { Local l; thrower(1); }
struct ThrowInDtor { ~ThrowInDtor() noexcept(false) { throw 5; } };
NOINLINE void dtor_throw() { ThrowInDtor t; thrower(1); }
/* the frames between the throw and the destructor's function: an __except there that accepts the destructor's
 * throw (bug: it caught it) */
static int dtor_armed;
struct ArmThrow { ~ArmThrow() noexcept(false) { dtor_armed = 1; throw 5; } };
NOINLINE void throw_plain() { throw 1; }
NOINLINE void seh_between()
{
    __try { throw_plain(); } __except (dtor_armed) { printf("FAIL: an __except caught a throw from a destructor during unwinding\n"); }
}
NOINLINE void seh_dtor_throw() { ArmThrow t; seh_between(); }
/* the destructor's own unwind collides (its destructor raises, an __except in the destructor catches), then
 * it throws: the collision ends only the inner unwind's mark (bug: it ended both, the catch took the throw) */
struct RaiseN { ~RaiseN() noexcept(false) { RaiseException(0xE0001238, 0, 0, nullptr); } };
NOINLINE void raise_n() { RaiseN r; thrower(1); }
NOINLINE void raise_n_mid() { __try { raise_n(); } __except (GetExceptionCode() == 0xE0001238) {} }
struct NestedThenThrow { ~NestedThenThrow() noexcept(false) { try { raise_n_mid(); } catch (int) {} throw 6; } };
NOINLINE void nested_dtor_throw() { NestedThenThrow n; thrower(1); }

/* a throw with no API in between does not search the runtime's own frames (bug, x64: it took 2.4 to 3.3 times as long) */
extern "C" __declspec(dllimport) void *__stdcall GetModuleHandleA(const char *);
extern "C" __declspec(dllimport) void *__stdcall GetProcAddress(void *, const char *);
static void no_walks()
{
    auto walks = (unsigned long (__stdcall *)(void *, void *, unsigned long))GetProcAddress(GetModuleHandleA("kernel32"), "TitaniaSehGuardTest");
    if (sizeof(void *) != 8 || !walks) return;                /* i386 has no such search */
    unsigned long before = walks(nullptr, nullptr, 0x7E57000A);
    int n = 0;
    for (int i = 0; i < 4; i++) { try { Local l; Err e(i); try { thrower(1); } catch (int) { throw; } } catch (int) { n++; } }
    CHECK(n == 4 && walks(nullptr, nullptr, 0x7E57000A) == before);
    try { EnumSystemLocalesEx(on_locale, 0, 1, nullptr); } catch (Err &) { n++; }
    CHECK(n == 5 && walks(nullptr, nullptr, 0x7E57000A) > before);
}

/* ---- catch blocks on more than one stack: fibers, and stacks a coroutine library switches itself with the TEB's bounds.
 * What a catch block holds lives until that block ends, whatever other stacks throw, catch and finish meanwhile (EHR-3: a catch
 * at a higher address, or one that ended, destroyed it); on a fiber "throw;" and the translator are that fiber's own (FSB-1) ---- */
extern "C" {
__declspec(dllimport) void *__stdcall ConvertThreadToFiber(void *);
__declspec(dllimport) void *__stdcall CreateFiber(decltype(sizeof 0), void (__stdcall *)(void *), void *);
__declspec(dllimport) void __stdcall SwitchToFiber(void *);
__declspec(dllimport) void __stdcall DeleteFiber(void *);
__declspec(dllimport) void *__stdcall VirtualAlloc(void *, decltype(sizeof 0), unsigned long, unsigned long);
void __cdecl hand_switch(void **save, void *to);
}
#ifdef _WIN64
#define TEB_AT(x64, x86) (*(void *__attribute__((address_space(256))) *)(x64))
__asm__(".globl hand_switch\nhand_switch:\n"
        "    pushq %rbp\n    pushq %rbx\n    pushq %rsi\n    pushq %rdi\n    pushq %r12\n    pushq %r13\n    pushq %r14\n    pushq %r15\n"
        "    movq %rsp, (%rcx)\n    movq %rdx, %rsp\n"
        "    popq %r15\n    popq %r14\n    popq %r13\n    popq %r12\n    popq %rdi\n    popq %rsi\n    popq %rbx\n    popq %rbp\n    retq\n");
enum { SAVED_REGS = 8 };
#else
#define TEB_AT(x64, x86) (*(void *__attribute__((address_space(257))) *)(x86))
__asm__(".globl _hand_switch\n_hand_switch:\n"
        "    movl 4(%esp), %eax\n    movl 8(%esp), %edx\n    pushl %ebp\n    pushl %ebx\n    pushl %esi\n    pushl %edi\n"
        "    movl %esp, (%eax)\n    movl %edx, %esp\n    popl %edi\n    popl %esi\n    popl %ebx\n    popl %ebp\n    retl\n");
enum { SAVED_REGS = 4 };
#endif
struct Stack { void *sp, *base, *limit, *dealloc, *chain, *fib; };
static Stack on_main, on[2];
static bool by_hand;
static int steps[2];
static void go(Stack &from, Stack &to)
{
    if (!by_hand) { SwitchToFiber(to.fib); return; }
    from.base = TEB_AT(8, 4); from.limit = TEB_AT(0x10, 8); from.dealloc = TEB_AT(0x1478, 0xE0C);
    if (sizeof(void *) == 4) { from.chain = TEB_AT(0, 0); TEB_AT(0, 0) = to.chain; }
    TEB_AT(8, 4) = to.base; TEB_AT(0x10, 8) = to.limit; TEB_AT(0x1478, 0xE0C) = to.dealloc;
    hand_switch(&from.sp, to.sp);
}
typedef void *(__cdecl *translator_fn)(void *);
static translator_fn translator;
NOINLINE void hold(int k)
{
    try { throw Err(10 + k); } catch (Err &e) {
        steps[k] = 1;
        go(on[k], on_main);
        CHECK(e.code == 10 + k);
        if (!by_hand) {                                       /* (a stack switched by hand shares the thread's current exception) */
            try { throw; } catch (Err &again) { CHECK(&again == &e && again.code == 10 + k); }
            go(on[k], on_main);
        }
        steps[k] = 2;
    }
    steps[k] = 3;
}
static void __stdcall on_stack_of(void *p)
{
    int k = (int)(decltype(sizeof 0))p;
    if (!by_hand) CHECK(!translator((void *)(decltype(sizeof 0))(0x1000 + k)));   /* a new fiber has none (recorded: sweep299) */
    hold(k);
    if (!by_hand) CHECK(translator(nullptr) == (void *)(decltype(sizeof 0))(0x1000 + k));
    for (;;) go(on[k], on_main);
}
static void __cdecl hand_entry(void);
static int entry_k;
static void __cdecl hand_entry(void) { on_stack_of((void *)(decltype(sizeof 0))entry_k); }
/* first: which one catches first (by hand: 0 has the lower address). The other one ends first or last */
static void two_stacks(int first, int ends)
{
    enum { SIZE = 0x40000 };
    static char *room;
    int second = !first;
    err_live = 0; steps[0] = steps[1] = 0;
    if (by_hand && !room) room = (char *)VirtualAlloc(nullptr, 2 * SIZE, 0x3000, 4);
    for (int k = 0; k < 2; k++) {
        if (!by_hand) { on[k].fib = CreateFiber(0, on_stack_of, (void *)(decltype(sizeof 0))k); continue; }
        void **sp = (void **)(room + (k + 1) * SIZE) - 16 + 1;   /* at the entry as after a call: 8 mod 16, 12 mod 16 */
        if (sizeof(void *) == 4) sp += 2;
        *--sp = (void *)hand_entry;
        for (int i = 0; i < SAVED_REGS; i++) *--sp = nullptr;
        on[k] = { sp, room + (k + 1) * SIZE, room + k * SIZE, room + k * SIZE, (void *)~(decltype(sizeof 0))0, nullptr };
    }
    entry_k = first; go(on_main, on[first]);
    CHECK(err_live == 1 && steps[first] == 1);
    entry_k = second; go(on_main, on[second]);
    CHECK(err_live == 2 && steps[second] == 1);
    try { throw 7; } catch (int i) { CHECK(i == 7 && err_live == 2); }
    CHECK(err_live == 2);
    if (!by_hand) { go(on_main, on[first]); go(on_main, on[second]); CHECK(err_live == 2); }   /* both have thrown theirs again */
    go(on_main, on[ends]);
    CHECK(err_live == 1 && steps[ends] == 3 && steps[!ends] == 1);
    go(on_main, on[!ends]);
    CHECK(err_live == 0 && steps[!ends] == 3);
    if (!by_hand) for (int k = 0; k < 2; k++) DeleteFiber(on[k].fib);
}
/* What fibers that caught something once take from the address space: no more with a translator set on the thread's own fiber
 * (FIR-2: each got a table of catch blocks of its own, x86 448 KB, x64 6 MB) */
extern "C" __declspec(dllimport) int __stdcall GlobalMemoryStatusEx(void *);
static unsigned long long room_left()
{
    struct { unsigned long size, load; unsigned long long n[7]; } m = { sizeof m, 0, {} };
    CHECK(GlobalMemoryStatusEx(&m));
    return m.n[5];                                            /* ullAvailVirtual */
}
static void __stdcall catch_once(void *) { int v = 0; try { thrower(1); } catch (int i) { v = i; } CHECK(v == 42); for (;;) SwitchToFiber(on_main.fib); }
static unsigned long long taken_by_fibers()
{
    void *f[100];
    unsigned long long before = room_left(), after;
    for (void *&p : f) { p = CreateFiber(0, catch_once, nullptr); CHECK(p); if (p) SwitchToFiber(p); }
    after = room_left();
    for (void *p : f) if (p) DeleteFiber(p);
    return before - after;
}
static void stacks()
{
    translator = (translator_fn)GetProcAddress(GetModuleHandleA("msvcrt"), sizeof(void *) == 8 ? "?_set_se_translator@@YAP6AXIPEAU_EXCEPTION_POINTERS@@@ZP6AXI0@Z@Z"
                                                                                             : "?_set_se_translator@@YAP6AXIPAU_EXCEPTION_POINTERS@@@ZP6AXI0@Z@Z");
    on_main.fib = ConvertThreadToFiber(nullptr);
    CHECK(translator && on_main.fib);
    if (!translator || !on_main.fib) return;
    for (int i = 0; i < 4; i++) {
        translator((void *)0x2222);
        two_stacks(i & 1, i >> 1);
        CHECK(translator(nullptr) == (void *)0x2222);
    }
    by_hand = true;
    for (int i = 0; i < 4; i++) two_stacks(i & 1, i >> 1);
    /* a fiber deleted inside its catch block leaves nothing on this one */
    by_hand = false;
    on[0].fib = CreateFiber(0, on_stack_of, nullptr);
    go(on_main, on[0]);
    DeleteFiber(on[0].fib);
    int v = 0;
    try { try { throw 3; } catch (int) { throw; } } catch (int i) { v = i; }
    CHECK(v == 3);
    taken_by_fibers();
    unsigned long long without = taken_by_fibers();
    translator((void *)0x2222);
    unsigned long long with = taken_by_fibers();
    CHECK(translator(nullptr) == (void *)0x2222);
    if (without < 100 * 0x100000 || with > without + 0x400000) printf("100 fibers: %llu KB, with a translator %llu KB\n", without >> 10, with >> 10);
    CHECK(without >= 100 * 0x100000 && with <= without + 0x400000);
}

/* noexcept holds when the function has a try block that does not catch it (EHR-10) */
NOINLINE void nx_try() noexcept { Local l; try { thrower(6); } catch (int) { printf("FAIL: a double caught as int\n"); } }
/* a copy constructor that throws while the catch variable is made (EHR-9), also with an exception that it catches itself */
struct CopyThrows { int v; CopyThrows(int i) : v(i) {} CopyThrows(const CopyThrows &o) : v(o.v) { try { thrower(1); } catch (int i) { v += i; } if (v != 43) throw 5; } };
NOINLINE void copy_throws(int v) { try { throw CopyThrows(v); } catch (CopyThrows c) { CHECK(c.v == 43); } }

/* ---- a catch block left by what no C++ handler takes: its object is destroyed then, once, while its memory is there (FIS-3, x64: at the
 * next catch, on a stack used for something else by then) ---- */
extern "C" int __cdecl _setjmp(void *);
extern "C" __declspec(noreturn) void __cdecl longjmp(void *, int);
extern "C" int eha_left(void);
alignas(16) static char jump[256];
static int held_live, held_dead;                          /* held_dead: destroyed in memory that is no object any more */
struct Held { int tag; Held() : tag(0x1440) { held_live++; } Held(const Held &) : tag(0x1440) { held_live++; } ~Held() { if (tag != 0x1440) held_dead++; tag = 0; held_live--; } };
static bool by_jump;
NOINLINE void leave() { if (by_jump) longjmp(jump, 1); RaiseException(0xE000123A, 0, 0, nullptr); }
NOINLINE void leave_catch() { try { throw Held(); } catch (Held &h) { leave(); h.tag = 1; } }
NOINLINE void leave_two() { Local l; try { throw Held(); } catch (Held &h) { leave_catch(); h.tag = 1; } }
NOINLINE void leave_nested() { try { throw Held(); } catch (Held &h) { Local l; try { throw Held(); } catch (Held &) { leave(); } h.tag = 1; } }
NOINLINE int left_by_raise(void (*f)()) { __try { f(); } __except (GetExceptionCode() == 0xE000123A) { return held_live; } return -1; }
NOINLINE void leave_inner() { try { throw Held(); } catch (Held &h) { if (!by_jump) CHECK(left_by_raise(leave_catch) == 1); CHECK(h.tag == 0x1440); } leave(); }
NOINLINE int left_by_jump(void (*f)()) { if (_setjmp(jump)) return held_live; f(); return -1; }
NOINLINE void jump_back() { longjmp(jump, 1); }
NOINLINE int jump_same() { if (_setjmp(jump)) return held_live; try { throw Held(); } catch (Held &) { longjmp(jump, 1); } return -1; }
/* A jump inside the catch block, x64: setjmp names the frame it is told. cl tells the catch block's own: the jump leaves nothing, the
 * object stays (recorded: run27 longjmp_to_a_setjmp_in_the_catch_block.by_reference, cl_*). (By a pointer: clang's _setjmp has its own idea) */
static int (__cdecl *set_jump)(void *, void *);
#ifdef _WIN64
NOINLINE int jump_inside()
{
    try { throw Held(); } catch (Held &h) { volatile int n = 0; void *own; __asm__ volatile("movq %%rsp, %0" : "=r"(own)); set_jump(jump, own); if (!n++) jump_back(); CHECK(n == 2 && held_live == 1 && h.tag == 0x1440); }
    return held_live;
}
#endif
/* clang tells the function's frame (x64), and x86 has one registration for both: the process ends (cxxeh64.exe ends) */
static void inside_ends(int live, int tag, int n)
{
    if (sizeof(void *) == 4) { printf("FAIL ends: the jump came back\n"); ExitProcess(1); }
    if (n != 2 || held_live != live || tag != (live ? 0x1440 : 0)) { printf("FAIL ends: %d live, tag %#x after the jump\n", held_live, tag); ExitProcess(1); }
}
NOINLINE void jump_inside_ref() { try { throw Held(); } catch (Held &h) { volatile int n = 0; _setjmp(jump); if (!n++) jump_back(); inside_ends(0, h.tag, n); } }
static int fh4;                                           /* the jump destroys the copy, too (Microsoft's vcruntime140_1, run on Titania; no compiler makes such tables) */
NOINLINE void jump_inside_value() { try { throw Held(); } catch (Held h) { volatile int n = 0; _setjmp(jump); if (!n++) jump_back(); inside_ends(!fh4, h.tag, n); } }
NOINLINE void jump_then_catch()                           /* a jump out of a catch block into its own function, which catches again (EHV-1, x86: on the dead block's stack) */
{
    volatile int n = 0;
    try {
        if (_setjmp(jump)) {} else { n = 1; try { throw Held(); } catch (Held &) { jump_back(); } }
        if (n < 2) { n = 2; throw 7; }
    } catch (int i) { CHECK(i == 7); n = n + 1; }
    CHECK(n == 3 && held_live == 0 && held_dead == 0);
}
NOINLINE void catch_nested() { int v = 0; try { try { throw 8; } catch (int) { throw; } } catch (int i) { v = i; } CHECK(v == 8); }
NOINLINE int again_inside()                               /* thrown again and caught inside the catch block (FIR-4, FH4: the outer one lost it) */
{
    try { throw Held(); } catch (Held &h) { Local l; try { throw; } catch (Held &a) { CHECK(&a == &h); } CHECK(held_live == 1 && h.tag == 0x1440); }
    return held_live;
}
NOINLINE void scribble(int n = 40) { volatile char b[0x700]; for (int i = 0; i < (int)sizeof b; i++) b[i] = 1; if (n) scribble(n - 1); b[0] = 1; }
static void left()
{
    void (*const f[])() = { leave_catch, leave_two, leave_nested, leave_inner };
    CHECK(again_inside() == 0);
    set_jump = (int (__cdecl *)(void *, void *))GetProcAddress(GetModuleHandleA("msvcrt"), "_setjmp");
#ifndef _WIN64
    int (*const jump_inside)() = nullptr;                     /* ends the process */
#endif
    for (int i = 0; i < (sizeof(void *) == 8 ? 10 : 9); i++) {
        by_jump = i & 4; held_live = held_dead = 0;
        int live = i == 9 ? jump_inside() : i == 8 ? jump_same() : (by_jump ? left_by_jump : left_by_raise)(f[i & 3]);
        scribble();
        int v = 0;
        try { throw 2; } catch (int n) { v = n; }
        if (live || held_live || held_dead || v != 2) printf("FAIL left %d: %d live after it, %d after the next catch, %d destroyed on dead stack, caught %d\n", i, live, held_live, held_dead, v), fails++;
    }
    held_live = held_dead = 0; jump_then_catch(); catch_nested();
    by_jump = false;
    fails += eha_left();
}

/* ---- destructors during unwinding and copy constructors of catch variables that do not return: later exceptions are caught as
 * usual, whoever took this one (FIR-1, FIR-6, FIS-1, FIS-2: what the handler had noted for the call outlived it) ---- */
extern "C" int eha_jumps(void);
struct JumpDtor { ~JumpDtor() noexcept(false) { longjmp(jump, 1); } };
struct JumpCopy { JumpCopy() {} JumpCopy(const JumpCopy &) { longjmp(jump, 1); } };
NOINLINE void jump_dtor() { JumpDtor d; thrower(1); }
NOINLINE void throw_jump_copy() { throw JumpCopy(); }
NOINLINE void dtor_jumps() { try { jump_dtor(); } catch (int) { CHECK(false); } }
NOINLINE void copy_jumps() { try { throw_jump_copy(); } catch (JumpCopy c) { CHECK(false); } }
NOINLINE int jump_to(void (*f)()) { if (_setjmp(jump)) return 1; f(); return 0; }
NOINLINE int dtor_same_jump() { if (_setjmp(jump)) return 1; try { jump_dtor(); } catch (int) {} return 0; }
NOINLINE int copy_same_jump() { if (_setjmp(jump)) return 1; try { throw_jump_copy(); } catch (JumpCopy c) {} return 0; }
NOINLINE int plain_seh() { __try { leave(); } __except (1) { return 1; } return 0; }
NOINLINE int plain_catch() { try { thrower(1); } catch (int i) { return i == 42; } return 0; }
NOINLINE int deeper(int (*f)(), int n = 4) { volatile char r[0x1000]; r[0] = 1; int v = n ? deeper(f, n - 1) : f(); r[1] = r[0]; return v; }
static void as_usual(int what)
{
    scribble();
    int a = plain_seh(), b = plain_catch(), c = deeper(plain_seh), d = deeper(plain_catch);
    if (!(a && b && c && d)) printf("FAIL jumps %d: %d %d %d %d\n", what, a, b, c, d), fails++;
}
/* the call switches by hand to a stack at a higher address, where exceptions are caught, and returns */
static Stack work, upper;
static int upper_ok, work_ok, work_kind;
struct SwitchDtor { ~SwitchDtor() noexcept(false) { go(work, upper); } };
struct SwitchCopy { SwitchCopy() {} SwitchCopy(const SwitchCopy &) { go(work, upper); } };
NOINLINE void switch_dtor() { SwitchDtor d; thrower(1); }
NOINLINE void throw_switch_copy() { throw SwitchCopy(); }
NOINLINE int switches(int dtor) { try { if (dtor) switch_dtor(); else throw_switch_copy(); } catch (SwitchCopy c) { return 1; } catch (int) { return 1; } return 0; }
static void __cdecl on_upper(void) { for (;;) { upper_ok += plain_catch() + plain_seh(); go(upper, work); } }
static void __cdecl on_work(void) { for (;;) { work_ok += switches(work_kind); go(work, on_main); } }
static Stack stack_at(char *room, int size, void (__cdecl *f)(void))
{
    void **sp = (void **)(room + size) - 16 + 1;           /* as two_stacks */
    if (sizeof(void *) == 4) sp += 2;
    *--sp = (void *)f;
    for (int i = 0; i < SAVED_REGS; i++) *--sp = nullptr;
    return { sp, room + size, room, room, (void *)~(decltype(sizeof 0))0, nullptr };
}
/* what a copy constructor of a catch variable handles itself, and what the system does with exceptions of its own, does not leave it */
extern "C" __declspec(dllimport) void __stdcall OutputDebugStringA(const char *);
extern "C" __declspec(dllimport) int __stdcall IsBadReadPtr(const void *, decltype(sizeof 0));
extern "C" __declspec(dllimport) int __stdcall lstrlenA(const char *);
static int handled;
NOINLINE void handles() { __try { leave(); } __except (1) { handled++; } OutputDebugStringA("copied\n"); handled += IsBadReadPtr((void *)16, 1) != 0; handled += lstrlenA((const char *)16) == 0; }
struct CopyHandles { CopyHandles() {} CopyHandles(const CopyHandles &) { handles(); } };
NOINLINE void copy_handles() { int v = 0; by_jump = false; handled = 0; try { throw CopyHandles(); } catch (CopyHandles c) { v = 1; } CHECK(v && handled == 3); }
static void jumps()
{
    CHECK(jump_to(dtor_jumps)); as_usual(0);
    CHECK(jump_to(copy_jumps)); as_usual(1);
    CHECK(dtor_same_jump()); as_usual(2);
    CHECK(copy_same_jump()); as_usual(3);
    fails += eha_jumps(); as_usual(4);
    copy_handles(); as_usual(6);
    char *room = (char *)VirtualAlloc(nullptr, 0x80000, 0x3000, 4);
    work = stack_at(room, 0x40000, on_work);
    upper = stack_at(room + 0x40000, 0x40000, on_upper);
    by_hand = true;
    for (work_kind = 0; work_kind < 2; work_kind++) {
        go(on_main, work);
        CHECK(work_ok == work_kind + 1 && upper_ok == 2 * (work_kind + 1));
    }
    as_usual(5);
}

#ifdef _WIN64
/* SE-4: a mark on the stack below, downwards as its guard page asks, and how much of it a throw writes over */
typedef unsigned long long addr_t;   /* (addresses as numbers: clang drops what goes outside an object) */
__declspec(noinline) static void mark(void)
{
    const addr_t top = (addr_t)__builtin_frame_address(0) - 512;
    for (addr_t p = top; p > top - 100000; p--) *(volatile unsigned char *)p = 0xA5;
}
static addr_t used_from;
__declspec(noinline) static void throw_here(void) { used_from = (addr_t)__builtin_frame_address(0); throw 1; }
__declspec(noinline) static int stack_used(void)
{
    int got = 0;
    mark();
    addr_t p = (addr_t)__builtin_frame_address(0) - 90000;
    try { throw_here(); } catch (int v) { got = v; }
    while (*(volatile unsigned char *)p == 0xA5) p++;
    return got == 1 ? (int)(used_from - p) : 0;
}
#endif

/* ---- what ends the process: with msvcrt.dll exit code 3, after the program's terminate handler if it has one (recorded on Windows 11
 * 26100: run27, sweep416, rows q1440.eh*.*_msvcrt of copy_raises_E0001239, copy_faults, copy_throws_5 and
 * longjmp_to_a_setjmp_in_the_catch_block; EMR-2, EMR-3, EMR-8) ---- */
extern "C" {
void eha_ends(int which);                                 /* 0 to 6 */
__declspec(dllimport) unsigned long __stdcall GetModuleFileNameA(void *, char *, unsigned long);
__declspec(dllimport) int __stdcall CreateProcessA(const char *, char *, void *, void *, int, unsigned long, void *, const char *, void *, void **);
__declspec(dllimport) unsigned long __stdcall WaitForSingleObject(void *, unsigned long);
__declspec(dllimport) int __stdcall GetExitCodeProcess(void *, unsigned long *);
}
enum { HANDLER_RAN = 0x53 };
static void __cdecl ends_handler(void) { ExitProcess(fails ? 1 : HANDLER_RAN); }
static void one_end(const char *p)
{
    int which = *p - 'a';
    char path[1024];
    fh4 = GetModuleFileNameA(nullptr, path, sizeof path) && strstr(path, "-fh4");
    if (p[1] == 'h') set_terminate(ends_handler);
    if (which < 7) eha_ends(which);
    else if (which == 7) { try { copy_throws(2); } catch (int) { printf("FAIL ends: caught by catch (int)\n"); } }
    else if (which == 8) jump_inside_ref();
    else jump_inside_value();
    printf("FAIL ends %c: the process goes on\n", *p);
    ExitProcess(2);
}
static void ends()
{
    static const char cases[][3] = { "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "ah", "bh", "dh", "eh", "fh", "hh" };
    static char path[1024];
    GetModuleFileNameA(nullptr, path, sizeof path);
    for (auto &c : cases) {
        char line[] = "x case ..";
        line[7] = c[0]; line[8] = c[1];
        struct { decltype(sizeof 0) size; void *p[3]; unsigned long n[8]; void *q[5]; } si = { sizeof si, {}, {}, {} };   /* STARTUPINFOA */
        void *pi[4] = {};
        unsigned long code = 0;
        CHECK(sizeof si == (sizeof(void *) == 8 ? 104 : 68) && CreateProcessA(path, line, nullptr, nullptr, 1, 0, nullptr, nullptr, &si, pi));
        if (pi[0]) { CHECK(WaitForSingleObject(pi[0], 20000) == 0); GetExitCodeProcess(pi[0], &code); }
        if (code != (c[1] ? HANDLER_RAN : 3)) printf("FAIL ends %s: exit code %#lx\n", c, code), fails++;
    }
}
#ifdef _WIN64
/* a one-shot jmp over ntdll!RtlUnwindEx: the frame handler's unwind for a catch runs it, with a CONTEXT as Microsoft's
 * handlers pass (bug: the builtin handler called the runtime's function past it, then passed none) */
extern "C" __declspec(dllimport) int __stdcall VirtualProtect(void *, decltype(sizeof 0), unsigned long, unsigned long *);
static unsigned char *uw_at, uw_orig[14];
static int uw_ctx = -1;
typedef void (__stdcall *uw_t)(void *, void *, void *, void *, void *, void *);
static void __stdcall uw_hook(void *frame, void *ip, void *rec, void *val, void *ctx, void *hist)
{
    uw_ctx = ctx != nullptr;
    for (int i = 0; i < 14; i++) uw_at[i] = uw_orig[i];   /* unhooked again, then the real one (it does not return) */
    ((uw_t)(void *)uw_at)(frame, ip, rec, val, ctx, hist);
}
static void unwind_hook()
{
    unsigned long old = 0;
    uw_at = (unsigned char *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlUnwindEx");
    CHECK(uw_at && VirtualProtect(uw_at, 14, 0x40 /* PAGE_EXECUTE_READWRITE */, &old));
    if (!uw_at) return;
    unsigned char jmp[14] = { 0xFF, 0x25 };
    void (__stdcall *d)(void *, void *, void *, void *, void *, void *) = uw_hook;
    for (int i = 0; i < 8; i++) jmp[6 + i] = (unsigned char)((unsigned long long)d >> (8 * i));
    for (int i = 0; i < 14; i++) { uw_orig[i] = uw_at[i]; uw_at[i] = jmp[i]; }
    int v = 0;
    try { thrower(1); } catch (int i) { v = i; }
    CHECK(v == 42 && uw_ctx == 1);
}
#endif
int main()
{
    const char *cmd = GetCommandLineA();
    if (const char *one = strstr(cmd, " case ")) one_end(one + 6);
    if (strstr(cmd, " ends")) {
        ends();
        if (!fails) printf("CXXEH64 ENDS OK\n");
        return fails != 0;
    }
    if (strstr(cmd, " noexcept")) {
        set_terminate(on_terminate);
        try { nx_leak(); } catch (int) { printf("FAIL: caught past noexcept\n"); }
        return 1;
    }
    if (strstr(cmd, " nxtry")) {
        set_terminate(on_terminate);
        try { nx_try(); } catch (double) { printf("FAIL: caught past noexcept\n"); }
        return 1;
    }
    if (strstr(cmd, " copythrow")) {
        set_terminate(on_terminate);
        copy_throws(1);
        CHECK(!*__processing_throw());
        try { copy_throws(2); } catch (int) { printf("FAIL: caught a throw from the copy constructor of a catch variable\n"); }
        return 1;
    }
#ifdef _WIN64
    if (strstr(cmd, " used")) {
        stack_used();   /* (what is looked up once is known the second time) */
        const int n = stack_used();
        printf("a throw and its catch take %d bytes of stack\n", n);
        CHECK(n > 500 && n <= 17500);   /* (before SE-4: 22 KB; each CONTEXT more on the way is 1.2 KB) */
        if (!fails) printf("CXXEH64 USED OK\n");
        return fails != 0;
    }
#endif
    if (strstr(cmd, " unwindhook")) {
#ifdef _WIN64
        unwind_hook();
#endif
        if (!fails) printf("CXXEH64 UNWINDHOOK OK\n");   /* (x86 has no RtlUnwindEx) */
        return fails != 0;
    }
    if (strstr(cmd, " left")) {
        left();
        if (!fails) printf("CXXEH64 LEFT OK\n");
        return fails != 0;
    }
    if (strstr(cmd, " jumps")) {
        jumps();
        if (!fails) printf("CXXEH64 JUMPS OK\n");
        return fails != 0;
    }
    if (strstr(cmd, " stacks")) {
        stacks();
        if (!fails) printf("CXXEH64 STACKS OK\n");
        return fails != 0;
    }
    if (strstr(cmd, " sehdtorthrow")) {
        set_terminate(on_terminate);
        try { seh_dtor_throw(); } catch (int) { printf("FAIL: caught a throw from a destructor during unwinding\n"); }
        return 1;
    }
    if (strstr(cmd, " nesteddtorthrow")) {
        set_terminate(on_terminate);
        try { nested_dtor_throw(); } catch (int) { printf("FAIL: caught a throw from a destructor after a collided unwind in it\n"); }
        return 1;
    }
    if (strstr(cmd, " dtorthrow")) {
        set_terminate(on_terminate);
        try { dtor_throw(); } catch (int) { printf("FAIL: caught a throw from a destructor during unwinding\n"); }
        return 1;
    }
    catch_kinds();
    rethrows();
    partial();
    many_states();
    continuations();
    current();
    across_dlls();
    across_api();
    dtor_catches();
    no_walks();
    fails += eha_collided();
    ehs_collided();
    int v = 0;                                            /* after the collided unwinds: throws work as before */
    try { thrower(1); } catch (int i) { v = i; }
    CHECK(v == 42);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("CXXEH64 OK\n");
    return 0;
}
extern "C" void __cdecl mainCRTStartup(void) { ExitProcess((unsigned)main()); }
