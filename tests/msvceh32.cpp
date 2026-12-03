/* 32-bit MSVC exception handling through msvcrt.dll's helpers (Titania's msvcrt_eh32.cpp):
 * built by clang for i686-pc-windows-msvc, so __try uses _except_handler3/_local_unwind2 and C++
 * uses __CxxFrameHandler3/_CxxThrowException exactly as MSVC-compiled programs do. No CRT: the
 * program imports msvcrt.dll and kernel32.dll directly. */
extern "C" {
int __cdecl printf(const char *, ...);
__declspec(dllimport) void __stdcall RaiseException(unsigned long, unsigned long, unsigned long, const unsigned long *);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
}
extern "C" void __cdecl free(void *);
/* what MSVC's static CRT parts provide: sized delete and the type_info vtable the RTTI descriptors point at */
void operator delete(void *p, unsigned int) { free(p); }
extern "C" const void *type_info_vftable[2] __asm__("??_7type_info@@6B@") = { 0, 0 };
#define GetExceptionCode _exception_code
#define EXCEPTION_EXECUTE_HANDLER 1
#define EXCEPTION_CONTINUE_SEARCH 0

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static int copies, dtors, raii;
struct Err {
    int code;
    Err(int c) : code(c) {}
    Err(const Err &o) : code(o.code + 1000) { copies++; }
    ~Err() { dtors++; }
};
struct Base { int b; Base(int v) : b(v) {} virtual ~Base() {} };
struct Derived : Base { int d; Derived(int v) : Base(v), d(v * 2) {} };
struct Guard { ~Guard() { raii++; } };

__declspec(noinline) static void thrower(int kind)
{
    Guard g;   /* destroyed during unwinding */
    if (kind == 1) throw 42;
    if (kind == 2) throw Err(7);
    if (kind == 3) throw Derived(5);
    if (kind == 4) throw "text";
}
__declspec(noinline) static int rethrower(void)
{
    try { thrower(1); }
    catch (int) { throw; }
    return 0;
}
static int filter_code;
static int filter(unsigned long code) { filter_code = (int)code; return code == 0xE0001234 || code == 0xC0000005 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH; }
/* the fault happens in a callee: compilers update the try level only before calls (no /EHa) */
__declspec(noinline) static void fault(void) { *(volatile int *)0 = 1; }
static int finally_ran;
__declspec(noinline) static void seh_inner(void)
{
    __try { RaiseException(0xE0001234, 0, 0, 0); }
    __finally { finally_ran++; }   /* runs during the unwind to the outer __except */
}

static void run(void)
{
    int caught = 0;
    try { thrower(1); } catch (int v) { caught = v; }
    CHECK(caught == 42 && raii == 1);

    copies = dtors = 0;
    try { thrower(2); } catch (const Err &e) { caught = e.code; }
    CHECK(caught == 7 && copies == 0 && dtors == 1 && raii == 2);

    copies = dtors = 0;
    try { thrower(2); } catch (Err e) { caught = e.code; }
    CHECK(caught == 1007 && copies == 1 && dtors == 2);   /* the copy and the thrown object */

    try { thrower(3); } catch (Base &b) { caught = b.b; }
    CHECK(caught == 5);
    try { thrower(3); } catch (int) { caught = -1; } catch (Derived &d) { caught = d.d; }
    CHECK(caught == 10);

    try { thrower(4); } catch (...) { caught = 99; }
    CHECK(caught == 99);
    try { thrower(4); } catch (const char *s) { caught = s[0]; }
    CHECK(caught == 't');

    caught = 0;
    try { rethrower(); } catch (int v) { caught = v + 1; }
    CHECK(caught == 43);

    /* nested try: the inner catch does not match, the outer one does */
    caught = 0;
    try { try { thrower(2); } catch (int) { caught = -1; } } catch (Err &e) { caught = e.code; }
    CHECK(caught == 7);
}
static void run_seh(void)
{
    int caught = 0;
    __try { RaiseException(0xE0001234, 0, 0, 0); } __except (filter(GetExceptionCode())) { caught = 1; }
    CHECK(caught == 1 && filter_code == (int)0xE0001234);
    caught = 0;
    __try { fault(); } __except (filter(GetExceptionCode())) { caught = 2; }
    CHECK(caught == 2 && filter_code == (int)0xC0000005);
    caught = 0;
    __try { seh_inner(); } __except (EXCEPTION_EXECUTE_HANDLER) { caught = 3; }
    CHECK(caught == 3 && finally_ran == 1);
    __try { finally_ran = 10; __leave; finally_ran = 99; } __finally { finally_ran++; }
    CHECK(finally_ran == 11);
}

/* longjmp across frames with destructors and __finally blocks: unwound as Windows does (clang passes
 * __CxxLongjmpUnwind or _seh_longjmp_unwind to _setjmp3; bug: longjmp only dropped the records) */
extern "C" int __cdecl _setjmp(void *);
extern "C" __declspec(noreturn) void __cdecl longjmp(void *, int);
static int jb[16], finally_runs;
__declspec(noinline) static void jumper(void) { Guard g; longjmp(jb, 3); }
__declspec(noinline) static void seh_middle(void) { __try { jumper(); } __finally { finally_runs++; } }
__declspec(noinline) static int jump_over_objects(void)
{
    int r = _setjmp(jb);
    if (r) return r;
    Guard g;                                              /* constructed after setjmp: destroyed by __CxxLongjmpUnwind */
    seh_middle();
    return -1;
}
static void run_longjmp(void)
{
    raii = 0; finally_runs = 0;
    CHECK(jump_over_objects() == 3);
    CHECK(raii == 2 && finally_runs == 1);
    raii = 0;                                             /* again: the records were left consistent */
    CHECK(jump_over_objects() == 3 && raii == 2 && finally_runs == 2);
}
/* a catch block left by an __except or a longjmp: that unwind destroys its object, once, as the __finally of
 * Windows' CallCatchBlock (bug: the catch stayed on the catch stack and the next catch destroyed the object
 * on dead stack) */
static int live_dtors, dead_dtors;
struct Live {
    volatile int magic;
    Live() : magic(0x4C495645) {}
    Live(const Live &o) : magic(o.magic) {}
    ~Live() { if (magic == 0x4C495645) live_dtors++; else dead_dtors++; }
};
__declspec(noinline) static void catch_raise(void) { try { throw Live(); } catch (Live &) { RaiseException(0xE0001234, 0, 0, 0); } }
__declspec(noinline) static int except_catch(void) { __try { catch_raise(); } __except (EXCEPTION_EXECUTE_HANDLER) { return 1; } return 0; }
__declspec(noinline) static void catch_jump(void) { try { throw Live(); } catch (Live &) { longjmp(jb, 5); } }
__declspec(noinline) static int jump_catch(void) { int r = _setjmp(jb); if (r) return r; catch_jump(); return 0; }
__declspec(noinline) static void scrub(void) { volatile char b[3000]; for (int i = 0; i < 3000; i++) b[i] = 0x5a; }
__declspec(noinline) static int next_catch(void) { try { throw 9; } catch (int v) { return v; } return 0; }
static void run_left_catch(void)
{
    CHECK(except_catch() == 1 && live_dtors == 1);
    scrub();
    CHECK(next_catch() == 9 && live_dtors == 1 && dead_dtors == 0);
    CHECK(jump_catch() == 5 && live_dtors == 2);
    scrub();
    CHECK(next_catch() == 9 && live_dtors == 2 && dead_dtors == 0);
    if (live_dtors != 2 || dead_dtors) printf("  left catches: dtors %d, on dead stack %d\n", live_dtors, dead_dtors);
}
unsigned get_esp(void);
unsigned get_esp(void) { unsigned r; __asm__ volatile("movl %%esp, %0" : "=r"(r)); return r; }
#include "msvceh_rtti.h"
extern "C" int eha_tests(void);
int main(void)
{
    unsigned e0 = get_esp();
    run();
    unsigned e1 = get_esp();
    run_seh();
    unsigned e2 = get_esp();
    run_longjmp();
    run_left_catch();
    rtti_throw_tests();
    class_export_tests();
    fails += eha_tests();
    CHECK(e0 == e1 && e1 == e2);   /* every unwind restores the stack pointer */
    if (e0 != e1 || e1 != e2) printf("  esp %x %x %x\n", e0, e1, e2);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("MSVCEH32 OK\n");
    return 0;
}
extern "C" void __cdecl mainCRTStartup(void) { ExitProcess((unsigned)main()); }
