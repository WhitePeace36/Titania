/* the /EHa part of tests/cxxeh64.cpp (clang -fasync-exceptions: the EH tables lack the /EHs flag, so the
 * frame handlers unwind C++ objects for structured exceptions too) */
extern "C" {
int __cdecl printf(const char *, ...);
__declspec(dllimport) void __stdcall RaiseException(unsigned long, unsigned long, unsigned long, const unsigned long long *);
}
#define GetExceptionCode _exception_code
#define NOINLINE __declspec(noinline)
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL eha line %d: %s\n", __LINE__, #c); fails++; } } while (0)
void thrower(int kind);

/* An SEH exception leaving a destructor or a __finally while a C++ throw unwinds, caught by an __except
 * further out: its unwind collides with the one in progress, which goes on after the destructor that
 * raised (bug 171: it ran again) and runs every other one exactly once. */
static int col_a, col_b, col_mid, col_caught, col_fin;
struct CountA { ~CountA() { col_a++; } };
struct RaiseB { ~RaiseB() noexcept(false) { col_b++; RaiseException(0xE0001234, 0, 0, nullptr); } };
NOINLINE void col_inner() { CountA a; RaiseB b; thrower(1); }
NOINLINE void fin_inner()
{
    __try { thrower(1); } __finally { col_fin++; RaiseException(0xE0001235, 0, 0, nullptr); }
}
NOINLINE void col_inner2() { CountA a; fin_inner(); }
NOINLINE void col_middle(int which)
{
    struct Mid { ~Mid() { col_mid++; } } m;
    try { CountA a; if (which) col_inner2(); else col_inner(); } catch (int) { col_caught++; }
}
NOINLINE unsigned long col_outer(int which)
{
    unsigned long code = 0;
    __try { col_middle(which); } __except (1) { code = GetExceptionCode(); }
    return code;
}
/* FH4 unwind maps of 128 entries or more encode state -1 as map-2 (msvcp140.dll does): the collision after
 * the state 0 destructor raised has nothing left to run (bug: every destructor ran again) */
static int big_raised;
struct RaiseOnce { ~RaiseOnce() noexcept(false) { if (!big_raised++) RaiseException(0xE0001236, 0, 0, nullptr); } };
#define C5(p) CountA p##0, p##1, p##2, p##3, p##4;
#define C25(p) C5(p##a) C5(p##b) C5(p##c) C5(p##d) C5(p##e)
NOINLINE void big_inner() { RaiseOnce r; C25(a) C25(b) C25(c) C25(d) C25(e) C25(f) thrower(1); }
NOINLINE void big_middle() { try { big_inner(); } catch (int) { col_caught++; } }
NOINLINE unsigned long big_outer()
{
    unsigned long code = 0;
    __try { big_middle(); } __except (1) { code = GetExceptionCode(); }
    return code;
}
/* x86: the fault in a callee. clang's i386 /EHa code for a try block without calls does not save the callee-saved
 * registers the catch continuation clobbers (MSVC's x86 runtime restores only ebp and esp), so the caller's esi
 * came back as the runtime's: on Windows too. Through a call, the function saves them. */
#if defined(_M_IX86)
NOINLINE static void fault() { *(volatile int *)0 = 1; }
#else
#define fault() (*(volatile int *)0 = 1)
#endif
extern "C" int eha_collided(void)
{
    col_a = col_b = col_mid = col_caught = col_fin = 0;
    CHECK(col_outer(0) == 0xE0001234);
    /* x64 RtlUnwindEx re-invokes col_inner on collided unwind (col_a == 2); x86 Win11 26100 RtlUnwind's
     * unwind_record skips the colliding frame on ExceptionCollidedUnwind (RUN18-ANSWERS.md CG.2 -> col_a == 1). */
#if defined(_M_IX86)
    CHECK(col_b == 1 && col_a == 1 && col_mid == 1 && col_caught == 0);
#else
    CHECK(col_b == 1 && col_a == 2 && col_mid == 1 && col_caught == 0);
#endif
    col_a = col_b = col_mid = col_caught = col_fin = 0;
    CHECK(col_outer(1) == 0xE0001235);
    CHECK(col_fin == 1 && col_a == 2 && col_mid == 1 && col_caught == 0);
    int v = 0;                                            /* /EHa: catch (...) catches a fault, unwinding C++ objects */
    col_a = 0;
    try { CountA a; fault(); } catch (...) { v = 1; }
    CHECK(v == 1 && col_a == 1);
    col_a = col_caught = 0;
    CHECK(big_outer() == 0xE0001236);
    CHECK(big_raised == 1 && col_a == 150 && col_caught == 0);
    return fails;
}

/* A catch block of an /EHa function left by a structured exception (tests/cxxeh64.cpp left) */
static int eha_live, eha_order;
struct EhaHeld { int tag; EhaHeld() : tag(0x1441) { eha_live++; } ~EhaHeld() { CHECK(tag == 0x1441); tag = 0; eha_live--; eha_order = col_a; } };
NOINLINE void eha_leave() { CountA outer; try { throw EhaHeld(); } catch (EhaHeld &) { CountA inner; RaiseException(0xE000123B, 0, 0, nullptr); } }
/* An exception leaves an inner catch block whose try block lies in an outer catch block of the same function (EMR-1, FH4: the inner
 * try block caught it again, without end, and its objects were destroyed twice). Notes: a digit for each exception object destroyed, a
 * letter for each local one, (n) for what was caught outside */
extern "C" const char *__cdecl strstr(const char *, const char *);
extern "C" __declspec(dllimport) const char *__stdcall GetCommandLineA(void);
extern "C" int __cdecl _setjmp(void *);
extern "C" __declspec(noreturn) void __cdecl longjmp(void *, int);
alignas(16) static char told_jump[256];
static char told[64];
static int told_n, told_live, told_dead, told_rounds;
static void tell(char c) { if (told_n < 63) told[told_n++] = c; told[told_n] = 0; }
struct Thrown { int tag, id; Thrown(int i) : tag(0x1440), id(i) { told_live++; } ~Thrown() { if (tag != 0x1440) told_dead++; tag = 0; told_live--; tell('0' + id); } };
struct Loc { char c; Loc(char c) : c(c) {} ~Loc() { tell(c); } };
#define ROUND if (++told_rounds > 20) { tell('!'); return; }
NOINLINE void throw_id(int i) { throw Thrown(i); }
NOINLINE void in_new() { Loc a('a'); try { throw_id(1); } catch (Thrown &) { Loc b('b'); try { Loc c('c'); throw_id(2); } catch (Thrown &) { ROUND Loc d('d'); throw_id(3); } tell('x'); } }
NOINLINE void in_between()
{
    try { throw_id(1); } catch (Thrown &o) {
        try { Loc b('b'); try { Loc c('c'); throw_id(2); } catch (Thrown &) { ROUND Loc d('d'); throw_id(3); } tell('x'); } catch (Thrown &q) { tell(q.id == 3 ? 'k' : '?'); }
        tell(o.id == 1 && o.tag == 0x1440 ? 'o' : '?');
    }
}
NOINLINE void in_again() { try { throw_id(1); } catch (Thrown &) { Loc b('b'); try { throw_id(2); } catch (Thrown &) { ROUND Loc d('d'); throw; } } }
NOINLINE void in_around() { try { Loc a('a'); try { throw_id(1); } catch (Thrown &) { Loc b('b'); try { throw_id(2); } catch (Thrown &) { ROUND Loc d('d'); throw_id(3); } } } catch (Thrown &q) { tell(q.id == 3 ? 'k' : '?'); } }
NOINLINE void in_raise() { try { throw_id(1); } catch (Thrown &) { Loc b('b'); try { Loc c('c'); throw_id(2); } catch (Thrown &) { ROUND Loc d('d'); RaiseException(0xE000123C, 0, 0, nullptr); } } }
NOINLINE void leave_by_jump() { longjmp(told_jump, 1); }
NOINLINE void in_jump() { try { throw_id(1); } catch (Thrown &) { Loc b('b'); try { Loc c('c'); throw_id(2); } catch (Thrown &) { ROUND Loc d('d'); leave_by_jump(); } } }
NOINLINE void told_catch(void (*f)()) { try { f(); } catch (Thrown &o) { tell('('); tell('0' + o.id); tell(o.tag == 0x1440 ? ')' : '?'); } }
NOINLINE void told_except(void (*f)()) { __try { f(); } __except (GetExceptionCode() == 0xE000123C) {} }
NOINLINE void told_setjmp(void (*f)()) { if (!_setjmp(told_jump)) f(); }
/* order: the objects at their places, too (else each as often as wanted, and the rest in its order) */
static bool told_is(const char *want, bool order)
{
    int n[10] = {};
    const char *a = told, *b = want;
    for (;; a++, b++) {
        if (!order) { for (; *a >= '0' && *a <= '9'; a++) n[*a - '0']++; for (; *b >= '0' && *b <= '9'; b++) n[*b - '0']--; }
        if (*a != *b) return false;
        if (!*a) break;
    }
    for (int i : n) if (i) return false;
    return true;
}
NOINLINE void told_scribble(int n = 30) { volatile char b[0x700]; for (int i = 0; i < (int)sizeof b; i++) b[i] = 1; if (n) told_scribble(n - 1); b[0] = 1; }
static void inner_catches()
{
    const bool x64 = sizeof(void *) == 8, fh3 = x64 && strstr(GetCommandLineA(), "b-fh3");
    /* order false: where Titania still destroys the object of a catch block later than Microsoft's runtime (EMR-4) */
    /* recorded: run27 raise_ and longjmp_out_of_an_inner_catch_block. x86: the objects before what the blocks made. FH3: a longjmp out of a
     * catch block passes over what the block made (d), with FH4 it does not */
    const struct { void (*run)(void (*)()), (*f)(); const char *want; bool order; } cases[] = {
        { told_catch, in_new, "cd2b1a(3)3", false }, { told_catch, in_between, "cd2bk3o1", false }, { told_catch, in_again, "db1(2)2", false },
        { told_catch, in_around, "d2b1ak3", false }, { told_except, in_raise, x64 ? "cd2b1" : "c21db", true }, { told_setjmp, in_jump, !x64 ? "c21db" : fh3 ? "c2b1" : "cd2b1", true } };
    for (auto &c : cases) {
        told_n = told_live = told_dead = told_rounds = 0; told[0] = 0;
        c.run(c.f);
        int live = told_live;
        told_scribble();
        try { thrower(1); } catch (int) {}
        if (!told_is(c.want, c.order) || live || told_live || told_dead) printf("FAIL eha inner catch %d: %s, want %s, %d live, %d destroyed on dead stack\n", (int)(&c - cases), told, c.want, live, told_dead), fails++;
    }
}
extern "C" int eha_left(void)
{
    inner_catches();
    int live = -1;
    col_a = 0;
    __try { eha_leave(); } __except (GetExceptionCode() == 0xE000123B) { live = eha_live; }
    CHECK(live == 0 && col_a == 2);
    CHECK(sizeof(void *) == 4 || eha_order == 1);         /* after what the catch block made, before what its function made */
    return fails;
}

/* A structured exception that leaves a destructor during unwinding, whoever takes it: later C++ exceptions are caught as usual (FIR-1;
 * tests/cxxeh64.cpp jumps). One that leaves the copy constructor of a catch variable is taken by nobody: the process ends (recorded: run27
 * copy_raises_E0001239 and copy_faults; EMR-2; tests/cxxeh64.cpp ends) */
struct CopyRaises { CopyRaises() {} CopyRaises(const CopyRaises &) { RaiseException(0xE0001239, 0, 0, nullptr); } };
NOINLINE void copy_thrower() { throw CopyRaises(); }
NOINLINE void copy_same() { try { try { copy_thrower(); } catch (CopyRaises c) { col_caught++; } } catch (...) { col_mid++; throw 5; } }
NOINLINE void dtor_same() { try { try { RaiseB b; thrower(1); } catch (int) { col_caught++; } } catch (...) { col_mid++; throw 6; } }
/* the one that takes it lies between the throw and the catch whose variable is made; the next throw comes from further down the stack */
NOINLINE void deep_thrower(int n) { volatile char room[0x800]; room[0] = 1; if (n) deep_thrower(n - 1); else thrower(1); room[1] = room[0]; }
NOINLINE void copy_between() { __try { copy_thrower(); } __except (GetExceptionCode() == 0xE0001239) { col_mid++; } deep_thrower(8); }
NOINLINE void copy_below() { try { copy_between(); } catch (CopyRaises c) { col_caught++; } }
extern "C" int eha_jumps(void)
{
    int v = 0;
    col_b = col_mid = col_caught = 0;
    try { dtor_same(); } catch (int i) { v = i; }
    CHECK(v == 6 && col_mid == 1 && col_caught == 0 && col_b == 1);
    v = 0;
    try { thrower(1); } catch (int i) { v = i; }
    CHECK(v == 42);
    return fails;
}
struct CopyFaults { CopyFaults() {} CopyFaults(const CopyFaults &) { fault(); } };
NOINLINE void throw_faults() { throw CopyFaults(); }
NOINLINE void copy_alone() { try { copy_thrower(); } catch (CopyRaises c) { col_caught++; } }
NOINLINE void copy_faults() { try { throw_faults(); } catch (CopyFaults c) { col_caught++; } }
NOINLINE void except_around(void (*f)()) { __try { f(); } __except (1) { col_mid++; } }
NOINLINE void catch_around(void (*f)()) { try { f(); } catch (...) { col_mid++; } }
extern "C" void eha_ends(int which)
{
    /* a, ah, b, bh: recorded on x64 and x86 (run27, push 64, sweep432): q1440.eh*.{clang_a,clang_sc,cl_*}_msvcrt.copy_raises.
     * a: catch_all_in_the_same_function.alone "exit=3; copy", ah: .alone.terminate_handler "exit=3; copy terminate_handler"
     * b: except_between_the_throw_and_the_catch.alone "exit=3; filter=E06D7363 copy", bh: .alone.terminate_handler "exit=3; filter=E06D7363 copy
     * terminate_handler" */
    switch (which) {
    case 0: try { copy_same(); } catch (int) { col_mid++; } break;
    case 1: copy_below(); break;
    case 2: copy_alone(); break;
    case 3: except_around(copy_alone); break;
    case 4: catch_around(copy_alone); break;
    case 5: except_around(copy_faults); break;
    default: catch_around(copy_faults);
    }
    printf("FAIL eha ends: taken outside %d, block %d\n", col_mid, col_caught);
}
