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
    /* each destructor once: b raised, a (inner and middle) and m still ran, the catch never did */
    CHECK(col_b == 1 && col_a == 2 && col_mid == 1 && col_caught == 0);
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
extern "C" int eha_left(void)
{
    int live = -1;
    col_a = 0;
    __try { eha_leave(); } __except (GetExceptionCode() == 0xE000123B) { live = eha_live; }
    CHECK(live == 0 && col_a == 2);
    CHECK(sizeof(void *) == 4 || eha_order == 1);         /* after what the catch block made, before what its function made */
    return fails;
}

/* A structured exception that leaves the copy constructor of a catch variable or a destructor during unwinding, whoever takes it:
 * later C++ exceptions are caught as usual (FIR-1; tests/cxxeh64.cpp jumps) */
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
    for (int which = 0; which < 3; which++) {
        int v = 0;
        col_b = col_mid = col_caught = 0;
        try { if (which == 0) copy_same(); else if (which == 1) dtor_same(); else copy_below(); } catch (int i) { v = i; }
        CHECK(v == (which == 0 ? 5 : which == 1 ? 6 : 42) && col_mid == 1 && col_caught == 0 && col_b == (which == 1));
        v = 0;
        try { thrower(1); } catch (int i) { v = i; }
        CHECK(v == 42);
    }
    return fails;
}
