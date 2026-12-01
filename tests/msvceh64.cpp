/* 64-bit MSVC C++ exceptions and RTTI through Titania's builtin vcruntime140.dll (src/cxx_eh64.cpp,
 * src/vcruntime.cpp): built by clang for x86_64-pc-windows-msvc, so the code uses __CxxFrameHandler3,
 * _CxxThrowException, __RTDynamicCast and __RTtypeid exactly as MSVC-compiled programs do. No CRT: it
 * imports vcruntime140.dll, msvcrt.dll and kernel32.dll directly. */
extern "C" {
int __cdecl printf(const char *, ...);
__declspec(dllimport) void __stdcall RaiseException(unsigned long, unsigned long, unsigned long, const unsigned long long *);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) void *__stdcall GetModuleHandleA(const char *);
void __cdecl free(void *);
void *__cdecl malloc(unsigned long long);
}
extern "C" int __cdecl __std_type_info_compare(const void *, const void *);
/* MSVC's type_info; the RTTI descriptors point at its vftable, which MSVC's static CRT part provides */
extern "C" const void *type_info_vftable[2] __asm__("??_7type_info@@6B@") = { 0, 0 };
class type_info {
public:
    virtual ~type_info();
    bool operator==(const type_info &o) const { return __std_type_info_compare(&data, &o.data) == 0; }
private:
    mutable void *data; char name[1];
};
namespace std { using ::type_info; }
void *operator new(unsigned long long n) { return malloc(n); }
void operator delete(void *p) { free(p); }
void operator delete(void *p, unsigned long long) { free(p); }
#define GetExceptionCode _exception_code
#define EXCEPTION_EXECUTE_HANDLER 1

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
struct Other { virtual ~Other() {} };
struct Pad { int pad[3]; virtual ~Pad() {} };            /* polymorphic, so Base (second vfptr) is at an offset in Multi */
struct Multi : Pad, Base { int m; Multi() : Base(9), m(3) {} };
struct Guard { ~Guard() { raii++; } };

__declspec(noinline) static void thrower(int kind)
{
    Guard g;                                              /* destroyed during unwinding */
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
__declspec(noinline) static int throw_from_catch(void)
{
    try { thrower(1); }
    catch (int) { thrower(2); }                           /* a new exception leaves the catch block */
    return 0;
}
__declspec(noinline) static void fault(void) { *(volatile int *)0 = 1; }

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

    caught = 0;                                           /* the inner catch does not match, the outer one does */
    try { try { thrower(2); } catch (int) { caught = -1; } } catch (Err &e) { caught = e.code; }
    CHECK(caught == 7);

    caught = 0; dtors = 0;                                /* catch inside a catch block */
    try { thrower(1); } catch (int) { try { thrower(2); } catch (Err &e) { caught = e.code; } caught += 100; }
    CHECK(caught == 107 && dtors == 1);

    caught = 0; dtors = 0;                                /* an exception thrown from a catch block reaches the caller's catch */
    try { throw_from_catch(); } catch (Err &e) { caught = e.code; } catch (int) { caught = -2; }
    CHECK(caught == 7 && dtors == 1);

    caught = 0;                                           /* many throws: no growth in active catch bookkeeping */
    for (int i = 0; i < 200; i++) { try { thrower(i & 1 ? 1 : 2); } catch (int) { caught++; } catch (Err &) { caught++; } }
    CHECK(caught == 200);
}
static int run_seh(void)
{
    int caught = 0;                                       /* a fault caught by __except next to C++ code */
    __try { fault(); } __except (EXCEPTION_EXECUTE_HANDLER) { caught = (int)GetExceptionCode(); }
    return caught;
}
static void run_rtti(void)
{
    Derived d(4); Multi m; Other o;
    Base *b = &d;
    CHECK(dynamic_cast<Derived *>(b) == &d);
    CHECK(dynamic_cast<Other *>(b) == nullptr);           /* unrelated: the cast fails */
    Base *mb = &m;                                        /* Base inside Multi at an offset */
    CHECK((void *)mb != (void *)&m && dynamic_cast<Multi *>(mb) == &m);
    CHECK(dynamic_cast<void *>(mb) == (void *)&m);        /* the complete object */
    CHECK(typeid(*b) == typeid(Derived) && typeid(*mb) == typeid(Multi) && !(typeid(*b) == typeid(Base)));
    Base *null = nullptr;
    CHECK(dynamic_cast<Derived *>(null) == nullptr);
    (void)o;
}

#include "msvceh_rtti.h"
extern "C" int eha_tests(void);
int main(void)
{
    CHECK(GetModuleHandleA("vcruntime140.dll") != 0);    /* served by Titania: no file next to the program */
    run();
    CHECK(run_seh() == (int)0xC0000005);
    run_rtti();
    rtti_throw_tests();
    class_export_tests();
    fails += eha_tests();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("MSVCEH64 OK\n");
    return 0;
}
extern "C" void __cdecl mainCRTStartup(void) { ExitProcess((unsigned)main()); }
