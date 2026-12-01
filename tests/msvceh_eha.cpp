/* /EHa (asynchronous) C++ exception handling with _set_se_translator and __uncaught_exception, linked
 * into msvceh64.exe and msvceh32.exe: built with -fasync-exceptions, so the function descriptors are not
 * marked synchronous and the frame handlers see structured exceptions (faults) too, as with MSVC's /EHa. */
extern "C" {
int __cdecl printf(const char *, ...);
__declspec(dllimport) void *__stdcall GetModuleHandleA(const char *);
__declspec(dllimport) void *__stdcall GetProcAddress(void *, const char *);
__declspec(dllimport) void __stdcall RaiseException(unsigned long, unsigned long, unsigned long, const unsigned long *);
}
#define GetExceptionCode _exception_code
#define EXCEPTION_EXECUTE_HANDLER 1

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL eha line %d: %s\n", __LINE__, #c); fails++; } } while (0)

struct EXCEPTION_POINTERS_ { struct { unsigned long code, flags; } *rec; void *ctx; };
typedef void (__cdecl *translator_t)(unsigned, EXCEPTION_POINTERS_ *);
typedef translator_t (__cdecl *set_translator_t)(translator_t);
typedef int (__cdecl *uncaught_t)(void);

struct SehErr { unsigned code; int ctx_ok; };
struct Other { int v; };
static int translations, dtor_uncaught = -1, guard_dtors;
static uncaught_t uncaught;

__declspec(noinline) static void fault_impl(void) { *(volatile int *)0 = 1; }
static void (*volatile fault_ptr)(void) = fault_impl;     /* opaque: the compiler cannot prove it does not throw */
#define fault() fault_ptr()
__declspec(noinline) static void raise_code(unsigned long code) { RaiseException(code, 0, 0, 0); }
struct Guard { ~Guard() { guard_dtors++; dtor_uncaught = uncaught(); } };
__declspec(noinline) static void fault_with_guard(void) { Guard g; fault(); }
__declspec(noinline) static void throw_with_guard(void) { Guard g; throw Other{ 5 }; }

static void __cdecl to_seherr(unsigned code, EXCEPTION_POINTERS_ *ep)
{
    translations++;
    throw SehErr{ code, ep && ep->rec && ep->rec->code == code };
}
static void __cdecl to_other(unsigned code, EXCEPTION_POINTERS_ *) { translations++; throw Other{ (int)code }; }
static void __cdecl declines(unsigned, EXCEPTION_POINTERS_ *) { translations++; }   /* returns: not translated */
static int depth;
static void __cdecl faults_inside(unsigned code, EXCEPTION_POINTERS_ *)
{
    translations++;
    int inner = 0;
    if (!depth) {                                                                /* as on Windows, translated again */
        depth++;
        try { fault(); } catch (SehErr &e) { inner = e.code == 0xC0000005; }
        depth--;
    }
    throw SehErr{ code, inner };
}

__declspec(noinline) static int seh_code_of_fault(void)
{
    int r = 0;
    __try { fault(); } __except (EXCEPTION_EXECUTE_HANDLER) { r = (int)GetExceptionCode(); }
    return r;
}
__declspec(noinline) static int catch_other_outer(void)
{
    try { fault(); } catch (SehErr &) { return -1; }                             /* the translated Other does not match here */
    return 0;
}

extern "C" int eha_tests(void)
{
#ifdef _WIN64
    void *crt = GetModuleHandleA("vcruntime140.dll");
    set_translator_t set = (set_translator_t)GetProcAddress(crt, "_set_se_translator");
    set_translator_t set_dec = (set_translator_t)GetProcAddress(GetModuleHandleA("msvcrt.dll"), "?_set_se_translator@@YAP6AXIPEAU_EXCEPTION_POINTERS@@@ZP6AXI0@Z@Z");
#else
    void *crt = GetModuleHandleA("msvcrt.dll");
    set_translator_t set = (set_translator_t)GetProcAddress(crt, "_set_se_translator");
    set_translator_t set_dec = (set_translator_t)GetProcAddress(crt, "?_set_se_translator@@YAP6AXIPAU_EXCEPTION_POINTERS@@@ZP6AXI0@Z@Z");
#endif
    uncaught = (uncaught_t)GetProcAddress(crt, "__uncaught_exception");   /* the runtime the frame handlers belong to */
    CHECK(set && set_dec && uncaught);
    if (!set || !set_dec || !uncaught) return fails;

    /* no translator: catch(...) catches the fault under /EHa, typed catches do not */
    int r = 0;
    try { fault(); } catch (SehErr &) { r = 1; } catch (...) { r = 2; }
    CHECK(r == 2);

    /* the decorated export (msvcrt.dll's; with Microsoft's vcruntime140 a state of its own) */
    CHECK(set_dec(to_other) == nullptr && set_dec(nullptr) == to_other);
    /* bug: the translator was stored but never called */
    CHECK(set(to_seherr) == nullptr);
    r = 0; translations = 0;
    try { fault(); } catch (SehErr &e) { r = (int)e.code; CHECK(e.ctx_ok); } catch (...) { r = -1; }
    CHECK(r == (int)0xC0000005 && translations == 1);
    r = 0;
    try { raise_code(0xE0001234); } catch (SehErr &e) { r = (int)e.code; }
    CHECK(r == (int)0xE0001234);

    /* destructors of the frames left run once, and __uncaught_exception is TRUE while they run */
    r = 0; guard_dtors = 0; dtor_uncaught = -1;
    try { fault_with_guard(); } catch (SehErr &e) { r = (int)e.code; CHECK(!uncaught()); }
    CHECK(r == (int)0xC0000005 && guard_dtors == 1 && dtor_uncaught == 1);
    CHECK(!uncaught());

    /* C++ exceptions are not translated */
    translations = 0; r = 0;
    try { throw Other{ 3 }; } catch (Other &o) { r = o.v; }
    CHECK(r == 3 && translations == 0);
    guard_dtors = 0; dtor_uncaught = -1;                                         /* bug (i386): __uncaught_exception was always FALSE */
    try { throw_with_guard(); } catch (Other &o) { r = o.v; }
    CHECK(r == 5 && guard_dtors == 1 && dtor_uncaught == 1 && !uncaught());

    /* a translated exception no catch of the faulting frame takes reaches the caller's catch */
    set(to_other); r = 0;
    try { r = catch_other_outer(); } catch (Other &o) { r = o.v; }
    CHECK(r == (int)0xC0000005);

    /* a translator that returns leaves the exception as it was: catch(...) and __except see it */
    set(declines); translations = 0; r = 0;
    try { fault(); } catch (SehErr &) { r = 1; } catch (...) { r = 2; }
    CHECK(r == 2 && translations == 1);
    CHECK(seh_code_of_fault() == (int)0xC0000005);

    /* a fault inside the translator goes to the translator again */
    set(faults_inside); translations = 0; r = 0;
    try { fault(); } catch (SehErr &e) { r = e.ctx_ok; }
    CHECK(r == 1 && translations == 2);

    /* many translations: the translator stays usable after each catch */
    set(to_seherr); translations = 0; r = 0;
    for (int i = 0; i < 100; i++) { try { fault(); } catch (SehErr &) { r++; } }
    CHECK(r == 100 && translations == 100);

    /* a fault inside a catch block of a translated exception is translated as well */
    r = 0;
    try { fault(); } catch (SehErr &) { try { fault(); } catch (SehErr &e2) { r = (int)e2.code; } }
    CHECK(r == (int)0xC0000005);

    CHECK(set(nullptr) == to_seherr);
    r = 0;                                                                        /* cleared: back to catch(...) */
    try { fault(); } catch (SehErr &) { r = 1; } catch (...) { r = 2; }
    CHECK(r == 2);
    return fails;
}
