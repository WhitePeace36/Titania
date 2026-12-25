/* /EHa (asynchronous) C++ exception handling with _set_se_translator and __uncaught_exception, linked
 * into msvceh64.exe and msvceh32.exe: built with -fasync-exceptions, so the function descriptors are not
 * marked synchronous and the frame handlers see structured exceptions (faults) too, as with MSVC's /EHa. */
extern "C" {
int __cdecl printf(const char *, ...);
__declspec(dllimport) void *__stdcall GetModuleHandleA(const char *);
__declspec(dllimport) void *__stdcall LoadLibraryA(const char *);
__declspec(dllimport) void *__stdcall GetProcAddress(void *, const char *);
__declspec(dllimport) void __stdcall RaiseException(unsigned long, unsigned long, unsigned long, const unsigned long *);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) char *__stdcall GetCommandLineA(void);
__declspec(dllimport) unsigned long __stdcall GetModuleFileNameA(void *, char *, unsigned long);
__declspec(dllimport) int __stdcall CreateProcessA(const char *, char *, void *, void *, int, unsigned long, void *, const char *, void *, void *);
__declspec(dllimport) unsigned long __stdcall WaitForSingleObject(void *, unsigned long);
__declspec(dllimport) int __stdcall GetExitCodeProcess(void *, unsigned long *);
__declspec(dllimport) int __stdcall CloseHandle(void *);
int __cdecl sprintf(char *, const char *, ...);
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

/* a translator that faults without a handler of its own: Windows calls terminate(), once (bug: endless
 * re-entry until the stack ran out) */
static void __cdecl faults_unhandled(unsigned, EXCEPTION_POINTERS_ *) { translations++; if (translations > 20) ExitProcess(77); fault(); }
static void __cdecl term_handler(void) { ExitProcess(40 + (unsigned)translations); }
static int unhandled_child(set_translator_t set)
{
    typedef void (__cdecl *term_t)(void);
#ifdef _WIN64
    void *crt = LoadLibraryA("ucrtbase.dll");                                  /* vcruntime140's terminate() goes there */
#else
    void *crt = GetModuleHandleA("msvcrt.dll");
#endif
    term_t (__cdecl *set_term)(term_t) = (term_t (__cdecl *)(term_t))GetProcAddress(crt, "set_terminate");
    if (!set_term) return 2;
    set_term(term_handler);
    set(faults_unhandled);
    try { fault(); } catch (...) { return 3; }                                  /* catch(...) does not see it either */
    return 4;
}
static unsigned long run_child(const char *arg)
{
    char exe[260], cmd[400];
    GetModuleFileNameA(nullptr, exe, sizeof exe);
    sprintf(cmd, "\"%s\" %s", exe, arg);
    struct { unsigned long cb; void *r[3]; unsigned long d[8]; unsigned short w[2]; void *h[4]; } si = { sizeof si };
    struct { void *p, *t; unsigned long pid, tid; } pi = {};
    if (!CreateProcessA(nullptr, cmd, nullptr, nullptr, 0, 0, nullptr, nullptr, &si, &pi)) return 1000;
    WaitForSingleObject(pi.p, 0xFFFFFFFF);
    unsigned long code = 0;
    GetExitCodeProcess(pi.p, &code);
    CloseHandle(pi.p); CloseHandle(pi.t);
    return code;
}
static int g_unc = -1;
struct G { ~G() { g_unc = uncaught(); } };
__declspec(noinline) static void fault_g(void) { G g; fault(); }
__declspec(noinline) static void seh_g(void) { __try { fault_g(); } __except (EXCEPTION_EXECUTE_HANDLER) { } }
__declspec(noinline) static void raise_managed(void) { raise_code(0xE0434352); }
/* Collided unwind with C++ frames: the __finally that runs while A unwinds raises B, which the same __except
 * catches. Every destructor and the __finally run once (bug: the frame of the __finally was unwound again
 * from its first scope, so the __finally ran twice; it raises only the first time). */
static int cu_fin, cu_dtors;
struct CuDtor { ~CuDtor() { cu_dtors++; } };
__declspec(noinline) static void cu_leaf(void) { CuDtor d; raise_code(0xE0000A11); }
__declspec(noinline) static void cu_fin_frame(void) { __try { cu_leaf(); } __finally { if (++cu_fin == 1 && _abnormal_termination()) raise_code(0xE0000B11); } }
__declspec(noinline) static void cu_dtor_frame(void) { CuDtor d; cu_fin_frame(); }
/* a destructor run by the unwind raises B (an SEH exception may leave it under /EHa): the collided unwind goes on
 * after it, so it and the other destructor run once (bug, builtin FH3/FH4: the state was saved only after the
 * loop, so the raising destructor ran again) */
static int cu_raising;
struct CuRaise { ~CuRaise() noexcept(false) { if (++cu_raising == 1) raise_code(0xE0000B12); } };
__declspec(noinline) static void cu_dtor_raises(void) { CuDtor d1; CuRaise d2; raise_code(0xE0000A12); }
__declspec(noinline) static unsigned cu_collided_dtor(void)
{
    unsigned code = 0;
    __try { cu_dtor_raises(); }
    __except ((GetExceptionCode() & ~0xF00u) == 0xE0000012 ? EXCEPTION_EXECUTE_HANDLER : 0) { code = GetExceptionCode(); }
    return code;
}
__declspec(noinline) static unsigned cu_collided(void)
{
    unsigned code = 0;
    __try { cu_dtor_frame(); }
    __except ((GetExceptionCode() & ~0xF00u) == 0xE0000011 ? EXCEPTION_EXECUTE_HANDLER : 0) { code = GetExceptionCode(); }
    return code;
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
    {   /* "translator-unhandled" child mode: see unhandled_child */
        const char *c = GetCommandLineA(); unsigned long n = 0; while (c[n]) n++;
        if (n > 20 && !__builtin_memcmp(c + n - 20, "translator-unhandled", 20)) ExitProcess((unsigned)unhandled_child(set));
    }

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

    /* a fault the translator handles in its own frame goes to the translator again (Windows re-enters it) */
    set(faults_inside); translations = 0; r = 0;
    try { fault(); } catch (SehErr &e) { r = e.ctx_ok; }
    CHECK(r == 1 && translations == 2);

    /* a structured exception the translator raises and does not handle: terminate(), entered once */
    /* the builtin runtime shares the translator with msvcrt's decorated export; Microsoft's vcruntime140
     * (the vcredist native run) has its own and ends this child through ucrtbase's terminate(), which fast-fails
     * (0xC0000409, as Windows 11): there only the single entry into the translator is checked */
    set(to_other);
    bool builtin = set_dec(nullptr) == to_other;
    set(nullptr);
    unsigned long code = run_child("translator-unhandled");
    CHECK(code == 41 || (!builtin && code == 0xC0000409));
    if (code != 41) printf("  translator-unhandled child exit code %lu%s\n", code, builtin ? "" : " (Microsoft's vcruntime140)");

    /* not for managed exception codes (as Windows; bug: the translator was called) */
    set(to_seherr); translations = 0; r = 0;
    try { raise_managed(); } catch (SehErr &) { r = 1; } catch (...) { r = 2; }
    CHECK(r == 2 && translations == 0);
    set(nullptr);

    /* __uncaught_exception is TRUE in destructors run by any unwind: a structured exception caught by
     * catch(...), and an __except (bug: FALSE on i386 for both, on x64 for __except) */
    g_unc = -1;
    try { fault_g(); } catch (...) { }
    CHECK(g_unc == 1 && !uncaught());
    g_unc = -1;
    seh_g();
    CHECK(g_unc == 1 && !uncaught());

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

    CHECK(cu_collided() == 0xE0000B11);
    CHECK(cu_fin == 1);
    CHECK(cu_dtors == 2);
    cu_dtors = 0;
    CHECK(cu_collided_dtor() == 0xE0000B12);
    CHECK(cu_raising == 1);
#if defined(_M_IX86)
    /* x86 Win11 26100 RtlUnwind skips the colliding frame on ExceptionCollidedUnwind (RUN18-ANSWERS.md CG.1). */
    CHECK(cu_dtors == 0);
#else
    CHECK(cu_dtors == 1);
#endif
    return fails;
}
