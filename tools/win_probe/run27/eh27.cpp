// eh27.cpp - what leaves the copy constructor of a catch variable, and longjmp inside a catch block (EMR-2, 3, 8, d).
// Made by cl, clang-cl (sweep416_build.cmd) and by clang here; with vcruntime140.dll or with msvcrt.dll (no C runtime of the compiler).
#include <stdarg.h>
extern "C" {
#define K32 __declspec(dllimport)
K32 void __stdcall ExitProcess(unsigned);
K32 void __stdcall RaiseException(unsigned long, unsigned long, unsigned long, const void *);
K32 void *__stdcall GetStdHandle(unsigned long);
K32 int __stdcall WriteFile(void *, const void *, unsigned long, unsigned long *, void *);
K32 char *__stdcall GetCommandLineA(void);
K32 void *__stdcall GetModuleHandleA(const char *);
K32 void *__stdcall GetProcAddress(void *, const char *);
K32 int __stdcall wvsprintfA(char *, const char *, va_list);
#ifdef REALCL
unsigned long __cdecl _exception_code(void);
#else
int __cdecl _setjmp(void *);
__declspec(noreturn) void __cdecl longjmp(void *, int);
#endif
#ifdef MSVCRT_DLL
int _fltused = 0;
#endif
}
#ifdef REALCL
#include <setjmp.h>
static jmp_buf jb;
#define SETJMP setjmp(jb)
#define JUMP longjmp(jb, 1)
#else
alignas(16) static char jb[512];
#define SETJMP _setjmp(jb)
#define JUMP longjmp(jb, 1)
#endif
#define NI __declspec(noinline)
static void say(const char *f, ...) { char b[600]; unsigned long w; va_list a; va_start(a, f); int n = wvsprintfA(b, f, a); va_end(a); WriteFile(GetStdHandle((unsigned long)-11), b, n, &w, 0); }
static int live; static volatile int zero;
struct Base { int tag; Base() : tag(0x1440) { live++; } Base(const Base &) : tag(0x1440) { live++; } ~Base() { tag = 0; live--; } };
struct CRaise : Base { CRaise() {} CRaise(const CRaise &o) : Base(o) { say(" copy"); RaiseException(0xE0001239, 0, 0, 0); } };
struct CFault : Base { CFault() {} CFault(const CFault &o) : Base(o) { say(" copy"); *(volatile int *)(4096 + (size_t)zero * 4) = 1; } };
struct CThrow : Base { CThrow() {} CThrow(const CThrow &o) : Base(o) { say(" copy"); throw 5; } };
struct H : Base { };
struct DThrow : Base { bool c; DThrow() : c(false) {} DThrow(const DThrow &o) : Base(o), c(true) {} ~DThrow() noexcept(false) { say(" dtor"); throw 5; } };
struct L { char c; L(char c) : c(c) {} ~L() { say("%c", c); } };
struct O { int id; O(int i) : id(i) { live++; } O(const O &o) : id(o.id) { live++; } ~O() { live--; say("%d", id); } };
NI static void thr(int i) { throw O(i); }
NI static void jump() { JUMP; }
NI static void raise() { RaiseException(0xE0001007, 0, 0, 0); }
NI static void c_raise() { try { throw CRaise(); } catch (CRaise c) { say(" block tag=%x", c.tag); } }
NI static void c_fault() { try { throw CFault(); } catch (CFault c) { say(" block tag=%x", c.tag); } }
NI static void c_throw() { try { throw CThrow(); } catch (CThrow c) { say(" block tag=%x", c.tag); } }
NI static void d_throw() { try { throw DThrow(); } catch (DThrow &) { say(" block"); } }
NI static void in_ref() { try { throw H(); } catch (H &h) { volatile int n = 0; SETJMP; n = n + 1; if (n == 1) jump(); say(" back n=%d live=%d tag=%x", n, live, h.tag); } say(" after live=%d", live); }
NI static void in_val() { try { throw H(); } catch (H h) { volatile int n = 0; SETJMP; n = n + 1; if (n == 1) jump(); say(" back n=%d live=%d tag=%x", n, live, h.tag); } say(" after live=%d", live); }
NI static void left_raise() { try { thr(1); } catch (O &) { L b('b'); try { L c('c'); thr(2); } catch (O &) { L d('d'); raise(); } } }
NI static void left_jump() { try { thr(1); } catch (O &) { L b('b'); try { L c('c'); thr(2); } catch (O &) { L d('d'); jump(); } } }
NI static void out_ref() { try { throw H(); } catch (H &) { L d('d'); jump(); } }
struct DRaise { ~DRaise() noexcept(false) { say("!"); RaiseException(0xE0001440, 0, 0, 0); } };
NI static void unwound() { L a('a'); { L b('b'); DRaise r; L c('c'); thr(1); } }
NI static void scope_left() { L a('a'); { L b('b'); DRaise r; L c('c'); } }
NI static void o_unwound() { L z('z'); unwound(); }
NI static void o_scope_left() { L z('z'); scope_left(); }
// EHV-2 a, b: a catch (...) around in the same function; an __except between the throw and the catch whose variable is made. EHV-3, EHW-4: from an inner catch block to a setjmp in the outer one
NI static void copy_same() { try { try { throw CRaise(); } catch (CRaise c) { say(" block tag=%x", c.tag); } say(" inside"); } catch (...) { say(" same_function(...)"); } say(" after live=%d", live); }
NI static void throw_raise() { throw CRaise(); }
static int asked(unsigned long c) { say(" filter=%lX", c); return c == 0xE0001239; }
NI static void between() { __try { throw_raise(); } __except (asked(_exception_code())) { say(" between_taken"); } }
NI static void copy_between() { try { between(); say(" inside"); } catch (CRaise c) { say(" block tag=%x", c.tag); } say(" after live=%d", live); }
NI static void nest_ref() { try { throw H(); } catch (H &h) { volatile int n = 0; SETJMP; n = n + 1; if (n == 1) { try { thr(2); } catch (O &) { jump(); } } say(" back n=%d live=%d tag=%x", n, live, h.tag); } say(" after live=%d", live); }
NI static void nest_val() { try { throw H(); } catch (H h) { volatile int n = 0; SETJMP; n = n + 1; if (n == 1) { try { thr(2); } catch (O &) { jump(); } } say(" back n=%d live=%d tag=%x", n, live, h.tag); } say(" after live=%d", live); }
NI static void nothing() {}
typedef void (*F)();
static F const fn[] = { c_raise, c_fault, c_throw, d_throw, in_ref, in_val, left_raise, left_jump, out_ref, nothing, o_unwound, o_scope_left, copy_same, copy_between, nest_ref, nest_val };
NI static void with_except(F f) { __try { f(); say(" returned"); } __except (1) { say(" taken"); } }
NI static void with_catch_all(F f) { try { f(); say(" returned"); } catch (...) { say(" caught(...)"); } }
NI static void with_catch_int(F f) { try { f(); say(" returned"); } catch (int i) { say(" caught(int %d)", i); } }
NI static void with_setjmp(F f) { if (SETJMP) { say(" jumped"); return; } f(); say(" returned"); }
static void __cdecl term() { say(" terminate_handler"); ExitProcess(3); }
static int prog()
{
    char *s = GetCommandLineA(), *e = s; while (*e) e++; while (e > s && e[-1] != ' ') e--;     // the last word: function, surrounding, handler
    int f = e[0] - 'a', how = e[1] - '0', h = e[2] == 'h';
    if (h) {
        typedef void *(__cdecl *ST)(void (__cdecl *)());
#if defined(MSVCRT_DLL) && !defined(VCRT)
        ST st = (ST)GetProcAddress(GetModuleHandleA("msvcrt.dll"), "?set_terminate@@YAP6AXXZP6AXXZ@Z");
#else
        ST st = (ST)GetProcAddress(GetModuleHandleA("ucrtbase.dll"), "set_terminate");
#endif
        if (st) st(term); else say(" NO set_terminate");
    }
    if (f < 0 || f > 15) return 1;
    switch (how) { case 0: fn[f](); say(" returned"); break; case 1: with_except(fn[f]); break; case 2: with_catch_all(fn[f]); break; case 3: with_catch_int(fn[f]); break; case 4: with_setjmp(fn[f]); break; }
    say(" end live=%d", live);
    return 77;
}
#if defined(MSVCRT_DLL)
extern "C" { extern const void *const tivt[2] = { 0, 0 }; void __cdecl start() { ExitProcess(prog()); }
#ifndef VCRT
void __cdecl __std_terminate() { say(" std_terminate"); ExitProcess(4); }
#endif
}
#else
int main() { return prog(); }
#endif
