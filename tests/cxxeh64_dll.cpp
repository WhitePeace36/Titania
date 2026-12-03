/* the DLL side of tests/cxxeh64.cpp: throws with its own type descriptors, lets the program's exceptions
 * pass through its frames (destroying its locals) and catches the program's exceptions by base class */
extern "C" void *__cdecl malloc(decltype(sizeof 0));
extern "C" void __cdecl free(void *);
extern "C" const void *type_info_vftable[2] __asm__("??_7type_info@@6B@") = { 0, 0 };
void *operator new(decltype(sizeof 0) n) { return malloc(n); }
void operator delete(void *p) { free(p); }
void operator delete(void *p, decltype(sizeof 0)) { free(p); }
#include "cxxeh64.h"
static int dtors;
struct Local { ~Local() { dtors++; } };
extern "C" __declspec(dllexport) int dll_dtors(void) { return dtors; }
extern "C" __declspec(dllexport) __declspec(noinline) void dll_throw(int kind)
{
    Local l;
    if (kind == 1) throw Derived(21);
    throw 22;
}
extern "C" __declspec(dllexport) __declspec(noinline) int dll_call(void (*cb)(int), int kind)
{
    Local l;
    try { cb(kind); } catch (Other &) { return -2; } catch (Base &b) { return b.b * 2; }
    return -1;
}
extern "C" int __stdcall DllMainCRTStartup(void *, unsigned long, void *) { return 1; }
