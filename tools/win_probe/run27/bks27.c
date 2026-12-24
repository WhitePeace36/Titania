/* bks27.c - x86, an image without a table of handlers: what a record at fs:0 does whose handler is data, a page without access, ordinary memory (BKS-5, BKR-2).
 * The last word of the command line: handler, exception, position, vectored handler, DEP: "bE1vn" */
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
typedef struct Rec { struct Rec *next; void *h; } Rec;
static void say(const char *f, ...) { char b[300]; DWORD w; va_list a; int n; va_start(a, f); n = wvsprintfA(b, f, a); va_end(a); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), b, n, &w, NULL); }
volatile LONG hits; static int fix; static BYTE *hp;
__asm__(".section .hcode,\"xr\"\n.balign 4096\n_hcode: incl _hits\nmovl $1,%eax\nret\n.fill 4090,1,0xCC\n.text");
extern BYTE hcode[];
__attribute__((aligned(4096))) static BYTE hdata[8192];
static void body(BYTE *p) { p[0] = 0xFF; p[1] = 0x05; *(void **)(p + 2) = (void *)&hits; p[6] = 0xB8; *(DWORD *)(p + 7) = 1; p[11] = 0xC3; }
static int limit; static int __cdecl good(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { (void)f; (void)c; (void)d; if (++limit > 6) ExitProcess(66); say(" good(%lX,%lX)", r->ExceptionCode, r->ExceptionFlags); return 1; }
static int __cdecl plain(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { (void)f; (void)c; (void)d; (void)r; hits++; return 1; }
static LONG CALLBACK veh(EXCEPTION_POINTERS *p)
{
    EXCEPTION_RECORD *r = p->ExceptionRecord; DWORD o; if (++limit > 6) ExitProcess(66);
    say(" veh(%lX", r->ExceptionCode); if (r->ExceptionCode == 0xC0000005) say(",%lX,%s", r->ExceptionInformation[0], r->ExceptionInformation[1] == (ULONG_PTR)hp ? "the_handler" : "other"); say(")");
    if (fix && r->ExceptionCode == 0xC0000005 && r->ExceptionInformation[1] == (ULONG_PTR)hp) { VirtualProtect(hp, 16, PAGE_EXECUTE_READWRITE, &o); return EXCEPTION_CONTINUE_EXECUTION; }
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG WINAPI last(EXCEPTION_POINTERS *p) { say(" filter(%lX,%lX) hits=%ld", p->ExceptionRecord->ExceptionCode, p->ExceptionRecord->ExceptionFlags, hits); ExitProcess(5); return 0; }
int main(int argc, char **argv)
{
    const char *k = argv[argc - 1]; Rec first, second; DWORD o, fl = 9; BOOL perm = 9; typedef BOOL (WINAPI *SP)(DWORD); typedef BOOL (WINAPI *GP)(HANDLE, DWORD *, BOOL *); HMODULE m = GetModuleHandleA("kernel32.dll");
    if (k[4] == 'f') { SP s = (SP)(void *)GetProcAddress(m, "SetProcessDEPPolicy"); say(" SetProcessDEPPolicy(0)=%d", s ? s(0) : -1); }
    { GP g = (GP)(void *)GetProcAddress(m, "GetProcessDEPPolicy"); if (g) g(GetCurrentProcess(), &fl, &perm); say(" dep=%ld,%d;", fl, perm); }
    body(hdata);
    switch (k[0]) { case 'a': hp = hdata; break; case 'b': case 'c': hp = hcode; VirtualProtect(hcode, 4096, PAGE_NOACCESS, &o); break; case 'r': hp = hcode; VirtualProtect(hcode, 4096, PAGE_READONLY, &o); break;
    case 'd': hp = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_READWRITE); body(hp); break; case 'x': hp = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE); body(hp); break; case 'n': hp = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE); body(hp); VirtualProtect(hp, 4096, PAGE_NOACCESS, &o); break;
    case 'f': hp = (BYTE *)plain; break; case 'z': hp = NULL; break; case '9': hp = (BYTE *)0x9000; break; }
    fix = k[3] == 'x'; if (k[3] != '-') AddVectoredExceptionHandler(1, veh); SetUnhandledExceptionFilter(last);
    __asm__("movl %%fs:0,%0" : "=r"(o));
    if (k[5] == 'e') o = (DWORD)-1;      /* the chain ends here: what the server edition says to it */
    first.h = k[2] == '1' ? hp : (BYTE *)good; second.h = k[2] == '1' ? (BYTE *)good : hp; first.next = &second; second.next = (Rec *)o;
    if ((char *)&first > (char *)&second) { Rec *t; first.next = (Rec *)o; second.next = &first; t = &second; second.h = k[2] == '1' ? hp : (BYTE *)good; first.h = k[2] == '1' ? (BYTE *)good : hp; __asm__ volatile("movl %0,%%fs:0" : : "r"(t) : "memory"); }
    else __asm__ volatile("movl %0,%%fs:0" : : "r"(&first) : "memory");
    if (k[1] == 'E') RaiseException(0xE0001440, 0, 0, NULL); else if (k[1] == 'A') *(volatile int *)0x1000 = 1; else __asm__ volatile("int3");
    __asm__ volatile("movl %0,%%fs:0" : : "r"(o) : "memory"); say(" went on"); return 7;
}
