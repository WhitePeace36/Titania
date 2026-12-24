/* s30.c - what a frame handler may answer (question 48 a), and data that runs after SetProcessDEPPolicy(0) (row GPB-1). s30n.exe is the same without NXCOMPAT.
 * s30 d ANSWER KIND: the inner frame's handler answers ANSWER once (then 1), an outer one looks on; KIND c: continuable, n: not. s30 p: DEP. */
#include <windows.h>
#include <stdio.h>
#include <setjmp.h>
static int answer, told, calls; static char kind;
static const char *nest(EXCEPTION_RECORD *r) { static char b[30]; if (!r->ExceptionRecord) return "none"; snprintf(b, sizeof b, "%lX", r->ExceptionRecord->ExceptionCode); return b; }
static void tell(const char *who, EXCEPTION_RECORD *r) { printf(" %s(%lX,flags=%lX,n=%lu,record=%s)", who, r->ExceptionCode, r->ExceptionFlags, r->NumberParameters, nest(r)); fflush(stdout); if (++calls > 14) { printf(" ..."); fflush(stdout); TerminateProcess(GetCurrentProcess(), 66); } }
static LONG CALLBACK veh(EXCEPTION_POINTERS *p) { tell("vectored", p->ExceptionRecord); return 0; }
static LONG WINAPI last(EXCEPTION_POINTERS *p) { tell("filter", p->ExceptionRecord); fflush(stdout); TerminateProcess(GetCurrentProcess(), 5); return 0; }
int __cdecl inner_h(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d);
int __cdecl inner_h(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { (void)f; (void)c; (void)d; tell("inner", r); if (told++) return 1; return answer; }
int __cdecl outer_h(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d);
int __cdecl outer_h(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { (void)f; (void)c; (void)d; tell("outer", r); return 1; }
static __attribute__((noinline)) void thrower(void) { if (kind == 'a') *(volatile int *)0x1000 = 1; else RaiseException(0xE0001440, kind == 'n' ? 1 : 0, 0, NULL); printf(" went_on"); fflush(stdout); }
#ifdef _WIN64
void in_(void (*f)(void)); void out_(void (*f)(void));
#define FRAME(n, h) __asm__(".text\n.globl " #n "\n.def " #n "; .scl 2; .type 32; .endef\n.seh_proc " #n "\n" #n ":\n subq $40,%rsp\n.seh_stackalloc 40\n.seh_endprologue\n.seh_handler " #h ", @except, @unwind\n callq *%rcx\n nop\n addq $40,%rsp\n ret\n.seh_endproc\n")
FRAME(in_, inner_h); FRAME(out_, outer_h);
static __attribute__((noinline)) void mid(void) { in_(thrower); __asm__ volatile("nop"); }
static void run(void) { out_(mid); }
#else
typedef struct Rec { struct Rec *next; void *h; } Rec;
static void run(void) { volatile Rec r[2]; Rec *o; __asm__ volatile("movl %%fs:0,%0" : "=r"(o)); r[1].next = o; r[1].h = (void *)outer_h; r[0].next = (Rec *)&r[1]; r[0].h = (void *)inner_h; __asm__ volatile("movl %0,%%fs:0" : : "r"(&r[0]) : "memory"); thrower(); __asm__ volatile("movl %0,%%fs:0" : : "r"(o) : "memory"); }
#endif
static jmp_buf jb; static DWORD jc; static ULONG_PTR ji; static LONG CALLBACK back(EXCEPTION_POINTERS *p) { jc = p->ExceptionRecord->ExceptionCode; ji = p->ExceptionRecord->NumberParameters ? p->ExceptionRecord->ExceptionInformation[0] : 99; longjmp(jb, 1); }
static BYTE inimage[16];
static void go(const char *n, void *m) { static const BYTE code[] = { 0xB8, 42, 0, 0, 0, 0xC3 }; DWORD o; MEMORY_BASIC_INFORMATION b; if (!m) { printf(" %s=no_memory", n); return; } VirtualQuery(m, &b, sizeof b); if (b.Protect == PAGE_READONLY) { VirtualProtect(m, 16, PAGE_READWRITE, &o); memcpy(m, code, 6); VirtualProtect(m, 16, PAGE_READONLY, &o); } else memcpy(m, code, 6); if (!setjmp(jb)) { int r = ((int (*)(void))m)(); printf(" %s=ran_%d", n, r); } else printf(" %s=%lX,%lX", n, jc, (ULONG)ji); printf("/%lX", b.Protect); fflush(stdout); }
static void state(void) { DWORD f = 99; BOOL p = 99, r; typedef BOOL (WINAPI *G)(HANDLE, DWORD *, BOOL *); G g = (G)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetProcessDEPPolicy"); ULONG e = 0; LONG st; typedef LONG (NTAPI *Q)(HANDLE, int, void *, ULONG, ULONG *); Q q = (Q)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess"); SetLastError(0); r = g ? g(GetCurrentProcess(), &f, &p) : -1; st = q(GetCurrentProcess(), 34, &e, 4, NULL); printf(" GetProcessDEPPolicy=%d(%lu,%d)/%lu class34=%lX:%lX", r, f, p, GetLastError(), st, e); }
static void all(void) { BYTE st[32]; void *h = HeapAlloc(GetProcessHeap(), 0, 64), *v = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_READWRITE), *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_READONLY); HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL); void *w = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0); go("heap", h); go("stack", st); go("data_of_the_image", inimage); go("READWRITE", v); go("READONLY", ro); go("view", w); }
static void set(DWORD v) { typedef BOOL (WINAPI *S)(DWORD); S s = (S)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetProcessDEPPolicy"); BOOL r; SetLastError(0); if (!s) { printf(" | no SetProcessDEPPolicy"); return; } r = s(v); printf(" | SetProcessDEPPolicy(%lu)=%d/%lu", v, r, GetLastError()); state(); }
int main(int c, char **v)
{
    if (c < 2) return 2;
    if (v[1][0] == 'p') { const char *q; int i = 0; AddVectoredExceptionHandler(1, back); { typedef int (WINAPI *Y)(void); Y y = (Y)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetSystemDEPPolicy"); printf(" GetSystemDEPPolicy=%d", y ? y() : -1); } state(); all(); for (q = c > 2 ? v[2] : ""; *q && i < 6; q++, i++) { set((DWORD)(*q - '0')); all(); } return 0; }
    answer = atoi(v[2]); kind = v[3][0]; AddVectoredExceptionHandler(1, veh); SetUnhandledExceptionFilter(last); run(); printf(" returned"); return 7;
}
