/* gpg30.c - gpg28.c with one more way: the last letter u counts the calls of the vectored handler at a fixed place of the output, without a limit (row GPB-2). gpg28.c - x86: which handler records are asked (questions GPG a to c, f). Built with clang and lld, without a C runtime (build/gpg28.sh): gpg28t.exe has a table of handlers and NXCOMPAT, gpg28.exe NXCOMPAT and no table, gpg28n.exe neither.
 * The last word of the command line: handler, exception (E, A, 3), place (1 first, 2 behind a good record), vectored handler (- none, v looks, x opens the page), p: SetProcessDEPPolicy(1) first. The DLL: environment GPG_DLL.
 * Every tested handler is the same few bytes: record->hits++, return ExceptionContinueSearch. */
#include <windows.h>
typedef struct Rec { struct Rec *next; void *h; LONG hits, pad; } Rec;
extern char __safe_se_handler_table[], __safe_se_handler_count[];
#ifdef TABLE
const void *const _load_config_used[18] = { (void *)72, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, __safe_se_handler_table, __safe_se_handler_count };
#endif
void *memset(void *d, int c, size_t n) { char *p = d; while (n--) *p++ = (char)c; return d; }
static void say(const char *f, ...) { char b[300]; DWORD w; va_list a; int n; va_start(a, f); n = wvsprintfA(b, f, a); va_end(a); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), b, (DWORD)n, &w, NULL); }
#define HCODE ".byte 0x8b,0x44,0x24,0x08,0xff,0x40,0x08,0xb8,1,0,0,0,0xc3\n"
__asm__(".section .hcode,\"xr\"\n.balign 4096\n.globl _hcode\n.def _hcode;.scl 2;.type 32;.endef\n_hcode:\n" HCODE ".fill 4083,1,0xCC\n.text\n.globl _hopen\n.def _hopen;.scl 2;.type 32;.endef\n_hopen:\n" HCODE ".balign 16\n.globl _hout\n.def _hout;.scl 2;.type 32;.endef\n_hout:\n" HCODE ".safeseh _hcode\n.safeseh _hopen\n.safeseh _good\n");
extern BYTE hcode[], hopen[], hout[]; static const BYTE body[] = { 0x8b,0x44,0x24,0x08,0xff,0x40,0x08,0xb8,1,0,0,0,0xc3 }; static BYTE *hp; static int limit, fix; static Rec *tested;
int __cdecl good(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { (void)f; (void)c; (void)d; if (++limit > 6) ExitProcess(66); say(" good(%lX,%lX)", r->ExceptionCode, r->ExceptionFlags); return 1; }
static LONG cnt_, pos_; static char *top_;
static LONG CALLBACK vehu(EXCEPTION_POINTERS *p) { char b[80]; DWORD w; int n = wvsprintfA(b, " calls=%05ld code=%08lX used_stack_KB=%05ld", (char *)(LONG[]){ ++cnt_, (LONG)p->ExceptionRecord->ExceptionCode, (LONG)(top_ - (char *)&w) / 1024 }); SetFilePointer(GetStdHandle(STD_OUTPUT_HANDLE), pos_, NULL, 0); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), b, (DWORD)n, &w, NULL); return 0; }
static LONG CALLBACK veh(EXCEPTION_POINTERS *p) { EXCEPTION_RECORD *r = p->ExceptionRecord; DWORD o; if (++limit > 6) ExitProcess(66); say(" veh(%lX", r->ExceptionCode); if (r->ExceptionCode == 0xC0000005) say(",%lX,%s", r->ExceptionInformation[0], r->ExceptionInformation[1] == (ULONG_PTR)hp ? "the_handler" : "other"); say(")"); if (fix && r->ExceptionCode == 0xC0000005 && r->ExceptionInformation[1] == (ULONG_PTR)hp) { VirtualProtect(hp, 16, PAGE_EXECUTE_READWRITE, &o); return EXCEPTION_CONTINUE_EXECUTION; } return EXCEPTION_CONTINUE_SEARCH; }
static LONG WINAPI last(EXCEPTION_POINTERS *p) { say(" filter(%lX,%lX) hits=%ld", p->ExceptionRecord->ExceptionCode, p->ExceptionRecord->ExceptionFlags, tested->hits); ExitProcess(5); return 0; }
void start(void)
{
    const char *k = GetCommandLineA(); Rec room[4], *first, *second; DWORD o, fl = 9; BOOL perm = 9; HANDLE f, m; char dll[300]; typedef BOOL (WINAPI *SP)(DWORD); typedef BOOL (WINAPI *GP)(HANDLE, DWORD *, BOOL *); HMODULE kk = GetModuleHandleA("kernel32.dll"); while (*k) k++; while (k[-1] != ' ') k--; GetEnvironmentVariableA("GPG_DLL", dll, 300); memset(room, 0, sizeof room);
    if (k[4] == 'p') { SP s = (SP)(void *)GetProcAddress(kk, "SetProcessDEPPolicy"); SetLastError(0); o = (DWORD)s(1); say(" SetProcessDEPPolicy(1)=%d/%lu", o, GetLastError()); } { GP g = (GP)(void *)GetProcAddress(kk, "GetProcessDEPPolicy"); if (g) g(GetCurrentProcess(), &fl, &perm); say(" dep=%ld,%d;", fl, perm); }
    switch (k[0]) { case 'a': hp = hopen; break; case 'b': hp = hcode; VirtualProtect(hcode, 4096, PAGE_NOACCESS, &o); break; case 'r': hp = hcode; VirtualProtect(hcode, 4096, PAGE_READONLY, &o); break; case 'u': hp = hout; break; case 'm': hp = (BYTE *)good; break;
    case 's': case 'w': f = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, k[0] == 's' ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE, 0, 4096, NULL); hp = MapViewOfFile(f, k[0] == 's' ? FILE_MAP_WRITE | FILE_MAP_EXECUTE : FILE_MAP_WRITE, 0, 0, 0); if (hp) for (o = 0; o < sizeof body; o++) hp[o] = body[o]; break;
    case 'i': f = CreateFileA(dll, GENERIC_READ | GENERIC_EXECUTE, 3, NULL, OPEN_EXISTING, 0, NULL); m = CreateFileMappingA(f, NULL, PAGE_EXECUTE_READ | SEC_IMAGE, 0, 0, NULL); hp = m ? MapViewOfFile(m, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0) : NULL; if (!hp) say(" no view/%lu", GetLastError()); else hp += 0x1010; break;
    case 'd': case 'c': hp = (BYTE *)LoadLibraryA(dll); if (!hp) say(" no DLL/%lu", GetLastError()); else hp += 0x1010; if (hp && k[0] == 'c') VirtualProtect(hp, 16, PAGE_NOACCESS, &o); break;
    case 'v': case 'x': hp = VirtualAlloc(NULL, 4096, MEM_COMMIT, k[0] == 'v' ? PAGE_READWRITE : PAGE_EXECUTE_READWRITE); for (o = 0; o < sizeof body; o++) hp[o] = body[o]; break; }
    if (!hp) { say(" not set up"); ExitProcess(9); } fix = k[3] == 'x'; top_ = (char *)&o; pos_ = (LONG)SetFilePointer(GetStdHandle(STD_OUTPUT_HANDLE), 0, NULL, 1); if (k[3] != '-') AddVectoredExceptionHandler(1, k[3] == 'u' ? vehu : veh); SetUnhandledExceptionFilter(last); __asm__ volatile("movl %%fs:0,%0" : "=r"(o));
    /* records lie on the stack with rising addresses, as the system wants it */
    first = &room[0]; second = &room[2]; if (k[2] == '1') { tested = k[0] == 'm' ? (Rec *)((char *)first + 2) : first; tested->h = hp; tested->next = second; second->h = good; second->next = (Rec *)(ULONG_PTR)o; first = tested; } else { tested = k[0] == 'm' ? (Rec *)((char *)second + 2) : second; first->h = good; first->next = tested; tested->h = hp; tested->next = (Rec *)(ULONG_PTR)o; }
    __asm__ volatile("movl %0,%%fs:0" : : "r"(first) : "memory"); if (k[1] == 'E') RaiseException(0xE0001440, 0, 0, NULL); else if (k[1] == 'A') *(volatile int *)0x1000 = 1; else __asm__ volatile("int3"); __asm__ volatile("movl %0,%%fs:0" : : "r"(o) : "memory"); say(" went on"); ExitProcess(7);
}
