/* stk28.c - made by cl: overflow of a thread's stack, first without _resetstkoflw, then after it (WWS3-4). stk28 COMMIT_KB VEH(0,1) RESET(0,1) */
#include <windows.h>
#include <malloc.h>
#include <stdlib.h>
#pragma comment(lib, "user32.lib")
static void say(const char *f, ...) { char b[300]; DWORD w; va_list a; int n; va_start(a, f); n = wvsprintfA(b, f, a); va_end(a); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), b, n, &w, NULL); }
static volatile LONG seen; static LONG CALLBACK veh(EXCEPTION_POINTERS *e) { if (e->ExceptionRecord->ExceptionCode == 0xC00000FD) seen = 1; else if (e->ExceptionRecord->ExceptionCode == 0xC0000005) seen = 5; return 0; }
#pragma optimize("", off)
static __declspec(noinline) int deep(int n) { volatile char b[900]; b[0] = (char)n; b[899] = 1; return deep(n + 1) + b[0]; }
#pragma optimize("", on)
static void shape(const char *w) { MEMORY_BASIC_INFORMATION m; char *p, *base; char x; VirtualQuery(&x, &m, sizeof m); base = m.AllocationBase; say(" %s:", w); for (p = base; VirtualQuery(p, &m, sizeof m) && m.AllocationBase == base; p += m.RegionSize) say("%s%s%dK", p == base ? "" : ",", m.State == MEM_RESERVE ? "R" : m.Protect & PAGE_GUARD ? "G" : "C", (int)(m.RegionSize >> 10)); }
static int again;
static DWORD WINAPI t(void *x)
{
    int i; DWORD c = 0; (void)x; shape("new");
    for (i = 0; i < 3; i++) { __try { deep(0); } __except (c = GetExceptionCode(), EXCEPTION_EXECUTE_HANDLER) { say(" overflow_%d=%X,vectored=%d", i + 1, c, seen); } seen = 0; shape("then"); if (again) say(" reset=%d", _resetstkoflw()); }
    return 0;
}
int main(int argc, char **argv) { HANDLE h; SetErrorMode(SEM_NOGPFAULTERRORBOX); if (argc < 4) return 1; again = atoi(argv[3]); if (atoi(argv[2])) AddVectoredExceptionHandler(1, veh); h = CreateThread(NULL, (SIZE_T)atoi(argv[1]) << 10, t, NULL, 0, NULL); WaitForSingleObject(h, 8000); say(" end"); return 77; }
