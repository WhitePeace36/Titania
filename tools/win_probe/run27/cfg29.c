/* cfg29.c - made by cl /guard:cf: SetProcessValidCallTargets in a program with Control Flow Guard (VMX-4). The first run ended with C0000409 at the first call through a checked pointer: with "checked" that is asked alone, else the call is not checked. Each step writes before it works. No C runtime functions. */
#include <windows.h>
#pragma comment(lib, "user32.lib")
typedef struct { ULONG_PTR off, fl; } Cti;
static void say(const char *f, ...) { char b[300]; DWORD w; va_list a; int n; va_start(a, f); n = wvsprintfA(b, f, a); va_end(a); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), b, n, &w, NULL); }
typedef BOOL (WINAPI *Sv)(HANDLE, void *, SIZE_T, ULONG, Cti *);
static __declspec(noinline) __declspec(guard(nocf)) BOOL set(Sv f, void *m, SIZE_T n, Cti *c) { return f(GetCurrentProcess(), m, n, 1, c); }
static __declspec(noinline) int call(int (*f)(void)) { return f(); }
static int seven(void) { return 7; }
int main(int argc, char **argv)
{
    static const struct { DWORD p; const char *n; } k[] = { { 4, "READWRITE" }, { 2, "READONLY" }, { 0x40, "EXECUTE_READWRITE" }, { 0x20, "EXECUTE_READ" }, { 0x40000040, "EXECUTE_READWRITE_TARGETS_INVALID" }, { 0x40000020, "EXECUTE_READ_TARGETS_INVALID" }, { 1, "NOACCESS" } };
    Sv sv = (Sv)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "SetProcessValidCallTargets"); BOOL (WINAPI *gp)(HANDLE, int, void *, SIZE_T) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetProcessMitigationPolicy"); DWORD f = 0x55; int i; 
    say("start: own_call=%d SetProcessValidCallTargets=%s", call(seven), sv ? "there" : "missing"); i = gp(GetCurrentProcess(), 7, &f, 4); say(" policy=%d,%X;", i, f);
    if (argc > 1 && argv[1][0] == 'c') { Cti c = { 0x40, 1 }; BYTE *m = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, 0x40); say(" checked_call:"); i = sv(GetCurrentProcess(), m, 0x1000, 1, &c); say(" %d end", i); return 77; }
    for (i = 0; i < 7; i++) {
        BYTE *m = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, k[i].p); Cti c; BOOL b; int j; say(" %s:%s", k[i].n, m ? "" : "no_memory"); if (!m) continue;
        for (j = 0; j < 4; j++) { c.off = j == 2 ? 8 : 0x40; c.fl = j == 1 ? 0 : j == 3 ? 4 : 1; SetLastError(99); b = set(sv, m, 0x1000, &c); say(" %s=%d/%d,%X", j == 0 ? "valid" : j == 1 ? "invalid" : j == 2 ? "offset_8" : "flags_4", b, b ? 0 : (int)GetLastError(), (DWORD)c.fl); }
        say(";");
    }
    if (argc > 1) { BYTE *m = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, 0x40000040); Cti c = { 0, 1 }; m[0] = 0xB8; m[1] = 9; m[2] = m[3] = m[4] = 0; m[5] = 0xC3; if (argv[1][0] == 'v') say(" set=%d", set(sv, m, 0x1000, &c)); say(" call_of_%s_target:", argv[1][0] == 'v' ? "a_valid" : "an_invalid"); say(" %d", call((int (*)(void))m)); }
    say(" end"); return 77;
}
