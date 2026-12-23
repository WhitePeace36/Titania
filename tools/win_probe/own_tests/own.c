/* Linked into every test program by own-tests.yml (Titania's tests on real Windows).
 * Always: unbuffered stdout, so that a crash or the time limit loses no line.
 * OWN_TRACE set (second pass of a program that crashed or hung): one line "OWN ..." with the place of an unhandled
 * exception, or of the main thread after OWN_TRACE seconds. "prog=" lists the program's own return addresses on the
 * stack (offsets in the .exe); run.py turns them into file:line. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern IMAGE_DOS_HEADER __ImageBase;
static ULONG_PTR stack_copy[8192];
static HANDLE main_thread;
static DWORD delay_ms;

static char *hex(char *o, ULONG_PTR v)
{
    char t[20]; int n = 0;
    do t[n++] = "0123456789abcdef"[v & 15]; while (v >>= 4);
    while (n) *o++ = t[--n];
    return o;
}
static char *put(char *o, const char *s) { while (*s) *o++ = *s++; return o; }
static size_t grab(ULONG_PTR sp)       /* words from the stack pointer up, as far as readable */
{
    size_t n = 0;
    while (n < 8192) {
        SIZE_T got = 0, w = (4096 - (sp & 4095)) / sizeof(ULONG_PTR);
        if (w > 8192 - n) w = 8192 - n;
        if (!w || !ReadProcessMemory(GetCurrentProcess(), (void *)sp, stack_copy + n, w * sizeof(ULONG_PTR), &got)) break;
        n += w; sp += w * sizeof(ULONG_PTR);
    }
    return n;
}
static void report(const char *what, DWORD code, ULONG_PTR ip, size_t n)
{
    static char b[4096];
    char name[MAX_PATH] = "?", *o = b, *s;
    HMODULE m = NULL;
    ULONG_PTR base = (ULONG_PTR)&__ImageBase;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + __ImageBase.e_lfanew);
    ULONG_PTR lo = base + nt->OptionalHeader.BaseOfCode, hi = lo + nt->OptionalHeader.SizeOfCode;
    DWORD w; int k = 0;
    size_t i;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (char *)ip, &m) && m)
        GetModuleFileNameA(m, name, MAX_PATH);
    s = strrchr(name, '\\');
    o = put(o, "\nOWN "); o = put(o, what); o = put(o, " code="); o = hex(o, code);
    o = put(o, " at="); o = put(o, s ? s + 1 : name); *o++ = '+'; o = hex(o, m ? ip - (ULONG_PTR)m : ip);
    o = put(o, " prog=");
    if (ip >= lo && ip < hi) { o = hex(o, ip - base); *o++ = ','; k++; }
    for (i = 0; i < n && k < 24; i++)
        if (stack_copy[i] > lo && stack_copy[i] < hi) { o = hex(o, stack_copy[i] - 1 - base); *o++ = ','; k++; }
    *o++ = '\n';
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), b, (DWORD)(o - b), &w, NULL);
}
#ifdef _WIN64
#define IP Rip
#define SP Rsp
#else
#define IP Eip
#define SP Esp
#endif
static LONG WINAPI unhandled(EXCEPTION_POINTERS *e)
{
    report("CRASH", e->ExceptionRecord->ExceptionCode, (ULONG_PTR)e->ExceptionRecord->ExceptionAddress, grab(e->ContextRecord->SP));
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI watchdog(void *u)
{
    static CONTEXT c;
    size_t n;
    (void)u;
    Sleep(delay_ms);
    if (SuspendThread(main_thread) == (DWORD)-1) return 0;
    c.ContextFlags = CONTEXT_CONTROL;
    GetThreadContext(main_thread, &c);
    n = grab(c.SP);
    ResumeThread(main_thread);
    report("HANG", 0, c.IP, n);
    return 0;
}
__attribute__((constructor)) static void own_start(void)
{
    char v[16];
    DWORD n;
    if ((void *)GetModuleHandleA(NULL) != (void *)&__ImageBase) return;       /* also linked into the tests' DLLs */
    setvbuf(stdout, NULL, _IONBF, 0);
    n = GetEnvironmentVariableA("OWN_TRACE", v, sizeof v);
    SetLastError(0);
    if (!n || n >= sizeof v) return;
    delay_ms = (DWORD)atoi(v) * 1000;
    SetUnhandledExceptionFilter(unhandled);
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &main_thread, 0, FALSE, DUPLICATE_SAME_ACCESS);
    CloseHandle(CreateThread(NULL, 0, watchdog, NULL, 0, NULL));
    SetLastError(0);
}
