/* Linked into every test program by own-tests.yml (Titania's tests on real Windows).
 * Always: unbuffered stdout, so that a crash or the time limit loses no line.
 * OWN_TRACE set (second pass of a program that crashed or hung): an unhandled exception prints "OWN RAISED ..." and the
 * program goes on after its call, which returns the exception code; a main thread that is idle for OWN_TRACE seconds
 * prints "OWN HANG ...", and its synchronous I/O and dialogs are cancelled. "prog=" lists the program's own return
 * addresses on the stack (offsets in the .exe); run.py turns them into file:line. */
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
/* own_show.h: the two sides of a comparison that failed; the test's last error survives */
static void value(char *o, size_t n, const void *p, int size, int cls, int kind)
{
    unsigned long long v = 0;
    const unsigned char *s = NULL;
    int i, k = 0;
    if (kind) {
        unsigned char b[256]; SIZE_T got = 0; int want = kind < 0 ? -kind : 160;
        memcpy(&s, p, sizeof s);
        if (want > 48 && kind < 0) want = 48;
        while (want > 0 && !ReadProcessMemory(GetCurrentProcess(), s, b, want, &got)) want -= kind == 2 ? 2 : 1;
        if (!s || want <= 0) { snprintf(o, n, "%p", (void *)s); return; }
        if (kind < 0) { for (i = 0; i < want; i++) k += snprintf(o + k, n - k, "%02x", b[i]); return; }
        o[k++] = '"';
        for (i = 0; i + kind <= want && k < (int)n - 12; i += kind) {
            unsigned c = kind == 1 ? b[i] : b[i] | b[i + 1] << 8;
            if (!c) break;
            if (c >= 32 && c < 127) o[k++] = (char)c; else k += snprintf(o + k, n - k, "\\x%x", c);
        }
        o[k++] = '"'; o[k] = 0; return;
    }
    if (cls == 8) { if (size == 4) { float f; memcpy(&f, p, 4); snprintf(o, n, "%.9g", f); } else { double d; memcpy(&d, p, 8); snprintf(o, n, "%.17g", d); } return; }
    if (size > 8) { snprintf(o, n, "(%d bytes)", size); return; }
    memcpy(&v, p, size);
    snprintf(o, n, v > 9 ? "%llu=0x%llx" : "%llu", v, v);
}
void own_show(int line, const char *text, const void *l, int lsize, int lclass, const void *r, int rsize, int rclass, int kind)
{
    DWORD e = GetLastError(), w;
    static char b[2048];
    char x[512], y[512];
    int n;
    value(x, sizeof x, l, lsize, lclass, kind); value(y, sizeof y, r, rsize, rclass, kind);
    n = snprintf(b, sizeof b, "OWN SHOW line %d: %.300s: %s, test wants %s (last error %lu)\n", line, text, x, y, e);
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), b, n < (int)sizeof b ? n : (int)sizeof b - 1, &w, NULL);
    SetLastError(e);
}
#ifdef _WIN64
#define IP Rip
#define SP Rsp
#else
#define IP Eip
#define SP Esp
#endif
static ULONG_PTR code_lo, code_hi;
static int in_prog(ULONG_PTR a) { return a > code_lo && a < code_hi; }
/* the state after the program's innermost call has returned; the call returns the exception code. 0: no such call */
static int leave_call(CONTEXT *c, DWORD code)
{
#ifdef _WIN64
    int n = 0;
    do {
        DWORD64 base = 0, frame; void *data;
        RUNTIME_FUNCTION *f = RtlLookupFunctionEntry(c->Rip, &base, NULL);
        if (++n > 200) return 0;
        if (f) RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, c->Rip, f, c, &data, &frame, NULL);
        else {
            DWORD64 ret; SIZE_T got;
            if (!ReadProcessMemory(GetCurrentProcess(), (void *)c->Rsp, &ret, 8, &got)) return 0;
            c->Rip = ret; c->Rsp += 8;
        }
        if (!c->Rip) return 0;
    } while (!in_prog(c->Rip));
    c->Rax = code;
#else       /* the DLLs and the programs (-O0) keep EBP frames; what a stdcall function pops does not matter to those */
    ULONG_PTR f[2], bp = c->Ebp, *seh = (ULONG_PTR *)NtCurrentTeb();
    SIZE_T got; int n = 0;
    if (ReadProcessMemory(GetCurrentProcess(), (void *)c->Esp, f, 4, &got) && in_prog(f[0]) && !GetModuleHandleExA(6, (char *)c->Eip, (HMODULE *)&f[1])) {
        c->Eip = f[0]; c->Esp += 4; c->Eax = code; c->ContextFlags = CONTEXT_FULL;      /* a call to a bad address */
        return 1;
    }
    for (;;) {
        if (++n > 200 || bp < c->Esp || !ReadProcessMemory(GetCurrentProcess(), (void *)bp, f, 8, &got)) return 0;
        if (in_prog(f[1])) break;
        if (f[0] <= bp) return 0;
        bp = f[0];
    }
    c->Eip = f[1]; c->Esp = bp + 8; c->Ebp = f[0]; c->Eax = code;
    while (seh[0] != (ULONG_PTR)-1 && seh[0] < c->Esp) seh[0] = *(ULONG_PTR *)seh[0];
#endif
    c->ContextFlags = CONTEXT_FULL;
    return 1;
}
static LONG WINAPI unhandled(EXCEPTION_POINTERS *e)
{
    static LONG count;
    DWORD code = e->ExceptionRecord->ExceptionCode;
    CONTEXT c = *e->ContextRecord;
    LONG (NTAPI *go)(CONTEXT *, BOOLEAN) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtContinue");
    if (InterlockedIncrement(&count) <= 300 && code != EXCEPTION_STACK_OVERFLOW && leave_call(&c, code)) {
        report("RAISED", code, (ULONG_PTR)e->ExceptionRecord->ExceptionAddress, grab(e->ContextRecord->SP));
        go(&c, FALSE);
    }
    report("CRASH", code, (ULONG_PTR)e->ExceptionRecord->ExceptionAddress, grab(e->ContextRecord->SP));
    return EXCEPTION_CONTINUE_SEARCH;
}
static BOOL CALLBACK close_dialog(HWND h, LPARAM u)
{
    int (WINAPI *cls)(HWND, char *, int) = (void *)GetProcAddress((HMODULE)u, "GetClassNameA");
    BOOL (WINAPI *post)(HWND, UINT, WPARAM, LPARAM) = (void *)GetProcAddress((HMODULE)u, "PostMessageA");
    char b[16];
    if (cls(h, b, sizeof b) && !strcmp(b, "#32770")) { post(h, WM_COMMAND, IDCANCEL, 0); post(h, WM_COMMAND, IDOK, 0); }
    return TRUE;
}
/* a main thread that does nothing for a while: where it is; then its synchronous I/O and its dialogs are ended */
static DWORD WINAPI watchdog(void *tid)
{
    static CONTEXT c;
    size_t n;
    int i;
    FILETIME a, b, k0, u0, k1, u1;
    ULONG_PTR ip;
    for (i = 0; i < 6;) {
        GetThreadTimes(main_thread, &a, &b, &k0, &u0);
        c.ContextFlags = CONTEXT_CONTROL; GetThreadContext(main_thread, &c); ip = c.SP;
        Sleep(delay_ms);
        GetThreadTimes(main_thread, &a, &b, &k1, &u1);
        if (SuspendThread(main_thread) == (DWORD)-1) return 0;
        c.ContextFlags = CONTEXT_CONTROL;
        GetThreadContext(main_thread, &c);
        n = grab(c.SP);
        ResumeThread(main_thread);
        if (c.SP != ip || memcmp(&k0, &k1, sizeof k0) || memcmp(&u0, &u1, sizeof u0)) continue;
        i++;
        report("HANG", 0, c.IP, n);
        CancelSynchronousIo(main_thread);
        HMODULE u = GetModuleHandleA("user32.dll");
        if (u) {
            BOOL (WINAPI *en)(DWORD, WNDENUMPROC, LPARAM) = (void *)GetProcAddress(u, "EnumThreadWindows");
            en((DWORD)(ULONG_PTR)tid, close_dialog, (LPARAM)u);
        }
    }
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
    code_lo = (ULONG_PTR)&__ImageBase + ((IMAGE_NT_HEADERS *)((ULONG_PTR)&__ImageBase + __ImageBase.e_lfanew))->OptionalHeader.BaseOfCode;
    code_hi = code_lo + ((IMAGE_NT_HEADERS *)((ULONG_PTR)&__ImageBase + __ImageBase.e_lfanew))->OptionalHeader.SizeOfCode;
    CloseHandle(CreateThread(NULL, 0, watchdog, (void *)(ULONG_PTR)GetCurrentThreadId(), 0, NULL));
    SetLastError(0);
}
