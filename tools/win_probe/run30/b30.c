/* b30.exe SECTION HOW MODE [WHO]: a thread that ends with 77 when Rmt.go is set (row RMB-4). HOW: r return, e ExitThread, k waits to be ended. MODE: i idle, b busy, d with d30.dll, l another thread holds the loader lock for 500 ms, s every other thread is suspended.
 * WHO: m the first thread itself, o another one, g another one, and this program is started again by itself (its starter's starter looks) */
#include "rmt.h"
#include <stdio.h>
static Rmt *s; static char how, mode;
static DWORD WINAPI spin(void *x) { (void)x; while (!s->spin) {} return 0; }
static DWORD WINAPI idle(void *x) { (void)x; Sleep(INFINITE); return 0; }
static void work(void) { s->tid = (LONG)GetCurrentThreadId(); s->ready = 1; while (!s->go) { if (mode != 'b') Sleep(0); } if (how == 'k') Sleep(INFINITE); s->t_end = now_(); s->ended = 1; }
static DWORD WINAPI tested(void *x) { (void)x; work(); if (how == 'e') ExitThread(77); return 77; }
static DWORD WINAPI locker(void *x) { LONG_PTR c; void (NTAPI *l)(ULONG, ULONG *, ULONG_PTR *), (NTAPI *u)(ULONG, ULONG_PTR); HMODULE n = GetModuleHandleA("ntdll.dll"); (void)x; l = (void *)GetProcAddress(n, "LdrLockLoaderLock"); u = (void *)GetProcAddress(n, "LdrUnlockLoaderLock"); while (!s->ready) Sleep(1); l(1, NULL, (ULONG_PTR *)&c); s->lock = 1; while (!s->ended) Sleep(0); Sleep(500); s->t_lock = now_(); u(0, (ULONG_PTR)c); Sleep(INFINITE); return 0; }
int main(int c, char **v)
{
    HANDLE m, t; HMODULE d; int i; DWORD id; if (c < 5) return 2; m = OpenFileMappingA(FILE_MAP_WRITE, FALSE, v[1]); s = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL; if (!s) return 3; how = v[2][0]; mode = v[3][0];
    if (v[4][0] == 'g') { char f[MAX_PATH], b[600]; STARTUPINFOA si; PROCESS_INFORMATION pi; GetModuleFileNameA(NULL, f, MAX_PATH); snprintf(b, sizeof b, "\"%s\" %s %s %s o", f, v[1], v[2], v[3]); memset(&si, 0, sizeof si); si.cb = sizeof si; return !CreateProcessA(f, b, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi); }
    s->pid = (LONG)GetCurrentProcessId(); if (mode == 'd') { char f[MAX_PATH]; GetModuleFileNameA(NULL, f, MAX_PATH); strcpy(strrchr(f, '\\') + 1, "d30.dll"); d = LoadLibraryA(f); if (!d) return 4; *(Rmt **)GetProcAddress(d, "d_sh") = s; }
    if (mode == 'b') for (i = 0; i < 8; i++) CreateThread(NULL, 0, spin, NULL, 0, NULL); if (mode == 'l') { CreateThread(NULL, 0, locker, NULL, 0, NULL); }
    if (v[4][0] == 'm') { if (mode != 'b') CreateThread(NULL, 0, idle, NULL, 0, NULL); work(); ExitThread(77); }
    t = CreateThread(NULL, 0, tested, NULL, 0, &id); (void)t; if (mode == 's') { while (!s->ready) Sleep(1); SuspendThread(GetCurrentThread()); } Sleep(INFINITE); return 0;
}
