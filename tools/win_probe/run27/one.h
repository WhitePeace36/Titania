/* one.h - runs a program that lies in folder x27_64 or x27_32 beside the oracle (copied there by sweepNNN_build.cmd; golden sees the same files) */
#include "../bytes_run.inc"
static WCHAR *beside(WCHAR *o, const WCHAR *f) { WCHAR *s; GetModuleFileNameW(NULL, o, MAX_PATH); s = wcsrchr(o, L'\\'); _snwprintf(s + 1, 80, L"%ls\\%ls", sizeof(void *) == 8 ? L"x27_64" : L"x27_32", f); return o; }
/* adds "exit=..; what it wrote" to the row; id: a number of its own for the output file */
static __inline void one(const WCHAR *prog, const char *args, int id, DWORD ms, int max)
{
    WCHAR out[MAX_PATH], a[300]; DWORD code = 0, late; char *b, *q; HANDLE h, p; _snwprintf(a, 300, L"%hs", args); h = outfile(out, id); p = start(prog, a, h);
    if (!p) { SAY(" not started %lu", GetLastError()); CloseHandle(h); return; }
    late = WaitForSingleObject(p, ms); if (late) TerminateProcess(p, 0xDEAD); WaitForSingleObject(p, 1000); GetExitCodeProcess(p, &code); CloseHandle(p); b = slurp(h); for (q = b; *q; q++) if (*q == '\r' || *q == '\n' || *q == '\t') *q = ' ';
    SAY(" exit=%lX%s;%.*s", code, late ? " BY FORCE" : "", max, b); free(b);
}
