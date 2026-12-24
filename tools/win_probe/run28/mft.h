/* mft.h - many manifests at once: does CreateActCtxW take the text, does a program start that has it beside itself (a small program without a manifest of its own; exit code 77) */
#pragma once
#include "dog.h"
typedef struct { const char *doc; DWORD act, run, code; int no_run; } Mft;       /* act, run: 0 or the error */
static Mft *mq; static LONG mqn; static volatile LONG mqi, mfno;
static void mft_one(Mft *m)
{
    LONG no = InterlockedIncrement(&mfno); WCHAR f[MAX_PATH], x[MAX_PATH], c[MAX_PATH + 4], leaf[60]; HANDLE h; DWORD w; ACTCTXW a; static const BYTE c64[] = { 0xB8, 77, 0, 0, 0, 0xC3 }; BOOL ok; STARTUPINFOW si; PROCESS_INFORMATION pi;
    _snwprintf(leaf, 60, L"m%lu_%ld.exe", GetCurrentProcessId(), no); path_in(x, leaf); wcscat(leaf, L".manifest"); path_in(f, leaf); h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, m->doc, (DWORD)strlen(m->doc), &w, NULL); CloseHandle(h);
    memset(&a, 0, sizeof a); a.cbSize = sizeof a; a.lpSource = f; SetLastError(0); h = CreateActCtxW(&a); m->act = h == INVALID_HANDLE_VALUE ? GetLastError() : 0; if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
    if (!m->no_run) { static volatile LONG lock; while (InterlockedExchange(&lock, 1)) Sleep(0); mkpe(x, sizeof(void *) == 8, 0, sizeof(void *) == 8 ? 0x140000000ull : 0x400000, c64, sizeof c64, NULL, NULL, 0, NULL, NULL, 0); InterlockedExchange(&lock, 0); memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(c, MAX_PATH + 4, L"\"%ls\"", x); SetLastError(0); ok = CreateProcessW(x, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi); m->run = ok ? 0 : GetLastError(); if (ok) { if (WaitForSingleObject(pi.hProcess, 5000)) { TerminateProcess(pi.hProcess, 0xDEAD); WaitForSingleObject(pi.hProcess, 1000); } GetExitCodeProcess(pi.hProcess, &m->code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); } DeleteFileW(x); }
    DeleteFileW(f);
}
static DWORD WINAPI mft_thread(void *x) { LONG i; (void)x; while ((i = InterlockedIncrement(&mqi) - 1) < mqn) mft_one(&mq[i]); return 0; }
static void mft_run(Mft *m, int n) { HANDLE t[6]; int i; mq = m; mqn = n; mqi = 0; for (i = 0; i < 6; i++) t[i] = CreateThread(NULL, 0, mft_thread, NULL, 0, NULL); WaitForMultipleObjects(6, t, TRUE, INFINITE); for (i = 0; i < 6; i++) CloseHandle(t[i]); }
static const char *mft_say(const Mft *m) { static char r[8][60]; static int k; char *o = r[k++ & 7]; int n = snprintf(o, 60, m->act ? "ctx=%lu" : "ctx=yes", m->act); if (!m->no_run) { if (m->run) snprintf(o + n, 60 - (size_t)n, " start=%lu", m->run); else if (m->code != 77) snprintf(o + n, 60 - (size_t)n, " start=yes(exit %lX)", m->code); else snprintf(o + n, 60 - (size_t)n, " start=yes"); } return o; }
