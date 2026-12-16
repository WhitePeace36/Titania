/*
 * sweep54_oracle.c - Sweep Pack 54: Multi-Step Cross-Process, Job, File-Share, Section & SEH Fuzzer #20
 *
 * 5 domains x 200 steps = 1,000 stateful transitions:
 *   1. fuzz.xproc_ipc   Handle inheritance/protect flags, anonymous pipes, DuplicateHandle (same/reduced
 *                       access, CLOSE_SOURCE, pseudo handles, invalid), named event/mutex/semaphore
 *                       cross-handle signalling, abandoned mutex, CreateProcessW failure probes and
 *                       self re-exec children (--child N / --child-ev HANDLE)
 *   2. fuzz.xproc_job   Job objects: basic/extended/UI/CPU-rate limits, invalid classes and sizes,
 *                       IOCP association + job messages, suspended child assign/terminate, nesting
 *   3. fuzz.xproc_share Share-mode matrix over 4 handles to one temp file, DELETE_ON_CLOSE,
 *                       FileDispositionInfo(Ex), DeleteFileW, LockFileEx/UnlockFileEx conflicts
 *   4. fuzz.xproc_sec   Pagefile sections (SEC_COMMIT/SEC_RESERVE/read-only), views, COW isolation,
 *                       VirtualAlloc commit in views, VirtualProtect/Query, MEM_RESET(_UNDO), FlushView,
 *                       growable file-backed NtCreateSection + MEM_RESERVE view + NtExtendSection
 *   5. fuzz.xproc_dbg   VEH/VCH add/remove/order, continuable + non-continuable RaiseException,
 *                       parameter clamping, AV read/write recovery, PAGE_GUARD one-shot, own-thread
 *                       Get/SetThreadContext, OutputDebugStringA/W exceptions + GLE preservation
 *
 * Static imports: ONLY kernel32.dll + CRT (ntdll section calls via GetProcAddress).
 * Every step draws the same fixed rng values up front, so a divergent API result never shifts
 * the rng stream. Only deterministic fields are logged (no pointers, PIDs, TIDs or timings).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494154ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static uint32_t crc32_buf(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static void emit(const char *key, const char *val, unsigned long gle, const char *extra)
{
    printf("%s\t%s\t%lu\t%s\n", key, val, gle, (extra && extra[0]) ? extra : "-");
}

/* via void *: keeps -Wcast-function-type quiet on FARPROC casts */
static void *gpa(HMODULE h, const char *name)
{
    return h ? (void *)GetProcAddress(h, name) : NULL;
}

static void fill_pat(uint8_t *b, size_t n, uint32_t seed)
{
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(seed * 31u + (uint32_t)i * 7u);
}

static void tmp_path(WCHAR *out, const WCHAR *tag)
{
    WCHAR dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, dir);
    if (!n || n >= MAX_PATH) lstrcpyW(dir, L".\\");
    _snwprintf(out, MAX_PATH, L"%ls%ls_%lu.tmp", dir, tag, (unsigned long)GetCurrentProcessId());
    out[MAX_PATH - 1] = 0;
}

static WCHAR g_self[MAX_PATH];

/* Spawn this exe with `args`; returns FALSE + GLE on failure. Never logs the PID. */
static BOOL spawn_self(const char *args, DWORD flags, BOOL inherit, PROCESS_INFORMATION *pi)
{
    WCHAR cmd[MAX_PATH + 64];
    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(pi, 0, sizeof(*pi));
    _snwprintf(cmd, MAX_PATH + 64, L"\"%ls\" %hs", g_self, args);
    cmd[MAX_PATH + 63] = 0;
    return CreateProcessW(g_self, cmd, NULL, NULL, inherit, flags, NULL, NULL, &si, pi);
}

/* Wait for a child and return its exit code (0xFFFFFFFF on timeout, which also kills it). */
static DWORD child_exit(HANDLE h, DWORD ms)
{
    DWORD code = 0xFFFFFFFFu;
    if (WaitForSingleObject(h, ms) != WAIT_OBJECT_0) {
        TerminateProcess(h, 0xDEAD);
        WaitForSingleObject(h, 5000);
        return code;
    }
    GetExitCodeProcess(h, &code);
    return code;
}

/* =========================================================================
 * DOMAIN 1: handles, pipes, named objects, child processes (200 steps)
 * ========================================================================= */
static HANDLE g_ab_mtx;

static DWORD WINAPI abandon_thread(LPVOID p)
{
    (void)p;
    WaitForSingleObject(g_ab_mtx, 5000);
    return 0;   /* exits owning the mutex -> abandoned */
}

static void close_unprot(HANDLE h)
{
    if (h) { SetHandleInformation(h, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0); CloseHandle(h); }
}

static void fuzz_xproc_ipc(void)
{
    g_rng = 0x5850524F43495001ULL;
    WCHAR nev[64], nmx[64], nsm[64];
    _snwprintf(nev, 64, L"Local\\s54ev_%lu", (unsigned long)GetCurrentProcessId());
    _snwprintf(nmx, 64, L"Local\\s54mx_%lu", (unsigned long)GetCurrentProcessId());
    _snwprintf(nsm, 64, L"Local\\s54sm_%lu", (unsigned long)GetCurrentProcessId());
    nev[63] = nmx[63] = nsm[63] = 0;
    HANDLE pr = NULL, pw = NULL, ev = NULL, ev2 = NULL, mx = NULL, sm = NULL;
    int mx_rec = 0, spawns = 0;
    static uint8_t buf[2048];

    for (int step = 0; step < 200; step++) {
        char k[40], val[160], ex[96];
        snprintf(k, sizeof(k), "fuzz.xproc_ipc.%03d", step);
        uint32_t op = rng_u32(10);
        uint32_t a = rng_u32(1024);
        uint32_t b = rng_u32(1024);
        unsigned long gle = 0;
        ex[0] = 0;

        if (op == 0) {
            if (!pr && !pw) {
                static const DWORD kSz[3] = { 0, 4096, 65536 };
                SECURITY_ATTRIBUTES sa;
                sa.nLength = sizeof(sa);
                sa.lpSecurityDescriptor = NULL;
                sa.bInheritHandle = (a & 1) ? TRUE : FALSE;
                SetLastError(0);
                BOOL ok = CreatePipe(&pr, &pw, &sa, kSz[b % 3]);
                gle = ok ? 0 : GetLastError();
                if (!ok) pr = pw = NULL;
                DWORD fr = 99, fw = 99;
                if (ok) { GetHandleInformation(pr, &fr); GetHandleInformation(pw, &fw); }
                snprintf(val, sizeof(val), "pipe_create:%u:%lu:%d:%lu:%lu", a & 1, (unsigned long)kSz[b % 3], ok,
                         (unsigned long)fr, (unsigned long)fw);
            } else {
                int which = (int)(a & 1);
                HANDLE *h = which ? &pw : &pr;
                if (!*h) h = which ? &pr : &pw;
                close_unprot(*h);
                *h = NULL;
                snprintf(val, sizeof(val), "pipe_close:%d:%d:%d", which, pr != NULL, pw != NULL);
            }
        } else if (op == 1) {
            DWORD av = 0, n = 1 + a % 300, done = 0;
            BOOL pk = pr ? PeekNamedPipe(pr, NULL, 0, NULL, &av, NULL) : FALSE;
            if (b & 1) {
                if (!pw) snprintf(val, sizeof(val), "pipe_write:noend");
                else if (pk && av + n > 1024) snprintf(val, sizeof(val), "pipe_write:full:%lu", (unsigned long)av);
                else {
                    fill_pat(buf, n, b);
                    SetLastError(0);
                    BOOL ok = WriteFile(pw, buf, n, &done, NULL);
                    gle = ok ? 0 : GetLastError();
                    snprintf(val, sizeof(val), "pipe_write:%lu:%d:%lu:%d", (unsigned long)n, ok, (unsigned long)done, pr != NULL);
                }
            } else {
                /* reads only when they cannot block: data available, or the write end is gone */
                if (!pr) snprintf(val, sizeof(val), "pipe_read:noend");
                else if (pk && av == 0 && pw) snprintf(val, sizeof(val), "pipe_read:empty");
                else {
                    memset(buf, 0, 512);
                    SetLastError(0);
                    BOOL ok = ReadFile(pr, buf, 1 + b % 512, &done, NULL);
                    gle = ok ? 0 : GetLastError();
                    snprintf(val, sizeof(val), "pipe_read:%d:%lu:%d:%lu", pk, (unsigned long)av, ok, (unsigned long)done);
                    snprintf(ex, sizeof(ex), "crc=%08X", crc32_buf(buf, done <= 512 ? done : 512));
                }
            }
        } else if (op == 2) {
            uint32_t t = a % 5;
            HANDLE h = t == 0 ? pr : t == 1 ? pw : t == 2 ? ev : t == 3 ? NULL : GetCurrentProcess();
            DWORD mask = 1 + b % 3, flags = (b >> 2) % 4, f = 99;
            SetLastError(0);
            BOOL ok = SetHandleInformation(h, mask, flags);
            gle = ok ? 0 : GetLastError();
            BOOL q = GetHandleInformation(h, &f);
            DWORD qg = q ? 0 : GetLastError();
            snprintf(val, sizeof(val), "hinfo:%u:%d:%lu:%lu:%d:%d:%lu:%lu", t, h != NULL, (unsigned long)mask,
                     (unsigned long)flags, ok, q, (unsigned long)(q ? f : 99), (unsigned long)qg);
        } else if (op == 3) {
            uint32_t mode = a % 7;
            HANDLE d = NULL;
            if (!ev) ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            SetLastError(0);
            if (mode == 0 || mode == 1 || mode == 5) {
                DWORD acc = mode == 1 ? SYNCHRONIZE : mode == 5 ? EVENT_MODIFY_STATE : 0;
                BOOL ok = DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &d, acc, mode == 5,
                                          mode == 0 ? DUPLICATE_SAME_ACCESS : 0);
                gle = ok ? 0 : GetLastError();
                BOOL s = ok ? SetEvent(d) : FALSE;
                DWORD sg = s ? 0 : GetLastError();
                DWORD w = WaitForSingleObject(ev, 0);
                DWORD f = 99;
                if (ok) GetHandleInformation(d, &f);
                ResetEvent(ev);
                close_unprot(d);
                snprintf(val, sizeof(val), "dup:%u:%d:%d:%lu:%lu:%lu", mode, ok, s, (unsigned long)sg, (unsigned long)w,
                         (unsigned long)f);
            } else if (mode == 2) {
                HANDLE old = ev;
                SetHandleInformation(old, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
                BOOL ok = DuplicateHandle(GetCurrentProcess(), old, GetCurrentProcess(), &d, 0, FALSE,
                                          DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
                gle = ok ? 0 : GetLastError();
                DWORD f = 0;
                SetLastError(0);
                BOOL q = GetHandleInformation(old, &f);
                DWORD qg = q ? 0 : GetLastError();
                ev = ok ? d : NULL;
                snprintf(val, sizeof(val), "dup_closesrc:%d:%d:%lu", ok, q, (unsigned long)qg);
            } else if (mode == 3) {
                HANDLE dt = NULL, dp = NULL;
                BOOL o1 = DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &dt, 0, FALSE, DUPLICATE_SAME_ACCESS);
                BOOL o2 = DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &dp, 0, FALSE, DUPLICATE_SAME_ACCESS);
                int te = o1 && GetThreadId(dt) == GetCurrentThreadId();
                int pe = o2 && GetProcessId(dp) == GetCurrentProcessId();
                int pseudo = (dt == GetCurrentThread()) || (dp == GetCurrentProcess());
                if (o1) CloseHandle(dt);
                if (o2) CloseHandle(dp);
                snprintf(val, sizeof(val), "dup_pseudo:%d:%d:%d:%d:%d", o1, o2, te, pe, pseudo);
            } else if (mode == 4) {
                uint32_t bad = b % 3;
                HANDLE sp = bad == 0 ? NULL : GetCurrentProcess();
                HANDLE sh = bad == 1 ? NULL : ev;
                HANDLE tp = bad == 2 ? NULL : GetCurrentProcess();
                BOOL ok = DuplicateHandle(sp, sh, tp, &d, 0, FALSE, DUPLICATE_SAME_ACCESS);
                gle = ok ? 0 : GetLastError();
                if (ok) close_unprot(d);
                snprintf(val, sizeof(val), "dup_invalid:%u:%d", bad, ok);
            } else {
                typedef BOOL (WINAPI *PFN_Cmp)(HANDLE, HANDLE);
                PFN_Cmp pCmp = (PFN_Cmp)gpa(GetModuleHandleW(L"kernelbase.dll"), "CompareObjectHandles");
                BOOL ok = DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS);
                HANDLE other = CreateEventW(NULL, FALSE, FALSE, NULL);
                int same = pCmp && ok ? (int)pCmp(ev, d) : -1;
                int diff = pCmp && other ? (int)pCmp(ev, other) : -1;
                if (ok) CloseHandle(d);
                if (other) CloseHandle(other);
                snprintf(val, sizeof(val), "cmp_handles:%d:%d:%d", ok, same, diff);
            }
        } else if (op == 4) {
            uint32_t mode = a % 5;
            if (mode == 0) {
                if (!ev2) {
                    SetLastError(0);
                    ev2 = CreateEventW(NULL, (b & 1) ? TRUE : FALSE, FALSE, nev);
                    gle = GetLastError();
                    snprintf(val, sizeof(val), "nev_create:%u:%d", b & 1, ev2 != NULL);
                } else {
                    SetLastError(0);
                    HANDLE again = CreateEventW(NULL, TRUE, FALSE, nev);
                    gle = GetLastError();
                    if (again) CloseHandle(again);
                    snprintf(val, sizeof(val), "nev_again:%d", again != NULL);
                }
            } else if (mode == 1) {
                SetLastError(0);
                HANDLE o = OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, nev);
                gle = o ? 0 : GetLastError();
                BOOL s = o ? SetEvent(o) : FALSE;
                DWORD w1 = ev2 ? WaitForSingleObject(ev2, 0) : 99;
                DWORD w2 = ev2 ? WaitForSingleObject(ev2, 0) : 99;   /* auto-reset: consumed by w1 */
                if (ev2) ResetEvent(ev2);
                if (o) CloseHandle(o);
                snprintf(val, sizeof(val), "nev_open_signal:%d:%d:%lu:%lu", o != NULL, s, (unsigned long)w1, (unsigned long)w2);
            } else if (mode == 2) {
                SetLastError(0);
                HANDLE o = (b & 1) ? OpenMutexW(SYNCHRONIZE, FALSE, nev) : CreateMutexW(NULL, FALSE, nev);
                gle = GetLastError();
                if (o) CloseHandle(o);
                snprintf(val, sizeof(val), "nev_wrongtype:%u:%d:%d", b & 1, ev2 != NULL, o != NULL);
            } else if (mode == 3) {
                SetLastError(0);
                HANDLE o = OpenEventW(SYNCHRONIZE, FALSE, L"Local\\s54_no_such_event_name");
                gle = GetLastError();
                if (o) CloseHandle(o);
                snprintf(val, sizeof(val), "nev_missing:%d", o != NULL);
            } else {
                BOOL ok = ev2 ? CloseHandle(ev2) : FALSE;
                ev2 = NULL;
                SetLastError(0);
                HANDLE o = OpenEventW(SYNCHRONIZE, FALSE, nev);
                gle = GetLastError();
                if (o) CloseHandle(o);
                snprintf(val, sizeof(val), "nev_close_reopen:%d:%d", ok, o != NULL);
            }
        } else if (op == 5) {
            uint32_t mode = a % 4;
            if (mode == 0) {
                if (!mx) {
                    SetLastError(0);
                    mx = CreateMutexW(NULL, (b & 1) ? TRUE : FALSE, nmx);
                    gle = GetLastError();
                    if (mx && (b & 1)) mx_rec = 1;
                    snprintf(val, sizeof(val), "mtx_create:%u:%d:%d", b & 1, mx != NULL, mx_rec);
                } else {
                    DWORD w = WaitForSingleObject(mx, 0);
                    if (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED) mx_rec++;
                    snprintf(val, sizeof(val), "mtx_wait:%lu:%d", (unsigned long)w, mx_rec);
                }
            } else if (mode == 1) {
                SetLastError(0);
                BOOL ok = mx ? ReleaseMutex(mx) : ReleaseMutex(NULL);
                gle = ok ? 0 : GetLastError();
                if (ok) mx_rec--;
                snprintf(val, sizeof(val), "mtx_release:%d:%d:%d", mx != NULL, ok, mx_rec);
            } else if (mode == 2) {
                /* a thread exits owning an unnamed mutex -> WAIT_ABANDONED once, then normal */
                g_ab_mtx = CreateMutexW(NULL, FALSE, NULL);
                HANDLE th = g_ab_mtx ? CreateThread(NULL, 0, abandon_thread, NULL, 0, NULL) : NULL;
                DWORD tw = th ? WaitForSingleObject(th, 5000) : 99;
                DWORD w1 = g_ab_mtx ? WaitForSingleObject(g_ab_mtx, 0) : 99;
                BOOL r1 = g_ab_mtx ? ReleaseMutex(g_ab_mtx) : FALSE;
                DWORD w2 = g_ab_mtx ? WaitForSingleObject(g_ab_mtx, 0) : 99;
                BOOL r2 = g_ab_mtx ? ReleaseMutex(g_ab_mtx) : FALSE;
                if (th) CloseHandle(th);
                if (g_ab_mtx) CloseHandle(g_ab_mtx);
                g_ab_mtx = NULL;
                snprintf(val, sizeof(val), "mtx_abandon:%lu:%lu:%d:%lu:%d", (unsigned long)tw, (unsigned long)w1, r1,
                         (unsigned long)w2, r2);
            } else {
                while (mx && mx_rec > 0 && ReleaseMutex(mx)) mx_rec--;
                BOOL ok = mx ? CloseHandle(mx) : FALSE;
                mx = NULL;
                mx_rec = 0;
                snprintf(val, sizeof(val), "mtx_close:%d", ok);
            }
        } else if (op == 6) {
            uint32_t mode = a % 4;
            if (!sm) {
                SetLastError(0);
                sm = CreateSemaphoreW(NULL, 1, 3, nsm);
                gle = GetLastError();
                snprintf(val, sizeof(val), "sem_create:%d", sm != NULL);
            } else if (mode == 0) {
                LONG prev = -7, n = (LONG)(b % 4);
                SetLastError(0);
                BOOL ok = ReleaseSemaphore(sm, n, &prev);
                gle = ok ? 0 : GetLastError();
                snprintf(val, sizeof(val), "sem_release:%ld:%d:%ld", (long)n, ok, (long)(ok ? prev : -7));
            } else if (mode == 1) {
                DWORD w = WaitForSingleObject(sm, 0);
                snprintf(val, sizeof(val), "sem_wait:%lu", (unsigned long)w);
            } else if (mode == 2) {
                SetLastError(0);
                HANDLE o = OpenSemaphoreW(SEMAPHORE_MODIFY_STATE, FALSE, nsm);
                DWORD og = o ? 0 : GetLastError();
                SetLastError(0);
                DWORD w = o ? WaitForSingleObject(o, 0) : 99;
                gle = w == WAIT_FAILED ? GetLastError() : 0;
                LONG prev = -7;
                BOOL r = o ? ReleaseSemaphore(o, 1, &prev) : FALSE;
                if (o) CloseHandle(o);
                snprintf(val, sizeof(val), "sem_open_modify:%d:%lu:%lu:%d:%ld", o != NULL, (unsigned long)og,
                         (unsigned long)w, r, (long)(r ? prev : -7));
            } else {
                BOOL ok = CloseHandle(sm);
                sm = NULL;
                snprintf(val, sizeof(val), "sem_close:%d", ok);
            }
        } else if (op == 7) {
            uint32_t mode = a % 4;
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            WCHAR cmd[64];
            memset(&si, 0, sizeof(si));
            si.cb = sizeof(si);
            memset(&pi, 0, sizeof(pi));
            lstrcpyW(cmd, L"s54_missing_child.exe");
            SetLastError(0);
            BOOL ok;
            if (mode == 0) ok = CreateProcessW(L"C:\\s54_no_such_dir\\missing.exe", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            else if (mode == 1) { WCHAR empty[2] = {0}; ok = CreateProcessW(NULL, empty, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi); }
            else if (mode == 2) ok = CreateProcessW(g_self, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL,
                                                    L"C:\\s54_no_such_dir", &si, &pi);
            else ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            gle = ok ? 0 : GetLastError();
            if (ok) {
                TerminateProcess(pi.hProcess, 1);
                WaitForSingleObject(pi.hProcess, 5000);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            snprintf(val, sizeof(val), "cp_fail:%u:%d", mode, ok);
        } else if (op == 8) {
            uint32_t mode = a % 3;
            if (spawns >= 6) {
                snprintf(val, sizeof(val), "spawn:cap");
            } else {
                PROCESS_INFORMATION pi;
                char args[64];
                BOOL ok;
                DWORD code = 0, rs = 0;
                spawns++;
                if (mode == 2) {
                    /* the child signals our event by handle value; only an inherited handle reaches it */
                    if (!ev) ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                    ResetEvent(ev);
                    SetHandleInformation(ev, HANDLE_FLAG_INHERIT, (b & 1) ? HANDLE_FLAG_INHERIT : 0);
                    snprintf(args, sizeof(args), "--child-ev %lu", (unsigned long)(ULONG_PTR)ev);
                    ok = spawn_self(args, 0, (b & 2) ? TRUE : FALSE, &pi);
                } else {
                    snprintf(args, sizeof(args), "--child %u", 10 + b % 50);
                    ok = spawn_self(args, CREATE_SUSPENDED, FALSE, &pi);
                }
                gle = ok ? 0 : GetLastError();
                if (ok) {
                    if (mode == 0) rs = ResumeThread(pi.hThread);
                    else if (mode == 1) TerminateProcess(pi.hProcess, 0x5400 + b % 16);
                    code = child_exit(pi.hProcess, 10000);
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }
                if (mode == 2) {
                    code = ev ? WaitForSingleObject(ev, 0) : 99;   /* 0: the child reached our event */
                    if (ev) { ResetEvent(ev); SetHandleInformation(ev, HANDLE_FLAG_INHERIT, 0); }
                }
                snprintf(val, sizeof(val), "spawn:%u:%u:%d:%lu:%lu", mode, b & 3, ok, (unsigned long)rs, (unsigned long)code);
            }
        } else {
            uint32_t mode = a % 4;
            SetLastError(0);
            if (mode == 0) {
                BOOL ok = CloseHandle(NULL);
                gle = ok ? 0 : GetLastError();
                snprintf(val, sizeof(val), "close_null:%d", ok);
            } else if (mode == 1) {
                /* protected handle: CloseHandle fails, handle stays usable */
                if (!ev) ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
                SetLastError(0);
                BOOL ok = CloseHandle(ev);
                gle = ok ? 0 : GetLastError();
                DWORD f = 99;
                BOOL q = GetHandleInformation(ev, &f);
                if (ok) ev = NULL;
                else SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
                snprintf(val, sizeof(val), "close_protected:%d:%d:%lu", ok, q, (unsigned long)f);
            } else if (mode == 2) {
                DWORD w = WaitForSingleObject(NULL, 0);
                gle = GetLastError();
                snprintf(val, sizeof(val), "wait_null:%lu", (unsigned long)w);
            } else {
                DWORD f = 99;
                BOOL ok = GetHandleInformation(GetCurrentProcess(), &f);
                gle = ok ? 0 : GetLastError();
                snprintf(val, sizeof(val), "hinfo_pseudo:%d:%lu", ok, (unsigned long)(ok ? f : 99));
            }
        }
        emit(k, val, gle, ex);
    }

    close_unprot(pr);
    close_unprot(pw);
    close_unprot(ev);
    close_unprot(ev2);
    while (mx && mx_rec-- > 0) ReleaseMutex(mx);
    close_unprot(mx);
    close_unprot(sm);
}

/* =========================================================================
 * DOMAIN 2: job objects (200 steps)
 * ========================================================================= */
typedef struct { DWORD ControlFlags; DWORD Rate; } S54_CPU_RATE;   /* union CpuRate | Weight | Min/Max */

static void job_msgs(HANDLE port, char *out, size_t cap, DWORD first_ms, int until_zero)
{
    size_t len = 0;
    out[0] = 0;
    for (int i = 0; i < 8; i++) {
        DWORD msg = 0;
        ULONG_PTR key = 0;
        OVERLAPPED *po = NULL;
        if (!GetQueuedCompletionStatus(port, &msg, &key, &po, i == 0 ? first_ms : (until_zero ? first_ms : 0))) break;
        int n = snprintf(out + len, cap - len, "%s%lu%s", len ? "," : "", (unsigned long)msg, key == 0x54 ? "" : "?");
        if (n < 0 || (size_t)n >= cap - len) break;
        len += (size_t)n;
        if (until_zero && msg == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO) {
            until_zero = 0;
            first_ms = 0;
        }
    }
    if (!len) snprintf(out, cap, "none");
}

static void fuzz_xproc_job(void)
{
    g_rng = 0x5850524F434A4F02ULL;
    WCHAR jname[64];
    _snwprintf(jname, 64, L"Local\\s54job_%lu", (unsigned long)GetCurrentProcessId());
    jname[63] = 0;
    HANDLE job = NULL, job2 = NULL, child = NULL, cthread = NULL;
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    int assoc = 0, spawns = 0;

    for (int step = 0; step < 200; step++) {
        char k[40], val[160], ex[96];
        snprintf(k, sizeof(k), "fuzz.xproc_job.%03d", step);
        uint32_t op = rng_u32(10);
        uint32_t a = rng_u32(1024);
        uint32_t b = rng_u32(1024);
        unsigned long gle = 0;
        ex[0] = 0;

        if (op == 0) {
            if (!job) {
                SetLastError(0);
                job = CreateJobObjectW(NULL, (a & 1) ? jname : NULL);
                gle = GetLastError();
                assoc = 0;
                HANDLE again = (job && (a & 1)) ? CreateJobObjectW(NULL, jname) : NULL;
                DWORD ag = again ? GetLastError() : 0;
                if (again) CloseHandle(again);
                snprintf(val, sizeof(val), "job_create:%u:%d:%d:%lu", a & 1, job != NULL, again != NULL, (unsigned long)ag);
            } else if (b % 3) {
                SetLastError(0);
                HANDLE o = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, jname);
                gle = o ? 0 : GetLastError();
                BOOL in1 = FALSE;
                if (o && child) IsProcessInJob(child, o, &in1);
                if (o) CloseHandle(o);
                snprintf(val, sizeof(val), "job_open:%d:%d", o != NULL, in1);
            } else {
                /* a child in a KILL_ON_JOB_CLOSE job must die on close; otherwise it must survive */
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION xi;
                BOOL in1 = FALSE;
                memset(&xi, 0, sizeof(xi));
                QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &xi, sizeof(xi), NULL);
                if (child) IsProcessInJob(child, job, &in1);
                int kill = in1 && (xi.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE);
                BOOL ok = CloseHandle(job);
                job = NULL;
                assoc = 0;
                DWORD cw = child ? WaitForSingleObject(child, kill ? 5000 : 0) : 99;
                snprintf(val, sizeof(val), "job_close:%d:%d:%lu", ok, kill, (unsigned long)cw);
                if (cw == WAIT_OBJECT_0) {
                    DWORD code = 0;
                    GetExitCodeProcess(child, &code);
                    snprintf(ex, sizeof(ex), "code=%lu", (unsigned long)code);
                    CloseHandle(child); CloseHandle(cthread);
                    child = cthread = NULL;
                }
                size_t l = strlen(ex);
                if (l) ex[l++] = ';';
                job_msgs(port, ex + l, sizeof(ex) - l, cw == WAIT_OBJECT_0 ? 1000 : 0, cw == WAIT_OBJECT_0);
            }
        } else if (op == 1 || op == 2) {
            /* 1: basic limits, 2: extended limits; size: full / short */
            static const DWORD kBas[4] = { 0, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_PRIORITY_CLASS,
                                           JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_PRIORITY_CLASS };
            static const DWORD kExt[4] = { JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_BREAKAWAY_OK,
                                           JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
                                           JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK };
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION xi, q;
            memset(&xi, 0, sizeof(xi));
            memset(&q, 0, sizeof(q));
            JOBOBJECTINFOCLASS cls = op == 1 ? JobObjectBasicLimitInformation : JobObjectExtendedLimitInformation;
            DWORD full = op == 1 ? (DWORD)sizeof(JOBOBJECT_BASIC_LIMIT_INFORMATION) : (DWORD)sizeof(xi);
            DWORD sz = (b & 8) ? full - 4 : full;
            if (op == 1) {
                xi.BasicLimitInformation.LimitFlags = kBas[a % 4];
                xi.BasicLimitInformation.ActiveProcessLimit = 1 + b % 3;
                xi.BasicLimitInformation.PriorityClass = (b & 1) ? BELOW_NORMAL_PRIORITY_CLASS : NORMAL_PRIORITY_CLASS;
            } else {
                xi.BasicLimitInformation.LimitFlags = kExt[a % 4];
                xi.JobMemoryLimit = (SIZE_T)1 << 31;
                xi.ProcessMemoryLimit = (SIZE_T)1 << 30;
            }
            HANDLE h = (b & 16) ? NULL : job;
            SetLastError(0);
            BOOL ok = SetInformationJobObject(h, cls, &xi, sz);
            gle = ok ? 0 : GetLastError();
            DWORD rl = 0;
            BOOL qok = h ? QueryInformationJobObject(h, cls, &q, full, &rl) : FALSE;
            snprintf(val, sizeof(val), "%s:%d:%u:%lu:%d:%d:%lu", op == 1 ? "lim_basic" : "lim_ext", h != NULL, a % 4,
                     (unsigned long)sz, ok, qok, (unsigned long)rl);
            snprintf(ex, sizeof(ex), "fl=%lX,apl=%lu,pc=%lX,jm=%llu,pm=%llu", (unsigned long)q.BasicLimitInformation.LimitFlags,
                     (unsigned long)q.BasicLimitInformation.ActiveProcessLimit,
                     (unsigned long)q.BasicLimitInformation.PriorityClass,
                     (unsigned long long)(op == 2 ? q.JobMemoryLimit : 0), (unsigned long long)(op == 2 ? q.ProcessMemoryLimit : 0));
        } else if (op == 3) {
            JOBOBJECT_BASIC_UI_RESTRICTIONS ui, q;
            ui.UIRestrictionsClass = (a * 37u) & 0xFFu;
            q.UIRestrictionsClass = 0xDEAD;
            SetLastError(0);
            BOOL ok = job ? SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof(ui)) : FALSE;
            gle = ok ? 0 : GetLastError();
            BOOL qok = job ? QueryInformationJobObject(job, JobObjectBasicUIRestrictions, &q, sizeof(q), NULL) : FALSE;
            snprintf(val, sizeof(val), "ui:%d:%lX:%d:%d:%lX", job != NULL, (unsigned long)ui.UIRestrictionsClass, ok, qok,
                     (unsigned long)(qok ? q.UIRestrictionsClass : 0));
        } else if (op == 4) {
            static const DWORD kFl[5] = { 0x1 | 0x4, 0x1 | 0x2, 0x1 | 0x10, 0x1, 0x2 };
            static const DWORD kRate[5] = { 5000, 5, 0, 7000, 0 };
            S54_CPU_RATE cr, q;
            uint32_t i = a % 5;
            cr.ControlFlags = kFl[i];
            cr.Rate = i == 1 ? (b % 11) : i == 2 ? (2000u | (8000u << 16)) : kRate[i];
            memset(&q, 0, sizeof(q));
            SetLastError(0);
            BOOL ok = job ? SetInformationJobObject(job, (JOBOBJECTINFOCLASS)15, &cr, sizeof(cr)) : FALSE;
            gle = ok ? 0 : GetLastError();
            BOOL qok = job ? QueryInformationJobObject(job, (JOBOBJECTINFOCLASS)15, &q, sizeof(q), NULL) : FALSE;
            snprintf(val, sizeof(val), "cpurate:%d:%lX:%lu:%d:%d:%lX:%lu", job != NULL, (unsigned long)cr.ControlFlags,
                     (unsigned long)cr.Rate, ok, qok, (unsigned long)q.ControlFlags, (unsigned long)q.Rate);
        } else if (op == 5) {
            uint32_t mode = a % 5;
            uint8_t blob[256];
            memset(blob, 0, sizeof(blob));
            DWORD rl = 0;
            SetLastError(0);
            BOOL ok;
            if (mode == 0) ok = SetInformationJobObject(job, (JOBOBJECTINFOCLASS)999, blob, 64);
            else if (mode == 1) ok = QueryInformationJobObject(job, (JOBOBJECTINFOCLASS)0, blob, 64, &rl);
            else if (mode == 2) ok = QueryInformationJobObject(job, JobObjectBasicLimitInformation, blob,
                                                               (DWORD)sizeof(JOBOBJECT_BASIC_LIMIT_INFORMATION) - 1, &rl);
            else if (mode == 3) ok = SetInformationJobObject(GetCurrentProcess(), JobObjectBasicUIRestrictions, blob, 4);
            else ok = QueryInformationJobObject(job, JobObjectBasicAccountingInformation, blob, 8, &rl);
            gle = ok ? 0 : GetLastError();
            snprintf(val, sizeof(val), "job_invalid:%u:%d:%d:%lu", mode, job != NULL, ok, (unsigned long)rl);
        } else if (op == 6) {
            JOBOBJECT_ASSOCIATE_COMPLETION_PORT acp;
            acp.CompletionKey = (PVOID)(ULONG_PTR)0x54;
            acp.CompletionPort = (b & 1) ? NULL : port;
            SetLastError(0);
            BOOL ok = job ? SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &acp, sizeof(acp)) : FALSE;
            gle = ok ? 0 : GetLastError();
            if (ok && acp.CompletionPort) assoc = 1;
            snprintf(val, sizeof(val), "assoc_port:%d:%u:%d:%d", job != NULL, b & 1, ok, assoc);
        } else if (op == 7) {
            if (child) {
                BOOL in1 = FALSE, in2 = FALSE, self = FALSE;
                BOOL o1 = job ? IsProcessInJob(child, job, &in1) : FALSE;
                BOOL o2 = job2 ? IsProcessInJob(child, job2, &in2) : FALSE;
                BOOL o3 = job ? IsProcessInJob(GetCurrentProcess(), job, &self) : FALSE;
                snprintf(val, sizeof(val), "injob:%d:%d:%d:%d:%d:%d", o1, in1, o2, in2, o3, self);
            } else if (spawns >= 8) {
                snprintf(val, sizeof(val), "assign:cap");
            } else {
                PROCESS_INFORMATION pi;
                spawns++;
                BOOL ok = spawn_self("--child 3", CREATE_SUSPENDED, FALSE, &pi);
                gle = ok ? 0 : GetLastError();
                BOOL as = FALSE, in1 = FALSE;
                if (ok) {
                    child = pi.hProcess;
                    cthread = pi.hThread;
                    SetLastError(0);
                    as = job ? AssignProcessToJobObject(job, child) : AssignProcessToJobObject(NULL, child);
                    gle = as ? 0 : GetLastError();
                    if (job) IsProcessInJob(child, job, &in1);
                }
                JOBOBJECT_BASIC_ACCOUNTING_INFORMATION ai;
                memset(&ai, 0, sizeof(ai));
                BOOL qa = job ? QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &ai, sizeof(ai), NULL) : FALSE;
                snprintf(val, sizeof(val), "assign:%d:%d:%d:%d:%d:%lu:%lu", job != NULL, ok, as, in1, qa,
                         (unsigned long)ai.TotalProcesses, (unsigned long)ai.ActiveProcesses);
                if (assoc) job_msgs(port, ex, sizeof(ex), 300, 0);
            }
        } else if (op == 8) {
            if (!child) {
                snprintf(val, sizeof(val), "end:nochild");
            } else {
                uint32_t mode = a % 3;
                BOOL ok = TRUE, in1 = FALSE;
                if (job) IsProcessInJob(child, job, &in1);
                SetLastError(0);
                if (mode == 0) ok = job ? TerminateJobObject(job, 0x54) : TerminateJobObject(NULL, 0x54);
                else if (mode == 1) ResumeThread(cthread);
                else ok = TerminateProcess(child, 0x55);
                gle = ok ? 0 : GetLastError();
                if (!ok || (mode == 0 && !in1)) TerminateProcess(child, 0x56);   /* still suspended otherwise */
                DWORD code = child_exit(child, 10000);
                JOBOBJECT_BASIC_ACCOUNTING_INFORMATION ai;
                memset(&ai, 0, sizeof(ai));
                BOOL qa = job ? QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &ai, sizeof(ai), NULL) : FALSE;
                snprintf(val, sizeof(val), "end:%u:%d:%lu:%d:%lu:%lu:%lu", mode, ok, (unsigned long)code, qa,
                         (unsigned long)ai.TotalProcesses, (unsigned long)ai.ActiveProcesses,
                         (unsigned long)ai.TotalTerminatedProcesses);
                if (assoc && job) job_msgs(port, ex, sizeof(ex), 1000, 1);
                CloseHandle(cthread);
                CloseHandle(child);
                child = cthread = NULL;
            }
        } else {
            uint32_t mode = a % 3;
            if (!job2) {
                SetLastError(0);
                job2 = CreateJobObjectW(NULL, NULL);
                JOBOBJECT_BASIC_LIMIT_INFORMATION bl;
                memset(&bl, 0, sizeof(bl));
                bl.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                bl.ActiveProcessLimit = 1 + b % 2;
                BOOL ok = job2 ? SetInformationJobObject(job2, JobObjectBasicLimitInformation, &bl, sizeof(bl)) : FALSE;
                gle = ok ? 0 : GetLastError();
                snprintf(val, sizeof(val), "job2_create:%d:%d", job2 != NULL, ok);
            } else if (mode == 0) {
                SetLastError(0);
                BOOL as = child ? AssignProcessToJobObject(job2, child) : FALSE;
                gle = as ? 0 : GetLastError();
                BOOL in1 = FALSE, in2 = FALSE;
                if (child && job) IsProcessInJob(child, job, &in1);
                if (child) IsProcessInJob(child, job2, &in2);
                JOBOBJECT_BASIC_ACCOUNTING_INFORMATION ai;
                memset(&ai, 0, sizeof(ai));
                QueryInformationJobObject(job2, JobObjectBasicAccountingInformation, &ai, sizeof(ai), NULL);
                snprintf(val, sizeof(val), "nest:%d:%d:%d:%d:%lu", child != NULL, as, in1, in2, (unsigned long)ai.ActiveProcesses);
            } else if (mode == 1) {
                JOBOBJECT_BASIC_LIMIT_INFORMATION bl;
                DWORD rl = 0;
                memset(&bl, 0, sizeof(bl));
                BOOL ok = QueryInformationJobObject(job2, JobObjectBasicLimitInformation, &bl, sizeof(bl), &rl);
                gle = ok ? 0 : GetLastError();
                snprintf(val, sizeof(val), "job2_query:%d:%lu:%lX:%lu", ok, (unsigned long)rl,
                         (unsigned long)bl.LimitFlags, (unsigned long)bl.ActiveProcessLimit);
            } else {
                BOOL ok = CloseHandle(job2);
                job2 = NULL;
                snprintf(val, sizeof(val), "job2_close:%d", ok);
            }
        }
        emit(k, val, gle, ex);
    }

    if (child) { TerminateProcess(child, 0); WaitForSingleObject(child, 5000); CloseHandle(child); CloseHandle(cthread); }
    if (job) CloseHandle(job);
    if (job2) CloseHandle(job2);
    if (port) CloseHandle(port);
}

/* =========================================================================
 * DOMAIN 3: file share modes, delete dispositions, byte-range locks (200 steps)
 * ========================================================================= */
typedef struct { DWORD Flags; } S54_DISP_EX;

static void fuzz_xproc_share(void)
{
    g_rng = 0x5850524F43534803ULL;
    WCHAR path[MAX_PATH];
    tmp_path(path, L"s54share");
    DeleteFileW(path);
    HANDLE hs[4] = { NULL, NULL, NULL, NULL };
    static const DWORD kAcc[6] = { GENERIC_READ, GENERIC_WRITE, GENERIC_READ | GENERIC_WRITE, DELETE,
                                   GENERIC_READ | DELETE, FILE_READ_ATTRIBUTES };
    static uint8_t buf[512];

    for (int step = 0; step < 200; step++) {
        char k[40], val[160], ex[96];
        snprintf(k, sizeof(k), "fuzz.xproc_share.%03d", step);
        uint32_t op = rng_u32(10);
        uint32_t a = rng_u32(1024);
        uint32_t b = rng_u32(1024);
        unsigned long gle = 0;
        ex[0] = 0;
        uint32_t s = a % 4;

        if (op == 0 || op == 7) {
            /* 0: open into slot (or close it), 7: probe-open and close at once */
            if (op == 0 && hs[s]) {
                BOOL ok = CloseHandle(hs[s]);
                hs[s] = NULL;
                snprintf(val, sizeof(val), "close:%u:%d", s, ok);
            } else {
                DWORD acc = kAcc[b % 6], share = (b / 6) % 8;
                DWORD fl = (op == 0 && (b & 64)) ? FILE_FLAG_DELETE_ON_CLOSE : 0;
                SetLastError(0);
                HANDLE h = CreateFileW(path, acc, share, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | fl, NULL);
                gle = GetLastError();
                if (h == INVALID_HANDLE_VALUE) h = NULL;
                if (op == 0) hs[s] = h;
                else if (h) CloseHandle(h);
                snprintf(val, sizeof(val), "%s:%u:%lX:%lu:%d:%d", op == 0 ? "open" : "probe", s, (unsigned long)acc,
                         (unsigned long)share, fl != 0, h != NULL);
            }
        } else if (op == 1) {
            OVERLAPPED ov;
            DWORD off = (b % 8) * 4, n = 1 + a % 32, done = 0;
            memset(&ov, 0, sizeof(ov));
            ov.Offset = off;
            SetLastError(0);
            BOOL ok;
            if (b & 1) { fill_pat(buf, n, a); ok = hs[s] ? WriteFile(hs[s], buf, n, &done, &ov) : FALSE; }
            else { memset(buf, 0, n); ok = hs[s] ? ReadFile(hs[s], buf, n, &done, &ov) : FALSE; }
            gle = ok ? 0 : GetLastError();
            snprintf(val, sizeof(val), "%s:%u:%d:%lu:%lu:%d:%lu", (b & 1) ? "write" : "read", s, hs[s] != NULL,
                     (unsigned long)off, (unsigned long)n, ok, (unsigned long)done);
            if (!(b & 1)) snprintf(ex, sizeof(ex), "crc=%08X", crc32_buf(buf, done <= n ? done : n));
        } else if (op == 2 || op == 3) {
            static const DWORD kOff[4] = { 0, 4, 8, 16 }, kLen[3] = { 1, 4, 8 };
            OVERLAPPED ov;
            DWORD len = kLen[b % 3];
            memset(&ov, 0, sizeof(ov));
            ov.Offset = kOff[(b / 3) % 4];
            DWORD fl = LOCKFILE_FAIL_IMMEDIATELY | ((b & 32) ? LOCKFILE_EXCLUSIVE_LOCK : 0);
            SetLastError(0);
            BOOL ok = !hs[s] ? FALSE : op == 2 ? LockFileEx(hs[s], fl, 0, len, 0, &ov) : UnlockFileEx(hs[s], 0, len, 0, &ov);
            gle = ok ? 0 : GetLastError();
            snprintf(val, sizeof(val), "%s:%u:%d:%lu:%lu:%lu:%d", op == 2 ? "lock" : "unlock", s, hs[s] != NULL,
                     (unsigned long)ov.Offset, (unsigned long)len, (unsigned long)(op == 2 ? fl : 0), ok);
        } else if (op == 4) {
            FILE_DISPOSITION_INFO di;
            di.DeleteFile = (b & 1) ? TRUE : FALSE;
            SetLastError(0);
            BOOL ok = hs[s] ? SetFileInformationByHandle(hs[s], FileDispositionInfo, &di, sizeof(di)) : FALSE;
            gle = ok ? 0 : GetLastError();
            snprintf(val, sizeof(val), "disp:%u:%d:%u:%d", s, hs[s] != NULL, b & 1, ok);
        } else if (op == 5) {
            static const DWORD kFl[5] = { 0x1, 0x1 | 0x2, 0x0, 0x1 | 0x10, 0x1 | 0x8 };
            S54_DISP_EX di;
            di.Flags = kFl[b % 5];
            SetLastError(0);
            BOOL ok = hs[s] ? SetFileInformationByHandle(hs[s], (FILE_INFO_BY_HANDLE_CLASS)21, &di, sizeof(di)) : FALSE;
            gle = ok ? 0 : GetLastError();
            snprintf(val, sizeof(val), "dispex:%u:%d:%lX:%d", s, hs[s] != NULL, (unsigned long)di.Flags, ok);
        } else if (op == 6) {
            BY_HANDLE_FILE_INFORMATION fi;
            FILE_STANDARD_INFO st;
            memset(&fi, 0, sizeof(fi));
            memset(&st, 0, sizeof(st));
            SetLastError(0);
            BOOL ok = hs[s] ? GetFileInformationByHandle(hs[s], &fi) : FALSE;
            gle = ok ? 0 : GetLastError();
            BOOL sok = hs[s] ? GetFileInformationByHandleEx(hs[s], FileStandardInfo, &st, sizeof(st)) : FALSE;
            SetLastError(0);
            DWORD at = GetFileAttributesW(path);
            DWORD ag = at == INVALID_FILE_ATTRIBUTES ? GetLastError() : 0;
            snprintf(val, sizeof(val), "info:%u:%d:%d:%lX:%lu:%lu:%d:%lu:%d", s, hs[s] != NULL, ok,
                     (unsigned long)(ok ? fi.dwFileAttributes : 0), (unsigned long)(ok ? fi.nNumberOfLinks : 0),
                     (unsigned long)(ok ? fi.nFileSizeLow : 0), sok, (unsigned long)(sok ? st.NumberOfLinks : 0),
                     sok ? (int)st.DeletePending : -1);
            snprintf(ex, sizeof(ex), "attr=%lX:%lu", (unsigned long)at, (unsigned long)ag);
        } else if (op == 8) {
            SetLastError(0);
            BOOL ok = DeleteFileW(path);
            gle = ok ? 0 : GetLastError();
            SetLastError(0);
            DWORD at = GetFileAttributesW(path);
            DWORD ag = at == INVALID_FILE_ATTRIBUTES ? GetLastError() : 0;
            snprintf(val, sizeof(val), "deletefile:%d:%d:%lu", ok, at != INVALID_FILE_ATTRIBUTES, (unsigned long)ag);
        } else {
            LARGE_INTEGER sz;
            sz.QuadPart = 0;
            SetLastError(0);
            BOOL ok = hs[s] ? SetFilePointerEx(hs[s], sz, NULL, FILE_END) && SetFilePointerEx(hs[s], sz, &sz, FILE_CURRENT) : FALSE;
            gle = ok ? 0 : GetLastError();
            DWORD hf = 99;
            if (hs[s]) GetHandleInformation(hs[s], &hf);
            snprintf(val, sizeof(val), "size:%u:%d:%d:%lld:%lu", s, hs[s] != NULL, ok, (long long)(ok ? sz.QuadPart : -1),
                     (unsigned long)hf);
        }
        emit(k, val, gle, ex);
    }

    for (int i = 0; i < 4; i++) if (hs[i]) CloseHandle(hs[i]);
    DeleteFileW(path);
}

/* =========================================================================
 * DOMAIN 4: sections, views, VM state machine (200 steps)
 * ========================================================================= */
typedef LONG (WINAPI *PFN_NtCreateSection)(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef LONG (WINAPI *PFN_NtMapView)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, DWORD, ULONG, ULONG);
typedef LONG (WINAPI *PFN_NtUnmapView)(HANDLE, void *);
typedef LONG (WINAPI *PFN_NtExtendSection)(HANDLE, LARGE_INTEGER *);

static int page_writable(const void *p)
{
    MEMORY_BASIC_INFORMATION mi;
    if (!VirtualQuery(p, &mi, sizeof(mi)) || mi.State != MEM_COMMIT || (mi.Protect & (PAGE_GUARD | PAGE_NOACCESS)))
        return 0;
    return (mi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

static int page_readable(const void *p)
{
    MEMORY_BASIC_INFORMATION mi;
    if (!VirtualQuery(p, &mi, sizeof(mi)) || mi.State != MEM_COMMIT || (mi.Protect & (PAGE_GUARD | PAGE_NOACCESS)))
        return 0;
    return 1;
}

static void vq_fmt(char *out, size_t cap, const void *p)
{
    MEMORY_BASIC_INFORMATION mi;
    memset(&mi, 0, sizeof(mi));
    SIZE_T r = VirtualQuery(p, &mi, sizeof(mi));
    snprintf(out, cap, "vq=%d:%lX:%lX:%lX:%lX:%lu", r != 0, (unsigned long)mi.State, (unsigned long)mi.Protect,
             (unsigned long)mi.Type, (unsigned long)mi.AllocationProtect, (unsigned long)(mi.RegionSize / 4096));
}

static void fuzz_xproc_sec(void)
{
    g_rng = 0x5850524F43534504ULL;
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    PFN_NtCreateSection pCreate = (PFN_NtCreateSection)gpa(nt, "NtCreateSection");
    PFN_NtMapView pMap = (PFN_NtMapView)gpa(nt, "NtMapViewOfSection");
    PFN_NtUnmapView pUnmap = (PFN_NtUnmapView)gpa(nt, "NtUnmapViewOfSection");
    PFN_NtExtendSection pExtend = (PFN_NtExtendSection)gpa(nt, "NtExtendSection");
    WCHAR path[MAX_PATH];
    tmp_path(path, L"s54sec");
    WCHAR fpath[MAX_PATH + 8];
    unsigned fgen = 0;
    HANDLE hm = NULL, fsec = NULL, ff = NULL;
    int hm_kind = -1;
    DWORD hm_size = 0;
    uint8_t *v[3] = { NULL, NULL, NULL };
    DWORD vlen[3] = { 0, 0, 0 }, voff[3] = { 0, 0, 0 };
    uint8_t *fview = NULL;
    static uint8_t tmp[4096];

    for (int step = 0; step < 200; step++) {
        char k[40], val[160], ex[96];
        snprintf(k, sizeof(k), "fuzz.xproc_sec.%03d", step);
        uint32_t op = rng_u32(10);
        uint32_t a = rng_u32(1024);
        uint32_t b = rng_u32(1024);
        unsigned long gle = 0;
        ex[0] = 0;
        uint32_t s = a % 3;
        uint32_t pg = (b % 16) * 4096;

        if (op == 0) {
            static const DWORD kProt[4] = { PAGE_READWRITE, PAGE_READWRITE | SEC_RESERVE, PAGE_READONLY, PAGE_READWRITE };
            static const DWORD kSize[4] = { 0x40000, 0x100000, 0x10000, 0 };
            for (int i = 0; i < 3; i++) if (v[i]) { UnmapViewOfFile(v[i]); v[i] = NULL; }
            if (hm) CloseHandle(hm);
            hm_kind = (int)(b % 4);
            SetLastError(0);
            hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, kProt[hm_kind], 0, kSize[hm_kind], NULL);
            gle = GetLastError();
            hm_size = hm ? kSize[hm_kind] : 0;
            snprintf(val, sizeof(val), "mapping:%d:%d", hm_kind, hm != NULL);
        } else if (op == 1) {
            static const DWORD kAcc[5] = { FILE_MAP_WRITE, FILE_MAP_READ, FILE_MAP_COPY, FILE_MAP_ALL_ACCESS,
                                           FILE_MAP_EXECUTE | FILE_MAP_READ };
            static const DWORD kOff[4] = { 0, 0x10000, 0x1000, 0x30000 };
            static const DWORD kLen[4] = { 0, 0x1000, 0x10000, 0x200000 };
            if (v[s]) {
                BOOL ok = UnmapViewOfFile(v[s]);
                v[s] = NULL;
                snprintf(val, sizeof(val), "unmap:%u:%d", s, ok);
            } else {
                DWORD acc = kAcc[b % 5], off = kOff[(b / 5) % 4], len = kLen[(b / 20) % 4];
                SetLastError(0);
                v[s] = hm ? (uint8_t *)MapViewOfFileEx(hm, acc, 0, off, len, NULL) : NULL;
                gle = v[s] ? 0 : GetLastError();
                voff[s] = off;
                vlen[s] = len ? len : (hm_size > off ? hm_size - off : 0);
                snprintf(val, sizeof(val), "map:%u:%d:%lX:%lX:%lX:%d", s, hm != NULL, (unsigned long)acc, (unsigned long)off,
                         (unsigned long)len, v[s] != NULL);
                if (v[s]) vq_fmt(ex, sizeof(ex), v[s]);
            }
        } else if (op == 2 || op == 3) {
            /* 2: write a pattern, 3: read; only when VirtualQuery says the access cannot fault */
            if (!v[s] || pg >= vlen[s]) {
                snprintf(val, sizeof(val), "%s:%u:none", op == 2 ? "write" : "read", s);
            } else if (op == 2) {
                int w = page_writable(v[s] + pg);
                if (w) fill_pat(v[s] + pg, 64, a + b);
                snprintf(val, sizeof(val), "write:%u:%lX:%d", s, (unsigned long)pg, w);
                vq_fmt(ex, sizeof(ex), v[s] + pg);
            } else {
                int r = page_readable(v[s] + pg);
                uint32_t c = r ? crc32_buf(v[s] + pg, 64) : 0;
                /* section offset of this page, seen through every other view mapping it */
                DWORD so = voff[s] + pg;
                char other[32];
                other[0] = 0;
                for (int i = 0; i < 3; i++) {
                    uint32_t oc = 0;
                    if (v[i] && so >= voff[i] && so - voff[i] < vlen[i] && page_readable(v[i] + (so - voff[i])))
                        oc = crc32_buf(v[i] + (so - voff[i]), 64) == c;
                    else oc = 9;
                    snprintf(other + strlen(other), sizeof(other) - strlen(other), "%u", oc);
                }
                snprintf(val, sizeof(val), "read:%u:%lX:%d", s, (unsigned long)pg, r);
                snprintf(ex, sizeof(ex), "crc=%08X:eq=%s", c, other);
            }
        } else if (op == 4) {
            SetLastError(0);
            void *r = (v[s] && pg < vlen[s]) ? VirtualAlloc(v[s] + pg, 4096 * (1 + a % 3), MEM_COMMIT, PAGE_READWRITE) : NULL;
            gle = r ? 0 : GetLastError();
            snprintf(val, sizeof(val), "commit:%u:%d:%lX:%d:%d", s, v[s] != NULL, (unsigned long)pg, r != NULL,
                     r ? r == (void *)(v[s] + pg) : 0);
            if (v[s] && pg < vlen[s]) vq_fmt(ex, sizeof(ex), v[s] + pg);
        } else if (op == 5) {
            static const DWORD kProt[6] = { PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READ,
                                            PAGE_NOACCESS, PAGE_EXECUTE_READWRITE };
            DWORD np = kProt[b % 6], old = 0;
            SetLastError(0);
            BOOL ok = (v[s] && pg < vlen[s]) ? VirtualProtect(v[s] + pg, 4096, np, &old) : FALSE;
            gle = ok ? 0 : GetLastError();
            snprintf(val, sizeof(val), "protect:%u:%d:%lX:%lX:%d:%lX", s, v[s] != NULL, (unsigned long)pg, (unsigned long)np,
                     ok, (unsigned long)old);
            if (v[s] && pg < vlen[s]) vq_fmt(ex, sizeof(ex), v[s] + pg);
        } else if (op == 6) {
            if (v[s]) {
                char e2[64];
                vq_fmt(e2, sizeof(e2), v[s]);
                snprintf(val, sizeof(val), "query:%u:%s", s, e2);
                vq_fmt(ex, sizeof(ex), v[s] + (vlen[s] > 4096 ? vlen[s] - 4096 : 0));
            } else {
                MEMORY_BASIC_INFORMATION mi;
                SetLastError(0);
                SIZE_T r = VirtualQuery((void *)(ULONG_PTR)(0x10000u * (1 + b % 4)) /* low, reserved-free */, &mi, 0);
                gle = r ? 0 : GetLastError();
                snprintf(val, sizeof(val), "query_badlen:%lu", (unsigned long)r);
            }
        } else if (op == 7) {
            /* MEM_RESET; MEM_RESET_UNDO runs but is not logged (its result depends on system memory pressure) */
            uint32_t mode = b % 4;
            uint8_t *p = (uint8_t *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
            uint8_t *c = p ? (uint8_t *)VirtualAlloc(p, 0x2000, MEM_COMMIT, PAGE_READWRITE) : NULL;
            void *r1 = NULL;
            DWORD g1 = 0;
            if (c) {
                fill_pat(c, 0x2000, a);
                SetLastError(0);
                if (mode == 0) r1 = VirtualAlloc(c, 0x2000, MEM_RESET, PAGE_READWRITE);
                else if (mode == 1) r1 = VirtualAlloc(p + 0x4000, 0x1000, MEM_RESET, PAGE_READWRITE);   /* reserved only */
                else if (mode == 2) r1 = VirtualAlloc(c, 0x2000, MEM_RESET, PAGE_NOACCESS);
                else {
                    /* a throwaway pagefile view, so no shared view loses its contents */
                    HANDLE t = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, NULL);
                    uint8_t *tv = t ? (uint8_t *)MapViewOfFile(t, FILE_MAP_WRITE, 0, 0, 0) : NULL;
                    if (tv) {
                        fill_pat(tv, 0x1000, a);
                        SetLastError(0);
                        r1 = VirtualAlloc(tv, 0x1000, MEM_RESET, PAGE_READWRITE);
                        UnmapViewOfFile(tv);
                    }
                    if (t) CloseHandle(t);
                }
                g1 = r1 ? 0 : GetLastError();
                if (mode == 0 || mode == 2) VirtualAlloc(c, 0x2000, MEM_RESET_UNDO, PAGE_READWRITE);
                VirtualFree(p, 0, MEM_RELEASE);
            }
            gle = g1;
            snprintf(val, sizeof(val), "reset:%u:%d:%d", mode, c != NULL, r1 != NULL);
        } else if (op == 8) {
            uint32_t mode = b % 3;
            SetLastError(0);
            BOOL ok;
            if (mode == 0) ok = v[s] ? FlushViewOfFile(v[s], (b & 8) ? 0 : 4096) : FlushViewOfFile(NULL, 0);
            else if (mode == 1) ok = FlushViewOfFile(fview ? fview : (void *)tmp, 0);
            else ok = FlushViewOfFile(tmp, sizeof(tmp));   /* image data, not a view */
            gle = ok ? 0 : GetLastError();
            snprintf(val, sizeof(val), "flush:%u:%d:%d:%d", mode, mode == 0 ? v[s] != NULL : fview != NULL, ok, (int)(b & 8));
        } else {
            uint32_t mode = a % 6;
            if (!pCreate || !pMap || !pUnmap || !pExtend) {
                snprintf(val, sizeof(val), "fsec:noapi");
            } else if (mode == 0) {
                /* file-backed section larger than the file, view reserved beyond the section */
                if (fview) pUnmap(GetCurrentProcess(), fview);
                if (fsec) CloseHandle(fsec);
                if (ff) CloseHandle(ff);
                fview = NULL; fsec = NULL;
                _snwprintf(fpath, MAX_PATH + 8, L"%ls.%u", path, fgen++);
                fpath[MAX_PATH + 7] = 0;
                ff = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
                if (ff == INVALID_HANDLE_VALUE) ff = NULL;
                DWORD w = 0;
                fill_pat(tmp, 4096, b);
                if (ff) WriteFile(ff, tmp, 4096, &w, NULL);
                LARGE_INTEGER mx;
                mx.QuadPart = (b & 1) ? 8192 : 4096;
                LONG st = ff ? pCreate(&fsec, SECTION_ALL_ACCESS, NULL, &mx, PAGE_READWRITE, SEC_COMMIT, ff) : -1;
                SIZE_T vs = 0x40000;
                void *base = NULL;
                LONG st2 = st >= 0 ? pMap(fsec, GetCurrentProcess(), &base, 0, 0, NULL, &vs, 2 /* ViewUnmap */,
                                         MEM_RESERVE, PAGE_READWRITE) : -1;
                if (st < 0) fsec = NULL;
                fview = st2 >= 0 ? (uint8_t *)base : NULL;
                LARGE_INTEGER fs;
                fs.QuadPart = -1;
                if (ff) GetFileSizeEx(ff, &fs);
                snprintf(val, sizeof(val), "fsec_create:%u:%08lX:%08lX:%lu:%lld", b & 1, (unsigned long)st, (unsigned long)st2,
                         (unsigned long)(vs / 4096), (long long)fs.QuadPart);
                if (fview) {
                    char e2[48];
                    vq_fmt(e2, sizeof(e2), fview);
                    vq_fmt(ex, sizeof(ex), fview + 0x10000);
                    snprintf(val + strlen(val), sizeof(val) - strlen(val), ":%s", e2);
                }
            } else if (mode == 1) {
                LARGE_INTEGER ns;
                ns.QuadPart = 0x4000 + (LONGLONG)(b % 4) * 0x4000;
                LONG st = fsec ? pExtend(fsec, &ns) : -1;
                LARGE_INTEGER fs;
                fs.QuadPart = -1;
                if (ff) GetFileSizeEx(ff, &fs);
                snprintf(val, sizeof(val), "fsec_extend:%d:%llX:%08lX:%lld", fsec != NULL, (unsigned long long)ns.QuadPart,
                         (unsigned long)st, (long long)fs.QuadPart);
                if (fview) vq_fmt(ex, sizeof(ex), fview + 0x2000);
            } else if (mode == 2) {
                /* view write must be visible to ReadFile on the same file */
                int w = fview ? page_writable(fview) : 0;
                if (w) fill_pat(fview, 128, a);
                uint32_t vc = w ? crc32_buf(fview, 128) : 0;
                DWORD rd = 0;
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                memset(tmp, 0, 128);
                BOOL ok = (w && ff) ? ReadFile(ff, tmp, 128, &rd, &ov) : FALSE;
                snprintf(val, sizeof(val), "fsec_coherent:%d:%d:%lu:%d", w, ok, (unsigned long)rd, ok ? vc == crc32_buf(tmp, 128) : -1);
            } else if (mode == 3) {
                LONG st = fview ? pUnmap(GetCurrentProcess(), fview) : -1;
                LONG st2 = fview ? pUnmap(GetCurrentProcess(), fview) : -1;
                fview = NULL;
                if (fsec) CloseHandle(fsec);
                fsec = NULL;
                snprintf(val, sizeof(val), "fsec_unmap:%08lX:%08lX", (unsigned long)st, (unsigned long)st2);
            } else if (mode == 4) {
                /* COW isolation: two FILE_MAP_COPY views + one read view of the same pages */
                uint8_t *c1 = hm ? (uint8_t *)MapViewOfFile(hm, FILE_MAP_COPY, 0, 0, 0x1000) : NULL;
                uint8_t *c2 = hm ? (uint8_t *)MapViewOfFile(hm, FILE_MAP_COPY, 0, 0, 0x1000) : NULL;
                uint8_t *rv = hm ? (uint8_t *)MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 0x1000) : NULL;
                char q1[48], q2[48];
                snprintf(q1, sizeof(q1), "-");
                snprintf(q2, sizeof(q2), "-");
                int iso = -1;
                if (c1 && c2 && rv && page_writable(c1)) {
                    uint32_t r0 = crc32_buf(rv, 64);
                    vq_fmt(q1, sizeof(q1), c1);
                    fill_pat(c1, 64, b ^ 0x5A);
                    vq_fmt(q2, sizeof(q2), c1);
                    iso = (crc32_buf(c2, 64) == r0) && (crc32_buf(rv, 64) == r0) && (crc32_buf(c1, 64) != r0);
                }
                if (c1) UnmapViewOfFile(c1);
                if (c2) UnmapViewOfFile(c2);
                if (rv) UnmapViewOfFile(rv);
                snprintf(val, sizeof(val), "cow:%d:%d:%d:%d:%d", hm_kind, c1 != NULL, c2 != NULL, rv != NULL, iso);
                snprintf(ex, sizeof(ex), "%s;%s", q1, q2);
            } else {
                /* fixed-address view into a just-released reservation, then a clash */
                uint8_t *r = (uint8_t *)VirtualAlloc(NULL, 0x20000, MEM_RESERVE, PAGE_NOACCESS);
                if (r) VirtualFree(r, 0, MEM_RELEASE);
                SetLastError(0);
                void *m1 = (hm && r) ? MapViewOfFileEx(hm, FILE_MAP_READ, 0, 0, 0x1000, r) : NULL;
                DWORD g1 = m1 ? 0 : GetLastError();
                SetLastError(0);
                void *m2 = m1 ? MapViewOfFileEx(hm, FILE_MAP_READ, 0, 0, 0x1000, r) : NULL;
                gle = m2 ? 0 : GetLastError();
                SetLastError(0);
                void *m3 = (hm && r) ? MapViewOfFileEx(hm, FILE_MAP_READ, 0, 0, 0x1000, r + 0x1000) : NULL;   /* not 64K aligned */
                DWORD g3 = m3 ? 0 : GetLastError();
                if (m3) UnmapViewOfFile(m3);
                if (m2) UnmapViewOfFile(m2);
                BOOL u1 = m1 ? UnmapViewOfFile(m1) : FALSE;
                SetLastError(0);
                BOOL u2 = m1 ? UnmapViewOfFile(m1) : FALSE;
                DWORD gu = u2 ? 0 : GetLastError();
                snprintf(val, sizeof(val), "fixed:%d:%d:%lu:%d:%d:%lu:%d:%d:%lu", hm != NULL, m1 != NULL && m1 == (void *)r,
                         (unsigned long)g1, m2 != NULL, m3 != NULL, (unsigned long)g3, u1, u2, (unsigned long)gu);
            }
        }
        emit(k, val, gle, ex);
    }

    for (int i = 0; i < 3; i++) if (v[i]) UnmapViewOfFile(v[i]);
    if (hm) CloseHandle(hm);
    if (fview && pUnmap) pUnmap(GetCurrentProcess(), fview);
    if (fsec) CloseHandle(fsec);
    if (ff) CloseHandle(ff);
}

/* =========================================================================
 * DOMAIN 5: VEH/VCH/SEH state machine, faults, thread context, ODS (200 steps)
 * ========================================================================= */
#define S54_CODE(c) ((((c) & ~0x10000000u) >> 16) == 0xE054u)

static char g_seq[96];
static int g_veh_mode[2];
static uint8_t *volatile g_page;
static volatile int g_av_n, g_guard_n;
static char g_av_rw[16];
static volatile DWORD g_np, g_xflags, g_xcode;
static DWORD g_fix_prot;
static PVOID g_hT;

#ifndef _MSC_VER
static jmp_buf g_jb;
static volatile int g_jb_armed;
static volatile DWORD g_jb_code;
#endif

static void seq_add(char who, DWORD code)
{
    char cls = S54_CODE(code) ? ((code & 0x8000u) ? 'n' : 'c') : code == EXCEPTION_ACCESS_VIOLATION ? 'v'
             : code == STATUS_GUARD_PAGE_VIOLATION ? 'g' : code == 0x40010006u ? 'p' : code == 0x4001000Au ? 'w'
             : code == 0xC0000025u ? 'x' : '?';
    size_t l = strlen(g_seq);
    if (l + 4 < sizeof(g_seq)) { g_seq[l] = who; g_seq[l + 1] = cls; g_seq[l + 2] = ','; g_seq[l + 3] = 0; }
}

static int ours(const EXCEPTION_RECORD *er)
{
    DWORD c = er->ExceptionCode;
    if (S54_CODE(c) || c == 0x40010006u || c == 0x4001000Au || c == 0xC0000025u) return 1;
    if ((c == EXCEPTION_ACCESS_VIOLATION || c == STATUS_GUARD_PAGE_VIOLATION) && er->NumberParameters >= 2 && g_page &&
        (uint8_t *)er->ExceptionInformation[1] >= g_page && (uint8_t *)er->ExceptionInformation[1] < g_page + 4096)
        return 1;
    return 0;
}

static LONG veh_test(EXCEPTION_POINTERS *ep, char who, int mode)
{
    const EXCEPTION_RECORD *er = ep->ExceptionRecord;
    if (!ours(er)) return EXCEPTION_CONTINUE_SEARCH;
    seq_add(who, er->ExceptionCode);
    if (S54_CODE(er->ExceptionCode) &&
        (mode == 2 || (mode == 1 && !(er->ExceptionFlags & EXCEPTION_NONCONTINUABLE))))
        return EXCEPTION_CONTINUE_EXECUTION;
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG CALLBACK veh_a(EXCEPTION_POINTERS *ep) { return veh_test(ep, 'A', g_veh_mode[0]); }
static LONG CALLBACK veh_b(EXCEPTION_POINTERS *ep) { return veh_test(ep, 'B', g_veh_mode[1]); }

static LONG CALLBACK vch_c(EXCEPTION_POINTERS *ep)
{
    if (ours(ep->ExceptionRecord)) seq_add('C', ep->ExceptionRecord->ExceptionCode);
    return EXCEPTION_CONTINUE_SEARCH;
}

/* Terminal handler, kept last: resolves everything a test handler left unhandled. */
static LONG CALLBACK veh_t(EXCEPTION_POINTERS *ep)
{
    const EXCEPTION_RECORD *er = ep->ExceptionRecord;
    DWORD c = er->ExceptionCode;
    if (!ours(er)) return EXCEPTION_CONTINUE_SEARCH;
    seq_add('T', c);
    if (S54_CODE(c)) {
        g_np = er->NumberParameters;
        g_xflags = er->ExceptionFlags;
        g_xcode = c;
    }
    if (c == EXCEPTION_ACCESS_VIOLATION) {
        DWORD old;
        int n = g_av_n++;
        if (n < 15) g_av_rw[n] = (char)('0' + (int)(er->ExceptionInformation[0] % 10));
        VirtualProtect(g_page, 4096, n == 0 ? g_fix_prot : PAGE_READWRITE, &old);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (c == STATUS_GUARD_PAGE_VIOLATION) { g_guard_n++; return EXCEPTION_CONTINUE_EXECUTION; }
    if ((S54_CODE(c) && (er->ExceptionFlags & EXCEPTION_NONCONTINUABLE)) || c == 0xC0000025u) {
#ifndef _MSC_VER
        if (g_jb_armed) { g_jb_armed = 0; g_jb_code = c; longjmp(g_jb, 1); }
#endif
        return EXCEPTION_CONTINUE_SEARCH;   /* MSVC: the __except in raise_guarded */
    }
    if (S54_CODE(c)) return EXCEPTION_CONTINUE_EXECUTION;
    return EXCEPTION_CONTINUE_SEARCH;
}

static void rearm_t(void)
{
    if (g_hT) RemoveVectoredExceptionHandler(g_hT);
    g_hT = AddVectoredExceptionHandler(0, veh_t);
}

/* RaiseException that may not return normally; returns the code that unwound it, or 0. */
static DWORD raise_guarded(DWORD code, DWORD flags, DWORD n, const ULONG_PTR *args)
{
#ifdef _MSC_VER
    __try {
        RaiseException(code, flags, n, args);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    return 0;
#else
    g_jb_code = 0;
    if (setjmp(g_jb) == 0) {
        g_jb_armed = 1;
        RaiseException(code, flags, n, args);
        g_jb_armed = 0;
        return 0;
    }
    return g_jb_code;
#endif
}

static void fuzz_xproc_dbg(void)
{
    g_rng = 0x5850524F43444205ULL;
    static CONTEXT ctx;
    static ULONG_PTR args[20];
    PVOID hv[2] = { NULL, NULL }, hc = NULL;
    g_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_hT = AddVectoredExceptionHandler(0, veh_t);
    for (int i = 0; i < 20; i++) args[i] = (ULONG_PTR)(0x5400 + i);

    for (int step = 0; step < 200; step++) {
        char k[40], val[160], ex[128];
        snprintf(k, sizeof(k), "fuzz.xproc_dbg.%03d", step);
        uint32_t op = rng_u32(10);
        uint32_t a = rng_u32(1024);
        uint32_t b = rng_u32(1024);
        unsigned long gle = 0;
        ex[0] = 0;
        g_seq[0] = 0;
        g_np = 99; g_xflags = 99; g_xcode = 0;
        g_av_n = 0; g_guard_n = 0;
        memset(g_av_rw, 0, sizeof(g_av_rw));

        if (!g_page || !g_hT) {
            emit(k, "skip", 0, "-");
            continue;
        }
        if (op == 0 || op == 1) {
            int i = (int)op;
            if (!hv[i]) {
                ULONG first = b & 1;
                g_veh_mode[i] = (int)((b >> 1) % 3);
                hv[i] = AddVectoredExceptionHandler(first, i ? veh_b : veh_a);
                if (!first) rearm_t();
                snprintf(val, sizeof(val), "veh_add:%d:%lu:%d:%d", i, (unsigned long)first, g_veh_mode[i], hv[i] != NULL);
            } else {
                ULONG r = RemoveVectoredExceptionHandler(hv[i]);
                hv[i] = NULL;
                snprintf(val, sizeof(val), "veh_remove:%d:%d", i, r != 0);
            }
        } else if (op == 2) {
            if (!hc) {
                hc = AddVectoredContinueHandler(b & 1, vch_c);
                snprintf(val, sizeof(val), "vch_add:%u:%d", b & 1, hc != NULL);
            } else {
                ULONG r = RemoveVectoredContinueHandler(hc);
                hc = NULL;
                snprintf(val, sizeof(val), "vch_remove:%d", r != 0);
            }
        } else if (op == 3) {
            static const DWORD kN[4] = { 0, 2, 15, 20 };
            DWORD code = 0xE0540000u | (a & 0xFFu) | ((b & 8) ? 0x10000000u : 0);
            DWORD n = kN[b % 4];
            const ULONG_PTR *pa = (b & 4) ? NULL : args;
            RaiseException(code, 0, n, pa);
            snprintf(val, sizeof(val), "raise:%lX:%lu:%d:%lX:%lu:%lu", (unsigned long)code, (unsigned long)n, pa != NULL,
                     (unsigned long)g_xcode, (unsigned long)g_np, (unsigned long)g_xflags);
        } else if (op == 4) {
            DWORD code = 0xE0548000u | (a & 0xFFu);
            DWORD caught = raise_guarded(code, EXCEPTION_NONCONTINUABLE, 1, args);
            snprintf(val, sizeof(val), "raise_nc:%lX:%lX:%lu", (unsigned long)code, (unsigned long)caught, (unsigned long)g_xflags);
        } else if (op == 5) {
            DWORD old = 0, start = (b & 1) ? PAGE_READONLY : PAGE_NOACCESS;
            g_fix_prot = (b & 2) ? PAGE_READWRITE : PAGE_READONLY;
            VirtualProtect(g_page, 4096, start, &old);
            uint32_t pos = (a % 1024) * 4;
            if (b & 4) *(volatile uint32_t *)(g_page + pos) = 0x54540000u | a;
            else (void)*(volatile uint32_t *)(g_page + pos);
            MEMORY_BASIC_INFORMATION mi;
            VirtualQuery(g_page, &mi, sizeof(mi));
            snprintf(val, sizeof(val), "av:%lX:%lX:%u:%d:%s:%lX", (unsigned long)start, (unsigned long)g_fix_prot, (b & 4) != 0,
                     g_av_n, g_av_rw[0] ? g_av_rw : "-", (unsigned long)mi.Protect);
            VirtualProtect(g_page, 4096, PAGE_READWRITE, &old);
        } else if (op == 6) {
            DWORD old = 0;
            int arm = (int)(a & 1);
            if (arm) VirtualProtect(g_page, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
            MEMORY_BASIC_INFORMATION m0, m1;
            VirtualQuery(g_page, &m0, sizeof(m0));
            if (b & 1) *(volatile uint32_t *)(g_page + 8) = b;
            else (void)*(volatile uint32_t *)(g_page + 8);
            int g1 = g_guard_n;
            VirtualQuery(g_page, &m1, sizeof(m1));
            (void)*(volatile uint32_t *)(g_page + 8);
            snprintf(val, sizeof(val), "guard:%d:%u:%lX:%d:%lX:%d", arm, b & 1, (unsigned long)m0.Protect, g1,
                     (unsigned long)m1.Protect, g_guard_n);
            VirtualProtect(g_page, 4096, PAGE_READWRITE, &old);
        } else if (op == 7) {
            uint32_t mode = a % 5;
            memset(&ctx, 0, sizeof(ctx));
            SetLastError(0);
            BOOL ok;
            if (mode == 0) { ctx.ContextFlags = CONTEXT_CONTROL; ok = GetThreadContext(GetCurrentThread(), &ctx); }
            else if (mode == 1) { ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS; ok = GetThreadContext(GetCurrentThread(), &ctx); }
            else if (mode == 2) { ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS; ok = SetThreadContext(GetCurrentThread(), &ctx); }
            else if (mode == 3) { ctx.ContextFlags = CONTEXT_CONTROL; ok = GetThreadContext((b & 1) ? NULL : GetCurrentProcess(), &ctx); }
            else { ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS; ok = SetThreadContext(NULL, &ctx); }
            gle = ok ? 0 : GetLastError();
            snprintf(val, sizeof(val), "ctx:%u:%d:%lX:%llX", mode, ok, (unsigned long)ctx.ContextFlags,
                     (unsigned long long)(mode == 1 && ok ? ctx.Dr7 : 0));
        } else if (op == 8) {
            DWORD set = 0x1234u + a;
            SetLastError(set);
            if (b & 1) OutputDebugStringW(L"s54 ods\n");
            else OutputDebugStringA("s54 ods\n");
            DWORD after = GetLastError();
            snprintf(val, sizeof(val), "ods:%u:%d", b & 1, after == set);
        } else {
            uint32_t mode = a % 4;
            ULONG r;
            if (mode == 0) r = RemoveVectoredExceptionHandler(NULL);
            else if (mode == 1) r = hc ? RemoveVectoredExceptionHandler(hc) : RemoveVectoredContinueHandler(NULL);
            else if (mode == 2) r = hv[0] ? RemoveVectoredContinueHandler(hv[0]) : 7;
            else {
                /* add+remove a throwaway handler; the real ones keep their order */
                PVOID t = AddVectoredExceptionHandler(b & 1, veh_b);
                r = t ? RemoveVectoredExceptionHandler(t) : 0;
                r = r && t ? 1 + (RemoveVectoredExceptionHandler(t) != 0) : 0;
            }
            snprintf(val, sizeof(val), "veh_misuse:%u:%lu", mode, (unsigned long)r);
        }
        snprintf(ex + strlen(ex), sizeof(ex) - strlen(ex), "%sseq=%s", ex[0] ? ";" : "", g_seq[0] ? g_seq : "none");
        emit(k, val, gle, ex);
    }

    if (hv[0]) RemoveVectoredExceptionHandler(hv[0]);
    if (hv[1]) RemoveVectoredExceptionHandler(hv[1]);
    if (hc) RemoveVectoredContinueHandler(hc);
    if (g_hT) RemoveVectoredExceptionHandler(g_hT);
    g_hT = NULL;
    if (g_page) VirtualFree(g_page, 0, MEM_RELEASE);
    g_page = NULL;
}

int main(int argc, char **argv)
{
    /* self re-exec children for fuzz.xproc_ipc / fuzz.xproc_job */
    if (argc >= 3 && strcmp(argv[1], "--child") == 0) return atoi(argv[2]);
    if (argc >= 3 && strcmp(argv[1], "--child-ev") == 0) {
        SetEvent((HANDLE)(ULONG_PTR)strtoul(argv[2], NULL, 10));
        return 0;
    }
    if (!GetModuleFileNameW(NULL, g_self, MAX_PATH)) g_self[0] = 0;

    printf("# sweep54_oracle: 5 cross-process/job/share/section/SEH fuzzers x 200 steps = 1000 transitions\n");
    fuzz_xproc_ipc();
    fuzz_xproc_job();
    fuzz_xproc_share();
    fuzz_xproc_sec();
    fuzz_xproc_dbg();
    fflush(stdout);
    return 0;
}
