/*
 * sweep28_oracle.c - Sweep Pack 28: Handle Access-Right Matrix Across All
 *                    Core Win32/NT Object Types
 *
 * Strictly OFFLINE, headless, and CI-safe. Opens/duplicates real objects
 * (Process, Thread, File, Event, Mutex, Semaphore, Section, Registry Key,
 * Named Pipe, Token) with restricted access masks and probes which
 * operations succeed vs fail with ACCESS_DENIED / exact GLE / NTSTATUS.
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC
 * (cl /nologo /O2 /std:c11) and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

#define CNT(a)       (sizeof(a) / sizeof((a)[0]))
#define GLE_SENTINEL 0x55AA1234u

typedef LONG SW_NTSTATUS;
typedef struct { union { SW_NTSTATUS Status; PVOID Pointer; } u; ULONG_PTR Information; } SW_IO_STATUS_BLOCK;

static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void __cdecl noop_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned int l, uintptr_t r)
{ (void)e; (void)f; (void)fi; (void)l; (void)r; }

static void install_noop_iph(void)
{
    typedef void (__cdecl *fn_iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
    typedef fn_iph_t (__cdecl *fn_set_iph_t)(fn_iph_t);
    typedef unsigned int (__cdecl *fn_set_abort_t)(unsigned int, unsigned int);
    fn_set_iph_t p1 = (fn_set_iph_t)gpa(L"ucrtbase.dll", "_set_invalid_parameter_handler");
    fn_set_iph_t p2 = (fn_set_iph_t)gpa(L"msvcrt.dll", "_set_invalid_parameter_handler");
    fn_set_abort_t a1 = (fn_set_abort_t)gpa(L"ucrtbase.dll", "_set_abort_behavior");
    fn_set_abort_t a2 = (fn_set_abort_t)gpa(L"msvcrt.dll", "_set_abort_behavior");
    if (p1) p1(noop_iph);
    if (p2) p2(noop_iph);
    if (a1) a1(0, 3u);
    if (a2) a2(0, 3u);
#ifdef _MSC_VER
    _set_invalid_parameter_handler(noop_iph);
    _set_abort_behavior(0, 3u);
#endif
}

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
}

static void emit_b(const char *key, BOOL ok, DWORD gle)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), ok ? GLE_SENTINEL : gle);
    printf("%s\t%d\t%s\t-\n", key, ok ? 1 : 0, gb);
}

static void emit_st(const char *key, SW_NTSTATUS st)
{
    printf("%s\t0x%08lx\t-\t-\n", key, (unsigned long)(DWORD)st);
}

static void emit_u32(const char *key, DWORD v, DWORD gle)
{
    char gb[24]; fmt_gle(gb, sizeof(gb), gle);
    printf("%s\t0x%08lx\t%s\t-\n", key, (unsigned long)v, gb);
}

static HANDLE dup_with(HANDLE h, DWORD access)
{
    HANDLE out = NULL;
    if (!DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &out, access, FALSE, 0))
        return NULL;
    return out;
}

static WCHAR g_tmpdir_w[MAX_PATH], g_tmpfile_w[MAX_PATH];

static void init_tmpdir(void)
{
    WCHAR base[MAX_PATH], raw[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, base);
    if (!n || n >= MAX_PATH - 40) wcscpy(base, L".\\");
    swprintf(raw, MAX_PATH, L"%stitania_sw28_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(raw, NULL);
    DWORD ln = GetLongPathNameW(raw, g_tmpdir_w, MAX_PATH);
    if (!ln || ln >= MAX_PATH) wcscpy(g_tmpdir_w, raw);
    swprintf(g_tmpfile_w, MAX_PATH, L"%s\\acc28.bin", g_tmpdir_w);
    HANDLE hf = CreateFileW(g_tmpfile_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hf, "0123456789abcdef", 16, &w, NULL); CloseHandle(hf); }
}

static void rmtree_w(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH], child[MAX_PATH]; WIN32_FIND_DATAW fd;
    swprintf(pat, MAX_PATH, L"%s\\*", dir);
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            swprintf(child, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rmtree_w(child);
            else { SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL); DeleteFileW(child); }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    RemoveDirectoryW(dir);
}

/* =========================================================================
 * 1. Process handle access-right matrix
 * ========================================================================= */
typedef SW_NTSTATUS (NTAPI *fn_NtQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef BOOL (WINAPI *fn_QFPINW)(HANDLE, DWORD, LPWSTR, PDWORD);

static void probe_sec1_process(void)
{
    fn_NtQIP pQIP = (fn_NtQIP)gpa(L"ntdll.dll", "NtQueryInformationProcess");
    fn_QFPINW pQFP = (fn_QFPINW)gpa(L"kernel32.dll", "QueryFullProcessImageNameW");
    DWORD pid = GetCurrentProcessId();
    volatile DWORD dummy_var = 0x12345678u;

    static const struct { const char *name; DWORD acc; } masks[] = {
        { "sync",   SYNCHRONIZE },
        { "qlim",   PROCESS_QUERY_LIMITED_INFORMATION },
        { "qinfo",  PROCESS_QUERY_INFORMATION },
        { "vmr",    PROCESS_VM_READ },
        { "vmw",    PROCESS_VM_WRITE | PROCESS_VM_OPERATION },
        { "all",    PROCESS_ALL_ACCESS },
    };
    for (size_t i = 0; i < CNT(masks); i++) {
        HANDLE hp = OpenProcess(masks[i].acc, FALSE, pid);
        char k[64];
        snprintf(k, sizeof(k), "proc.%s.open", masks[i].name);
        emit_b(k, hp != NULL, GetLastError());
        if (!hp) continue;

        if (pQFP) {
            WCHAR img[260]; DWORD sz = 260;
            SetLastError(GLE_SENTINEL);
            BOOL ok = pQFP(hp, 0, img, &sz);
            snprintf(k, sizeof(k), "proc.%s.qfpin", masks[i].name);
            emit_b(k, ok, GetLastError());
        }
        if (pQIP) {
            BYTE buf[512]; ULONG rl = 0;
            snprintf(k, sizeof(k), "proc.%s.qip_basic", masks[i].name);
            emit_st(k, pQIP(hp, 0, buf, sizeof(void *) == 8 ? 48 : 24, &rl));
            snprintf(k, sizeof(k), "proc.%s.qip_img27", masks[i].name);
            emit_st(k, pQIP(hp, 27, buf, sizeof(buf), &rl));
        }
        {
            DWORD val = 0; SIZE_T rd = 0;
            SetLastError(GLE_SENTINEL);
            BOOL ok = ReadProcessMemory(hp, (LPCVOID)&dummy_var, &val, sizeof(val), &rd);
            snprintf(k, sizeof(k), "proc.%s.rpm", masks[i].name);
            emit_b(k, ok, GetLastError());
        }
        {
            DWORD val = 0x12345678u; SIZE_T wr = 0;
            SetLastError(GLE_SENTINEL);
            BOOL ok = WriteProcessMemory(hp, (LPVOID)&dummy_var, &val, sizeof(val), &wr);
            snprintf(k, sizeof(k), "proc.%s.wpm", masks[i].name);
            emit_b(k, ok, GetLastError());
        }
        {
            MEMORY_BASIC_INFORMATION mbi;
            SetLastError(GLE_SENTINEL);
            SIZE_T r = VirtualQueryEx(hp, (LPCVOID)&dummy_var, &mbi, sizeof(mbi));
            snprintf(k, sizeof(k), "proc.%s.vqe", masks[i].name);
            emit_b(k, r != 0, GetLastError());
        }
        {
            FILETIME c, e, kt, ut;
            SetLastError(GLE_SENTINEL);
            BOOL ok = GetProcessTimes(hp, &c, &e, &kt, &ut);
            snprintf(k, sizeof(k), "proc.%s.times", masks[i].name);
            emit_b(k, ok, GetLastError());
        }
        {
            DWORD ec = 0;
            SetLastError(GLE_SENTINEL);
            BOOL ok = GetExitCodeProcess(hp, &ec);
            snprintf(k, sizeof(k), "proc.%s.exitcode", masks[i].name);
            emit_b(k, ok, GetLastError());
        }
        {
            SetLastError(GLE_SENTINEL);
            DWORD w = WaitForSingleObject(hp, 0);
            snprintf(k, sizeof(k), "proc.%s.wfso", masks[i].name);
            emit_u32(k, w, GetLastError());
        }
        CloseHandle(hp);
    }
}

/* =========================================================================
 * 2. Thread handle access-right matrix
 * ========================================================================= */
typedef SW_NTSTATUS (NTAPI *fn_NtQIT)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static HANDLE g_thr_stop_ev = NULL;
static DWORD WINAPI worker_fn(LPVOID arg)
{
    (void)arg;
    WaitForSingleObject(g_thr_stop_ev, 10000);
    return 0;
}

static void probe_sec2_thread(void)
{
    fn_NtQIT pQIT = (fn_NtQIT)gpa(L"ntdll.dll", "NtQueryInformationThread");
    g_thr_stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD tid = 0;
    HANDLE hthr = CreateThread(NULL, 0, worker_fn, NULL, 0, &tid);
    if (!hthr) { if (g_thr_stop_ev) CloseHandle(g_thr_stop_ev); return; }

    static const struct { const char *name; DWORD acc; } masks[] = {
        { "sync",   SYNCHRONIZE },
        { "qlim",   THREAD_QUERY_LIMITED_INFORMATION },
        { "qinfo",  THREAD_QUERY_INFORMATION },
        { "getctx", THREAD_GET_CONTEXT },
        { "setinfo",THREAD_SET_LIMITED_INFORMATION },
    };
    for (size_t i = 0; i < CNT(masks); i++) {
        HANDLE ht = OpenThread(masks[i].acc, FALSE, tid);
        char k[64];
        snprintf(k, sizeof(k), "thr.%s.open", masks[i].name);
        emit_b(k, ht != NULL, GetLastError());
        if (!ht) continue;

        FILETIME c, e, kt, ut;
        SetLastError(GLE_SENTINEL);
        BOOL ok = GetThreadTimes(ht, &c, &e, &kt, &ut);
        snprintf(k, sizeof(k), "thr.%s.times", masks[i].name);
        emit_b(k, ok, GetLastError());

        DWORD ec = 0;
        SetLastError(GLE_SENTINEL);
        ok = GetExitCodeThread(ht, &ec);
        snprintf(k, sizeof(k), "thr.%s.exitcode", masks[i].name);
        emit_b(k, ok, GetLastError());

        SetLastError(GLE_SENTINEL);
        int prio = GetThreadPriority(ht);
        snprintf(k, sizeof(k), "thr.%s.getprio", masks[i].name);
        emit_b(k, prio != THREAD_PRIORITY_ERROR_RETURN, GetLastError());

        SetLastError(GLE_SENTINEL);
        ok = SetThreadPriority(ht, THREAD_PRIORITY_NORMAL);
        snprintf(k, sizeof(k), "thr.%s.setprio", masks[i].name);
        emit_b(k, ok, GetLastError());

        CONTEXT ctx; memset(&ctx, 0, sizeof(ctx)); ctx.ContextFlags = CONTEXT_CONTROL;
        SetLastError(GLE_SENTINEL);
        ok = GetThreadContext(ht, &ctx);
        snprintf(k, sizeof(k), "thr.%s.getctx", masks[i].name);
        emit_b(k, ok, GetLastError());

        if (pQIT) {
            BYTE buf[64]; ULONG rl = 0;
            snprintf(k, sizeof(k), "thr.%s.qit_basic", masks[i].name);
            emit_st(k, pQIT(ht, 0, buf, sizeof(void *) == 8 ? 48 : 28, &rl));
            PVOID sa = NULL;
            snprintf(k, sizeof(k), "thr.%s.qit_start9", masks[i].name);
            emit_st(k, pQIT(ht, 9, &sa, sizeof(sa), &rl));
        }

        SetLastError(GLE_SENTINEL);
        DWORD w = WaitForSingleObject(ht, 0);
        snprintf(k, sizeof(k), "thr.%s.wfso", masks[i].name);
        emit_u32(k, w, GetLastError());

        CloseHandle(ht);
    }

    SetEvent(g_thr_stop_ev);
    WaitForSingleObject(hthr, 3000);
    CloseHandle(hthr);
    CloseHandle(g_thr_stop_ev);
}

/* =========================================================================
 * 3. File handle access-right matrix
 * ========================================================================= */
typedef SW_NTSTATUS (NTAPI *fn_NtQIF)(HANDLE, SW_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);

static void probe_sec3_file(void)
{
    fn_NtQIF pQIF = (fn_NtQIF)gpa(L"ntdll.dll", "NtQueryInformationFile");
    static const struct { const char *name; DWORD acc; } masks[] = {
        { "zero",   0u },
        { "rattr",  FILE_READ_ATTRIBUTES },
        { "read",   GENERIC_READ },
        { "write",  GENERIC_WRITE },
        { "rw",     GENERIC_READ | GENERIC_WRITE },
    };
    for (size_t i = 0; i < CNT(masks); i++) {
        HANDLE hf = CreateFileW(g_tmpfile_w, masks[i].acc, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        char k[64];
        snprintf(k, sizeof(k), "file.%s.open", masks[i].name);
        emit_b(k, hf != INVALID_HANDLE_VALUE, GetLastError());
        if (hf == INVALID_HANDLE_VALUE) continue;

        char b[4]; DWORD n = 0;
        SetLastError(GLE_SENTINEL);
        BOOL ok = ReadFile(hf, b, 4, &n, NULL);
        snprintf(k, sizeof(k), "file.%s.read", masks[i].name);
        emit_b(k, ok, GetLastError());

        SetLastError(GLE_SENTINEL);
        ok = WriteFile(hf, "abcd", 4, &n, NULL);
        snprintf(k, sizeof(k), "file.%s.write", masks[i].name);
        emit_b(k, ok, GetLastError());

        LARGE_INTEGER li;
        SetLastError(GLE_SENTINEL);
        ok = GetFileSizeEx(hf, &li);
        snprintf(k, sizeof(k), "file.%s.getsize", masks[i].name);
        emit_b(k, ok, GetLastError());

        SetLastError(GLE_SENTINEL);
        ok = FlushFileBuffers(hf);
        snprintf(k, sizeof(k), "file.%s.flush", masks[i].name);
        emit_b(k, ok, GetLastError());

        SetLastError(GLE_SENTINEL);
        HANDLE hm_ro = CreateFileMappingW(hf, NULL, PAGE_READONLY, 0, 0, NULL);
        snprintf(k, sizeof(k), "file.%s.map_ro", masks[i].name);
        emit_b(k, hm_ro != NULL, GetLastError());
        if (hm_ro) CloseHandle(hm_ro);

        SetLastError(GLE_SENTINEL);
        HANDLE hm_rw = CreateFileMappingW(hf, NULL, PAGE_READWRITE, 0, 0, NULL);
        snprintf(k, sizeof(k), "file.%s.map_rw", masks[i].name);
        emit_b(k, hm_rw != NULL, GetLastError());
        if (hm_rw) CloseHandle(hm_rw);

        if (pQIF) {
            BYTE ib[256]; SW_IO_STATUS_BLOCK iosb;
            snprintf(k, sizeof(k), "file.%s.qif_basic4", masks[i].name);
            emit_st(k, pQIF(hf, &iosb, ib, 40, 4));
            snprintf(k, sizeof(k), "file.%s.qif_std5", masks[i].name);
            emit_st(k, pQIF(hf, &iosb, ib, 24, 5));
            snprintf(k, sizeof(k), "file.%s.qif_name9", masks[i].name);
            emit_st(k, pQIF(hf, &iosb, ib, 256, 9));
        }

        CloseHandle(hf);
    }
}

/* =========================================================================
 * 4. Sync objects (Event, Mutex, Semaphore) & Section access-right matrix
 * ========================================================================= */
typedef SW_NTSTATUS (NTAPI *fn_NtQueryEvent)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef SW_NTSTATUS (NTAPI *fn_NtQueryMutant)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef SW_NTSTATUS (NTAPI *fn_NtQuerySemaphore)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef SW_NTSTATUS (NTAPI *fn_NtQuerySection)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);

static void probe_sec4_sync_section(void)
{
    fn_NtQueryEvent pQE = (fn_NtQueryEvent)gpa(L"ntdll.dll", "NtQueryEvent");
    fn_NtQueryMutant pQM = (fn_NtQueryMutant)gpa(L"ntdll.dll", "NtQueryMutant");
    fn_NtQuerySemaphore pQS = (fn_NtQuerySemaphore)gpa(L"ntdll.dll", "NtQuerySemaphore");
    fn_NtQuerySection pQSec = (fn_NtQuerySection)gpa(L"ntdll.dll", "NtQuerySection");

    /* Event */
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    if (ev) {
        static const struct { const char *n; DWORD a; } m[] = {
            { "sync", SYNCHRONIZE }, { "mod", EVENT_MODIFY_STATE }, { "q", 0x0001u /*EVENT_QUERY_STATE*/ }
        };
        for (size_t i = 0; i < CNT(m); i++) {
            HANDLE d = dup_with(ev, m[i].a);
            if (!d) continue;
            char k[48];
            SetLastError(GLE_SENTINEL);
            DWORD w = WaitForSingleObject(d, 0);
            snprintf(k, sizeof(k), "ev.%s.wfso", m[i].n); emit_u32(k, w, GetLastError());
            SetLastError(GLE_SENTINEL);
            BOOL ok = SetEvent(d);
            snprintf(k, sizeof(k), "ev.%s.set", m[i].n); emit_b(k, ok, GetLastError());
            SetLastError(GLE_SENTINEL);
            ok = ResetEvent(d);
            snprintf(k, sizeof(k), "ev.%s.reset", m[i].n); emit_b(k, ok, GetLastError());
            if (pQE) {
                DWORD eb[4]; ULONG rl = 0;
                snprintf(k, sizeof(k), "ev.%s.query", m[i].n);
                emit_st(k, pQE(d, 0, eb, sizeof(eb), &rl));
            }
            CloseHandle(d);
        }
        CloseHandle(ev);
    }

    /* Mutex */
    HANDLE mx = CreateMutexW(NULL, FALSE, NULL);
    if (mx) {
        static const struct { const char *n; DWORD a; } m[] = {
            { "sync", SYNCHRONIZE }, { "q", MUTEX_MODIFY_STATE }
        };
        for (size_t i = 0; i < CNT(m); i++) {
            HANDLE d = dup_with(mx, m[i].a);
            if (!d) continue;
            char k[48];
            SetLastError(GLE_SENTINEL);
            DWORD w = WaitForSingleObject(d, 0);
            snprintf(k, sizeof(k), "mx.%s.wfso", m[i].n); emit_u32(k, w, GetLastError());
            if (w == WAIT_OBJECT_0) ReleaseMutex(d);
            if (pQM) {
                DWORD mb[4]; ULONG rl = 0;
                snprintf(k, sizeof(k), "mx.%s.query", m[i].n);
                emit_st(k, pQM(d, 0, mb, sizeof(mb), &rl));
            }
            CloseHandle(d);
        }
        CloseHandle(mx);
    }

    /* Semaphore */
    HANDLE sem = CreateSemaphoreW(NULL, 1, 5, NULL);
    if (sem) {
        static const struct { const char *n; DWORD a; } m[] = {
            { "sync", SYNCHRONIZE }, { "mod", SEMAPHORE_MODIFY_STATE }, { "q", 0x0001u }
        };
        for (size_t i = 0; i < CNT(m); i++) {
            HANDLE d = dup_with(sem, m[i].a);
            if (!d) continue;
            char k[48];
            SetLastError(GLE_SENTINEL);
            DWORD w = WaitForSingleObject(d, 0);
            snprintf(k, sizeof(k), "sem.%s.wfso", m[i].n); emit_u32(k, w, GetLastError());
            SetLastError(GLE_SENTINEL);
            BOOL ok = ReleaseSemaphore(d, 1, NULL);
            snprintf(k, sizeof(k), "sem.%s.rel", m[i].n); emit_b(k, ok, GetLastError());
            if (pQS) {
                DWORD sb[4]; ULONG rl = 0;
                snprintf(k, sizeof(k), "sem.%s.query", m[i].n);
                emit_st(k, pQS(d, 0, sb, sizeof(sb), &rl));
            }
            CloseHandle(d);
        }
        CloseHandle(sem);
    }

    /* Section */
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, NULL);
    if (sec) {
        static const struct { const char *n; DWORD a; } m[] = {
            { "q", SECTION_QUERY }, { "ro", SECTION_MAP_READ }, { "rw", SECTION_MAP_READ | SECTION_MAP_WRITE }
        };
        for (size_t i = 0; i < CNT(m); i++) {
            HANDLE d = dup_with(sec, m[i].a);
            if (!d) continue;
            char k[48];
            SetLastError(GLE_SENTINEL);
            void *p1 = MapViewOfFile(d, FILE_MAP_READ, 0, 0, 0x1000);
            snprintf(k, sizeof(k), "sec.%s.map_ro", m[i].n); emit_b(k, p1 != NULL, GetLastError());
            if (p1) UnmapViewOfFile(p1);
            SetLastError(GLE_SENTINEL);
            void *p2 = MapViewOfFile(d, FILE_MAP_WRITE, 0, 0, 0x1000);
            snprintf(k, sizeof(k), "sec.%s.map_rw", m[i].n); emit_b(k, p2 != NULL, GetLastError());
            if (p2) UnmapViewOfFile(p2);
            if (pQSec) {
                BYTE sb[64]; SIZE_T rl = 0;
                snprintf(k, sizeof(k), "sec.%s.query", m[i].n);
                emit_st(k, pQSec(d, 0, sb, sizeof(sb), &rl));
            }
            CloseHandle(d);
        }
        CloseHandle(sec);
    }
}

/* =========================================================================
 * 5. Registry key, Named pipe, and Token access-right matrices
 * ========================================================================= */
typedef LONG (WINAPI *fn_RegCreateKeyExW)(HKEY,LPCWSTR,DWORD,LPWSTR,DWORD,REGSAM,const SECURITY_ATTRIBUTES*,PHKEY,LPDWORD);
typedef LONG (WINAPI *fn_RegOpenKeyExW)(HKEY,LPCWSTR,DWORD,REGSAM,PHKEY);
typedef LONG (WINAPI *fn_RegSetValueExW)(HKEY,LPCWSTR,DWORD,DWORD,const BYTE*,DWORD);
typedef LONG (WINAPI *fn_RegQueryValueExW)(HKEY,LPCWSTR,LPDWORD,LPDWORD,LPBYTE,LPDWORD);
typedef LONG (WINAPI *fn_RegEnumValueW)(HKEY,DWORD,LPWSTR,LPDWORD,LPDWORD,LPDWORD,LPBYTE,LPDWORD);
typedef LONG (WINAPI *fn_RegEnumKeyExW)(HKEY,DWORD,LPWSTR,LPDWORD,LPDWORD,LPWSTR,LPDWORD,PFILETIME);
typedef LONG (WINAPI *fn_RegCloseKey)(HKEY);
typedef LONG (WINAPI *fn_RegDeleteTreeW)(HKEY, LPCWSTR);
typedef BOOL (WINAPI *fn_OpenProcessToken)(HANDLE, DWORD, PHANDLE);
typedef BOOL (WINAPI *fn_GetTokenInformation)(HANDLE, DWORD, LPVOID, DWORD, PDWORD);

static void probe_sec5_reg_pipe_tok(void)
{
    /* Registry */
    fn_RegCreateKeyExW pRCK = (fn_RegCreateKeyExW)gpa(L"advapi32.dll", "RegCreateKeyExW");
    fn_RegOpenKeyExW   pROK = (fn_RegOpenKeyExW)gpa(L"advapi32.dll", "RegOpenKeyExW");
    fn_RegSetValueExW  pRSV = (fn_RegSetValueExW)gpa(L"advapi32.dll", "RegSetValueExW");
    fn_RegQueryValueExW pRQV = (fn_RegQueryValueExW)gpa(L"advapi32.dll", "RegQueryValueExW");
    fn_RegEnumValueW   pREV = (fn_RegEnumValueW)gpa(L"advapi32.dll", "RegEnumValueW");
    fn_RegEnumKeyExW   pREK = (fn_RegEnumKeyExW)gpa(L"advapi32.dll", "RegEnumKeyExW");
    fn_RegCloseKey     pRCL = (fn_RegCloseKey)gpa(L"advapi32.dll", "RegCloseKey");
    fn_RegDeleteTreeW  pRDT = (fn_RegDeleteTreeW)gpa(L"advapi32.dll", "RegDeleteTreeW");

    if (pRCK && pROK && pRSV && pRQV && pREV && pREK && pRCL) {
        WCHAR kp[128]; swprintf(kp, 128, L"Software\\TitaniaSw28_%lu", (unsigned long)GetCurrentProcessId());
        HKEY hk = NULL, hsub = NULL;
        if (pRCK(HKEY_CURRENT_USER, kp, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0) {
            DWORD v = 42;
            pRSV(hk, L"V", 0, REG_DWORD, (const BYTE *)&v, sizeof(v));
            if (pRCK(hk, L"Sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hsub, NULL) == 0) pRCL(hsub);
            pRCL(hk);

            static const struct { const char *n; REGSAM a; } rm[] = {
                { "qv", KEY_QUERY_VALUE }, { "sv", KEY_SET_VALUE }, { "ek", KEY_ENUMERATE_SUB_KEYS }, { "ck", KEY_CREATE_SUB_KEY }
            };
            for (size_t i = 0; i < CNT(rm); i++) {
                HKEY h = NULL;
                if (pROK(HKEY_CURRENT_USER, kp, 0, rm[i].a, &h) != 0) continue;
                char k[48]; DWORD d = 0, cb = sizeof(d);
                snprintf(k, sizeof(k), "reg.%s.qv", rm[i].n);
                emit_u32(k, (DWORD)pRQV(h, L"V", NULL, NULL, (BYTE *)&d, &cb), GLE_SENTINEL);
                snprintf(k, sizeof(k), "reg.%s.sv", rm[i].n);
                emit_u32(k, (DWORD)pRSV(h, L"V", 0, REG_DWORD, (const BYTE *)&v, sizeof(v)), GLE_SENTINEL);
                WCHAR nb[32]; DWORD nl = 32;
                snprintf(k, sizeof(k), "reg.%s.ev", rm[i].n);
                emit_u32(k, (DWORD)pREV(h, 0, nb, &nl, NULL, NULL, NULL, NULL), GLE_SENTINEL);
                nl = 32;
                snprintf(k, sizeof(k), "reg.%s.ek", rm[i].n);
                emit_u32(k, (DWORD)pREK(h, 0, nb, &nl, NULL, NULL, NULL, NULL), GLE_SENTINEL);
                HKEY hs2 = NULL;
                LONG rc = pRCK(h, L"Sub2", 0, NULL, 0, KEY_READ, NULL, &hs2, NULL);
                snprintf(k, sizeof(k), "reg.%s.ck", rm[i].n);
                emit_u32(k, (DWORD)rc, GLE_SENTINEL);
                if (rc == 0 && hs2) pRCL(hs2);
                pRCL(h);
            }
            if (pRDT) pRDT(HKEY_CURRENT_USER, kp);
        }
    }

    /* Named pipe */
    {
        WCHAR pn[128]; swprintf(pn, 128, L"\\\\.\\pipe\\titania_sw28_%lu", (unsigned long)GetCurrentProcessId());
        static const struct { const char *n; DWORD a; } pm[] = {
            { "ro", GENERIC_READ }, { "wo", GENERIC_WRITE }, { "rattr", FILE_READ_ATTRIBUTES }
        };
        for (size_t i = 0; i < CNT(pm); i++) {
            HANDLE ps = CreateNamedPipeW(pn, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_NOWAIT, 1, 1024, 1024, 0, NULL);
            if (ps == INVALID_HANDLE_VALUE) continue;
            HANDLE pc = CreateFileW(pn, pm[i].a, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (pc != INVALID_HANDLE_VALUE) {
                DWORD wr = 0; WriteFile(ps, "AB", 2, &wr, NULL);
                char k[48], b[4]; DWORD n = 0, av = 0;
                SetLastError(GLE_SENTINEL);
                BOOL ok = PeekNamedPipe(pc, b, 2, &n, &av, NULL);
                snprintf(k, sizeof(k), "pipe.%s.peek", pm[i].n); emit_b(k, ok, GetLastError());
                SetLastError(GLE_SENTINEL);
                ok = ReadFile(pc, b, 1, &n, NULL);
                snprintf(k, sizeof(k), "pipe.%s.read", pm[i].n); emit_b(k, ok, GetLastError());
                SetLastError(GLE_SENTINEL);
                ok = WriteFile(pc, "Z", 1, &n, NULL);
                snprintf(k, sizeof(k), "pipe.%s.write", pm[i].n); emit_b(k, ok, GetLastError());
                DWORD fl = 0;
                SetLastError(GLE_SENTINEL);
                ok = GetNamedPipeInfo(pc, &fl, NULL, NULL, NULL);
                snprintf(k, sizeof(k), "pipe.%s.info", pm[i].n); emit_b(k, ok, GetLastError());
                CloseHandle(pc);
            }
            CloseHandle(ps);
        }
    }

    /* Token */
    fn_OpenProcessToken pOPT = (fn_OpenProcessToken)gpa(L"advapi32.dll", "OpenProcessToken");
    fn_GetTokenInformation pGTI = (fn_GetTokenInformation)gpa(L"advapi32.dll", "GetTokenInformation");
    if (pOPT && pGTI) {
        static const struct { const char *n; DWORD a; } tm[] = {
            { "q", TOKEN_QUERY }, { "qsrc", TOKEN_QUERY_SOURCE }, { "adj", TOKEN_ADJUST_PRIVILEGES }
        };
        for (size_t i = 0; i < CNT(tm); i++) {
            HANDLE tok = NULL;
            if (!pOPT(GetCurrentProcess(), tm[i].a, &tok) || !tok) continue;
            BYTE b[512]; DWORD rl = 0; char k[48];
            SetLastError(GLE_SENTINEL);
            BOOL ok = pGTI(tok, 1 /*TokenUser*/, b, sizeof(b), &rl);
            snprintf(k, sizeof(k), "tok.%s.user", tm[i].n); emit_b(k, ok, GetLastError());
            SetLastError(GLE_SENTINEL);
            ok = pGTI(tok, 7 /*TokenSource*/, b, sizeof(b), &rl);
            snprintf(k, sizeof(k), "tok.%s.source", tm[i].n); emit_b(k, ok, GetLastError());
            SetLastError(GLE_SENTINEL);
            ok = pGTI(tok, 20 /*TokenElevation*/, b, sizeof(b), &rl);
            snprintf(k, sizeof(k), "tok.%s.elev", tm[i].n); emit_b(k, ok, GetLastError());
            CloseHandle(tok);
        }
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    install_noop_iph();
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);

    init_tmpdir();
    printf("key\tret\tgle\textra\n");

    probe_sec1_process();
    probe_sec2_thread();
    probe_sec3_file();
    probe_sec4_sync_section();
    probe_sec5_reg_pipe_tok();

    rmtree_w(g_tmpdir_w);
    fflush(stdout);
    return 0;
}
