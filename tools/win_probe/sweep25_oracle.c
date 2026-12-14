/*
 * sweep25_oracle.c - Sweep Pack 25: Core Happy-Path & Behavioral Invariants
 *                    (A/W String-Length & NUL-Count Matrix, Device Open/IOCTL
 *                     Matrix, NtQuerySystemInformation / Process / Thread
 *                     Valid-Buffer Sweeps, and Core VM/File/Sync/Winsock/GDI/
 *                     Crypto Happy-Path Invariants)
 *
 * Strictly OFFLINE, headless, and CI-safe (no interactive UI, no external
 * network, isolated temp directory + HKCU test key cleaned up on exit, zero
 * persistent system changes). All outputs are normalized to deterministic,
 * host-independent invariants (relative lengths L / L+1 / CAP-1 / CAP,
 * buffer NUL/truncation state, NTSTATUS, GLE, prefix classes) so diffs
 * between Windows 11 10.0.26100 and Titania have zero noise.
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
#define SENT_A       ((char)0x5A)
#define SENT_W       ((WCHAR)0x5A5Au)

/* =========================================================================
 * Manual NT / Winsock / GDI / Crypto ABI types (zero extra .lib deps)
 * ========================================================================= */
typedef LONG SW_NTSTATUS;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} SW_UNICODE_STRING;

typedef struct {
    ULONG              Length;
    HANDLE             RootDirectory;
    SW_UNICODE_STRING *ObjectName;
    ULONG              Attributes;
    PVOID              SecurityDescriptor;
    PVOID              SecurityQualityOfService;
} SW_OBJECT_ATTRIBUTES;

typedef struct {
    union {
        SW_NTSTATUS Status;
        PVOID       Pointer;
    } u;
    ULONG_PTR Information;
} SW_IO_STATUS_BLOCK;

typedef struct {
    SW_NTSTATUS ExitStatus;
    PVOID       PebBaseAddress;
    ULONG_PTR   AffinityMask;
    LONG        BasePriority;
    ULONG_PTR   UniqueProcessId;
    ULONG_PTR   InheritedFromUniqueProcessId;
} SW_PROCESS_BASIC_INFORMATION;

typedef struct {
    SW_NTSTATUS ExitStatus;
    PVOID       TebBaseAddress;
    ULONG_PTR   UniqueProcess;
    ULONG_PTR   UniqueThread;
    ULONG_PTR   AffinityMask;
    LONG        Priority;
    LONG        BasePriority;
} SW_THREAD_BASIC_INFORMATION;

typedef struct {
    DWORD ProviderSignature;
    DWORD Action;
    DWORD TableID;
    DWORD TableBufferLength;
    BYTE  TableBuffer[1];
} SW_FIRMWARE_TABLE_INFO;

/* Winsock minimal ABI (manual so no ws2_32.lib link needed) */
typedef UINT_PTR SW_SOCKET;
#define SW_INVALID_SOCKET ((SW_SOCKET)(~((SW_SOCKET)0)))
#define SW_AF_INET        2
#define SW_SOCK_STREAM    1
#define SW_IPPROTO_TCP    6
#define SW_SOL_SOCKET     0xFFFF
#define SW_SO_ERROR       0x1007
#define SW_FIONBIO        ((long)0x8004667Eu)
#define SW_MSG_WAITALL    0x8
#define SW_POLLOUT        0x0010
#define SW_POLLERR        0x0001
#define SW_POLLHUP        0x0002
#define SW_POLLRDNORM     0x0100
#define SW_POLLWRNORM     0x0010
#define SW_FD_READ        (1L << 0)
#define SW_FD_WRITE       (1L << 1)
#define SW_FD_CONNECT     (1L << 4)
#define SW_FD_CLOSE       (1L << 5)

typedef struct {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    char     sin_zero[8];
} SW_SOCKADDR_IN;

typedef struct {
    ULONG len;
    char *buf;
} SW_WSABUF;

typedef struct {
    unsigned int fd_count;
    SW_SOCKET    fd_array[64];
} SW_FD_SET;

typedef struct {
    long tv_sec;
    long tv_usec;
} SW_TIMEVAL;

typedef struct {
    SW_SOCKET fd;
    SHORT     events;
    SHORT     revents;
} SW_WSAPOLLFD;

typedef struct {
    long lNetworkEvents;
    int  iErrorCode[10];
} SW_WSANETWORKEVENTS;

typedef struct {
    WORD  wVersion;
    WORD  wHighVersion;
#ifdef _WIN64
    unsigned short iMaxSockets;
    unsigned short iMaxUdpDg;
    char          *lpVendorInfo;
    char           szDescription[257];
    char           szSystemStatus[129];
#else
    char           szDescription[257];
    char           szSystemStatus[129];
    unsigned short iMaxSockets;
    unsigned short iMaxUdpDg;
    char          *lpVendorInfo;
#endif
} SW_WSADATA;

/* NSI EnumerateObjectsAllParameters IOCTL (0x0012001B) struct (both x64 and x86) */
typedef struct {
    void       *unknown[2];
    const void *module;
    ULONG_PTR   table;
    UINT        first_arg;
    UINT        unknown2;
    void       *key_data;
    UINT        key_size;
    void       *rw_data;
    UINT        rw_size;
    void       *dynamic_data;
    UINT        dynamic_size;
    void       *static_data;
    UINT        static_size;
    ULONG_PTR   count;
} SW_NSI_ENUM_EX;

typedef struct {
    WORD  len;
    WORD  type;
    DWORD pad;
    GUID  guid;
} SW_NPI_MODULEID;

_Static_assert(sizeof(SW_SOCKADDR_IN) == 16u, "SOCKADDR_IN ABI");
_Static_assert(sizeof(SW_WSABUF) == (sizeof(void *) == 8 ? 16u : 8u), "WSABUF ABI");
_Static_assert(sizeof(SW_WSAPOLLFD) == (sizeof(void *) == 8 ? 16u : 8u), "WSAPOLLFD ABI");
_Static_assert(sizeof(SW_NSI_ENUM_EX) == (sizeof(void *) == 8 ? 112u : 60u), "NSI_ENUM_EX ABI");
_Static_assert(sizeof(SW_NPI_MODULEID) == 24u, "NPI_MODULEID ABI");

/* =========================================================================
 * Harness: dynamic loader, SEH/VEH guard, TSV emission, temp-dir cleanup
 * ========================================================================= */
static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void __cdecl noop_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned int l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
}

static void install_noop_iph(void)
{
    typedef void (__cdecl *fn_iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
    typedef fn_iph_t (__cdecl *fn_set_iph_t)(fn_iph_t);
    typedef unsigned int (__cdecl *fn_set_abort_t)(unsigned int, unsigned int);
    fn_set_iph_t p_uiph = (fn_set_iph_t)gpa(L"ucrtbase.dll", "_set_invalid_parameter_handler");
    fn_set_iph_t p_miph = (fn_set_iph_t)gpa(L"msvcrt.dll", "_set_invalid_parameter_handler");
    fn_set_abort_t p_uab = (fn_set_abort_t)gpa(L"ucrtbase.dll", "_set_abort_behavior");
    fn_set_abort_t p_mab = (fn_set_abort_t)gpa(L"msvcrt.dll", "_set_abort_behavior");
    if (p_uiph) p_uiph(noop_iph);
    if (p_miph) p_miph(noop_iph);
    if (p_uab) p_uab(0, 3u);
    if (p_mab) p_mab(0, 3u);
#ifdef _MSC_VER
    _set_invalid_parameter_handler(noop_iph);
    _set_abort_behavior(0, 3u);
#endif
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK probe_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && ((c & 0xF0000000u) == 0xC0000000u || c == STATUS_GUARD_PAGE_VIOLATION) &&
        c != EXCEPTION_STACK_OVERFLOW) {
        g_veh_armed = 0;
        g_veh_code = c;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

#ifdef _MSC_VER
#define probe_try_begin() do { int _exc = 0; DWORD _exc_code = 0; __try {
#define probe_try_end()   } __except (EXCEPTION_EXECUTE_HANDLER) { _exc = 1; _exc_code = GetExceptionCode(); }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#else
#define probe_try_begin() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; \
                               if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define probe_try_end()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#endif

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
}

static void emit(const char *key, const char *ret, const char *gle, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, ret, gle, (extra && extra[0]) ? extra : "-");
}

static void emit_exc(const char *key, DWORD code)
{
    char rb[32];
    snprintf(rb, sizeof(rb), "EXC:0x%08lx", (unsigned long)code);
    emit(key, rb, "-", "-");
}

static void emit_u32(const char *key, DWORD v, DWORD gle, const char *extra)
{
    char rb[24], gb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_int(const char *key, long long v, DWORD gle, const char *extra)
{
    char rb[32], gb[24];
    snprintf(rb, sizeof(rb), "%lld", v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static WCHAR g_tmpdir_w[MAX_PATH];
static char  g_tmpdir_a[MAX_PATH];
static WCHAR g_tmpfile_w[MAX_PATH];
static char  g_tmpfile_a[MAX_PATH];
static WCHAR g_tmpini_w[MAX_PATH];
static char  g_tmpini_a[MAX_PATH];

static void init_tmpdir(void)
{
    WCHAR base[MAX_PATH], raw[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, base);
    if (!n || n >= MAX_PATH - 40) wcscpy(base, L".\\");
    swprintf(raw, MAX_PATH, L"%stitania_sw25_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(raw, NULL);
    DWORD ln = GetLongPathNameW(raw, g_tmpdir_w, MAX_PATH);
    if (!ln || ln >= MAX_PATH) wcscpy(g_tmpdir_w, raw);
    WideCharToMultiByte(CP_ACP, 0, g_tmpdir_w, -1, g_tmpdir_a, MAX_PATH, NULL, NULL);

    swprintf(g_tmpfile_w, MAX_PATH, L"%s\\sample_file_12.txt", g_tmpdir_w);
    WideCharToMultiByte(CP_ACP, 0, g_tmpfile_w, -1, g_tmpfile_a, MAX_PATH, NULL, NULL);
    HANDLE hf = CreateFileW(g_tmpfile_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "TitaniaSw25Data", 15, &wr, NULL);
        CloseHandle(hf);
    }

    swprintf(g_tmpini_w, MAX_PATH, L"%s\\cfg.ini", g_tmpdir_w);
    WideCharToMultiByte(CP_ACP, 0, g_tmpini_w, -1, g_tmpini_a, MAX_PATH, NULL, NULL);
    hf = CreateFileW(g_tmpini_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        const char *ini = "[Sec]\r\nKey=HelloWorld12\r\n";
        WriteFile(hf, ini, (DWORD)strlen(ini), &wr, NULL);
        CloseHandle(hf);
    }
}

static void rmtree_w(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH], child[MAX_PATH];
    WIN32_FIND_DATAW fd;
    swprintf(pat, MAX_PATH, L"%s\\*", dir);
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            swprintf(child, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rmtree_w(child);
            else {
                SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(child);
            }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    RemoveDirectoryW(dir);
}

/* =========================================================================
 * Normalized string-length & buffer-state classifiers (100% host-independent)
 * ========================================================================= */
static void fmt_rel_len(char *dst, size_t cap, long long ret, int L, int req_cap)
{
    if (ret == 0) { snprintf(dst, cap, "0"); return; }
    if (ret < 0)  { snprintf(dst, cap, "NEG:%lld", ret); return; }
    if (L > 0) {
        if (ret == (long long)L)          { snprintf(dst, cap, "L"); return; }
        if (ret == (long long)L + 1)      { snprintf(dst, cap, "L+1"); return; }
        if (ret == (long long)L + 2)      { snprintf(dst, cap, "L+2"); return; }
        if (ret == (long long)L * 2)      { snprintf(dst, cap, "2L"); return; }
        if (ret == (long long)(L + 1) * 2){ snprintf(dst, cap, "2(L+1)"); return; }
    }
    if (req_cap > 0) {
        if (ret == (long long)req_cap - 1) { snprintf(dst, cap, "CAP-1"); return; }
        if (ret == (long long)req_cap)     { snprintf(dst, cap, "CAP"); return; }
        if (ret == (long long)req_cap - 2) { snprintf(dst, cap, "CAP-2"); return; }
    }
    snprintf(dst, cap, "VAL:%lld(L=%d,C=%d)", ret, L, req_cap);
}

static void classify_buf_w(char *dst, size_t cap, const WCHAR *buf, int guard_len,
                           const WCHAR *ref, int L, int req_cap)
{
    if (!buf) { snprintf(dst, cap, "NULLBUF"); return; }
    int all_sent = 1;
    for (int i = 0; i < guard_len; i++) {
        if (buf[i] != SENT_W) { all_sent = 0; break; }
    }
    if (all_sent) { snprintf(dst, cap, "UNCHANGED"); return; }

    int ovf = 0;
    if (req_cap >= 0 && req_cap < guard_len) {
        for (int i = req_cap; i < guard_len; i++) {
            if (buf[i] != SENT_W) { ovf = 1; break; }
        }
    }
    int nul_pos = -1;
    int lim = (req_cap > 0 && req_cap < guard_len) ? req_cap : guard_len;
    for (int i = 0; i < lim; i++) {
        if (buf[i] == 0) { nul_pos = i; break; }
    }
    if (nul_pos == 0) {
        snprintf(dst, cap, ovf ? "NUL0+OVF" : "NUL0");
        return;
    }
    if (nul_pos == L && L > 0 && wcsncmp(buf, ref, (size_t)L) == 0) {
        snprintf(dst, cap, ovf ? "FULL_NUL+OVF" : "FULL_NUL");
        return;
    }
    if (nul_pos > 0 && nul_pos < L && wcsncmp(buf, ref, (size_t)nul_pos) == 0) {
        if (req_cap > 0 && nul_pos == req_cap - 1)
            snprintf(dst, cap, ovf ? "TRUNC_CAP-1_NUL+OVF" : "TRUNC_CAP-1_NUL");
        else if (req_cap > 0 && nul_pos == req_cap - 2)
            snprintf(dst, cap, ovf ? "TRUNC_CAP-2_NUL+OVF" : "TRUNC_CAP-2_NUL");
        else
            snprintf(dst, cap, "TRUNC_%d_NUL%s", nul_pos, ovf ? "+OVF" : "");
        return;
    }
    /* No NUL within lim: check prefix match */
    int m = 0;
    while (m < lim && m < L && buf[m] == ref[m]) m++;
    if (m == lim && lim > 0) {
        snprintf(dst, cap, ovf ? "TRUNC_CAP_NONUL+OVF" : "TRUNC_CAP_NONUL");
        return;
    }
    if (m == L && L > 0) {
        snprintf(dst, cap, ovf ? "FULL_NONUL+OVF" : "FULL_NONUL");
        return;
    }
    snprintf(dst, cap, "MOD(m=%d,nul=%d,ovf=%d)", m, nul_pos, ovf);
}

static void classify_buf_a(char *dst, size_t cap, const char *buf, int guard_len,
                           const char *ref, int L, int req_cap)
{
    if (!buf) { snprintf(dst, cap, "NULLBUF"); return; }
    int all_sent = 1;
    for (int i = 0; i < guard_len; i++) {
        if (buf[i] != SENT_A) { all_sent = 0; break; }
    }
    if (all_sent) { snprintf(dst, cap, "UNCHANGED"); return; }

    int ovf = 0;
    if (req_cap >= 0 && req_cap < guard_len) {
        for (int i = req_cap; i < guard_len; i++) {
            if (buf[i] != SENT_A) { ovf = 1; break; }
        }
    }
    int nul_pos = -1;
    int lim = (req_cap > 0 && req_cap < guard_len) ? req_cap : guard_len;
    for (int i = 0; i < lim; i++) {
        if (buf[i] == 0) { nul_pos = i; break; }
    }
    if (nul_pos == 0) {
        snprintf(dst, cap, ovf ? "NUL0+OVF" : "NUL0");
        return;
    }
    if (nul_pos == L && L > 0 && strncmp(buf, ref, (size_t)L) == 0) {
        snprintf(dst, cap, ovf ? "FULL_NUL+OVF" : "FULL_NUL");
        return;
    }
    if (nul_pos > 0 && nul_pos < L && strncmp(buf, ref, (size_t)nul_pos) == 0) {
        if (req_cap > 0 && nul_pos == req_cap - 1)
            snprintf(dst, cap, ovf ? "TRUNC_CAP-1_NUL+OVF" : "TRUNC_CAP-1_NUL");
        else if (req_cap > 0 && nul_pos == req_cap - 2)
            snprintf(dst, cap, ovf ? "TRUNC_CAP-2_NUL+OVF" : "TRUNC_CAP-2_NUL");
        else
            snprintf(dst, cap, "TRUNC_%d_NUL%s", nul_pos, ovf ? "+OVF" : "");
        return;
    }
    int m = 0;
    while (m < lim && m < L && buf[m] == ref[m]) m++;
    if (m == lim && lim > 0) {
        snprintf(dst, cap, ovf ? "TRUNC_CAP_NONUL+OVF" : "TRUNC_CAP_NONUL");
        return;
    }
    if (m == L && L > 0) {
        snprintf(dst, cap, ovf ? "FULL_NONUL+OVF" : "FULL_NONUL");
        return;
    }
    snprintf(dst, cap, "MOD(m=%d,nul=%d,ovf=%d)", m, nul_pos, ovf);
}

static void fill_w(WCHAR *b, int n) { for (int i = 0; i < n; i++) b[i] = SENT_W; }
static void fill_a(char *b, int n)  { memset(b, (unsigned char)SENT_A, (size_t)n); }

/* =========================================================================
 * SECTION 1: A/W String-Length, NUL-Count, Truncation & Negative-Size Matrix
 * ========================================================================= */
typedef long long (*str_w_cb)(void *ctx, WCHAR *buf, int cap);
typedef long long (*str_a_cb)(void *ctx, char *buf, int cap);

static void run_str_matrix_w(const char *tag, str_w_cb cb, void *ctx, int include_neg)
{
    WCHAR ref[512];
    fill_w(ref, 512);
    volatile long long r0 = 0;
    int ref_fail = 0;
    probe_try_begin();
    r0 = cb(ctx, ref, 512);
    probe_try_end();
    if (_exc || r0 <= 0) {
        char k[96];
        snprintf(k, sizeof(k), "str.%s.ref", tag);
        if (_exc) emit_exc(k, _exc_code);
        else emit_int(k, r0, GetLastError(), "REF_FAIL");
        ref_fail = 1;
    }
    probe_try_done();
    if (ref_fail) return;
    ref[511] = 0;
    int L = (int)wcslen(ref);

    struct { const char *name; int use_null; int cap; } cases[8] = {
        { "null0",  1, 0 },
        { "buf0",   0, 0 },
        { "cap1",   0, 1 },
        { "cap2",   0, 2 },
        { "exact",  0, L },
        { "exact1", 0, L + 1 },
        { "big",    0, L + 32 },
        { "neg1",   0, -1 },
    };
    int ncases = include_neg ? 8 : 7;
    for (int i = 0; i < ncases; i++) {
        WCHAR buf[520];
        fill_w(buf, 520);
        char k[96], rb[48], gb[24], ex[64];
        snprintf(k, sizeof(k), "str.%s.%s", tag, cases[i].name);
        volatile long long rv = 0;
        volatile DWORD gle = 0;
        probe_try_begin();
        SetLastError(GLE_SENTINEL);
        rv = cb(ctx, cases[i].use_null ? NULL : buf, cases[i].cap);
        gle = GetLastError();
        probe_try_end();
        if (_exc) {
            emit_exc(k, _exc_code);
        } else {
            fmt_rel_len(rb, sizeof(rb), rv, L, cases[i].cap);
            fmt_gle(gb, sizeof(gb), gle);
            classify_buf_w(ex, sizeof(ex), cases[i].use_null ? NULL : buf, 520, ref, L, cases[i].cap);
            emit(k, rb, gb, ex);
        }
        probe_try_done();
    }
}

static void run_str_matrix_a(const char *tag, str_a_cb cb, void *ctx, int include_neg)
{
    char ref[512];
    fill_a(ref, 512);
    volatile long long r0 = 0;
    int ref_fail = 0;
    probe_try_begin();
    r0 = cb(ctx, ref, 512);
    probe_try_end();
    if (_exc || r0 <= 0) {
        char k[96];
        snprintf(k, sizeof(k), "str.%s.ref", tag);
        if (_exc) emit_exc(k, _exc_code);
        else emit_int(k, r0, GetLastError(), "REF_FAIL");
        ref_fail = 1;
    }
    probe_try_done();
    if (ref_fail) return;
    ref[511] = 0;
    int L = (int)strlen(ref);

    struct { const char *name; int use_null; int cap; } cases[8] = {
        { "null0",  1, 0 },
        { "buf0",   0, 0 },
        { "cap1",   0, 1 },
        { "cap2",   0, 2 },
        { "exact",  0, L },
        { "exact1", 0, L + 1 },
        { "big",    0, L + 32 },
        { "neg1",   0, -1 },
    };
    int ncases = include_neg ? 8 : 7;
    for (int i = 0; i < ncases; i++) {
        char buf[520];
        fill_a(buf, 520);
        char k[96], rb[48], gb[24], ex[64];
        snprintf(k, sizeof(k), "str.%s.%s", tag, cases[i].name);
        volatile long long rv = 0;
        volatile DWORD gle = 0;
        probe_try_begin();
        SetLastError(GLE_SENTINEL);
        rv = cb(ctx, cases[i].use_null ? NULL : buf, cases[i].cap);
        gle = GetLastError();
        probe_try_end();
        if (_exc) {
            emit_exc(k, _exc_code);
        } else {
            fmt_rel_len(rb, sizeof(rb), rv, L, cases[i].cap);
            fmt_gle(gb, sizeof(gb), gle);
            classify_buf_a(ex, sizeof(ex), cases[i].use_null ? NULL : buf, 520, ref, L, cases[i].cap);
            emit(k, rb, gb, ex);
        }
        probe_try_done();
    }
}

/* In/out LPDWORD-size APIs (GetComputerName, GetComputerNameEx, GetUserName, QueryFullProcessImageName) */
typedef BOOL (*inout_w_cb)(void *ctx, WCHAR *buf, DWORD *pcch);
typedef BOOL (*inout_a_cb)(void *ctx, char *buf, DWORD *pcch);

static void run_inout_matrix_w(const char *tag, inout_w_cb cb, void *ctx)
{
    WCHAR ref[512];
    fill_w(ref, 512);
    DWORD sz = 512;
    if (!cb(ctx, ref, &sz)) {
        char k[96];
        snprintf(k, sizeof(k), "str.%s.ref", tag);
        emit_int(k, 0, GetLastError(), "REF_FAIL");
        return;
    }
    ref[511] = 0;
    int L = (int)wcslen(ref);
    struct { const char *name; int use_null; int cap; } cases[7] = {
        { "null0",  1, 0 },
        { "buf0",   0, 0 },
        { "cap1",   0, 1 },
        { "cap2",   0, 2 },
        { "exact",  0, L },
        { "exact1", 0, L + 1 },
        { "big",    0, L + 32 },
    };
    for (int i = 0; i < 7; i++) {
        WCHAR buf[520];
        fill_w(buf, 520);
        char k[96], rb[64], gb[24], ex[96], orel[32], bst[48];
        snprintf(k, sizeof(k), "str.%s.%s", tag, cases[i].name);
        volatile BOOL ok = FALSE;
        volatile DWORD gle = 0;
        DWORD cch = (DWORD)cases[i].cap;
        probe_try_begin();
        SetLastError(GLE_SENTINEL);
        ok = cb(ctx, cases[i].use_null ? NULL : buf, &cch);
        gle = GetLastError();
        probe_try_end();
        if (_exc) {
            emit_exc(k, _exc_code);
        } else {
            fmt_rel_len(orel, sizeof(orel), (long long)cch, L, cases[i].cap);
            snprintf(rb, sizeof(rb), "%d:%s", ok ? 1 : 0, orel);
            fmt_gle(gb, sizeof(gb), gle);
            classify_buf_w(bst, sizeof(bst), cases[i].use_null ? NULL : buf, 520, ref, L, cases[i].cap);
            snprintf(ex, sizeof(ex), "%s", bst);
            emit(k, rb, gb, ex);
        }
        probe_try_done();
    }
}

static void run_inout_matrix_a(const char *tag, inout_a_cb cb, void *ctx)
{
    char ref[512];
    fill_a(ref, 512);
    DWORD sz = 512;
    if (!cb(ctx, ref, &sz)) {
        char k[96];
        snprintf(k, sizeof(k), "str.%s.ref", tag);
        emit_int(k, 0, GetLastError(), "REF_FAIL");
        return;
    }
    ref[511] = 0;
    int L = (int)strlen(ref);
    struct { const char *name; int use_null; int cap; } cases[7] = {
        { "null0",  1, 0 },
        { "buf0",   0, 0 },
        { "cap1",   0, 1 },
        { "cap2",   0, 2 },
        { "exact",  0, L },
        { "exact1", 0, L + 1 },
        { "big",    0, L + 32 },
    };
    for (int i = 0; i < 7; i++) {
        char buf[520];
        fill_a(buf, 520);
        char k[96], rb[64], gb[24], orel[32], bst[48];
        snprintf(k, sizeof(k), "str.%s.%s", tag, cases[i].name);
        volatile BOOL ok = FALSE;
        volatile DWORD gle = 0;
        DWORD cch = (DWORD)cases[i].cap;
        probe_try_begin();
        SetLastError(GLE_SENTINEL);
        ok = cb(ctx, cases[i].use_null ? NULL : buf, &cch);
        gle = GetLastError();
        probe_try_end();
        if (_exc) {
            emit_exc(k, _exc_code);
        } else {
            fmt_rel_len(orel, sizeof(orel), (long long)cch, L, cases[i].cap);
            snprintf(rb, sizeof(rb), "%d:%s", ok ? 1 : 0, orel);
            fmt_gle(gb, sizeof(gb), gle);
            classify_buf_a(bst, sizeof(bst), cases[i].use_null ? NULL : buf, 520, ref, L, cases[i].cap);
            emit(k, rb, gb, bst);
        }
        probe_try_done();
    }
}

/* Function pointer types for dynamic GDI / User32 / Advapi32 / Kernel32 calls */
typedef int     (WINAPI *fn_GetTextFaceW)(HDC, int, LPWSTR);
typedef int     (WINAPI *fn_GetTextFaceA)(HDC, int, LPSTR);
typedef HDC     (WINAPI *fn_CreateCompatibleDC)(HDC);
typedef BOOL    (WINAPI *fn_DeleteDC)(HDC);
typedef HGDIOBJ (WINAPI *fn_SelectObject)(HDC, HGDIOBJ);
typedef BOOL    (WINAPI *fn_DeleteObject)(HGDIOBJ);
typedef HFONT   (WINAPI *fn_CreateFontW)(int,int,int,int,int,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,LPCWSTR);
typedef int     (WINAPI *fn_GetWindowTextW)(HWND, LPWSTR, int);
typedef int     (WINAPI *fn_GetWindowTextA)(HWND, LPSTR, int);
typedef int     (WINAPI *fn_GetClassNameW)(HWND, LPWSTR, int);
typedef int     (WINAPI *fn_GetClassNameA)(HWND, LPSTR, int);
typedef UINT    (WINAPI *fn_RegisterClipboardFormatW)(LPCWSTR);
typedef int     (WINAPI *fn_GetClipboardFormatNameW)(UINT, LPWSTR, int);
typedef int     (WINAPI *fn_GetClipboardFormatNameA)(UINT, LPSTR, int);
typedef int     (WINAPI *fn_GetKeyNameTextW)(LONG, LPWSTR, int);
typedef int     (WINAPI *fn_GetKeyNameTextA)(LONG, LPSTR, int);
typedef ATOM    (WINAPI *fn_RegisterClassW)(const WNDCLASSW *);
typedef BOOL    (WINAPI *fn_UnregisterClassW)(LPCWSTR, HINSTANCE);
typedef HWND    (WINAPI *fn_CreateWindowExW)(DWORD,LPCWSTR,LPCWSTR,DWORD,int,int,int,int,HWND,HMENU,HINSTANCE,LPVOID);
typedef BOOL    (WINAPI *fn_DestroyWindow)(HWND);
typedef LRESULT (WINAPI *fn_DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
typedef BOOL    (WINAPI *fn_GetUserNameW)(LPWSTR, LPDWORD);
typedef BOOL    (WINAPI *fn_GetUserNameA)(LPSTR, LPDWORD);
typedef LONG    (WINAPI *fn_RegCreateKeyExW)(HKEY,LPCWSTR,DWORD,LPWSTR,DWORD,REGSAM,const SECURITY_ATTRIBUTES*,PHKEY,LPDWORD);
typedef LONG    (WINAPI *fn_RegSetValueExW)(HKEY,LPCWSTR,DWORD,DWORD,const BYTE*,DWORD);
typedef LONG    (WINAPI *fn_RegQueryValueExW)(HKEY,LPCWSTR,LPDWORD,LPDWORD,LPBYTE,LPDWORD);
typedef LONG    (WINAPI *fn_RegQueryValueExA)(HKEY,LPCSTR,LPDWORD,LPDWORD,LPBYTE,LPDWORD);
typedef LONG    (WINAPI *fn_RegEnumKeyExW)(HKEY,DWORD,LPWSTR,LPDWORD,LPDWORD,LPWSTR,LPDWORD,PFILETIME);
typedef LONG    (WINAPI *fn_RegEnumKeyExA)(HKEY,DWORD,LPSTR,LPDWORD,LPDWORD,LPSTR,LPDWORD,PFILETIME);
typedef LONG    (WINAPI *fn_RegEnumValueW)(HKEY,DWORD,LPWSTR,LPDWORD,LPDWORD,LPDWORD,LPBYTE,LPDWORD);
typedef LONG    (WINAPI *fn_RegEnumValueA)(HKEY,DWORD,LPSTR,LPDWORD,LPDWORD,LPDWORD,LPBYTE,LPDWORD);
typedef LONG    (WINAPI *fn_RegCloseKey)(HKEY);
typedef LONG    (WINAPI *fn_RegDeleteTreeW)(HKEY, LPCWSTR);
typedef BOOL    (WINAPI *fn_QueryFullProcessImageNameW)(HANDLE, DWORD, LPWSTR, PDWORD);
typedef BOOL    (WINAPI *fn_QueryFullProcessImageNameA)(HANDLE, DWORD, LPSTR, PDWORD);
typedef DWORD   (WINAPI *fn_GetFinalPathNameByHandleW)(HANDLE, LPWSTR, DWORD, DWORD);
typedef DWORD   (WINAPI *fn_GetFinalPathNameByHandleA)(HANDLE, LPSTR, DWORD, DWORD);

static fn_DefWindowProcW g_pDefWndProcW = NULL;
static LRESULT CALLBACK sw25_wndproc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    return g_pDefWndProcW ? g_pDefWndProcW(hw, msg, wp, lp) : 0;
}

typedef struct {
    HDC  hdc;
    HWND hwnd;
    UINT clip_fmt;
    HANDLE hfile;
    HKEY hkey;
    fn_GetTextFaceW pGetTextFaceW;
    fn_GetTextFaceA pGetTextFaceA;
    fn_GetWindowTextW pGetWindowTextW;
    fn_GetWindowTextA pGetWindowTextA;
    fn_GetClassNameW pGetClassNameW;
    fn_GetClassNameA pGetClassNameA;
    fn_GetClipboardFormatNameW pGetClipW;
    fn_GetClipboardFormatNameA pGetClipA;
    fn_GetKeyNameTextW pGetKeyW;
    fn_GetKeyNameTextA pGetKeyA;
    fn_GetUserNameW pGetUserW;
    fn_GetUserNameA pGetUserA;
    fn_QueryFullProcessImageNameW pQFPINW;
    fn_QueryFullProcessImageNameA pQFPINA;
    fn_GetFinalPathNameByHandleW pGFPNW;
    fn_GetFinalPathNameByHandleA pGFPNA;
    fn_RegQueryValueExW pRegQVW;
    fn_RegQueryValueExA pRegQVA;
    fn_RegEnumKeyExW pRegEKW;
    fn_RegEnumKeyExA pRegEKA;
    fn_RegEnumValueW pRegEVW;
    fn_RegEnumValueA pRegEVA;
} S1Ctx;

static long long cb_GetTextFaceW(void *c, WCHAR *b, int n) { S1Ctx *x = (S1Ctx *)c; return x->pGetTextFaceW(x->hdc, n, b); }
static long long cb_GetTextFaceA(void *c, char *b, int n)  { S1Ctx *x = (S1Ctx *)c; return x->pGetTextFaceA(x->hdc, n, b); }
static long long cb_GetWindowTextW(void *c, WCHAR *b, int n) { S1Ctx *x = (S1Ctx *)c; return x->pGetWindowTextW(x->hwnd, b, n); }
static long long cb_GetWindowTextA(void *c, char *b, int n)  { S1Ctx *x = (S1Ctx *)c; return x->pGetWindowTextA(x->hwnd, b, n); }
static long long cb_GetClassNameW(void *c, WCHAR *b, int n)  { S1Ctx *x = (S1Ctx *)c; return x->pGetClassNameW(x->hwnd, b, n); }
static long long cb_GetClassNameA(void *c, char *b, int n)   { S1Ctx *x = (S1Ctx *)c; return x->pGetClassNameA(x->hwnd, b, n); }
static long long cb_GetClipW(void *c, WCHAR *b, int n)       { S1Ctx *x = (S1Ctx *)c; return x->pGetClipW(x->clip_fmt, b, n); }
static long long cb_GetClipA(void *c, char *b, int n)        { S1Ctx *x = (S1Ctx *)c; return x->pGetClipA(x->clip_fmt, b, n); }
static long long cb_GetKeyW(void *c, WCHAR *b, int n)        { S1Ctx *x = (S1Ctx *)c; return x->pGetKeyW(0x001E0001L, b, n); }
static long long cb_GetKeyA(void *c, char *b, int n)         { S1Ctx *x = (S1Ctx *)c; return x->pGetKeyA(0x001E0001L, b, n); }
static long long cb_GetModFNW(void *c, WCHAR *b, int n)      { (void)c; return (long long)GetModuleFileNameW(NULL, b, (DWORD)n); }
static long long cb_GetModFNA(void *c, char *b, int n)       { (void)c; return (long long)GetModuleFileNameA(NULL, b, (DWORD)n); }
static long long cb_GetCurDirW(void *c, WCHAR *b, int n)     { (void)c; return (long long)GetCurrentDirectoryW((DWORD)n, b); }
static long long cb_GetCurDirA(void *c, char *b, int n)      { (void)c; return (long long)GetCurrentDirectoryA((DWORD)n, b); }
static long long cb_GetTempW(void *c, WCHAR *b, int n)       { (void)c; return (long long)GetTempPathW((DWORD)n, b); }
static long long cb_GetTempA(void *c, char *b, int n)        { (void)c; return (long long)GetTempPathA((DWORD)n, b); }
static long long cb_GetSysDirW(void *c, WCHAR *b, int n)     { (void)c; return (long long)GetSystemDirectoryW(b, (UINT)n); }
static long long cb_GetSysDirA(void *c, char *b, int n)      { (void)c; return (long long)GetSystemDirectoryA(b, (UINT)n); }
static long long cb_GetWinDirW(void *c, WCHAR *b, int n)     { (void)c; return (long long)GetWindowsDirectoryW(b, (UINT)n); }
static long long cb_GetWinDirA(void *c, char *b, int n)      { (void)c; return (long long)GetWindowsDirectoryA(b, (UINT)n); }
static long long cb_GetEnvW(void *c, WCHAR *b, int n)        { (void)c; return (long long)GetEnvironmentVariableW(L"TITANIA_SW25_VAR", b, (DWORD)n); }
static long long cb_GetEnvA(void *c, char *b, int n)         { (void)c; return (long long)GetEnvironmentVariableA("TITANIA_SW25_VAR", b, (DWORD)n); }
static long long cb_ExpEnvW(void *c, WCHAR *b, int n)        { (void)c; return (long long)ExpandEnvironmentStringsW(L"%TITANIA_SW25_VAR%", b, (DWORD)n); }
static long long cb_ExpEnvA(void *c, char *b, int n)         { (void)c; return (long long)ExpandEnvironmentStringsA("%TITANIA_SW25_VAR%", b, (DWORD)n); }
static long long cb_FullPathW(void *c, WCHAR *b, int n)      { (void)c; return (long long)GetFullPathNameW(g_tmpfile_w, (DWORD)n, b, NULL); }
static long long cb_FullPathA(void *c, char *b, int n)       { (void)c; return (long long)GetFullPathNameA(g_tmpfile_a, (DWORD)n, b, NULL); }
static long long cb_LongPathW(void *c, WCHAR *b, int n)      { (void)c; return (long long)GetLongPathNameW(g_tmpfile_w, b, (DWORD)n); }
static long long cb_LongPathA(void *c, char *b, int n)       { (void)c; return (long long)GetLongPathNameA(g_tmpfile_a, b, (DWORD)n); }
static long long cb_LocInfoW(void *c, WCHAR *b, int n)       { (void)c; return (long long)GetLocaleInfoW(LOCALE_INVARIANT, LOCALE_SENGLANGUAGE, b, n); }
static long long cb_LocInfoA(void *c, char *b, int n)        { (void)c; return (long long)GetLocaleInfoA(LOCALE_INVARIANT, LOCALE_SENGLANGUAGE, b, n); }
static long long cb_FmtMsgW(void *c, WCHAR *b, int n)        { (void)c; return (long long)FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"HelloWorld12", 0, 0, b, (DWORD)n, NULL); }
static long long cb_FmtMsgA(void *c, char *b, int n)         { (void)c; return (long long)FormatMessageA(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, "HelloWorld12", 0, 0, b, (DWORD)n, NULL); }
static long long cb_FinalPathW(void *c, WCHAR *b, int n)     { S1Ctx *x = (S1Ctx *)c; return (long long)x->pGFPNW(x->hfile, b, (DWORD)n, 0); }
static long long cb_FinalPathA(void *c, char *b, int n)      { S1Ctx *x = (S1Ctx *)c; return (long long)x->pGFPNA(x->hfile, b, (DWORD)n, 0); }
static long long cb_PrivProfW(void *c, WCHAR *b, int n)      { (void)c; return (long long)GetPrivateProfileStringW(L"Sec", L"Key", L"Def", b, (DWORD)n, g_tmpini_w); }
static long long cb_PrivProfA(void *c, char *b, int n)       { (void)c; return (long long)GetPrivateProfileStringA("Sec", "Key", "Def", b, (DWORD)n, g_tmpini_a); }
static long long cb_TimeFmtW(void *c, WCHAR *b, int n) {
    (void)c;
    SYSTEMTIME st = { 2025, 6, 0, 15, 12, 34, 56, 0 };
    return (long long)GetTimeFormatW(LOCALE_INVARIANT, 0, &st, L"HH:mm:ss", b, n);
}
static long long cb_TimeFmtA(void *c, char *b, int n) {
    (void)c;
    SYSTEMTIME st = { 2025, 6, 0, 15, 12, 34, 56, 0 };
    return (long long)GetTimeFormatA(LOCALE_INVARIANT, 0, &st, "HH:mm:ss", b, n);
}
static long long cb_DateFmtW(void *c, WCHAR *b, int n) {
    (void)c;
    SYSTEMTIME st = { 2025, 6, 0, 15, 12, 34, 56, 0 };
    return (long long)GetDateFormatW(LOCALE_INVARIANT, 0, &st, L"yyyy-MM-dd", b, n);
}
static long long cb_DateFmtA(void *c, char *b, int n) {
    (void)c;
    SYSTEMTIME st = { 2025, 6, 0, 15, 12, 34, 56, 0 };
    return (long long)GetDateFormatA(LOCALE_INVARIANT, 0, &st, "yyyy-MM-dd", b, n);
}

static BOOL io_CompNameW(void *c, WCHAR *b, DWORD *s)    { (void)c; return GetComputerNameW(b, s); }
static BOOL io_CompNameA(void *c, char *b, DWORD *s)     { (void)c; return GetComputerNameA(b, s); }
static BOOL io_CompNameExW(void *c, WCHAR *b, DWORD *s)  { (void)c; return GetComputerNameExW(ComputerNameDnsHostname, b, s); }
static BOOL io_CompNameExA(void *c, char *b, DWORD *s)   { (void)c; return GetComputerNameExA(ComputerNameDnsHostname, b, s); }
static BOOL io_UserNameW(void *c, WCHAR *b, DWORD *s)    { S1Ctx *x = (S1Ctx *)c; return x->pGetUserW(b, s); }
static BOOL io_UserNameA(void *c, char *b, DWORD *s)     { S1Ctx *x = (S1Ctx *)c; return x->pGetUserA(b, s); }
static BOOL io_QFPINW(void *c, WCHAR *b, DWORD *s)       { S1Ctx *x = (S1Ctx *)c; return x->pQFPINW(GetCurrentProcess(), 0, b, s); }
static BOOL io_QFPINA(void *c, char *b, DWORD *s)        { S1Ctx *x = (S1Ctx *)c; return x->pQFPINA(GetCurrentProcess(), 0, b, s); }
static BOOL io_QFPINW_Nat(void *c, WCHAR *b, DWORD *s)   { S1Ctx *x = (S1Ctx *)c; return x->pQFPINW(GetCurrentProcess(), PROCESS_NAME_NATIVE, b, s); }

static void probe_sec1_strings(void)
{
    S1Ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    SetEnvironmentVariableW(L"TITANIA_SW25_VAR", L"HelloWorld12");

    fn_CreateCompatibleDC pCreateDC = (fn_CreateCompatibleDC)gpa(L"gdi32.dll", "CreateCompatibleDC");
    fn_DeleteDC pDeleteDC = (fn_DeleteDC)gpa(L"gdi32.dll", "DeleteDC");
    fn_SelectObject pSelObj = (fn_SelectObject)gpa(L"gdi32.dll", "SelectObject");
    fn_DeleteObject pDelObj = (fn_DeleteObject)gpa(L"gdi32.dll", "DeleteObject");
    fn_CreateFontW pCreateFontW = (fn_CreateFontW)gpa(L"gdi32.dll", "CreateFontW");
    ctx.pGetTextFaceW = (fn_GetTextFaceW)gpa(L"gdi32.dll", "GetTextFaceW");
    ctx.pGetTextFaceA = (fn_GetTextFaceA)gpa(L"gdi32.dll", "GetTextFaceA");

    ctx.pGetWindowTextW = (fn_GetWindowTextW)gpa(L"user32.dll", "GetWindowTextW");
    ctx.pGetWindowTextA = (fn_GetWindowTextA)gpa(L"user32.dll", "GetWindowTextA");
    ctx.pGetClassNameW  = (fn_GetClassNameW)gpa(L"user32.dll", "GetClassNameW");
    ctx.pGetClassNameA  = (fn_GetClassNameA)gpa(L"user32.dll", "GetClassNameA");
    ctx.pGetClipW       = (fn_GetClipboardFormatNameW)gpa(L"user32.dll", "GetClipboardFormatNameW");
    ctx.pGetClipA       = (fn_GetClipboardFormatNameA)gpa(L"user32.dll", "GetClipboardFormatNameA");
    ctx.pGetKeyW        = (fn_GetKeyNameTextW)gpa(L"user32.dll", "GetKeyNameTextW");
    ctx.pGetKeyA        = (fn_GetKeyNameTextA)gpa(L"user32.dll", "GetKeyNameTextA");
    g_pDefWndProcW      = (fn_DefWindowProcW)gpa(L"user32.dll", "DefWindowProcW");
    fn_RegisterClassW pRegCls = (fn_RegisterClassW)gpa(L"user32.dll", "RegisterClassW");
    fn_UnregisterClassW pUnregCls = (fn_UnregisterClassW)gpa(L"user32.dll", "UnregisterClassW");
    fn_CreateWindowExW pCreateWnd = (fn_CreateWindowExW)gpa(L"user32.dll", "CreateWindowExW");
    fn_DestroyWindow pDestroyWnd = (fn_DestroyWindow)gpa(L"user32.dll", "DestroyWindow");
    fn_RegisterClipboardFormatW pRegClip = (fn_RegisterClipboardFormatW)gpa(L"user32.dll", "RegisterClipboardFormatW");

    ctx.pGetUserW = (fn_GetUserNameW)gpa(L"advapi32.dll", "GetUserNameW");
    ctx.pGetUserA = (fn_GetUserNameA)gpa(L"advapi32.dll", "GetUserNameA");
    ctx.pQFPINW   = (fn_QueryFullProcessImageNameW)gpa(L"kernel32.dll", "QueryFullProcessImageNameW");
    ctx.pQFPINA   = (fn_QueryFullProcessImageNameA)gpa(L"kernel32.dll", "QueryFullProcessImageNameA");
    ctx.pGFPNW    = (fn_GetFinalPathNameByHandleW)gpa(L"kernel32.dll", "GetFinalPathNameByHandleW");
    ctx.pGFPNA    = (fn_GetFinalPathNameByHandleA)gpa(L"kernel32.dll", "GetFinalPathNameByHandleA");

    /* GDI GetTextFaceW/A (stock font + created font) */
    if (pCreateDC && pDeleteDC && ctx.pGetTextFaceW && ctx.pGetTextFaceA) {
        ctx.hdc = pCreateDC(NULL);
        if (ctx.hdc) {
            run_str_matrix_w("GetTextFaceW.stock", cb_GetTextFaceW, &ctx, 1);
            run_str_matrix_a("GetTextFaceA.stock", cb_GetTextFaceA, &ctx, 1);
            if (pCreateFontW && pSelObj && pDelObj) {
                HFONT hf = pCreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
                                        0, 0, 0, 0, L"Arial");
                if (hf) {
                    HGDIOBJ old = pSelObj(ctx.hdc, hf);
                    run_str_matrix_w("GetTextFaceW.arial", cb_GetTextFaceW, &ctx, 1);
                    run_str_matrix_a("GetTextFaceA.arial", cb_GetTextFaceA, &ctx, 1);
                    pSelObj(ctx.hdc, old);
                    pDelObj(hf);
                }
            }
            pDeleteDC(ctx.hdc);
            ctx.hdc = NULL;
        }
    }

    /* User32 GetWindowText / GetClassName / GetClipboardFormatName / GetKeyNameText */
    if (pRegCls && pCreateWnd && pDestroyWnd && ctx.pGetWindowTextW && ctx.pGetClassNameW) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc   = sw25_wndproc;
        wc.hInstance     = GetModuleHandleW(NULL);
        wc.lpszClassName = L"TitaniaSw25Cls";
        pRegCls(&wc);
        ctx.hwnd = pCreateWnd(0, L"TitaniaSw25Cls", L"TitaniaWin123", 0, 0, 0, 0, 0,
                              HWND_MESSAGE, NULL, wc.hInstance, NULL);
        if (ctx.hwnd) {
            run_str_matrix_w("GetWindowTextW", cb_GetWindowTextW, &ctx, 1);
            run_str_matrix_a("GetWindowTextA", cb_GetWindowTextA, &ctx, 1);
            run_str_matrix_w("GetClassNameW",  cb_GetClassNameW,  &ctx, 1);
            run_str_matrix_a("GetClassNameA",  cb_GetClassNameA,  &ctx, 1);
            pDestroyWnd(ctx.hwnd);
            ctx.hwnd = NULL;
        }
        if (pUnregCls) pUnregCls(L"TitaniaSw25Cls", wc.hInstance);
    }
    if (pRegClip && ctx.pGetClipW && ctx.pGetClipA) {
        ctx.clip_fmt = pRegClip(L"TitaniaSw25Fmt");
        if (ctx.clip_fmt) {
            run_str_matrix_w("GetClipboardFormatNameW", cb_GetClipW, &ctx, 1);
            run_str_matrix_a("GetClipboardFormatNameA", cb_GetClipA, &ctx, 1);
        }
    }
    if (ctx.pGetKeyW && ctx.pGetKeyA) {
        run_str_matrix_w("GetKeyNameTextW", cb_GetKeyW, &ctx, 1);
        run_str_matrix_a("GetKeyNameTextA", cb_GetKeyA, &ctx, 1);
    }

    /* Kernel32 path/env/locale/time/ini string APIs */
    run_str_matrix_w("GetModuleFileNameW", cb_GetModFNW, &ctx, 0);
    run_str_matrix_a("GetModuleFileNameA", cb_GetModFNA, &ctx, 0);
    run_str_matrix_w("GetCurrentDirectoryW", cb_GetCurDirW, &ctx, 0);
    run_str_matrix_a("GetCurrentDirectoryA", cb_GetCurDirA, &ctx, 0);
    run_str_matrix_w("GetTempPathW", cb_GetTempW, &ctx, 0);
    run_str_matrix_a("GetTempPathA", cb_GetTempA, &ctx, 0);
    run_str_matrix_w("GetSystemDirectoryW", cb_GetSysDirW, &ctx, 0);
    run_str_matrix_a("GetSystemDirectoryA", cb_GetSysDirA, &ctx, 0);
    run_str_matrix_w("GetWindowsDirectoryW", cb_GetWinDirW, &ctx, 0);
    run_str_matrix_a("GetWindowsDirectoryA", cb_GetWinDirA, &ctx, 0);
    run_str_matrix_w("GetEnvironmentVariableW", cb_GetEnvW, &ctx, 0);
    run_str_matrix_a("GetEnvironmentVariableA", cb_GetEnvA, &ctx, 0);
    run_str_matrix_w("ExpandEnvironmentStringsW", cb_ExpEnvW, &ctx, 0);
    run_str_matrix_a("ExpandEnvironmentStringsA", cb_ExpEnvA, &ctx, 0);
    run_str_matrix_w("GetFullPathNameW", cb_FullPathW, &ctx, 0);
    run_str_matrix_a("GetFullPathNameA", cb_FullPathA, &ctx, 0);
    run_str_matrix_w("GetLongPathNameW", cb_LongPathW, &ctx, 0);
    run_str_matrix_a("GetLongPathNameA", cb_LongPathA, &ctx, 0);
    run_str_matrix_w("GetLocaleInfoW", cb_LocInfoW, &ctx, 1);
    run_str_matrix_a("GetLocaleInfoA", cb_LocInfoA, &ctx, 1);
    run_str_matrix_w("FormatMessageW", cb_FmtMsgW, &ctx, 0);
    run_str_matrix_a("FormatMessageA", cb_FmtMsgA, &ctx, 0);
    run_str_matrix_w("GetPrivateProfileStringW", cb_PrivProfW, &ctx, 0);
    run_str_matrix_a("GetPrivateProfileStringA", cb_PrivProfA, &ctx, 0);
    run_str_matrix_w("GetTimeFormatW", cb_TimeFmtW, &ctx, 1);
    run_str_matrix_a("GetTimeFormatA", cb_TimeFmtA, &ctx, 1);
    run_str_matrix_w("GetDateFormatW", cb_DateFmtW, &ctx, 1);
    run_str_matrix_a("GetDateFormatA", cb_DateFmtA, &ctx, 1);

    /* GetFinalPathNameByHandleW/A */
    ctx.hfile = CreateFileW(g_tmpfile_w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (ctx.hfile != INVALID_HANDLE_VALUE) {
        if (ctx.pGFPNW) run_str_matrix_w("GetFinalPathNameByHandleW", cb_FinalPathW, &ctx, 0);
        if (ctx.pGFPNA) run_str_matrix_a("GetFinalPathNameByHandleA", cb_FinalPathA, &ctx, 0);
        if (ctx.pGFPNW) {
            WCHAR nt[512];
            DWORD r = ctx.pGFPNW(ctx.hfile, nt, 512, VOLUME_NAME_NT);
            int has_dev = (r > 8 && _wcsnicmp(nt, L"\\Device\\", 8) == 0);
            emit_int("str.GetFinalPathNameByHandleW.nt_prefix", has_dev, GLE_SENTINEL, r > 0 ? "OK" : "ZERO");
        }
        CloseHandle(ctx.hfile);
        ctx.hfile = INVALID_HANDLE_VALUE;
    }

    /* GetVolumePathNameW/A (BOOL return, buffer truncation) */
    {
        WCHAR vref[256];
        if (GetVolumePathNameW(g_tmpfile_w, vref, 256)) {
            int L = (int)wcslen(vref);
            int caps[4] = { 0, 1, L, L + 1 };
            const char *cnames[4] = { "buf0", "cap1", "exact", "exact1" };
            for (int i = 0; i < 4; i++) {
                WCHAR wb[256]; fill_w(wb, 256);
                char k[64], ex[64];
                snprintf(k, sizeof(k), "str.GetVolumePathNameW.%s", cnames[i]);
                SetLastError(GLE_SENTINEL);
                BOOL ok = GetVolumePathNameW(g_tmpfile_w, wb, (DWORD)caps[i]);
                DWORD gle = GetLastError();
                classify_buf_w(ex, sizeof(ex), wb, 256, vref, L, caps[i]);
                emit_int(k, ok ? 1 : 0, gle, ex);
            }
        }
        char varef[256];
        if (GetVolumePathNameA(g_tmpfile_a, varef, 256)) {
            int L = (int)strlen(varef);
            int caps[4] = { 0, 1, L, L + 1 };
            const char *cnames[4] = { "buf0", "cap1", "exact", "exact1" };
            for (int i = 0; i < 4; i++) {
                char ab[256]; fill_a(ab, 256);
                char k[64], ex[64];
                snprintf(k, sizeof(k), "str.GetVolumePathNameA.%s", cnames[i]);
                SetLastError(GLE_SENTINEL);
                BOOL ok = GetVolumePathNameA(g_tmpfile_a, ab, (DWORD)caps[i]);
                DWORD gle = GetLastError();
                classify_buf_a(ex, sizeof(ex), ab, 256, varef, L, caps[i]);
                emit_int(k, ok ? 1 : 0, gle, ex);
            }
        }
    }

    /* GetLogicalDriveStringsW/A (double-NUL list: total WCHARs excl final NUL when fits, incl when small) */
    {
        WCHAR dref[512]; fill_w(dref, 512);
        DWORD L = GetLogicalDriveStringsW(512, dref);
        if (L > 0) {
            int caps[4] = { 0, 2, (int)L, (int)L + 1 };
            const char *cn[4] = { "buf0", "cap2", "exact", "exact1" };
            for (int i = 0; i < 4; i++) {
                WCHAR wb[512]; fill_w(wb, 512);
                char k[64], rb[32], gb[24], ex[32];
                snprintf(k, sizeof(k), "str.GetLogicalDriveStringsW.%s", cn[i]);
                SetLastError(GLE_SENTINEL);
                DWORD r = GetLogicalDriveStringsW((DWORD)caps[i], wb);
                DWORD gle = GetLastError();
                fmt_rel_len(rb, sizeof(rb), (long long)r, (int)L, caps[i]);
                fmt_gle(gb, sizeof(gb), gle);
                int dbl_nul = (caps[i] >= (int)L + 1 && wb[L] == 0 && wb[L - 1] == 0);
                snprintf(ex, sizeof(ex), "dblnul=%d,unch=%d", dbl_nul, wb[0] == SENT_W ? 1 : 0);
                emit(k, rb, gb, ex);
            }
        }
        char daref[512]; fill_a(daref, 512);
        DWORD La = GetLogicalDriveStringsA(512, daref);
        if (La > 0) {
            int caps[4] = { 0, 2, (int)La, (int)La + 1 };
            const char *cn[4] = { "buf0", "cap2", "exact", "exact1" };
            for (int i = 0; i < 4; i++) {
                char ab[512]; fill_a(ab, 512);
                char k[64], rb[32], gb[24], ex[32];
                snprintf(k, sizeof(k), "str.GetLogicalDriveStringsA.%s", cn[i]);
                SetLastError(GLE_SENTINEL);
                DWORD r = GetLogicalDriveStringsA((DWORD)caps[i], ab);
                DWORD gle = GetLastError();
                fmt_rel_len(rb, sizeof(rb), (long long)r, (int)La, caps[i]);
                fmt_gle(gb, sizeof(gb), gle);
                int dbl_nul = (caps[i] >= (int)La + 1 && ab[La] == 0 && ab[La - 1] == 0);
                snprintf(ex, sizeof(ex), "dblnul=%d,unch=%d", dbl_nul, ab[0] == SENT_A ? 1 : 0);
                emit(k, rb, gb, ex);
            }
        }
    }

    /* In/out LPDWORD APIs */
    run_inout_matrix_w("GetComputerNameW",   io_CompNameW,   &ctx);
    run_inout_matrix_a("GetComputerNameA",   io_CompNameA,   &ctx);
    run_inout_matrix_w("GetComputerNameExW", io_CompNameExW, &ctx);
    run_inout_matrix_a("GetComputerNameExA", io_CompNameExA, &ctx);
    if (ctx.pGetUserW) run_inout_matrix_w("GetUserNameW", io_UserNameW, &ctx);
    if (ctx.pGetUserA) run_inout_matrix_a("GetUserNameA", io_UserNameA, &ctx);
    if (ctx.pQFPINW) {
        run_inout_matrix_w("QueryFullProcessImageNameW", io_QFPINW, &ctx);
        run_inout_matrix_w("QueryFullProcessImageNameW.nat", io_QFPINW_Nat, &ctx);
        WCHAR p1[512], p2[512]; DWORD s1 = 512, s2 = 512;
        if (ctx.pQFPINW(GetCurrentProcess(), 0, p1, &s1))
            emit_int("str.QFPINW.dos_prefix", (s1 >= 3 && p1[1] == L':' && p1[2] == L'\\'), GLE_SENTINEL, "-");
        if (ctx.pQFPINW(GetCurrentProcess(), PROCESS_NAME_NATIVE, p2, &s2))
            emit_int("str.QFPINW.nt_prefix", (s2 >= 8 && _wcsnicmp(p2, L"\\Device\\", 8) == 0), GLE_SENTINEL, "-");
    }
    if (ctx.pQFPINA) run_inout_matrix_a("QueryFullProcessImageNameA", io_QFPINA, &ctx);

    /* Registry string/enum APIs (isolated temp HKCU key, cleaned up immediately) */
    {
        fn_RegCreateKeyExW pRCK = (fn_RegCreateKeyExW)gpa(L"advapi32.dll", "RegCreateKeyExW");
        fn_RegSetValueExW  pRSV = (fn_RegSetValueExW)gpa(L"advapi32.dll", "RegSetValueExW");
        fn_RegCloseKey     pRCL = (fn_RegCloseKey)gpa(L"advapi32.dll", "RegCloseKey");
        fn_RegDeleteTreeW  pRDT = (fn_RegDeleteTreeW)gpa(L"advapi32.dll", "RegDeleteTreeW");
        ctx.pRegQVW = (fn_RegQueryValueExW)gpa(L"advapi32.dll", "RegQueryValueExW");
        ctx.pRegQVA = (fn_RegQueryValueExA)gpa(L"advapi32.dll", "RegQueryValueExA");
        ctx.pRegEKW = (fn_RegEnumKeyExW)gpa(L"advapi32.dll", "RegEnumKeyExW");
        ctx.pRegEKA = (fn_RegEnumKeyExA)gpa(L"advapi32.dll", "RegEnumKeyExA");
        ctx.pRegEVW = (fn_RegEnumValueW)gpa(L"advapi32.dll", "RegEnumValueW");
        ctx.pRegEVA = (fn_RegEnumValueA)gpa(L"advapi32.dll", "RegEnumValueA");

        WCHAR kpath[128];
        swprintf(kpath, 128, L"Software\\TitaniaSw25_%lu", (unsigned long)GetCurrentProcessId());
        HKEY hk = NULL, hsub = NULL;
        if (pRCK && pRSV && pRCL && pRCK(HKEY_CURRENT_USER, kpath, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0) {
            const WCHAR *val = L"HelloWorld12"; /* L = 12, bytes W = 26, bytes A = 13 */
            pRSV(hk, L"ValName12345", 0, REG_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(WCHAR)));
            if (pRCK(hk, L"SubKey123456", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hsub, NULL) == 0) pRCL(hsub);

            /* RegQueryValueExW/A: NULL, 0, exact-without-NUL (24/12), exact-with-NUL (26/13) */
            if (ctx.pRegQVW) {
                DWORD caps[5] = { 0, 0, 24, 26, 64 };
                const char *cn[5] = { "null0", "buf0", "exact", "exact1", "big" };
                for (int i = 0; i < 5; i++) {
                    BYTE b[80]; memset(b, 0x5A, sizeof(b));
                    DWORD cb = caps[i], ty = 0;
                    LONG rc = ctx.pRegQVW(hk, L"ValName12345", NULL, &ty, i == 0 ? NULL : b, &cb);
                    char k[64], rb[48], ex[48];
                    snprintf(k, sizeof(k), "str.RegQueryValueExW.%s", cn[i]);
                    snprintf(rb, sizeof(rb), "%ld:cb=%lu:ty=%lu", rc, (unsigned long)cb, (unsigned long)ty);
                    snprintf(ex, sizeof(ex), "unch=%d", b[0] == 0x5A ? 1 : 0);
                    emit(k, rb, "-", ex);
                }
            }
            if (ctx.pRegQVA) {
                DWORD caps[5] = { 0, 0, 12, 13, 64 };
                const char *cn[5] = { "null0", "buf0", "exact", "exact1", "big" };
                for (int i = 0; i < 5; i++) {
                    BYTE b[80]; memset(b, 0x5A, sizeof(b));
                    DWORD cb = caps[i], ty = 0;
                    LONG rc = ctx.pRegQVA(hk, "ValName12345", NULL, &ty, i == 0 ? NULL : b, &cb);
                    char k[64], rb[48], ex[48];
                    snprintf(k, sizeof(k), "str.RegQueryValueExA.%s", cn[i]);
                    snprintf(rb, sizeof(rb), "%ld:cb=%lu:ty=%lu", rc, (unsigned long)cb, (unsigned long)ty);
                    snprintf(ex, sizeof(ex), "unch=%d", b[0] == 0x5A ? 1 : 0);
                    emit(k, rb, "-", ex);
                }
            }
            /* RegEnumKeyExW/A & RegEnumValueW/A ("SubKey123456" L=12, "ValName12345" L=12) */
            if (ctx.pRegEKW) {
                DWORD caps[4] = { 0, 12, 13, 64 };
                const char *cn[4] = { "buf0", "exact", "exact1", "big" };
                for (int i = 0; i < 4; i++) {
                    WCHAR wb[80]; fill_w(wb, 80);
                    DWORD cch = caps[i];
                    LONG rc = ctx.pRegEKW(hk, 0, wb, &cch, NULL, NULL, NULL, NULL);
                    char k[64], rb[48], ex[64];
                    snprintf(k, sizeof(k), "str.RegEnumKeyExW.%s", cn[i]);
                    snprintf(rb, sizeof(rb), "%ld:cch=%lu", rc, (unsigned long)cch);
                    classify_buf_w(ex, sizeof(ex), wb, 80, L"SubKey123456", 12, (int)caps[i]);
                    emit(k, rb, "-", ex);
                }
            }
            if (ctx.pRegEKA) {
                DWORD caps[4] = { 0, 12, 13, 64 };
                const char *cn[4] = { "buf0", "exact", "exact1", "big" };
                for (int i = 0; i < 4; i++) {
                    char ab[80]; fill_a(ab, 80);
                    DWORD cch = caps[i];
                    LONG rc = ctx.pRegEKA(hk, 0, ab, &cch, NULL, NULL, NULL, NULL);
                    char k[64], rb[48], ex[64];
                    snprintf(k, sizeof(k), "str.RegEnumKeyExA.%s", cn[i]);
                    snprintf(rb, sizeof(rb), "%ld:cch=%lu", rc, (unsigned long)cch);
                    classify_buf_a(ex, sizeof(ex), ab, 80, "SubKey123456", 12, (int)caps[i]);
                    emit(k, rb, "-", ex);
                }
            }
            if (ctx.pRegEVW) {
                DWORD caps[4] = { 0, 12, 13, 64 };
                const char *cn[4] = { "buf0", "exact", "exact1", "big" };
                for (int i = 0; i < 4; i++) {
                    WCHAR wb[80]; fill_w(wb, 80);
                    DWORD cch = caps[i], ty = 0;
                    LONG rc = ctx.pRegEVW(hk, 0, wb, &cch, NULL, &ty, NULL, NULL);
                    char k[64], rb[48], ex[64];
                    snprintf(k, sizeof(k), "str.RegEnumValueW.%s", cn[i]);
                    snprintf(rb, sizeof(rb), "%ld:cch=%lu", rc, (unsigned long)cch);
                    classify_buf_w(ex, sizeof(ex), wb, 80, L"ValName12345", 12, (int)caps[i]);
                    emit(k, rb, "-", ex);
                }
            }
            if (ctx.pRegEVA) {
                DWORD caps[4] = { 0, 12, 13, 64 };
                const char *cn[4] = { "buf0", "exact", "exact1", "big" };
                for (int i = 0; i < 4; i++) {
                    char ab[80]; fill_a(ab, 80);
                    DWORD cch = caps[i], ty = 0;
                    LONG rc = ctx.pRegEVA(hk, 0, ab, &cch, NULL, &ty, NULL, NULL);
                    char k[64], rb[48], ex[64];
                    snprintf(k, sizeof(k), "str.RegEnumValueA.%s", cn[i]);
                    snprintf(rb, sizeof(rb), "%ld:cch=%lu", rc, (unsigned long)cch);
                    classify_buf_a(ex, sizeof(ex), ab, 80, "ValName12345", 12, (int)caps[i]);
                    emit(k, rb, "-", ex);
                }
            }

            pRCL(hk);
            if (pRDT) pRDT(HKEY_CURRENT_USER, kpath);
        }
    }
    SetEnvironmentVariableW(L"TITANIA_SW25_VAR", NULL);
}

/* =========================================================================
 * SECTION 2: \Device\* & \\.\* Open + IOCTL Matrix (incl. ALL 8 NSI IOCTLs)
 * ========================================================================= */
typedef SW_NTSTATUS (NTAPI *fn_NtCreateFile)(
    PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *, SW_IO_STATUS_BLOCK *,
    PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef SW_NTSTATUS (NTAPI *fn_NtDeviceIoControlFile)(
    HANDLE, HANDLE, PVOID, PVOID, SW_IO_STATUS_BLOCK *, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef SW_NTSTATUS (NTAPI *fn_NtClose)(HANDLE);
typedef VOID (NTAPI *fn_RtlInitUnicodeString)(SW_UNICODE_STRING *, PCWSTR);

static void init_oa(SW_OBJECT_ATTRIBUTES *oa, SW_UNICODE_STRING *us, const WCHAR *s, fn_RtlInitUnicodeString pInit)
{
    pInit(us, s);
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->ObjectName = us;
    oa->Attributes = 0x40u; /* OBJ_CASE_INSENSITIVE */
}

static void probe_sec2_devices_ioctls(void)
{
    fn_NtCreateFile pNtCreateFile = (fn_NtCreateFile)gpa(L"ntdll.dll", "NtCreateFile");
    fn_NtDeviceIoControlFile pNtIoctl = (fn_NtDeviceIoControlFile)gpa(L"ntdll.dll", "NtDeviceIoControlFile");
    fn_NtClose pNtClose = (fn_NtClose)gpa(L"ntdll.dll", "NtClose");
    fn_RtlInitUnicodeString pInitUS = (fn_RtlInitUnicodeString)gpa(L"ntdll.dll", "RtlInitUnicodeString");
    if (!pNtCreateFile || !pNtIoctl || !pNtClose || !pInitUS) return;

    /* 2A: Open matrix for core NT devices */
    static const struct { const char *tag; const WCHAR *path; ACCESS_MASK acc; } devs[] = {
        { "nsi_zero",   L"\\Device\\Nsi",                 0u },
        { "nsi_sync",   L"\\Device\\Nsi",                 SYNCHRONIZE | FILE_READ_ATTRIBUTES },
        { "nsi_rw",     L"\\Device\\Nsi",                 GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE },
        { "null_rw",    L"\\Device\\Null",                GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE },
        { "mpm_zero",   L"\\Device\\MountPointManager",   0u },
        { "ksecdd",     L"\\Device\\KsecDD",              GENERIC_READ | SYNCHRONIZE },
        { "afd",        L"\\Device\\Afd\\Endpoint",       GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE },
        { "bogus",      L"\\Device\\TitaniaBogusDev999",  GENERIC_READ | SYNCHRONIZE },
    };
    for (size_t i = 0; i < CNT(devs); i++) {
        SW_UNICODE_STRING us;
        SW_OBJECT_ATTRIBUTES oa;
        SW_IO_STATUS_BLOCK iosb;
        HANDLE h = NULL;
        init_oa(&oa, &us, devs[i].path, pInitUS);
        memset(&iosb, 0xCC, sizeof(iosb));
        SetLastError(GLE_SENTINEL);
        SW_NTSTATUS st = pNtCreateFile(&h, devs[i].acc, &oa, &iosb, NULL, 0,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /*FILE_OPEN*/,
                                       0x20 /*FILE_SYNCHRONOUS_IO_NONALERT*/, NULL, 0);
        DWORD gle = GetLastError();
        char k[64], ex[48];
        snprintf(k, sizeof(k), "dev.open.%s", devs[i].tag);
        snprintf(ex, sizeof(ex), "h=%d,info=%lu", h ? 1 : 0, (unsigned long)(st >= 0 ? iosb.Information : 0));
        emit_u32(k, (DWORD)st, gle, ex);
        if (st >= 0 && h) {
            /* Bogus IOCTL on each opened device */
            SW_IO_STATUS_BLOCK i2;
            memset(&i2, 0, sizeof(i2));
            SW_NTSTATUS st2 = pNtIoctl(h, NULL, NULL, NULL, &i2, 0x0012FFFCu, NULL, 0, NULL, 0);
            snprintf(k, sizeof(k), "dev.bogus_ioctl.%s", devs[i].tag);
            emit_u32(k, (DWORD)st2, GLE_SENTINEL, "-");
            pNtClose(h);
        }
    }

    /* 2B: Win32 CreateFileW on \\.\Nsi, \\.\NUL, \\.\C: */
    static const struct { const char *tag; const WCHAR *path; DWORD acc; } w32devs[] = {
        { "nsi_0",  L"\\\\.\\Nsi", 0u },
        { "nsi_rw", L"\\\\.\\Nsi", GENERIC_READ | GENERIC_WRITE },
        { "nul_rw", L"\\\\.\\NUL", GENERIC_READ | GENERIC_WRITE },
        { "vol_0",  L"\\\\.\\C:",  0u },
    };
    for (size_t i = 0; i < CNT(w32devs); i++) {
        SetLastError(GLE_SENTINEL);
        HANDLE h = CreateFileW(w32devs[i].path, w32devs[i].acc,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        DWORD gle = GetLastError();
        char k[64];
        snprintf(k, sizeof(k), "dev.w32open.%s", w32devs[i].tag);
        emit_int(k, h != INVALID_HANDLE_VALUE ? 1 : 0, gle, "-");
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }

    /* 2C: Full \\.\Nsi IOCTL matrix (all 8 NSI IOCTLs + bogus, via NtDeviceIoControlFile & DeviceIoControl) */
    HANDLE hnsi = CreateFileW(L"\\\\.\\Nsi", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, OPEN_EXISTING, 0, NULL);
    if (hnsi != INVALID_HANDLE_VALUE) {
        static const struct { const char *name; DWORD code; } nsi_codes[] = {
            { "getparam_07",  0x00120007u },
            { "setparam_0b",  0x0012000Bu },
            { "getall_0f",    0x0012000Fu },
            { "setall_13",    0x00120013u },
            { "enumall_1b",   0x0012001Bu },
            { "regnot_1f",    0x0012001Fu },
            { "deregnot_23",  0x00120023u },
            { "reqnot_27",    0x00120027u },
            { "bogus_ff",     0x001200FFu },
        };
        for (size_t i = 0; i < CNT(nsi_codes); i++) {
            /* 1) NULL / 0 via NtDeviceIoControlFile (also checks GLE untouched!) */
            SW_IO_STATUS_BLOCK iosb;
            memset(&iosb, 0, sizeof(iosb));
            SetLastError(GLE_SENTINEL);
            SW_NTSTATUS st = pNtIoctl(hnsi, NULL, NULL, NULL, &iosb, nsi_codes[i].code, NULL, 0, NULL, 0);
            DWORD gle = GetLastError();
            char k[64], ex[48];
            snprintf(k, sizeof(k), "nsi.nt.%s.null0", nsi_codes[i].name);
            snprintf(ex, sizeof(ex), "info=%lu", (unsigned long)iosb.Information);
            emit_u32(k, (DWORD)st, gle, ex);

            /* 2) undersized 8-byte buffer via NtDeviceIoControlFile */
            BYTE small_buf[8]; memset(small_buf, 0, sizeof(small_buf));
            memset(&iosb, 0, sizeof(iosb));
            st = pNtIoctl(hnsi, NULL, NULL, NULL, &iosb, nsi_codes[i].code, small_buf, 8, small_buf, 8);
            snprintf(k, sizeof(k), "nsi.nt.%s.sz8", nsi_codes[i].name);
            emit_u32(k, (DWORD)st, GLE_SENTINEL, "-");

            /* 3) NULL / 0 via DeviceIoControl */
            DWORD retb = 0xDEADBEEFu;
            SetLastError(GLE_SENTINEL);
            BOOL ok = DeviceIoControl(hnsi, nsi_codes[i].code, NULL, 0, NULL, 0, &retb, NULL);
            gle = GetLastError();
            snprintf(k, sizeof(k), "nsi.w32.%s.null0", nsi_codes[i].name);
            snprintf(ex, sizeof(ex), "retb=%lu", (unsigned long)retb);
            emit_int(k, ok ? 1 : 0, gle, ex);
        }

        /* 4) Real NSI EnumerateAll (0x0012001B) on NPI_MS_NDIS_MODULEID table 0 (iflist count query) */
        static const SW_NPI_MODULEID NPI_NDIS = {
            24, 1, 0,
            { 0xEB004A11u, 0x9B1Au, 0x11D4u, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xBC } }
        };
        SW_IO_STATUS_BLOCK iosb;
        memset(&iosb, 0, sizeof(iosb));
        SW_NSI_ENUM_EX ea;
        memset(&ea, 0, sizeof(ea));
        ea.module = &NPI_NDIS;
        ea.table = 0;
        ea.first_arg = 1; /* NSI_STORE_ACTIVE */
        SW_NTSTATUS st = pNtIoctl(hnsi, NULL, NULL, NULL, &iosb, 0x0012001Bu, &ea, sizeof(ea), &ea, sizeof(ea));
        char ex[48];
        snprintf(ex, sizeof(ex), "cnt_nz=%d,info=%lu", ea.count > 0 ? 1 : 0, (unsigned long)iosb.Information);
        emit_u32("nsi.nt.enumall_ndis_count", (DWORD)st, GLE_SENTINEL, ex);
        CloseHandle(hnsi);
    }
}

/* =========================================================================
 * SECTION 3: NtQuerySystemInformation (cls = 0..220) Valid-Buffer Sweep
 * ========================================================================= */
typedef SW_NTSTATUS (NTAPI *fn_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);

static void probe_sec3_sysinfo(void)
{
    fn_NtQuerySystemInformation pQSI = (fn_NtQuerySystemInformation)gpa(L"ntdll.dll", "NtQuerySystemInformation");
    if (!pQSI) return;

    BYTE *buf = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) return;

    for (ULONG cls = 0; cls <= 220; cls++) {
        /* Skip classes known to require huge input structs or trigger side effects: none in QSI read-only,
         * and SEH guards every call. */
        static const ULONG sizes[4] = { 0, 4, 64, 4096 };
        SW_NTSTATUS sts[4];
        int rl_nz[4];
        int crashed = 0;
        DWORD exc_c = 0;
        for (int i = 0; i < 4; i++) {
            ULONG rl = 0xDEADBEEFu;
            if (sizes[i]) memset(buf, 0, sizes[i]);
            volatile SW_NTSTATUS st = 0;
            probe_try_begin();
            st = pQSI(cls, sizes[i] ? buf : NULL, sizes[i], &rl);
            probe_try_end();
            if (_exc) { crashed = 1; exc_c = _exc_code; }
            probe_try_done();
            if (crashed) break;
            sts[i] = st;
            rl_nz[i] = (rl != 0 && rl != 0xDEADBEEFu) ? 1 : 0;
        }
        char k[48], rb[64], ex[48];
        snprintf(k, sizeof(k), "qsi.cls_%03lu", (unsigned long)cls);
        if (crashed) {
            emit_exc(k, exc_c);
        } else {
            snprintf(rb, sizeof(rb), "%08lx,%08lx,%08lx,%08lx",
                     (unsigned long)(DWORD)sts[0], (unsigned long)(DWORD)sts[1],
                     (unsigned long)(DWORD)sts[2], (unsigned long)(DWORD)sts[3]);
            snprintf(ex, sizeof(ex), "rl=%d%d%d%d", rl_nz[0], rl_nz[1], rl_nz[2], rl_nz[3]);
            emit(k, rb, "-", ex);
        }
    }

    /* High-value QSI invariants */
    {
        /* cls=0 SystemBasicInformation (44B on x86, 44B on x64? Wait: PageSize at offset 8 = 4096) */
        ULONG rl = 0;
        memset(buf, 0, 128);
        SW_NTSTATUS st = pQSI(0, buf, 64, &rl);
        DWORD page_sz = *(DWORD *)(buf + 8);
        char ex[48];
        snprintf(ex, sizeof(ex), "rl=%lu,pg=%lu", (unsigned long)rl, (unsigned long)page_sz);
        emit_u32("qsi.inv.basic_0", (DWORD)st, GLE_SENTINEL, ex);

        /* cls=35 SystemKernelDebuggerInformation (exact 2B) */
        rl = 0; memset(buf, 0xCC, 16);
        st = pQSI(35, buf, 2, &rl);
        snprintf(ex, sizeof(ex), "rl=%lu,b0=%u,b1=%u", (unsigned long)rl, buf[0], buf[1]);
        emit_u32("qsi.inv.kdbg_35_2b", (DWORD)st, GLE_SENTINEL, ex);

        /* cls=76 SystemFirmwareTableInformation ('RSMB' enum tables action=0) */
        SW_FIRMWARE_TABLE_INFO *ft = (SW_FIRMWARE_TABLE_INFO *)buf;
        memset(buf, 0, 4096);
        ft->ProviderSignature = 0x52534D42u; /* 'RSMB' */
        ft->Action = 0; /* SystemFirmwareTable_Enumerate */
        ft->TableID = 0;
        ft->TableBufferLength = 4096 - 16;
        rl = 0;
        st = pQSI(76, buf, 4096, &rl);
        snprintf(ex, sizeof(ex), "rl_ge16=%d,tbl_nz=%d", rl >= 16 ? 1 : 0, ft->TableBufferLength > 0 ? 1 : 0);
        emit_u32("qsi.inv.fw_76_rsmb_enum", (DWORD)st, GLE_SENTINEL, ex);

        /* cls=76 'RSMB' get table 0 (size query with 16B header) */
        memset(buf, 0, 64);
        ft->ProviderSignature = 0x52534D42u;
        ft->Action = 1; /* SystemFirmwareTable_Get */
        ft->TableID = 0;
        ft->TableBufferLength = 0;
        rl = 0;
        st = pQSI(76, buf, 16, &rl);
        snprintf(ex, sizeof(ex), "rl_gt16=%d,tbl_nz=%d", rl > 16 ? 1 : 0, ft->TableBufferLength > 0 ? 1 : 0);
        emit_u32("qsi.inv.fw_76_rsmb_sz", (DWORD)st, GLE_SENTINEL, ex);

        /* cls=103 SystemCodeIntegrityInformation (8B struct with Length=8) */
        memset(buf, 0, 32);
        *(DWORD *)buf = 8;
        rl = 0;
        st = pQSI(103, buf, 8, &rl);
        snprintf(ex, sizeof(ex), "rl=%lu,opt_nz=%d", (unsigned long)rl, (*(DWORD *)(buf + 4)) != 0 ? 1 : 0);
        emit_u32("qsi.inv.ci_103", (DWORD)st, GLE_SENTINEL, ex);
    }

    VirtualFree(buf, 0, MEM_RELEASE);
}

/* =========================================================================
 * SECTION 4: NtQueryInformationProcess (0..90) & Thread (0..55) Sweeps
 * ========================================================================= */
typedef SW_NTSTATUS (NTAPI *fn_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef SW_NTSTATUS (NTAPI *fn_NtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static void probe_sec4_proc_thread(void)
{
    fn_NtQueryInformationProcess pQIP = (fn_NtQueryInformationProcess)gpa(L"ntdll.dll", "NtQueryInformationProcess");
    fn_NtQueryInformationThread  pQIT = (fn_NtQueryInformationThread)gpa(L"ntdll.dll", "NtQueryInformationThread");
    if (!pQIP || !pQIT) return;

    BYTE buf[1024];

    /* 4A: NtQueryInformationProcess cls = 0..90 */
    for (ULONG cls = 0; cls <= 90; cls++) {
        static const ULONG sizes[5] = { 0, 4, 8, 64, 536 };
        SW_NTSTATUS sts[5];
        int rl_nz[5];
        int crashed = 0;
        DWORD exc_c = 0;
        for (int i = 0; i < 5; i++) {
            ULONG rl = 0xDEADBEEFu;
            if (sizes[i]) memset(buf, 0, sizes[i]);
            volatile SW_NTSTATUS st = 0;
            probe_try_begin();
            st = pQIP((HANDLE)(LONG_PTR)-1, cls, sizes[i] ? buf : NULL, sizes[i], &rl);
            probe_try_end();
            if (_exc) { crashed = 1; exc_c = _exc_code; }
            probe_try_done();
            if (crashed) break;
            sts[i] = st;
            rl_nz[i] = (rl != 0 && rl != 0xDEADBEEFu) ? 1 : 0;
        }
        char k[48], rb[80], ex[32];
        snprintf(k, sizeof(k), "qip.cls_%02lu", (unsigned long)cls);
        if (crashed) {
            emit_exc(k, exc_c);
        } else {
            snprintf(rb, sizeof(rb), "%08lx,%08lx,%08lx,%08lx,%08lx",
                     (unsigned long)(DWORD)sts[0], (unsigned long)(DWORD)sts[1],
                     (unsigned long)(DWORD)sts[2], (unsigned long)(DWORD)sts[3],
                     (unsigned long)(DWORD)sts[4]);
            snprintf(ex, sizeof(ex), "rl=%d%d%d%d%d", rl_nz[0], rl_nz[1], rl_nz[2], rl_nz[3], rl_nz[4]);
            emit(k, rb, "-", ex);
        }
    }

    /* 4B: High-value QIP invariants */
    {
        /* cls=0 ProcessBasicInformation */
        SW_PROCESS_BASIC_INFORMATION pbi;
        ULONG rl = 0;
        memset(&pbi, 0, sizeof(pbi));
        SW_NTSTATUS st = pQIP((HANDLE)(LONG_PTR)-1, 0, &pbi, sizeof(pbi), &rl);
        char ex[64];
        snprintf(ex, sizeof(ex), "rl=%lu,pid_ok=%d,peb_nz=%d",
                 (unsigned long)rl, (pbi.UniqueProcessId == (ULONG_PTR)GetCurrentProcessId()) ? 1 : 0,
                 pbi.PebBaseAddress ? 1 : 0);
        emit_u32("qip.inv.pbi_0", (DWORD)st, GLE_SENTINEL, ex);

        /* cls=27 ProcessImageFileName -> MUST start with \Device\ */
        memset(buf, 0, sizeof(buf)); rl = 0;
        st = pQIP((HANDLE)(LONG_PTR)-1, 27, buf, sizeof(buf), &rl);
        SW_UNICODE_STRING *us = (SW_UNICODE_STRING *)buf;
        int is_dev = (st >= 0 && us->Buffer && us->Length >= 16 && _wcsnicmp(us->Buffer, L"\\Device\\", 8) == 0);
        int is_drv = (st >= 0 && us->Buffer && us->Length >= 6 && us->Buffer[1] == L':');
        int nul_ok = (st >= 0 && us->Buffer && us->MaximumLength >= us->Length + 2 && us->Buffer[us->Length / 2] == 0);
        snprintf(ex, sizeof(ex), "dev=%d,drv=%d,nul=%d,even=%d", is_dev, is_drv, nul_ok, (us->Length & 1) == 0 ? 1 : 0);
        emit_u32("qip.inv.imgname_27", (DWORD)st, GLE_SENTINEL, ex);

        /* cls=43 ProcessImageFileNameWin32 -> MUST start with drive letter X:\ */
        memset(buf, 0, sizeof(buf)); rl = 0;
        st = pQIP((HANDLE)(LONG_PTR)-1, 43, buf, sizeof(buf), &rl);
        us = (SW_UNICODE_STRING *)buf;
        is_dev = (st >= 0 && us->Buffer && us->Length >= 16 && _wcsnicmp(us->Buffer, L"\\Device\\", 8) == 0);
        is_drv = (st >= 0 && us->Buffer && us->Length >= 6 && us->Buffer[1] == L':' && us->Buffer[2] == L'\\');
        nul_ok = (st >= 0 && us->Buffer && us->MaximumLength >= us->Length + 2 && us->Buffer[us->Length / 2] == 0);
        snprintf(ex, sizeof(ex), "dev=%d,drv=%d,nul=%d,even=%d", is_dev, is_drv, nul_ok, (us->Length & 1) == 0 ? 1 : 0);
        emit_u32("qip.inv.imgwin32_43", (DWORD)st, GLE_SENTINEL, ex);

        /* cls=31 ProcessDebugFlags -> 1 when not debugged */
        DWORD dflags = 0xDEADBEEFu; rl = 0;
        st = pQIP((HANDLE)(LONG_PTR)-1, 31, &dflags, sizeof(dflags), &rl);
        snprintf(ex, sizeof(ex), "rl=%lu,val=%lu", (unsigned long)rl, (unsigned long)dflags);
        emit_u32("qip.inv.dbgflags_31", (DWORD)st, GLE_SENTINEL, ex);
    }

    /* 4C: NtQueryInformationThread cls = 0..55 */
    for (ULONG cls = 0; cls <= 55; cls++) {
        static const ULONG sizes[5] = { 0, 1, 4, 8, 64 };
        SW_NTSTATUS sts[5];
        int rl_nz[5];
        int crashed = 0;
        DWORD exc_c = 0;
        for (int i = 0; i < 5; i++) {
            ULONG rl = 0xDEADBEEFu;
            if (sizes[i]) memset(buf, 0, sizes[i]);
            volatile SW_NTSTATUS st = 0;
            probe_try_begin();
            st = pQIT((HANDLE)(LONG_PTR)-2, cls, sizes[i] ? buf : NULL, sizes[i], &rl);
            probe_try_end();
            if (_exc) { crashed = 1; exc_c = _exc_code; }
            probe_try_done();
            if (crashed) break;
            sts[i] = st;
            rl_nz[i] = (rl != 0 && rl != 0xDEADBEEFu) ? 1 : 0;
        }
        char k[48], rb[80], ex[32];
        snprintf(k, sizeof(k), "qit.cls_%02lu", (unsigned long)cls);
        if (crashed) {
            emit_exc(k, exc_c);
        } else {
            snprintf(rb, sizeof(rb), "%08lx,%08lx,%08lx,%08lx,%08lx",
                     (unsigned long)(DWORD)sts[0], (unsigned long)(DWORD)sts[1],
                     (unsigned long)(DWORD)sts[2], (unsigned long)(DWORD)sts[3],
                     (unsigned long)(DWORD)sts[4]);
            snprintf(ex, sizeof(ex), "rl=%d%d%d%d%d", rl_nz[0], rl_nz[1], rl_nz[2], rl_nz[3], rl_nz[4]);
            emit(k, rb, "-", ex);
        }
    }

    /* 4D: High-value QIT invariants */
    {
        SW_THREAD_BASIC_INFORMATION tbi;
        ULONG rl = 0;
        memset(&tbi, 0, sizeof(tbi));
        SW_NTSTATUS st = pQIT((HANDLE)(LONG_PTR)-2, 0, &tbi, sizeof(tbi), &rl);
        char ex[64];
        snprintf(ex, sizeof(ex), "rl=%lu,tid_ok=%d,teb_nz=%d",
                 (unsigned long)rl, (tbi.UniqueThread == (ULONG_PTR)GetCurrentThreadId()) ? 1 : 0,
                 tbi.TebBaseAddress ? 1 : 0);
        emit_u32("qit.inv.tbi_0", (DWORD)st, GLE_SENTINEL, ex);

        /* cls=9 ThreadQuerySetWin32StartAddress */
        PVOID start_addr = NULL; rl = 0;
        st = pQIT((HANDLE)(LONG_PTR)-2, 9, &start_addr, sizeof(start_addr), &rl);
        snprintf(ex, sizeof(ex), "rl=%lu,nz=%d", (unsigned long)rl, start_addr ? 1 : 0);
        emit_u32("qit.inv.start_9", (DWORD)st, GLE_SENTINEL, ex);

        /* cls=17 ThreadHideFromDebugger: 1B vs 4B */
        BYTE b1 = 0xCC; rl = 0;
        st = pQIT((HANDLE)(LONG_PTR)-2, 17, &b1, 1, &rl);
        snprintf(ex, sizeof(ex), "rl=%lu,val=%u", (unsigned long)rl, b1);
        emit_u32("qit.inv.hide_17_1b", (DWORD)st, GLE_SENTINEL, ex);
        DWORD b4 = 0xCCCCCCCCu; rl = 0;
        st = pQIT((HANDLE)(LONG_PTR)-2, 17, &b4, 4, &rl);
        snprintf(ex, sizeof(ex), "rl=%lu", (unsigned long)rl);
        emit_u32("qit.inv.hide_17_4b", (DWORD)st, GLE_SENTINEL, ex);
    }
}

/* =========================================================================
 * SECTION 5: Core Behavioral Happy-Path Invariants (VM, File, Sync, Net, GDI, Crypto)
 * ========================================================================= */
static void probe_sec5_vm(void)
{
    /* 1) VirtualFree(MEM_DECOMMIT) same-alloc vs cross-alloc */
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 0x20000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (p) {
        SetLastError(GLE_SENTINEL);
        BOOL ok1 = VirtualFree(p + 0x1000, 0x1000, MEM_DECOMMIT);
        emit_int("vm.decommit.inside", ok1 ? 1 : 0, GetLastError(), "-");

        /* Release with non-zero size -> must fail ERROR_INVALID_PARAMETER */
        SetLastError(GLE_SENTINEL);
        BOOL ok2 = VirtualFree(p, 0x1000, MEM_RELEASE);
        emit_int("vm.release.nonzero_sz", ok2 ? 1 : 0, GetLastError(), "-");

        /* Release at non-base addr -> must fail ERROR_INVALID_ADDRESS */
        SetLastError(GLE_SENTINEL);
        BOOL ok3 = VirtualFree(p + 0x1000, 0, MEM_RELEASE);
        emit_int("vm.release.nonbase", ok3 ? 1 : 0, GetLastError(), "-");

        /* Guard page single-shot trigger */
        DWORD oldp = 0;
        BOOL gok = VirtualProtect(p, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp);
        volatile BYTE v = 0;
        probe_try_begin();
        v = *p;
        probe_try_end();
        char ex[48];
        snprintf(ex, sizeof(ex), "vp=%d,exc=%d,code=0x%08lx", gok ? 1 : 0, _exc, (unsigned long)_exc_code);
        emit("vm.guard.first_touch", _exc ? "EXC" : "NOEXC", "-", ex);
        probe_try_done();

        /* Second touch must succeed cleanly (guard lifted) */
        probe_try_begin();
        v = *p;
        probe_try_end();
        (void)v;
        emit("vm.guard.second_touch", _exc ? "EXC" : "OK", "-", "-");
        probe_try_done();

        VirtualFree(p, 0, MEM_RELEASE);
    }

    /* Cross-allocation decommit: reserve 256K, release, try to allocate two adjacent 64K blocks */
    BYTE *base = (BYTE *)VirtualAlloc(NULL, 0x20000, MEM_RESERVE, PAGE_NOACCESS);
    if (base) {
        VirtualFree(base, 0, MEM_RELEASE);
        BYTE *a = (BYTE *)VirtualAlloc(base, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        BYTE *b = (BYTE *)VirtualAlloc(base + 0x10000, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (a && b && b == a + 0x10000) {
            SetLastError(GLE_SENTINEL);
            BOOL ok = VirtualFree(a + 0xF000, 0x2000, MEM_DECOMMIT);
            emit_int("vm.decommit.cross_alloc", ok ? 1 : 0, GetLastError(), "-");
        }
        if (a) VirtualFree(a, 0, MEM_RELEASE);
        if (b) VirtualFree(b, 0, MEM_RELEASE);
    }
}

static void probe_sec5_file(void)
{
    fn_NtCreateFile pNtCreateFile = (fn_NtCreateFile)gpa(L"ntdll.dll", "NtCreateFile");
    fn_NtClose pNtClose = (fn_NtClose)gpa(L"ntdll.dll", "NtClose");
    fn_RtlInitUnicodeString pInitUS = (fn_RtlInitUnicodeString)gpa(L"ntdll.dll", "RtlInitUnicodeString");
    if (pNtCreateFile && pNtClose && pInitUS) {
        WCHAR ntpath[MAX_PATH + 8];
        swprintf(ntpath, CNT(ntpath), L"\\??\\%s\\ntdisp.bin", g_tmpdir_w);
        SW_UNICODE_STRING us;
        SW_OBJECT_ATTRIBUTES oa;
        init_oa(&oa, &us, ntpath, pInitUS);

        /* FILE_CREATE (2) on new -> Information=FILE_CREATED (2) */
        static const struct { const char *tag; ULONG disp; } steps[] = {
            { "create_new",     2 /*FILE_CREATE*/ },
            { "create_exists",  2 /*FILE_CREATE*/ },
            { "open_exists",    1 /*FILE_OPEN*/ },
            { "overwrite_if",   5 /*FILE_OVERWRITE_IF*/ },
            { "supersede",      0 /*FILE_SUPERSEDE*/ },
        };
        for (size_t i = 0; i < CNT(steps); i++) {
            HANDLE h = NULL;
            SW_IO_STATUS_BLOCK iosb; memset(&iosb, 0, sizeof(iosb));
            SW_NTSTATUS st = pNtCreateFile(&h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
                                           &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE, steps[i].disp,
                                           0x20 | 0x40 /*SYNCHRONOUS_IO_NONALERT|NON_DIRECTORY*/, NULL, 0);
            char k[48], ex[32];
            snprintf(k, sizeof(k), "file.ntdisp.%s", steps[i].tag);
            snprintf(ex, sizeof(ex), "info=%lu", (unsigned long)(st >= 0 ? iosb.Information : 0));
            emit_u32(k, (DWORD)st, GLE_SENTINEL, ex);
            if (st >= 0 && h) pNtClose(h);
        }
    }

    /* ReadFile / WriteFile / SetFilePointerEx GLE preservation on success */
    HANDLE hf = CreateFileW(g_tmpfile_w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        char rb[16]; DWORD rd = 0;
        SetLastError(GLE_SENTINEL);
        BOOL ok = ReadFile(hf, rb, 5, &rd, NULL);
        char ex[32];
        snprintf(ex, sizeof(ex), "rd=%lu", (unsigned long)rd);
        emit_int("file.read.gle_ok", ok ? 1 : 0, GetLastError(), ex);

        LARGE_INTEGER z = { { 0, 0 } }, np = { { 0, 0 } };
        SetLastError(GLE_SENTINEL);
        ok = SetFilePointerEx(hf, z, &np, FILE_BEGIN);
        emit_int("file.seek.gle_ok", ok ? 1 : 0, GetLastError(), "-");

        /* GetFileInformationByHandleEx: FileStandardInfo (1) + FileNameInfo (2) */
        BYTE fib[512]; memset(fib, 0, sizeof(fib));
        SetLastError(GLE_SENTINEL);
        ok = GetFileInformationByHandleEx(hf, FileStandardInfo, fib, 24);
        emit_int("file.gfibhe.std", ok ? 1 : 0, GetLastError(), "-");

        memset(fib, 0, sizeof(fib));
        SetLastError(GLE_SENTINEL);
        ok = GetFileInformationByHandleEx(hf, FileNameInfo, fib, 4);
        emit_int("file.gfibhe.name_sz4", ok ? 1 : 0, GetLastError(), "-");

        memset(fib, 0, sizeof(fib));
        SetLastError(GLE_SENTINEL);
        ok = GetFileInformationByHandleEx(hf, FileNameInfo, fib, sizeof(fib));
        DWORD fn_len = *(DWORD *)fib;
        WCHAR first_ch = *(WCHAR *)(fib + 4);
        snprintf(ex, sizeof(ex), "len_nz=%d,slash=%d", fn_len > 0 ? 1 : 0, first_ch == L'\\' ? 1 : 0);
        emit_int("file.gfibhe.name_ok", ok ? 1 : 0, GetLastError(), ex);

        CloseHandle(hf);
    }
}

static void probe_sec5_sync(void)
{
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (ev) {
        SetLastError(GLE_SENTINEL);
        DWORD w0 = WaitForSingleObject(ev, 0);
        emit_u32("sync.wfso.timeout", w0, GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        BOOL ok = SetEvent(ev);
        emit_int("sync.setevent.ok", ok ? 1 : 0, GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        DWORD w1 = WaitForSingleObject(ev, 0);
        emit_u32("sync.wfso.signaled", w1, GetLastError(), "-");
        CloseHandle(ev);
    }

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    if (iocp) {
        DWORD nb = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
        SetLastError(GLE_SENTINEL);
        BOOL ok0 = GetQueuedCompletionStatus(iocp, &nb, &key, &ov, 0);
        emit_int("sync.iocp.empty_timeout", ok0 ? 1 : 0, GetLastError(), "-");

        OVERLAPPED dummy; memset(&dummy, 0, sizeof(dummy));
        SetLastError(GLE_SENTINEL);
        BOOL pok = PostQueuedCompletionStatus(iocp, 42, (ULONG_PTR)0x1234, &dummy);
        emit_int("sync.iocp.post_ok", pok ? 1 : 0, GetLastError(), "-");

        SetLastError(GLE_SENTINEL);
        BOOL gok = GetQueuedCompletionStatus(iocp, &nb, &key, &ov, 1000);
        char ex[48];
        snprintf(ex, sizeof(ex), "nb=%lu,key=%d,ov=%d", (unsigned long)nb, key == 0x1234 ? 1 : 0, ov == &dummy ? 1 : 0);
        emit_int("sync.iocp.get_ok", gok ? 1 : 0, GetLastError(), ex);
        CloseHandle(iocp);
    }
}

static void probe_sec5_winsock(void)
{
    typedef int       (WINAPI *fn_WSAStartup)(WORD, SW_WSADATA *);
    typedef int       (WINAPI *fn_WSACleanup)(void);
    typedef int       (WINAPI *fn_WSAGetLastError)(void);
    typedef SW_SOCKET (WINAPI *fn_socket)(int, int, int);
    typedef int       (WINAPI *fn_closesocket)(SW_SOCKET);
    typedef int       (WINAPI *fn_bind)(SW_SOCKET, const void *, int);
    typedef int       (WINAPI *fn_getsockname)(SW_SOCKET, void *, int *);
    typedef int       (WINAPI *fn_listen)(SW_SOCKET, int);
    typedef SW_SOCKET (WINAPI *fn_accept)(SW_SOCKET, void *, int *);
    typedef int       (WINAPI *fn_connect)(SW_SOCKET, const void *, int);
    typedef int       (WINAPI *fn_ioctlsocket)(SW_SOCKET, long, ULONG *);
    typedef int       (WINAPI *fn_getsockopt)(SW_SOCKET, int, int, char *, int *);
    typedef int       (WINAPI *fn_select)(int, SW_FD_SET *, SW_FD_SET *, SW_FD_SET *, const SW_TIMEVAL *);
    typedef int       (WINAPI *fn_WSAPoll)(SW_WSAPOLLFD *, ULONG, INT);
    typedef int       (WINAPI *fn_send)(SW_SOCKET, const char *, int, int);
    typedef int       (WINAPI *fn_WSARecv)(SW_SOCKET, SW_WSABUF *, DWORD, DWORD *, DWORD *, OVERLAPPED *, void *);
    typedef BOOL      (WINAPI *fn_WSAGetOverlappedResult)(SW_SOCKET, OVERLAPPED *, DWORD *, BOOL, DWORD *);
    typedef HANDLE    (WINAPI *fn_WSACreateEvent)(void);
    typedef BOOL      (WINAPI *fn_WSACloseEvent)(HANDLE);
    typedef int       (WINAPI *fn_WSAEventSelect)(SW_SOCKET, HANDLE, long);
    typedef int       (WINAPI *fn_WSAEnumNetworkEvents)(SW_SOCKET, HANDLE, SW_WSANETWORKEVENTS *);

    fn_WSAStartup pStartup = (fn_WSAStartup)gpa(L"ws2_32.dll", "WSAStartup");
    fn_WSACleanup pCleanup = (fn_WSACleanup)gpa(L"ws2_32.dll", "WSACleanup");
    fn_WSAGetLastError pWGLE = (fn_WSAGetLastError)gpa(L"ws2_32.dll", "WSAGetLastError");
    fn_socket pSocket = (fn_socket)gpa(L"ws2_32.dll", "socket");
    fn_closesocket pClose = (fn_closesocket)gpa(L"ws2_32.dll", "closesocket");
    fn_bind pBind = (fn_bind)gpa(L"ws2_32.dll", "bind");
    fn_getsockname pGSN = (fn_getsockname)gpa(L"ws2_32.dll", "getsockname");
    fn_listen pListen = (fn_listen)gpa(L"ws2_32.dll", "listen");
    fn_accept pAccept = (fn_accept)gpa(L"ws2_32.dll", "accept");
    fn_connect pConnect = (fn_connect)gpa(L"ws2_32.dll", "connect");
    fn_ioctlsocket pIoctl = (fn_ioctlsocket)gpa(L"ws2_32.dll", "ioctlsocket");
    fn_getsockopt pGSO = (fn_getsockopt)gpa(L"ws2_32.dll", "getsockopt");
    fn_select pSelect = (fn_select)gpa(L"ws2_32.dll", "select");
    fn_WSAPoll pWSAPoll = (fn_WSAPoll)gpa(L"ws2_32.dll", "WSAPoll");
    fn_send pSend = (fn_send)gpa(L"ws2_32.dll", "send");
    fn_WSARecv pWSARecv = (fn_WSARecv)gpa(L"ws2_32.dll", "WSARecv");
    fn_WSAGetOverlappedResult pWGOR = (fn_WSAGetOverlappedResult)gpa(L"ws2_32.dll", "WSAGetOverlappedResult");
    fn_WSACreateEvent pWCE = (fn_WSACreateEvent)gpa(L"ws2_32.dll", "WSACreateEvent");
    fn_WSACloseEvent pWCLE = (fn_WSACloseEvent)gpa(L"ws2_32.dll", "WSACloseEvent");
    fn_WSAEventSelect pWES = (fn_WSAEventSelect)gpa(L"ws2_32.dll", "WSAEventSelect");
    fn_WSAEnumNetworkEvents pWENE = (fn_WSAEnumNetworkEvents)gpa(L"ws2_32.dll", "WSAEnumNetworkEvents");

    if (!pStartup || !pCleanup || !pSocket || !pClose || !pBind || !pGSN || !pConnect || !pIoctl) return;
    SW_WSADATA wd;
    if (pStartup(0x0202, &wd) != 0) return;

    /* 1) Non-blocking connect() to unused loopback port: select(wr/ex), WSAPoll, SO_ERROR */
    SW_SOCKET probe = pSocket(SW_AF_INET, SW_SOCK_STREAM, SW_IPPROTO_TCP);
    SW_SOCKADDR_IN dead_addr;
    memset(&dead_addr, 0, sizeof(dead_addr));
    dead_addr.sin_family = SW_AF_INET;
    dead_addr.sin_addr = 0x0100007Fu; /* 127.0.0.1 in network byte order (LE) */
    int alen = sizeof(dead_addr);
    if (probe != SW_INVALID_SOCKET && pBind(probe, &dead_addr, alen) == 0 && pGSN(probe, &dead_addr, &alen) == 0) {
        pClose(probe);
        SW_SOCKET c = pSocket(SW_AF_INET, SW_SOCK_STREAM, SW_IPPROTO_TCP);
        if (c != SW_INVALID_SOCKET) {
            ULONG nb = 1;
            pIoctl(c, SW_FIONBIO, &nb);
            int cr = pConnect(c, &dead_addr, sizeof(dead_addr));
            int ce = pWGLE ? pWGLE() : 0;
            char ex[64];
            snprintf(ex, sizeof(ex), "wgle=%d", ce);
            emit_int("net.nb_connect.start", cr, GLE_SENTINEL, ex);

            if (pSelect) {
                SW_FD_SET rf, wf, ef;
                rf.fd_count = wf.fd_count = ef.fd_count = 1;
                rf.fd_array[0] = wf.fd_array[0] = ef.fd_array[0] = c;
                SW_TIMEVAL tv = { 3, 0 };
                int sr = pSelect(0, &rf, &wf, &ef, &tv);
                snprintf(ex, sizeof(ex), "r=%u,w=%u,e=%u", rf.fd_count, wf.fd_count, ef.fd_count);
                emit_int("net.nb_connect.refused_select", sr, GLE_SENTINEL, ex);
            }
            if (pWSAPoll) {
                SW_WSAPOLLFD pfd = { c, SW_POLLOUT, 0 };
                int pr = pWSAPoll(&pfd, 1, 100);
                snprintf(ex, sizeof(ex), "rev=0x%04x", (unsigned)(USHORT)pfd.revents);
                emit_int("net.nb_connect.refused_wsapoll", pr, GLE_SENTINEL, ex);
            }
            if (pGSO) {
                int soe = -1, sl = sizeof(soe);
                int gr = pGSO(c, SW_SOL_SOCKET, SW_SO_ERROR, (char *)&soe, &sl);
                snprintf(ex, sizeof(ex), "so_err=%d", soe);
                emit_int("net.nb_connect.refused_soerr", gr, GLE_SENTINEL, ex);
            }
            pClose(c);
        }
    } else if (probe != SW_INVALID_SOCKET) {
        pClose(probe);
    }

    /* 2) Connected loopback pair: overlapped WSARecv with MSG_WAITALL + WSAEventSelect FD_READ/FD_CLOSE */
    if (pListen && pAccept && pSend && pWSARecv && pWGOR) {
        SW_SOCKET srv = pSocket(SW_AF_INET, SW_SOCK_STREAM, SW_IPPROTO_TCP);
        SW_SOCKADDR_IN sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = SW_AF_INET;
        sa.sin_addr = 0x0100007Fu;
        int sl = sizeof(sa);
        if (srv != SW_INVALID_SOCKET && pBind(srv, &sa, sl) == 0 && pGSN(srv, &sa, &sl) == 0 && pListen(srv, 1) == 0) {
            SW_SOCKET cli = pSocket(SW_AF_INET, SW_SOCK_STREAM, SW_IPPROTO_TCP);
            if (cli != SW_INVALID_SOCKET && pConnect(cli, &sa, sl) == 0) {
                SW_SOCKET peer = pAccept(srv, NULL, NULL);
                if (peer != SW_INVALID_SOCKET) {
                    /* Overlapped WSARecv MSG_WAITALL: post 8B recv, send 4B then 4B */
                    char rbuf[8];
                    SW_WSABUF wb = { 8, rbuf };
                    OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
                    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                    DWORD recvd = 0, flags = SW_MSG_WAITALL;
                    int rr = pWSARecv(cli, &wb, 1, &recvd, &flags, &ov, NULL);
                    int rerr = (rr == 0) ? 0 : (pWGLE ? pWGLE() : -1);
                    pSend(peer, "ABCD", 4, 0);
                    DWORD w_mid = WaitForSingleObject(ov.hEvent, 40);
                    pSend(peer, "EFGH", 4, 0);
                    DWORD w_end = WaitForSingleObject(ov.hEvent, 2000);
                    DWORD xfer = 0, oflags = 0;
                    BOOL gor = pWGOR(cli, &ov, &xfer, FALSE, &oflags);
                    char ex[64];
                    snprintf(ex, sizeof(ex), "rerr=%d,mid=%lu,end=%lu,xfer=%lu,eq=%d",
                             rerr, (unsigned long)w_mid, (unsigned long)w_end,
                             (unsigned long)xfer, (xfer == 8 && memcmp(rbuf, "ABCDEFGH", 8) == 0) ? 1 : 0);
                    emit_int("net.ov_recv.msg_waitall", gor ? 1 : 0, GLE_SENTINEL, ex);
                    CloseHandle(ov.hEvent);

                    /* WSAEventSelect FD_READ | FD_CLOSE */
                    if (pWCE && pWCLE && pWES && pWENE) {
                        HANDLE wev = pWCE();
                        if (wev) {
                            int es = pWES(cli, wev, SW_FD_READ | SW_FD_CLOSE);
                            pSend(peer, "Z", 1, 0);
                            DWORD wr = WaitForSingleObject(wev, 1000);
                            SW_WSANETWORKEVENTS ne; memset(&ne, 0, sizeof(ne));
                            int en = pWENE(cli, wev, &ne);
                            snprintf(ex, sizeof(ex), "es=%d,w=%lu,en=%d,rd=%d",
                                     es, (unsigned long)wr, en, (ne.lNetworkEvents & SW_FD_READ) ? 1 : 0);
                            emit_int("net.eventselect.fd_read", (ne.lNetworkEvents & SW_FD_READ) ? 1 : 0, GLE_SENTINEL, ex);
                            pWCLE(wev);
                        }
                    }
                    pClose(peer);
                }
                pClose(cli);
            } else if (cli != SW_INVALID_SOCKET) {
                pClose(cli);
            }
            pClose(srv);
        } else if (srv != SW_INVALID_SOCKET) {
            pClose(srv);
        }
    }

    pCleanup();
}

static void probe_sec5_gdi_crypto(void)
{
    /* GDI GetObjectW/A exact byte counts + GetTextMetricsW/A */
    typedef int     (WINAPI *fn_GetObjectW)(HANDLE, int, LPVOID);
    typedef int     (WINAPI *fn_GetObjectA)(HANDLE, int, LPVOID);
    typedef HGDIOBJ (WINAPI *fn_GetStockObject)(int);
    typedef HDC     (WINAPI *fn_CreateCompatibleDC)(HDC);
    typedef BOOL    (WINAPI *fn_DeleteDC)(HDC);
    typedef BOOL    (WINAPI *fn_GetTextMetricsW)(HDC, LPTEXTMETRICW);
    typedef BOOL    (WINAPI *fn_GetTextMetricsA)(HDC, LPTEXTMETRICA);

    fn_GetObjectW pGOW = (fn_GetObjectW)gpa(L"gdi32.dll", "GetObjectW");
    fn_GetObjectA pGOA = (fn_GetObjectA)gpa(L"gdi32.dll", "GetObjectA");
    fn_GetStockObject pGSO = (fn_GetStockObject)gpa(L"gdi32.dll", "GetStockObject");
    fn_CreateCompatibleDC pCDC = (fn_CreateCompatibleDC)gpa(L"gdi32.dll", "CreateCompatibleDC");
    fn_DeleteDC pDDC = (fn_DeleteDC)gpa(L"gdi32.dll", "DeleteDC");
    fn_GetTextMetricsW pGTMW = (fn_GetTextMetricsW)gpa(L"gdi32.dll", "GetTextMetricsW");
    fn_GetTextMetricsA pGTMA = (fn_GetTextMetricsA)gpa(L"gdi32.dll", "GetTextMetricsA");

    if (pGOW && pGOA && pGSO) {
        HGDIOBJ fnt = pGSO(DEFAULT_GUI_FONT);
        HGDIOBJ br  = pGSO(WHITE_BRUSH);
        HGDIOBJ pen = pGSO(BLACK_PEN);
        BYTE b[128];
        emit_int("gdi.getobjw.font_null",  pGOW(fnt, 0, NULL), GLE_SENTINEL, "-");
        emit_int("gdi.getobja.font_null",  pGOA(fnt, 0, NULL), GLE_SENTINEL, "-");
        emit_int("gdi.getobjw.font_small", pGOW(fnt, 4, b),    GLE_SENTINEL, "-");
        emit_int("gdi.getobjw.font_big",   pGOW(fnt, 128, b),  GLE_SENTINEL, "-");
        emit_int("gdi.getobja.font_big",   pGOA(fnt, 128, b),  GLE_SENTINEL, "-");
        emit_int("gdi.getobjw.brush_null", pGOW(br,  0, NULL), GLE_SENTINEL, "-");
        emit_int("gdi.getobjw.pen_null",   pGOW(pen, 0, NULL), GLE_SENTINEL, "-");
    }
    if (pCDC && pDDC && pGTMW && pGTMA) {
        HDC dc = pCDC(NULL);
        if (dc) {
            TEXTMETRICW tmw; memset(&tmw, 0, sizeof(tmw));
            TEXTMETRICA tma; memset(&tma, 0, sizeof(tma));
            SetLastError(GLE_SENTINEL);
            BOOL okw = pGTMW(dc, &tmw);
            emit_int("gdi.gtm_w.ok", okw ? 1 : 0, GetLastError(), tmw.tmHeight > 0 ? "H>0" : "H<=0");
            SetLastError(GLE_SENTINEL);
            BOOL oka = pGTMA(dc, &tma);
            emit_int("gdi.gtm_a.ok", oka ? 1 : 0, GetLastError(), tma.tmHeight > 0 ? "H>0" : "H<=0");
            pDDC(dc);
        }
    }

    /* Crypto: BCrypt SHA-256 vector ("abc") + NCryptOpenStorageProvider */
    typedef SW_NTSTATUS (WINAPI *fn_BCryptOpenAlgorithmProvider)(PVOID *, LPCWSTR, LPCWSTR, ULONG);
    typedef SW_NTSTATUS (WINAPI *fn_BCryptCloseAlgorithmProvider)(PVOID, ULONG);
    typedef SW_NTSTATUS (WINAPI *fn_BCryptCreateHash)(PVOID, PVOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
    typedef SW_NTSTATUS (WINAPI *fn_BCryptHashData)(PVOID, PUCHAR, ULONG, ULONG);
    typedef SW_NTSTATUS (WINAPI *fn_BCryptFinishHash)(PVOID, PUCHAR, ULONG, ULONG);
    typedef SW_NTSTATUS (WINAPI *fn_BCryptDestroyHash)(PVOID);
    typedef LONG        (WINAPI *fn_NCryptOpenStorageProvider)(PVOID *, LPCWSTR, DWORD);
    typedef LONG        (WINAPI *fn_NCryptFreeObject)(PVOID);

    fn_BCryptOpenAlgorithmProvider pBOpen = (fn_BCryptOpenAlgorithmProvider)gpa(L"bcrypt.dll", "BCryptOpenAlgorithmProvider");
    fn_BCryptCloseAlgorithmProvider pBClose = (fn_BCryptCloseAlgorithmProvider)gpa(L"bcrypt.dll", "BCryptCloseAlgorithmProvider");
    fn_BCryptCreateHash pBCH = (fn_BCryptCreateHash)gpa(L"bcrypt.dll", "BCryptCreateHash");
    fn_BCryptHashData pBHD = (fn_BCryptHashData)gpa(L"bcrypt.dll", "BCryptHashData");
    fn_BCryptFinishHash pBFH = (fn_BCryptFinishHash)gpa(L"bcrypt.dll", "BCryptFinishHash");
    fn_BCryptDestroyHash pBDH = (fn_BCryptDestroyHash)gpa(L"bcrypt.dll", "BCryptDestroyHash");

    if (pBOpen && pBClose && pBCH && pBHD && pBFH && pBDH) {
        PVOID alg = NULL, hash = NULL;
        SW_NTSTATUS st = pBOpen(&alg, L"SHA256", NULL, 0);
        if (st == 0 && alg) {
            st = pBCH(alg, &hash, NULL, 0, NULL, 0, 0);
            if (st == 0 && hash) {
                UCHAR msg[3] = { 'a', 'b', 'c' };
                UCHAR dig[32]; memset(dig, 0, sizeof(dig));
                pBHD(hash, msg, 3, 0);
                st = pBFH(hash, dig, 32, 0);
                static const UCHAR exp[32] = {
                    0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
                    0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
                };
                emit_u32("crypto.bcrypt.sha256_abc", (DWORD)st, GLE_SENTINEL,
                         memcmp(dig, exp, 32) == 0 ? "MATCH" : "MISMATCH");
                pBDH(hash);
            }
            pBClose(alg, 0);
        }
    }

    fn_NCryptOpenStorageProvider pNOpen = (fn_NCryptOpenStorageProvider)gpa(L"ncrypt.dll", "NCryptOpenStorageProvider");
    fn_NCryptFreeObject pNFree = (fn_NCryptFreeObject)gpa(L"ncrypt.dll", "NCryptFreeObject");
    if (pNOpen && pNFree) {
        PVOID prov = NULL;
        LONG st1 = pNOpen(&prov, L"Microsoft Software Key Storage Provider", 0);
        emit_u32("crypto.ncrypt.soft_ksp", (DWORD)st1, GLE_SENTINEL, prov ? "NONNULL" : "NULL");
        if (st1 == 0 && prov) { pNFree(prov); prov = NULL; }

        LONG st2 = pNOpen(&prov, L"Microsoft Platform Crypto Provider", 0);
        emit_u32("crypto.ncrypt.plat_ksp", (DWORD)st2, GLE_SENTINEL, prov ? "NONNULL" : "NULL");
        if (st2 == 0 && prov) { pNFree(prov); prov = NULL; }

        LONG st3 = pNOpen(&prov, L"TitaniaBogusProvider999", 0);
        emit_u32("crypto.ncrypt.bogus_ksp", (DWORD)st3, GLE_SENTINEL, prov ? "NONNULL" : "NULL");
        if (st3 == 0 && prov) { pNFree(prov); prov = NULL; }
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    install_noop_iph();
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, probe_veh);
#endif

    init_tmpdir();
    printf("key\tret\tgle\textra\n");

    probe_sec1_strings();
    probe_sec2_devices_ioctls();
    probe_sec3_sysinfo();
    probe_sec4_proc_thread();
    probe_sec5_vm();
    probe_sec5_file();
    probe_sec5_sync();
    probe_sec5_winsock();
    probe_sec5_gdi_crypto();

    rmtree_w(g_tmpdir_w);
    fflush(stdout);
    return 0;
}
