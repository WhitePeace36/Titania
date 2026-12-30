/*
 * Hunt 55 P0 Wave 1 regression test:
 *   - H55-ABI-01: Core MSVCRT & UCRT stdio structs (fstreams/ufstreams) and stream buffers
 *     (alloc_buffer / setvbuf / _IONBF &charbuf) stay < 2 GiB on non-LAA i386; internal CRT
 *     text/UTF-8/UTF-16/console I/O (WriteTextBufGuard, read_utf8, utf8_read_pos, write_all,
 *     out_bytes partial-write loops, WriteConsoleW GuestScratch staging, binary .rodata puts/perror)
 *     succeeds without ERROR_NOACCESS / ERROR_INVALID_USER_BUFFER.
 *   - H55-AV-05: Post-writeback *out re-reads in fopen_s/_wfopen_s/_o_fopen_s/_o__wfopen_s/
 *     freopen_s/_wfreopen_s/tmpfile_s/fgetpos publish via host local + tt_poke and roll back
 *     (close) opened streams on read-only/unmapped *out faults without leaking handles.
 *   - H55-ABI-02: DispTable (com_qi_guest + OOM-checked StackGuid in Invoke) and ieframe_webbrowser
 *     pass < 2 GiB guest-addressable REFIID and out-pointers into guest COM QueryInterface/Invoke.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oaidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fail++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

static int is_low_user_ptr(const void *p)
{
#ifdef _WIN64
    return p != NULL && (uintptr_t)p < (uintptr_t)0x00007FFFFFFF0000ULL;
#else
    return p != NULL && (uintptr_t)p < (uintptr_t)0x80000000u;
#endif
}

/* ---- VEH helper for AV checks ---- */
static void *g_jb[5];
static volatile int g_armed;
static volatile int g_got_av;
static volatile int g_guard_hits;
static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION && g_armed == 2) {
        g_guard_hits++;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (g_armed != 1 || ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    g_got_av = 1;
#ifdef _WIN64
    ep->ContextRecord->Rip = (DWORD64)g_jb[1];
    ep->ContextRecord->Rsp = (DWORD64)g_jb[2];
    ep->ContextRecord->Rbp = (DWORD64)g_jb[0];
#else
    ep->ContextRecord->Eip = (DWORD)g_jb[1];
    ep->ContextRecord->Esp = (DWORD)g_jb[2];
    ep->ContextRecord->Ebp = (DWORD)g_jb[0];
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

typedef void *(__cdecl *fopen_t)(const char *, const char *);
typedef int (__cdecl *fopen_s_t)(void **, const char *, const char *);
typedef int (__cdecl *wfopen_s_t)(void **, const WCHAR *, const WCHAR *);
typedef int (__cdecl *freopen_s_t)(void **, const char *, const char *, void *);
typedef int (__cdecl *wfreopen_s_t)(void **, const WCHAR *, const WCHAR *, void *);
typedef int (__cdecl *tmpfile_s_t)(void **);
typedef int (__cdecl *fclose_t)(void *);
typedef int (__cdecl *fflush_t)(void *);
typedef size_t (__cdecl *fwrite_t)(const void *, size_t, size_t, void *);
typedef size_t (__cdecl *fread_t)(void *, size_t, size_t, void *);
typedef int (__cdecl *fseek_t)(void *, long, int);
typedef long (__cdecl *ftell_t)(void *);
typedef int (__cdecl *fgetpos_t)(void *, int64_t *);
typedef int (__cdecl *setvbuf_t)(void *, char *, int, size_t);
typedef int (__cdecl *get_buf_ptrs_t)(void *, char ***, char ***, int **);
typedef int (__cdecl *fileno_t)(void *);
typedef int (__cdecl *setmode_t)(int, int);
typedef int (__cdecl *write_t)(int, const void *, unsigned);
typedef int (__cdecl *read_t)(int, void *, unsigned);
typedef int (__cdecl *close_t)(int);
typedef int (__cdecl *pipe_t)(int *, unsigned, int);
typedef int (__cdecl *open_osfhandle_t)(intptr_t, int);
typedef void *(__cdecl *fdopen_t)(int, const char *);
typedef unsigned short (__cdecl *fputwc_t)(unsigned short, void *);
typedef int (__cdecl *fputws_t)(const WCHAR *, void *);
typedef WCHAR *(__cdecl *fgetws_t)(WCHAR *, int, void *);
typedef void *(__cdecl *acrt_iob_t)(unsigned);
typedef void (__cdecl *perror_t)(const char *);
typedef int (__cdecl *puts_t)(const char *);

static void test_crt_dll(const char *dll_name, int is_ucrt)
{
    HMODULE h = LoadLibraryA(dll_name);
    CHECK(h != NULL, "LoadLibrary(%s)", dll_name);
    if (!h) return;

    fopen_t p_fopen = (fopen_t)(void *)GetProcAddress(h, "fopen");
    fopen_s_t p_fopen_s = (fopen_s_t)(void *)GetProcAddress(h, "fopen_s");
    wfopen_s_t p_wfopen_s = (wfopen_s_t)(void *)GetProcAddress(h, "_wfopen_s");
    freopen_s_t p_freopen_s = (freopen_s_t)(void *)GetProcAddress(h, "freopen_s");
    wfreopen_s_t p_wfreopen_s = (wfreopen_s_t)(void *)GetProcAddress(h, "_wfreopen_s");
    tmpfile_s_t p_tmpfile_s = (tmpfile_s_t)(void *)GetProcAddress(h, "tmpfile_s");
    fclose_t p_fclose = (fclose_t)(void *)GetProcAddress(h, "fclose");
    fflush_t p_fflush = (fflush_t)(void *)GetProcAddress(h, "fflush");
    fwrite_t p_fwrite = (fwrite_t)(void *)GetProcAddress(h, "fwrite");
    fread_t p_fread = (fread_t)(void *)GetProcAddress(h, "fread");
    fseek_t p_fseek = (fseek_t)(void *)GetProcAddress(h, "fseek");
    ftell_t p_ftell = (ftell_t)(void *)GetProcAddress(h, "ftell");
    fgetpos_t p_fgetpos = (fgetpos_t)(void *)GetProcAddress(h, "fgetpos");
    setvbuf_t p_setvbuf = (setvbuf_t)(void *)GetProcAddress(h, "setvbuf");
    get_buf_ptrs_t p_bufptrs = (get_buf_ptrs_t)(void *)GetProcAddress(h, "_get_stream_buffer_pointers");
    fileno_t p_fileno = (fileno_t)(void *)GetProcAddress(h, "_fileno");
    setmode_t p_setmode = (setmode_t)(void *)GetProcAddress(h, "_setmode");
    write_t p_write = (write_t)(void *)GetProcAddress(h, "_write");
    read_t p_read = (read_t)(void *)GetProcAddress(h, "_read");
    close_t p_close = (close_t)(void *)GetProcAddress(h, "_close");
    pipe_t p_pipe = (pipe_t)(void *)GetProcAddress(h, "_pipe");
    open_osfhandle_t p_open_osf = (open_osfhandle_t)(void *)GetProcAddress(h, "_open_osfhandle");
    fdopen_t p_fdopen = (fdopen_t)(void *)GetProcAddress(h, "_fdopen");
    fputwc_t p_fputwc = (fputwc_t)(void *)GetProcAddress(h, "fputwc");
    fputws_t p_fputws = (fputws_t)(void *)GetProcAddress(h, "fputws");
    fgetws_t p_fgetws = (fgetws_t)(void *)GetProcAddress(h, "fgetws");
    acrt_iob_t p_iob = (acrt_iob_t)(void *)GetProcAddress(h, "__acrt_iob_func");

    CHECK(p_fopen && p_fopen_s && p_wfopen_s && p_freopen_s && p_wfreopen_s && p_tmpfile_s &&
          p_fclose && p_fwrite && p_fread && p_fseek && p_ftell && p_fgetpos && p_setvbuf &&
          p_bufptrs && p_fileno && p_setmode && p_write && p_read && p_close && p_pipe &&
          p_open_osf && p_fdopen && p_fputwc && p_fputws && p_fgetws && p_iob,
          "%s exports resolved", dll_name);

    /* 1. Standard streams < 2 GiB */
    for (unsigned k = 0; k < 3; k++) {
        void *sf = p_iob(k);
        CHECK(is_low_user_ptr(sf), "%s std stream %u low ptr=%p", dll_name, k, sf);
    }

    char dir[MAX_PATH], path[MAX_PATH];
    WCHAR wpath[MAX_PATH];
    GetTempPathA(MAX_PATH, dir);
    snprintf(path, sizeof path, "%sh55_abi_%s_%lu.tmp", dir, dll_name, GetCurrentProcessId());
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, MAX_PATH);

    /* 2. Open > 22 streams to force fstreams (past _iob[0..19]) and ufstreams allocation, verify all < 2 GiB */
    void *many[24];
    memset(many, 0, sizeof many);
    for (int i = 0; i < 24; i++) {
        char p2[MAX_PATH];
        snprintf(p2, sizeof p2, "%sh55_many_%s_%lu_%d.tmp", dir, dll_name, GetCurrentProcessId(), i);
        many[i] = p_fopen(p2, "wb+");
        CHECK(is_low_user_ptr(many[i]), "%s stream[%d] low ptr=%p", dll_name, i, many[i]);
    }
    /* Exercise default alloc_buffer(), custom setvbuf(), and _IONBF on slot 23 (in fstreams / ufstreams) */
    {
        void *f = many[23];
        char payload[6000];
        for (size_t k = 0; k < sizeof payload; k++) payload[k] = (char)('A' + (k % 26));
        CHECK(p_fwrite(payload, 1, sizeof payload, f) == sizeof payload, "%s buffered fwrite", dll_name);
        char **pbase = NULL, **pptr = NULL;
        int *pcnt = NULL;
        CHECK(p_bufptrs(f, &pbase, &pptr, &pcnt) == 0 && pbase && is_low_user_ptr(*pbase),
              "%s alloc_buffer _base low ptr=%p", dll_name, pbase ? (void *)*pbase : NULL);
        CHECK(p_fflush(f) == 0 && p_fseek(f, 0, SEEK_SET) == 0, "%s rewind", dll_name);
        char rbuf[6000];
        memset(rbuf, 0, sizeof rbuf);
        CHECK(p_fread(rbuf, 1, sizeof rbuf, f) == sizeof rbuf && memcmp(rbuf, payload, sizeof payload) == 0,
              "%s buffered fread match", dll_name);

        /* Custom malloc-backed setvbuf (size=8192) -> must be < 2 GiB & freed cleanly on next setvbuf/fclose */
        CHECK(p_setvbuf(f, NULL, _IOFBF, 8192) == 0, "%s setvbuf(_IOFBF, 8192)", dll_name);
        pbase = NULL;
        CHECK(p_bufptrs(f, &pbase, &pptr, &pcnt) == 0 && pbase && is_low_user_ptr(*pbase),
              "%s setvbuf _base low ptr=%p", dll_name, pbase ? (void *)*pbase : NULL);
        CHECK(p_fseek(f, 0, SEEK_SET) == 0, "%s seek after setvbuf", dll_name);
        CHECK(p_fwrite(payload, 1, 5000, f) == 5000 && p_fflush(f) == 0, "%s fwrite with custom setvbuf", dll_name);

        /* _IONBF -> _base points to &f->_charbuf which must be < 2 GiB */
        CHECK(p_setvbuf(f, NULL, _IONBF, 0) == 0, "%s setvbuf(_IONBF)", dll_name);
        pbase = NULL;
        CHECK(p_bufptrs(f, &pbase, &pptr, &pcnt) == 0 && pbase && is_low_user_ptr(*pbase),
              "%s _IONBF _base low ptr=%p", dll_name, pbase ? (void *)*pbase : NULL);
        CHECK(p_fseek(f, 0, SEEK_SET) == 0, "%s seek _IONBF", dll_name);
        char small[32];
        CHECK(p_fread(small, 1, sizeof small, f) == sizeof small && memcmp(small, payload, sizeof small) == 0,
              "%s _IONBF fread", dll_name);
    }
    for (int i = 0; i < 24; i++) {
        if (many[i]) CHECK(p_fclose(many[i]) == 0, "%s fclose[%d]", dll_name, i);
        char p2[MAX_PATH];
        snprintf(p2, sizeof p2, "%sh55_many_%s_%lu_%d.tmp", dir, dll_name, GetCurrentProcessId(), i);
        DeleteFileA(p2);
    }

    /* 3. Large text-mode write (> 2048 B -> WriteTextBufGuard heap buf) & UTF-8 ccs (> 2048 B -> read_utf8 & utf8_read_pos heap bufs) */
    {
        void *f = p_fopen(path, "w+,ccs=UTF-8");
        CHECK(f != NULL, "%s fopen UTF-8", dll_name);
        if (f) {
            WCHAR wline[3000];
            for (int i = 0; i < 2998; i++) wline[i] = (i % 50 == 49) ? L'\n' : (WCHAR)(L'a' + (i % 26));
            /* Include a non-BMP surrogate pair U+1F600 (0xD83D 0xDE00) */
            wline[200] = 0xD83D;
            wline[201] = 0xDE00;
            wline[2998] = L'\n';
            wline[2999] = 0;
            CHECK(p_fputws(wline, f) == 0 && p_fflush(f) == 0, "%s UTF-8 large fputws", dll_name);
            /* Seeking to 0 includes the 3-byte UTF-8 BOM (U+FEFF); seek to 3 to read text after BOM. */
            CHECK(p_fseek(f, 3, SEEK_SET) == 0, "%s UTF-8 seek 3", dll_name);
            WCHAR rline[64];
            CHECK(p_fgetws(rline, 64, f) != NULL && rline[0] == L'a' && rline[49] == L'\n', "%s UTF-8 fgetws", dll_name);
            /* ftell after consuming part of large UTF-8 read exercises utf8_read_pos (> 2048 bytes) */
            long pos = p_ftell(f);
            CHECK(pos > 50, "%s UTF-8 ftell=%ld", dll_name, pos);
            int64_t gpos = -1;
            CHECK(p_fgetpos(f, &gpos) == 0 && gpos == pos, "%s fgetpos=%lld", dll_name, (long long)gpos);
            CHECK(p_fclose(f) == 0, "%s UTF-8 fclose", dll_name);
        }
        /* Also test direct _read in _O_U8TEXT > 1024 bytes (hits read_utf8 malloc path) */
        f = p_fopen(path, "r,ccs=UTF-8");
        CHECK(f != NULL, "%s reopen UTF-8", dll_name);
        if (f) {
            WCHAR wbuf[2048];
            int rd = p_read(p_fileno(f), wbuf, sizeof wbuf);
            CHECK(rd > 1000 && wbuf[200] == 0xD83D && wbuf[201] == 0xDE00, "%s _O_U8TEXT _read=%d", dll_name, rd);
            p_fclose(f);
        }
        DeleteFileA(path);
    }

    /* 4. Pipe text-mode write > 4 KiB (exercises out_bytes / write_all partial-write loop + WriteTextBufGuard) */
    {
        int fds[2] = { -1, -1 };
        CHECK(p_pipe(fds, 8192, 0x4000 /* _O_TEXT */) == 0, "%s _pipe", dll_name);
        if (fds[0] >= 0 && fds[1] >= 0) {
            char msg[3000];
            for (int i = 0; i < 3000; i++) msg[i] = (i % 40 == 39) ? '\n' : 'X';
            int w = p_write(fds[1], msg, sizeof msg);
            CHECK(w == (int)sizeof msg, "%s pipe text _write=%d", dll_name, w);
            p_close(fds[1]);
            char got[3200];
            int total = 0, r;
            while ((r = p_read(fds[0], got + total, (unsigned)(sizeof got - (size_t)total))) > 0) total += r;
            CHECK(total == (int)sizeof msg && memcmp(got, msg, sizeof msg) == 0, "%s pipe text _read total=%d", dll_name, total);
            p_close(fds[0]);
        }
    }

    /* 5. Wide console output via CreateConsoleScreenBuffer -> exercises write_console_w_staged (GuestScratch + chunk loop) */
    {
        HANDLE hcon = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                                NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
        if (hcon != INVALID_HANDLE_VALUE) {
            int cfd = p_open_osf((intptr_t)hcon, 0x4000 /* _O_TEXT */);
            CHECK(cfd >= 0, "%s _open_osfhandle(console)=%d", dll_name, cfd);
            if (cfd >= 0) {
                CHECK(p_setmode(cfd, 0x20000 /* _O_U16TEXT */) != -1, "%s _setmode(_O_U16TEXT)", dll_name);
                WCHAR wcon[2600];
                for (int i = 0; i < 2600; i++) wcon[i] = (i % 64 == 63) ? L'\n' : L'Z';
                wcon[2047] = 0xD83D;
                wcon[2048] = 0xDE00;
                int w = p_write(cfd, wcon, sizeof wcon);
                CHECK(w == (int)sizeof wcon, "%s console _O_U16TEXT _write=%d", dll_name, w);
                void *cf = p_fdopen(cfd, "w");
                CHECK(cf != NULL, "%s _fdopen(console)", dll_name);
                if (cf) {
                    p_setmode(cfd, 0x4000 /* _O_TEXT */);
                    CHECK(p_fputwc(L'Q', cf) == L'Q', "%s console fputwc", dll_name);
                    p_fclose(cf); /* closes cfd and hcon */
                } else {
                    p_close(cfd);
                }
            } else {
                CloseHandle(hcon);
            }
        }
    }

    /* 6. H55-AV-05: fopen_s / _wfopen_s / freopen_s / _wfreopen_s / tmpfile_s / fgetpos rollback on RO *out */
    {
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL, "%s VirtualAlloc RO", dll_name);
        if (ro) {
            /* fopen_s on RO *out -> must raise AV AND roll back (close) the opened exclusive handle */
            g_got_av = 0;
            g_armed = 1;
            if (!__builtin_setjmp(g_jb)) {
                p_fopen_s((void **)ro, path, "w");
            }
            g_armed = 0;
            CHECK(g_got_av == 1, "%s fopen_s(RO) raised AV", dll_name);
            /* Verify handle was closed by opening exclusively with CreateFileA (share=0) */
            HANDLE hex = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hex != INVALID_HANDLE_VALUE, "%s fopen_s(RO) rolled back handle (no leak), err=%lu", dll_name, GetLastError());
            if (hex != INVALID_HANDLE_VALUE) CloseHandle(hex);

            /* _wfopen_s on RO *out */
            g_got_av = 0;
            g_armed = 1;
            if (!__builtin_setjmp(g_jb)) {
                p_wfopen_s((void **)ro, wpath, L"w");
            }
            g_armed = 0;
            CHECK(g_got_av == 1, "%s _wfopen_s(RO) raised AV", dll_name);
            hex = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hex != INVALID_HANDLE_VALUE, "%s _wfopen_s(RO) rolled back handle", dll_name);
            if (hex != INVALID_HANDLE_VALUE) CloseHandle(hex);

            /* freopen_s on RO *out */
            void *f = p_fopen(path, "w");
            CHECK(f != NULL, "%s fopen for freopen_s", dll_name);
            if (f) {
                g_got_av = 0;
                g_armed = 1;
                if (!__builtin_setjmp(g_jb)) {
                    p_freopen_s((void **)ro, path, "r+", f);
                }
                g_armed = 0;
                CHECK(g_got_av == 1, "%s freopen_s(RO) raised AV", dll_name);
                hex = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                CHECK(hex != INVALID_HANDLE_VALUE, "%s freopen_s(RO) rolled back handle", dll_name);
                if (hex != INVALID_HANDLE_VALUE) CloseHandle(hex);
            }

            /* _wfreopen_s on RO *out */
            f = p_fopen(path, "w");
            CHECK(f != NULL, "%s fopen for _wfreopen_s", dll_name);
            if (f) {
                g_got_av = 0;
                g_armed = 1;
                if (!__builtin_setjmp(g_jb)) {
                    p_wfreopen_s((void **)ro, wpath, L"r+", f);
                }
                g_armed = 0;
                CHECK(g_got_av == 1, "%s _wfreopen_s(RO) raised AV", dll_name);
                hex = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                CHECK(hex != INVALID_HANDLE_VALUE, "%s _wfreopen_s(RO) rolled back handle", dll_name);
                if (hex != INVALID_HANDLE_VALUE) CloseHandle(hex);
            }

            /* tmpfile_s on RO *out */
            g_got_av = 0;
            g_armed = 1;
            if (!__builtin_setjmp(g_jb)) {
                p_tmpfile_s((void **)ro);
            }
            g_armed = 0;
            CHECK(g_got_av == 1, "%s tmpfile_s(RO) raised AV", dll_name);

            /* fgetpos on RO *pos */
            f = p_fopen(path, "r");
            if (f) {
                g_got_av = 0;
                g_armed = 1;
                if (!__builtin_setjmp(g_jb)) {
                    p_fgetpos(f, (int64_t *)ro);
                }
                g_armed = 0;
                CHECK(g_got_av == 1, "%s fgetpos(RO) raised AV", dll_name);
                p_fclose(f);
            }

            if (is_ucrt) {
                fopen_s_t po_f = (fopen_s_t)(void *)GetProcAddress(h, "_o_fopen_s");
                wfopen_s_t po_wf = (wfopen_s_t)(void *)GetProcAddress(h, "_o__wfopen_s");
                if (po_f) {
                    g_got_av = 0;
                    g_armed = 1;
                    if (!__builtin_setjmp(g_jb)) po_f((void **)ro, path, "w");
                    g_armed = 0;
                    CHECK(g_got_av == 1, "ucrt _o_fopen_s(RO) raised AV");
                    hex = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                    CHECK(hex != INVALID_HANDLE_VALUE, "ucrt _o_fopen_s(RO) rolled back handle");
                    if (hex != INVALID_HANDLE_VALUE) CloseHandle(hex);
                }
                if (po_wf) {
                    g_got_av = 0;
                    g_armed = 1;
                    if (!__builtin_setjmp(g_jb)) po_wf((void **)ro, wpath, L"w");
                    g_armed = 0;
                    CHECK(g_got_av == 1, "ucrt _o__wfopen_s(RO) raised AV");
                    hex = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                    CHECK(hex != INVALID_HANDLE_VALUE, "ucrt _o__wfopen_s(RO) rolled back handle");
                    if (hex != INVALID_HANDLE_VALUE) CloseHandle(hex);
                }
            }

            VirtualFree(ro, 0, MEM_RELEASE);
        }
        /* Valid fopen_s + tmpfile_s */
        void *out = (void *)(uintptr_t)0x1234;
        CHECK(p_fopen_s(&out, path, "wb+") == 0 && is_low_user_ptr(out), "%s fopen_s valid", dll_name);
        if (out) {
#ifndef _WIN64
            /* Guest >= 2 GiB pointers MUST be rejected by binary _read/_write (never treated as trusted host buffers). */
            int fd = p_fileno(out);
            CHECK(p_write(fd, (const void *)(uintptr_t)0x80000000u, 16) == -1, "%s _write(>=2GiB) rejected", dll_name);
            CHECK(p_read(fd, (void *)(uintptr_t)0x80000000u, 16) == -1, "%s _read(>=2GiB) rejected", dll_name);
#endif
            p_fclose(out);
        }
        /* PAGE_GUARD *out with continuing VEH must succeed and publish fp / pos without closing fp */
        void *gp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
        if (gp) {
            g_guard_hits = 0;
            g_armed = 2;
            int rc = p_fopen_s((void **)gp, path, "w+");
            g_armed = 0;
            void *gfp = *(void **)gp;
            CHECK(rc == 0 && g_guard_hits >= 1 && is_low_user_ptr(gfp),
                  "%s fopen_s(PAGE_GUARD) rc=%d hits=%d fp=%p", dll_name, rc, g_guard_hits, gfp);
            if (gfp) {
                DWORD oldp = 0;
                VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
                g_guard_hits = 0;
                g_armed = 2;
                int grc = p_fgetpos(gfp, (int64_t *)gp);
                g_armed = 0;
                CHECK(grc == 0 && g_guard_hits >= 1 && *(int64_t *)gp == 0,
                      "%s fgetpos(PAGE_GUARD) rc=%d hits=%d pos=%lld", dll_name, grc, g_guard_hits, (long long)*(int64_t *)gp);
                p_fclose(gfp);
            }
            VirtualFree(gp, 0, MEM_RELEASE);
        }
        out = (void *)(uintptr_t)0x1234;
        CHECK(p_tmpfile_s(&out) == 0 && is_low_user_ptr(out), "%s tmpfile_s valid", dll_name);
        if (out) p_fclose(out);
        DeleteFileA(path);
    }
}

/* ---- H55-ABI-02: Guest COM object verifying < 2 GiB REFIID and ppv in DispTable / ieframe ---- */
typedef struct GuestProbeObj {
    const IUnknownVtbl *lpVtbl;
    LONG ref;
    int qi_calls;
    int bad_ptrs;
} GuestProbeObj;

static HRESULT WINAPI probe_qi(IUnknown *self, REFIID riid, void **ppv)
{
    GuestProbeObj *o = (GuestProbeObj *)self;
    o->qi_calls++;
    if (!is_low_user_ptr(riid) || !is_low_user_ptr(ppv))
        o->bad_ptrs++;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        o->ref++;
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI probe_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((GuestProbeObj *)self)->ref); }
static ULONG WINAPI probe_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((GuestProbeObj *)self)->ref); }
static const IUnknownVtbl g_probe_vtbl = { probe_qi, probe_addref, probe_release };

static void test_disp_table_abi(void)
{
    static const CLSID clsid_dom60 = { 0x88D96A05, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
    static const CLSID clsid_ie = { 0x0002DF01, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "CoInitializeEx");

    /* 1. MSXML DOMDocument via IDispatch (DispTable): DispArg::load -> com_qi_guest + disp_invoke default-member Invoke -> StackGuid */
    IDispatch *doc = NULL;
    HRESULT hr = CoCreateInstance(&clsid_dom60, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(DOMDocument60, IDispatch) hr=%#lx", (unsigned long)hr);
    if (doc) {
        /* Call appendChild(guest_probe_unk) -> DispArg::load calls com_qi_guest(punkVal, IID_IXMLDOMNode, &p) */
        LPOLESTR name = L"appendChild";
        DISPID id = -1;
        hr = IDispatch_GetIDsOfNames(doc, &IID_NULL, &name, 1, LOCALE_USER_DEFAULT, &id);
        CHECK(SUCCEEDED(hr) && id != -1, "GetIDsOfNames(appendChild) hr=%#lx id=%ld", (unsigned long)hr, (long)id);
        if (SUCCEEDED(hr)) {
            GuestProbeObj probe = { &g_probe_vtbl, 1, 0, 0 };
            VARIANT arg;
            VariantInit(&arg);
            arg.vt = VT_UNKNOWN;
            arg.punkVal = (IUnknown *)&probe;
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            VARIANT res;
            VariantInit(&res);
            hr = IDispatch_Invoke(doc, id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(hr == DISP_E_TYPEMISMATCH, "appendChild(non-node) hr=%#lx", (unsigned long)hr);
            CHECK(probe.qi_calls >= 1 && probe.bad_ptrs == 0,
                  "DispArg::load com_qi_guest calls=%d bad_ptrs=%d", probe.qi_calls, probe.bad_ptrs);
            VariantClear(&res);
        }

        /* Call loadXML("<root><a/></root>") then childNodes(0) -> exercises disp_invoke:338 StackGuid default-member Invoke */
        LPOLESTR load_name = L"loadXML";
        DISPID load_id = -1;
        if (SUCCEEDED(IDispatch_GetIDsOfNames(doc, &IID_NULL, &load_name, 1, LOCALE_USER_DEFAULT, &load_id))) {
            VARIANT arg;
            VariantInit(&arg);
            arg.vt = VT_BSTR;
            arg.bstrVal = SysAllocString(L"<root><a/></root>");
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            VARIANT res;
            VariantInit(&res);
            hr = IDispatch_Invoke(doc, load_id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(SUCCEEDED(hr) && res.vt == VT_BOOL && res.boolVal == VARIANT_TRUE, "loadXML hr=%#lx", (unsigned long)hr);
            VariantClear(&res);
            VariantClear(&arg);
        }
        LPOLESTR cn_name = L"childNodes";
        DISPID cn_id = -1;
        if (SUCCEEDED(IDispatch_GetIDsOfNames(doc, &IID_NULL, &cn_name, 1, LOCALE_USER_DEFAULT, &cn_id))) {
            VARIANT idx;
            VariantInit(&idx);
            idx.vt = VT_I4;
            idx.lVal = 0;
            DISPPARAMS dp = { &idx, NULL, 1, 0 };
            VARIANT res;
            VariantInit(&res);
            hr = IDispatch_Invoke(doc, cn_id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
            CHECK(SUCCEEDED(hr) && res.vt == VT_DISPATCH && res.pdispVal != NULL,
                  "childNodes(0) default-member Invoke hr=%#lx vt=%u", (unsigned long)hr, (unsigned)res.vt);
            VariantClear(&res);
        }
        IDispatch_Release(doc);
    }

    /* 2. InternetExplorer.Application via IDispatch (ieframe_webbrowser.cpp disp_finish_void_iface -> com_qi_guest) */
    IDispatch *ie = NULL;
    hr = CoCreateInstance(&clsid_ie, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&ie);
    if (SUCCEEDED(hr) && ie) {
        LPOLESTR app_name = L"Application";
        DISPID app_id = -1;
        if (SUCCEEDED(IDispatch_GetIDsOfNames(ie, &IID_NULL, &app_name, 1, LOCALE_USER_DEFAULT, &app_id))) {
            DISPPARAMS dp = { NULL, NULL, 0, 0 };
            VARIANT res;
            VariantInit(&res);
            hr = IDispatch_Invoke(ie, app_id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
            CHECK(SUCCEEDED(hr) && res.vt == VT_DISPATCH && res.pdispVal != NULL,
                  "IE.Application disp_finish_void_iface hr=%#lx vt=%u", (unsigned long)hr, (unsigned)res.vt);
            VariantClear(&res);
        }
        IDispatch_Release(ie);
    }

    CoUninitialize();
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    test_crt_dll("msvcrt", 0);
    test_crt_dll("ucrtbase", 1);
    test_disp_table_abi();
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fail) {
        printf("TEST_H55_P0_ABI_MSVCRT_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H55_P0_ABI_MSVCRT_1440 OK\n");
    return 0;
}
