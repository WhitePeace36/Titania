/*
 * Hunt-11 Wave 3C (5 P2 CRT / RTL fixes):
 *   H11C-8  : _ecvt_s unbounded std::string allocation on large ndigits
 *   H11C-11 : _dup2 leaks both descriptor critical sections if CloseHandle(old) raises
 *   H11C-12 : _fwrite_nolock / fwrite fast path bypasses write checks on read-only streams
 *   H11C-13 : RtlExpandEnvironmentStrings(_U) returns STATUS_SUCCESS on dst==NULL with non-zero cap
 *   H11C-14 : RTL_BITMAP 32-bit ULONG overflow in find_run/bm_next_run & signed truncation in bm_last_backward
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <fcntl.h>
#include <io.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG SizeOfBitMap; ULONG *Buffer; } RTL_BITMAP_;
typedef struct { ULONG StartingIndex, NumberOfBits; } RTL_BITMAP_RUN_;

typedef struct {
    DWORD cb;
    DWORD PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivateUsage;
} PMC_EX;

#define ST_OK               ((NTSTATUS)0x00000000)
#define ST_ACCESS_VIOLATION ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE   ((NTSTATUS)0xC0000008)
#define ST_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023)

static jmp_buf g_jmp;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_jmp, 1);
}

#define CATCH_EXC(call) __extension__({ \
    g_veh_code = 0; \
    if (!setjmp(g_jmp)) { g_veh_armed = 1; (void)(call); } \
    g_veh_armed = 0; \
    g_veh_code; \
})

static void init_ustr(USTR *u, const WCHAR *s)
{
    size_t n = s ? wcslen(s) : 0;
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

/* ---- H11C-8: _ecvt_s unbounded std::string allocation ---- */
typedef int (__cdecl *fn_ecvt_s)(char *, size_t, double, int, int *, int *);
typedef BOOL (WINAPI *fn_K32GetProcessMemoryInfo)(HANDLE, PMC_EX *, DWORD);

static void test_h11c_8_ecvt_s(void)
{
    HMODULE h_ucrt = LoadLibraryA("ucrtbase.dll");
    HMODULE h_msv = GetModuleHandleA("msvcrt.dll");
    fn_ecvt_s p_ecvt_s = (fn_ecvt_s)(h_ucrt ? GetProcAddress(h_ucrt, "_ecvt_s") : NULL);
    fn_ecvt_s p_ecvt_s_m = (fn_ecvt_s)(h_msv ? GetProcAddress(h_msv, "_ecvt_s") : NULL);
    fn_K32GetProcessMemoryInfo p_pmc = (fn_K32GetProcessMemoryInfo)GetProcAddress(
        GetModuleHandleA("kernel32.dll"), "K32GetProcessMemoryInfo");
    CHECK(p_ecvt_s != NULL && p_ecvt_s_m != NULL, "_ecvt_s export missing");
    if (!p_ecvt_s || !p_ecvt_s_m) return;

    /* Valid large digit request (> 350) into real committed buffer */
    enum { BIG_N = 65535 };
    char *big = (char *)malloc(BIG_N + 1);
    CHECK(big != NULL, "malloc failed");
    if (big) {
        int dec = -99, sign = -99;
        int rc = p_ecvt_s(big, BIG_N + 1, 1.5, BIG_N, &dec, &sign);
        CHECK(rc == 0 && dec == 1 && sign == 0, "ucrt _ecvt_s(65535) rc=%d dec=%d sign=%d", rc, dec, sign);
        int ok = (big[0] == '1' && big[1] == '5' && big[BIG_N] == '\0');
        for (int i = 2; ok && i < BIG_N; i++) if (big[i] != '0') ok = 0;
        CHECK(ok, "ucrt _ecvt_s(65535) digits/padding mismatch");

        /* Negative value and exact 350/351 boundary */
        rc = p_ecvt_s_m(big, BIG_N + 1, -0.025, 351, &dec, &sign);
        CHECK(rc == 0 && dec == -1 && sign == 1 && big[0] == '2' && big[1] == '5' && big[350] == '0' && big[351] == '\0',
              "msvcrt _ecvt_s(351) rc=%d dec=%d sign=%d", rc, dec, sign);
        free(big);
    }

    /* Guard-page probe with huge ndigits: must NOT grow host std::string before writing buf */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(pages != NULL, "VirtualAlloc reserve 8192 failed");
    if (pages) {
        CHECK(VirtualAlloc(pages, 4096, MEM_COMMIT, PAGE_READWRITE) == pages, "VirtualAlloc commit page 0 failed");
        PMC_EX before = {0}, after = {0};
        before.cb = sizeof before; after.cb = sizeof after;
        if (p_pmc) p_pmc(GetCurrentProcess(), &before, sizeof before);

        int dec = 0, sign = 0;
        DWORD exc = CATCH_EXC(p_ecvt_s(pages, 0x10000001u, 1.5, 0x10000000, &dec, &sign));
        CHECK(exc == EXCEPTION_ACCESS_VIOLATION, "_ecvt_s(256M) exc=%#lx (expected AV)", (unsigned long)exc);
        CHECK(pages[0] == '1' && pages[1] == '5' && pages[2] == '0', "_ecvt_s(256M) prefix='%.4s'", pages);

        if (p_pmc) {
            p_pmc(GetCurrentProcess(), &after, sizeof after);
            SIZE_T ws_delta = after.WorkingSetSize > before.WorkingSetSize ? after.WorkingSetSize - before.WorkingSetSize : 0;
            SIZE_T pv_delta = after.PrivateUsage > before.PrivateUsage ? after.PrivateUsage - before.PrivateUsage : 0;
            CHECK(ws_delta < 32u * 1024u * 1024u && pv_delta < 32u * 1024u * 1024u,
                  "_ecvt_s(256M) leaked/grew host memory: ws_delta=%zu pv_delta=%zu", (size_t)ws_delta, (size_t)pv_delta);
        }

        /* Also INT_MAX-1 (2 GiB): on golden i386 hits std::bad_alloc -> abort() */
        exc = CATCH_EXC(p_ecvt_s(pages, 0x7FFFFFFFu, 1.5, 0x7FFFFFFE, &dec, &sign));
        CHECK(exc == EXCEPTION_ACCESS_VIOLATION, "_ecvt_s(2G) exc=%#lx (expected AV)", (unsigned long)exc);
        VirtualFree(pages, 0, MEM_RELEASE);
    }
}

/* ---- H11C-12: _fwrite_nolock / fwrite fast path on read-only streams ---- */
typedef void *(__cdecl *fn_fdopen)(int, const char *);
typedef size_t (__cdecl *fn_fwrite)(const void *, size_t, size_t, void *);
typedef int (__cdecl *fn_ferror)(void *);
typedef int (__cdecl *fn_fclose)(void *);
typedef int (__cdecl *fn_setvbuf)(void *, char *, int, size_t);
typedef int *(__cdecl *fn_errno)(void);

static void test_h11c_12_fwrite_ro(void)
{
    char dir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathA(sizeof dir, dir) > 0, "GetTempPathA failed");
    CHECK(GetTempFileNameA(dir, "h11", 0, path) != 0, "GetTempFileNameA failed");

    char big[4096];
    memset(big, 'X', sizeof big);

    /* Case A: buffered "rb" stream over RW fd, fwrite >= 4096 bytes (fast path) */
    int fd = _open(path, _O_CREAT | _O_RDWR | _O_BINARY | _O_TRUNC, _S_IREAD | _S_IWRITE);
    CHECK(fd >= 0, "_open RW failed");
    if (fd >= 0) {
        CHECK(_write(fd, "hello", 5) == 5, "_write seed failed");
        CHECK(_lseek(fd, 0, SEEK_SET) == 0, "_lseek 0 failed");
        FILE *fp = _fdopen(fd, "rb");
        CHECK(fp != NULL, "_fdopen rb failed");
        if (fp) {
            errno = 0;
            size_t w = fwrite(big, 1, sizeof big, fp);
            int e = errno;
            CHECK(w == 0 && ferror(fp) != 0 && e == EBADF,
                  "msvcrt buffered rb fwrite(4096): w=%zu ferror=%d errno=%d", w, ferror(fp), e);
            fclose(fp);
        } else _close(fd);
    }
    /* Verify file was NOT overwritten */
    {
        FILE *chk = fopen(path, "rb");
        char buf[16] = {0};
        size_t n = chk ? fread(buf, 1, sizeof buf, chk) : 0;
        if (chk) fclose(chk);
        CHECK(n == 5 && memcmp(buf, "hello", 5) == 0, "buffered rb fwrite corrupted file: n=%zu", n);
    }

    /* Case B: unbuffered (_IONBF) "rb" stream over RW fd, fwrite 4 bytes */
    fd = _open(path, _O_RDWR | _O_BINARY, _S_IREAD | _S_IWRITE);
    CHECK(fd >= 0, "_open RW (unbuf) failed");
    if (fd >= 0) {
        FILE *fp = _fdopen(fd, "rb");
        CHECK(fp != NULL, "_fdopen rb (unbuf) failed");
        if (fp) {
            CHECK(setvbuf(fp, NULL, _IONBF, 0) == 0, "setvbuf _IONBF failed");
            errno = 0;
            size_t w = fwrite("ABCD", 1, 4, fp);
            int e = errno;
            CHECK(w == 0 && ferror(fp) != 0 && e == EBADF,
                  "msvcrt _IONBF rb fwrite(4): w=%zu ferror=%d errno=%d", w, ferror(fp), e);
            fclose(fp);
        } else _close(fd);
    }

    /* Case C: ucrtbase.dll FILEu buffered & unbuffered "rb" streams */
    HMODULE h_ucrt = LoadLibraryA("ucrtbase.dll");
    if (h_ucrt) {
        fn_fdopen u_fdopen = (fn_fdopen)GetProcAddress(h_ucrt, "_fdopen");
        fn_fwrite u_fwrite = (fn_fwrite)GetProcAddress(h_ucrt, "fwrite");
        fn_ferror u_ferror = (fn_ferror)GetProcAddress(h_ucrt, "ferror");
        fn_fclose u_fclose = (fn_fclose)GetProcAddress(h_ucrt, "fclose");
        fn_setvbuf u_setvbuf = (fn_setvbuf)GetProcAddress(h_ucrt, "setvbuf");
        fn_errno u_errno = (fn_errno)GetProcAddress(h_ucrt, "_errno");
        if (u_fdopen && u_fwrite && u_ferror && u_fclose && u_setvbuf && u_errno) {
            int ufd = _open(path, _O_RDWR | _O_BINARY, _S_IREAD | _S_IWRITE);
            void *ufp = ufd >= 0 ? u_fdopen(ufd, "rb") : NULL;
            CHECK(ufp != NULL, "ucrt _fdopen rb failed");
            if (ufp) {
                *u_errno() = 0;
                size_t w = u_fwrite(big, 1, sizeof big, ufp);
                int e = *u_errno();
                CHECK(w == 0 && u_ferror(ufp) != 0 && e == EBADF,
                      "ucrt buffered rb fwrite(4096): w=%zu ferror=%d errno=%d", w, u_ferror(ufp), e);
                u_fclose(ufp);
            } else if (ufd >= 0) _close(ufd);

            ufd = _open(path, _O_RDWR | _O_BINARY, _S_IREAD | _S_IWRITE);
            ufp = ufd >= 0 ? u_fdopen(ufd, "rb") : NULL;
            if (ufp) {
                CHECK(u_setvbuf(ufp, NULL, _IONBF, 0) == 0, "ucrt setvbuf _IONBF failed");
                *u_errno() = 0;
                size_t w = u_fwrite("WXYZ", 1, 4, ufp);
                int e = *u_errno();
                CHECK(w == 0 && u_ferror(ufp) != 0 && e == EBADF,
                      "ucrt _IONBF rb fwrite(4): w=%zu ferror=%d errno=%d", w, u_ferror(ufp), e);
                u_fclose(ufp);
            } else if (ufd >= 0) _close(ufd);
        }
    }

    /* Case D: "r+b" stream after fseek + large write (>= 4096) works and keeps fl_wrt */
    {
        FILE *fp = fopen(path, "r+b");
        CHECK(fp != NULL, "fopen r+b failed");
        if (fp) {
            CHECK(fseek(fp, 0, SEEK_SET) == 0, "fseek r+b failed");
            size_t w = fwrite(big, 1, sizeof big, fp);
            CHECK(w == sizeof big && ferror(fp) == 0 && ftell(fp) == 4096,
                  "r+b fwrite(4096): w=%zu ferror=%d tell=%ld", w, ferror(fp), ftell(fp));
            /* Write 4096 more bytes -> total 8192 */
            w = fwrite(big, 1, sizeof big, fp);
            CHECK(w == sizeof big, "r+b second fwrite(4096): w=%zu", w);
            /* Rewind, read exact 4096 bytes (f.cnt()==0, IOREAD set, IOEOF clear) */
            CHECK(fseek(fp, 0, SEEK_SET) == 0, "fseek 0 failed");
            char rd[4096];
            CHECK(fread(rd, 1, sizeof rd, fp) == sizeof rd && memcmp(rd, big, sizeof rd) == 0, "r+b fread 4096 failed");
            /* Switching read->write without fseek or EOF must fail on fast path too */
            w = fwrite(big, 1, sizeof big, fp);
            CHECK(w == 0 && ferror(fp) != 0, "r+b read->write without fseek: w=%zu ferror=%d", w, ferror(fp));
            fclose(fp);
        }
    }
    DeleteFileA(path);
}

/* ---- H11C-13: RtlExpandEnvironmentStrings(_U) dst==NULL with non-zero cap ---- */
typedef NTSTATUS (WINAPI *fn_RtlExpandEnvironmentStrings)(const WCHAR *, const WCHAR *, SIZE_T, WCHAR *, SIZE_T, SIZE_T *);
typedef NTSTATUS (WINAPI *fn_RtlExpandEnvironmentStrings_U)(const WCHAR *, const USTR *, USTR *, ULONG *);

static void test_h11c_13_expand_env_null(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_RtlExpandEnvironmentStrings pExp = (fn_RtlExpandEnvironmentStrings)GetProcAddress(nt, "RtlExpandEnvironmentStrings");
    fn_RtlExpandEnvironmentStrings_U pExpU = (fn_RtlExpandEnvironmentStrings_U)GetProcAddress(nt, "RtlExpandEnvironmentStrings_U");
    CHECK(pExp != NULL && pExpU != NULL, "RtlExpandEnvironmentStrings exports missing");
    if (!pExp || !pExpU) return;

    const WCHAR env[] = L"FOO=bar\0";
    const WCHAR src[] = L"a%FOO%z";

    /* dst == NULL with non-zero count -> STATUS_ACCESS_VIOLATION */
    SIZE_T need = 0x1234;
    NTSTATUS st = pExp(env, src, 7, NULL, 16, &need);
    CHECK(st == ST_ACCESS_VIOLATION && need == 0x1234,
          "RtlExpandEnvironmentStrings(NULL, 16) st=%#lx need=%zu", (unsigned long)st, (size_t)need);

    need = 0x1234;
    st = pExp(env, L"", 0, NULL, 1, &need);
    CHECK(st == ST_ACCESS_VIOLATION && need == 0x1234,
          "RtlExpandEnvironmentStrings(empty, NULL, 1) st=%#lx", (unsigned long)st);

    /* dst == NULL with count == 0 -> valid size query STATUS_BUFFER_TOO_SMALL */
    need = 0;
    st = pExp(env, src, 7, NULL, 0, &need);
    CHECK(st == ST_BUFFER_TOO_SMALL && need == 6,
          "RtlExpandEnvironmentStrings(NULL, 0) st=%#lx need=%zu", (unsigned long)st, (size_t)need);

    /* _U: du.Buffer == NULL with non-zero MaximumLength -> STATUS_ACCESS_VIOLATION */
    USTR su, du;
    init_ustr(&su, src);
    du.Length = 0; du.MaximumLength = 32; du.Buffer = NULL;
    ULONG blen = 0x5678;
    st = pExpU(env, &su, &du, &blen);
    CHECK(st == ST_ACCESS_VIOLATION && du.Length == 0 && blen == 0x5678,
          "RtlExpandEnvironmentStrings_U(NULL, 32) st=%#lx len=%u blen=%lu", (unsigned long)st, du.Length, (unsigned long)blen);

    /* _U: du.Buffer == NULL with MaximumLength == 0 -> valid size query */
    du.Length = 0; du.MaximumLength = 0; du.Buffer = NULL;
    blen = 0;
    st = pExpU(env, &su, &du, &blen);
    CHECK(st == ST_BUFFER_TOO_SMALL && blen == 12,
          "RtlExpandEnvironmentStrings_U(NULL, 0) st=%#lx blen=%lu", (unsigned long)st, (unsigned long)blen);
}

/* ---- H11C-14: RTL_BITMAP 32-bit overflow & signed truncation ---- */
typedef ULONG (WINAPI *fn_RtlFindBits)(const RTL_BITMAP_ *, ULONG, ULONG);
typedef ULONG (WINAPI *fn_RtlFindRun)(const RTL_BITMAP_ *, ULONG, ULONG *);

struct find_bits_arg {
    fn_RtlFindBits fn;
    RTL_BITMAP_ bm;
    ULONG count;
    ULONG hint;
    ULONG res;
};

static DWORD WINAPI find_bits_worker(LPVOID arg)
{
    struct find_bits_arg *a = (struct find_bits_arg *)arg;
    a->res = a->fn(&a->bm, a->count, a->hint);
    return 0;
}

static void test_h11c_14_bitmap_u32(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_RtlFindBits pFindSet = (fn_RtlFindBits)GetProcAddress(nt, "RtlFindSetBits");
    fn_RtlFindBits pFindClr = (fn_RtlFindBits)GetProcAddress(nt, "RtlFindClearBits");
    fn_RtlFindRun pNextSet = (fn_RtlFindRun)GetProcAddress(nt, "RtlFindNextForwardRunSet");
    fn_RtlFindRun pNextClr = (fn_RtlFindRun)GetProcAddress(nt, "RtlFindNextForwardRunClear");
    fn_RtlFindRun pLastSet = (fn_RtlFindRun)GetProcAddress(nt, "RtlFindLastBackwardRunSet");
    fn_RtlFindRun pLastClr = (fn_RtlFindRun)GetProcAddress(nt, "RtlFindLastBackwardRunClear");
    CHECK(pFindSet && pFindClr && pNextSet && pNextClr && pLastSet && pLastClr, "RTL_BITMAP exports missing");
    if (!pFindSet || !pNextSet || !pLastSet) return;

    /* Reserve 512 MiB (covers all 2^32 bits), commit ONLY 3 pages (0, 0x10000000, 0x1FFFF000) */
    BYTE *base = (BYTE *)VirtualAlloc(NULL, 0x20000000u, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(base != NULL, "VirtualAlloc 512 MiB reserve failed");
    if (base) {
        CHECK(VirtualAlloc(base, 4096, MEM_COMMIT, PAGE_READWRITE) == base, "commit page 0 failed");
        CHECK(VirtualAlloc(base + 0x10000000u, 4096, MEM_COMMIT, PAGE_READWRITE) == base + 0x10000000u, "commit mid page failed");
        CHECK(VirtualAlloc(base + 0x1FFFF000u, 4096, MEM_COMMIT, PAGE_READWRITE) == base + 0x1FFFF000u, "commit end page failed");

        ULONG *words = (ULONG *)base;
        RTL_BITMAP_ bm = { 0xFFFFFFF0u, words };

        /* 1. bm_next_run first loop wrap at i=0xFFFFFFE0 with SizeOfBitMap=0xFFFFFFF0 */
        words[0] = 0x00000001u;           /* sentinel at bit 0 */
        words[0x07FFFFFFu] = 0x00000000u; /* bits 0xFFFFFFE0..0xFFFFFFEF all clear */
        ULONG start = 0xDEADBEEFu;
        ULONG len = pNextSet(&bm, 0xFFFFFFE0u, &start);
        CHECK(len == 0 && start == 0xFFFFFFFFu,
              "RtlFindNextForwardRunSet(0xFFFFFFE0, all-0) len=%lu start=%#lx", (unsigned long)len, (unsigned long)start);

        /* 2. bm_next_run second loop wrap at i=0xFFFFFFE0 with all-1 word */
        words[0] = 0x00000000u;
        words[0x07FFFFFFu] = 0xFFFFFFFFu; /* bits 0xFFFFFFE0..0xFFFFFFEF all set (16 bits) */
        start = 0xDEADBEEFu;
        len = pNextSet(&bm, 0xFFFFFFE0u, &start);
        CHECK(len == 16 && start == 0xFFFFFFE0u,
              "RtlFindNextForwardRunSet(0xFFFFFFE0, all-1) len=%lu start=%#lx", (unsigned long)len, (unsigned long)start);

        start = 0xDEADBEEFu;
        words[0] = 0xFFFFFFFEu; /* sentinel so golden wrap stops at bit 0 instead of faulting page 1 */
        len = pNextClr(&bm, 0xFFFFFFE0u, &start);
        CHECK(len == 0 && start == 0xFFFFFFFFu,
              "RtlFindNextForwardRunClear(0xFFFFFFE0, all-1) len=%lu start=%#lx", (unsigned long)len, (unsigned long)start);

        /* 3. bm_last_backward with FromIndex >= 0x80000000u */
        words[0x04000000u] = 0x0000001Cu; /* bits 0x80000002..0x80000004 set */
        start = 0;
        len = pLastSet(&bm, 0x80000007u, &start);
        CHECK(len == 3 && start == 0x80000002u,
              "RtlFindLastBackwardRunSet(0x80000007) len=%lu start=%#lx", (unsigned long)len, (unsigned long)start);

        start = 0;
        len = pLastClr(&bm, 0x80000007u, &start);
        CHECK(len == 3 && start == 0x80000005u,
              "RtlFindLastBackwardRunClear(0x80000007) len=%lu start=%#lx", (unsigned long)len, (unsigned long)start);

        words[0x07FFFFFFu] = 0x00001C00u; /* bits 0xFFFFFFEA..0xFFFFFFEC set */
        start = 0;
        len = pLastSet(&bm, 0xFFFFFFEFu, &start);
        CHECK(len == 3 && start == 0xFFFFFFEAu,
              "RtlFindLastBackwardRunSet(0xFFFFFFEF) len=%lu start=%#lx", (unsigned long)len, (unsigned long)start);

        /* 4. find_run clear bits near end of 0xFFFFFFF0 bitmap */
        words[0x07FFFFFFu] = 0xFFFF3FFFu; /* bits 0xFFFFFFEE..0xFFFFFFEF clear */
        ULONG pos = pFindClr(&bm, 2, 0xFFFFFFE0u);
        CHECK(pos == 0xFFFFFFEEu, "RtlFindClearBits near end pos=%#lx", (unsigned long)pos);

        VirtualFree(base, 0, MEM_RELEASE);
    }

    /* 5. find_run infinite loop on SizeOfBitMap=0xFFFFFFFFu (all-zero RO 512 MiB shared zero page) */
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 0x20000000u, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc 512 MiB RO failed");
    if (ro) {
        struct find_bits_arg arg = { pFindSet, { 0xFFFFFFFFu, (ULONG *)ro }, 1, 0xFFFFFFE0u, 0x12345678u };
        HANDLE th = CreateThread(NULL, 0, find_bits_worker, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread find_bits_worker failed");
        if (th) {
            DWORD w = WaitForSingleObject(th, 2500);
            CHECK(w == WAIT_OBJECT_0 && arg.res == 0xFFFFFFFFu,
                  "RtlFindSetBits(size=0xFFFFFFFF, hint=0xFFFFFFE0) wait=%lu res=%#lx", (unsigned long)w, (unsigned long)arg.res);
            if (w != WAIT_OBJECT_0) TerminateThread(th, 1);
            CloseHandle(th);
        }
        VirtualFree(ro, 0, MEM_RELEASE);
    }
}

/* ---- H11C-11: _dup2 unwind lock release when CloseHandle(old) raises ---- */
struct fd_probe_arg { int fd1, fd2; int ok; };

static DWORD WINAPI dup2_lock_probe(LPVOID arg)
{
    struct fd_probe_arg *a = (struct fd_probe_arg *)arg;
    /* Must acquire both fd1 and fd2 critical sections without deadlocking */
    long p1 = _lseek(a->fd1, 0, SEEK_CUR);
    long p2 = _lseek(a->fd2, 0, SEEK_CUR);
    a->ok = (p1 >= 0 && p2 >= 0);
    return 0;
}

typedef BOOL (WINAPI *fn_SetProcessMitigationPolicy)(int, PVOID, SIZE_T);

static void test_h11c_11_dup2_unwind(void)
{
    char dir[MAX_PATH], p1[MAX_PATH], p2[MAX_PATH];
    CHECK(GetTempPathA(sizeof dir, dir) > 0, "GetTempPathA failed");
    CHECK(GetTempFileNameA(dir, "d1_", 0, p1) != 0 && GetTempFileNameA(dir, "d2_", 0, p2) != 0,
          "GetTempFileNameA failed");

    /* Normal _dup2 works in both fd orders */
    int a = _open(p1, _O_CREAT | _O_RDWR | _O_BINARY | _O_TRUNC, _S_IREAD | _S_IWRITE);
    int b = _open(p2, _O_CREAT | _O_RDWR | _O_BINARY | _O_TRUNC, _S_IREAD | _S_IWRITE);
    CHECK(a >= 0 && b >= 0 && a < b, "open a=%d b=%d failed", a, b);
    if (a >= 0 && b >= 0) {
        CHECK(_dup2(a, b) == 0, "normal _dup2(a, b) failed");
        CHECK(_dup2(b, a) == 0, "normal _dup2(b, a) failed");
        _close(a);
        _close(b);
    }

    /* Enable ProcessStrictHandleCheckPolicy (policy = 3) so CloseHandle(stale) raises STATUS_INVALID_HANDLE */
    fn_SetProcessMitigationPolicy pSetPol = (fn_SetProcessMitigationPolicy)GetProcAddress(
        GetModuleHandleA("kernel32.dll"), "SetProcessMitigationPolicy");
    CHECK(pSetPol != NULL, "SetProcessMitigationPolicy missing");
    if (pSetPol) {
        DWORD strict_flags = 0x3u; /* RaiseExceptionOnInvalidHandleReference | HandleExceptionsPermanentlyEnabled */
        CHECK(pSetPol(3 /* ProcessStrictHandleCheckPolicy */, &strict_flags, sizeof strict_flags),
              "SetProcessMitigationPolicy(StrictHandleCheck) failed err=%lu", (unsigned long)GetLastError());

        /* Test both lock orders: od < nd (pass 0) and od > nd (pass 1) */
        for (int pass = 0; pass < 2; pass++) {
            int f1 = _open(p1, _O_RDWR | _O_BINARY, _S_IREAD | _S_IWRITE);
            int f2 = _open(p2, _O_RDWR | _O_BINARY, _S_IREAD | _S_IWRITE);
            CHECK(f1 >= 0 && f2 >= 0, "pass %d _open failed", pass);
            if (f1 < 0 || f2 < 0) continue;
            int od = pass == 0 ? f1 : f2;
            int nd = pass == 0 ? f2 : f1;

            /* Close nd's OS handle behind CRT's back so CloseHandle(old) inside _dup2 raises */
            HANDLE stale = (HANDLE)_get_osfhandle(nd);
            CHECK(CloseHandle(stale), "pass %d CloseHandle(stale) failed", pass);

            DWORD exc = CATCH_EXC(_dup2(od, nd));
            CHECK(exc == (DWORD)ST_INVALID_HANDLE,
                  "pass %d _dup2(%d,%d) exc=%#lx (expected STATUS_INVALID_HANDLE)", pass, od, nd, (unsigned long)exc);

            /* Second thread must acquire BOTH od and nd locks without deadlocking */
            struct fd_probe_arg pa = { od, nd, 0 };
            HANDLE th = CreateThread(NULL, 0, dup2_lock_probe, &pa, 0, NULL);
            CHECK(th != NULL, "pass %d CreateThread failed", pass);
            if (th) {
                DWORD w = WaitForSingleObject(th, 1500);
                CHECK(w == WAIT_OBJECT_0 && pa.ok,
                      "pass %d _dup2 leaked descriptor lock(s): wait=%lu ok=%d", pass, (unsigned long)w, pa.ok);
                if (w != WAIT_OBJECT_0) TerminateThread(th, 1);
                CloseHandle(th);
            }
            if (pa.ok) { _close(od); _close(nd); }
        }
    }

    DeleteFileA(p1);
    DeleteFileA(p2);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");

    test_h11c_8_ecvt_s();
    test_h11c_12_fwrite_ro();
    test_h11c_13_expand_env_null();
    test_h11c_14_bitmap_u32();
    test_h11c_11_dup2_unwind(); /* runs last: enables permanent strict handle checks */

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fail) {
        fprintf(stderr, "TEST_H11_W3C_CRT_P2_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H11_W3C_CRT_P2_1440 OK\n");
    return 0;
}
