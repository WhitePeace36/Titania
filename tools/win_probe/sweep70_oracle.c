/*
 * sweep70_oracle.c - Sweep Pack 70: Shlwapi-PathCch/WS2-SockOpt-Loopback/Kernel32-Pipe-Mail-Slot/NT-File-Reparse/
 *                    CRT-UCRT-Edge Fuzzer #36
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.path_shlw    (200 steps): api-ms-win-core-path-l1-1-0 (kernelbase) PathCch* (CanonicalizeEx, CombineEx,
 *                                     RemoveFileSpec, Add/RemoveBackslashEx, RenameExtension, SkipRoot, StripPrefix,
 *                                     IsRoot) on a mutable path with PATHCCH_ALLOW_LONG_PATHS and other flags, odd
 *                                     buffer sizes; shlwapi StrCmpLogicalW/StrStrIW/StrTrimW/StrFormatByteSizeW/
 *                                     StrFormatKBSizeW/SHStrDupW (results hashed)
 *   2. fuzz.ws2_opt      (200 steps): ws2_32 socket slots (AF_INET/AF_INET6 x STREAM/DGRAM), set/getsockopt round
 *                                     trips + invalid levels/names/lengths, ioctlsocket FIONBIO/FIONREAD, WSAIoctl
 *                                     SIO_GET_EXTENSION_FUNCTION_POINTER, loopback bind, UDP send/MSG_PEEK/recv,
 *                                     TCP listen/connect/accept/shutdown flows, closesocket (ports never logged)
 *   3. fuzz.mailslot_io  (200 steps): kernel32 mailslots (CreateMailslotW private name, CreateFileW client,
 *                                     Get/SetMailslotInfo, message framing via WriteFile/ReadFile) + overlapped file
 *                                     I/O on a temp file (GetOverlappedResult(Ex), CancelIo(Ex)) + WriteFileGather/
 *                                     ReadFileScatter with aligned and misaligned buffers/sizes/offsets
 *   4. fuzz.nt_file_info (200 steps): ntdll NtQuery/NtSetInformationFile + NtQueryVolumeInformationFile on a temp file,
 *                                     a temp directory, an event and a bogus handle (Basic, Standard, Internal, Ea,
 *                                     Access, Position, Mode, Alignment, Name, EndOfFile, Allocation, AttributeTag,
 *                                     Disposition, NetworkOpen, Fs*; short buffers, invalid classes)
 *   5. fuzz.ucrt_fmt     (200 steps): ucrtbase (__stdio_common_vsnprintf_s/vsnwprintf_s = _snprintf_s/_snwprintf_s/
 *                                     _vsnprintf_s, strtod/wcstod/strtoll/wcstoull, _splitpath_s/_wsplitpath_s/
 *                                     _makepath_s/_wmakepath_s, qsort_s/bsearch_s, _stricmp/_wcsnicmp, _mktime64
 *                                     (date fields only), _mkgmtime64/_gmtime64_s) with a no-op invalid parameter handler
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs and newer kernel32 APIs via GetProcAddress). Every step
 * reseeds from (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics
 * (longjmp-safe). A missing DLL or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only
 * deterministic fields are logged: never pointers, handles, PIDs, ports, paths, user or host names, file IDs, sizes
 * that depend on the volume, timestamps or the local time zone. Waits are bounded (select/mailslot timeouts <= 3 s).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>

static uint64_t g_rng = 0x5357373053574545ULL;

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

/* Each step reseeds from (domain seed, step): a result that differs from Windows changes later slot
 * state at most, never the random inputs of later steps. */
static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static void emit_gle(const char *key, const char *val, DWORD gle)
{
    char e[16];
    snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
    emit(key, val, e, "-");
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t fnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }
static uint32_t wfnv(const WCHAR *s) { return s ? fnv(s, wcslen(s) * sizeof(WCHAR)) : 0; }

/* Payload bytes come from a private LCG so they never consume g_rng after the API calls began. */
static void fill_bytes(BYTE *p, size_t n, uint32_t seed)
{
    uint32_t s = seed * 2654435761u + 12345u;
    for (size_t i = 0; i < n; i++) { s = s * 1103515245u + 12345u; p[i] = (BYTE)(s >> 16); }
}

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending
 * the pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW
 * uses a first-chance VEH + longjmp limited to the main thread. */
static int step_catch(DWORD c)
{
    return (c & 0xE0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

/* Typed function pointers are filled through memcpy so no FARPROC cast warnings appear. */
#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

#define BOGUS_HANDLE ((HANDLE)(ULONG_PTR)0xDEAD0u)
#define GLE_SENTINEL 0xE0E0u

/* Private scratch names: unique per process, never logged. */
static WCHAR g_tmpdir[MAX_PATH + 1];

static void tmp_path(WCHAR *out, size_t n, const WCHAR *leaf)
{
    _snwprintf(out, n, L"%lssw70_%lu_%ls", g_tmpdir, (unsigned long)GetCurrentProcessId(), leaf);
    out[n - 1] = 0;
}

/* =========================================================================
 * DOMAIN 1: PathCch + shlwapi string helpers (200 steps)
 * ========================================================================= */
static HRESULT (WINAPI *p_PathCchCanonicalizeEx)(WCHAR *, size_t, const WCHAR *, ULONG);
static HRESULT (WINAPI *p_PathCchCombineEx)(WCHAR *, size_t, const WCHAR *, const WCHAR *, ULONG);
static HRESULT (WINAPI *p_PathCchRemoveFileSpec)(WCHAR *, size_t);
static HRESULT (WINAPI *p_PathCchAddBackslashEx)(WCHAR *, size_t, WCHAR **, size_t *);
static HRESULT (WINAPI *p_PathCchRemoveBackslashEx)(WCHAR *, size_t, WCHAR **, size_t *);
static HRESULT (WINAPI *p_PathCchRenameExtension)(WCHAR *, size_t, const WCHAR *);
static HRESULT (WINAPI *p_PathCchSkipRoot)(const WCHAR *, const WCHAR **);
static HRESULT (WINAPI *p_PathCchStripPrefix)(WCHAR *, size_t);
static BOOL (WINAPI *p_PathCchIsRoot)(const WCHAR *);
static int (WINAPI *p_StrCmpLogicalW)(const WCHAR *, const WCHAR *);
static WCHAR *(WINAPI *p_StrStrIW)(const WCHAR *, const WCHAR *);
static BOOL (WINAPI *p_StrTrimW)(WCHAR *, const WCHAR *);
static WCHAR *(WINAPI *p_StrFormatByteSizeW)(LONGLONG, WCHAR *, UINT);
static WCHAR *(WINAPI *p_StrFormatKBSizeW)(LONGLONG, WCHAR *, UINT);
static HRESULT (WINAPI *p_SHStrDupW)(const WCHAR *, WCHAR **);
static void (WINAPI *p_CoTaskMemFree)(void *);

#define PCH_BUF 40000 /* > PATHCCH_MAX_CCH (32768): oversized cch values stay memory-safe */
#define PCH_NPATH 17
static const WCHAR *const kPcPath[PCH_NPATH - 1] = {
    L"C:\\a\\b\\..\\c.txt", L"C:\\", L"C:", L"\\\\server\\share\\dir\\file.ext", L"\\\\?\\C:\\x\\.\\y",
    L"\\\\?\\UNC\\srv\\sh\\p", L"a\\b\\c", L"..\\..\\x", L"C:\\a\\.\\b\\\\c\\", L"\\\\.\\COM1", L"",
    L"C:\\dir.with.dots\\name", L"/fwd/slash", L"C:\\a\\b\\c\\..\\..\\..\\..",
    L"\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\x", L"x:\\a..b\\c." };
static const WCHAR *const kPcStr[10] = { L"file10.txt", L"file9.txt", L"File9.TXT", L"abc", L"ABCdef", L"  padded \t",
                                         L"x2y10", L"x2y9", L"", L"\x00C4pfel" };

static struct {
    WCHAR cur[PCH_BUF], out[PCH_BUF], longp[1200];
} S1;

static const WCHAR *pc_path(uint32_t i) { return i < PCH_NPATH - 1 ? kPcPath[i] : S1.longp; }

static size_t pc_cch(uint32_t sel, size_t len)
{
    switch (sel % 8) {
    case 0: return len + 1;
    case 1: return MAX_PATH;
    case 2: return 32768;
    case 3: return len / 2;
    case 4: return 0;
    case 5: return 32769; /* > PATHCCH_MAX_CCH */
    case 6: return 1;
    default: return len + 2;
    }
}

static void fuzz_path_shlw(void)
{
    static const ULONG kFl[8] = { 0, 1 /* ALLOW_LONG_PATHS */, 1 | 0x8 /* DO_NOT_NORMALIZE_SEGMENTS */,
                                  1 | 0x10 /* ENSURE_IS_EXTENDED_LENGTH_PATH */, 1 | 0x20 /* ENSURE_TRAILING_SLASH */,
                                  1 | 0x2 /* FORCE_ENABLE_LONG_NAME_PROCESS */, 0x2 | 0x4 /* both force: invalid */,
                                  0x40 /* unknown */ };
    static const WCHAR *const kExt[6] = { L".txt", L"txt", L"", L".", L".a.b", L".averyveryverylongextension" };
    const uint64_t seed = 0x5041544853484C57ULL;
    HMODULE pm = LoadLibraryA("api-ms-win-core-path-l1-1-0.dll");
    if (!pm) pm = LoadLibraryA("kernelbase.dll");
    HMODULE sh = LoadLibraryA("shlwapi.dll"), ole = LoadLibraryA("ole32.dll");
    LOAD(pm, PathCchCanonicalizeEx); LOAD(pm, PathCchCombineEx); LOAD(pm, PathCchRemoveFileSpec);
    LOAD(pm, PathCchAddBackslashEx); LOAD(pm, PathCchRemoveBackslashEx); LOAD(pm, PathCchRenameExtension);
    LOAD(pm, PathCchSkipRoot); LOAD(pm, PathCchStripPrefix); LOAD(pm, PathCchIsRoot);
    LOAD(sh, StrCmpLogicalW); LOAD(sh, StrStrIW); LOAD(sh, StrTrimW); LOAD(sh, StrFormatByteSizeW);
    LOAD(sh, StrFormatKBSizeW); LOAD(sh, SHStrDupW); LOAD(ole, CoTaskMemFree);
    int ok = p_PathCchCanonicalizeEx && p_PathCchCombineEx && p_PathCchRemoveFileSpec && p_PathCchAddBackslashEx &&
             p_PathCchRemoveBackslashEx && p_PathCchRenameExtension && p_PathCchSkipRoot && p_PathCchStripPrefix &&
             p_PathCchIsRoot && p_StrCmpLogicalW && p_StrStrIW && p_StrTrimW && p_StrFormatByteSizeW &&
             p_StrFormatKBSizeW && p_SHStrDupW && p_CoTaskMemFree;
    memset(&S1, 0, sizeof(S1));
    wcscpy(S1.longp, L"C:\\");
    for (int i = 0; i < 60; i++) wcscat(S1.longp, L"segment_x\\");
    wcscat(S1.longp, L"..\\end.dat");
    wcscpy(S1.cur, kPcPath[0]);

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.path_shlw.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(13), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        size_t len = wcslen(S1.cur);
        size_t cch = pc_cch(b, len);
        HRESULT hr = S_OK;
        if (op == 0) {
            wcscpy(S1.cur, pc_path(a % PCH_NPATH));
            snprintf(v, sizeof(v), "load:%u:%u:%08X", a % PCH_NPATH, (unsigned)wcslen(S1.cur), wfnv(S1.cur));
        } else if (op == 1 || op == 2) {
            ULONG fl = kFl[c % 8];
            const WCHAR *in = (a >> 4) % 3 ? S1.cur : pc_path(a % PCH_NPATH);
            wmemset(S1.out, L'#', 64);
            if (op == 1) hr = p_PathCchCanonicalizeEx(S1.out, cch, in, fl);
            else hr = p_PathCchCombineEx(S1.out, cch, in, (c >> 4) % 5 ? pc_path((c >> 3) % PCH_NPATH) : NULL, fl);
            uint32_t h = SUCCEEDED(hr) ? wfnv(S1.out) : (uint32_t)(S1.out[0] == 0);
            size_t ol = SUCCEEDED(hr) ? wcslen(S1.out) : 0;
            if (SUCCEEDED(hr) && (c >> 8) % 2 && ol < 2000) wcscpy(S1.cur, S1.out);
            snprintf(v, sizeof(v), "%s:%u:%u:%lx:%08lX:%u:%08X", op == 1 ? "canon" : "combine", (a >> 4) % 3 ? 99u : a % PCH_NPATH,
                     b % 8, (unsigned long)fl, (unsigned long)hr, (unsigned)ol, h);
        } else if (op == 3) {
            hr = p_PathCchRemoveFileSpec(S1.cur, cch);
            snprintf(v, sizeof(v), "rmspec:%u:%08lX:%u:%08X", b % 8, (unsigned long)hr, (unsigned)wcslen(S1.cur), wfnv(S1.cur));
        } else if (op == 4 || op == 5) {
            WCHAR *end = NULL;
            size_t rem = 0xABCD;
            if (op == 4) hr = p_PathCchAddBackslashEx(S1.cur, cch, c % 3 ? &end : NULL, c % 2 ? &rem : NULL);
            else hr = p_PathCchRemoveBackslashEx(S1.cur, cch, c % 3 ? &end : NULL, c % 2 ? &rem : NULL);
            long off = end ? (long)(end - S1.cur) : -1;
            snprintf(v, sizeof(v), "%s:%u:%u:%08lX:%ld:%ld:%u:%08X", op == 4 ? "addbs" : "rmbs", b % 8, c % 6,
                     (unsigned long)hr, off, c % 2 ? (long)rem : -1L, (unsigned)wcslen(S1.cur), wfnv(S1.cur));
        } else if (op == 6) {
            hr = p_PathCchRenameExtension(S1.cur, cch, kExt[c % 6]);
            snprintf(v, sizeof(v), "renext:%u:%u:%08lX:%u:%08X", b % 8, c % 6, (unsigned long)hr, (unsigned)wcslen(S1.cur),
                     wfnv(S1.cur));
        } else if (op == 7) {
            const WCHAR *in = c % 2 ? S1.cur : pc_path(a % PCH_NPATH);
            const WCHAR *end = NULL;
            hr = p_PathCchSkipRoot(in, c % 7 ? &end : NULL);
            snprintf(v, sizeof(v), "skiproot:%u:%d:%08lX:%ld:%d", c % 2 ? 99u : a % PCH_NPATH, c % 7 != 0, (unsigned long)hr,
                     end ? (long)(end - in) : -1L, p_PathCchIsRoot(in) != 0);
        } else if (op == 8) {
            hr = p_PathCchStripPrefix(S1.cur, cch);
            snprintf(v, sizeof(v), "strip:%u:%08lX:%u:%08X:%d", b % 8, (unsigned long)hr, (unsigned)wcslen(S1.cur),
                     wfnv(S1.cur), p_PathCchIsRoot(S1.cur) != 0);
        } else if (op == 9) {
            /* Not index 9 ("\u00C4pfel"): its order vs ASCII follows the user's sort locale (sv: after z). */
            const WCHAR *x = kPcStr[a % 9], *y = kPcStr[b % 9];
            int r = p_StrCmpLogicalW(x, y);
            WCHAR *f = p_StrStrIW(x, c % 3 ? y : L"");
            snprintf(v, sizeof(v), "logical:%u:%u:%d:%ld", a % 9, b % 9, r < 0 ? -1 : r > 0, f ? (long)(f - x) : -1L);
        } else if (op == 10) {
            static const WCHAR *const kTrim[4] = { L" \t", L"x", L"", L"fe" };
            WCHAR buf[64], *dup = NULL;
            wcscpy(buf, kPcStr[a % 10]);
            BOOL t = p_StrTrimW(buf, kTrim[c % 4]);
            hr = p_SHStrDupW(c % 5 ? buf : NULL, &dup);
            uint32_t dh = SUCCEEDED(hr) && dup ? wfnv(dup) : 0;
            if (dup) p_CoTaskMemFree(dup);
            snprintf(v, sizeof(v), "trim:%u:%u:%d:%08X:%08lX:%08X", a % 10, c % 4, t != 0, wfnv(buf), (unsigned long)hr, dh);
        } else {
            static const LONGLONG kSz[8] = { 0, 1, 1023, 1024, 1536, 1048576, 0x7FFFFFFFFFFFFFFFLL, -1 };
            /* Separators and unit names follow the user locale: caps >= 32 always fit and only digits are hashed,
             * caps <= 3 never fit (shortest text is "0 KB"), so whether a cap in between fits is never logged. */
            static const UINT kCap[4] = { 64, 32, 1, 3 };
            WCHAR buf[64];
            wmemset(buf, L'#', 64);
            LONGLONG val = kSz[c % 8] + (LONGLONG)((c >> 3) % 2 ? a : 0);
            WCHAR *r = op == 11 ? p_StrFormatByteSizeW(val, buf, kCap[b % 4]) : p_StrFormatKBSizeW(val, buf, kCap[b % 4]);
            char dig[64];
            size_t nd = 0;
            for (size_t i = 0; r && kCap[b % 4] >= 32 && i < 64 && buf[i]; i++)
                if (buf[i] >= L'0' && buf[i] <= L'9') dig[nd++] = (char)buf[i];
            snprintf(v, sizeof(v), "%s:%u:%lld:%u:%d:%08X", op == 11 ? "bytesize" : "kbsize", c % 8, (long long)val, kCap[b % 4],
                     r ? (int)(r == buf) : -1, fnv(dig, nd));
        }
        emit(k, v, "0", "-");
        STEP_END(k)
    }
}

/* =========================================================================
 * DOMAIN 2: Winsock options, IOCTLs and loopback flows (200 steps)
 * ========================================================================= */
static int (WINAPI *p_WSAStartup)(WORD, WSADATA *);
static int (WINAPI *p_WSACleanup)(void);
static int (WINAPI *p_WSAGetLastError)(void);
static void (WINAPI *p_WSASetLastError)(int);
static SOCKET (WINAPI *p_socket)(int, int, int);
static int (WINAPI *p_closesocket)(SOCKET);
static int (WINAPI *p_setsockopt)(SOCKET, int, int, const char *, int);
static int (WINAPI *p_getsockopt)(SOCKET, int, int, char *, int *);
static int (WINAPI *p_ioctlsocket)(SOCKET, long, u_long *);
static int (WINAPI *p_WSAIoctl)(SOCKET, DWORD, void *, DWORD, void *, DWORD, DWORD *, void *, void *);
static int (WINAPI *p_bind)(SOCKET, const struct sockaddr *, int);
static int (WINAPI *p_getsockname)(SOCKET, struct sockaddr *, int *);
static int (WINAPI *p_listen)(SOCKET, int);
static SOCKET (WINAPI *p_accept)(SOCKET, struct sockaddr *, int *);
static int (WINAPI *p_connect)(SOCKET, const struct sockaddr *, int);
static int (WINAPI *p_send)(SOCKET, const char *, int, int);
static int (WINAPI *p_recv)(SOCKET, char *, int, int);
static int (WINAPI *p_sendto)(SOCKET, const char *, int, int, const struct sockaddr *, int);
static int (WINAPI *p_recvfrom)(SOCKET, char *, int, int, struct sockaddr *, int *);
static int (WINAPI *p_shutdown)(SOCKET, int);
static int (WINAPI *p_select)(int, fd_set *, fd_set *, fd_set *, const struct timeval *);

#define WS_SLOTS 4
static struct {
    struct { SOCKET s; int af, type, bound; } sl[WS_SLOTS];
} S2;

static int ws_err(int r) { return r == SOCKET_ERROR ? p_WSAGetLastError() : 0; }

/* Readiness wait on one socket; never logs timing, only ready/not ready. */
static int ws_wait(SOCKET s, int wr, int ms)
{
    fd_set fs;
    struct timeval tv;
    fs.fd_count = 1;
    fs.fd_array[0] = s;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    return p_select(0, wr ? NULL : &fs, wr ? &fs : NULL, NULL, &tv) == 1;
}

static int ws_loop_addr(int af, struct sockaddr_storage *ss)
{
    memset(ss, 0, sizeof(*ss));
    if (af == AF_INET6) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)ss;
        a6->sin6_family = AF_INET6;
        a6->sin6_addr.s6_addr[15] = 1;
        return (int)sizeof(*a6);
    }
    struct sockaddr_in *a4 = (struct sockaddr_in *)ss;
    a4->sin_family = AF_INET;
    a4->sin_addr.s_addr = 0x0100007Fu; /* 127.0.0.1, little-endian hosts only */
    return (int)sizeof(*a4);
}

static void ws_close(int i)
{
    if (S2.sl[i].s != INVALID_SOCKET) p_closesocket(S2.sl[i].s);
    S2.sl[i].s = INVALID_SOCKET;
    S2.sl[i].bound = 0;
}

static int ws_bind(int i)
{
    struct sockaddr_storage ss;
    int n = ws_loop_addr(S2.sl[i].af, &ss);
    int r = p_bind(S2.sl[i].s, (struct sockaddr *)&ss, n);
    if (r == 0) S2.sl[i].bound = 1;
    return r;
}

#define WS_OPTS 13
static const struct { int level, name; int len; } kWsOpt[WS_OPTS] = {
    { SOL_SOCKET, SO_REUSEADDR, 4 }, { SOL_SOCKET, SO_KEEPALIVE, 4 }, { SOL_SOCKET, SO_RCVBUF, 4 },
    { SOL_SOCKET, SO_SNDBUF, 4 }, { SOL_SOCKET, SO_RCVTIMEO, 4 }, { SOL_SOCKET, SO_SNDTIMEO, 4 },
    { SOL_SOCKET, SO_LINGER, 4 }, { IPPROTO_TCP, TCP_NODELAY, 4 }, { IPPROTO_IPV6, IPV6_V6ONLY, 4 },
    { SOL_SOCKET, SO_BROADCAST, 4 }, { SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 4 }, { SOL_SOCKET, SO_DONTLINGER, 4 },
    { SOL_SOCKET, SO_OOBINLINE, 4 } };
static const int32_t kWsVal[8] = { 0, 1, 4096, 65536, 1 << 20, -1, 7, 1000 };

/* getsockopt into a sentinel-filled buffer; the logged value includes untouched sentinel bytes. */
static void ws_get(SOCKET s, int level, int name, int len, char *o, size_t on)
{
    unsigned char buf[8];
    int ol = len;
    memset(buf, 0xA5, sizeof(buf));
    p_WSASetLastError(0);
    int r = p_getsockopt(s, level, name, len < 0 ? NULL : (char *)buf, &ol);
    uint32_t val;
    memcpy(&val, buf, 4);
    snprintf(o, on, "%d/%d/%d/%08X", r, ws_err(r), r == 0 ? ol : -9, r == 0 ? val : 0u);
}

static void ws_tcp_flow(int af, uint32_t b, uint32_t c, char *v, size_t vn)
{
    SOCKET L = p_socket(af, SOCK_STREAM, 0), C = INVALID_SOCKET, A = INVALID_SOCKET;
    struct sockaddr_storage ss;
    int n = ws_loop_addr(af, &ss), sl = (int)sizeof(ss);
    int st = 0, conn = 0, acc = 0, peek = -9, got = -9, fin = -9, back = -9, nodelay = -9, fionread = -9;
    uint32_t h = 0;
    char data[200], buf[256];
    int dn = (int)(1 + b % 199);
    fill_bytes((BYTE *)data, (size_t)dn, c);
    if (L == INVALID_SOCKET) { snprintf(v, vn, "tcp:%d:nosock:%d", af, p_WSAGetLastError()); return; }
    st = p_bind(L, (struct sockaddr *)&ss, n) == 0 && p_listen(L, 2) == 0 &&
         p_getsockname(L, (struct sockaddr *)&ss, &sl) == 0;
    if (st) C = p_socket(af, SOCK_STREAM, 0);
    if (C != INVALID_SOCKET) {
        u_long nb = 1;
        p_ioctlsocket(C, (long)FIONBIO, &nb);
        int r = p_connect(C, (struct sockaddr *)&ss, sl);
        conn = (r == 0 || p_WSAGetLastError() == WSAEWOULDBLOCK) && ws_wait(C, 1, 3000);
        nb = 0;
        p_ioctlsocket(C, (long)FIONBIO, &nb);
    }
    if (conn && ws_wait(L, 0, 3000)) { A = p_accept(L, NULL, NULL); acc = A != INVALID_SOCKET; }
    if (acc) {
        int one = 1, ol = 4, nd = 0;
        p_setsockopt(C, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, 4);
        nodelay = p_getsockopt(C, IPPROTO_TCP, TCP_NODELAY, (char *)&nd, &ol) == 0 ? (nd != 0) : -1;
        if (p_send(C, data, dn, 0) == dn && ws_wait(A, 0, 3000)) {
            u_long q = 0;
            /* Small loopback sends arrive as one segment: FIONREAD is the full count once readable. */
            fionread = p_ioctlsocket(A, (long)FIONREAD, &q) == 0 ? (int)q : -1;
            peek = p_recv(A, buf, (int)(c % 32) + 1, MSG_PEEK);
            got = p_recv(A, buf, sizeof(buf), 0);
            h = got > 0 ? fnv(buf, (size_t)got) : 0;
        }
        if (p_shutdown(C, SD_SEND) == 0 && ws_wait(A, 0, 3000)) fin = p_recv(A, buf, sizeof(buf), 0);
        if (p_send(A, data, dn / 2 + 1, 0) > 0 && ws_wait(C, 0, 3000)) back = p_recv(C, buf, sizeof(buf), 0);
    }
    if (A != INVALID_SOCKET) p_closesocket(A);
    if (C != INVALID_SOCKET) p_closesocket(C);
    p_closesocket(L);
    snprintf(v, vn, "tcp:%d:%d:%d:%d:%d:%d:%d:%d:%08X:%d:%d:%d", af, dn, st, conn, acc, nodelay, fionread, peek, h,
             got == dn, fin, back);
}

/* UDP datagram from slot a to slot b (or itself): drain, send, wait, FIONREAD, MSG_PEEK, recv. */
static void ws_udp(int ia, int ib, uint32_t c, char *v, size_t vn)
{
    char data[256], buf[512];
    int dn = (int)(c % 201), pk = (int)((c >> 8) % 3 == 0 ? 4 : 512);
    fill_bytes((BYTE *)data, (size_t)dn, c);
    if (S2.sl[ia].s == INVALID_SOCKET || S2.sl[ia].type != SOCK_DGRAM) { snprintf(v, vn, "udp_nope:%d", ia); return; }
    if (S2.sl[ib].s == INVALID_SOCKET || S2.sl[ib].type != SOCK_DGRAM || S2.sl[ib].af != S2.sl[ia].af) ib = ia;
    int br = S2.sl[ib].bound ? 0 : ws_err(ws_bind(ib));
    struct sockaddr_storage to, from;
    int tl = (int)sizeof(to), fl = (int)sizeof(from);
    if (!S2.sl[ib].bound || p_getsockname(S2.sl[ib].s, (struct sockaddr *)&to, &tl) != 0) {
        snprintf(v, vn, "udp_unbound:%d:%d:%d", ia, ib, br);
        return;
    }
    SOCKET R = S2.sl[ib].s;
    int drained = 0;
    while (drained < 8 && ws_wait(R, 0, 0)) { p_recvfrom(R, buf, sizeof(buf), 0, NULL, NULL); drained++; }
    int sr = p_sendto(S2.sl[ia].s, data, dn, 0, (struct sockaddr *)&to, tl);
    int se = ws_err(sr), rdy = 0, pr = -9, pe = 0, rr = -9, re = 0, fam = -1, fio = -9;
    uint32_t h = 0;
    if (sr == dn && (rdy = ws_wait(R, 0, 2000))) {
        u_long q = 0;
        fio = p_ioctlsocket(R, (long)FIONREAD, &q) == 0 ? (int)q : -1;
        pr = p_recvfrom(R, buf, pk, MSG_PEEK, NULL, NULL);
        pe = ws_err(pr);
        rr = p_recvfrom(R, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
        re = ws_err(rr);
        if (rr >= 0) { h = fnv(buf, (size_t)rr); fam = from.ss_family; }
    }
    snprintf(v, vn, "udp:%d:%d:%d:%d:%d/%d:%d:%d:%d/%d:%d/%d:%08X:%d:%d", ia, ib, S2.sl[ia].af, dn, sr, se, rdy, fio, pr, pe,
             rr, re, h, rr == dn && h == fnv(data, (size_t)dn), fam);
}

static void fuzz_ws2_opt(void)
{
    static const GUID kExtGuid[5] = {
        { 0xb5367df1, 0xcbac, 0x11cf, { 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48, 0xa1, 0x92 } }, /* AcceptEx */
        { 0x25a207b9, 0xddf3, 0x4660, { 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e } }, /* ConnectEx */
        { 0xa441e712, 0x754f, 0x43ca, { 0x84, 0xa7, 0x0d, 0xee, 0x44, 0xcf, 0x60, 0x6d } }, /* WSASendMsg */
        { 0xf689d7c8, 0x6f1f, 0x436b, { 0x8a, 0x53, 0xe5, 0x4f, 0xe3, 0x51, 0xc3, 0x22 } }, /* WSARecvMsg */
        { 0x12345678, 0x1234, 0x1234, { 1, 2, 3, 4, 5, 6, 7, 8 } } };
    const uint64_t seed = 0x5753325F4F505453ULL;
    HMODULE ws = LoadLibraryA("ws2_32.dll");
    LOAD(ws, WSAStartup); LOAD(ws, WSACleanup); LOAD(ws, WSAGetLastError); LOAD(ws, WSASetLastError); LOAD(ws, socket);
    LOAD(ws, closesocket); LOAD(ws, setsockopt); LOAD(ws, getsockopt); LOAD(ws, ioctlsocket); LOAD(ws, WSAIoctl);
    LOAD(ws, bind); LOAD(ws, getsockname); LOAD(ws, listen); LOAD(ws, accept); LOAD(ws, connect); LOAD(ws, send);
    LOAD(ws, recv); LOAD(ws, sendto); LOAD(ws, recvfrom); LOAD(ws, shutdown); LOAD(ws, select);
    int ok = p_WSAStartup && p_WSACleanup && p_WSAGetLastError && p_WSASetLastError && p_socket && p_closesocket &&
             p_setsockopt && p_getsockopt && p_ioctlsocket && p_WSAIoctl && p_bind && p_getsockname && p_listen &&
             p_accept && p_connect && p_send && p_recv && p_sendto && p_recvfrom && p_shutdown && p_select;
    WSADATA wd;
    int wr = ok ? p_WSAStartup(MAKEWORD(2, 2), &wd) : -1;
    if (wr != 0) ok = 0;
    for (int i = 0; i < WS_SLOTS; i++) S2.sl[i].s = INVALID_SOCKET;
    printf("# ws2: startup=%d ver=%04X\n", wr, wr == 0 ? (unsigned)wd.wVersion : 0u);

    for (int step = 0; step < 200; step++) {
        char k[40], v[220], o1[48], o2[48];
        snprintf(k, sizeof(k), "fuzz.ws2_opt.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(15), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        int si = (int)(a % WS_SLOTS);
        SOCKET s = S2.sl[si].s;
        if (op == 0 || (s == INVALID_SOCKET && op != 9 && op != 11)) {
            static const int kAf[8] = { AF_INET, AF_INET6, AF_INET, AF_INET6, AF_INET, AF_INET6, AF_INET, 99 };
            static const int kTy[8] = { SOCK_DGRAM, SOCK_STREAM, SOCK_DGRAM, SOCK_STREAM, SOCK_DGRAM, SOCK_DGRAM, SOCK_STREAM, 99 };
            int af = kAf[b % 8], ty = kTy[(b >> 3) % 8], pr = 0;
            uint32_t pm = (b >> 6) % 8;
            if (pm == 4) pr = ty == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP;
            else if (pm == 5) pr = ty == SOCK_STREAM ? IPPROTO_UDP : IPPROTO_TCP;
            ws_close(si);
            p_WSASetLastError(0);
            S2.sl[si].s = p_socket(af, ty, pr);
            int e = S2.sl[si].s == INVALID_SOCKET ? p_WSAGetLastError() : 0;
            S2.sl[si].af = af; S2.sl[si].type = ty;
            snprintf(v, sizeof(v), "socket:%d:%d:%d:%d:%d:%d", si, af, ty, pr, S2.sl[si].s != INVALID_SOCKET, e);
        } else if (op <= 3) {
            uint32_t oi = b % WS_OPTS;
            int32_t val = kWsVal[c % 8];
            char vb[8];
            int ol = kWsOpt[oi].len;
            uint32_t lm = (c >> 3) % 6;
            if (lm == 4) ol = 1;
            else if (lm == 5) ol = 0;
            if (kWsOpt[oi].name == SO_LINGER) { u_short lg[2] = { (u_short)(val != 0), (u_short)(c % 30) }; memcpy(vb, lg, 4); }
            else memcpy(vb, &val, 4);
            p_WSASetLastError(0);
            int r = p_setsockopt(s, kWsOpt[oi].level, kWsOpt[oi].name, vb, ol);
            int e = ws_err(r);
            ws_get(s, kWsOpt[oi].level, kWsOpt[oi].name, 8, o1, sizeof(o1));
            snprintf(v, sizeof(v), "setopt:%d:%d:%d:%u:%ld:%d:%d/%d:%s", si, S2.sl[si].af, S2.sl[si].type, oi, (long)val, ol, r, e, o1);
        } else if (op == 4) {
            static const int kRo[6][2] = { { SOL_SOCKET, SO_TYPE }, { SOL_SOCKET, SO_ERROR }, { SOL_SOCKET, SO_ACCEPTCONN },
                                           { SOL_SOCKET, SO_MAX_MSG_SIZE }, { 0x7777, 1 }, { SOL_SOCKET, 0x7777 } };
            static const int kLen[5] = { 8, 4, 2, 0, -1 };
            uint32_t ri = b % 6, li = c % 5;
            ws_get(s, kRo[ri][0], kRo[ri][1], kLen[li], o1, sizeof(o1));
            snprintf(v, sizeof(v), "getopt:%d:%d:%d:%u:%d:%s", si, S2.sl[si].af, S2.sl[si].type, ri, kLen[li], o1);
        } else if (op == 5) {
            static const long kCmd[3] = { (long)FIONBIO, (long)FIONREAD, 0x7FFF1234 };
            uint32_t ci = c % 3;
            u_long arg = (b % 2);
            p_WSASetLastError(0);
            int r = p_ioctlsocket(s, kCmd[ci], &arg);
            snprintf(v, sizeof(v), "ioctl:%d:%d:%u:%u:%d:%d:%lu", si, S2.sl[si].type, ci, b % 2, r, ws_err(r),
                     ci == 1 && r == 0 ? (unsigned long)arg : 0ul);
        } else if (op == 6) {
            void *fp = NULL;
            DWORD got = 0xABCD;
            uint32_t gi = b % 5;
            DWORD outn = c % 4 == 0 ? 2 : (DWORD)sizeof(fp);
            p_WSASetLastError(0);
            int r = p_WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, (void *)&kExtGuid[gi], c % 7 == 0 ? 4 : sizeof(GUID), &fp,
                               outn, &got, NULL, NULL);
            snprintf(v, sizeof(v), "extfn:%d:%d:%d:%u:%lu:%d:%d:%lu:%d", si, S2.sl[si].af, S2.sl[si].type, gi,
                     (unsigned long)outn, r, ws_err(r), r == 0 ? (unsigned long)got : 0ul, fp != NULL);
        } else if (op == 7) {
            int was = S2.sl[si].bound;
            p_WSASetLastError(0);
            int r = ws_bind(si);
            struct sockaddr_storage nm;
            int nl = (int)sizeof(nm);
            int g = p_getsockname(s, (struct sockaddr *)&nm, &nl);
            int portset = g == 0 && (nm.ss_family == AF_INET ? ((struct sockaddr_in *)&nm)->sin_port != 0
                                                             : ((struct sockaddr_in6 *)&nm)->sin6_port != 0);
            snprintf(v, sizeof(v), "bind:%d:%d:%d:%d:%d:%d:%d:%d", si, S2.sl[si].af, was, r, ws_err(r), g, g == 0 ? nm.ss_family : -1,
                     portset);
        } else if (op == 8 || op == 12) {
            ws_udp(si, (int)(b % WS_SLOTS), c, v, sizeof(v));
        } else if (op == 9) {
            ws_tcp_flow(b % 3 == 0 ? AF_INET6 : AF_INET, b, c, v, sizeof(v));
        } else if (op == 10) {
            static const int kHow[4] = { SD_RECEIVE, SD_SEND, SD_BOTH, 7 };
            p_WSASetLastError(0);
            int r = p_shutdown(s, kHow[c % 4]);
            snprintf(v, sizeof(v), "shutdown:%d:%d:%d:%d:%d", si, S2.sl[si].type, c % 4, r, ws_err(r));
        } else if (op == 11) {
            /* Close, then reuse the stale value at once (WSAENOTSOCK) and probe INVALID_SOCKET. */
            int had = s != INVALID_SOCKET;
            int r1 = had ? p_closesocket(s) : -9;
            int r2 = had ? p_closesocket(s) : -9;
            int e2 = had ? ws_err(r2) : 0;
            S2.sl[si].s = INVALID_SOCKET;
            S2.sl[si].bound = 0;
            ws_get(INVALID_SOCKET, SOL_SOCKET, SO_TYPE, 4, o1, sizeof(o1));
            snprintf(v, sizeof(v), "close:%d:%d:%d:%d/%d:%s", si, had, r1, r2, e2, o1);
        } else {
            /* Misuse on a live socket: NULL optval, oversize optlen, IPv4 option on IPv6 and back. */
            uint32_t mi = c % 4;
            int r, e;
            int32_t one = 1;
            static char big[4096] = { 1 };
            p_WSASetLastError(0);
            if (mi == 0) r = p_setsockopt(s, SOL_SOCKET, SO_RCVBUF, NULL, 4);
            else if (mi == 1) r = p_setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, big, (int)sizeof(big));
            else if (mi == 2) r = p_setsockopt(s, IPPROTO_IP, IP_TTL, (const char *)&one, 4);
            else r = p_setsockopt(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS, (const char *)&one, 4);
            e = ws_err(r);
            if (mi >= 2) ws_get(s, mi == 2 ? IPPROTO_IP : IPPROTO_IPV6, mi == 2 ? IP_TTL : IPV6_UNICAST_HOPS, 4, o2, sizeof(o2));
            else snprintf(o2, sizeof(o2), "-");
            snprintf(v, sizeof(v), "misuse:%d:%d:%d:%u:%d:%d:%s", si, S2.sl[si].af, S2.sl[si].type, mi, r, e, o2);
        }
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (ok) {
        for (int i = 0; i < WS_SLOTS; i++) ws_close(i);
        p_WSACleanup();
    }
}

/* =========================================================================
 * DOMAIN 3: mailslots + overlapped file I/O, scatter/gather (200 steps)
 * ========================================================================= */
static BOOL (WINAPI *p_GetOverlappedResultEx)(HANDLE, OVERLAPPED *, DWORD *, DWORD, BOOL);
static BOOL (WINAPI *p_CancelIoEx)(HANDLE, OVERLAPPED *);
static BOOL (WINAPI *p_WriteFileGather)(HANDLE, FILE_SEGMENT_ELEMENT *, DWORD, DWORD *, OVERLAPPED *);
static BOOL (WINAPI *p_ReadFileScatter)(HANDLE, FILE_SEGMENT_ELEMENT *, DWORD, DWORD *, OVERLAPPED *);

#define MS_PAGE 4096
static struct {
    HANDLE srv, cli[2], fov, fnb, ev;
    unsigned gen;
    WCHAR name[96], fpath[MAX_PATH + 64];
    BYTE *pages; /* 4 pages, VirtualAlloc'd (page aligned) */
    BYTE buf[9000];
} S3;

static void ms_name(unsigned gen, WCHAR *out, size_t n)
{
    _snwprintf(out, n, L"\\\\.\\mailslot\\titania_sw70\\%lu_%u", (unsigned long)GetCurrentProcessId(), gen);
    out[n - 1] = 0;
}

static void ms_close_srv(void)
{
    for (int i = 0; i < 2; i++) { if (S3.cli[i] != INVALID_HANDLE_VALUE) CloseHandle(S3.cli[i]); S3.cli[i] = INVALID_HANDLE_VALUE; }
    if (S3.srv != INVALID_HANDLE_VALUE) CloseHandle(S3.srv);
    S3.srv = INVALID_HANDLE_VALUE;
}

/* Issue an overlapped transfer and wait for it: only the final outcome is logged (a regular file may
 * complete synchronously or report ERROR_IO_PENDING first, which Windows does not pin down). */
static void ms_ov_io(HANDLE h, int wr, void *buf, DWORD n, ULONGLONG off, DWORD *got, BOOL *ok, DWORD *err)
{
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.Offset = (DWORD)off;
    ov.OffsetHigh = (DWORD)(off >> 32);
    ov.hEvent = S3.ev;
    ResetEvent(S3.ev);
    SetLastError(GLE_SENTINEL);
    BOOL r = wr ? WriteFile(h, buf, n, NULL, &ov) : ReadFile(h, buf, n, NULL, &ov);
    DWORD e = r ? 0 : GetLastError();
    *got = 0;
    if (r || e == ERROR_IO_PENDING) {
        SetLastError(GLE_SENTINEL);
        r = GetOverlappedResult(h, &ov, got, TRUE);
        e = r ? 0 : GetLastError();
    }
    *ok = r;
    *err = e;
}

static void ms_scatter(uint32_t b, uint32_t c, char *v, size_t vn)
{
    FILE_SEGMENT_ELEMENT seg[4];
    uint32_t mode = c % 5, wr = (c >> 3) % 2;
    DWORD npages = 1 + b % 3, n = npages * MS_PAGE;
    ULONGLONG off = (ULONGLONG)((b >> 2) % 3) * MS_PAGE;
    memset(seg, 0, sizeof(seg));
    for (DWORD i = 0; i < npages; i++) seg[i].Alignment = (ULONGLONG)(ULONG_PTR)(S3.pages + i * MS_PAGE);
    if (mode == 1) seg[0].Alignment += 16; /* misaligned buffer */
    else if (mode == 2) n = 100;           /* size not a sector multiple */
    else if (mode == 3) off += 100;        /* offset not a sector multiple */
    if (S3.fnb == INVALID_HANDLE_VALUE) { snprintf(v, vn, "scatter_nofile:%u", mode); return; }
    if (wr) fill_bytes(S3.pages, (size_t)npages * MS_PAGE, b);
    else memset(S3.pages, 0, (size_t)npages * MS_PAGE);
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.Offset = (DWORD)off;
    ov.hEvent = S3.ev;
    ResetEvent(S3.ev);
    HANDLE h = mode == 4 ? S3.fov : S3.fnb; /* buffered handle: gather/scatter need FILE_FLAG_NO_BUFFERING */
    SetLastError(GLE_SENTINEL);
    BOOL r = wr ? p_WriteFileGather(h, seg, n, NULL, &ov) : p_ReadFileScatter(h, seg, n, NULL, &ov);
    DWORD e = r ? 0 : GetLastError(), got = 0;
    if (r || e == ERROR_IO_PENDING) {
        SetLastError(GLE_SENTINEL);
        r = GetOverlappedResult(h, &ov, &got, TRUE);
        e = r ? 0 : GetLastError();
    }
    snprintf(v, vn, "%s:%u:%lu:%lu:%llu:%d:%lu:%lu:%08X", wr ? "gather" : "scatter", mode, (unsigned long)npages,
             (unsigned long)n, (unsigned long long)off, r != 0, (unsigned long)e, (unsigned long)got,
             r && !wr ? fnv(S3.pages, got) : 0u);
}

static void fuzz_mailslot_io(void)
{
    const uint64_t seed = 0x4D41494C534C4F54ULL;
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    LOAD(k32, GetOverlappedResultEx); LOAD(k32, CancelIoEx); LOAD(k32, WriteFileGather); LOAD(k32, ReadFileScatter);
    int ok = p_GetOverlappedResultEx && p_CancelIoEx && p_WriteFileGather && p_ReadFileScatter;
    memset(&S3, 0, sizeof(S3));
    S3.srv = S3.cli[0] = S3.cli[1] = S3.fov = S3.fnb = INVALID_HANDLE_VALUE;
    S3.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    S3.pages = (BYTE *)VirtualAlloc(NULL, 4 * MS_PAGE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    tmp_path(S3.fpath, MAX_PATH + 64, L"ov.dat");
    if (ok) {
        S3.fov = CreateFileW(S3.fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
        S3.fnb = CreateFileW(S3.fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                             FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED, NULL);
        ms_name(S3.gen, S3.name, 96);
        S3.srv = CreateMailslotW(S3.name, 0, 0, NULL);
    }
    printf("# mailslot: setup=%d,%d,%d\n", S3.fov != INVALID_HANDLE_VALUE, S3.fnb != INVALID_HANDLE_VALUE,
           S3.srv != INVALID_HANDLE_VALUE);

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.mailslot_io.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(15), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok || !S3.ev || !S3.pages || S3.fov == INVALID_HANDLE_VALUE) { emit(k, ok ? "nosetup" : "noapi", "0", "-"); continue; }
        DWORD gle = 0;
        uint32_t ci = a % 2;
        if (op == 0) {
            static const DWORD kMax[3] = { 0, 64, 424 };
            static const DWORD kTo[2] = { 0, 5 };
            ms_close_srv();
            S3.gen++;
            ms_name(S3.gen, S3.name, 96);
            SetLastError(GLE_SENTINEL);
            S3.srv = CreateMailslotW(S3.name, kMax[b % 3], kTo[c % 2], NULL);
            gle = S3.srv == INVALID_HANDLE_VALUE ? GetLastError() : 0;
            snprintf(v, sizeof(v), "create:%lu:%lu:%d", (unsigned long)kMax[b % 3], (unsigned long)kTo[c % 2],
                     S3.srv != INVALID_HANDLE_VALUE);
        } else if (op == 1) {
            WCHAR nm[96];
            uint32_t mode = c % 4;
            if (mode == 1) ms_name(S3.gen + 1000, nm, 96); /* never created */
            else wcscpy(nm, S3.name);
            if (S3.cli[ci] != INVALID_HANDLE_VALUE) CloseHandle(S3.cli[ci]);
            SetLastError(GLE_SENTINEL);
            S3.cli[ci] = CreateFileW(nm, mode == 2 ? GENERIC_READ : GENERIC_WRITE, FILE_SHARE_READ | (mode == 3 ? FILE_SHARE_WRITE : 0),
                                     NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            gle = S3.cli[ci] == INVALID_HANDLE_VALUE ? GetLastError() : 0;
            snprintf(v, sizeof(v), "open:%u:%u:%d", ci, mode, S3.cli[ci] != INVALID_HANDLE_VALUE);
        } else if (op == 2 || op == 3) {
            DWORD n = (b % 8 == 0) ? 0 : (b % 8 == 1 ? 500 : b % 120), wrote = 0xABCD;
            fill_bytes(S3.buf, n, c);
            int opened = S3.cli[ci] == INVALID_HANDLE_VALUE;
            if (opened) /* no client yet: open one first (logged as the "opened" flag) */
                S3.cli[ci] = CreateFileW(S3.name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            HANDLE h = S3.cli[ci];
            SetLastError(GLE_SENTINEL);
            BOOL r = WriteFile(h, S3.buf, n, &wrote, NULL);
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "write:%u:%d:%d:%lu:%d:%lu", ci, opened, h != INVALID_HANDLE_VALUE, (unsigned long)n, r != 0,
                     r ? (unsigned long)wrote : 0ul);
        } else if (op == 4) {
            DWORD mx = 1, nx = 1, cnt = 1, to = 1;
            HANDLE h = c % 5 == 0 ? S3.cli[ci] : S3.srv;
            SetLastError(GLE_SENTINEL);
            BOOL r = GetMailslotInfo(h, c % 7 == 1 ? NULL : &mx, &nx, &cnt, &to);
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "info:%d:%d:%lu:%ld:%lu:%lu", c % 5 == 0, r != 0, r ? (unsigned long)mx : 0ul,
                     r ? (long)(int32_t)nx : 0L, r ? (unsigned long)cnt : 0ul, r ? (unsigned long)to : 0ul);
        } else if (op == 5) {
            static const DWORD kTo[3] = { 0, 1, 5 };
            HANDLE h = c % 6 == 0 ? S3.cli[ci] : S3.srv;
            SetLastError(GLE_SENTINEL);
            BOOL r = SetMailslotInfo(h, kTo[b % 3]);
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "setinfo:%d:%lu:%d", c % 6 == 0, (unsigned long)kTo[b % 3], r != 0);
        } else if (op == 6 || op == 7) {
            static const DWORD kCap[4] = { 0, 8, 120, 1024 };
            DWORD got = 0xABCD, cap = kCap[b % 4];
            memset(S3.buf, 0, 1024);
            SetLastError(GLE_SENTINEL);
            BOOL r = ReadFile(S3.srv, S3.buf, cap, &got, NULL);
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "read:%lu:%d:%lu:%08X", (unsigned long)cap, r != 0, r ? (unsigned long)got : 0ul,
                     r ? fnv(S3.buf, got) : 0u);
        } else if (op == 8 || op == 9) {
            static const ULONGLONG kOff[5] = { 0, 4096, 3, 70000, 1u << 20 };
            DWORD n = op == 8 ? 1 + b % 8192 : b % 8192, got;
            BOOL r;
            ULONGLONG off = kOff[c % 5];
            if (op == 8) fill_bytes(S3.buf, n, c);
            else memset(S3.buf, 0, n);
            ms_ov_io(S3.fov, op == 8, S3.buf, n, off, &got, &r, &gle);
            snprintf(v, sizeof(v), "ov_%s:%lu:%llu:%d:%lu:%08X", op == 8 ? "write" : "read", (unsigned long)n,
                     (unsigned long long)off, r != 0, (unsigned long)got, r && op == 9 ? fnv(S3.buf, got) : 0u);
        } else if (op == 10) {
            /* Hand-made OVERLAPPED states: pending (event clear), success, EOF, error. */
            static const ULONG_PTR kSt[4] = { 0x103 /* STATUS_PENDING */, 0, 0xC0000011 /* END_OF_FILE */,
                                              0xC0000022 /* ACCESS_DENIED */ };
            OVERLAPPED ov;
            DWORD got = 0xABCD, to = (c >> 2) % 2 ? 10 : 0;
            memset(&ov, 0, sizeof(ov));
            ov.Internal = kSt[c % 4];
            ov.InternalHigh = 42;
            ov.hEvent = S3.ev;
            /* Only the pending state may block: there the event stays clear and every wait is bounded. */
            if (c % 4) SetEvent(S3.ev);
            else ResetEvent(S3.ev);
            SetLastError(GLE_SENTINEL);
            BOOL r = (b % 2) ? p_GetOverlappedResultEx(S3.fov, &ov, &got, to, FALSE)
                             : GetOverlappedResult(S3.fov, &ov, &got, c % 4 == 0 ? FALSE : TRUE);
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "ovres:%u:%u:%lu:%d:%lu", b % 2, c % 4, (unsigned long)to, r != 0, (unsigned long)got);
        } else if (op == 11) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            uint32_t m = c % 4;
            HANDLE h = m == 3 ? S3.srv : S3.fov;
            SetLastError(GLE_SENTINEL);
            BOOL r = m == 0 ? CancelIo(h) : p_CancelIoEx(h, m == 2 ? &ov : NULL);
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "cancel:%u:%d", m, r != 0);
        } else if (op == 12 || op == 13) {
            ms_scatter(b, c, v, sizeof(v));
        } else {
            /* Direction misuse: read through a client, write through the server. */
            DWORD got = 0xABCD;
            uint32_t m = c % 2;
            HANDLE h = m ? S3.srv : S3.cli[ci];
            SetLastError(GLE_SENTINEL);
            BOOL r = m ? WriteFile(h, "x", 1, &got, NULL) : ReadFile(h, S3.buf, 16, &got, NULL);
            gle = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "misuse:%u:%d:%d", m, h != INVALID_HANDLE_VALUE, r != 0);
        }
        emit_gle(k, v, gle);
        STEP_END(k)
    }
    ms_close_srv();
    if (S3.fnb != INVALID_HANDLE_VALUE) CloseHandle(S3.fnb);
    if (S3.fov != INVALID_HANDLE_VALUE) CloseHandle(S3.fov);
    DeleteFileW(S3.fpath);
    if (S3.ev) CloseHandle(S3.ev);
    if (S3.pages) VirtualFree(S3.pages, 0, MEM_RELEASE);
}

/* =========================================================================
 * DOMAIN 4: NtQuery/NtSetInformationFile + NtQueryVolumeInformationFile (200 steps)
 * ========================================================================= */
typedef struct { union { LONG st; void *p; } u; ULONG_PTR info; } SW_IOSB;
static LONG (WINAPI *p_NtQueryInformationFile)(HANDLE, SW_IOSB *, void *, ULONG, int);
static LONG (WINAPI *p_NtSetInformationFile)(HANDLE, SW_IOSB *, void *, ULONG, int);
static LONG (WINAPI *p_NtQueryVolumeInformationFile)(HANDLE, SW_IOSB *, void *, ULONG, int);

typedef struct { LARGE_INTEGER c, a, w, ch; ULONG attr; } NT_BASIC; /* 40 bytes with tail padding */
typedef struct { LARGE_INTEGER alloc, eof; ULONG links; BOOLEAN delpend, dir; } NT_STD;
typedef struct { LARGE_INTEGER c, a, w, ch, alloc, eof; ULONG attr; } NT_NETOPEN;
_Static_assert(sizeof(NT_BASIC) == 40 && sizeof(NT_STD) == 24 && sizeof(NT_NETOPEN) == 56, "NT info struct ABI");

static struct {
    HANDLE file, dir, ev;
    WCHAR dpath[MAX_PATH + 64], fpath[MAX_PATH + 80], suffix[80];
    BYTE buf[1024];
} S4;

#define NT_FIXED_WT 0x01D5C03669B80000LL /* 2020-01-01T00:00:00Z */

static HANDLE nt_handle(uint32_t sel)
{
    switch (sel % 8) {
    case 0: case 1: case 2: case 3: return S4.file;
    case 4: case 5: return S4.dir;
    case 6: return S4.ev;
    default: return BOGUS_HANDLE;
    }
}

static const char *nt_hname(uint32_t sel) { static const char *const n[4] = { "f", "d", "e", "x" };
    sel %= 8; return n[sel < 4 ? 0 : sel < 6 ? 1 : sel == 6 ? 2 : 3]; }

/* Class-specific invariants only: never times, file ids, allocation sizes or names. */
static void nt_desc(int cls, LONG st, const BYTE *b, ULONG len, char *o, size_t on)
{
    if (st < 0 && st != (LONG)0x80000005) { snprintf(o, on, "-"); return; }
    switch (cls) {
    case 4: {
        NT_BASIC x; memset(&x, 0, sizeof(x)); memcpy(&x, b, len < sizeof(x) ? len : sizeof(x));
        snprintf(o, on, "attr=%lX:t=%d%d%d%d", (unsigned long)x.attr, x.c.QuadPart != 0, x.a.QuadPart != 0, x.w.QuadPart != 0,
                 x.ch.QuadPart != 0);
        break;
    }
    case 5: {
        NT_STD x; memset(&x, 0, sizeof(x)); memcpy(&x, b, len < sizeof(x) ? len : sizeof(x));
        snprintf(o, on, "eof=%lld:links=%lu:del=%u:dir=%u", (long long)x.eof.QuadPart, (unsigned long)x.links, x.delpend, x.dir);
        break;
    }
    case 6: { LONGLONG id; memcpy(&id, b, 8); snprintf(o, on, "id_nonzero=%d", id != 0); break; }
    case 7: case 8: case 16: { ULONG u; memcpy(&u, b, 4); snprintf(o, on, "v=%lX", (unsigned long)u); break; }
    case 14: { LONGLONG p; memcpy(&p, b, 8); snprintf(o, on, "pos=%lld", (long long)p); break; }
    case 17: { ULONG u; memcpy(&u, b, 4); snprintf(o, on, "align_ok=%d", u <= 511); break; }
    case 9: {
        ULONG nl; memcpy(&nl, b, 4);
        size_t sl = wcslen(S4.suffix) * sizeof(WCHAR), have = len > 4 ? len - 4 : 0;
        int match = -1;
        if (st >= 0 && nl <= have && nl >= sl) {
            WCHAR tail[80];
            memcpy(tail, b + 4 + nl - sl, sl);
            tail[sl / sizeof(WCHAR)] = 0;
            match = _wcsicmp(tail, S4.suffix) == 0;
        }
        snprintf(o, on, "name_even=%d:suffix=%d", nl % 2 == 0, match);
        break;
    }
    case 35: { ULONG u[2]; memcpy(u, b, 8); snprintf(o, on, "attr=%lX:tag=%lX", (unsigned long)u[0], (unsigned long)u[1]); break; }
    case 34: {
        NT_NETOPEN x; memset(&x, 0, sizeof(x)); memcpy(&x, b, len < sizeof(x) ? len : sizeof(x));
        snprintf(o, on, "attr=%lX:eof=%lld", (unsigned long)x.attr, (long long)x.eof.QuadPart);
        break;
    }
    default: snprintf(o, on, "?"); break;
    }
}

static void nt_query(uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    static const struct { int cls; ULONG size; } kQ[14] = {
        { 4, 40 }, { 5, 24 }, { 6, 8 }, { 7, 4 }, { 8, 4 }, { 14, 8 }, { 16, 4 }, { 17, 4 }, { 9, 4 + 520 },
        { 35, 8 }, { 34, 56 }, { 1, 64 }, { 0, 64 }, { 200, 64 } };
    uint32_t qi = b % 14, bm = (c >> 3) % 5;
    HANDLE h = nt_handle(a);
    ULONG len = kQ[qi].size;
    if (bm == 1) len = len > 1 ? len - 1 : 0;
    else if (bm == 2) len = 0;
    else if (bm == 3) len = kQ[qi].cls == 9 ? 6 : 512;
    SW_IOSB io;
    memset(&io, 0, sizeof(io));
    io.info = 0xABCD;
    memset(S4.buf, 0xCC, sizeof(S4.buf));
    LONG st = p_NtQueryInformationFile(h, &io, S4.buf, len, kQ[qi].cls);
    char d[96];
    nt_desc(kQ[qi].cls, st, S4.buf, len, d, sizeof(d));
    /* Information is a fixed size except for the name class (path length). */
    long info = kQ[qi].cls == 9 ? -2L : (long)io.info;
    snprintf(v, vn, "query:%s:%d:%u:%lu:%08lX:%ld:%s", nt_hname(a), kQ[qi].cls, bm, (unsigned long)len, (unsigned long)st,
             st >= 0 || st == (LONG)0x80000005 ? info : -1L, d);
}

static void nt_set(uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    HANDLE h = nt_handle(a);
    SW_IOSB io;
    memset(&io, 0, sizeof(io));
    uint32_t si = b % 8, x = c % 5;
    LONG st, st2 = 0x7FFFFFFF;
    char d[96] = "-";
    memset(S4.buf, 0, sizeof(S4.buf));
    if (si == 0) {
        static const LONGLONG kPos[5] = { 0, 10, 1LL << 33, -1, 4096 };
        memcpy(S4.buf, &kPos[x], 8);
        st = p_NtSetInformationFile(h, &io, S4.buf, 8, 14);
        st2 = p_NtQueryInformationFile(h, &io, S4.buf, 8, 14);
        nt_desc(14, st2, S4.buf, 8, d, sizeof(d));
    } else if (si == 1 || si == 2) {
        static const LONGLONG kSz[5] = { 0, 50, 100, 4096, 1 << 20 };
        memcpy(S4.buf, &kSz[x], 8);
        st = p_NtSetInformationFile(h, &io, S4.buf, 8, si == 1 ? 20 : 19);
        st2 = p_NtQueryInformationFile(h, &io, S4.buf, 24, 5);
        nt_desc(5, st2, S4.buf, 24, d, sizeof(d));
    } else if (si == 3) {
        static const ULONG kAttr[6] = { 0, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
                                        FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_SYSTEM,
                                        FILE_ATTRIBUTE_DIRECTORY };
        static const LONGLONG kWt[3] = { 0, NT_FIXED_WT, -1 };
        NT_BASIC bi;
        memset(&bi, 0, sizeof(bi));
        bi.attr = kAttr[(c >> 3) % 6];
        bi.w.QuadPart = kWt[x % 3];
        memcpy(S4.buf, &bi, sizeof(bi));
        st = p_NtSetInformationFile(h, &io, S4.buf, 40, 4);
        st2 = p_NtQueryInformationFile(h, &io, S4.buf, 40, 4);
        memcpy(&bi, S4.buf, sizeof(bi));
        snprintf(d, sizeof(d), "attr=%lX:wt_fixed=%d", st2 >= 0 ? (unsigned long)bi.attr : 0ul,
                 st2 >= 0 && bi.w.QuadPart == NT_FIXED_WT);
    } else if (si == 4) {
        static const ULONG kMode[5] = { 0, 0x4 /* SEQUENTIAL_ONLY */, 0x2 /* WRITE_THROUGH */, 0x20 /* SYNC_NONALERT */,
                                        0x1000 /* DELETE_ON_CLOSE */ };
        memcpy(S4.buf, &kMode[x], 4);
        st = p_NtSetInformationFile(h, &io, S4.buf, 4, 16);
        st2 = p_NtQueryInformationFile(h, &io, S4.buf, 4, 16);
        nt_desc(16, st2, S4.buf, 4, d, sizeof(d));
    } else if (si == 5) {
        /* Disposition: set delete pending, read it back, then clear it again. */
        BOOLEAN del = TRUE;
        NT_STD sd;
        st = p_NtSetInformationFile(h, &io, &del, 1, 13);
        st2 = p_NtQueryInformationFile(h, &io, S4.buf, 24, 5);
        memcpy(&sd, S4.buf, sizeof(sd));
        del = FALSE;
        LONG st3 = p_NtSetInformationFile(h, &io, &del, 1, 13);
        snprintf(d, sizeof(d), "del=%d:undo=%08lX", st2 >= 0 ? sd.delpend : -1, (unsigned long)st3);
    } else if (si == 6) {
        /* Not settable / short buffer / unknown class. */
        static const int kCls[5] = { 5, 6, 20, 0, 77 };
        static const ULONG kLen[5] = { 24, 8, 4, 8, 8 };
        st = p_NtSetInformationFile(h, &io, S4.buf, kLen[x], kCls[x]);
        snprintf(d, sizeof(d), "cls=%d:len=%lu", kCls[x], (unsigned long)kLen[x]);
    } else {
        static const struct { int cls; ULONG len; } kV[7] = { { 5, 12 + 64 }, { 4, 8 }, { 3, 24 }, { 1, 18 + 64 }, { 5, 8 },
                                                              { 0, 64 }, { 99, 64 } };
        uint32_t vi = x + (c >> 5) % 3; /* 0..6 */
        ULONG len = kV[vi].len;
        int cls = kV[vi].cls;
        memset(S4.buf, 0, sizeof(S4.buf));
        st = p_NtQueryVolumeInformationFile(h, &io, S4.buf, len, cls);
        if (st >= 0 && cls == 5) {
            ULONG at, mx;
            memcpy(&at, S4.buf, 4); memcpy(&mx, S4.buf + 4, 4);
            snprintf(d, sizeof(d), "vol:5:case_uni=%d:max255=%d", (at & 6) == 6, mx == 255);
        } else if (st >= 0 && cls == 4) {
            ULONG dt;
            memcpy(&dt, S4.buf, 4);
            snprintf(d, sizeof(d), "vol:4:type=%lu", (unsigned long)dt);
        } else snprintf(d, sizeof(d), "vol:%d:%lu", cls, (unsigned long)len);
        snprintf(v, vn, "volume:%s:%08lX:%s", nt_hname(a), (unsigned long)st, d);
        return;
    }
    snprintf(v, vn, "set:%s:%u:%u:%08lX:%08lX:%s", nt_hname(a), si, x, (unsigned long)st, (unsigned long)st2, d);
}

static void fuzz_nt_file_info(void)
{
    const uint64_t seed = 0x4E5446494C45494EULL;
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    LOAD(nt, NtQueryInformationFile); LOAD(nt, NtSetInformationFile); LOAD(nt, NtQueryVolumeInformationFile);
    int ok = p_NtQueryInformationFile && p_NtSetInformationFile && p_NtQueryVolumeInformationFile;
    memset(&S4, 0, sizeof(S4));
    S4.file = S4.dir = INVALID_HANDLE_VALUE;
    tmp_path(S4.dpath, MAX_PATH + 64, L"nt");
    _snwprintf(S4.fpath, MAX_PATH + 80, L"%ls\\f.dat", S4.dpath);
    S4.fpath[MAX_PATH + 79] = 0;
    _snwprintf(S4.suffix, 80, L"\\sw70_%lu_nt\\f.dat", (unsigned long)GetCurrentProcessId());
    S4.suffix[79] = 0;
    if (ok && CreateDirectoryW(S4.dpath, NULL)) {
        S4.file = CreateFileW(S4.fpath, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        S4.dir = CreateFileW(S4.dpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                             FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (S4.file != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            fill_bytes(S4.buf, 100, 7);
            WriteFile(S4.file, S4.buf, 100, &w, NULL);
        }
    }
    S4.ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    for (int step = 0; step < 200; step++) {
        char k[40], v[240];
        snprintf(k, sizeof(k), "fuzz.nt_file_info.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(5), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok || S4.file == INVALID_HANDLE_VALUE || S4.dir == INVALID_HANDLE_VALUE || !S4.ev) {
            emit(k, ok ? "nosetup" : "noapi", "0", "-");
            continue;
        }
        if (op <= 2) nt_query(a, b, c, v, sizeof(v));
        else nt_set(a, b, c, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S4.file != INVALID_HANDLE_VALUE) CloseHandle(S4.file);
    if (S4.dir != INVALID_HANDLE_VALUE) CloseHandle(S4.dir);
    if (S4.ev) CloseHandle(S4.ev);
    SetFileAttributesW(S4.fpath, FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(S4.fpath);
    SetFileAttributesW(S4.dpath, FILE_ATTRIBUTE_DIRECTORY);
    RemoveDirectoryW(S4.dpath);
}

/* =========================================================================
 * DOMAIN 5: ucrtbase formatting/conversion/path/sort/time edge cases (200 steps)
 * ========================================================================= */
typedef void (__cdecl *SW_IPH)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned, uintptr_t);
typedef int (__cdecl *SW_CMP)(void *, const void *, const void *);
static int (__cdecl *p___stdio_common_vsnprintf_s)(uint64_t, char *, size_t, size_t, const char *, void *, va_list);
static int (__cdecl *p___stdio_common_vsnwprintf_s)(uint64_t, wchar_t *, size_t, size_t, const wchar_t *, void *, va_list);
static double (__cdecl *p_strtod)(const char *, char **);
static double (__cdecl *p_wcstod)(const wchar_t *, wchar_t **);
static long long (__cdecl *p_strtoll)(const char *, char **, int);
static unsigned long long (__cdecl *p_wcstoull)(const wchar_t *, wchar_t **, int);
static int (__cdecl *p__splitpath_s)(const char *, char *, size_t, char *, size_t, char *, size_t, char *, size_t);
static int (__cdecl *p__wsplitpath_s)(const wchar_t *, wchar_t *, size_t, wchar_t *, size_t, wchar_t *, size_t, wchar_t *,
                                      size_t);
static int (__cdecl *p__makepath_s)(char *, size_t, const char *, const char *, const char *, const char *);
static int (__cdecl *p__wmakepath_s)(wchar_t *, size_t, const wchar_t *, const wchar_t *, const wchar_t *, const wchar_t *);
static void (__cdecl *p_qsort_s)(void *, size_t, size_t, SW_CMP, void *);
static void *(__cdecl *p_bsearch_s)(const void *, const void *, size_t, size_t, SW_CMP, void *);
static int (__cdecl *p__stricmp)(const char *, const char *);
static int (__cdecl *p__wcsnicmp)(const wchar_t *, const wchar_t *, size_t);
static int64_t (__cdecl *p__mktime64)(struct tm *);
static int64_t (__cdecl *p__mkgmtime64)(struct tm *);
static int (__cdecl *p__gmtime64_s)(struct tm *, const int64_t *);
static int *(__cdecl *p__errno)(void);
static SW_IPH (__cdecl *p__set_invalid_parameter_handler)(SW_IPH);

static void __cdecl uc_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fl, unsigned ln, uintptr_t r)
{
    (void)e; (void)f; (void)fl; (void)ln; (void)r; /* _s functions then return their error code */
}

static int uc_snp(uint64_t opt, char *buf, size_t n, size_t cnt, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = p___stdio_common_vsnprintf_s(opt, buf, n, cnt, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static int uc_snwp(uint64_t opt, wchar_t *buf, size_t n, size_t cnt, const wchar_t *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = p___stdio_common_vsnwprintf_s(opt, buf, n, cnt, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static int g_uc_ctx_bad;
static int __cdecl uc_cmp(void *ctx, const void *x, const void *y)
{
    int32_t a, b;
    if (ctx != (void *)&g_uc_ctx_bad) g_uc_ctx_bad = 1;
    memcpy(&a, x, 4); memcpy(&b, y, 4);
    return a < b ? -1 : a > b;
}

static const size_t kUcCnt[6] = { (size_t)-1 /* _TRUNCATE */, 0, 5, 1000, 1, 2 };
static const size_t kUcSize[6] = { 1, 2, 5, 8, 16, 64 };

static void uc_printf(int wide, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    static char nb[96];
    static wchar_t wb[96];
    static const char kLong[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()";
    size_t n = kUcSize[b % 6], cnt = kUcCnt[c % 6];
    uint32_t fi = a % 16, vmode = (c >> 3) % 2;
    uint64_t opt = vmode ? 4 /* LEGACY_WIDE_SPECIFIERS */ : 0;
    int nullbuf = (c >> 4) % 13 == 0;
    int r;
    memset(nb, 0xCC, sizeof(nb));
    for (int i = 0; i < 96; i++) wb[i] = 0xCCCC;
    *p__errno() = 0;
    if (!wide) {
        char *bp = nullbuf ? NULL : nb;
        switch (fi) {
        case 0: r = uc_snp(opt, bp, n, cnt, "%d|%5d|%-5d|%05d", 42, -42, 7, -7); break;
        case 1: r = uc_snp(opt, bp, n, cnt, "%s/%.3s/%10s", "hello", "abcdef", "x"); break;
        case 2: r = uc_snp(opt, bp, n, cnt, "%x %X %o %#x", 255u, 0xBEEFu, 8u, 0u); break;
        case 3: r = uc_snp(opt, bp, n, cnt, "%.3f %e %g", 3.14159, 12345.678, 0.0001); break;
        case 4: r = uc_snp(opt, bp, n, cnt, "%a %A", 1.0, -0.5); break;
        case 5: r = uc_snp(opt, bp, n, cnt, "%lld %llu %I64d", -9000000000000000000LL, 18000000000000000000ULL, 42LL); break;
        case 6: r = uc_snp(opt, bp, n, cnt, "%c%c%c %%", 'a', 'b', 'c'); break;
        case 7: r = uc_snp(opt, bp, n, cnt, "%ls|%S", L"wide", L"wide2"); break;
        case 8: r = uc_snp(opt, bp, n, cnt, "%zu %hhd %hd", (size_t)12345, 300, 70000); break;
        case 9: r = uc_snp(opt, bp, n, cnt, "%k"); break;
        case 10: r = uc_snp(opt, bp, n, cnt, "%n", &r); break;
        case 11: r = uc_snp(opt, bp, n, cnt, "%.0f %.1f %.2f", 0.5, 0.25, 1.005); break;
        case 12: r = uc_snp(opt, bp, n, cnt, "%*d|%-*d", 6, 12, 6, 34); break;
        case 13: r = uc_snp(opt, bp, n, cnt, "%.30f", 1.0 / 3.0); break;
        case 14: r = uc_snp(opt, bp, n, cnt, "%s", kLong); break;
        default: r = uc_snp(opt, bp, n, cnt, ""); break;
        }
        size_t l = 0;
        while (l < n && nb[l]) l++;
        snprintf(v, vn, "snp:%u:%u:%u:%d:%d:%d:%d:%u:%08X:%d", vmode, fi, (unsigned)n, cnt == (size_t)-1 ? -1 : (int)cnt, nullbuf,
                 r, *p__errno(), (unsigned)l, fnv(nb, l), (unsigned char)nb[n] == 0xCC);
    } else {
        wchar_t *bp = nullbuf ? NULL : wb;
        switch (fi % 9) {
        case 0: r = uc_snwp(opt, bp, n, cnt, L"%d|%5d|%-5d|%05d", 42, -42, 7, -7); break;
        case 1: r = uc_snwp(opt, bp, n, cnt, L"%ls/%.3ls", L"hello", L"abcdef"); break;
        case 2: r = uc_snwp(opt, bp, n, cnt, L"%hs", "narrow"); break;
        case 3: r = uc_snwp(opt, bp, n, cnt, L"%.3f %e %g", 3.14159, 12345.678, 0.0001); break;
        case 4: r = uc_snwp(opt, bp, n, cnt, L"%x %X %#o", 255u, 0xBEEFu, 8u); break;
        case 5: r = uc_snwp(opt, bp, n, cnt, L"%c%c", (int)L'a', (int)L'b'); break;
        case 6: r = uc_snwp(opt, bp, n, cnt, L"%k"); break;
        case 7: r = uc_snwp(opt, bp, n, cnt, L"%.30f", 1.0 / 3.0); break;
        /* %s in a wide format: wchar_t* in legacy mode (option 4), char* in ISO mode. */
        default: r = vmode ? uc_snwp(opt, bp, n, cnt, L"[%s]", L"legacy") : uc_snwp(opt, bp, n, cnt, L"[%s]", "iso"); break;
        }
        size_t l = 0;
        while (l < n && wb[l]) l++;
        snprintf(v, vn, "snwp:%u:%u:%u:%d:%d:%d:%d:%u:%08X:%d", vmode, fi % 9, (unsigned)n, cnt == (size_t)-1 ? -1 : (int)cnt,
                 nullbuf, r, *p__errno(), (unsigned)l, fnv(wb, l * sizeof(wchar_t)), wb[n] == 0xCCCC);
    }
}

static void uc_conv(uint32_t op, uint32_t a, uint32_t b, char *v, size_t vn)
{
    static const char *const kD[19] = { "0x1.8p3", "0X1P-1074", "0x1p-1075", "inf", "-INFINITY", "nan", "nan(123)", "1e400",
                                        "-1e400", "1e-400", "2.2250738585072011e-308", "  +12.5e+2xyz", "", "abc", ".5",
                                        "0x", "1.7976931348623157e308", "4.9e-324", "1e-320" };
    static const char *const kI[10] = { "9223372036854775807", "9223372036854775808", "-9223372036854775809", "0x7fff",
                                        "077", "  -42abc", "z", "0b101", "+", "1234567890123456789012" };
    static const int kBase[7] = { 0, 10, 16, 2, 36, 1, 37 };
    *p__errno() = 0;
    if (op == 0 || op == 1) {
        uint32_t i = a % 19;
        double d;
        long off;
        if (op == 0) { char *e = NULL; d = p_strtod(kD[i], &e); off = e ? (long)(e - kD[i]) : -1; }
        else {
            wchar_t w[48], *e = NULL;
            size_t j = 0;
            for (; kD[i][j] && j < 47; j++) w[j] = (wchar_t)(unsigned char)kD[i][j];
            w[j] = 0;
            d = p_wcstod(w, &e);
            off = e ? (long)(e - w) : -1;
        }
        uint64_t bits;
        memcpy(&bits, &d, 8);
        snprintf(v, vn, "%s:%u:%016llX:%ld:%d", op == 0 ? "strtod" : "wcstod", i, (unsigned long long)bits, off, *p__errno());
    } else {
        uint32_t i = a % 10, bi = b % 7;
        long off;
        unsigned long long u;
        if (op == 2) { char *e = NULL; u = (unsigned long long)p_strtoll(kI[i], &e, kBase[bi]); off = e ? (long)(e - kI[i]) : -1; }
        else {
            static const wchar_t *const kW[6] = { L"18446744073709551615", L"18446744073709551616", L"-1",
                                                  L"0xFFFFFFFFFFFFFFFF", L"  12abc", L"-18446744073709551616" };
            wchar_t *e = NULL;
            i = a % 6;
            u = p_wcstoull(kW[i], &e, kBase[bi]);
            off = e ? (long)(e - kW[i]) : -1;
        }
        snprintf(v, vn, "%s:%u:%d:%llu:%ld:%d", op == 2 ? "strtoll" : "wcstoull", i, kBase[bi], u, off, *p__errno());
    }
}

static void uc_path(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    static const char *const kP[8] = { "C:\\dir\\sub\\file.ext", "\\\\server\\share\\f.txt", "file", "C:", "dir/sub/",
                                       "..\\x.tar.gz", "", "C:\\a.b\\c" };
    static const size_t kDr[3] = { 3, 2, 0 }, kDir[3] = { 256, 4, 0 }, kFn[3] = { 256, 3, 0 }, kEx[3] = { 256, 2, 0 };
    static const char *const kComp[5] = { "C:", "\\dir\\", "name", ".txt", NULL };
    uint32_t pi = a % 8, m = b % 9;
    int nullpath = c % 17 == 0;
    *p__errno() = 0;
    if (op == 0 || op == 1) {
        /* m picks which component gets a short or absent buffer (absent = NULL pointer + size 0). */
        size_t dr = kDr[m == 1 ? 1 : m == 2 ? 2 : 0], di = kDir[m == 3 ? 1 : m == 4 ? 2 : 0],
               fn = kFn[m == 5 ? 1 : m == 6 ? 2 : 0], ex = kEx[m == 7 ? 1 : m == 8 ? 2 : 0];
        int r;
        uint32_t h;
        if (op == 0) {
            char d1[4], d2[256], d3[256], d4[256];
            memset(d1, 0, sizeof(d1)); memset(d2, 0, sizeof(d2)); memset(d3, 0, sizeof(d3)); memset(d4, 0, sizeof(d4));
            r = p__splitpath_s(nullpath ? NULL : kP[pi], dr ? d1 : NULL, dr, di ? d2 : NULL, di, fn ? d3 : NULL, fn, ex ? d4 : NULL, ex);
            h = fnv(d1, strlen(d1)) ^ (fnv(d2, strlen(d2)) * 3) ^ (fnv(d3, strlen(d3)) * 5) ^ (fnv(d4, strlen(d4)) * 7);
        } else {
            wchar_t w[48], d1[4], d2[256], d3[256], d4[256];
            size_t j = 0;
            for (; kP[pi][j]; j++) w[j] = (wchar_t)kP[pi][j];
            w[j] = 0;
            memset(d1, 0, sizeof(d1)); memset(d2, 0, sizeof(d2)); memset(d3, 0, sizeof(d3)); memset(d4, 0, sizeof(d4));
            r = p__wsplitpath_s(nullpath ? NULL : w, dr ? d1 : NULL, dr, di ? d2 : NULL, di, fn ? d3 : NULL, fn, ex ? d4 : NULL, ex);
            h = wfnv(d1) ^ (wfnv(d2) * 3) ^ (wfnv(d3) * 5) ^ (wfnv(d4) * 7);
        }
        snprintf(v, vn, "%s:%u:%u:%d:%d:%d:%08X", op == 0 ? "split" : "wsplit", pi, m, nullpath, r, *p__errno(), h);
    } else {
        static const size_t kSz[4] = { 260, 10, 1, 0 };
        size_t sz = kSz[b % 4];
        const char *c0 = kComp[c % 5], *c1 = kComp[1 + (c >> 3) % 4], *c2 = kComp[2 + (c >> 5) % 3], *c3 = kComp[3 + (c >> 7) % 2];
        int r;
        uint32_t h;
        if (op == 2) {
            char o[260];
            memset(o, 0, sizeof(o));
            r = p__makepath_s(nullpath ? NULL : o, sz, c0, c1, c2, c3);
            h = fnv(o, strlen(o));
        } else {
            wchar_t o[260], w[4][16];
            const char *src[4] = { c0, c1, c2, c3 };
            memset(o, 0, sizeof(o));
            for (int i = 0; i < 4; i++) {
                size_t j = 0;
                for (; src[i] && src[i][j]; j++) w[i][j] = (wchar_t)src[i][j];
                w[i][j] = 0;
            }
            r = p__wmakepath_s(nullpath ? NULL : o, sz, c0 ? w[0] : NULL, c1 ? w[1] : NULL, c2 ? w[2] : NULL, c3 ? w[3] : NULL);
            h = wfnv(o);
        }
        snprintf(v, vn, "%s:%u:%u:%d:%d:%d:%08X", op == 2 ? "make" : "wmake", (unsigned)sz, c % 512, nullpath, r, *p__errno(), h);
    }
}

static void uc_misc(uint32_t op, uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    *p__errno() = 0;
    if (op == 0) {
        static int32_t arr[16];
        size_t n = c % 17, w = (c >> 5) % 9 == 0 ? 0 : 4;
        int nullbase = (c >> 8) % 11 == 0;
        for (int i = 0; i < 16; i++) arr[i] = (int32_t)((a * (uint32_t)(i + 1) * 2654435761u) >> 20) % 50 - 10;
        g_uc_ctx_bad = 0;
        p_qsort_s(nullbase ? NULL : arr, n, w, uc_cmp, &g_uc_ctx_bad);
        int sorted = 1;
        for (size_t i = 1; i < n; i++) if (arr[i - 1] > arr[i]) sorted = 0;
        int32_t key = (int32_t)(b % 50) - 10;
        int32_t *f = (int32_t *)p_bsearch_s(&key, arr, n, 4, uc_cmp, &g_uc_ctx_bad);
        int present = 0;
        for (size_t i = 0; i < n; i++) if (arr[i] == key) present = 1;
        /* bsearch on an unsorted array: hit/miss depends on the midpoint algorithm, so log -1. */
        snprintf(v, vn, "qsort:%u:%u:%d:%d:%d:%08X:%ld:%d:%d:%d", (unsigned)n, (unsigned)w, nullbase, *p__errno(), sorted,
                 fnv(arr, n * 4), (long)key, sorted ? f != NULL : -1, present, g_uc_ctx_bad);
    } else if (op == 1) {
        static const char *const kS[8] = { "Hello", "hELLO", "hello!", "abc", "ABD", "", "\xC9t\xE9", "\xE9T\xC9" };
        static const wchar_t *const kW[8] = { L"Hello", L"hELLO", L"hello!", L"abc", L"ABD", L"", L"\x00C9t\x00E9", L"\x00E9T\x00C9" };
        uint32_t x = a % 8, y = b % 8;
        size_t n = c % 7;
        int r1 = p__stricmp(kS[x], kS[y]), r2 = p__wcsnicmp(kW[x], kW[y], n);
        snprintf(v, vn, "icmp:%u:%u:%u:%d:%d:%d", x, y, (unsigned)n, r1 < 0 ? -1 : r1 > 0, r2 < 0 ? -1 : r2 > 0, *p__errno());
    } else if (op == 2) {
        /* Local time: only the normalized calendar date is logged (noon keeps DST/zone shifts off the date). */
        struct tm t;
        memset(&t, 0, sizeof(t));
        t.tm_year = 71 + (int)(a % 66); t.tm_mon = (int)(b % 19) - 3; t.tm_mday = (int)(c % 46) - 5;
        t.tm_hour = 12; t.tm_isdst = -1;
        int64_t r = p__mktime64(&t);
        snprintf(v, vn, "mktime:%u:%u:%u:%d:%d-%d-%d:%d:%d", a % 66, b % 19, c % 46, r == -1, t.tm_year, t.tm_mon, t.tm_mday,
                 t.tm_wday, t.tm_yday);
    } else if (op == 3) {
        struct tm t;
        memset(&t, 0, sizeof(t));
        t.tm_year = 60 + (int)(a % 1150); t.tm_mon = (int)(b % 30) - 6; t.tm_mday = (int)(c % 70) - 10;
        t.tm_hour = (int)(b % 30); t.tm_min = (int)(c % 130) - 30; t.tm_sec = (int)(a % 70);
        int64_t r = p__mkgmtime64(&t);
        snprintf(v, vn, "mkgmtime:%u:%u:%u:%lld:%d:%d-%d-%d:%d:%d:%d", a % 1150, b % 30, c % 70, (long long)r, *p__errno(),
                 t.tm_year, t.tm_mon, t.tm_mday, t.tm_hour * 3600 + t.tm_min * 60 + t.tm_sec, t.tm_wday, t.tm_yday);
    } else {
        static const int64_t kT[9] = { 0, 86399, 951782400, 4102444800LL, -1, 32535215999LL, 32535216000LL, 1000000000,
                                       -86400 };
        int64_t tv = kT[a % 9] + ((b % 3 == 0) ? (int64_t)c * 9973 : 0);
        struct tm t;
        memset(&t, 0x55, sizeof(t));
        int r = p__gmtime64_s(c % 23 == 0 ? NULL : &t, c % 19 == 0 ? NULL : &tv);
        int fields[9] = { t.tm_sec, t.tm_min, t.tm_hour, t.tm_mday, t.tm_mon, t.tm_year, t.tm_wday, t.tm_yday, t.tm_isdst };
        snprintf(v, vn, "gmtime:%u:%lld:%d:%d:%d:%08X", a % 9, (long long)tv, c % 23 == 0 ? 1 : c % 19 == 0 ? 2 : 0, r, *p__errno(),
                 c % 23 == 0 ? 0u : fnv(fields, sizeof(fields)));
    }
}

static void fuzz_ucrt_fmt(void)
{
    const uint64_t seed = 0x5543525446544D54ULL;
    HMODULE uc = LoadLibraryA("ucrtbase.dll");
    LOAD(uc, __stdio_common_vsnprintf_s); LOAD(uc, __stdio_common_vsnwprintf_s); LOAD(uc, strtod); LOAD(uc, wcstod);
    LOAD(uc, strtoll); LOAD(uc, wcstoull); LOAD(uc, _splitpath_s); LOAD(uc, _wsplitpath_s); LOAD(uc, _makepath_s);
    LOAD(uc, _wmakepath_s); LOAD(uc, qsort_s); LOAD(uc, bsearch_s); LOAD(uc, _stricmp); LOAD(uc, _wcsnicmp);
    LOAD(uc, _mktime64); LOAD(uc, _mkgmtime64); LOAD(uc, _gmtime64_s); LOAD(uc, _errno); LOAD(uc, _set_invalid_parameter_handler);
    int ok = p___stdio_common_vsnprintf_s && p___stdio_common_vsnwprintf_s && p_strtod && p_wcstod && p_strtoll && p_wcstoull &&
             p__splitpath_s && p__wsplitpath_s && p__makepath_s && p__wmakepath_s && p_qsort_s && p_bsearch_s && p__stricmp &&
             p__wcsnicmp && p__mktime64 && p__mkgmtime64 && p__gmtime64_s && p__errno && p__set_invalid_parameter_handler;
    /* Without a handler, ucrtbase fast-fails the process on the first invalid parameter. */
    SW_IPH old = ok ? p__set_invalid_parameter_handler(uc_iph) : NULL;

    for (int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.ucrt_fmt.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(17), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        if (op <= 3) uc_printf(op >= 2, a, b, c, v, sizeof(v));
        else if (op <= 7) uc_conv(op - 4, a, b, v, sizeof(v));
        else if (op <= 11) uc_path(op - 8, a, b, c, v, sizeof(v));
        else uc_misc(op - 12, a, b, c, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (ok) p__set_invalid_parameter_handler(old);
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    DWORD tl = GetTempPathW(MAX_PATH, g_tmpdir);
    if (!tl || tl >= MAX_PATH) wcscpy(g_tmpdir, L".\\");
    printf("# sweep70_oracle: 5 stateful PathCch/Winsock/Mailslot/NtFile/UCRT fuzzers x 200 steps = 1000 transitions\n");
    fuzz_path_shlw();
    fuzz_ws2_opt();
    fuzz_mailslot_io();
    fuzz_nt_file_info();
    fuzz_ucrt_fmt();
    fflush(stdout);
    return 0;
}
