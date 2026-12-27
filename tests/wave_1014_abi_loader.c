/* Wave 1014: Win11 26100 parity for Blueprint #2 (abi_oracle) and #3 (loader_oracle).
   ABI: Rtl*CriticalSection return STATUS_SUCCESS; x86 _libm_sse2_sqrt_precise(-1) sets EDOM; UTF-8 mbstowcs/mbtowc
   reject invalid sequences with EILSEQ; "C" locale %ls/%lc pass Latin-1 through as one byte; UCRT fopen refuses an
   unknown mode letter (EINVAL); UCRT abort/terminate fast-fail with 0xC0000409 while abort without
   _CALL_REPORTFAULT, exit, _exit and quick_exit go through ExitProcess (DLLs see PROCESS_DETACH); GetSystemMetrics clears the last error.
   Loader: a forwarder chain unloads src, dst, mid; a parent whose import's DllMain fails detaches the imports in
   init order (dep before the failed one); a DLL loaded through an activation context is not found by name once the
   context is gone; on thread exit the exe's TLS callbacks run after every DLL's DllMain.
   Helper DLLs: tests/wave_1014_dll.c (w1014_*.dll, w1014.asm/w1014_sxs.dll). */
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...)                                                                                                  \
    do {                                                                                                               \
        if (!(c)) {                                                                                                    \
            printf("FAIL %s:%d: ", __func__, __LINE__);                                                                \
            printf(__VA_ARGS__);                                                                                       \
            printf("\n");                                                                                              \
            fails++;                                                                                                   \
        }                                                                                                              \
    } while (0)

/* ---- event log the helper DLLs write through (stdout in a child) ---- */
static char g_log[2048];
static volatile LONG g_len;
static int g_child;

__declspec(dllexport) void w1014_log(const char *s)
{
    LONG n = (LONG)strlen(s), at;
    DWORD w;
    if (g_child) {
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, (DWORD)n, &w, NULL);
        return;
    }
    at = InterlockedExchangeAdd(&g_len, n);
    if (at + n < (LONG)sizeof g_log)
        memcpy(g_log + at, s, (size_t)n);
}

static void log_reset(void)
{
    memset(g_log, 0, sizeof g_log);
    g_len = 0;
}

static volatile DWORD g_watch_tid; /* only this thread's exit is logged by the exe TLS callback */
static void NTAPI exe_tls(PVOID h, DWORD r, PVOID res)
{
    (void)h;
    (void)res;
    if (r == DLL_THREAD_DETACH && GetCurrentThreadId() == g_watch_tid)
        w1014_log("exe.tls3 ");
}
extern const IMAGE_TLS_DIRECTORY _tls_used;
PIMAGE_TLS_CALLBACK w1014_tls_ptr __attribute__((section(".CRT$XLB"), used)) = exe_tls;

static HMODULE ucrt;
static int *uerrno(void) { return ((int *(__cdecl *)(void))(void *)GetProcAddress(ucrt, "_errno"))(); }
#define UFN(type, name) ((type)(void *)GetProcAddress(ucrt, name))

/* ---- ABI ---- */
static void test_rtl_cs(void)
{
    typedef NTSTATUS(NTAPI * cs_fn)(RTL_CRITICAL_SECTION *);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    static const char *const names[] = {"RtlInitializeCriticalSection", "RtlEnterCriticalSection",
                                        "RtlLeaveCriticalSection", "RtlDeleteCriticalSection"};
    RTL_CRITICAL_SECTION cs;
    for (int i = 0; i < 4; i++) {
        cs_fn f = (cs_fn)(void *)GetProcAddress(nt, names[i]);
        NTSTATUS st;
        CHECK(f != NULL, "%s missing", names[i]);
        if (!f)
            return;
        st = f(&cs);
        CHECK(st == 0, "%s returned 0x%lx, want STATUS_SUCCESS", names[i], (unsigned long)st);
    }
}

#ifndef _WIN64
/* MSVC /arch:SSE2 code calls this helper with the argument and the result in xmm0 */
__attribute__((target("sse2"))) static double sse2_sqrt(void *fn, double x)
{
    double r;
    __asm__ volatile("movsd %1, %%xmm0\n\tcall *%2\n\tmovsd %%xmm0, %0"
                     : "=m"(r)
                     : "m"(x), "r"(fn)
                     : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "eax", "ecx", "edx", "memory",
                       "cc");
    return r;
}
#endif

static void test_sqrt_errno(void)
{
    double (*usqrt)(double) = UFN(double (*)(double), "sqrt");
    volatile double r;
    CHECK(usqrt != NULL, "ucrtbase sqrt missing");
    if (!usqrt)
        return;
    *uerrno() = 0;
    r = usqrt(-1.0);
    CHECK(r != r && *uerrno() == 33, "sqrt(-1): errno %d, want EDOM (33)", *uerrno());
#ifndef _WIN64
    {
        void *h = (void *)GetProcAddress(ucrt, "_libm_sse2_sqrt_precise");
        CHECK(h != NULL, "_libm_sse2_sqrt_precise missing");
        if (!h)
            return;
        *uerrno() = 0;
        r = sse2_sqrt(h, -1.0);
        CHECK(r != r && *uerrno() == 33, "sse2 sqrt(-1): errno %d, want EDOM (33)", *uerrno());
        *uerrno() = 0;
        r = sse2_sqrt(h, 4.0);
        CHECK(r == 2.0 && *uerrno() == 0, "sse2 sqrt(4) = %g errno %d", r, *uerrno());
        r = sse2_sqrt(h, -0.0);
        CHECK(r == 0.0 && *uerrno() == 0, "sse2 sqrt(-0): errno %d, want unchanged", *uerrno());
    }
#endif
}

static void test_utf8_mbstowcs(void)
{
    char *(__cdecl *setloc)(int, const char *) = UFN(char *(__cdecl *)(int, const char *), "setlocale");
    size_t(__cdecl * m2w)(wchar_t *, const char *, size_t) =
        UFN(size_t(__cdecl *)(wchar_t *, const char *, size_t), "mbstowcs");
    int(__cdecl * mbtowc_)(wchar_t *, const char *, size_t) =
        UFN(int(__cdecl *)(wchar_t *, const char *, size_t), "mbtowc");
    size_t(__cdecl * m2wr)(wchar_t *, const char **, size_t, void *) =
        UFN(size_t(__cdecl *)(wchar_t *, const char **, size_t, void *), "mbsrtowcs");
    static const char *const bad[] = {"\xC3\x28", "a\xC0\x80", "\xED\xA0\x80", "\xF4\x90\x80\x80", "\x80", "\xE2\x82"};
    wchar_t w[16];
    size_t n;
    CHECK(setloc && m2w && mbtowc_ && m2wr, "ucrtbase locale functions missing");
    if (!setloc || !m2w || !mbtowc_)
        return;
    CHECK(setloc(0 /* LC_ALL */, ".UTF8") != NULL, "setlocale(.UTF8) failed");
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++) {
        *uerrno() = 0;
        n = m2w(w, bad[i], 16);
        CHECK(n == (size_t)-1 && *uerrno() == 42, "mbstowcs(bad %u) = %d errno %d, want -1/EILSEQ", i, (int)n,
              *uerrno());
        *uerrno() = 0;
        n = m2w(NULL, bad[i], 0);
        CHECK(n == (size_t)-1 && *uerrno() == 42, "mbstowcs(NULL, bad %u) = %d errno %d", i, (int)n, *uerrno());
    }
    if (m2wr) {   /* strict like mbstowcs (bug: the lenient conversion took an overlong NUL) */
        const char *src = "\xC0\x80";
        unsigned st[2] = {0, 0}; /* mbstate_t */
        *uerrno() = 0;
        n = m2wr(w, &src, 16, st);
        CHECK(n == (size_t)-1 && *uerrno() == 42 && src && (unsigned char)*src == 0xC0,
              "mbsrtowcs(overlong) = %d errno %d, want -1/EILSEQ, source kept", (int)n, *uerrno());
    }
    n = m2w(w, "a\xC3\xA4\xE2\x82\xAC", 16);
    CHECK(n == 3 && w[0] == 'a' && w[1] == 0xe4 && w[2] == 0x20ac && w[3] == 0, "mbstowcs(valid) = %d", (int)n);
    n = m2w(NULL, "x\xF0\x9F\x98\x80", 0);
    CHECK(n == 3, "mbstowcs(NULL, supplementary) = %d, want 3 UTF-16 units", (int)n);
    *uerrno() = 0;
    CHECK(mbtowc_(w, "\xC3\x28", 2) == -1 && *uerrno() == 42, "mbtowc(bad) errno %d", *uerrno());
    CHECK(mbtowc_(w, "\xC3\xA4", 2) == 2 && w[0] == 0xe4, "mbtowc(valid)");
    setloc(0, "C");
}

typedef int(__cdecl *vsp_fn)(unsigned long long, char *, size_t, const char *, void *, va_list);
static vsp_fn g_vsp;
static int usp(char *b, size_t n, void *loc, const char *f, ...)
{
    va_list a;
    int r;
    va_start(a, f);
    r = g_vsp(0, b, n, f, loc, a);
    va_end(a);
    return r;
}

static void test_printf_c_locale(void)
{
    char b[16];
    int r;
    g_vsp = UFN(vsp_fn, "__stdio_common_vsprintf");
    CHECK(g_vsp != NULL, "__stdio_common_vsprintf missing");
    if (!g_vsp)
        return;
    memset(b, 0, sizeof b);
    r = usp(b, sizeof b, NULL, "%ls", L"\xe4");
    CHECK(r == 1 && (unsigned char)b[0] == 0xe4, "%%ls L\"\\xe4\" = %d byte 0x%02x, want 1 / 0xe4", r,
          (unsigned char)b[0]);
    r = usp(b, sizeof b, NULL, "%lc", (wint_t)0xff);
    CHECK(r == 1 && (unsigned char)b[0] == 0xff, "%%lc 0xff = %d", r);
    *uerrno() = 0;
    r = usp(b, sizeof b, NULL, "%ls", L"\x3042");
    CHECK(r == -1 && *uerrno() == 42, "%%ls L\"\\x3042\" = %d errno %d, want -1/EILSEQ", r, *uerrno());
    {   /* the passed locale converts, not the global one (bug: "C" checked, the global .UTF8 converted: C3 A9) */
        void *(__cdecl * mk)(int, const char *) = UFN(void *(__cdecl *)(int, const char *), "_create_locale");
        void(__cdecl * fr)(void *) = UFN(void(__cdecl *)(void *), "_free_locale");
        char *(__cdecl * setloc)(int, const char *) = UFN(char *(__cdecl *)(int, const char *), "setlocale");
        void *cl = mk && fr && setloc ? mk(0 /* LC_ALL */, "C") : NULL;
        CHECK(cl != NULL, "_create_locale(C) failed");
        if (cl && setloc(0, ".UTF8")) {
            memset(b, 0, sizeof b);
            r = usp(b, sizeof b, cl, "%ls", L"\xe9");
            CHECK(r == 1 && (unsigned char)b[0] == 0xe9, "%%ls L\"\\xe9\" in \"C\" under .UTF8 = %d byte 0x%02x, want 1 / 0xe9", r,
                  (unsigned char)b[0]);
            setloc(0, "C");
        }
        if (cl)
            fr(cl);
    }
}

static void __cdecl quiet_iph(const wchar_t *e, const wchar_t *f, const wchar_t *file, unsigned line, uintptr_t res)
{
    (void)e, (void)f, (void)file, (void)line, (void)res;
}

static void test_fopen_mode(void)
{
    typedef void(__cdecl * iph_fn)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned, uintptr_t);
    iph_fn(__cdecl * set_iph)(iph_fn) = UFN(iph_fn(__cdecl *)(iph_fn), "_set_invalid_parameter_handler");
    FILE *(__cdecl * uf)(const char *, const char *) = UFN(FILE *(__cdecl *)(const char *, const char *), "fopen");
    int(__cdecl * ufc)(FILE *) = UFN(int(__cdecl *)(FILE *), "fclose");
    char path[MAX_PATH];
    iph_fn old;
    FILE *f;
    CHECK(set_iph && uf && ufc, "ucrtbase fopen/_set_invalid_parameter_handler missing");
    if (!set_iph || !uf || !ufc)
        return;
    GetTempPathA(MAX_PATH - 20, path);
    strcat(path, "w1014_fopen.tmp");
    old = set_iph(quiet_iph);
    *uerrno() = 0;
    f = uf(path, "rw");
    CHECK(f == NULL && *uerrno() == 22, "fopen(\"rw\") = %p errno %d, want NULL/EINVAL", (void *)f, *uerrno());
    if (f)
        ufc(f);
    f = uf(path, "w+b");
    CHECK(f != NULL, "fopen(\"w+b\") failed, errno %d", *uerrno());
    if (f)
        ufc(f);
    {   /* freopen parses like fopen: the UCRT refuses "rw" (the stream is closed first, as Windows) */
        FILE *(__cdecl * urf)(const char *, const char *, FILE *) =
            UFN(FILE *(__cdecl *)(const char *, const char *, FILE *), "freopen");
        FILE *r;
        f = urf ? uf(path, "w") : NULL;
        CHECK(f != NULL, "ucrtbase freopen/fopen(\"w\") missing or failed");
        *uerrno() = 0;
        r = f ? urf(path, "rw", f) : NULL;
        CHECK(!f || (r == NULL && *uerrno() == 22), "ucrtbase freopen(\"rw\") = %p errno %d, want NULL/EINVAL", (void *)r,
              *uerrno());
        if (r)
            ufc(r);
    }
    {   /* msvcrt.dll skips a letter it does not know in _fdopen and freopen too (bug: EINVAL like the UCRT) */
        HMODULE ms = LoadLibraryA("msvcrt.dll");
        int(__cdecl * mopen)(const char *, int, ...) = (int(__cdecl *)(const char *, int, ...))(void *)GetProcAddress(ms, "_open");
        int(__cdecl * mclose)(int) = (int(__cdecl *)(int))(void *)GetProcAddress(ms, "_close");
        FILE *(__cdecl * mfdopen)(int, const char *) =
            (FILE * (__cdecl *)(int, const char *))(void *)GetProcAddress(ms, "_fdopen");
        FILE *(__cdecl * mfopen)(const char *, const char *) =
            (FILE * (__cdecl *)(const char *, const char *))(void *)GetProcAddress(ms, "fopen");
        FILE *(__cdecl * mfreopen)(const char *, const char *, FILE *) =
            (FILE * (__cdecl *)(const char *, const char *, FILE *))(void *)GetProcAddress(ms, "freopen");
        int(__cdecl * mfclose)(FILE *) = (int(__cdecl *)(FILE *))(void *)GetProcAddress(ms, "fclose");
        CHECK(mopen && mclose && mfdopen && mfopen && mfreopen && mfclose, "msvcrt stdio functions missing");
        if (mopen && mclose && mfdopen && mfopen && mfreopen && mfclose) {
            int fd = mopen(path, 0x0102 /* _O_RDWR | _O_CREAT */, 0x0180 /* _S_IREAD | _S_IWRITE */);
            FILE *mf = fd >= 0 ? mfdopen(fd, "rw") : NULL;
            CHECK(fd >= 0 && mf != NULL, "msvcrt _fdopen(\"rw\") = %p (fd %d), want a stream", (void *)mf, fd);
            if (mf)
                mfclose(mf);
            else if (fd >= 0)
                mclose(fd);
            mf = mfopen(path, "w");
            FILE *r = mf ? mfreopen(path, "rw", mf) : NULL;
            CHECK(mf != NULL && r == mf, "msvcrt freopen(\"rw\") = %p, want %p", (void *)r, (void *)mf);
            if (r)
                mfclose(r);
        }
        if (ms)
            FreeLibrary(ms);
    }
    set_iph(old);
    DeleteFileA(path);
}

static void test_getsystemmetrics_gle(void)
{
    SetLastError(0xdead);
    GetSystemMetrics(SM_CXSCREEN);
    CHECK(GetLastError() == 0xdead, "GetSystemMetrics(SM_CXSCREEN) left GLE %lu, want 0xdead", GetLastError());
}

/* ---- process exit paths, each in a child that loads w1014_fdep.dll (its PROCESS_DETACH shows on stdout) ---- */
static int child_main(const char *mode)
{
    g_child = 1;
    if (!LoadLibraryA("w1014_fdep.dll"))
        return 90;
    if (!strcmp(mode, "uabort"))
        UFN(void(__cdecl *)(void), "abort")();
    else if (!strcmp(mode, "uterm"))
        UFN(void(__cdecl *)(void), "terminate")();
    else if (!strcmp(mode, "unofault")) {
        UFN(unsigned(__cdecl *)(unsigned, unsigned), "_set_abort_behavior")(0, 2 /* _CALL_REPORTFAULT */);
        UFN(void(__cdecl *)(void), "abort")();
    } else if (!strcmp(mode, "uexit"))
        UFN(void(__cdecl *)(int), "exit")(5);
    else if (!strcmp(mode, "u_exit"))
        UFN(void(__cdecl *)(int), "_exit")(6);
    else if (!strcmp(mode, "uquick"))
        UFN(void(__cdecl *)(int), "quick_exit")(7);
    return 91;
}

static void run_child(const char *mode, DWORD want_code, int want_detach)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64], out[512];
    SECURITY_ATTRIBUTES sa = {sizeof sa, NULL, TRUE};
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    HANDLE rd, wr;
    DWORD got = 0, n, code = 0;
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" child %s", exe, mode);
    if (!CreatePipe(&rd, &wr, &sa, 0)) {
        CHECK(0, "CreatePipe %lu", GetLastError());
        return;
    }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        CHECK(0, "%s: CreateProcess %lu", mode, GetLastError());
        CloseHandle(rd);
        CloseHandle(wr);
        return;
    }
    CloseHandle(wr);
    while (got < sizeof out - 1 && ReadFile(rd, out + got, sizeof out - 1 - got, &n, NULL) && n)
        got += n;
    out[got] = 0;
    CloseHandle(rd);
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0, "%s: child did not exit", mode);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CHECK(code == want_code, "%s: exit code 0x%lx, want 0x%lx", mode, code, want_code);
    CHECK(!!strstr(out, "w1014_fdep.dm0") == want_detach, "%s: DLL PROCESS_DETACH %s (out \"%s\")", mode,
          want_detach ? "missing" : "ran", out);
}

static void test_exit_paths(void)
{
    run_child("uabort", 0xC0000409u, 0);
    run_child("uterm", 0xC0000409u, 0);
    run_child("unofault", 3, 1);
    run_child("uexit", 5, 1);
    run_child("u_exit", 6, 1);
    run_child("uquick", 7, 1);
}

/* ---- loader ---- */
static void expect_log(const char *what, const char *want)
{
    CHECK(!strcmp(g_log, want), "%s: log \"%s\", want \"%s\"", what, g_log, want);
}

static void test_forwarder_unload(void)
{
    HMODULE s = LoadLibraryA("w1014_fsrc.dll");
    FARPROC a, b;
    CHECK(s != NULL, "load w1014_fsrc.dll: %lu", GetLastError());
    if (!s)
        return;
    a = GetProcAddress(s, "f_name");
    b = GetProcAddress(s, "f_chain");
    CHECK(a && ((int (*)(void))(void *)a)() == 1, "f_name");
    CHECK(b && ((int (*)(void))(void *)b)() == 2, "f_chain");
    log_reset();
    CHECK(FreeLibrary(s), "FreeLibrary(fsrc)");
    expect_log("forwarder unload", "w1014_fsrc.dm0 w1014_fdst.dm0 w1014_fmid.dm0 ");
    CHECK(!GetModuleHandleA("w1014_fmid.dll") && !GetModuleHandleA("w1014_fdst.dll"), "forwarder targets stay loaded");
}

static void test_failed_import_init(void)
{
    HMODULE h;
    log_reset();
    SetLastError(0);
    h = LoadLibraryA("w1014_fpar.dll");
    CHECK(h == NULL && GetLastError() == ERROR_DLL_INIT_FAILED, "load w1014_fpar.dll = %p GLE %lu, want NULL/1114",
          (void *)h, GetLastError());
    if (h)
        FreeLibrary(h);
    expect_log("failed init", "w1014_fdep.dm1 w1014_finit.dm1 w1014_fdep.dm0 w1014_finit.dm0 ");
    CHECK(!GetModuleHandleA("w1014_fdep.dll") && !GetModuleHandleA("w1014_finit.dll") &&
              !GetModuleHandleA("w1014_fpar.dll"),
          "failed load left modules behind");
}

static int write_file(const char *path, const char *text)
{
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n;
    BOOL ok;
    if (f == INVALID_HANDLE_VALUE)
        return 0;
    ok = WriteFile(f, text, (DWORD)strlen(text), &n, NULL);
    CloseHandle(f);
    return ok;
}

static void test_sxs_outside(void)
{
#ifdef _WIN64
#define W1014_ARCH "amd64"
#else
#define W1014_ARCH "x86"
#endif
    static const char app[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "<assemblyIdentity type=\"win32\" name=\"w1014.app\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"w1014.asm\" version=\"1.0.0.0\" "
        "processorArchitecture=\"*\"/></dependentAssembly></dependency>\n</assembly>\n";
    static const char asmm[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "<assemblyIdentity type=\"win32\" name=\"w1014.asm\" version=\"1.0.0.0\" processorArchitecture=\"" W1014_ARCH
        "\"/>\n<file name=\"w1014_sxs.dll\"/>\n</assembly>\n";
    char dir[MAX_PATH], p[MAX_PATH + 40], *slash;
    ACTCTXA ac;
    HANDLE c;
    ULONG_PTR ck = 0;
    HMODULE h, h2;
    GetModuleFileNameA(NULL, dir, MAX_PATH);
    slash = strrchr(dir, '\\');
    if (slash)
        slash[1] = 0;
    snprintf(p, sizeof p, "%sw1014.asm\\w1014.asm.manifest", dir);
    CHECK(write_file(p, asmm), "write %s: %lu", p, GetLastError());
    snprintf(p, sizeof p, "%sw1014_app.manifest", dir);
    CHECK(write_file(p, app), "write %s: %lu", p, GetLastError());

    SetLastError(0);
    h = LoadLibraryA("w1014_sxs.dll");
    CHECK(h == NULL && GetLastError() == ERROR_MOD_NOT_FOUND, "plain load = %p GLE %lu, want NULL/126", (void *)h,
          GetLastError());
    memset(&ac, 0, sizeof ac);
    ac.cbSize = sizeof ac;
    ac.lpSource = p;
    c = CreateActCtxA(&ac);
    CHECK(c != INVALID_HANDLE_VALUE, "CreateActCtx: %lu", GetLastError());
    if (c == INVALID_HANDLE_VALUE)
        return;
    CHECK(ActivateActCtx(c, &ck), "ActivateActCtx: %lu", GetLastError());
    h = LoadLibraryA("w1014_sxs.dll");
    CHECK(h != NULL, "load inside the context: %lu", GetLastError());
    h2 = GetModuleHandleA("w1014_sxs.dll");
    CHECK(h2 == h, "GetModuleHandle inside the context = %p, want %p", (void *)h2, (void *)h);
    CHECK(DeactivateActCtx(0, ck), "DeactivateActCtx: %lu", GetLastError());
    SetLastError(0);
    h2 = GetModuleHandleA("w1014_sxs.dll");
    CHECK(h2 == NULL && GetLastError() == ERROR_MOD_NOT_FOUND, "GetModuleHandle outside the context = %p GLE %lu, want NULL/126",
          (void *)h2, GetLastError());
    SetLastError(0);
    h2 = LoadLibraryA("w1014_sxs.dll");
    CHECK(h2 == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
          "load outside the context = %p (same=%d) GLE %lu, want NULL/126", (void *)h2, h2 == h, GetLastError());
    if (h2)
        FreeLibrary(h2);
    if (h)
        FreeLibrary(h);
    ReleaseActCtx(c);
}

static DWORD WINAPI noop_thread(LPVOID p)
{
    (void)p;
    return 0;
}

static void test_thread_detach_order(void)
{
    HMODULE h = LoadLibraryA("w1014_fdep.dll");
    HANDLE t;
    const char *dll, *exe;
    CHECK(h != NULL, "load w1014_fdep.dll: %lu", GetLastError());
    if (!h)
        return;
    log_reset();
    t = CreateThread(NULL, 0, noop_thread, NULL, CREATE_SUSPENDED, (DWORD *)&g_watch_tid);
    CHECK(t != NULL, "CreateThread: %lu", GetLastError());
    if (t) {
        ResumeThread(t);
        WaitForSingleObject(t, 20000);
        CloseHandle(t);
    }
    dll = strstr(g_log, "w1014_fdep.dm3 ");
    exe = strstr(g_log, "exe.tls3 ");
    CHECK(dll && exe && dll < exe, "thread detach: log \"%s\", want the DLL's DllMain before the exe's TLS callback",
          g_log);
    FreeLibrary(h);
}

int main(int argc, char **argv)
{
    (void)&_tls_used;
    ucrt = LoadLibraryA("ucrtbase.dll");
    if (!ucrt) {
        printf("FAIL: ucrtbase.dll: %lu\n", GetLastError());
        return 1;
    }
    if (argc == 3 && !strcmp(argv[1], "child"))
        return child_main(argv[2]);
    test_rtl_cs();
    test_sqrt_errno();
    test_utf8_mbstowcs();
    test_printf_c_locale();
    test_fopen_mode();
    test_getsystemmetrics_gle();
    test_exit_paths();
    test_forwarder_unload();
    test_failed_import_init();
    test_sxs_outside();
    test_thread_detach_order();
    if (fails) {
        printf("WAVE_1014 FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1014 OK\n");
    return 0;
}
