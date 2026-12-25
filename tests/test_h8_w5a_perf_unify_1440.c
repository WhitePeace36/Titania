/* Regression test for Hunt-8 Wave 5A:
 *   - MESA-ALLOW-GLSL-MIDSHADER-STDERR: allow_glsl_extension_directive_midshader not leaked/set
 *   - H8HP-13: cached tt_builtin_lookup on NtContinue(alertable), VarBstrCmp, ToAsciiEx
 *   - H8E-9: VariantTimeToSystemTime / VariantTimeToDosDateTime reject NaN/Inf without clobbering
 *   - H8U-15: ServiceMain empty-name validation across dhcpcsvc/mswsock/qwave,
 *             minimal_pe32_image PE checksum (\KnownDlls32), KTM commit fsync path.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL: %s (line %d, gle=%lu)\n", (msg), __LINE__, (unsigned long)GetLastError()); \
        fails++; \
    } \
} while (0)

static double bits_to_double(uint64_t u)
{
    double d;
    memcpy(&d, &u, sizeof d);
    return d;
}

static void test_variant_time_nan(void)
{
    const uint64_t bad_bits[] = {
        0x7FF8000000000000ULL, /* +qNaN */
        0xFFF8000000000000ULL, /* -qNaN */
        0x7FF0000000000001ULL, /* +sNaN */
        0x7FF0000000000000ULL, /* +Inf */
        0xFFF0000000000000ULL, /* -Inf */
    };
    for (size_t i = 0; i < sizeof bad_bits / sizeof bad_bits[0]; i++) {
        double v = bits_to_double(bad_bits[i]);
        SYSTEMTIME st;
        memset(&st, 0xA5, sizeof st);
        INT ok = VariantTimeToSystemTime(v, &st);
        CHECK(ok == FALSE, "VariantTimeToSystemTime must reject NaN/Inf");
        CHECK(st.wYear == 0xA5A5 && st.wMonth == 0xA5A5 && st.wDay == 0xA5A5,
              "VariantTimeToSystemTime must not clobber SYSTEMTIME on NaN/Inf");

        USHORT dd = 0xBEEF, dt = 0xCAFE;
        CHECK(VariantTimeToDosDateTime(v, &dd, &dt) == FALSE,
              "VariantTimeToDosDateTime must reject NaN/Inf");
        CHECK(dd == 0xBEEF && dt == 0xCAFE,
              "VariantTimeToDosDateTime must not clobber outputs on NaN/Inf");
    }

    /* NULL output pointer */
    CHECK(VariantTimeToSystemTime(0.0, NULL) == FALSE, "VariantTimeToSystemTime NULL st");
    CHECK(VariantTimeToSystemTime(bits_to_double(0x7FF8000000000000ULL), NULL) == FALSE,
          "VariantTimeToSystemTime NaN + NULL st");

    /* Out-of-range boundaries */
    SYSTEMTIME st;
    CHECK(VariantTimeToSystemTime(-657435.0, &st) == FALSE, "below min date rejected");
    CHECK(VariantTimeToSystemTime(2958466.0, &st) == FALSE, "at upper excl bound rejected");
    CHECK(VariantTimeToSystemTime(2958466.5, &st) == FALSE, "above upper bound rejected");

    /* Valid boundary dates */
    memset(&st, 0, sizeof st);
    CHECK(VariantTimeToSystemTime(-657434.0, &st) == TRUE, "min date 100-01-01 accepted");
    CHECK(st.wYear == 100 && st.wMonth == 1 && st.wDay == 1 &&
          st.wHour == 0 && st.wMinute == 0 && st.wSecond == 0, "min date fields");

    memset(&st, 0, sizeof st);
    CHECK(VariantTimeToSystemTime(0.0, &st) == TRUE, "epoch 1899-12-30 accepted");
    CHECK(st.wYear == 1899 && st.wMonth == 12 && st.wDay == 30 &&
          st.wHour == 0 && st.wMinute == 0 && st.wSecond == 0, "epoch fields");

    memset(&st, 0, sizeof st);
    CHECK(VariantTimeToSystemTime(2958465.0, &st) == TRUE, "max date 9999-12-31 accepted");
    CHECK(st.wYear == 9999 && st.wMonth == 12 && st.wDay == 31 &&
          st.wHour == 0 && st.wMinute == 0 && st.wSecond == 0, "max date fields");

    memset(&st, 0, sizeof st);
    CHECK(VariantTimeToSystemTime(45657.5, &st) == TRUE, "2024-12-31 12:00 accepted");
    CHECK(st.wYear == 2024 && st.wMonth == 12 && st.wDay == 31 &&
          st.wHour == 12 && st.wMinute == 0 && st.wSecond == 0, "2024-12-31 12:00 fields");
}

static void test_service_main_validation(void)
{
    typedef void (WINAPI *svc_main_t)(DWORD, LPWSTR *);
    const WCHAR *dlls[] = { L"dhcpcsvc.dll", L"mswsock.dll", L"qwave.dll" };
    WCHAR empty[] = L"";
    WCHAR valid[] = L"ValidSvc";
    WCHAR overlong[262];
    for (int i = 0; i < 260; i++) overlong[i] = L'A';
    overlong[260] = 0;

    for (size_t i = 0; i < sizeof dlls / sizeof dlls[0]; i++) {
        HMODULE hm = LoadLibraryW(dlls[i]);
        CHECK(hm != NULL, "LoadLibraryW for ServiceMain DLL");
        if (!hm) continue;
        svc_main_t fn = (svc_main_t)(void *)GetProcAddress(hm, "ServiceMain");
        CHECK(fn != NULL, "GetProcAddress(ServiceMain)");
        if (!fn) { FreeLibrary(hm); continue; }

        /* Empty name argv[0] = L"" must be rejected early without touching SCM / LastError */
        WCHAR *av_empty[] = { empty };
        SetLastError(0x1337u);
        fn(1, av_empty);
        CHECK(GetLastError() == 0x1337u, "ServiceMain rejects empty argv[0] before RegisterServiceCtrlHandlerExW");

        /* NULL argv with argc > 0 rejected early */
        SetLastError(0x1338u);
        fn(1, NULL);
        CHECK(GetLastError() == 0x1338u, "ServiceMain rejects NULL argv");

        /* NULL argv[0] rejected early */
        WCHAR *av_null[] = { NULL };
        SetLastError(0x1339u);
        fn(1, av_null);
        CHECK(GetLastError() == 0x1339u, "ServiceMain rejects NULL argv[0]");

        /* Overlong (>= 256) argv[0] rejected early */
        WCHAR *av_long[] = { overlong };
        SetLastError(0x133Au);
        fn(1, av_long);
        CHECK(GetLastError() == 0x133Au, "ServiceMain rejects >=256-char argv[0]");

        /* argc == 0 uses default service name -> calls RegisterServiceCtrlHandlerExW -> 1060 outside SCM */
        SetLastError(0x133Bu);
        fn(0, NULL);
        CHECK(GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST, "ServiceMain argc==0 reaches RegisterServiceCtrlHandlerExW");

        /* Valid name reaches RegisterServiceCtrlHandlerExW -> 1060 outside SCM */
        WCHAR *av_valid[] = { valid };
        SetLastError(0x133Cu);
        fn(1, av_valid);
        CHECK(GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST, "ServiceMain valid name reaches RegisterServiceCtrlHandlerExW");

        FreeLibrary(hm);
    }
}

static volatile LONG g_apc_hits = 0;
static void WINAPI test_apc_cb(ULONG_PTR param)
{
    InterlockedExchangeAdd(&g_apc_hits, (LONG)param);
}

#ifdef __i386__
/* On Win11 WOW64 i386, RtlCaptureContext walks EBP one frame up to its caller's caller. */
static __attribute__((noinline, optimize("no-omit-frame-pointer")))
void capture_ctx_i386(CONTEXT *c)
{
    RtlCaptureContext(c);
}
#endif

static void test_cached_hotpaths(void)
{
    /* 1. VarBstrCmp: exercise both first call and cached CompareStringW fast path */
    BSTR a = SysAllocString(L"Alpha");
    BSTR b = SysAllocString(L"alpha");
    BSTR c = SysAllocString(L"Beta");
    CHECK(a && b && c, "SysAllocString");
    if (a && b && c) {
        for (int i = 0; i < 64; i++) {
            CHECK(VarBstrCmp(a, b, 0x0409, NORM_IGNORECASE) == VARCMP_EQ, "VarBstrCmp ignore-case EQ");
            CHECK(VarBstrCmp(a, c, 0x0409, 0) == VARCMP_LT, "VarBstrCmp LT");
            CHECK(VarBstrCmp(c, a, 0x0409, 0) == VARCMP_GT, "VarBstrCmp GT");
            CHECK(VarBstrCmp(a, a, 0, 0) == VARCMP_EQ, "VarBstrCmp lcid=0 EQ");
        }
    }
    SysFreeString(a);
    SysFreeString(b);
    SysFreeString(c);

    /* 2. ToAsciiEx: repeated calls exercising ASCII + error handling */
    BYTE ks[256];
    memset(ks, 0, sizeof ks);
    WORD out = 0;
    for (int i = 0; i < 32; i++) {
        out = 0;
        int n = ToAsciiEx('A', 0x1E, ks, &out, 0, NULL);
        CHECK(n == 1 && (out & 0xFF) == 'a', "ToAsciiEx 'a'");
    }
    ks[VK_SHIFT] = 0x80;
    out = 0;
    CHECK(ToAsciiEx('A', 0x1E, ks, &out, 0, NULL) == 1 && (out & 0xFF) == 'A', "ToAsciiEx 'A' shifted");
    SetLastError(0);
    CHECK(ToAsciiEx('A', 0x1E, ks, NULL, 0, NULL) == 0 && GetLastError() == ERROR_NOACCESS, "ToAsciiEx NULL out");

    /* 3. Alertable NtContinue(ctx, TRUE): runs queued APC twice (first-call + cached NtTestAlert) */
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    typedef LONG (NTAPI *nt_continue_t)(PCONTEXT, BOOLEAN);
    nt_continue_t pNtContinue = ntdll ? (nt_continue_t)(void *)GetProcAddress(ntdll, "NtContinue") : NULL;
    CHECK(pNtContinue != NULL, "GetProcAddress(NtContinue)");
    if (pNtContinue) {
        for (int round = 0; round < 2; round++) {
            volatile int resumed = 0;
            LONG before = g_apc_hits;
            CHECK(QueueUserAPC(test_apc_cb, GetCurrentThread(), (ULONG_PTR)(round + 1)) != 0, "QueueUserAPC");
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
#ifdef __i386__
            capture_ctx_i386(&ctx);
#else
            RtlCaptureContext(&ctx);
#endif
            if (!resumed) {
                resumed = 1;
                pNtContinue(&ctx, TRUE);
                CHECK(0, "NtContinue must not return");
            }
            CHECK(g_apc_hits == before + (round + 1), "NtContinue(ctx, TRUE) delivered queued APC");
        }
    }
}

static uint32_t pe_checksum_ref(const uint8_t *buf, size_t len, size_t csum_off)
{
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) {
        if (i >= csum_off && i < csum_off + 4) continue;
        uint16_t w = (uint16_t)buf[i] | ((uint16_t)buf[i + 1] << 8);
        sum += w;
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    sum = (sum & 0xFFFFu) + (sum >> 16);
    return (sum & 0xFFFFu) + (uint32_t)len;
}

static void test_known_dll32_checksum_and_ktm(void)
{
    /* 1. On x64, \KnownDlls32\<non-disk-dll> or \KnownDlls32\ntdll.dll exercises minimal_pe32_image */
#ifdef _WIN64
    typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
    typedef struct {
        ULONG Length;
        HANDLE RootDirectory;
        UNICODE_STRING_ *ObjectName;
        ULONG Attributes;
        PVOID SecurityDescriptor;
        PVOID SecurityQualityOfService;
    } OBJECT_ATTRIBUTES_;
    typedef LONG (NTAPI *nt_open_sec_t)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    nt_open_sec_t pNtOpenSection = ntdll ? (nt_open_sec_t)(void *)GetProcAddress(ntdll, "NtOpenSection") : NULL;
    if (pNtOpenSection) {
        WCHAR name[] = L"\\KnownDlls32\\ntdll.dll";
        UNICODE_STRING_ us = { (USHORT)(wcslen(name) * 2), (USHORT)((wcslen(name) + 1) * 2), name };
        OBJECT_ATTRIBUTES_ oa = { sizeof oa, NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
        HANDLE hSec = NULL;
        LONG st = pNtOpenSection(&hSec, SECTION_MAP_READ | SECTION_QUERY, &oa);
        CHECK(st == 0 && hSec != NULL, "NtOpenSection(\\KnownDlls32\\ntdll.dll)");
        if (st == 0 && hSec) {
            const uint8_t *p = (const uint8_t *)MapViewOfFile(hSec, FILE_MAP_READ, 0, 0, 0);
            CHECK(p != NULL, "MapViewOfFile(\\KnownDlls32\\ntdll.dll)");
            if (p) {
                CHECK(p[0] == 'M' && p[1] == 'Z', "KnownDlls32 MZ header");
                uint32_t lfanew = 0;
                memcpy(&lfanew, p + 0x3C, 4);
                CHECK(lfanew > 0 && lfanew < 0x400, "KnownDlls32 e_lfanew sane");
                if (lfanew > 0 && lfanew < 0x400) {
                    uint16_t magic = 0;
                    uint32_t csum = 0, img_sz = 0;
                    memcpy(&magic, p + lfanew + 24, 2);
                    memcpy(&img_sz, p + lfanew + 24 + 56, 4);
                    memcpy(&csum, p + lfanew + 24 + 64, 4);
                    CHECK(magic == 0x010B, "KnownDlls32 PE32 magic");
                    if (img_sz == 0x1000) {
                        uint32_t want = pe_checksum_ref(p, 0x1000, lfanew + 24 + 64);
                        CHECK(csum == want, "minimal_pe32_image CheckSum matches PE checksum");
                    }
                }
                UnmapViewOfFile(p);
            }
            CloseHandle(hSec);
        }
    }
#endif

    /* 2. KTM CreateTransaction + CreateFileTransactedW + CommitTransaction (exercises tt_fd_sync paths) */
    HMODULE ktm = LoadLibraryW(L"ktmw32.dll");
    typedef HANDLE (WINAPI *create_tx_t)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    typedef BOOL (WINAPI *commit_tx_t)(HANDLE);
    create_tx_t pCreateTx = ktm ? (create_tx_t)(void *)GetProcAddress(ktm, "CreateTransaction") : NULL;
    commit_tx_t pCommitTx = ktm ? (commit_tx_t)(void *)GetProcAddress(ktm, "CommitTransaction") : NULL;
    CHECK(pCreateTx && pCommitTx, "ktmw32 CreateTransaction/CommitTransaction");
    if (pCreateTx && pCommitTx) {
        WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
        CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0, "GetTempPathW");
        swprintf(path, MAX_PATH, L"%sh8_w5a_ktm_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
        DeleteFileW(path);
        HANDLE tx = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
        CHECK(tx != INVALID_HANDLE_VALUE && tx != NULL, "CreateTransaction");
        if (tx && tx != INVALID_HANDLE_VALUE) {
            HANDLE hf = CreateFileTransactedW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                              FILE_ATTRIBUTE_NORMAL, NULL, tx, NULL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileTransactedW");
            if (hf != INVALID_HANDLE_VALUE) {
                const char payload[] = "h8_w5a_ktm_ok";
                DWORD wr = 0;
                CHECK(WriteFile(hf, payload, sizeof payload - 1, &wr, NULL) && wr == sizeof payload - 1,
                      "WriteFile transacted");
                CloseHandle(hf);
            }
            CHECK(pCommitTx(tx) != 0, "CommitTransaction");
            CloseHandle(tx);

            HANDLE hr = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hr != INVALID_HANDLE_VALUE, "committed file readable");
            if (hr != INVALID_HANDLE_VALUE) {
                char buf[32] = {0};
                DWORD rd = 0;
                CHECK(ReadFile(hr, buf, sizeof buf - 1, &rd, NULL) && rd == 13 &&
                      memcmp(buf, "h8_w5a_ktm_ok", 13) == 0, "committed file content");
                CloseHandle(hr);
            }
            DeleteFileW(path);
        }
    }
    if (ktm) FreeLibrary(ktm);

    /* 3. Mesa allow_glsl_extension_directive_midshader not leaked to Windows env */
    char envbuf[32];
    SetLastError(0);
    CHECK(GetEnvironmentVariableA("allow_glsl_extension_directive_midshader", envbuf, sizeof envbuf) == 0 &&
          GetLastError() == ERROR_ENVVAR_NOT_FOUND, "allow_glsl_extension_directive_midshader absent from guest env");
}

typedef LONG (WINAPI *fn_wine_get_unix_env)(const char *, char *, unsigned int);
typedef LONG (WINAPI *fn_wine_set_unix_env)(const char *, const char *);
#define ST_VAR_NOT_FOUND ((LONG)0xC0000100)

struct gl_env_race_ctx {
    fn_wine_set_unix_env set_env;
    HANDLE start_ev;
    int id;
    int errs;
};

static DWORD WINAPI gl_env_racer(void *arg)
{
    struct gl_env_race_ctx *c = (struct gl_env_race_ctx *)arg;
    WaitForSingleObject(c->start_ev, 5000);
    for (int i = 0; i < 32; i++) {
        char k[32], v[32];
        snprintf(k, sizeof k, "TT_GL_RACE_%d_%d", c->id, i);
        snprintf(v, sizeof v, "v1_%d_%d", c->id, i);
        if (c->set_env(k, v) != 0) c->errs++;
        snprintf(v, sizeof v, "v2_%d_%d", c->id, i);
        if (c->set_env(k, v) != 0) c->errs++;
    }
    return 0;
}

static DWORD spawn_self(const char *arg)
{
    char self[MAX_PATH], cmd[MAX_PATH + 64];
    if (!GetModuleFileNameA(NULL, self, MAX_PATH)) return 99;
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, arg);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 98;
    DWORD w = WaitForSingleObject(pi.hProcess, 10000);
    DWORD code = 97;
    if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    else TerminateProcess(pi.hProcess, 96);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

static void test_gl_midshader_env_lifecycle(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_wine_get_unix_env pGet = (fn_wine_get_unix_env)(void *)GetProcAddress(nt, "__wine_get_unix_env");
    fn_wine_set_unix_env pSet = (fn_wine_set_unix_env)(void *)GetProcAddress(nt, "__wine_set_unix_env");
    CHECK(pGet && pSet, "__wine_get/set_unix_env resolved");
    if (!pGet || !pSet) return;

    /* 1. Absent from host Unix env before any OpenGL init */
    char buf[64];
    CHECK(pGet("allow_glsl_extension_directive_midshader", buf, sizeof buf) == ST_VAR_NOT_FOUND,
          "midshader env absent before GL init");
    CHECK(pGet("TITANIA_AUTO_GLSL_MIDSHADER", buf, sizeof buf) == ST_VAR_NOT_FOUND,
          "auto marker absent before GL init");

    /* 2. Concurrent __wine_set_unix_env + lazy gl_init() via ChoosePixelFormat */
    HANDLE start_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    struct gl_env_race_ctx ctx[2] = { { pSet, start_ev, 0, 0 }, { pSet, start_ev, 1, 0 } };
    HANDLE th[2] = {
        CreateThread(NULL, 0, gl_env_racer, &ctx[0], 0, NULL),
        CreateThread(NULL, 0, gl_env_racer, &ctx[1], 0, NULL),
    };
    CHECK(start_ev && th[0] && th[1], "gl_env_racer threads created");
    HWND w = CreateWindowA("STATIC", "", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    HDC dc = w ? GetDC(w) : NULL;
    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof pfd);
    pfd.nSize = sizeof pfd;
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    if (start_ev) SetEvent(start_ev);
    int pf = dc ? ChoosePixelFormat(dc, &pfd) : 0;
    CHECK(pf != 0, "ChoosePixelFormat triggered lazy gl_init");
    WaitForMultipleObjects(2, th, TRUE, 10000);
    for (int t = 0; t < 2; t++) {
        if (th[t]) CloseHandle(th[t]);
        CHECK(ctx[t].errs == 0, "concurrent __wine_set_unix_env had zero errors");
        for (int i = 0; i < 32; i++) {
            char k[32], want[32];
            snprintf(k, sizeof k, "TT_GL_RACE_%d_%d", t, i);
            snprintf(want, sizeof want, "v2_%d_%d", t, i);
            buf[0] = 0;
            CHECK(pGet(k, buf, sizeof buf) == 0 && strcmp(buf, want) == 0,
                  "concurrently added Unix env key preserved across gl_init");
        }
    }
    if (start_ev) CloseHandle(start_ev);
    if (dc) ReleaseDC(w, dc);
    if (w) DestroyWindow(w);

    buf[0] = 0;
    CHECK(pGet("allow_glsl_extension_directive_midshader", buf, sizeof buf) == 0 && strcmp(buf, "true") == 0,
          "midshader env set lazily to true on gl_init");
    buf[0] = 0;
    CHECK(pGet("TITANIA_AUTO_GLSL_MIDSHADER", buf, sizeof buf) == 0 && strcmp(buf, "1") == 0,
          "auto marker set to 1 on gl_init");
    SetLastError(0);
    CHECK(GetEnvironmentVariableA("allow_glsl_extension_directive_midshader", buf, sizeof buf) == 0 &&
          GetLastError() == ERROR_ENVVAR_NOT_FOUND, "midshader env still absent from guest env after gl_init");

    /* 3. Non-GL child clears Titania-injected midshader env + auto marker on startup */
    CHECK(spawn_self("child_cleared") == 0, "non-GL child cleared auto-injected midshader env");

    /* 4. User override (=false with stale marker, and =true without marker) preserved in children */
    CHECK(pSet("allow_glsl_extension_directive_midshader", "false") == 0, "override midshader=false");
    CHECK(spawn_self("child_override") == 0, "child preserved user override and cleared stale marker");
}

int main(int argc, char **argv)
{
    if (argc >= 2) {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        fn_wine_get_unix_env pGet = (fn_wine_get_unix_env)(void *)GetProcAddress(nt, "__wine_get_unix_env");
        fn_wine_set_unix_env pSet = (fn_wine_set_unix_env)(void *)GetProcAddress(nt, "__wine_set_unix_env");
        char buf[64];
        if (!pGet || !pSet) return 10;
        if (!strcmp(argv[1], "child_cleared")) {
            if (pGet("allow_glsl_extension_directive_midshader", buf, sizeof buf) != ST_VAR_NOT_FOUND) return 11;
            if (pGet("TITANIA_AUTO_GLSL_MIDSHADER", buf, sizeof buf) != ST_VAR_NOT_FOUND) return 12;
            return 0;
        }
        if (!strcmp(argv[1], "child_override")) {
            if (pGet("allow_glsl_extension_directive_midshader", buf, sizeof buf) != 0 || strcmp(buf, "false") != 0) return 21;
            if (pGet("TITANIA_AUTO_GLSL_MIDSHADER", buf, sizeof buf) != ST_VAR_NOT_FOUND) return 22;
            /* Trigger lazy gl_init() while user override=false is present: must NOT overwrite or set marker */
            HWND cw = CreateWindowA("STATIC", "", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
            HDC cdc = cw ? GetDC(cw) : NULL;
            PIXELFORMATDESCRIPTOR cpfd;
            memset(&cpfd, 0, sizeof cpfd);
            cpfd.nSize = sizeof cpfd; cpfd.nVersion = 1;
            cpfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
            cpfd.iPixelType = PFD_TYPE_RGBA; cpfd.cColorBits = 32;
            if (!cdc || !ChoosePixelFormat(cdc, &cpfd)) return 24;
            ReleaseDC(cw, cdc); DestroyWindow(cw);
            if (pGet("allow_glsl_extension_directive_midshader", buf, sizeof buf) != 0 || strcmp(buf, "false") != 0) return 25;
            if (pGet("TITANIA_AUTO_GLSL_MIDSHADER", buf, sizeof buf) != ST_VAR_NOT_FOUND) return 26;
            if (pSet("allow_glsl_extension_directive_midshader", "true") != 0) return 23;
            return (int)spawn_self("child_user_true");
        }
        if (!strcmp(argv[1], "child_user_true")) {
            if (pGet("allow_glsl_extension_directive_midshader", buf, sizeof buf) != 0 || strcmp(buf, "true") != 0) return 31;
            if (pGet("TITANIA_AUTO_GLSL_MIDSHADER", buf, sizeof buf) != ST_VAR_NOT_FOUND) return 32;
            return 0;
        }
        return 99;
    }
    test_variant_time_nan();
    test_service_main_validation();
    test_cached_hotpaths();
    test_known_dll32_checksum_and_ktm();
    test_gl_midshader_env_lifecycle();
    if (fails) {
        printf("TEST_H8_W5A_PERF_UNIFY_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H8_W5A_PERF_UNIFY_1440 OK\n");
    return 0;
}
