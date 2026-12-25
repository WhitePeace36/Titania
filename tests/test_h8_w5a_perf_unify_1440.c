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
            RtlCaptureContext(&ctx);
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

int main(void)
{
    test_variant_time_nan();
    test_service_main_validation();
    test_cached_hotpaths();
    test_known_dll32_checksum_and_ktm();
    if (fails) {
        printf("TEST_H8_W5A_PERF_UNIFY_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H8_W5A_PERF_UNIFY_1440 OK\n");
    return 0;
}
