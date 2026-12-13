/*
 * wave_939.c — Win11 10.0.26100 parity tests for Kernel32/Kernelbase
 * File/VM/Handles/Loader/AppModel/NLS/Heap/ThreadContext/Pipe/Reparse (Sweep Packs 2, 3, 4).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

static DWORD WINAPI worker_proc(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    if (ev) WaitForSingleObject(ev, 5000);
    return 0;
}

int main(void)
{
    HANDLE h_bad = (HANDLE)(uintptr_t)0xdeadbeefULL;
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb  = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");

    /* Prepare temp file, temp dir, and named pipe */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    size_t tl = wcslen(tmp_dir);
    if (tl > 0 && tmp_dir[tl - 1] == L'\\') tmp_dir[tl - 1] = 0;
    wsprintfW(tmp_file, L"%ls\\tt_wave939_%lu.tmp", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hw = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hw != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(hw, "w939", 4, &nw, NULL); CloseHandle(hw); }
    HANDLE h_file = CreateFileW(tmp_file, FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h_dir  = CreateFileW(tmp_dir, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    WCHAR pipe_name[128];
    wsprintfW(pipe_name, L"\\\\.\\pipe\\tt_wave939_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE h_pipe = CreateNamedPipeW(pipe_name, PIPE_ACCESS_DUPLEX,
                                     PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT, 1, 4096, 4096, 0, NULL);
    CHECK(h_file != INVALID_HANDLE_VALUE && h_dir != INVALID_HANDLE_VALUE && h_pipe != INVALID_HANDLE_VALUE,
          "fixture handles");

    /* 1. GetFileInformationByHandleEx (Sweep 2) */
    {
        typedef BOOL (WINAPI *fn_GFIBHE)(HANDLE, ULONG, LPVOID, DWORD);
        fn_GFIBHE pGFI = (fn_GFIBHE)GetProcAddress(k32, "GetFileInformationByHandleEx");
        BYTE buf[256];
        CHECK(pGFI != NULL, "GetFileInformationByHandleEx export");
        if (pGFI) {
            /* FileStorageInfo (16): min_size 28 checked before handle; pipe -> NOT_SUPPORTED */
            SetLastError(0); CHECK(!pGFI(h_file, 16, NULL, 0) && GetLastError() == ERROR_BAD_LENGTH, "cls16 file null0");
            SetLastError(0); CHECK(!pGFI(h_bad, 16, buf, 4) && GetLastError() == ERROR_BAD_LENGTH, "cls16 bad buf4");
            SetLastError(0); CHECK(pGFI(h_file, 16, buf, sizeof buf), "cls16 file ok");
            SetLastError(0); CHECK(pGFI(h_dir, 16, buf, sizeof buf), "cls16 dir ok");
            SetLastError(0); CHECK(!pGFI(h_pipe, 16, buf, sizeof buf) && GetLastError() == ERROR_NOT_SUPPORTED, "cls16 pipe gle=%lu", GetLastError());
            /* FileAlignmentInfo (17) on pipe */
            memset(buf, 0xA5, 4);
            SetLastError(0); CHECK(pGFI(h_pipe, 17, buf, 4) && *(DWORD *)buf == 0, "cls17 pipe ok");
            /* FileCaseSensitiveInfo (23) */
            SetLastError(0); CHECK(!pGFI(h_bad, 23, NULL, 0) && GetLastError() == ERROR_BAD_LENGTH, "cls23 bad null0");
            SetLastError(0); CHECK(pGFI(h_file, 23, buf, 4) && pGFI(h_dir, 23, buf, 4), "cls23 file/dir ok");
            SetLastError(0); CHECK(!pGFI(h_pipe, 23, buf, 4) && GetLastError() == ERROR_INVALID_PARAMETER, "cls23 pipe gle=%lu", GetLastError());
            /* FileNormalizedNameInfo (24) */
            SetLastError(0); CHECK(!pGFI(h_bad, 24, buf, 4) && GetLastError() == ERROR_BAD_LENGTH, "cls24 bad buf4");
            SetLastError(0); CHECK(pGFI(h_file, 24, buf, sizeof buf) && pGFI(h_dir, 24, buf, sizeof buf), "cls24 file/dir ok");
            SetLastError(0); CHECK(!pGFI(h_pipe, 24, buf, sizeof buf) && GetLastError() == ERROR_INVALID_PARAMETER, "cls24 pipe gle=%lu", GetLastError());
            /* Dir classes 10,11,14,15,19,20 on file & pipe -> ERROR_INVALID_PARAMETER */
            static const ULONG dcls[6] = { 10, 11, 14, 15, 19, 20 };
            for (int i = 0; i < 6; i++) {
                SetLastError(0);
                CHECK(!pGFI(h_file, dcls[i], buf, sizeof buf) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "dir cls %lu on file gle=%lu", dcls[i], GetLastError());
                SetLastError(0);
                CHECK(!pGFI(h_pipe, dcls[i], buf, sizeof buf) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "dir cls %lu on pipe gle=%lu", dcls[i], GetLastError());
            }
        }
    }

    /* 2. GetProcessInformation & GetThreadInformation (Sweep 2) */
    {
        typedef BOOL (WINAPI *fn_GPI)(HANDLE, ULONG, LPVOID, DWORD);
        typedef BOOL (WINAPI *fn_GTI)(HANDLE, ULONG, LPVOID, DWORD);
        fn_GPI pGPI = (fn_GPI)GetProcAddress(k32, "GetProcessInformation");
        fn_GTI pGTI = (fn_GTI)GetProcAddress(k32, "GetThreadInformation");
        BYTE buf[64];
        if (pGPI) {
            SetLastError(0); CHECK(!pGPI(GetCurrentProcess(), 0, NULL, 0) && GetLastError() == ERROR_BAD_LENGTH, "GPI 0 null0");
            SetLastError(0); CHECK(!pGPI(h_bad, 2, buf, 4) && GetLastError() == ERROR_BAD_LENGTH, "GPI 2 bad buf4");
            SetLastError(0); CHECK(!pGPI(GetCurrentProcess(), 3, buf, 4) && GetLastError() == ERROR_BAD_LENGTH, "GPI 3 buf4");
            SetLastError(0); CHECK(!pGPI(h_bad, 4, NULL, 0) && GetLastError() == ERROR_BAD_LENGTH, "GPI 4 bad null0");
            SetLastError(0); CHECK(!pGPI(h_bad, 7, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "GPI 7 bad null0");
            SetLastError(0); CHECK(!pGPI(h_bad, 7, buf, 64) && GetLastError() == ERROR_BAD_LENGTH, "GPI 7 bad buf64");
            SetLastError(0); CHECK(!pGPI(h_bad, 7, buf, 4) && GetLastError() == ERROR_INVALID_HANDLE, "GPI 7 bad buf4");
            SetLastError(0); CHECK(!pGPI(GetCurrentProcess(), 9, NULL, 0) && GetLastError() == ERROR_BAD_LENGTH, "GPI 9 self null0");
            SetLastError(0); CHECK(!pGPI(h_bad, 9, buf, 64) && GetLastError() == ERROR_BAD_LENGTH, "GPI 9 bad buf64");
            SetLastError(0); CHECK(!pGPI(GetCurrentProcess(), 11, NULL, 0) && GetLastError() == ERROR_BAD_LENGTH, "GPI 11 null0");
            SetLastError(0);
#ifdef _WIN64
            CHECK(pGPI(h_bad, 11, buf, 4), "GPI 11 bad buf4 x64 gle=%lu", GetLastError());
#else
            CHECK(!pGPI(GetCurrentProcess(), 11, buf, 4) && GetLastError() == ERROR_INVALID_PARAMETER, "GPI 11 buf4 x86 gle=%lu", GetLastError());
#endif
        }
        if (pGTI) {
            SetLastError(0); CHECK(!pGTI(GetCurrentThread(), 0, NULL, 0) && GetLastError() == ERROR_BAD_LENGTH, "GTI 0 null0");
            SetLastError(0); CHECK(!pGTI(h_bad, 0, buf, 64) && GetLastError() == ERROR_BAD_LENGTH, "GTI 0 bad buf64");
            SetLastError(0); CHECK(!pGTI(GetCurrentThread(), 3, buf, 4) && GetLastError() == ERROR_BAD_LENGTH, "GTI 3 self buf4");
            SetLastError(0); CHECK(!pGTI(h_bad, 4, buf, 4) && GetLastError() == ERROR_INVALID_PARAMETER, "GTI 4 bad");
            SetLastError(0); CHECK(!pGTI(h_bad, 10, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "GTI 10 bad null0");
        }
    }

    /* 3. HeapQueryInformation, GetProcessMitigationPolicy, AppPolicyGet*, GetPackageFamilyName, GetLocaleInfoEx (Sweep 3) */
    {
        typedef BOOL (WINAPI *fn_HQI)(HANDLE, int, PVOID, SIZE_T, PSIZE_T);
        fn_HQI pHQI = (fn_HQI)GetProcAddress(k32, "HeapQueryInformation");
        BYTE hbuf[64];
        SIZE_T rl = 0xdeadbeef;
        if (pHQI) {
            SetLastError(0); CHECK(!pHQI(NULL, 0, hbuf, 4, &rl) && GetLastError() == ERROR_NOACCESS, "HQI 0 null gle=%lu", GetLastError());
            SetLastError(0); rl = 0; CHECK(!pHQI(NULL, 1, NULL, 0, &rl) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && rl == 4, "HQI 1 null0");
            SetLastError(0); rl = 0; CHECK(pHQI(GetProcessHeap(), 1, hbuf, 4, &rl) && rl == 4, "HQI 1 proc buf4");
            SetLastError(0); rl = 0; CHECK(pHQI(NULL, 1, hbuf, 4, &rl) && rl == 4, "HQI 1 null buf4");
            memset(hbuf, 0, sizeof hbuf);
            SetLastError(0);
#ifdef _WIN64
            CHECK(!pHQI(GetProcessHeap(), 2, hbuf, 64, &rl) && GetLastError() == ERROR_INVALID_PARAMETER, "HQI 2 x64 buf64 gle=%lu", GetLastError());
#else
            CHECK(!pHQI(GetProcessHeap(), 2, hbuf, 64, &rl) && GetLastError() == ERROR_INVALID_HANDLE, "HQI 2 x86 buf64 gle=%lu", GetLastError());
#endif
        }

        typedef BOOL (WINAPI *fn_GPMP)(HANDLE, int, PVOID, SIZE_T);
        fn_GPMP pGPMP = (fn_GPMP)GetProcAddress(kb ? kb : k32, "GetProcessMitigationPolicy");
        if (pGPMP) {
            BYTE mbuf[16];
            memset(mbuf, 0xA5, sizeof mbuf);
            SetLastError(0);
            CHECK(pGPMP(h_bad, 5, mbuf, sizeof mbuf), "GPMP 5 bad handle gle=%lu", GetLastError());
        }

        typedef LONG (WINAPI *fn_AP)(HANDLE, UINT32 *);
        static const char *const aps[4] = {
            "AppPolicyGetProcessTerminationMethod", "AppPolicyGetThreadInitializationType",
            "AppPolicyGetShowDeveloperDiagnostic",  "AppPolicyGetWindowingModel"
        };
        for (int i = 0; i < 4; i++) {
            fn_AP pAP = (fn_AP)GetProcAddress(kb ? kb : k32, aps[i]);
            if (!pAP) continue;
            UINT32 v = 0x12345678u;
            CHECK(pAP(NULL, &v) == ERROR_INVALID_PARAMETER && v == 0x12345678u, "%s null", aps[i]);
            v = 0x12345678u;
            CHECK((DWORD)pAP(h_bad, &v) == 0xD0000008u && v == 0, "%s bad", aps[i]);
        }

        typedef LONG (WINAPI *fn_GPFN)(HANDLE, UINT32 *, PWSTR);
        fn_GPFN pGPFN = (fn_GPFN)GetProcAddress(kb ? kb : k32, "GetPackageFamilyName");
        if (pGPFN) {
            UINT32 plen = 0;
            CHECK(pGPFN(NULL, &plen, NULL) == ERROR_INVALID_PARAMETER, "GetPackageFamilyName null");
        }

        typedef int (WINAPI *fn_GLIE)(LPCWSTR, LCTYPE, LPWSTR, int);
        fn_GLIE pGLIE = (fn_GLIE)GetProcAddress(k32, "GetLocaleInfoEx");
        if (pGLIE) {
            WCHAR fbuf[64];
            CHECK(pGLIE(L"en-US", 0x58 /* LOCALE_FONTSIGNATURE */, NULL, 0) == 16, "LOCALE_FONTSIGNATURE query len");
            CHECK(pGLIE(L"en-US", 0x58 /* LOCALE_FONTSIGNATURE */, fbuf, 64) == 16, "LOCALE_FONTSIGNATURE fill len");
        }
    }

    /* 4. VirtualAlloc / VirtualProtect protection matrix (Sweep 4) */
    {
        void *pg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        DWORD oldp = 0;
        CHECK(pg != NULL, "VirtualAlloc base page");
        if (pg) {
            static const DWORD bad87[] = { 0x302, 0x502, 0x304, 0x504, 0x410, 0x310, 0x510, 0x420, 0x440, 0x800, 0x8ff };
            for (size_t i = 0; i < sizeof(bad87) / sizeof(bad87[0]); i++) {
                SetLastError(0);
                CHECK(!VirtualProtect(pg, 4096, bad87[i], &oldp) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "VP 0x%lx gle=%lu", (unsigned long)bad87[i], GetLastError());
            }
            static const DWORD bad50[] = { 0x801, 0x802, 0x804, 0x808, 0x810, 0x820, 0x840, 0x880 };
            for (size_t i = 0; i < sizeof(bad50) / sizeof(bad50[0]); i++) {
                SetLastError(0);
                CHECK(!VirtualProtect(pg, 4096, bad50[i], &oldp) && GetLastError() == ERROR_NOT_SUPPORTED,
                      "VP 0x%lx gle=%lu", (unsigned long)bad50[i], GetLastError());
            }
            CHECK(VirtualProtect(pg, 4096, 0x402, &oldp) && VirtualProtect(pg, 4096, 0x404, &oldp), "VP 0x402/0x404 ok");
            VirtualFree(pg, 0, MEM_RELEASE);
        }
        static const DWORD va87[] = { 0x302, 0x502, 0x410, 0x420, 0x440 };
        for (size_t i = 0; i < sizeof(va87) / sizeof(va87[0]); i++) {
            SetLastError(0);
            void *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, va87[i]);
            CHECK(!p && GetLastError() == ERROR_INVALID_PARAMETER, "VA 0x%lx gle=%lu", (unsigned long)va87[i], GetLastError());
            if (p) VirtualFree(p, 0, MEM_RELEASE);
        }
        static const DWORD va50[] = { 0x800, 0x801, 0x804, 0x840, 0x8ff };
        for (size_t i = 0; i < sizeof(va50) / sizeof(va50[0]); i++) {
            SetLastError(0);
            void *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, va50[i]);
            CHECK(!p && GetLastError() == ERROR_NOT_SUPPORTED, "VA 0x%lx gle=%lu", (unsigned long)va50[i], GetLastError());
            if (p) VirtualFree(p, 0, MEM_RELEASE);
        }
    }

    /* 5. GetHandleInformation / SetHandleInformation on pseudo-handles (Sweep 4) */
    {
        DWORD fl = 0xdead;
        CHECK(GetHandleInformation(GetCurrentProcess(), &fl) && fl == 0, "GHI self_proc");
        fl = 0xdead;
        CHECK(GetHandleInformation(GetCurrentThread(), &fl) && fl == 0, "GHI self_thr");
        fl = 0xdead;
        CHECK(GetHandleInformation(INVALID_HANDLE_VALUE, &fl) && fl == 0, "GHI inv");
        SetLastError(0); CHECK(!SetHandleInformation(GetCurrentProcess(), 1, 1) && GetLastError() == ERROR_ACCESS_DENIED, "SHI self_proc");
        SetLastError(0); CHECK(!SetHandleInformation(GetCurrentThread(), 1, 1) && GetLastError() == ERROR_ACCESS_DENIED, "SHI self_thr");
        SetLastError(0); CHECK(!SetHandleInformation(INVALID_HANDLE_VALUE, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED, "SHI inv");
    }

    /* 6. GetModuleHandleExW, GetDriveTypeW, GetNamedPipeHandleStateW, VerifyVersionInfoW, Reparse FSCTL (Sweep 4) */
    {
        HMODULE hm = (HMODULE)1;
        for (DWORD f = 4; f <= 6; f++) {
            SetLastError(0);
            CHECK(!GetModuleHandleExW(f, NULL, &hm) && GetLastError() == ERROR_INVALID_PARAMETER && hm == NULL,
                  "GMHEW f=0x%lx null gle=%lu", (unsigned long)f, GetLastError());
        }
        CHECK(GetDriveTypeW(L"\\\\.\\pipe\\") == DRIVE_UNKNOWN, "GetDriveTypeW pipe");

        DWORD st = 0, inst = 0;
        SetLastError(0);
        CHECK(!GetNamedPipeHandleStateW(h_file, &st, &inst, NULL, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "GNPHS file gle=%lu", GetLastError());
        SetLastError(0);
        CHECK(GetNamedPipeHandleStateW(h_bad, NULL, NULL, NULL, NULL, NULL, 0), "GNPHS bad all_null");

        OSVERSIONINFOEXW ovi;
        memset(&ovi, 0, sizeof ovi);
        ovi.dwOSVersionInfoSize = sizeof ovi;
        SetLastError(0); CHECK(!VerifyVersionInfoW(&ovi, 0, 0) && GetLastError() == ERROR_BAD_ARGUMENTS, "VVI mask_zero");
        SetLastError(0); CHECK(!VerifyVersionInfoW(&ovi, VER_MAJORVERSION, 0) && GetLastError() == ERROR_OLD_WIN_VERSION, "VVI cond_zero gle=%lu", GetLastError());

        BYTE in4[4] = { 0 }, out4[4] = { 0 };
        DWORD br = 0;
        SetLastError(0); CHECK(!DeviceIoControl(h_file, 0x000900A8u, in4, 4, out4, 4, &br, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "reparse file in4 gle=%lu", GetLastError());
        SetLastError(0); CHECK(!DeviceIoControl(h_pipe, 0x000900A8u, NULL, 0, NULL, 0, &br, NULL) && GetLastError() == ERROR_NOT_SUPPORTED, "reparse pipe gle=%lu", GetLastError());
    }

    /* 7. GetThreadContext / SetThreadContext ContextFlags (Sweep 4) */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE thr = CreateThread(NULL, 0, worker_proc, ev, CREATE_SUSPENDED, NULL);
        CHECK(thr != NULL, "suspended worker thread");
        if (thr) {
            static unsigned char raw[sizeof(CONTEXT) + 128];
            CONTEXT *ctx = (CONTEXT *)(((uintptr_t)raw + 63u) & ~(uintptr_t)63u);
            memset(ctx, 0, sizeof(CONTEXT) + 64);
            ctx->ContextFlags = 0;
            SetLastError(0);
            CHECK(GetThreadContext(thr, ctx) && GetLastError() == 0, "GTC zero");
#ifdef _WIN64
            CHECK(ctx->ContextFlags == 0x00100000u, "GTC zero out_flags=0x%lx", (unsigned long)ctx->ContextFlags);
#else
            CHECK(ctx->ContextFlags == 0x00010000u, "GTC zero out_flags=0x%lx", (unsigned long)ctx->ContextFlags);
#endif
            memset(ctx, 0, sizeof(CONTEXT) + 64);
            ctx->ContextFlags = 0xFFFFFFFFu;
            SetLastError(0);
            BOOL ok_g = GetThreadContext(thr, ctx);
            DWORD gle_g = GetLastError();
#ifdef _WIN64
            CHECK(ok_g && gle_g == 0, "GTC allbits x64 ok=%d gle=%lu", ok_g, (unsigned long)gle_g);
#else
            CHECK(!ok_g && gle_g == ERROR_INVALID_PARAMETER, "GTC allbits x86 ok=%d gle=%lu", ok_g, (unsigned long)gle_g);
#endif
            memset(ctx, 0, sizeof(CONTEXT) + 64);
            ctx->ContextFlags = CONTEXT_ALL;
            CHECK(GetThreadContext(thr, ctx), "GTC all");
            ctx->ContextFlags = 0xFFFFFFFFu;
            SetLastError(0);
            BOOL ok_s = SetThreadContext(thr, ctx);
            DWORD gle_s = GetLastError();
#ifdef _WIN64
            CHECK(ok_s && gle_s == 0, "STC allbits x64 ok=%d gle=%lu", ok_s, (unsigned long)gle_s);
#else
            CHECK(!ok_s && gle_s == ERROR_INVALID_PARAMETER, "STC allbits x86 ok=%d gle=%lu", ok_s, (unsigned long)gle_s);
#endif
            SetEvent(ev);
            ResumeThread(thr);
            WaitForSingleObject(thr, 2000);
            CloseHandle(thr);
        }
        CloseHandle(ev);
    }

    if (h_pipe != INVALID_HANDLE_VALUE) CloseHandle(h_pipe);
    if (h_dir != INVALID_HANDLE_VALUE) CloseHandle(h_dir);
    if (h_file != INVALID_HANDLE_VALUE) CloseHandle(h_file);
    DeleteFileW(tmp_file);

    if (!fails) printf("WAVE_939 OK\n");
    return fails ? 1 : 0;
}
