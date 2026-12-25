/*
 * Wave BD (1439) regression test:
 * 1. WriteProcessMemory / ReadProcessMemory addr+n & buf+n wraparound & signedness (self + remote),
 *    leaving remote/local RW/RO/RX pages untouched and RX protections unchanged.
 * 2. i386 NtWow64ReadVirtualMemory64 / NtWow64WriteVirtualMemory64 47-bit wraparound -> STATUS_ACCESS_VIOLATION.
 * 3. dbgeng (IDebugDataSpaces::ReadVirtual/WriteVirtual) & dbghelp (StackWalk64) self PAGE_GUARD preservation
 *    and i386 >4 GiB remote truncation guard.
 * 4. x86_64 64->32 WoW64 host-module parity in NtQueryVirtualMemory (classes 0, 2, 3, 5, 6, 7, 8) and
 *    VirtualQueryEx (plus unified GetMappedFileNameW and access-right enforcement).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#include <psapi.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS_)0x00000000L)
#endif
#ifndef STATUS_BUFFER_OVERFLOW
#define STATUS_BUFFER_OVERFLOW ((NTSTATUS_)0x80000005L)
#endif
#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS_)0xC0000004L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((NTSTATUS_)0xC0000005L)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS_)0xC0000022L)
#endif

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} UNICODE_STRING_;

typedef struct {
    PVOID AllocationBase;
    ULONG AllocationProtect;
    ULONG RegionType;
    SIZE_T RegionSize;
    SIZE_T CommitSize;
    ULONG_PTR PartitionId;
    ULONG_PTR NodePreference;
} MRI_;

typedef struct {
    PVOID ImageBase;
    SIZE_T SizeOfImage;
    ULONG ImageFlags;
} MII_;

typedef NTSTATUS_ (WINAPI *pNtQueryVirtualMemory_t)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
#ifndef _WIN64
typedef NTSTATUS_ (WINAPI *pNtWow64ReadVirtualMemory64_t)(HANDLE, ULONG64, void *, ULONG64, ULONG64 *);
typedef NTSTATUS_ (WINAPI *pNtWow64WriteVirtualMemory64_t)(HANDLE, ULONG64, const void *, ULONG64, ULONG64 *);
#endif

static const GUID kIID_IDebugClient     = { 0x27fe5639, 0x8407, 0x4f47, { 0x83,0x64,0xee,0x11,0x8f,0xb0,0x8a,0xc8 } };
static const GUID kIID_IDebugDataSpaces = { 0x88f7dfab, 0x3ea7, 0x4c3a, { 0xae,0xfb,0xc4,0xe8,0x10,0x61,0x73,0xaa } };

typedef HRESULT (WINAPI *pDebugCreate_t)(const GUID *, void **);
typedef HRESULT (WINAPI *pQI_t)(void *, const GUID *, void **);
typedef ULONG   (WINAPI *pRel_t)(void *);
typedef HRESULT (WINAPI *pAttachProcess_t)(void *, ULONG64, ULONG, ULONG);
typedef HRESULT (WINAPI *pDetachProcesses_t)(void *);
typedef HRESULT (WINAPI *pReadVirtual_t)(void *, ULONG64, void *, ULONG, ULONG *);
typedef HRESULT (WINAPI *pWriteVirtual_t)(void *, ULONG64, void *, ULONG, ULONG *);

static int run_child_mem(void)
{
    BYTE *pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *rx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pair || !rx) return 10;
    memset(pair, 0xAA, 4096);
    memset(pair + 4096, 0xBB, 4096);
    memset(rx, 0x90, 4096);
    DWORD oldp = 0;
    if (!VirtualProtect(pair + 4096, 4096, PAGE_READONLY, &oldp)) return 11;
    if (!VirtualProtect(rx, 4096, PAGE_EXECUTE_READ, &oldp)) return 12;

    printf("ADDR %llx %llx\n", (unsigned long long)(ULONG_PTR)pair, (unsigned long long)(ULONG_PTR)rx);
    fflush(stdout);

    /* Wait until parent closes our stdin pipe. */
    char c = 0;
    DWORD got = 0;
    ReadFile(GetStdHandle(STD_INPUT_HANDLE), &c, 1, &got, NULL);

    MEMORY_BASIC_INFORMATION mbi;
    int bad = 0;
    for (int i = 0; i < 4096; i++) {
        if (pair[i] != 0xAA) { bad = 20; break; }
        if (pair[4096 + i] != 0xBB) { bad = 21; break; }
        if (rx[i] != 0x90) { bad = 22; break; }
    }
    if (!bad && (!VirtualQuery(pair + 4096, &mbi, sizeof mbi) || mbi.Protect != PAGE_READONLY)) bad = 23;
    if (!bad && (!VirtualQuery(rx, &mbi, sizeof mbi) || mbi.Protect != PAGE_EXECUTE_READ)) bad = 24;
    VirtualFree(pair, 0, MEM_RELEASE);
    VirtualFree(rx, 0, MEM_RELEASE);
    return bad;
}

static void test_wpm_rpm_and_dbg(void)
{
    HANDLE self = GetCurrentProcess();
    BYTE *pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *rx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pair && rx, "VirtualAlloc self pages failed");
    if (!pair || !rx) return;
    memset(pair, 0xAA, 4096);
    memset(pair + 4096, 0xBB, 4096);
    memset(rx, 0x90, 4096);
    DWORD oldp = 0;
    CHECK(VirtualProtect(pair + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO failed");
    CHECK(VirtualProtect(rx, 4096, PAGE_EXECUTE_READ, &oldp), "VirtualProtect RX failed");

    BYTE src[64], dst[64];
    memset(src, 0x55, sizeof src);
    memset(dst, 0xA5, sizeof dst);
    SIZE_T done = 999;

    /* Self WPM addr+n wraparound on RW+RO and RX pages: must reject with ERROR_NOACCESS and *done == 0 */
    SetLastError(0);
    done = 999;
    CHECK(!WriteProcessMemory(self, pair + 0x800, src, (SIZE_T)-0x400, &done) &&
          GetLastError() == ERROR_NOACCESS && done == 0,
          "self WPM RW wrap: err=%lu done=%Iu", GetLastError(), done);
    CHECK(pair[0x800] == 0xAA && pair[4096] == 0xBB, "self WPM RW wrap mutated pages");

    SetLastError(0);
    done = 999;
    CHECK(!WriteProcessMemory(self, rx + 0x800, src, (SIZE_T)-0x400, &done) &&
          GetLastError() == ERROR_NOACCESS && done == 0,
          "self WPM RX wrap: err=%lu done=%Iu", GetLastError(), done);
    MEMORY_BASIC_INFORMATION mbi;
    CHECK(rx[0x800] == 0x90 && VirtualQuery(rx, &mbi, sizeof mbi) && mbi.Protect == PAGE_EXECUTE_READ,
          "self WPM RX wrap mutated page or protection (0x%lx)", mbi.Protect);

    /* Self WPM buf+n wraparound */
    SetLastError(0);
    done = 999;
    CHECK(!WriteProcessMemory(self, pair, (const void *)(~(ULONG_PTR)0 - 0x100), 0x200, &done) &&
          GetLastError() == ERROR_NOACCESS && done == 0,
          "self WPM buf wrap: err=%lu done=%Iu", GetLastError(), done);
    CHECK(pair[0] == 0xAA, "self WPM buf wrap mutated page");

    /* Self RPM wraparound / high-range parity (Win11 26100 sweep111_win26100_x64.tsv:3596,6095 -> 998 ERROR_NOACCESS;
     * sweep111_win26100_x86.tsv:1436,2532,3566,4662 -> 299 ERROR_PARTIAL_COPY as WoW64 zero-extends below 47-bit limit) */
#ifdef _WIN64
    const DWORD rpm_wrap_err = ERROR_NOACCESS;
#else
    const DWORD rpm_wrap_err = ERROR_PARTIAL_COPY;
#endif
    SetLastError(0);
    done = 999;
    CHECK(!ReadProcessMemory(self, NULL, dst, (SIZE_T)-1, &done) &&
          GetLastError() == rpm_wrap_err && done == 0,
          "self RPM NULL/(SIZE_T)-1: err=%lu done=%Iu want %lu/0", GetLastError(), done, rpm_wrap_err);
    CHECK(dst[0] == 0xA5 && dst[sizeof(dst) - 1] == 0xA5, "self RPM wrap overwrote dst");

    SetLastError(0);
    done = 999;
    CHECK(!ReadProcessMemory(self, pair, (void *)(~(ULONG_PTR)0 - 0x100), 0x200, &done) &&
          GetLastError() == rpm_wrap_err && done == 0,
          "self RPM buf wrap: err=%lu done=%Iu want %lu/0", GetLastError(), done, rpm_wrap_err);

    SetLastError(0);
    done = 999;
    CHECK(!ReadProcessMemory(self, (const void *)(~(ULONG_PTR)0 - 0x100), dst, 0x200, &done) &&
          GetLastError() == rpm_wrap_err && done == 0,
          "self RPM addr wrap: err=%lu done=%Iu want %lu/0", GetLastError(), done, rpm_wrap_err);

#ifndef _WIN64
    /* i386 NtWow64ReadVirtualMemory64 / NtWow64WriteVirtualMemory64 47-bit wraparound -> STATUS_ACCESS_VIOLATION */
    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    pNtWow64ReadVirtualMemory64_t pR64 = (pNtWow64ReadVirtualMemory64_t)GetProcAddress(hnt, "NtWow64ReadVirtualMemory64");
    pNtWow64WriteVirtualMemory64_t pW64 = (pNtWow64WriteVirtualMemory64_t)GetProcAddress(hnt, "NtWow64WriteVirtualMemory64");
    if (pR64 && pW64) {
        ULONG64 got64 = 999;
        NTSTATUS_ st = pR64(self, 0x7FFFFFFFFFF0ULL, dst, 0x20ULL, &got64);
        CHECK(st == STATUS_ACCESS_VIOLATION && got64 == 0,
              "NtWow64ReadVirtualMemory64 47-bit wrap: st=0x%08lx got=%llu", (unsigned long)st, (unsigned long long)got64);
        got64 = 999;
        st = pW64(self, 0x7FFFFFFFFFF0ULL, src, 0x20ULL, &got64);
        CHECK(st == STATUS_ACCESS_VIOLATION && got64 == 0,
              "NtWow64WriteVirtualMemory64 47-bit wrap: st=0x%08lx got=%llu", (unsigned long)st, (unsigned long long)got64);
    }
#endif

    /* Spawn same-arch child to test remote WPM/RPM wraparound & i386 dbgeng >4 GiB remote guard */
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE out_r = NULL, out_w = NULL, in_r = NULL, in_w = NULL;
    CHECK(CreatePipe(&out_r, &out_w, &sa, 0) && CreatePipe(&in_r, &in_w, &sa, 0), "CreatePipe failed");
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);

    WCHAR self_path[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, self_path, ARRAYSIZE(self_path));
    _snwprintf(cmd, ARRAYSIZE(cmd), L"\"%s\" --child-mem", self_path);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_r;
    si.hStdOutput = out_w;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    memset(&pi, 0, sizeof pi);
    BOOL spawned = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(out_w);
    CloseHandle(in_r);
    CHECK(spawned, "CreateProcessW(--child-mem) failed: %lu", GetLastError());

    unsigned long long r_pair = 0, r_rx = 0;
    if (spawned) {
        char line[128];
        DWORD got = 0, total = 0;
        while (total + 1 < sizeof line && ReadFile(out_r, line + total, 1, &got, NULL) && got == 1) {
            if (line[total] == '\n') break;
            total++;
        }
        line[total] = 0;
        CHECK(sscanf(line, "ADDR %llx %llx", &r_pair, &r_rx) == 2 && r_pair && r_rx,
              "child ADDR parse failed: '%s'", line);

        if (r_pair && r_rx) {
            /* Remote WPM wraparound on RW+RO pair */
            SetLastError(0);
            done = 999;
            CHECK(!WriteProcessMemory(pi.hProcess, (void *)(ULONG_PTR)(r_pair + 0x800), src, (SIZE_T)-0x400, &done) &&
                  GetLastError() == ERROR_NOACCESS && done == 0,
                  "remote WPM RW wrap: err=%lu done=%Iu", GetLastError(), done);

            /* Remote WPM wraparound on RX page (must not VirtualProtect or overwrite) */
            SetLastError(0);
            done = 999;
            CHECK(!WriteProcessMemory(pi.hProcess, (void *)(ULONG_PTR)(r_rx + 0x800), src, (SIZE_T)-0x400, &done) &&
                  GetLastError() == ERROR_NOACCESS && done == 0,
                  "remote WPM RX wrap: err=%lu done=%Iu", GetLastError(), done);

            /* Remote WPM buf+n wraparound */
            SetLastError(0);
            done = 999;
            CHECK(!WriteProcessMemory(pi.hProcess, (void *)(ULONG_PTR)r_pair,
                                      (const void *)(~(ULONG_PTR)0 - 0x100), 0x200, &done) &&
                  GetLastError() == ERROR_NOACCESS && done == 0,
                  "remote WPM buf wrap: err=%lu done=%Iu", GetLastError(), done);

            /* Remote RPM NULL / (SIZE_T)-1 buf wrap -> ERROR_NOACCESS */
            memset(dst, 0xA5, sizeof dst);
            SetLastError(0);
            done = 999;
            CHECK(!ReadProcessMemory(pi.hProcess, NULL, dst, (SIZE_T)-1, &done) &&
                  GetLastError() == ERROR_NOACCESS && done == 0,
                  "remote RPM NULL/(SIZE_T)-1: err=%lu done=%Iu want NOACCESS/0", GetLastError(), done);

            /* Verify remote pages still hold original sentinels via ReadProcessMemory */
            BYTE chk[16];
            CHECK(ReadProcessMemory(pi.hProcess, (void *)(ULONG_PTR)(r_pair + 0x800), chk, 16, &done) &&
                  done == 16 && chk[0] == 0xAA, "remote RW page corrupted");
            CHECK(ReadProcessMemory(pi.hProcess, (void *)(ULONG_PTR)(r_pair + 4096), chk, 16, &done) &&
                  done == 16 && chk[0] == 0xBB, "remote RO page corrupted");
            CHECK(ReadProcessMemory(pi.hProcess, (void *)(ULONG_PTR)(r_rx + 0x800), chk, 16, &done) &&
                  done == 16 && chk[0] == 0x90, "remote RX page corrupted");

#ifndef _WIN64
            /* i386 dbgeng remote >4 GiB address must NOT truncate to low-32-bit child memory */
            HMODULE hdbe = LoadLibraryA("dbgeng.dll");
            if (hdbe) {
                pDebugCreate_t pDC = (pDebugCreate_t)GetProcAddress(hdbe, "DebugCreate");
                void *client = NULL, *ds = NULL;
                if (pDC && SUCCEEDED(pDC(&kIID_IDebugClient, &client)) && client) {
                    void **cv = *(void ***)client;
                    if (SUCCEEDED(((pQI_t)cv[0])(client, &kIID_IDebugDataSpaces, &ds)) && ds) {
                        void **dv = *(void ***)ds;
                        CHECK(SUCCEEDED(((pAttachProcess_t)cv[12])(client, 0, pi.dwProcessId, 2)),
                              "dbgeng AttachProcess(child) failed");
                        ULONG rd_b = 999, wr_b = 999;
                        BYTE b[16];
                        memset(b, 0x33, sizeof b);
                        HRESULT hr_r = ((pReadVirtual_t)dv[3])(ds, 0x100000000ULL | (ULONG64)(ULONG_PTR)r_pair, b, sizeof b, &rd_b);
                        CHECK(FAILED(hr_r) && rd_b == 0 && b[0] == 0x33,
                              "i386 dbgeng ReadVirtual >4GiB truncated: hr=0x%08lx rd=%lu b0=0x%02x",
                              (unsigned long)hr_r, rd_b, b[0]);
                        HRESULT hr_w = ((pWriteVirtual_t)dv[4])(ds, 0x100000000ULL | (ULONG64)(ULONG_PTR)r_pair, src, sizeof b, &wr_b);
                        CHECK(FAILED(hr_w), "i386 dbgeng WriteVirtual >4GiB truncated: hr=0x%08lx", (unsigned long)hr_w);
                        ((pDetachProcesses_t)cv[25])(client);
                        ((pRel_t)dv[2])(ds);
                    }
                    ((pRel_t)cv[2])(client);
                }
            }
#endif
        }

        /* Release child and confirm child's own integrity check passed (exit code 0) */
        CloseHandle(in_w);
        in_w = NULL;
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child timed out");
        DWORD ec = 99;
        CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 0, "child memory/protect check failed: exit=%lu", ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (in_w) CloseHandle(in_w);
    CloseHandle(out_r);

    /* Self dbgeng PAGE_GUARD preservation (ReadVirtual must fail without stripping PAGE_GUARD) */
    HMODULE hdbe = LoadLibraryA("dbgeng.dll");
    CHECK(hdbe != NULL, "LoadLibraryA(dbgeng.dll) failed: %lu", GetLastError());
    if (hdbe) {
        pDebugCreate_t pDC = (pDebugCreate_t)GetProcAddress(hdbe, "DebugCreate");
        void *client = NULL, *ds = NULL;
        CHECK(pDC && SUCCEEDED(pDC(&kIID_IDebugClient, &client)) && client, "DebugCreate failed");
        if (client) {
            void **cv = *(void ***)client;
            CHECK(SUCCEEDED(((pQI_t)cv[0])(client, &kIID_IDebugDataSpaces, &ds)) && ds, "QI IDebugDataSpaces failed");
            if (ds) {
                void **dv = *(void ***)ds;
                CHECK(SUCCEEDED(((pAttachProcess_t)cv[12])(client, 0, GetCurrentProcessId(), 2)),
                      "dbgeng AttachProcess(self) failed");
                BYTE *gp = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(gp != NULL, "VirtualAlloc dbgeng guard page failed");
                if (gp) {
                    memset(gp, 0x5A, 64);
                    CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD failed");
                    BYTE out[16];
                    memset(out, 0x77, sizeof out);
                    ULONG got = 999;
                    HRESULT hr = ((pReadVirtual_t)dv[3])(ds, (ULONG64)(ULONG_PTR)gp, out, sizeof out, &got);
                    CHECK(FAILED(hr) && got == 0 && out[0] == 0x77,
                          "dbgeng self ReadVirtual(PAGE_GUARD): hr=0x%08lx got=%lu", (unsigned long)hr, got);
                    memset(&mbi, 0, sizeof mbi);
                    CHECK(VirtualQuery(gp, &mbi, sizeof mbi) && (mbi.Protect & PAGE_GUARD) != 0,
                          "dbgeng self ReadVirtual stripped PAGE_GUARD (Protect=0x%lx)", mbi.Protect);

                    /* Self WriteVirtual on PAGE_GUARD fails, and WriteVirtual on normal RW succeeds */
                    ULONG wr = 999;
                    HRESULT hrw = ((pWriteVirtual_t)dv[4])(ds, (ULONG64)(ULONG_PTR)gp, src, 16, &wr);
                    CHECK(FAILED(hrw), "dbgeng self WriteVirtual(PAGE_GUARD) unexpectedly succeeded");

                    BYTE rwbuf[16];
                    memset(rwbuf, 0x11, sizeof rwbuf);
                    wr = 0;
                    CHECK(SUCCEEDED(((pWriteVirtual_t)dv[4])(ds, (ULONG64)(ULONG_PTR)rwbuf, src, 16, &wr)) &&
                          wr == 16 && rwbuf[0] == 0x55 && rwbuf[15] == 0x55,
                          "dbgeng self WriteVirtual(RW) failed: wr=%lu", wr);
                    VirtualFree(gp, 0, MEM_RELEASE);
                }
                ((pDetachProcesses_t)cv[25])(client);
                ((pRel_t)dv[2])(ds);
            }
            ((pRel_t)cv[2])(client);
        }
    }

    /* Self dbghelp StackWalk64 PAGE_GUARD preservation (must not strip PAGE_GUARD via tt_mem_readable) */
    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    CHECK(hdbg != NULL, "LoadLibraryA(dbghelp.dll) failed: %lu", GetLastError());
    if (hdbg) {
        typedef BOOL (WINAPI *pStackWalk64_t)(DWORD, HANDLE, HANDLE, LPSTACKFRAME64, PVOID,
                                             PREAD_PROCESS_MEMORY_ROUTINE64, PFUNCTION_TABLE_ACCESS_ROUTINE64,
                                             PGET_MODULE_BASE_ROUTINE64, PTRANSLATE_ADDRESS_ROUTINE64);
        pStackWalk64_t pSW = (pStackWalk64_t)GetProcAddress(hdbg, "StackWalk64");
        CHECK(pSW != NULL, "GetProcAddress(StackWalk64) failed");
        if (pSW) {
            BYTE *gp = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(gp != NULL, "VirtualAlloc dbghelp guard page failed");
            if (gp) {
                memset(gp, 0, 4096);
                CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD failed");
                CONTEXT ctx;
                memset(&ctx, 0, sizeof ctx);
                STACKFRAME64 sf;
                memset(&sf, 0, sizeof sf);
                sf.AddrPC.Mode = AddrModeFlat;
                sf.AddrStack.Mode = AddrModeFlat;
                sf.AddrFrame.Mode = AddrModeFlat;
#ifdef _WIN64
                DWORD mach = IMAGE_FILE_MACHINE_AMD64;
                ctx.ContextFlags = CONTEXT_FULL;
                ctx.Rip = (DWORD64)(ULONG_PTR)&test_wpm_rpm_and_dbg;
                ctx.Rsp = (DWORD64)(ULONG_PTR)gp;
                ctx.Rbp = (DWORD64)(ULONG_PTR)gp;
                sf.AddrPC.Offset = ctx.Rip;
                sf.AddrStack.Offset = ctx.Rsp;
                sf.AddrFrame.Offset = ctx.Rbp;
#else
                DWORD mach = IMAGE_FILE_MACHINE_I386;
                ctx.ContextFlags = CONTEXT_FULL;
                ctx.Eip = (DWORD)(ULONG_PTR)&test_wpm_rpm_and_dbg;
                ctx.Esp = (DWORD)(ULONG_PTR)gp;
                ctx.Ebp = (DWORD)(ULONG_PTR)gp;
                sf.AddrPC.Offset = ctx.Eip;
                sf.AddrStack.Offset = ctx.Esp;
                sf.AddrFrame.Offset = ctx.Ebp;
#endif
                pSW(mach, self, GetCurrentThread(), &sf, &ctx, NULL, NULL, NULL, NULL);
                pSW(mach, self, GetCurrentThread(), &sf, &ctx, NULL, NULL, NULL, NULL);
                memset(&mbi, 0, sizeof mbi);
                CHECK(VirtualQuery(gp, &mbi, sizeof mbi) && (mbi.Protect & PAGE_GUARD) != 0,
                      "dbghelp StackWalk64(PE) stripped PAGE_GUARD (Protect=0x%lx)", mbi.Protect);

                /* Also exercise direct read_mem path (non-PE PC / bridge_host_to_pe) against PAGE_GUARD */
                memset(&ctx, 0, sizeof ctx);
                memset(&sf, 0, sizeof sf);
                sf.AddrPC.Mode = AddrModeFlat;
                sf.AddrStack.Mode = AddrModeFlat;
                sf.AddrFrame.Mode = AddrModeFlat;
                ctx.ContextFlags = CONTEXT_FULL;
#ifdef _WIN64
                ctx.Rip = 0x1000;
                ctx.Rsp = (DWORD64)(ULONG_PTR)gp;
                ctx.Rbp = (DWORD64)(ULONG_PTR)gp;
                sf.AddrPC.Offset = ctx.Rip;
                sf.AddrStack.Offset = ctx.Rsp;
                sf.AddrFrame.Offset = ctx.Rbp;
#else
                ctx.Eip = 0x1000;
                ctx.Esp = (DWORD)(ULONG_PTR)gp;
                ctx.Ebp = (DWORD)(ULONG_PTR)gp;
                sf.AddrPC.Offset = ctx.Eip;
                sf.AddrStack.Offset = ctx.Esp;
                sf.AddrFrame.Offset = ctx.Ebp;
#endif
                pSW(mach, self, GetCurrentThread(), &sf, &ctx, NULL, NULL, NULL, NULL);
                pSW(mach, self, GetCurrentThread(), &sf, &ctx, NULL, NULL, NULL, NULL);
                memset(&mbi, 0, sizeof mbi);
                CHECK(VirtualQuery(gp, &mbi, sizeof mbi) && (mbi.Protect & PAGE_GUARD) != 0,
                      "dbghelp StackWalk64(direct read_mem) stripped PAGE_GUARD (Protect=0x%lx)", mbi.Protect);
                VirtualFree(gp, 0, MEM_RELEASE);
            }
        }
    }

    VirtualFree(pair, 0, MEM_RELEASE);
    VirtualFree(rx, 0, MEM_RELEASE);
}

#ifdef _WIN64
struct wow64_mods_ctx {
    DWORD64 ntdll_base;
    DWORD ntdll_size;
    DWORD64 wow64_base;
    DWORD wow64_size;
};

static BOOL ends_with_w(const WCHAR *s, size_t slen, const WCHAR *sfx)
{
    size_t xl = wcslen(sfx);
    return slen >= xl && _wcsnicmp(s + slen - xl, sfx, xl) == 0;
}

static BOOL CALLBACK enum_wow64_cb(PCWSTR name, DWORD64 base, ULONG size, PVOID ctx)
{
    struct wow64_mods_ctx *c = (struct wow64_mods_ctx *)ctx;
    const WCHAR *bn = wcsrchr(name, L'\\');
    bn = bn ? bn + 1 : name;
    if (base >= 0x100000000ULL) {
        if (_wcsicmp(bn, L"ntdll.dll") == 0 && !c->ntdll_base) {
            c->ntdll_base = base;
            c->ntdll_size = size;
        } else if (_wcsicmp(bn, L"wow64.dll") == 0 && !c->wow64_base) {
            c->wow64_base = base;
            c->wow64_size = size;
        }
    }
    return TRUE;
}

static void check_wow64_vm_queries(HANDLE proc, HANDLE hlim, DWORD64 mod_base, DWORD mod_size,
                                   const WCHAR *expected_tail, BOOL is_synthetic)
{
    pNtQueryVirtualMemory_t pNtQVM = (pNtQueryVirtualMemory_t)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtQueryVirtualMemory");
    CHECK(pNtQVM != NULL, "GetProcAddress(NtQueryVirtualMemory) failed");
    if (!pNtQVM) return;

    const void *hdr_addr = (const void *)(ULONG_PTR)mod_base;
    const void *code_addr = (const void *)(ULONG_PTR)(mod_base + 0x2000);

    /* 1. VirtualQueryEx (header + code offset) */
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    SIZE_T vqr = VirtualQueryEx(proc, hdr_addr, &mbi, sizeof mbi);
    CHECK(vqr == sizeof mbi, "VirtualQueryEx(%ls hdr) ret=%Iu err=%lu", expected_tail, vqr, GetLastError());
    CHECK(mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE && mbi.AllocationBase == hdr_addr &&
          mbi.BaseAddress == hdr_addr,
          "VirtualQueryEx(%ls hdr) state=0x%lx type=0x%lx ab=%p ba=%p",
          expected_tail, mbi.State, mbi.Type, mbi.AllocationBase, mbi.BaseAddress);
    if (is_synthetic) {
        CHECK(mbi.Protect == PAGE_READONLY && mbi.RegionSize == 0x1000 &&
              mbi.AllocationProtect == PAGE_EXECUTE_WRITECOPY,
              "VirtualQueryEx(%ls hdr) prot=0x%lx rsz=0x%Ix ap=0x%lx",
              expected_tail, mbi.Protect, mbi.RegionSize, mbi.AllocationProtect);
    }

    memset(&mbi, 0, sizeof mbi);
    vqr = VirtualQueryEx(proc, code_addr, &mbi, sizeof mbi);
    CHECK(vqr == sizeof mbi && mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE &&
          mbi.AllocationBase == hdr_addr && mbi.BaseAddress == code_addr,
          "VirtualQueryEx(%ls +0x2000) ret=%Iu state=0x%lx type=0x%lx ab=%p ba=%p",
          expected_tail, vqr, mbi.State, mbi.Type, mbi.AllocationBase, mbi.BaseAddress);
    if (is_synthetic) {
        CHECK(mbi.Protect == PAGE_EXECUTE_READ && mbi.RegionSize == (SIZE_T)(mod_size - 0x2000),
              "VirtualQueryEx(%ls +0x2000) prot=0x%lx rsz=0x%Ix want 0x%lx",
              expected_tail, mbi.Protect, mbi.RegionSize, (unsigned long)(mod_size - 0x2000));
    }

    /* 2. NtQueryVirtualMemory cls=0 & cls=8 */
    for (int i = 0; i < 2; i++) {
        int cls = i == 0 ? 0 : 8;
        MEMORY_BASIC_INFORMATION qmbi;
        memset(&qmbi, 0, sizeof qmbi);
        SIZE_T ret = 0;
        NTSTATUS_ st = pNtQVM(proc, code_addr, cls, &qmbi, sizeof qmbi, &ret);
        CHECK(st == STATUS_SUCCESS && ret == sizeof qmbi && qmbi.AllocationBase == hdr_addr &&
              qmbi.BaseAddress == code_addr && qmbi.State == MEM_COMMIT && qmbi.Type == MEM_IMAGE,
              "NtQVM(%ls cls=%d) st=0x%08lx ret=%Iu ab=%p", expected_tail, cls, (unsigned long)st, ret, qmbi.AllocationBase);
    }

    /* 3. NtQueryVirtualMemory cls=2 (MemoryMappedFilenameInformation) + length errors + GetMappedFileNameW */
    union {
        UNICODE_STRING_ us;
        char raw[sizeof(UNICODE_STRING_) + 1024 * sizeof(WCHAR)];
    } fn;
    SIZE_T ret = 0;
    NTSTATUS_ st = pNtQVM(proc, code_addr, 2, &fn, sizeof(UNICODE_STRING_) - 1, &ret);
    CHECK(st == STATUS_INFO_LENGTH_MISMATCH && ret > sizeof(UNICODE_STRING_),
          "NtQVM(%ls cls=2 short) st=0x%08lx ret=%Iu", expected_tail, (unsigned long)st, ret);
    SIZE_T need = ret;
    ret = 0;
    st = pNtQVM(proc, code_addr, 2, &fn, sizeof(UNICODE_STRING_), &ret);
    CHECK(st == STATUS_BUFFER_OVERFLOW && ret == need,
          "NtQVM(%ls cls=2 overflow) st=0x%08lx ret=%Iu need=%Iu", expected_tail, (unsigned long)st, ret, need);
    memset(&fn, 0, sizeof fn);
    ret = 0;
    st = pNtQVM(proc, code_addr, 2, &fn, sizeof fn, &ret);
    CHECK(st == STATUS_SUCCESS && ret == need && fn.us.Buffer != NULL &&
          ends_with_w(fn.us.Buffer, fn.us.Length / sizeof(WCHAR), expected_tail),
          "NtQVM(%ls cls=2 ok) st=0x%08lx ret=%Iu path='%.*ls'",
          expected_tail, (unsigned long)st, ret, (int)(fn.us.Length / sizeof(WCHAR)), fn.us.Buffer ? fn.us.Buffer : L"");

    WCHAR mfn[MAX_PATH * 2];
    DWORD mfn_len = GetMappedFileNameW(proc, (void *)(ULONG_PTR)mod_base, mfn, ARRAYSIZE(mfn));
    CHECK(mfn_len > 0 && ends_with_w(mfn, mfn_len, expected_tail),
          "GetMappedFileNameW(%ls) len=%lu err=%lu path='%ls'", expected_tail, mfn_len, GetLastError(), mfn);

    /* 4. NtQueryVirtualMemory cls=3 & cls=7 (MemoryRegionInformation[Ex]) */
    for (int i = 0; i < 2; i++) {
        int cls = i == 0 ? 3 : 7;
        MRI_ mri;
        memset(&mri, 0xCC, sizeof mri);
        ret = 0;
        st = pNtQVM(proc, code_addr, cls, &mri, sizeof mri, &ret);
        CHECK(st == STATUS_SUCCESS && ret == sizeof mri &&
              mri.AllocationBase == hdr_addr && mri.AllocationProtect == PAGE_EXECUTE_WRITECOPY &&
              mri.RegionType == 0 && mri.RegionSize == mod_size && mri.CommitSize == mod_size,
              "NtQVM(%ls cls=%d) st=0x%08lx ab=%p ap=0x%lx rt=0x%lx rsz=0x%Ix csz=0x%Ix",
              expected_tail, cls, (unsigned long)st, mri.AllocationBase, mri.AllocationProtect,
              mri.RegionType, mri.RegionSize, mri.CommitSize);
    }

    /* 5. NtQueryVirtualMemory cls=5 (MemorySharedCommitInformation) */
    SIZE_T pages = 0;
    ret = 0;
    st = pNtQVM(proc, code_addr, 5, &pages, sizeof pages, &ret);
    CHECK(st == STATUS_SUCCESS && ret == sizeof pages && pages == (SIZE_T)(mod_size >> 12),
          "NtQVM(%ls cls=5) st=0x%08lx ret=%Iu pages=%Iu want=%Iu",
          expected_tail, (unsigned long)st, ret, pages, (SIZE_T)(mod_size >> 12));

    /* 6. NtQueryVirtualMemory cls=6 (MemoryImageInformation) */
    MII_ mii;
    memset(&mii, 0xCC, sizeof mii);
    ret = 0;
    st = pNtQVM(proc, code_addr, 6, &mii, sizeof mii, &ret);
    CHECK(st == STATUS_SUCCESS && ret == sizeof mii &&
          mii.ImageBase == hdr_addr && mii.SizeOfImage == mod_size && mii.ImageFlags == 0,
          "NtQVM(%ls cls=6) st=0x%08lx ret=%Iu ib=%p sz=0x%Ix fl=0x%lx",
          expected_tail, (unsigned long)st, ret, mii.ImageBase, mii.SizeOfImage, mii.ImageFlags);

    /* 7. Access checks with PROCESS_QUERY_LIMITED_INFORMATION handle */
    if (hlim) {
        memset(&mbi, 0, sizeof mbi);
        CHECK(VirtualQueryEx(hlim, hdr_addr, &mbi, sizeof mbi) == sizeof mbi && mbi.AllocationBase == hdr_addr,
              "VirtualQueryEx(LIMITED, %ls) failed: err=%lu", expected_tail, GetLastError());
        ret = 0;
        CHECK(pNtQVM(hlim, hdr_addr, 0, &mbi, sizeof mbi, &ret) == STATUS_SUCCESS,
              "NtQVM(LIMITED, %ls cls=0) failed", expected_tail);
        static const int priv_cls[] = { 2, 3, 5, 6, 7, 8 };
        for (size_t i = 0; i < ARRAYSIZE(priv_cls); i++) {
            char scratch[512];
            ret = 0;
            st = pNtQVM(hlim, hdr_addr, priv_cls[i], scratch, sizeof scratch, &ret);
            CHECK(st == STATUS_ACCESS_DENIED,
                  "NtQVM(LIMITED, %ls cls=%d) st=0x%08lx want ACCESS_DENIED",
                  expected_tail, priv_cls[i], (unsigned long)st);
        }
    }
}

static void test_wow64_host_vm_queries(void)
{
    WCHAR wowdir[MAX_PATH], cmd[MAX_PATH + 32];
    if (!GetSystemWow64DirectoryW(wowdir, ARRAYSIZE(wowdir))) return;
    _snwprintf(cmd, ARRAYSIZE(cmd), L"%s\\msinfo32.exe", wowdir);
    if (GetFileAttributesW(cmd) == INVALID_FILE_ATTRIBUTES) return;

    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    CHECK(hdbg != NULL, "LoadLibraryA(dbghelp.dll) failed");
    if (!hdbg) return;
    typedef BOOL (WINAPI *pEnumLoadedW64_t)(HANDLE, PENUMLOADED_MODULES_CALLBACKW64, PVOID);
    pEnumLoadedW64_t pEnum = (pEnumLoadedW64_t)GetProcAddress(hdbg, "EnumerateLoadedModulesW64");
    CHECK(pEnum != NULL, "GetProcAddress(EnumerateLoadedModulesW64) failed");
    if (!pEnum) return;

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "CreateProcessW(%ls) failed: %lu", cmd, GetLastError());
    if (!pi.hProcess) return;
    WaitForInputIdle(pi.hProcess, 5000);

    struct wow64_mods_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    CHECK(pEnum(pi.hProcess, enum_wow64_cb, &ctx), "EnumerateLoadedModulesW64 failed: %lu", GetLastError());
    CHECK(ctx.ntdll_base >= 0x100000000ULL && ctx.ntdll_size >= 0x10000,
          "missing x64 ntdll base=0x%llx sz=0x%lx", (unsigned long long)ctx.ntdll_base, ctx.ntdll_size);
    CHECK(ctx.wow64_base >= 0x100000000ULL && ctx.wow64_size >= 0x10000,
          "missing wow64.dll base=0x%llx sz=0x%lx", (unsigned long long)ctx.wow64_base, ctx.wow64_size);

    HANDLE hlim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
    CHECK(hlim != NULL, "OpenProcess(LIMITED) failed: %lu", GetLastError());

    if (ctx.ntdll_base)
        check_wow64_vm_queries(pi.hProcess, hlim, ctx.ntdll_base, ctx.ntdll_size, L"\\windows\\system32\\ntdll.dll", FALSE);
    if (ctx.wow64_base)
        check_wow64_vm_queries(pi.hProcess, hlim, ctx.wow64_base, ctx.wow64_size, L"\\windows\\system32\\wow64.dll", TRUE);

    /* An address above the WoW64 host modules is free memory, and the address space ends at 7FFFFFFF0000 (Win11 26100, x64 row
     * q1440.other.VirtualQueryEx.walk of sweep346: last region state=10000 protect=1 type=0 base=7FFC4C429000 size=3B3BC7000,
     * then 0 with error 87; this line expected the query of the free address to fail) */
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0xCC, sizeof mbi);
    CHECK(VirtualQueryEx(pi.hProcess, (const void *)(ULONG_PTR)0x7FFF12340000ULL, &mbi, sizeof mbi) == sizeof mbi &&
          mbi.State == MEM_FREE && mbi.Protect == PAGE_NOACCESS && mbi.Type == 0 && mbi.AllocationBase == NULL &&
          mbi.BaseAddress == (void *)(ULONG_PTR)0x7FFF12340000ULL && mbi.RegionSize == 0x7FFFFFFF0000ULL - 0x7FFF12340000ULL,
          "VirtualQueryEx(free high addr): state=%lx base=%p size=%Ix", mbi.State, mbi.BaseAddress, mbi.RegionSize);
    SetLastError(0);
    CHECK(VirtualQueryEx(pi.hProcess, (const void *)(ULONG_PTR)0x7FFFFFFF0000ULL, &mbi, sizeof mbi) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "VirtualQueryEx(end of the address space): %lu", GetLastError());

    if (hlim) CloseHandle(hlim);
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 3000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}
#endif

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child-mem") == 0)
        return run_child_mem();

    test_wpm_rpm_and_dbg();
#ifdef _WIN64
    test_wow64_host_vm_queries();
#endif

    if (g_fails) {
        printf("TEST_WAVE_BD_RPM_VQ_1439 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_WAVE_BD_RPM_VQ_1439 OK\n");
    return 0;
}
