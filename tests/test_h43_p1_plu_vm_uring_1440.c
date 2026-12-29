/*
 * Regression test for Bug Hunt 43 P1/P2 (H43-PLU-01, 02, 04, 05, 06, 07, 08, 11):
 *   - kernel32_vm.cpp: fault-handler region_pool_grow_locked without hidden_lock deadlock,
 *     elf_refresh without ABBA, VirtualQuery/VirtualQueryEx/vm_zero_old_wow64 RO/TOCTOU/RW->RO,
 *     and KeepErrno across VM syscalls.
 *   - uring.cpp: OVERLAPPED fault-safe peek/poke under tt_nosuspend, intrusive pending table,
 *     batched CancelIoEx (>64 ops), and KeepErrno across overlapped file I/O.
 *   - process_thread.cpp: GetProcessAffinityMask (direct + hooked NtQueryInformationProcess)
 *     probe + zero partial clobber + no post-writeback *sm re-read, long thread descriptions,
 *     and KeepErrno across affinity/description/is_32bit paths.
 *   - msvcrt_printf.cpp: _cprintf (>256 B) and _cwprintf (>15 B) on non-LAA i386 & x64
 *     (host glibc heap >2 GiB chunked through guest-low scratch).
 *   - atl.cpp: AtlModuleExtractCreateWndData with RO prev node under ATL_CS, AtlHiMetricToPixel /
 *     AtlPixelToHiMetric / AtlDevModeW2A / AtlComQIPtrAssign RW->RO & TOCTOU, AtlAxGetHost
 *     fault-safe poke + rollback, and Registrar concurrent AddReplacement/StringRegister.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef int *(__cdecl *pfn_errno_t)(void);
static pfn_errno_t g_crt_errno = NULL;
static void set_crt_errno(int v) { if (g_crt_errno) *g_crt_errno() = v; }
static int get_crt_errno(void) { return g_crt_errno ? *g_crt_errno() : 0; }

/* ---- VEH helper for expected AVs ---- */
static jmp_buf g_jmp;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (InterlockedCompareExchange(&g_veh_armed, 0, 1) == 1) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- 1. H43-PLU-01 / 06 / 11: kernel32_vm.cpp ---- */
struct vq_race_ctx {
    BYTE *page;
    volatile LONG stop;
};

static DWORD WINAPI vq_flip_thread(LPVOID arg)
{
    struct vq_race_ctx *c = (struct vq_race_ctx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_READONLY, &old);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    }
    return 0;
}

static void test_vm_fixes(void)
{
    /* 1a. RW->RO straddling MEMORY_BASIC_INFORMATION: VirtualQuery & VirtualQueryEx must fail with ERROR_NOACCESS and 0 partial clobber */
    BYTE *pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pair != NULL, "VirtualAlloc pair");
    if (pair) {
        DWORD old = 0;
        memset(pair, 0xA5, 8192);
        CHECK(VirtualProtect(pair + 4096, 4096, PAGE_READONLY, &old), "VirtualProtect RO page2");
        MEMORY_BASIC_INFORMATION *straddle = (MEMORY_BASIC_INFORMATION *)(pair + 4096 - 8);
        SetLastError(0);
        SIZE_T r = VirtualQuery(pair, straddle, sizeof(*straddle));
        CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "VirtualQuery RW->RO r=%Iu err=%lu", (size_t)r, GetLastError());
        int intact = 1;
        for (int i = 0; i < 8; i++) if (pair[4096 - 8 + i] != 0xA5) intact = 0;
        CHECK(intact, "VirtualQuery RW->RO partial clobber");

        SetLastError(0);
        r = VirtualQueryEx(GetCurrentProcess(), pair, straddle, sizeof(*straddle));
        CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "VirtualQueryEx RW->RO r=%Iu err=%lu", (size_t)r, GetLastError());
        for (int i = 0; i < 8; i++) if (pair[4096 - 8 + i] != 0xA5) intact = 0;
        CHECK(intact, "VirtualQueryEx RW->RO partial clobber");

        /* RO old-prot pointer to VirtualProtect (exercises vm_zero_old_wow64 on i386 too) */
        SetLastError(0);
        BOOL vp_ok = VirtualProtect(pair, 4096, PAGE_READWRITE, (DWORD *)(pair + 4096));
        CHECK(!vp_ok, "VirtualProtect with RO old ptr should fail");

        /* Concurrent RO flip stress on VirtualQuery / VirtualQueryEx */
        VirtualProtect(pair + 4096, 4096, PAGE_READWRITE, &old);
        struct vq_race_ctx rc = { pair, 0 };
        HANDLE th = CreateThread(NULL, 0, vq_flip_thread, &rc, 0, NULL);
        CHECK(th != NULL, "CreateThread vq_flip");
        MEMORY_BASIC_INFORMATION *mbi_race = (MEMORY_BASIC_INFORMATION *)pair;
        for (int i = 0; i < 400; i++) {
            VirtualQuery(pair + 4096, mbi_race, sizeof(*mbi_race));
            VirtualQueryEx(GetCurrentProcess(), (void *)&test_vm_fixes, mbi_race, sizeof(*mbi_race));
        }
        InterlockedExchange(&rc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        VirtualProtect(pair, 4096, PAGE_READWRITE, &old);
        VirtualFree(pair, 0, MEM_RELEASE);
    }

    /* 1b. KeepErrno across MEM_RESET / DiscardVirtualMemory / VirtualQuery */
    typedef DWORD (WINAPI *pfn_dvm_t)(PVOID, SIZE_T);
    pfn_dvm_t pDiscard = (pfn_dvm_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "DiscardVirtualMemory");
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc buf");
    if (buf) {
        buf[0] = 7;
        set_crt_errno(42);
        VirtualAlloc(buf, 65536, MEM_RESET, PAGE_READWRITE);
        CHECK(get_crt_errno() == 42, "MEM_RESET clobbered errno=%d", get_crt_errno());
        if (pDiscard) {
            set_crt_errno(42);
            DWORD dr = pDiscard(buf, 65536);
            CHECK(dr == 0, "DiscardVirtualMemory dr=%lu", dr);
            CHECK(get_crt_errno() == 42, "DiscardVirtualMemory clobbered errno=%d", get_crt_errno());
        }
        MEMORY_BASIC_INFORMATION mbi;
        set_crt_errno(42);
        CHECK(VirtualQuery((void *)&test_vm_fixes, &mbi, sizeof(mbi)) == sizeof(mbi), "VirtualQuery host/code");
        CHECK(get_crt_errno() == 42, "VirtualQuery clobbered errno=%d", get_crt_errno());
        VirtualFree(buf, 0, MEM_RELEASE);
    }

    /* 1c. Fault-handler region pool growth: exhaust REGION_FAULT_SLACK (64) with consecutive PAGE_GUARD splits */
    const int nguard = 100;
    BYTE *gp = (BYTE *)VirtualAlloc(NULL, (SIZE_T)nguard * 2 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(gp != NULL, "VirtualAlloc guard stress");
    if (gp) {
        DWORD old = 0;
        /* Arm alternating PAGE_GUARD pages so each fault splits/merges nodes inside tt_vm_fault */
        for (int i = 0; i < nguard; i++)
            VirtualProtect(gp + (SIZE_T)(i * 2) * 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
        int caught = 0;
        for (int i = 0; i < nguard; i++) {
            g_veh_code = 0;
            if (setjmp(g_jmp) == 0) {
                InterlockedExchange(&g_veh_armed, 1);
                volatile BYTE b = gp[(SIZE_T)(i * 2) * 4096];
                (void)b;
                InterlockedExchange(&g_veh_armed, 0);
            } else {
                if (g_veh_code == STATUS_GUARD_PAGE_VIOLATION) caught++;
            }
        }
        CHECK(caught == nguard, "guard faults caught=%d/%d", caught, nguard);
        /* Verify normal VirtualAlloc + VirtualQuery work cleanly afterwards (flushes region_pending_hide) */
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(gp, &mbi, sizeof(mbi)) == sizeof(mbi), "VirtualQuery after guard storm");
        VirtualFree(gp, 0, MEM_RELEASE);
    }
}

/* ---- 2. H43-PLU-07 / 08 / 11: uring.cpp ---- */
struct ov_flip_ctx {
    BYTE *page;
    volatile LONG stop;
};

static DWORD WINAPI ov_flip_thread(LPVOID arg)
{
    struct ov_flip_ctx *c = (struct ov_flip_ctx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_READONLY, &old);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    }
    return 0;
}

static void test_uring_fixes(void)
{
    char tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD dl = GetTempPathA(sizeof(tmpdir), tmpdir);
    CHECK(dl > 0 && dl < sizeof(tmpdir), "GetTempPathA");
    snprintf(path, sizeof(path), "%s\\tt_h43_uring_%lu.bin", tmpdir, GetCurrentProcessId());
    HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA overlapped err=%lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        BYTE wbuf[4096], rbuf[4096];
        memset(wbuf, 0x5A, sizeof(wbuf));
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD done = 0;

        /* 2a. KeepErrno across overlapped WriteFile / ReadFile / CancelIoEx */
        set_crt_errno(37);
        BOOL ok = WriteFile(hf, wbuf, sizeof(wbuf), &done, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            CHECK(GetOverlappedResult(hf, &ov, &done, TRUE), "GetOverlappedResult write");
            ok = TRUE;
        }
        CHECK(ok && done == sizeof(wbuf), "overlapped write ok=%d done=%lu", ok, done);
        CHECK(get_crt_errno() == 37, "overlapped WriteFile clobbered errno=%d", get_crt_errno());

        ResetEvent(ov.hEvent);
        memset(rbuf, 0, sizeof(rbuf));
        done = 0;
        set_crt_errno(37);
        ok = ReadFile(hf, rbuf, sizeof(rbuf), &done, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            CHECK(GetOverlappedResult(hf, &ov, &done, TRUE), "GetOverlappedResult read");
            ok = TRUE;
        }
        CHECK(ok && done == sizeof(rbuf) && memcmp(rbuf, wbuf, sizeof(rbuf)) == 0, "overlapped read data mismatch");
        CHECK(get_crt_errno() == 37, "overlapped ReadFile clobbered errno=%d", get_crt_errno());

        /* 2b. Queue >70 overlapped reads on a pipe to exercise batched tt_uring_cancel (>64) & intrusive by_id/all_head */
        char pipename[128];
        snprintf(pipename, sizeof(pipename), "\\\\.\\pipe\\tt_h43_uring_%lu", GetCurrentProcessId());
        HANDLE hSrv = CreateNamedPipeA(pipename, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                       PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
        HANDLE hCli = CreateFileA(pipename, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hSrv != INVALID_HANDLE_VALUE && hCli != INVALID_HANDLE_VALUE, "named pipe create");
        if (hSrv != INVALID_HANDLE_VALUE && hCli != INVALID_HANDLE_VALUE) {
            enum { NOPS = 72 };
            static OVERLAPPED ovs[NOPS];
            static BYTE pbufs[NOPS][16];
            int pending = 0;
            for (int i = 0; i < NOPS; i++) {
                memset(&ovs[i], 0, sizeof(ovs[i]));
                ovs[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
                DWORD rd = 0;
                BOOL r = ReadFile(hSrv, pbufs[i], 16, &rd, &ovs[i]);
                if (!r && GetLastError() == ERROR_IO_PENDING) pending++;
            }
            CHECK(pending == NOPS, "pipe pending=%d/%d", pending, NOPS);
            set_crt_errno(37);
            CHECK(CancelIoEx(hSrv, NULL), "CancelIoEx 72 ops err=%lu", GetLastError());
            CHECK(get_crt_errno() == 37, "CancelIoEx clobbered errno=%d", get_crt_errno());
            int cancelled = 0;
            for (int i = 0; i < NOPS; i++) {
                DWORD rd = 0;
                BOOL gr = GetOverlappedResult(hSrv, &ovs[i], &rd, TRUE);
                if (!gr && GetLastError() == ERROR_OPERATION_ABORTED) cancelled++;
                CloseHandle(ovs[i].hEvent);
            }
            CHECK(cancelled == NOPS, "pipe cancelled=%d/%d", cancelled, NOPS);
            CloseHandle(hCli);
            CloseHandle(hSrv);
        }

        /* 2c. Concurrent RO-flip on OVERLAPPED during overlapped ReadFile (must not host-SIGSEGV) */
        BYTE *ovpg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ovpg != NULL, "VirtualAlloc ovpg");
        if (ovpg) {
            OVERLAPPED *rov = (OVERLAPPED *)ovpg;
            memset(rov, 0, sizeof(*rov));
            rov->hEvent = ov.hEvent;
            struct ov_flip_ctx fc = { ovpg, 0 };
            HANDLE th = CreateThread(NULL, 0, ov_flip_thread, &fc, 0, NULL);
            for (int i = 0; i < 200; i++) {
                DWORD d = 0;
                BOOL r = ReadFile(hf, rbuf, 512, &d, rov);
                if (!r && GetLastError() == ERROR_IO_PENDING)
                    WaitForSingleObject(ov.hEvent, 2000);
            }
            InterlockedExchange(&fc.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            DWORD old = 0;
            VirtualProtect(ovpg, 4096, PAGE_READWRITE, &old);
            CancelIoEx(hf, NULL);
            VirtualFree(ovpg, 0, MEM_RELEASE);
        }

        CloseHandle(ov.hEvent);
        CloseHandle(hf);
        DeleteFileA(path);
    }
}

/* ---- 3. H43-PLU-04 / 08 / 11: process_thread.cpp ---- */
static void test_process_thread_fixes(void)
{
    BYTE *pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pair != NULL, "VirtualAlloc aff pair");
    if (pair) {
        DWORD old = 0;
        CHECK(VirtualProtect(pair + 4096, 4096, PAGE_READONLY, &old), "VirtualProtect RO page2 aff");

        DWORD_PTR *rw_ptr = (DWORD_PTR *)pair;
        DWORD_PTR *ro_ptr = (DWORD_PTR *)(pair + 4096);
        DWORD_PTR *straddle_ptr = (DWORD_PTR *)(pair + 4096 - 2);
        const DWORD_PTR sentinel = (DWORD_PTR)0x12345678u;

        /* 3a. pm=RW, sm=RO -> AV + *pm untouched */
        *rw_ptr = sentinel;
        g_veh_code = 0;
        if (setjmp(g_jmp) == 0) {
            InterlockedExchange(&g_veh_armed, 1);
            GetProcessAffinityMask(GetCurrentProcess(), rw_ptr, ro_ptr);
            InterlockedExchange(&g_veh_armed, 0);
        }
        CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "GetProcessAffinityMask(RW,RO) exc=%#lx", g_veh_code);
        CHECK(*rw_ptr == sentinel, "GetProcessAffinityMask(RW,RO) partially clobbered *pm");

        /* 3b. pm=RO, sm=RW -> AV + *sm untouched */
        *rw_ptr = sentinel;
        g_veh_code = 0;
        if (setjmp(g_jmp) == 0) {
            InterlockedExchange(&g_veh_armed, 1);
            GetProcessAffinityMask(GetCurrentProcess(), ro_ptr, rw_ptr);
            InterlockedExchange(&g_veh_armed, 0);
        }
        CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "GetProcessAffinityMask(RO,RW) exc=%#lx", g_veh_code);
        CHECK(*rw_ptr == sentinel, "GetProcessAffinityMask(RO,RW) partially clobbered *sm");

        /* 3c. pm straddling RW->RO, sm=RW -> AV + leading 2 bytes & *sm untouched */
        pair[4094] = 0xCC; pair[4095] = 0xDD;
        *rw_ptr = sentinel;
        g_veh_code = 0;
        if (setjmp(g_jmp) == 0) {
            InterlockedExchange(&g_veh_armed, 1);
            GetProcessAffinityMask(GetCurrentProcess(), straddle_ptr, rw_ptr);
            InterlockedExchange(&g_veh_armed, 0);
        }
        CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "GetProcessAffinityMask(straddle,RW) exc=%#lx", g_veh_code);
        CHECK(pair[4094] == 0xCC && pair[4095] == 0xDD && *rw_ptr == sentinel,
              "GetProcessAffinityMask(straddle,RW) partial clobber");

        VirtualFree(pair, 0, MEM_RELEASE);
    }

    /* 3d. Long thread description (>256 WCHARs -> heap_buf off-lock path) + KeepErrno */
    typedef HRESULT (WINAPI *pfn_std_t)(HANDLE, PCWSTR);
    typedef HRESULT (WINAPI *pfn_gtd_t)(HANDLE, PWSTR *);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_std_t pSetDesc = (pfn_std_t)GetProcAddress(k32, "SetThreadDescription");
    pfn_gtd_t pGetDesc = (pfn_gtd_t)GetProcAddress(k32, "GetThreadDescription");
    if (pSetDesc && pGetDesc) {
        WCHAR long_desc[320];
        for (int i = 0; i < 319; i++) long_desc[i] = (WCHAR)('A' + (i % 26));
        long_desc[319] = 0;
        set_crt_errno(53);
        HRESULT hr = pSetDesc(GetCurrentThread(), long_desc);
        CHECK(SUCCEEDED(hr), "SetThreadDescription hr=%#lx", (unsigned long)hr);
        CHECK(get_crt_errno() == 53, "SetThreadDescription clobbered errno=%d", get_crt_errno());
        PWSTR got = NULL;
        hr = pGetDesc(GetCurrentThread(), &got);
        CHECK(SUCCEEDED(hr) && got && wcscmp(got, long_desc) == 0, "GetThreadDescription long mismatch");
        if (got) LocalFree(got);
        pSetDesc(GetCurrentThread(), L"");
    }

    /* 3e. KeepErrno across SetThreadAffinityMask & SetProcessAffinityMask & IsWow64Process */
    DWORD_PTR pm = 0, sm = 0;
    CHECK(GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm) && pm != 0 && sm != 0, "GetProcessAffinityMask valid");
    set_crt_errno(61);
    DWORD_PTR prev = SetThreadAffinityMask(GetCurrentThread(), pm & (0 - pm));
    CHECK(prev != 0, "SetThreadAffinityMask");
    CHECK(get_crt_errno() == 61, "SetThreadAffinityMask clobbered errno=%d", get_crt_errno());
    SetThreadAffinityMask(GetCurrentThread(), pm);
    set_crt_errno(61);
    CHECK(SetProcessAffinityMask(GetCurrentProcess(), pm), "SetProcessAffinityMask");
    CHECK(get_crt_errno() == 61, "SetProcessAffinityMask clobbered errno=%d", get_crt_errno());
    BOOL wow = FALSE;
    set_crt_errno(61);
    CHECK(IsWow64Process(GetCurrentProcess(), &wow), "IsWow64Process");
    CHECK(get_crt_errno() == 61, "IsWow64Process clobbered errno=%d", get_crt_errno());
}

/* ---- 4. H43-PLU-02: msvcrt_printf.cpp (_cprintf >256 B, _cwprintf >15 B on non-LAA i386 & x64) ---- */
static void test_msvcrt_cprintf(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL, "LoadLibrary msvcrt.dll");
    if (!crt) return;
    typedef int (__cdecl *pfn_cprintf_t)(const char *, ...);
    typedef int (__cdecl *pfn_cwprintf_t)(const wchar_t *, ...);
    pfn_cprintf_t p_cprintf = (pfn_cprintf_t)GetProcAddress(crt, "_cprintf");
    pfn_cwprintf_t p_cwprintf = (pfn_cwprintf_t)GetProcAddress(crt, "_cwprintf");
    CHECK(p_cprintf && p_cwprintf, "resolve _cprintf/_cwprintf");
    if (!p_cprintf || !p_cwprintf) return;

    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof(tmpdir), tmpdir);
    snprintf(path, sizeof(path), "%s\\tt_h43_cprintf_%lu.txt", tmpdir, GetCurrentProcessId());
    HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA cprintf sink");
    if (hf != INVALID_HANDLE_VALUE) {
        HANDLE orig_out = GetStdHandle(STD_OUTPUT_HANDLE);
        SetStdHandle(STD_OUTPUT_HANDLE, hf);

        /* Narrow >256 B (spills buffered_out_buf::heap to host glibc malloc >2 GiB on non-LAA i386) + multi-chunk >5000 B */
        char big[5200];
        memset(big, 'X', sizeof(big) - 1);
        big[sizeof(big) - 1] = '\0';
        int n1 = p_cprintf("%s", big);
        CHECK(n1 == (int)(sizeof(big) - 1), "_cprintf 5199 B returned %d (err=%lu)", n1, GetLastError());

        /* Wide >15 chars (spills std::string SSO in to_console(out_buf<WCHAR>) to host glibc heap >2 GiB on non-LAA i386) */
        wchar_t wbig[128];
        for (int i = 0; i < 127; i++) wbig[i] = (wchar_t)('a' + (i % 26));
        wbig[127] = 0;
        int n2 = p_cwprintf(L"%ls", wbig);
        CHECK(n2 == 127, "_cwprintf 127 WCHARs returned %d (err=%lu)", n2, GetLastError());

        SetStdHandle(STD_OUTPUT_HANDLE, orig_out);

        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
        char readback[6000];
        DWORD got = 0;
        CHECK(ReadFile(hf, readback, sizeof(readback), &got, NULL), "ReadFile cprintf sink");
        CHECK(got == (DWORD)(sizeof(big) - 1 + 127), "cprintf sink bytes=%lu want=%lu", got, (unsigned long)(sizeof(big) - 1 + 127));
        if (got == (DWORD)(sizeof(big) - 1 + 127)) {
            CHECK(memcmp(readback, big, sizeof(big) - 1) == 0, "_cprintf content mismatch");
            int wok = 1;
            for (int i = 0; i < 127; i++) if (readback[sizeof(big) - 1 + i] != (char)('a' + (i % 26))) wok = 0;
            CHECK(wok, "_cwprintf content mismatch");
        }
        CloseHandle(hf);
        DeleteFileA(path);
    }
}

/* ---- 5. H43-PLU-05 / 08: atl.cpp ---- */
struct ATL_CREATE_WND_DATA_T {
    void *m_pThis;
    DWORD m_dwThreadID;
    struct ATL_CREATE_WND_DATA_T *m_pNext;
};
struct ATL_MODULEW_T {
    UINT cbSize;
    HINSTANCE m_hInst;
    HINSTANCE m_hInstResource;
    HINSTANCE m_hInstTypeLib;
    void *m_pObjMap;
    LONG m_nLockCnt;
    HANDLE m_hHeap;
    CRITICAL_SECTION m_csStaticDataInit;
    CRITICAL_SECTION m_csWindowCreate;
    CRITICAL_SECTION m_csObjMap;
    DWORD dwAtlBuildVer;
    struct ATL_CREATE_WND_DATA_T *m_pCreateWndList;
    BOOL m_bDestroyHeap;
    GUID *pguidVer;
    DWORD m_dwHeaps;
    HANDLE *m_phHeaps;
    int m_nHeap;
    void *m_pTermFuncs;
};

/* Minimal dummy COM control for AtlAxAttachControl / AtlAxGetHost */
typedef struct DummyUnk {
    const struct DummyUnkVtbl *lpVtbl;
    LONG refs;
} DummyUnk;
struct DummyUnkVtbl {
    HRESULT (WINAPI *QueryInterface)(DummyUnk *, REFIID, void **);
    ULONG (WINAPI *AddRef)(DummyUnk *);
    ULONG (WINAPI *Release)(DummyUnk *);
};
static HRESULT WINAPI dummy_qi(DummyUnk *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown)) { *ppv = self; InterlockedIncrement(&self->refs); return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(DummyUnk *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI dummy_release(DummyUnk *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static const struct DummyUnkVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

/* IRegistrar minimal vtable */
typedef struct IRegistrar_T IRegistrar_T;
struct IRegistrarVtbl_T {
    HRESULT (WINAPI *QueryInterface)(IRegistrar_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IRegistrar_T *);
    ULONG (WINAPI *Release)(IRegistrar_T *);
    HRESULT (WINAPI *AddReplacement)(IRegistrar_T *, LPCOLESTR, LPCOLESTR);
    HRESULT (WINAPI *ClearReplacements)(IRegistrar_T *);
    HRESULT (WINAPI *ResourceRegisterSz)(IRegistrar_T *, LPCOLESTR, LPCOLESTR, LPCOLESTR);
    HRESULT (WINAPI *ResourceUnregisterSz)(IRegistrar_T *, LPCOLESTR, LPCOLESTR, LPCOLESTR);
    HRESULT (WINAPI *FileRegister)(IRegistrar_T *, LPCOLESTR);
    HRESULT (WINAPI *FileUnregister)(IRegistrar_T *, LPCOLESTR);
    HRESULT (WINAPI *StringRegister)(IRegistrar_T *, LPCOLESTR);
    HRESULT (WINAPI *StringUnregister)(IRegistrar_T *, LPCOLESTR);
};
struct IRegistrar_T { const struct IRegistrarVtbl_T *lpVtbl; };

struct reg_race_ctx {
    IRegistrar_T *reg;
    volatile LONG stop;
};
static DWORD WINAPI reg_mut_thread(LPVOID arg)
{
    struct reg_race_ctx *c = (struct reg_race_ctx *)arg;
    for (int i = 0; i < 150 && !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
        c->reg->lpVtbl->AddReplacement(c->reg, L"H43KEY", (i & 1) ? L"VAL1" : L"VAL2");
        if ((i % 25) == 0) c->reg->lpVtbl->ClearReplacements(c->reg);
    }
    return 0;
}

static void test_atl_fixes(void)
{
    HMODULE atl = LoadLibraryA("atl.dll");
    CHECK(atl != NULL, "LoadLibrary atl.dll");
    if (!atl) return;

    typedef HRESULT (WINAPI *pfn_mod_init_t)(struct ATL_MODULEW_T *, void *, HINSTANCE);
    typedef HRESULT (WINAPI *pfn_mod_term_t)(struct ATL_MODULEW_T *);
    typedef void (WINAPI *pfn_add_wnd_t)(struct ATL_MODULEW_T *, struct ATL_CREATE_WND_DATA_T *, void *);
    typedef void *(WINAPI *pfn_ext_wnd_t)(struct ATL_MODULEW_T *);
    typedef void (WINAPI *pfn_hm2px_t)(const SIZEL *, SIZEL *);
    typedef void (WINAPI *pfn_px2hm_t)(const SIZEL *, SIZEL *);
    typedef DEVMODEA *(WINAPI *pfn_dmw2a_t)(DEVMODEA *, const DEVMODEW *);
    typedef IUnknown *(WINAPI *pfn_qiassign_t)(IUnknown **, IUnknown *, const GUID *);
    typedef BOOL (WINAPI *pfn_axinit_t)(void);
    typedef HRESULT (WINAPI *pfn_axattach_t)(IUnknown *, HWND, IUnknown **);
    typedef HRESULT (WINAPI *pfn_axgethost_t)(HWND, IUnknown **);

    pfn_mod_init_t pInit = (pfn_mod_init_t)GetProcAddress(atl, "AtlModuleInit");
    pfn_mod_term_t pTerm = (pfn_mod_term_t)GetProcAddress(atl, "AtlModuleTerm");
    pfn_add_wnd_t pAddWnd = (pfn_add_wnd_t)GetProcAddress(atl, "AtlModuleAddCreateWndData");
    pfn_ext_wnd_t pExtWnd = (pfn_ext_wnd_t)GetProcAddress(atl, "AtlModuleExtractCreateWndData");
    pfn_hm2px_t pHm2Px = (pfn_hm2px_t)GetProcAddress(atl, "AtlHiMetricToPixel");
    pfn_px2hm_t pPx2Hm = (pfn_px2hm_t)GetProcAddress(atl, "AtlPixelToHiMetric");
    pfn_dmw2a_t pDmW2A = (pfn_dmw2a_t)GetProcAddress(atl, "AtlDevModeW2A");
    pfn_qiassign_t pQiAssign = (pfn_qiassign_t)GetProcAddress(atl, "AtlComQIPtrAssign");
    pfn_axinit_t pAxInit = (pfn_axinit_t)GetProcAddress(atl, "AtlAxWinInit");
    pfn_axattach_t pAxAttach = (pfn_axattach_t)GetProcAddress(atl, "AtlAxAttachControl");
    pfn_axgethost_t pAxGetHost = (pfn_axgethost_t)GetProcAddress(atl, "AtlAxGetHost");

    CHECK(pInit && pTerm && pAddWnd && pExtWnd && pHm2Px && pPx2Hm && pDmW2A && pQiAssign && pAxInit && pAxAttach && pAxGetHost,
          "resolve atl exports");

    /* 5a. AtlModuleExtractCreateWndData with RO prev node under ATL_CS must NOT crash or leak lock */
    if (pInit && pTerm && pAddWnd && pExtWnd) {
        struct ATL_MODULEW_T mod;
        memset(&mod, 0, sizeof(mod));
        mod.cbSize = sizeof(mod);
        CHECK(pInit(&mod, NULL, GetModuleHandleA(NULL)) == S_OK, "AtlModuleInit");

        BYTE *node_pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(node_pg != NULL, "VirtualAlloc node_pg");
        if (node_pg) {
            struct ATL_CREATE_WND_DATA_T n1, *n2 = (struct ATL_CREATE_WND_DATA_T *)node_pg;
            memset(&n1, 0, sizeof(n1));
            memset(n2, 0, sizeof(*n2));
            pAddWnd(&mod, &n1, (void *)(uintptr_t)0x1111);
            pAddWnd(&mod, n2, (void *)(uintptr_t)0x2222);
            /* Make head node n2 have a non-matching TID and be PAGE_READONLY, while 2nd node n1 matches our TID */
            n2->m_dwThreadID = GetCurrentThreadId() ^ 0x55555555u;
            DWORD old = 0;
            CHECK(VirtualProtect(node_pg, 4096, PAGE_READONLY, &old), "VirtualProtect n2 RO");
            void *ext = pExtWnd(&mod);
            CHECK(ext == NULL, "AtlModuleExtractCreateWndData with RO prev should return NULL (got %p)", ext);
            /* Verify m_csWindowCreate was NOT left locked & unlinking works once writable again */
            CHECK(VirtualProtect(node_pg, 4096, PAGE_READWRITE, &old), "VirtualProtect n2 RW");
            ext = pExtWnd(&mod);
            CHECK(ext == (void *)(uintptr_t)0x1111, "AtlModuleExtractCreateWndData after RW got %p", ext);
            VirtualFree(node_pg, 0, MEM_RELEASE);
        }
        CHECK(pTerm(&mod) == S_OK, "AtlModuleTerm");
    }

    /* 5b. AtlHiMetricToPixel / AtlPixelToHiMetric / AtlDevModeW2A / AtlComQIPtrAssign RW->RO & RO */
    BYTE *pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pair != NULL, "VirtualAlloc atl pair");
    if (pair) {
        DWORD old = 0;
        memset(pair, 0x77, 8192);
        CHECK(VirtualProtect(pair + 4096, 4096, PAGE_READONLY, &old), "VirtualProtect atl RO page2");

        if (pHm2Px && pPx2Hm) {
            SIZEL hm = { 2540, 2540 }, px = { 0, 0 }, back = { 0, 0 };
            pHm2Px(&hm, &px);
            pPx2Hm(&px, &back);
            CHECK(px.cx > 0 && px.cy > 0 && back.cx == 2540 && back.cy == 2540,
                  "HiMetric roundtrip px=(%ld,%ld) back=(%ld,%ld)", px.cx, px.cy, back.cx, back.cy);

            SIZEL *straddle = (SIZEL *)(pair + 4096 - 4);
            pHm2Px(&hm, straddle);
            CHECK(pair[4092] == 0x77 && pair[4093] == 0x77 && pair[4094] == 0x77 && pair[4095] == 0x77,
                  "AtlHiMetricToPixel RW->RO partial clobber");
            pPx2Hm(&px, straddle);
            CHECK(pair[4092] == 0x77 && pair[4093] == 0x77 && pair[4094] == 0x77 && pair[4095] == 0x77,
                  "AtlPixelToHiMetric RW->RO partial clobber");
        }

        if (pDmW2A) {
            struct { DEVMODEW dm; BYTE ext[16]; } dmw;
            struct { DEVMODEA dm; BYTE ext[16]; } dma;
            memset(&dmw, 0, sizeof(dmw));
            memset(&dma, 0, sizeof(dma));
            wcscpy(dmw.dm.dmDeviceName, L"TestPrinter");
            dmw.dm.dmSize = sizeof(DEVMODEW);
            dmw.dm.dmDriverExtra = 16;
            dmw.dm.dmPelsWidth = 1920;
            dmw.dm.dmPelsHeight = 1080;
            memset(dmw.ext, 0xAB, 16);
            DEVMODEA *res = pDmW2A(&dma.dm, &dmw.dm);
            CHECK(res == &dma.dm && strcmp((const char *)dma.dm.dmDeviceName, "TestPrinter") == 0 &&
                  dma.dm.dmPelsWidth == 1920 && dma.ext[0] == 0xAB && dma.ext[15] == 0xAB,
                  "AtlDevModeW2A valid conversion");

            DEVMODEA *straddle_dm = (DEVMODEA *)(pair + 4096 - 16);
            res = pDmW2A(straddle_dm, &dmw.dm);
            CHECK(res == NULL, "AtlDevModeW2A RW->RO should return NULL");
            CHECK(pair[4080] == 0x77 && pair[4095] == 0x77, "AtlDevModeW2A RW->RO partial clobber");
        }

        if (pQiAssign) {
            IUnknown *r = pQiAssign((IUnknown **)(pair + 4096), NULL, &IID_IUnknown);
            CHECK(r == NULL, "AtlComQIPtrAssign RO pp should return NULL");
        }

        /* 5c. AtlAxGetHost fault-safe poke + rollback on RO out-pointer */
        if (pAxInit && pAxAttach && pAxGetHost) {
            pAxInit();
            HWND hwnd = CreateWindowExA(0, "STATIC", "h43", 0, 0, 0, 10, 10, NULL, NULL, GetModuleHandleA(NULL), NULL);
            if (hwnd) {
                DummyUnk ctrl = { &g_dummy_vtbl, 1 };
                IUnknown *cont = NULL;
                HRESULT hr = pAxAttach((IUnknown *)&ctrl, hwnd, &cont);
                CHECK(hr == S_OK && cont != NULL, "AtlAxAttachControl hr=%#lx", (unsigned long)hr);
                if (cont) {
                    IUnknown *host = NULL;
                    hr = pAxGetHost(hwnd, &host);
                    CHECK(hr == S_OK && host != NULL, "AtlAxGetHost valid hr=%#lx", (unsigned long)hr);
                    if (host) host->lpVtbl->Release(host);

                    hr = pAxGetHost(hwnd, (IUnknown **)(pair + 4096));
                    CHECK(hr == E_POINTER, "AtlAxGetHost RO out hr=%#lx (want E_POINTER)", (unsigned long)hr);
                    cont->lpVtbl->Release(cont);
                }
                DestroyWindow(hwnd);
            }
        }
        VirtualFree(pair, 0, MEM_RELEASE);
    }

    /* 5d. Registrar concurrent AddReplacement / ClearReplacements / StringRegister (no data race) */
    HRESULT cohr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (SUCCEEDED(cohr) || cohr == RPC_E_CHANGED_MODE) {
        static const GUID clsid_reg = { 0x44EC053A, 0x400F, 0x11D0, { 0x9D,0xCD,0x00,0xA0,0xC9,0x03,0x91,0xD3 } };
        static const GUID iid_reg   = { 0x44EC053B, 0x400F, 0x11D0, { 0x9D,0xCD,0x00,0xA0,0xC9,0x03,0x91,0xD3 } };
        IRegistrar_T *reg = NULL;
        HRESULT hr = CoCreateInstance(&clsid_reg, NULL, CLSCTX_INPROC_SERVER, &iid_reg, (void **)&reg);
        CHECK(hr == S_OK && reg != NULL, "CoCreateInstance IRegistrar hr=%#lx", (unsigned long)hr);
        if (reg) {
            struct reg_race_ctx rrc = { reg, 0 };
            HANDLE th = CreateThread(NULL, 0, reg_mut_thread, &rrc, 0, NULL);
            for (int i = 0; i < 60; i++) {
                /* Empty-effect script that expands %H43KEY% cleanly without touching real keys */
                reg->lpVtbl->StringRegister(reg, L"HKCU { NoRemove Software { } }");
                reg->lpVtbl->AddReplacement(reg, L"H43KEY", L"MAIN");
            }
            InterlockedExchange(&rrc.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            reg->lpVtbl->Release(reg);
        }
        if (SUCCEEDED(cohr)) CoUninitialize();
    }
}

int main(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    if (crt) g_crt_errno = (pfn_errno_t)GetProcAddress(crt, "_errno");

    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    test_vm_fixes();
    test_uring_fixes();
    test_process_thread_fixes();
    test_msvcrt_cprintf();
    test_atl_fixes();

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fail) {
        fprintf(stderr, "TEST_H43_P1_PLU_VM_URING_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H43_P1_PLU_VM_URING_1440 OK\n");
    return 0;
}
