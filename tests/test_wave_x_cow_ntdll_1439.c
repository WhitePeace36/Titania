/*
 * Wave X (1439): CoW EFAULT kernel-write siblings + ntdll/atom Win11 26100 parity fixes.
 * Dual-arch regression test (x86_64 and i386):
 *   1. tt_getrandom_full CoW EFAULT retry: CoCreateGuid into untouched .bss GUID pages.
 *   2. ReadProcessMemory / NtReadVirtualMemory into untouched .bss (self, partial-CoW, remote child).
 *   3. ReadFileScatter into untouched .bss segments + unwritable segment ERROR_NOACCESS.
 *   4. Overlapped ReadFile/NtReadFile into untouched .bss (uring/iocp) + Win11 zero-len & short-EOF pending parity.
 *   5. \Device\NamedPipe\ client NtCreateFile with FILE_SYNCHRONOUS_IO_ALERT wakes on QueueUserAPC.
 *   6. NtQuerySection(SectionImageInformation) on PE32+ image (i386 WoW64 sentinels 0x81231234/0x100000/0x10000 vs x64 values).
 *   7. NtQueryInformationAtom(0xC001..0xC017) pinned Win11 global atoms (StdExit..CC32SubclassInfo), 0xC000 invalid, NtDeleteAtom STATUS_WAS_LOCKED.
 *   8. NtQueryVirtualMemory(MemoryBasicInformation) at HighestUserAddress (ok) vs HighestUserAddress+1 (STATUS_INVALID_PARAMETER).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

#ifndef NTSTATUS
typedef LONG NTSTATUS;
#endif

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; PVOID SecurityDescriptor, SecurityQualityOfService; } OA_;
typedef struct { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; } IOSB_;

typedef struct {
    PVOID TransferAddress;
    ULONG ZeroBits;
    SIZE_T MaximumStackSize;
    SIZE_T CommittedStackSize;
    ULONG SubSystemType;
    USHORT MinorSubsystemVersion, MajorSubsystemVersion;
    USHORT MajorOperatingSystemVersion, MinorOperatingSystemVersion;
    USHORT ImageCharacteristics, DllCharacteristics, Machine;
    BYTE ImageContainsCode, ImageFlags;
    ULONG LoaderFlags, ImageFileSize, CheckSum;
} SII_;

typedef struct {
    ULONG Reserved, TimerResolution, PageSize, NumberOfPhysicalPages;
    ULONG LowestPhysicalPageNumber, HighestPhysicalPageNumber, AllocationGranularity;
    ULONG_PTR MinimumUserModeAddress, MaximumUserModeAddress, ActiveProcessorsAffinityMask;
    BYTE NumberOfProcessors;
} SBI_;

typedef struct { USHORT ReferenceCount, Pinned, NameLength; WCHAR Name[260]; } ATOM_BASIC_;

typedef NTSTATUS (WINAPI *pNtReadVirtualMemory_t)(HANDLE, const void *, void *, SIZE_T, SIZE_T *);
typedef NTSTATUS (WINAPI *pNtCreateFile_t)(PHANDLE, ACCESS_MASK, OA_ *, IOSB_ *, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *pNtReadFile_t)(HANDLE, HANDLE, PVOID, PVOID, IOSB_ *, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (WINAPI *pNtQueryInformationFile_t)(HANDLE, IOSB_ *, PVOID, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtCreateSection_t)(PHANDLE, ACCESS_MASK, OA_ *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (WINAPI *pNtQuerySection_t)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (WINAPI *pNtQueryInformationAtom_t)(USHORT, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pNtFindAtom_t)(const WCHAR *, ULONG, USHORT *);
typedef NTSTATUS (WINAPI *pNtAddAtom_t)(const WCHAR *, ULONG, USHORT *);
typedef NTSTATUS (WINAPI *pNtDeleteAtom_t)(USHORT);
typedef NTSTATUS (WINAPI *pNtQuerySystemInformation_t)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pNtQueryVirtualMemory_t)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef HRESULT  (WINAPI *pCoCreateGuid_t)(GUID *);
typedef BOOL     (WINAPI *pProcessPrng_t)(BYTE *, SIZE_T);

/* Untouched page-aligned .bss buffers: remain armed CoW (PROT_READ) until written or materialized */
static __attribute__((aligned(4096))) unsigned char g_bss_guid_page1[4096];
static __attribute__((aligned(4096))) unsigned char g_bss_guid_page2[4096];
static __attribute__((aligned(4096))) unsigned char g_prng_bss[4096];
static __attribute__((aligned(4096))) unsigned char g_rpm_self_bss[8192];
static __attribute__((aligned(4096))) unsigned char g_rpm_partial_bss[8192];
static __attribute__((aligned(4096))) unsigned char g_rpm_nt_bss[8192];
static __attribute__((aligned(4096))) unsigned char g_rpm_remote_bss[4096];
static __attribute__((aligned(4096))) unsigned char g_scatter_bss0[4096];
static __attribute__((aligned(4096))) unsigned char g_scatter_bss1[4096];
static __attribute__((aligned(4096))) unsigned char g_uring_bss[4096];
static __attribute__((aligned(4096))) unsigned char g_pipe_bss[4096];
static __attribute__((aligned(4096))) unsigned char g_ovl_pipe_bss[4096];
static __attribute__((aligned(4096))) unsigned char g_child_secret[4096];

static int is_all_zero(const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) if (b[i]) return 0;
    return 1;
}

static void test_cocreateguid_bss(void)
{
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    CHECK(ole32 != NULL, "LoadLibrary(ole32.dll) failed: %lu", GetLastError());
    if (!ole32) return;
    pCoCreateGuid_t fn = (pCoCreateGuid_t)GetProcAddress(ole32, "CoCreateGuid");
    CHECK(fn != NULL, "GetProcAddress(CoCreateGuid) failed");
    if (!fn) return;

    GUID *g1 = (GUID *)g_bss_guid_page1;
    GUID *g2 = (GUID *)g_bss_guid_page2;
    HRESULT hr1 = fn(g1);
    HRESULT hr2 = fn(g2);
    CHECK(hr1 == S_OK, "CoCreateGuid(bss1) hr=%#lx", (unsigned long)hr1);
    CHECK(hr2 == S_OK, "CoCreateGuid(bss2) hr=%#lx", (unsigned long)hr2);
    CHECK(!is_all_zero(g1, sizeof(*g1)), "CoCreateGuid(bss1) returned all-zero GUID");
    CHECK(!is_all_zero(g2, sizeof(*g2)), "CoCreateGuid(bss2) returned all-zero GUID");
    CHECK(memcmp(g1, g2, sizeof(*g1)) != 0, "CoCreateGuid returned duplicate GUIDs");
}

static void test_processprng_bss(void)
{
    HMODULE bcp = LoadLibraryA("bcryptprimitives.dll");
    CHECK(bcp != NULL, "LoadLibrary(bcryptprimitives.dll) failed: %lu", GetLastError());
    if (!bcp) return;
    pProcessPrng_t fn = (pProcessPrng_t)GetProcAddress(bcp, "ProcessPrng");
    CHECK(fn != NULL, "GetProcAddress(ProcessPrng) failed");
    if (!fn) return;

    /* Untouched .bss CoW page must succeed and produce non-zero bytes */
    BOOL ok = fn(g_prng_bss, 64);
    CHECK(ok, "ProcessPrng(bss) failed err=%lu", GetLastError());
    CHECK(!is_all_zero(g_prng_bss, 64), "ProcessPrng(bss) returned all-zero");

    /* PAGE_READONLY and RW->RO boundary must fail cleanly without looping */
    BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(two != NULL, "VirtualAlloc(8192) failed");
    if (two) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(two + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect(RO) failed");
        CHECK(!fn(two + 4096, 32), "ProcessPrng(PAGE_READONLY) unexpectedly succeeded");
        CHECK(!fn(two + 4096 - 16, 32), "ProcessPrng(RW->RO crossing) unexpectedly succeeded");
        VirtualFree(two, 0, MEM_RELEASE);
    }
}

static void test_rpm_bss(pNtReadVirtualMemory_t pNtReadVirtualMemory)
{
    unsigned char src[8192];
    for (size_t i = 0; i < sizeof(src); i++) src[i] = (unsigned char)((i * 37u + 13u) & 0xFFu);

    /* 1. Self ReadProcessMemory into untouched 2-page .bss */
    SIZE_T done = 0;
    BOOL ok = ReadProcessMemory(GetCurrentProcess(), src, g_rpm_self_bss, sizeof(g_rpm_self_bss), &done);
    CHECK(ok && done == sizeof(g_rpm_self_bss), "self RPM into bss failed ok=%d done=%zu err=%lu", ok, (size_t)done, GetLastError());
    CHECK(memcmp(g_rpm_self_bss, src, sizeof(src)) == 0, "self RPM bss data mismatch");

    /* 2. Self ReadProcessMemory into partial-CoW .bss (page 0 touched, page 1 untouched) */
    g_rpm_partial_bss[0] = 0xAA;
    done = 0;
    ok = ReadProcessMemory(GetCurrentProcess(), src, g_rpm_partial_bss, sizeof(g_rpm_partial_bss), &done);
    CHECK(ok && done == sizeof(g_rpm_partial_bss), "partial-CoW RPM failed ok=%d done=%zu err=%lu", ok, (size_t)done, GetLastError());
    CHECK(memcmp(g_rpm_partial_bss, src, sizeof(src)) == 0, "partial-CoW RPM data mismatch");

    /* 3. NtReadVirtualMemory into untouched 2-page .bss */
    done = 0;
    NTSTATUS st = pNtReadVirtualMemory(GetCurrentProcess(), src, g_rpm_nt_bss, sizeof(g_rpm_nt_bss), &done);
    CHECK(st == 0 && done == sizeof(g_rpm_nt_bss), "NtReadVirtualMemory into bss st=%#lx done=%zu", (unsigned long)st, (size_t)done);
    CHECK(memcmp(g_rpm_nt_bss, src, sizeof(src)) == 0, "NtReadVirtualMemory bss data mismatch");

    /* 4. Remote child ReadProcessMemory into untouched .bss */
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE r_out = NULL, w_out = NULL, r_in = NULL, w_in = NULL;
    CHECK(CreatePipe(&r_out, &w_out, &sa, 0) && CreatePipe(&r_in, &w_in, &sa, 0), "CreatePipe failed");
    SetHandleInformation(r_out, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(w_in, HANDLE_FLAG_INHERIT, 0);

    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, exe, sizeof(exe));
    snprintf(cmd, sizeof(cmd), "\"%s\" --rpm-child", exe);
    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = r_in;
    si.hStdOutput = w_out;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(w_out);
    CloseHandle(r_in);
    CHECK(ok, "CreateProcess(--rpm-child) failed err=%lu", GetLastError());
    if (ok) {
        uint64_t remote_addr = 0;
        DWORD nr = 0;
        BOOL rok = ReadFile(r_out, &remote_addr, sizeof(remote_addr), &nr, NULL);
        CHECK(rok && nr == sizeof(remote_addr) && remote_addr != 0, "read child addr failed rok=%d nr=%lu", rok, nr);
        if (rok && nr == sizeof(remote_addr)) {
            done = 0;
            BOOL rpm_ok = ReadProcessMemory(pi.hProcess, (const void *)(uintptr_t)remote_addr, g_rpm_remote_bss, sizeof(g_rpm_remote_bss), &done);
            CHECK(rpm_ok && done == sizeof(g_rpm_remote_bss), "remote RPM into bss failed ok=%d done=%zu err=%lu", rpm_ok, (size_t)done, GetLastError());
            int match = 1;
            for (size_t i = 0; i < sizeof(g_rpm_remote_bss); i++) {
                if (g_rpm_remote_bss[i] != (unsigned char)((i * 53u + 7u) & 0xFFu)) { match = 0; break; }
            }
            CHECK(match, "remote RPM bss data mismatch");
        }
        CloseHandle(w_in);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        CloseHandle(w_in);
    }
    CloseHandle(r_out);
}

static void test_scatter_and_overlapped(pNtReadFile_t pNtReadFile)
{
    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof(tmpdir), tmpdir);
    GetTempFileNameA(tmpdir, "wx1", 0, path);

    /* 1. ReadFileScatter into untouched .bss pages */
    HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFile(scatter) err=%lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        unsigned char *wbuf = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(wbuf != NULL, "VirtualAlloc failed");
        if (wbuf) {
            for (size_t i = 0; i < 4096; i++) wbuf[i] = (unsigned char)(0xA0u ^ (i & 0xFFu));
            for (size_t i = 0; i < 4096; i++) wbuf[4096 + i] = (unsigned char)(0x55u ^ ((i * 3u) & 0xFFu));
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            DWORD wr = 0;
            BOOL wok = WriteFile(h, wbuf, 8192, &wr, &ov);
            if (!wok && GetLastError() == ERROR_IO_PENDING) wok = GetOverlappedResult(h, &ov, &wr, TRUE);
            CHECK(wok && wr == 8192, "unbuffered write failed wok=%d wr=%lu err=%lu", wok, wr, GetLastError());

            FILE_SEGMENT_ELEMENT segs[3];
            memset(segs, 0, sizeof(segs));
            segs[0].Buffer = g_scatter_bss0;
            segs[1].Buffer = g_scatter_bss1;
            segs[2].Buffer = NULL;
            ResetEvent(ov.hEvent);
            ov.Offset = 0; ov.OffsetHigh = 0;
            SetLastError(0);
            BOOL sok = ReadFileScatter(h, segs, 8192, NULL, &ov);
            CHECK(!sok && GetLastError() == ERROR_IO_PENDING, "ReadFileScatter(bss) sok=%d err=%lu", sok, GetLastError());
            DWORD rd = 0;
            BOOL gor = GetOverlappedResult(h, &ov, &rd, TRUE);
            CHECK(gor && rd == 8192, "ReadFileScatter GOR failed gor=%d rd=%lu err=%lu", gor, rd, GetLastError());
            CHECK(memcmp(g_scatter_bss0, wbuf, 4096) == 0, "ReadFileScatter page 0 mismatch");
            CHECK(memcmp(g_scatter_bss1, wbuf + 4096, 4096) == 0, "ReadFileScatter page 1 mismatch");

            /* Unwritable segment must fail with ERROR_NOACCESS */
            void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            CHECK(ro != NULL, "VirtualAlloc(RO) failed");
            if (ro) {
                FILE_SEGMENT_ELEMENT bad[2];
                memset(bad, 0, sizeof(bad));
                bad[0].Buffer = ro;
                ResetEvent(ov.hEvent);
                ov.Offset = 0; ov.OffsetHigh = 0;
                SetLastError(0);
                BOOL bok = ReadFileScatter(h, bad, 4096, NULL, &ov);
                CHECK(!bok && GetLastError() == ERROR_NOACCESS, "ReadFileScatter(RO) bok=%d err=%lu", bok, GetLastError());
                VirtualFree(ro, 0, MEM_RELEASE);
            }
            CloseHandle(ov.hEvent);
            VirtualFree(wbuf, 0, MEM_RELEASE);
        }
        CloseHandle(h);
    }

    /* 2. Buffered overlapped ReadFile/NtReadFile: .bss read + Win11 zero-len & short-EOF pending */
    h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFile(ovl) err=%lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        const char msg[14] = "0123456789ABCD";
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        DWORD n = 0;
        BOOL wok = WriteFile(h, msg, sizeof(msg), &n, &ov);
        if (!wok && GetLastError() == ERROR_IO_PENDING) wok = GetOverlappedResult(h, &ov, &n, TRUE);
        CHECK(wok && n == sizeof(msg), "ovl write failed");

        /* Read into untouched .bss (uring/preadv2 path) crossing EOF -> ERROR_IO_PENDING + 14 bytes */
        memset(&ov, 0, sizeof(ov));
        ov.Internal = (ULONG_PTR)-1; ov.InternalHigh = (ULONG_PTR)-1;
        n = 0xdeadbeef;
        SetLastError(0xdeadbeef);
        BOOL rok = ReadFile(h, g_uring_bss, 64, &n, &ov);
        CHECK(!rok && GetLastError() == ERROR_IO_PENDING, "ReadFile(short EOF) expected PENDING, got rok=%d err=%lu", rok, GetLastError());
        CHECK(n == 0, "ReadFile(short EOF) bytes=%lu", n);
        DWORD got = 0;
        CHECK(GetOverlappedResult(h, &ov, &got, TRUE) && got == sizeof(msg), "ReadFile(short EOF) GOR got=%lu", got);
        CHECK(memcmp(g_uring_bss, msg, sizeof(msg)) == 0, "ReadFile(bss) data mismatch");

        /* Zero-length overlapped ReadFile -> ERROR_IO_PENDING + STATUS_SUCCESS */
        memset(&ov, 0, sizeof(ov));
        ov.Offset = sizeof(msg);
        ov.Internal = (ULONG_PTR)-1; ov.InternalHigh = (ULONG_PTR)-1;
        n = 0xdeadbeef;
        SetLastError(0xdeadbeef);
        rok = ReadFile(h, g_uring_bss, 0, &n, &ov);
        CHECK(!rok && GetLastError() == ERROR_IO_PENDING, "ReadFile(len=0) expected PENDING, got rok=%d err=%lu", rok, GetLastError());
        CHECK(GetOverlappedResult(h, &ov, &got, TRUE) && got == 0 && ov.Internal == 0, "ReadFile(len=0) GOR failed");

        /* NtReadFile len=0 -> STATUS_PENDING */
        IOSB_ iosb = { { -1 }, (ULONG_PTR)-1 };
        LARGE_INTEGER off; off.QuadPart = sizeof(msg);
        NTSTATUS st = pNtReadFile(h, NULL, NULL, NULL, &iosb, g_uring_bss, 0, &off, NULL);
        CHECK(st == 0x103 /* STATUS_PENDING */, "NtReadFile(len=0) st=%#lx", (unsigned long)st);
        CHECK(WaitForSingleObject(h, 3000) == WAIT_OBJECT_0, "NtReadFile(len=0) wait failed");
        CHECK(iosb.Status == 0 && iosb.Information == 0, "NtReadFile(len=0) iosb=%#lx/%zu", (unsigned long)iosb.Status, (size_t)iosb.Information);

        /* NtReadFile short-EOF -> STATUS_PENDING */
        iosb.Status = -1; iosb.Information = (ULONG_PTR)-1;
        off.QuadPart = 0;
        st = pNtReadFile(h, NULL, NULL, NULL, &iosb, g_uring_bss, 64, &off, NULL);
        CHECK(st == 0x103 /* STATUS_PENDING */, "NtReadFile(short EOF) st=%#lx", (unsigned long)st);
        CHECK(WaitForSingleObject(h, 3000) == WAIT_OBJECT_0, "NtReadFile(short EOF) wait failed");
        CHECK(iosb.Status == 0 && iosb.Information == sizeof(msg), "NtReadFile(short EOF) iosb=%#lx/%zu", (unsigned long)iosb.Status, (size_t)iosb.Information);

        CloseHandle(h);
    }
    DeleteFileA(path);

    /* 3. Anonymous pipe ReadFile into untouched .bss (SyncIo::read / iocp.cpp) */
    HANDLE pr = NULL, pw = NULL;
    CHECK(CreatePipe(&pr, &pw, NULL, 0), "CreatePipe(bss) failed");
    if (pr && pw) {
        const char pmsg[] = "pipe-cow-payload-1439";
        DWORD nw = 0, nr = 0;
        CHECK(WriteFile(pw, pmsg, sizeof(pmsg), &nw, NULL) && nw == sizeof(pmsg), "pipe write failed");
        CHECK(ReadFile(pr, g_pipe_bss, sizeof(pmsg), &nr, NULL) && nr == sizeof(pmsg), "pipe read into bss failed err=%lu", GetLastError());
        CHECK(memcmp(g_pipe_bss, pmsg, sizeof(pmsg)) == 0, "pipe bss data mismatch");
        CloseHandle(pr);
        CloseHandle(pw);
    }

    /* 4. Overlapped named pipe async ReadFile (pending -> arrival) into untouched .bss (iocp.cpp) */
    {
        char pname[128];
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\tt_wave_x_ovl_bss_%lu", GetCurrentProcessId());
        HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                      1, 4096, 4096, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA(ovl bss) err=%lu", GetLastError());
        if (srv != INVALID_HANDLE_VALUE) {
            HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                                     FILE_FLAG_OVERLAPPED, NULL);
            CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileA(ovl pipe) err=%lu", GetLastError());
            if (cli != INVALID_HANDLE_VALUE) {
                OVERLAPPED rov;
                memset(&rov, 0, sizeof(rov));
                rov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
                DWORD rd = 0;
                const char payload[] = "ovl-pipe-cow-payload-1439";
                BOOL rok = ReadFile(cli, g_ovl_pipe_bss, sizeof(payload), &rd, &rov);
                CHECK(!rok && GetLastError() == ERROR_IO_PENDING, "ovl pipe ReadFile expected PENDING rok=%d err=%lu", rok, GetLastError());
                OVERLAPPED wov;
                memset(&wov, 0, sizeof(wov));
                wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
                DWORD wr = 0;
                BOOL wok = WriteFile(srv, payload, sizeof(payload), &wr, &wov);
                if (!wok && GetLastError() == ERROR_IO_PENDING) wok = GetOverlappedResult(srv, &wov, &wr, TRUE);
                CHECK(wok && wr == sizeof(payload), "ovl pipe WriteFile failed");
                BOOL gor = GetOverlappedResult(cli, &rov, &rd, TRUE);
                CHECK(gor && rd == sizeof(payload), "ovl pipe ReadFile(bss) GOR failed gor=%d rd=%lu err=%lu", gor, rd, GetLastError());
                CHECK(memcmp(g_ovl_pipe_bss, payload, sizeof(payload)) == 0, "ovl pipe bss data mismatch");
                CloseHandle(wov.hEvent);
                CloseHandle(rov.hEvent);
                CloseHandle(cli);
            }
            CloseHandle(srv);
        }
    }
}

struct pipe_apc_ctx {
    HANDLE client;
    HANDLE started;
    pNtReadFile_t pNtReadFile;
    volatile LONG apc_ran;
    NTSTATUS read_st;
};

static void WINAPI pipe_test_apc(ULONG_PTR param)
{
    struct pipe_apc_ctx *c = (struct pipe_apc_ctx *)param;
    InterlockedExchange(&c->apc_ran, 1);
}

static DWORD WINAPI pipe_alert_reader(void *arg)
{
    struct pipe_apc_ctx *c = (struct pipe_apc_ctx *)arg;
    char buf[16];
    IOSB_ iosb = { { -1 }, 0 };
    SetEvent(c->started);
    c->read_st = c->pNtReadFile(c->client, NULL, NULL, NULL, &iosb, buf, sizeof(buf), NULL, NULL);
    return 0;
}

static void test_namedpipe_alertable_ntcreate(pNtCreateFile_t pNtCreateFile, pNtReadFile_t pNtReadFile, pNtQueryInformationFile_t pNtQueryInformationFile)
{
    WCHAR srv_name[128], nt_name[128];
    DWORD pid = GetCurrentProcessId();
    _snwprintf(srv_name, 128, L"\\\\.\\pipe\\tt_wave_x_alert_%lu", pid);
    _snwprintf(nt_name, 128, L"\\Device\\NamedPipe\\tt_wave_x_alert_%lu", pid);

    HANDLE srv = CreateNamedPipeW(srv_name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW failed err=%lu", GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    USTR un;
    un.Buffer = nt_name;
    un.Length = (USHORT)(wcslen(nt_name) * sizeof(WCHAR));
    un.MaximumLength = un.Length + sizeof(WCHAR);
    OA_ oa = { sizeof(oa), NULL, &un, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    IOSB_ iosb = { { -1 }, 0 };
    HANDLE cli = NULL;
    NTSTATUS st = pNtCreateFile(&cli, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb,
                                NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */,
                                0x10 /* FILE_SYNCHRONOUS_IO_ALERT */, NULL, 0);
    CHECK(st == 0 && cli != NULL, "NtCreateFile(\\Device\\NamedPipe\\, ALERT) st=%#lx", (unsigned long)st);
    if (st == 0 && cli) {
        ULONG mode = 0;
        IOSB_ qio = { { -1 }, 0 };
        NTSTATUS qst = pNtQueryInformationFile(cli, &qio, &mode, sizeof(mode), 16 /* FileModeInformation */);
        CHECK(qst == 0 && (mode & 0x10u) != 0, "FileModeInformation qst=%#lx mode=%#lx", (unsigned long)qst, mode);

        struct pipe_apc_ctx ctx = { cli, CreateEventA(NULL, TRUE, FALSE, NULL), pNtReadFile, 0, -1 };
        HANDLE th = CreateThread(NULL, 0, pipe_alert_reader, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread failed");
        if (th) {
            WaitForSingleObject(ctx.started, 2000);
            Sleep(50);
            CHECK(QueueUserAPC(pipe_test_apc, th, (ULONG_PTR)&ctx) != 0, "QueueUserAPC failed err=%lu", GetLastError());
            DWORD wr = WaitForSingleObject(th, 3000);
            CHECK(wr == WAIT_OBJECT_0, "alertable pipe read hung instead of waking on APC (wr=%lu)", wr);
            CHECK(ctx.apc_ran == 1, "APC did not run on alertable \\Device\\NamedPipe\\ client");
            CHECK(ctx.read_st == (NTSTATUS)0xC0000120 /* STATUS_CANCELLED */ || ctx.read_st == 0x101 /* STATUS_ALERTED */ || ctx.read_st == 0xC0 /* STATUS_USER_APC */,
                  "alertable pipe read status=%#lx", (unsigned long)ctx.read_st);
            if (wr != WAIT_OBJECT_0) {
                DWORD nw = 0;
                WriteFile(srv, "x", 1, &nw, NULL);
                WaitForSingleObject(th, 2000);
            }
            CloseHandle(th);
        }
        CloseHandle(ctx.started);
        CloseHandle(cli);
    }
    CloseHandle(srv);
}

static void test_query_section_pe32plus(pNtCreateSection_t pNtCreateSection, pNtQuerySection_t pNtQuerySection)
{
    unsigned char img[8192];
    memset(img, 0, sizeof(img));
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = sizeof(IMAGE_DOS_HEADER);

    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(img + dos->e_lfanew);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.MajorLinkerVersion = 1;
    nt->OptionalHeader.SizeOfCode = 0x1000;
    nt->OptionalHeader.AddressOfEntryPoint = 0x1000;
    nt->OptionalHeader.ImageBase = 0x10000000;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x1000;
    nt->OptionalHeader.MajorOperatingSystemVersion = 4;
    nt->OptionalHeader.MajorImageVersion = 1;
    nt->OptionalHeader.MajorSubsystemVersion = 4;
    nt->OptionalHeader.SizeOfHeaders = sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS64) + sizeof(IMAGE_SECTION_HEADER);
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.SizeOfStackReserve = 0x321000;
    nt->OptionalHeader.SizeOfStackCommit = 0x123000;

    IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)(nt + 1);
    memcpy(sec->Name, ".text", 5);
    sec->Misc.VirtualSize = 0x1000;
    sec->VirtualAddress = 0x1000;
    sec->SizeOfRawData = 0x1000;
    sec->PointerToRawData = 0x1000;
    sec->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE;
    img[0x1000] = 0xC3; /* ret */

    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof(tmpdir), tmpdir);
    GetTempFileNameA(tmpdir, "wxp", 0, path);
    HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFile(pe32+) failed");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        CHECK(WriteFile(hf, img, sizeof(img), &nw, NULL) && nw == sizeof(img), "write pe32+ failed");
        HANDLE hsec = NULL;
        NTSTATUS st = pNtCreateSection(&hsec, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, SEC_IMAGE, hf);
        CHECK(st == 0 && hsec != NULL, "NtCreateSection(SEC_IMAGE PE32+) st=%#lx", (unsigned long)st);
        if (st == 0 && hsec) {
            SII_ sii;
            memset(&sii, 0xCC, sizeof(sii));
            SIZE_T rlen = 0;
            st = pNtQuerySection(hsec, 1 /* SectionImageInformation */, &sii, sizeof(sii), &rlen);
            CHECK(st == 0 && rlen == sizeof(sii), "NtQuerySection(SII) st=%#lx rlen=%zu", (unsigned long)st, (size_t)rlen);
            if (sizeof(void *) == 4) {
                CHECK(sii.TransferAddress == (void *)(uintptr_t)0x81231234u,
                      "i386 PE32+ TransferAddress=%p expected 81231234", sii.TransferAddress);
                CHECK(sii.MaximumStackSize == 0x100000u,
                      "i386 PE32+ MaximumStackSize=%#zx expected 0x100000", (size_t)sii.MaximumStackSize);
                CHECK(sii.CommittedStackSize == 0x10000u,
                      "i386 PE32+ CommittedStackSize=%#zx expected 0x10000", (size_t)sii.CommittedStackSize);
            } else {
                CHECK(sii.TransferAddress == (void *)(uintptr_t)0x10001000u,
                      "x64 PE32+ TransferAddress=%p expected 10001000", sii.TransferAddress);
                CHECK(sii.MaximumStackSize == 0x321000u,
                      "x64 PE32+ MaximumStackSize=%#zx expected 0x321000", (size_t)sii.MaximumStackSize);
                CHECK(sii.CommittedStackSize == 0x123000u,
                      "x64 PE32+ CommittedStackSize=%#zx expected 0x123000", (size_t)sii.CommittedStackSize);
            }
            CHECK(sii.Machine == IMAGE_FILE_MACHINE_AMD64, "SII Machine=%#x", sii.Machine);
            CloseHandle(hsec);
        }
        CloseHandle(hf);
    }
    DeleteFileA(path);
}

static void test_pinned_global_atoms(pNtQueryInformationAtom_t pQIA, pNtFindAtom_t pFind,
                                     pNtAddAtom_t pAdd, pNtDeleteAtom_t pDel)
{
    static const struct { USHORT atom; const WCHAR *name; } expected[] = {
        { 0xC001, L"StdExit" },
        { 0xC002, L"StdNewDocument" },
        { 0xC003, L"StdOpenDocument" },
        { 0xC004, L"StdEditDocument" },
        { 0xC005, L"StdNewfromTemplate" },
        { 0xC006, L"StdCloseDocument" },
        { 0xC007, L"StdShowItem" },
        { 0xC008, L"StdDoVerbItem" },
        { 0xC009, L"System" },
        { 0xC00A, L"OLEsystem" },
        { 0xC00B, L"StdDocumentName" },
        { 0xC00C, L"Protocols" },
        { 0xC00D, L"Topics" },
        { 0xC00E, L"Formats" },
        { 0xC00F, L"Status" },
        { 0xC010, L"EditEnvItems" },
        { 0xC011, L"True" },
        { 0xC012, L"False" },
        { 0xC013, L"Change" },
        { 0xC014, L"Save" },
        { 0xC015, L"Close" },
        { 0xC016, L"MSDraw" },
        { 0xC017, L"CC32SubclassInfo" },
    };

    ATOM_BASIC_ abi;
    memset(&abi, 0, sizeof(abi));
    NTSTATUS st = pQIA(0xC000, 0, &abi, sizeof(abi), NULL);
    CHECK(st == (NTSTATUS)0xC0000008 /* STATUS_INVALID_HANDLE */, "0xC000 expected INVALID_HANDLE, got %#lx", (unsigned long)st);

    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
        memset(&abi, 0xCC, sizeof(abi));
        st = pQIA(expected[i].atom, 0, &abi, sizeof(abi), NULL);
        CHECK(st == 0, "QIA(%#x) st=%#lx", expected[i].atom, (unsigned long)st);
        CHECK(abi.Pinned == 1 && abi.ReferenceCount >= 1, "QIA(%#x) pinned=%u refs=%u", expected[i].atom, abi.Pinned, abi.ReferenceCount);
        CHECK(wcscmp(abi.Name, expected[i].name) == 0, "QIA(%#x) name mismatch", expected[i].atom);

        USHORT found = 0;
        st = pFind(expected[i].name, (ULONG)(wcslen(expected[i].name) * sizeof(WCHAR)), &found);
        CHECK(st == 0 && found == expected[i].atom, "NtFindAtom(%#x) st=%#lx found=%#x", expected[i].atom, (unsigned long)st, found);

        st = pDel(expected[i].atom);
        CHECK(st == (NTSTATUS)0x40000019 /* STATUS_WAS_LOCKED */, "NtDeleteAtom(%#x) expected WAS_LOCKED got %#lx", expected[i].atom, (unsigned long)st);
    }

    USHORT dyn = 0;
    const WCHAR *dyn_name = L"TitaniaWaveXDynamicAtom1439";
    st = pAdd(dyn_name, (ULONG)(wcslen(dyn_name) * sizeof(WCHAR)), &dyn);
    CHECK(st == 0 && dyn >= 0xC018, "NtAddAtom(dynamic) st=%#lx atom=%#x", (unsigned long)st, dyn);
    if (st == 0) pDel(dyn);
}

static void test_qvm_highest_user(pNtQuerySystemInformation_t pQSI, pNtQueryVirtualMemory_t pQVM)
{
    SBI_ sbi;
    memset(&sbi, 0, sizeof(sbi));
    NTSTATUS st = pQSI(0 /* SystemBasicInformation */, &sbi, sizeof(sbi), NULL);
    CHECK(st == 0 && sbi.MaximumUserModeAddress != 0, "SystemBasicInformation st=%#lx max=%#zx", (unsigned long)st, (size_t)sbi.MaximumUserModeAddress);

    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T rlen = 0;
    st = pQVM(GetCurrentProcess(), (PVOID)sbi.MaximumUserModeAddress, 0, &mbi, sizeof(mbi), &rlen);
    CHECK(st == 0 && rlen == sizeof(mbi), "QVM(HighestUserAddress) st=%#lx", (unsigned long)st);

    st = pQVM(GetCurrentProcess(), (PVOID)(sbi.MaximumUserModeAddress + 1), 0, &mbi, sizeof(mbi), &rlen);
    CHECK(st == (NTSTATUS)0xC000000D /* STATUS_INVALID_PARAMETER */,
          "QVM(HighestUserAddress+1) expected INVALID_PARAMETER got %#lx", (unsigned long)st);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--rpm-child") == 0) {
        for (size_t i = 0; i < sizeof(g_child_secret); i++)
            g_child_secret[i] = (unsigned char)((i * 53u + 7u) & 0xFFu);
        uint64_t addr = (uint64_t)(uintptr_t)g_child_secret;
        DWORD nw = 0;
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), &addr, sizeof(addr), &nw, NULL);
        char c; DWORD nr = 0;
        ReadFile(GetStdHandle(STD_INPUT_HANDLE), &c, 1, &nr, NULL);
        return 0;
    }

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtReadVirtualMemory_t pNtReadVirtualMemory = (pNtReadVirtualMemory_t)GetProcAddress(nt, "NtReadVirtualMemory");
    pNtCreateFile_t pNtCreateFile = (pNtCreateFile_t)GetProcAddress(nt, "NtCreateFile");
    pNtReadFile_t pNtReadFile = (pNtReadFile_t)GetProcAddress(nt, "NtReadFile");
    pNtQueryInformationFile_t pNtQueryInformationFile = (pNtQueryInformationFile_t)GetProcAddress(nt, "NtQueryInformationFile");
    pNtCreateSection_t pNtCreateSection = (pNtCreateSection_t)GetProcAddress(nt, "NtCreateSection");
    pNtQuerySection_t pNtQuerySection = (pNtQuerySection_t)GetProcAddress(nt, "NtQuerySection");
    pNtQueryInformationAtom_t pNtQueryInformationAtom = (pNtQueryInformationAtom_t)GetProcAddress(nt, "NtQueryInformationAtom");
    pNtFindAtom_t pNtFindAtom = (pNtFindAtom_t)GetProcAddress(nt, "NtFindAtom");
    pNtAddAtom_t pNtAddAtom = (pNtAddAtom_t)GetProcAddress(nt, "NtAddAtom");
    pNtDeleteAtom_t pNtDeleteAtom = (pNtDeleteAtom_t)GetProcAddress(nt, "NtDeleteAtom");
    pNtQuerySystemInformation_t pNtQuerySystemInformation = (pNtQuerySystemInformation_t)GetProcAddress(nt, "NtQuerySystemInformation");
    pNtQueryVirtualMemory_t pNtQueryVirtualMemory = (pNtQueryVirtualMemory_t)GetProcAddress(nt, "NtQueryVirtualMemory");

    CHECK(pNtReadVirtualMemory && pNtCreateFile && pNtReadFile && pNtQueryInformationFile &&
          pNtCreateSection && pNtQuerySection && pNtQueryInformationAtom && pNtFindAtom &&
          pNtAddAtom && pNtDeleteAtom && pNtQuerySystemInformation && pNtQueryVirtualMemory,
          "failed to resolve ntdll exports");

    test_cocreateguid_bss();
    test_processprng_bss();
    test_rpm_bss(pNtReadVirtualMemory);
    test_scatter_and_overlapped(pNtReadFile);
    test_namedpipe_alertable_ntcreate(pNtCreateFile, pNtReadFile, pNtQueryInformationFile);
    test_query_section_pe32plus(pNtCreateSection, pNtQuerySection);
    test_pinned_global_atoms(pNtQueryInformationAtom, pNtFindAtom, pNtAddAtom, pNtDeleteAtom);
    test_qvm_highest_user(pNtQuerySystemInformation, pNtQueryVirtualMemory);

    if (g_fails) {
        fprintf(stderr, "TEST_WAVE_X_COW_NTDLL_1439 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_WAVE_X_COW_NTDLL_1439 OK\n");
    return 0;
}
