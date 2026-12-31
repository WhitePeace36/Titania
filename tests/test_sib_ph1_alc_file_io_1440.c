/* Regression test for PerfHunt 1 File I/O & MIDI Siblings:
 *   - SIB-PH1-ALC-11: non-faulting VM-region validation in ReadFile / WriteFile / ReadFileEx /
 *     WriteFileEx / ReadFileScatter / WriteFileGather / NtReadFile / NtWriteFile (demand-zero
 *     tail pages stay unfaulted, while PAGE_READONLY, PAGE_NOACCESS, PAGE_GUARD, MEM_WRITE_WATCH,
 *     PAGE_WRITECOPY, partial-range straddles, and (void*)-1 wraparound preserve Win11 parity)
 *   - SIB-PH1-CAP-09: 8-slot dir_dos_tls & no-xattr gated file_mic_blocks_delete
 *   - SIB-PH1-ALC-12: non-faulting VM-region validation in winmm MIDI prepare/out/in/stream
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <psapi.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct {
    union { NTSTATUS_ Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef NTSTATUS_ (WINAPI *pfn_NtReadFile)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS_ (WINAPI *pfn_NtWriteFile)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *, CONST VOID *, ULONG, PLARGE_INTEGER, PULONG);
typedef BOOL (WINAPI *pfn_QueryWorkingSetEx)(HANDLE, PVOID, DWORD);

static pfn_QueryWorkingSetEx pQueryWorkingSetEx;

static int page_is_valid(void *addr)
{
    if (!pQueryWorkingSetEx) return -1;
    PSAPI_WORKING_SET_EX_INFORMATION info;
    memset(&info, 0, sizeof(info));
    info.VirtualAddress = addr;
    if (!pQueryWorkingSetEx(GetCurrentProcess(), &info, sizeof(info))) return -1;
    return info.VirtualAttributes.Valid ? 1 : 0;
}

static volatile DWORD g_apc_err = 0xDEADBEEF;
static volatile DWORD g_apc_bytes = 0xDEADBEEF;
static volatile int g_apc_calls = 0;

static void WINAPI test_io_apc(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)ov;
    g_apc_err = err;
    g_apc_bytes = bytes;
    g_apc_calls++;
}

static void make_temp_file(const char *name, const BYTE *data, DWORD len, char *out_path, DWORD out_cap)
{
    char tmpdir[MAX_PATH];
    DWORD n = GetTempPathA(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathA");
    snprintf(out_path, out_cap, "%s%s_%lu.bin", tmpdir, name, (unsigned long)GetCurrentProcessId());
    HANDLE h = CreateFileA(out_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileA(%s) err=%lu", out_path, (unsigned long)GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        if (len) CHECK(WriteFile(h, data, len, &wr, NULL) && wr == len, "seed WriteFile");
        CloseHandle(h);
    }
}

static void test_file_nonfault_and_parity(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    pfn_NtReadFile pNtReadFile = hnt ? (pfn_NtReadFile)(void *)GetProcAddress(hnt, "NtReadFile") : NULL;
    pfn_NtWriteFile pNtWriteFile = hnt ? (pfn_NtWriteFile)(void *)GetProcAddress(hnt, "NtWriteFile") : NULL;
    CHECK(pNtReadFile != NULL && pNtWriteFile != NULL, "resolve NtReadFile/NtWriteFile");

    BYTE seed[256];
    for (int i = 0; i < 256; i++) seed[i] = (BYTE)(i ^ 0x5A);
    char path[MAX_PATH];
    make_temp_file("tt_alc_fio", seed, sizeof(seed), path, sizeof(path));

    const SIZE_T HUGE_SZ = 4u * 1024u * 1024u;

    /* 1. Sync ReadFile into 4 MiB demand-zero buffer on 256-byte file must NOT fault tail pages */
    {
        BYTE *buf = (BYTE *)VirtualAlloc(NULL, HUGE_SZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc 4 MiB sync ReadFile");
        if (buf) {
            BYTE *mid = buf + 2u * 1024u * 1024u;
            BYTE *tail = buf + HUGE_SZ - 4096u;
            CHECK(page_is_valid(mid) == 0 && page_is_valid(tail) == 0, "fresh demand-zero pages unfaulted");
            HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(h != INVALID_HANDLE_VALUE, "open sync read");
            if (h != INVALID_HANDLE_VALUE) {
                DWORD got = 0;
                CHECK(ReadFile(h, buf, (DWORD)HUGE_SZ, &got, NULL) && got == sizeof(seed) && memcmp(buf, seed, sizeof(seed)) == 0,
                      "sync ReadFile 4 MiB got=%lu err=%lu", (unsigned long)got, (unsigned long)GetLastError());
                CHECK(page_is_valid(mid) == 0 && page_is_valid(tail) == 0,
                      "sync ReadFile did NOT fault untouched tail pages (mid=%d tail=%d)", page_is_valid(mid), page_is_valid(tail));
                /* Second call hits fast tt_vm_known_as path */
                CHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0, "rewind");
                got = 0;
                CHECK(ReadFile(h, buf, (DWORD)HUGE_SZ, &got, NULL) && got == sizeof(seed), "2nd sync ReadFile");
                CHECK(page_is_valid(mid) == 0 && page_is_valid(tail) == 0, "2nd sync ReadFile did NOT fault tail");
                CloseHandle(h);
            }
            VirtualFree(buf, 0, MEM_RELEASE);
        }
    }

    /* 2. Overlapped async ReadFile + ReadFileEx into 4 MiB demand-zero buffer must NOT fault tail pages */
    {
        BYTE *buf = (BYTE *)VirtualAlloc(NULL, HUGE_SZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc 4 MiB async ReadFile");
        if (buf) {
            BYTE *mid = buf + 2u * 1024u * 1024u;
            BYTE *tail = buf + HUGE_SZ - 4096u;
            HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
            CHECK(h != INVALID_HANDLE_VALUE, "open overlapped read");
            if (h != INVALID_HANDLE_VALUE) {
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
                DWORD got = 0;
                BOOL ok = ReadFile(h, buf, (DWORD)HUGE_SZ, &got, &ov);
                if (!ok) {
                    CHECK(GetLastError() == ERROR_IO_PENDING, "overlapped ReadFile err=%lu", (unsigned long)GetLastError());
                    CHECK(GetOverlappedResult(h, &ov, &got, TRUE), "GetOverlappedResult");
                }
                CHECK(got == sizeof(seed) && memcmp(buf, seed, sizeof(seed)) == 0, "overlapped ReadFile data got=%lu", (unsigned long)got);
                CHECK(page_is_valid(mid) == 0 && page_is_valid(tail) == 0,
                      "overlapped ReadFile did NOT fault tail (mid=%d tail=%d)", page_is_valid(mid), page_is_valid(tail));
                CloseHandle(ov.hEvent);

                /* ReadFileEx */
                memset(&ov, 0, sizeof(ov));
                g_apc_calls = 0;
                g_apc_err = 0xDEADBEEF;
                g_apc_bytes = 0xDEADBEEF;
                memset(buf, 0, 256);
                CHECK(ReadFileEx(h, buf, (DWORD)HUGE_SZ, &ov, test_io_apc), "ReadFileEx err=%lu", (unsigned long)GetLastError());
                SleepEx(1000, TRUE);
                CHECK(g_apc_calls == 1 && g_apc_err == 0 && g_apc_bytes == sizeof(seed) && memcmp(buf, seed, sizeof(seed)) == 0,
                      "ReadFileEx APC calls=%d err=%lu bytes=%lu", g_apc_calls, (unsigned long)g_apc_err, (unsigned long)g_apc_bytes);
                CHECK(page_is_valid(mid) == 0 && page_is_valid(tail) == 0,
                      "ReadFileEx did NOT fault tail (mid=%d tail=%d)", page_is_valid(mid), page_is_valid(tail));
                CloseHandle(h);
            }
            VirtualFree(buf, 0, MEM_RELEASE);
        }
    }

    /* 3. NtReadFile into 4 MiB demand-zero buffer must NOT fault tail pages */
    if (pNtReadFile) {
        BYTE *buf = (BYTE *)VirtualAlloc(NULL, HUGE_SZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc 4 MiB NtReadFile");
        if (buf) {
            BYTE *mid = buf + 2u * 1024u * 1024u;
            BYTE *tail = buf + HUGE_SZ - 4096u;
            HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(h != INVALID_HANDLE_VALUE, "open NtReadFile");
            if (h != INVALID_HANDLE_VALUE) {
                IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
                LARGE_INTEGER off;
                off.QuadPart = 0;
                NTSTATUS_ st = pNtReadFile(h, NULL, NULL, NULL, &iosb, buf, (ULONG)HUGE_SZ, &off, NULL);
                CHECK(st == 0 && iosb.Information == sizeof(seed) && memcmp(buf, seed, sizeof(seed)) == 0,
                      "NtReadFile st=%#lx info=%lu", (unsigned long)st, (unsigned long)iosb.Information);
                CHECK(page_is_valid(mid) == 0 && page_is_valid(tail) == 0,
                      "NtReadFile did NOT fault tail (mid=%d tail=%d)", page_is_valid(mid), page_is_valid(tail));
                /* Fast path (off == NULL) */
                CHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0, "rewind NtReadFile fast");
                iosb.Status = 0; iosb.Information = 0;
                st = pNtReadFile(h, NULL, NULL, NULL, &iosb, buf, (ULONG)HUGE_SZ, NULL, NULL);
                CHECK(st == 0 && iosb.Information == sizeof(seed), "NtReadFile fast st=%#lx info=%lu",
                      (unsigned long)st, (unsigned long)iosb.Information);
                CHECK(page_is_valid(mid) == 0 && page_is_valid(tail) == 0, "NtReadFile fast did NOT fault tail");
                CloseHandle(h);
            }
            VirtualFree(buf, 0, MEM_RELEASE);
        }
    }

    /* 4. ReadFileScatter into 2 MiB buffer on 4 KiB unbuffered file must NOT fault untouched tail segments */
    {
        BYTE sec4k[4096];
        for (int i = 0; i < 4096; i++) sec4k[i] = (BYTE)((i * 7 + 3) & 0xFF);
        char sg_path[MAX_PATH];
        make_temp_file("tt_alc_sg", sec4k, sizeof(sec4k), sg_path, sizeof(sg_path));

        const SIZE_T SG_SZ = 2u * 1024u * 1024u;
        const SIZE_T SG_PAGES = SG_SZ / 4096u;
        BYTE *buf = (BYTE *)VirtualAlloc(NULL, SG_SZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        FILE_SEGMENT_ELEMENT *segs = (FILE_SEGMENT_ELEMENT *)VirtualAlloc(
            NULL, (SG_PAGES + 1) * sizeof(FILE_SEGMENT_ELEMENT), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(buf != NULL && segs != NULL, "alloc scatter buffers");
        if (buf && segs) {
            for (SIZE_T i = 0; i < SG_PAGES; i++)
                segs[i].Buffer = (PVOID64)(ULONG_PTR)(buf + i * 4096u);
            segs[SG_PAGES].Buffer = NULL;
            BYTE *tail = buf + SG_SZ - 4096u;
            HANDLE h = CreateFileA(sg_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                                   FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED, NULL);
            CHECK(h != INVALID_HANDLE_VALUE, "open scatter file");
            if (h != INVALID_HANDLE_VALUE) {
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
                BOOL ok = ReadFileScatter(h, segs, (DWORD)SG_SZ, NULL, &ov);
                DWORD got = 0;
                if (!ok) {
                    CHECK(GetLastError() == ERROR_IO_PENDING, "ReadFileScatter err=%lu", (unsigned long)GetLastError());
                    CHECK(GetOverlappedResult(h, &ov, &got, TRUE), "ReadFileScatter GetOverlappedResult");
                } else {
                    CHECK(GetOverlappedResult(h, &ov, &got, TRUE), "ReadFileScatter GetOverlappedResult sync");
                }
                CHECK(got == 4096 && memcmp(buf, sec4k, 4096) == 0, "ReadFileScatter data got=%lu", (unsigned long)got);
                CHECK(page_is_valid(tail) == 0, "ReadFileScatter did NOT fault untouched tail page (%d)", page_is_valid(tail));
                CloseHandle(ov.hEvent);
                CloseHandle(h);
            }
        }
        if (segs) VirtualFree(segs, 0, MEM_RELEASE);
        if (buf) VirtualFree(buf, 0, MEM_RELEASE);
        DeleteFileA(sg_path);
    }

    /* 5. Protection / PAGE_GUARD / straddle / (void*)-1 wraparound parity */
    {
        char rw_path[MAX_PATH];
        make_temp_file("tt_alc_par", seed, sizeof(seed), rw_path, sizeof(rw_path));
        HANDLE h = CreateFileA(rw_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "open parity file");
        if (h != INVALID_HANDLE_VALUE) {
            BYTE *p2 = (BYTE *)VirtualAlloc(NULL, 3u * 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(p2 != NULL, "alloc 3 pages");
            if (p2) {
                DWORD oldp = 0, got = 0, wr = 0;
                IO_STATUS_BLOCK_ iosb;
                OVERLAPPED ov;

                /* Page 0 RW (untouched), Page 1 PAGE_READONLY, Page 2 PAGE_NOACCESS */
                CHECK(VirtualProtect(p2 + 4096, 4096, PAGE_READONLY, &oldp), "VP RO");
                CHECK(VirtualProtect(p2 + 8192, 4096, PAGE_NOACCESS, &oldp), "VP NOACCESS");

                /* PAGE_READONLY dst -> ReadFile ERROR_NOACCESS, ReadFileEx ERROR_NOACCESS, NtReadFile STATUS_ACCESS_VIOLATION */
                SetLastError(0);
                CHECK(!ReadFile(h, p2 + 4096, 16, &got, NULL) && GetLastError() == ERROR_NOACCESS,
                      "ReadFile RO gle=%lu", (unsigned long)GetLastError());
                memset(&ov, 0, sizeof(ov));
                SetLastError(0);
                CHECK(!ReadFileEx(h, p2 + 4096, 16, &ov, test_io_apc) && GetLastError() == ERROR_NOACCESS,
                      "ReadFileEx RO gle=%lu", (unsigned long)GetLastError());
                if (pNtReadFile) {
                    NTSTATUS_ st = pNtReadFile(h, NULL, NULL, NULL, &iosb, p2 + 4096, 16, NULL, NULL);
                    CHECK(st == (NTSTATUS_)0xC0000005L, "NtReadFile RO st=%#lx", (unsigned long)st);
                }

                /* PAGE_READONLY src -> WriteFile, WriteFileEx, NtWriteFile MUST succeed */
                CHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0, "rewind RO write");
                CHECK(WriteFile(h, p2 + 4096, 16, &wr, NULL) && wr == 16, "WriteFile RO src gle=%lu", (unsigned long)GetLastError());
                if (pNtWriteFile) {
                    iosb.Status = 0; iosb.Information = 0;
                    NTSTATUS_ st = pNtWriteFile(h, NULL, NULL, NULL, &iosb, p2 + 4096, 16, NULL, NULL);
                    CHECK(st == 0 && iosb.Information == 16, "NtWriteFile RO src st=%#lx", (unsigned long)st);
                }

                /* Straddling [RW page 0 | RO page 1]: ReadFile fails ERROR_NOACCESS without faulting page 0 */
                CHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0, "rewind straddle");
                SetLastError(0);
                CHECK(!ReadFile(h, p2, 8192, &got, NULL) && GetLastError() == ERROR_NOACCESS,
                      "ReadFile straddle RW|RO gle=%lu", (unsigned long)GetLastError());
                CHECK(page_is_valid(p2) == 0, "ReadFile failed straddle did NOT fault page 0 (%d)", page_is_valid(p2));

                /* PAGE_NOACCESS src -> WriteFile ERROR_INVALID_USER_BUFFER, WriteFileEx ERROR_INVALID_USER_BUFFER, NtWriteFile STATUS_INVALID_USER_BUFFER */
                SetLastError(0);
                CHECK(!WriteFile(h, p2 + 8192, 16, &wr, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER,
                      "WriteFile NOACCESS gle=%lu", (unsigned long)GetLastError());
                memset(&ov, 0, sizeof(ov));
                SetLastError(0);
                CHECK(!WriteFileEx(h, p2 + 8192, 16, &ov, test_io_apc) && GetLastError() == ERROR_INVALID_USER_BUFFER,
                      "WriteFileEx NOACCESS gle=%lu", (unsigned long)GetLastError());
                if (pNtWriteFile) {
                    NTSTATUS_ st = pNtWriteFile(h, NULL, NULL, NULL, &iosb, p2 + 8192, 16, NULL, NULL);
                    CHECK(st == (NTSTATUS_)0xC00000E8L, "NtWriteFile NOACCESS st=%#lx", (unsigned long)st);
                }

                /* PAGE_GUARD parity: consumes guard once, 2nd call succeeds */
                CHECK(VirtualProtect(p2 + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "arm GUARD 1");
                if (pNtReadFile) {
                    CHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0, "rewind guard ntread");
                    NTSTATUS_ st = pNtReadFile(h, NULL, NULL, NULL, &iosb, p2, 8192, NULL, NULL);
                    CHECK(st == (NTSTATUS_)0x80000001L, "NtReadFile straddle GUARD st=%#lx", (unsigned long)st);
                    /* Guard was consumed, so 2nd call succeeds! */
                    iosb.Status = 0; iosb.Information = 0;
                    st = pNtReadFile(h, NULL, NULL, NULL, &iosb, p2, 8192, NULL, NULL);
                    CHECK(st == 0 && iosb.Information > 0, "NtReadFile after GUARD consumed st=%#lx", (unsigned long)st);
                }

                CHECK(VirtualProtect(p2 + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "arm GUARD 2");
                CHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0, "rewind guard read");
                SetLastError(0);
                CHECK(!ReadFile(h, p2 + 4096, 16, &got, NULL) && GetLastError() == ERROR_NOACCESS,
                      "ReadFile GUARD gle=%lu", (unsigned long)GetLastError());
                CHECK(ReadFile(h, p2 + 4096, 16, &got, NULL) && got == 16, "ReadFile after GUARD consumed");

                CHECK(VirtualProtect(p2 + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "arm GUARD 3");
                SetLastError(0);
                CHECK(!WriteFile(h, p2 + 4096, 16, &wr, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER,
                      "WriteFile GUARD gle=%lu", (unsigned long)GetLastError());
                CHECK(WriteFile(h, p2 + 4096, 16, &wr, NULL) && wr == 16, "WriteFile after GUARD consumed");

                /* (void*)-1 wraparound parity */
                void *wrap = (void *)(uintptr_t)-1;
                SetLastError(0);
                CHECK(!ReadFile(h, wrap, 1, &got, NULL) && GetLastError() == ERROR_NOACCESS, "ReadFile (void*)-1");
                SetLastError(0);
                CHECK(!WriteFile(h, wrap, 1, &wr, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER, "WriteFile (void*)-1");
                SetLastError(0);
                CHECK(!ReadFile(h, wrap, 4096, &got, NULL) && GetLastError() == ERROR_NOACCESS, "ReadFile (void*)-1 4K");
                SetLastError(0);
                CHECK(!WriteFile(h, wrap, 4096, &wr, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER, "WriteFile (void*)-1 4K");
                if (pNtReadFile && pNtWriteFile) {
                    CHECK(pNtReadFile(h, NULL, NULL, NULL, &iosb, wrap, 1, NULL, NULL) == (NTSTATUS_)0xC0000005L,
                          "NtReadFile (void*)-1");
                    CHECK(pNtWriteFile(h, NULL, NULL, NULL, &iosb, wrap, 1, NULL, NULL) == (NTSTATUS_)0xC0000005L,
                          "NtWriteFile (void*)-1");
                }

                VirtualFree(p2, 0, MEM_RELEASE);
            }
            CloseHandle(h);
        }
        DeleteFileA(rw_path);
    }

    /* 6. PAGE_WRITECOPY (FILE_MAP_COPY) destination must materialize CoW cleanly on ReadFile (no EFAULT) */
    {
        HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "open file for CoW test");
        if (h != INVALID_HANDLE_VALUE) {
            HANDLE fm = CreateFileMappingA(h, NULL, PAGE_READONLY, 0, 0, NULL);
            CHECK(fm != NULL, "CreateFileMappingA gle=%lu", (unsigned long)GetLastError());
            if (fm) {
                BYTE *cow = (BYTE *)MapViewOfFile(fm, FILE_MAP_COPY, 0, 0, 0);
                CHECK(cow != NULL, "MapViewOfFile FILE_MAP_COPY");
                if (cow) {
                    DWORD got = 0;
                    CHECK(ReadFile(h, cow, sizeof(seed), &got, NULL) && got == sizeof(seed) && memcmp(cow, seed, sizeof(seed)) == 0,
                          "ReadFile into PAGE_WRITECOPY view gle=%lu", (unsigned long)GetLastError());
                    UnmapViewOfFile(cow);
                }
                CloseHandle(fm);
            }
            CloseHandle(h);
        }
    }

    /* 7. MEM_WRITE_WATCH parity + non-watched huge buffer still unfaulted in same process */
    {
        BYTE *ww = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
        if (ww) {
            HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(h != INVALID_HANDLE_VALUE, "open file for WriteWatch");
            if (h != INVALID_HANDLE_VALUE) {
                CHECK(ResetWriteWatch(ww, 0x10000) == 0, "ResetWriteWatch 1");
                DWORD got = 0;
                CHECK(ReadFile(h, ww + 0x2000, 16, &got, NULL) && got == 16 && memcmp(ww + 0x2000, seed, 16) == 0,
                      "ReadFile into WriteWatch 16B");
                void *addrs[32];
                ULONG_PTR cnt = 32;
                DWORD gran = 0;
                CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww, 0x10000, addrs, &cnt, &gran) == 0 &&
                      cnt == 1 && addrs[0] == ww + 0x2000,
                      "GetWriteWatch 16B cnt=%lu", (unsigned long)cnt);

                /* Full-range ProbeForWrite parity when ReadFile overlaps MEM_WRITE_WATCH */
                CHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0, "rewind WW");
                CHECK(ReadFile(h, ww, 0x4000, &got, NULL) && got == sizeof(seed), "ReadFile into WriteWatch 16K");
                cnt = 32;
                CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww, 0x10000, addrs, &cnt, &gran) == 0 && cnt == 4,
                      "GetWriteWatch 16K probed cnt=%lu (expected 4)", (unsigned long)cnt);

                /* Separate non-watched 4 MiB buffer in the SAME process still does NOT fault untouched tail! */
                BYTE *plain = (BYTE *)VirtualAlloc(NULL, HUGE_SZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                CHECK(plain != NULL, "alloc plain 4 MiB alongside WriteWatch");
                if (plain) {
                    BYTE *tail = plain + HUGE_SZ - 4096u;
                    CHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0, "rewind plain alongside WW");
                    CHECK(ReadFile(h, plain, (DWORD)HUGE_SZ, &got, NULL) && got == sizeof(seed), "ReadFile plain alongside WW");
                    CHECK(page_is_valid(tail) == 0,
                          "ReadFile plain 4 MiB did NOT fault tail even with active WriteWatch (%d)", page_is_valid(tail));
                    VirtualFree(plain, 0, MEM_RELEASE);
                }
                CloseHandle(h);
            }
            VirtualFree(ww, 0, MEM_RELEASE);
        } else {
            CHECK(GetLastError() == ERROR_NOT_SUPPORTED, "VirtualAlloc MEM_WRITE_WATCH gle=%lu", (unsigned long)GetLastError());
        }
    }

    /* 8. Review pin #1: WriteFile of a freshly loaded builtin DLL's full SizeOfImage (and .data section)
     * must build all lazy sections via tt_lazy_export_dir instead of hitting PROT_NONE / EFAULT. */
    {
        HMODULE hmod = LoadLibraryA("dbghelp.dll");
        CHECK(hmod != NULL, "LoadLibraryA(dbghelp.dll) gle=%lu", (unsigned long)GetLastError());
        if (hmod) {
            const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)(const void *)hmod;
            CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE, "dbghelp MZ");
            const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)((const BYTE *)hmod + dos->e_lfanew);
            CHECK(nt->Signature == IMAGE_NT_SIGNATURE, "dbghelp PE");
            DWORD img_sz = nt->OptionalHeader.SizeOfImage;
            CHECK(img_sz >= 4096, "dbghelp SizeOfImage=%lu", (unsigned long)img_sz);

            /* First test writing a .data section (PAGE_READWRITE, MEM_IMAGE flags=4) before full image write */
            const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
            char dump_path[MAX_PATH];
            make_temp_file("tt_alc_lazy", NULL, 0, dump_path, sizeof(dump_path));
            HANDLE hf = CreateFileA(dump_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "open lazy dump file");
            if (hf != INVALID_HANDLE_VALUE) {
                for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
                    if (sec[i].Misc.VirtualSize && (sec[i].Characteristics & IMAGE_SCN_MEM_WRITE)) {
                        DWORD ssz = sec[i].Misc.VirtualSize;
                        DWORD wr = 0;
                        CHECK(WriteFile(hf, (const BYTE *)hmod + sec[i].VirtualAddress, ssz, &wr, NULL) && wr == ssz,
                              "WriteFile builtin .data sec=%u sz=%lu wr=%lu gle=%lu",
                              (unsigned)i, (unsigned long)ssz, (unsigned long)wr, (unsigned long)GetLastError());
                    }
                }
                CHECK(SetFilePointer(hf, 0, NULL, FILE_BEGIN) == 0, "rewind lazy dump");
                DWORD wr = 0;
                CHECK(WriteFile(hf, hmod, img_sz, &wr, NULL) && wr == img_sz,
                      "WriteFile builtin full SizeOfImage=%lu wr=%lu gle=%lu",
                      (unsigned long)img_sz, (unsigned long)wr, (unsigned long)GetLastError());
                /* Verify dumped header starts with MZ */
                CHECK(SetFilePointer(hf, 0, NULL, FILE_BEGIN) == 0, "rewind lazy verify");
                WORD magic = 0;
                DWORD rd = 0;
                CHECK(ReadFile(hf, &magic, sizeof(magic), &rd, NULL) && rd == 2 && magic == IMAGE_DOS_SIGNATURE,
                      "verify dumped MZ magic=0x%x", (unsigned)magic);
                CloseHandle(hf);
            }
            DeleteFileA(dump_path);
            FreeLibrary(hmod);
        }
    }

    /* 9. Review pin #2: failing ReadFile / midiInPrepareHeader on [Page 0 RO | Page 1 ws-evicted RW]
     * must NOT prematurely un-evict Page 1 from the working set (page_is_valid(Page 1) stays 0). */
    {
        BYTE *ws2 = (BYTE *)VirtualAlloc(NULL, 2u * 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(ws2 != NULL, "VirtualAlloc 2 pages for WS pin");
        if (ws2) {
            ws2[0] = 0x11;
            ws2[4096] = 0x22;
            DWORD oldp = 0;
            CHECK(VirtualProtect(ws2, 4096, PAGE_READONLY, &oldp), "VP page 0 RO for WS pin");
            /* Evict resident Page 1 from working set (PAGE_NOACCESS -> PAGE_READWRITE enters ws_evict) */
            CHECK(VirtualProtect(ws2 + 4096, 4096, PAGE_NOACCESS, &oldp), "VP page 1 NOACCESS");
            CHECK(VirtualProtect(ws2 + 4096, 4096, PAGE_READWRITE, &oldp), "VP page 1 RW (evicted)");
            CHECK(page_is_valid(ws2 + 4096) == 0, "Page 1 evicted after NOACCESS->RW (%d)", page_is_valid(ws2 + 4096));

            HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(h != INVALID_HANDLE_VALUE, "open file for WS pin");
            if (h != INVALID_HANDLE_VALUE) {
                DWORD got = 0;
                SetLastError(0);
                CHECK(!ReadFile(h, ws2, 8192, &got, NULL) && GetLastError() == ERROR_NOACCESS,
                      "ReadFile [RO|evicted RW] fails ERROR_NOACCESS gle=%lu", (unsigned long)GetLastError());
                CHECK(page_is_valid(ws2 + 4096) == 0,
                      "failing ReadFile did NOT un-evict Page 1 (%d)", page_is_valid(ws2 + 4096));
                CloseHandle(h);
            }

            MIDIHDR mhdr;
            memset(&mhdr, 0, sizeof(mhdr));
            mhdr.lpData = (LPSTR)ws2;
            mhdr.dwBufferLength = 8192;
            CHECK(midiInPrepareHeader((HMIDIIN)(ULONG_PTR)0x1234, &mhdr, sizeof(mhdr)) == MMSYSERR_INVALPARAM,
                  "midiInPrepareHeader [RO|evicted RW] fails INVALPARAM");
            CHECK(page_is_valid(ws2 + 4096) == 0,
                  "failing midiInPrepareHeader did NOT un-evict Page 1 (%d)", page_is_valid(ws2 + 4096));

            VirtualFree(ws2, 0, MEM_RELEASE);
        }
    }

    DeleteFileA(path);
}

static void test_midi_nonfault_and_parity(void)
{
    const SIZE_T HUGE_SZ = 4u * 1024u * 1024u;
    HMIDIOUT hmo = NULL;
    MMRESULT mr = midiOutOpen(&hmo, MIDI_MAPPER, 0, 0, CALLBACK_NULL);
    CHECK(mr == MMSYSERR_NOERROR && hmo != NULL, "midiOutOpen mr=%u", mr);
    if (mr == MMSYSERR_NOERROR && hmo) {
        BYTE *buf = (BYTE *)VirtualAlloc(NULL, HUGE_SZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc 4 MiB midiOut");
        if (buf) {
            BYTE *tail = buf + HUGE_SZ - 4096u;
            MIDIHDR hdr;
            memset(&hdr, 0, sizeof(hdr));
            hdr.lpData = (LPSTR)buf;
            hdr.dwBufferLength = (DWORD)HUGE_SZ;
            CHECK(midiOutPrepareHeader(hmo, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiOutPrepareHeader 4 MiB");
            CHECK(page_is_valid(tail) == 0, "midiOutPrepareHeader did NOT fault tail page (%d)", page_is_valid(tail));
            CHECK(midiOutUnprepareHeader(hmo, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiOutUnprepareHeader");

            /* PAGE_READONLY ok for midiOutPrepareHeader */
            DWORD oldp = 0;
            CHECK(VirtualProtect(buf, 4096, PAGE_READONLY, &oldp), "VP midiOut RO");
            memset(&hdr, 0, sizeof(hdr));
            hdr.lpData = (LPSTR)buf;
            hdr.dwBufferLength = 4096;
            CHECK(midiOutPrepareHeader(hmo, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiOutPrepareHeader RO");
            CHECK(midiOutUnprepareHeader(hmo, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiOutUnprepareHeader RO");

            /* PAGE_NOACCESS rejected, preserves LastError */
            CHECK(VirtualProtect(buf, 4096, PAGE_NOACCESS, &oldp), "VP midiOut NOACCESS");
            SetLastError(0xBEEFu);
            CHECK(midiOutPrepareHeader(hmo, &hdr, sizeof(hdr)) == MMSYSERR_INVALPARAM, "midiOutPrepareHeader NOACCESS");
            CHECK(GetLastError() == 0xBEEFu, "midiOutPrepareHeader preserved LastError=0x%lx", (unsigned long)GetLastError());

            /* PAGE_GUARD rejected once, consumes guard, 2nd call succeeds */
            CHECK(VirtualProtect(buf, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VP midiOut GUARD");
            SetLastError(0xCAFEu);
            CHECK(midiOutPrepareHeader(hmo, &hdr, sizeof(hdr)) == MMSYSERR_INVALPARAM, "midiOutPrepareHeader GUARD");
            CHECK(GetLastError() == 0xCAFEu, "midiOutPrepareHeader GUARD preserved LastError=0x%lx", (unsigned long)GetLastError());
            CHECK(midiOutPrepareHeader(hmo, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiOutPrepareHeader after GUARD");
            CHECK(midiOutUnprepareHeader(hmo, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiOutUnprepareHeader after GUARD");

            /* (void*)-1 wraparound rejected without clobbering LastError */
            hdr.lpData = (LPSTR)(uintptr_t)-1;
            hdr.dwBufferLength = 16;
            SetLastError(0x1234u);
            CHECK(midiOutPrepareHeader(hmo, &hdr, sizeof(hdr)) == MMSYSERR_INVALPARAM, "midiOutPrepareHeader (void*)-1");
            CHECK(GetLastError() == 0x1234u, "midiOutPrepareHeader wrap preserved LastError=0x%lx", (unsigned long)GetLastError());

            VirtualFree(buf, 0, MEM_RELEASE);
        }
        midiOutClose(hmo);
    }

    /* midiStreamOut validation */
    HMIDISTRM hms = NULL;
    UINT dev_id = MIDI_MAPPER;
    mr = midiStreamOpen(&hms, &dev_id, 1, 0, 0, CALLBACK_NULL);
    CHECK(mr == MMSYSERR_NOERROR && hms != NULL, "midiStreamOpen mr=%u", mr);
    if (mr == MMSYSERR_NOERROR && hms) {
        BYTE *sbuf = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(sbuf != NULL, "VirtualAlloc 64 KiB midiStream");
        if (sbuf) {
            BYTE *tail = sbuf + 0x10000 - 4096u;
            MIDIHDR hdr;
            memset(&hdr, 0, sizeof(hdr));
            hdr.lpData = (LPSTR)sbuf;
            hdr.dwBufferLength = 0x10000;
            hdr.dwBytesRecorded = 0;
            CHECK(midiOutPrepareHeader((HMIDIOUT)hms, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiStream prepare 64 KiB");
            CHECK(page_is_valid(tail) == 0, "midiStream prepare did NOT fault tail page (%d)", page_is_valid(tail));
            /* Reject NOACCESS on midiStreamOut */
            DWORD oldp = 0;
            CHECK(VirtualProtect(sbuf + 4096, 4096, PAGE_NOACCESS, &oldp), "VP stream NOACCESS");
            CHECK(midiStreamOut(hms, &hdr, sizeof(hdr)) == MMSYSERR_INVALPARAM, "midiStreamOut NOACCESS rejected");
            CHECK(VirtualProtect(sbuf + 4096, 4096, PAGE_READWRITE, &oldp), "restore stream RW");
            /* Reject (void*)-1 */
            hdr.lpData = (LPSTR)(uintptr_t)-1;
            CHECK(midiStreamOut(hms, &hdr, sizeof(hdr)) == MMSYSERR_INVALPARAM, "midiStreamOut (void*)-1 rejected");
            hdr.lpData = (LPSTR)sbuf;
            CHECK(midiOutUnprepareHeader((HMIDIOUT)hms, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "midiStream unprepare");
            VirtualFree(sbuf, 0, MEM_RELEASE);
        }
        midiStreamClose(hms);
    }

    /* midiInPrepareHeader validates lpData before handle lookup: test non-faulting RW + RO/NOACCESS/GUARD/wrap */
    {
        BYTE *ibuf = (BYTE *)VirtualAlloc(NULL, HUGE_SZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(ibuf != NULL, "VirtualAlloc 4 MiB midiIn");
        if (ibuf) {
            BYTE *tail = ibuf + HUGE_SZ - 4096u;
            MIDIHDR hdr;
            memset(&hdr, 0, sizeof(hdr));
            hdr.lpData = (LPSTR)ibuf;
            hdr.dwBufferLength = (DWORD)HUGE_SZ;
            /* Passes buffer validation and fails with MMSYSERR_INVALHANDLE on bogus handle */
            CHECK(midiInPrepareHeader((HMIDIIN)(ULONG_PTR)0x1234, &hdr, sizeof(hdr)) == MMSYSERR_INVALHANDLE,
                  "midiInPrepareHeader valid 4 MiB reaches handle check");
            CHECK(page_is_valid(tail) == 0, "midiInPrepareHeader did NOT fault tail page (%d)", page_is_valid(tail));

            DWORD oldp = 0;
            CHECK(VirtualProtect(ibuf, 4096, PAGE_READONLY, &oldp), "VP midiIn RO");
            CHECK(midiInPrepareHeader((HMIDIIN)(ULONG_PTR)0x1234, &hdr, sizeof(hdr)) == MMSYSERR_INVALPARAM,
                  "midiInPrepareHeader RO rejected");

            CHECK(VirtualProtect(ibuf, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VP midiIn GUARD");
            SetLastError(0x5555u);
            CHECK(midiInPrepareHeader((HMIDIIN)(ULONG_PTR)0x1234, &hdr, sizeof(hdr)) == MMSYSERR_INVALPARAM,
                  "midiInPrepareHeader GUARD rejected");
            CHECK(GetLastError() == 0x5555u, "midiInPrepareHeader GUARD preserved LastError=0x%lx", (unsigned long)GetLastError());
            CHECK(midiInPrepareHeader((HMIDIIN)(ULONG_PTR)0x1234, &hdr, sizeof(hdr)) == MMSYSERR_INVALHANDLE,
                  "midiInPrepareHeader after GUARD reaches handle check");

            hdr.lpData = (LPSTR)(uintptr_t)-1;
            hdr.dwBufferLength = 16;
            CHECK(midiInPrepareHeader((HMIDIIN)(ULONG_PTR)0x1234, &hdr, sizeof(hdr)) == MMSYSERR_INVALPARAM,
                  "midiInPrepareHeader (void*)-1 rejected");

            VirtualFree(ibuf, 0, MEM_RELEASE);
        }
    }
}

static void test_cap09_multidir_attrs_and_delete(void)
{
    char tmpdir[MAX_PATH];
    DWORD n = GetTempPathA(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 96, "GetTempPathA cap09");

    char dirs[10][MAX_PATH];
    char files[10][MAX_PATH];
    for (int i = 0; i < 10; i++) {
        snprintf(dirs[i], sizeof(dirs[i]), "%stt_cap09_%lu_%d", tmpdir, (unsigned long)GetCurrentProcessId(), i);
        snprintf(files[i], sizeof(files[i]), "%s\\f.txt", dirs[i]);
        CHECK(CreateDirectoryA(dirs[i], NULL), "CreateDirectoryA %d", i);
        HANDLE h = CreateFileA(files[i], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "create cap09 file %d", i);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            CHECK(WriteFile(h, "ok", 2, &wr, NULL) && wr == 2, "write cap09 file %d", i);
            CloseHandle(h);
        }
    }
    /* Alternate GetFileAttributesA across 10 directories (exercises >1-slot dir_dos_tls) */
    for (int round = 0; round < 3; round++) {
        for (int i = 0; i < 10; i++) {
            DWORD attr = GetFileAttributesA(files[i]);
            CHECK(attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY),
                  "GetFileAttributesA round=%d dir=%d attr=%#lx", round, i, (unsigned long)attr);
        }
    }
    /* Delete all files and directories (exercises no-xattr gated file_mic_blocks_delete) */
    for (int i = 0; i < 10; i++) {
        CHECK(DeleteFileA(files[i]), "DeleteFileA %d gle=%lu", i, (unsigned long)GetLastError());
        CHECK(RemoveDirectoryA(dirs[i]), "RemoveDirectoryA %d gle=%lu", i, (unsigned long)GetLastError());
    }
}

int main(void)
{
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    pQueryWorkingSetEx = hk32 ? (pfn_QueryWorkingSetEx)(void *)GetProcAddress(hk32, "K32QueryWorkingSetEx") : NULL;
    if (!pQueryWorkingSetEx) {
        HMODULE hps = LoadLibraryA("psapi.dll");
        if (hps) pQueryWorkingSetEx = (pfn_QueryWorkingSetEx)(void *)GetProcAddress(hps, "QueryWorkingSetEx");
    }
    CHECK(pQueryWorkingSetEx != NULL, "resolve QueryWorkingSetEx");

    test_file_nonfault_and_parity();
    test_midi_nonfault_and_parity();
    test_cap09_multidir_attrs_and_delete();

    if (g_fail) {
        fprintf(stderr, "TEST_SIB_PH1_ALC_FILE_IO_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_PH1_ALC_FILE_IO_1440 OK\n");
    return 0;
}
