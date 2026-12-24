/*
 * core_ntdll_614.c: Regression tests for Wave 614 core OS conformance fixes:
 *  1. ntdll:file     — directory reparse point is_dir preserved across dangling target + NtQueryDirectoryFile + FSCTL error codes
 *  2. ntdll:unwind   — RtlVirtualUnwind(2) preserves *HandlerData when no handler matches & skips epilog when ncodes==0 (x64)
 *  3. ntdll:virtual  — NtAllocateVirtualMemoryEx / NtFreeVirtualMemory placeholder reserve, split, replace, revert, coalesce
 *  4. ntdll:wow64    — x64 KiUserExceptionDispatcher prologue (`cld; mov Wow64PrepareForException(%rip), %rax`)
 *  5. kernel32:actctx— FindActCtxSectionString section 7 (COM ProgID) + <clrClass> + guidsection_header/strsection_header ABI
 *  6. kernel32:debugger — cross-process CreateRemoteThread / NtCreateThreadEx via hbroker + access/error checks
 *  7. advapi32:perf  — PerfSetCounterSetInfo ignoring template Offset/Size + PerfCreateInstance + BY_REFERENCE/value rules
 *  8. dbghelp:minidump — MiniDumpWriteDump Flags, CONTEXT_ALL, ThreadNamesStream (24), streams 17/19/21/22
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <perflib.h>
#include <winperf.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. ntdll:file (reparse dir + dangling target) */
#ifndef FSCTL_SET_REPARSE_POINT
#define FSCTL_SET_REPARSE_POINT    0x000900A4
#define FSCTL_GET_REPARSE_POINT    0x000900A8
#define FSCTL_DELETE_REPARSE_POINT 0x000900AC
#endif
#ifndef IO_REPARSE_TAG_MOUNT_POINT
#define IO_REPARSE_TAG_MOUNT_POINT 0xA0000003u
#endif
#ifndef FILE_OPEN_REPARSE_POINT
#define FILE_OPEN_REPARSE_POINT    0x00200000u
#endif
#ifndef FILE_DIRECTORY_FILE
#define FILE_DIRECTORY_FILE        0x00000001u
#endif

typedef NTSTATUS (WINAPI *pNtFsControlFile_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *pNtQueryDirectoryFile_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, ULONG, BOOLEAN, UNICODE_STRING *, BOOLEAN);

static ULONG build_mount_reparse(BYTE *buf, const WCHAR *target)
{
    ULONG tlen = (ULONG)(wcslen(target) * sizeof(WCHAR));
    ULONG data_len = 8 + tlen + 2 + 2;
    memset(buf, 0, 8 + data_len);
    *(ULONG *)(buf + 0) = IO_REPARSE_TAG_MOUNT_POINT;
    *(USHORT *)(buf + 4) = (USHORT)data_len;
    *(USHORT *)(buf + 8) = 0;                 /* SubstituteNameOffset */
    *(USHORT *)(buf + 10) = (USHORT)tlen;     /* SubstituteNameLength */
    *(USHORT *)(buf + 12) = (USHORT)(tlen + 2); /* PrintNameOffset */
    *(USHORT *)(buf + 14) = 0;                /* PrintNameLength */
    memcpy(buf + 16, target, tlen);
    return 8 + data_len;
}

static void test_reparse_dir_dangling(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtFsControlFile_t pFsCtl = (pNtFsControlFile_t)(void *)GetProcAddress(nt, "NtFsControlFile");
    pNtQueryDirectoryFile_t pQDir = (pNtQueryDirectoryFile_t)(void *)GetProcAddress(nt, "NtQueryDirectoryFile");
    CHECK(pFsCtl && pQDir, "missing NtFsControlFile/NtQueryDirectoryFile");
    if (!pFsCtl || !pQDir) return;

    WCHAR tmp[MAX_PATH], base[MAX_PATH], real_dir[MAX_PATH], link_dir[MAX_PATH], fpath[MAX_PATH], non_empty[MAX_PATH], target[MAX_PATH + 8];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(base, MAX_PATH, L"%ls\\tt614_rp_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(base, NULL);
    swprintf(real_dir, MAX_PATH, L"%ls\\real", base);
    swprintf(link_dir, MAX_PATH, L"%ls\\link", base);
    swprintf(non_empty, MAX_PATH, L"%ls\\nonempty", base);
    swprintf(fpath, MAX_PATH, L"%ls\\plain.txt", base);
    CreateDirectoryW(real_dir, NULL);
    CreateDirectoryW(link_dir, NULL);
    CreateDirectoryW(non_empty, NULL);
    {
        WCHAR sub[MAX_PATH];
        swprintf(sub, MAX_PATH, L"%ls\\x", non_empty);
        HANDLE hf = CreateFileW(sub, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    }
    {
        HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    }

    BYTE rp[1024], outbuf[64];
    IO_STATUS_BLOCK iosb;
    NTSTATUS st;

    /* FSCTL_GET_REPARSE_POINT with NULL/0 output buffer -> STATUS_INVALID_USER_BUFFER (0xC00000E8) */
    HANDLE hdir = CreateFileW(link_dir, GENERIC_ALL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(hdir != INVALID_HANDLE_VALUE, "open link_dir failed err=%lu", GetLastError());
    if (hdir != INVALID_HANDLE_VALUE) {
        st = pFsCtl(hdir, NULL, NULL, NULL, &iosb, FSCTL_GET_REPARSE_POINT, NULL, 0, NULL, 0);
        CHECK(st == (NTSTATUS)0xC00000E8, "GET NULL/0 got %#lx", (unsigned long)st);
        st = pFsCtl(hdir, NULL, NULL, NULL, &iosb, FSCTL_GET_REPARSE_POINT, NULL, 0, outbuf, 0);
        CHECK(st == (NTSTATUS)0xC00000E8, "GET buf/0 got %#lx", (unsigned long)st);
        st = pFsCtl(hdir, NULL, NULL, NULL, &iosb, FSCTL_GET_REPARSE_POINT, NULL, 0, outbuf, 1);
        CHECK(st == (NTSTATUS)0xC0000275, "GET non-reparse got %#lx", (unsigned long)st);

        /* Mount point on a regular file -> STATUS_NOT_A_DIRECTORY (0xC0000103) */
        HANDLE hfile = CreateFileW(fpath, GENERIC_ALL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (hfile != INVALID_HANDLE_VALUE) {
            ULONG rlen = build_mount_reparse(rp, L"\\??\\C:\\bogus_614");
            st = pFsCtl(hfile, NULL, NULL, NULL, &iosb, FSCTL_SET_REPARSE_POINT, rp, rlen, NULL, 0);
            CHECK(st == (NTSTATUS)0xC0000103, "SET mount on file got %#lx", (unsigned long)st);
            CloseHandle(hfile);
        }

        /* Mount point on non-empty dir -> STATUS_DIRECTORY_NOT_EMPTY (0xC0000101) */
        HANDLE hne = CreateFileW(non_empty, GENERIC_ALL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (hne != INVALID_HANDLE_VALUE) {
            ULONG rlen = build_mount_reparse(rp, L"\\??\\C:\\bogus_614");
            st = pFsCtl(hne, NULL, NULL, NULL, &iosb, FSCTL_SET_REPARSE_POINT, rp, rlen, NULL, 0);
            CHECK(st == (NTSTATUS)0xC0000101, "SET mount on non-empty dir got %#lx", (unsigned long)st);
            CloseHandle(hne);
        }

        /* Set to dangling target, then retarget in-place to real_dir (must keep is_dir!) */
        ULONG rlen = build_mount_reparse(rp, L"\\??\\C:\\titania_nonexistent_614_bogus");
        st = pFsCtl(hdir, NULL, NULL, NULL, &iosb, FSCTL_SET_REPARSE_POINT, rp, rlen, NULL, 0);
        CHECK(st == 0, "SET dangling mount got %#lx", (unsigned long)st);

        swprintf(target, MAX_PATH + 8, L"\\??\\%ls\\", real_dir);
        rlen = build_mount_reparse(rp, target);
        st = pFsCtl(hdir, NULL, NULL, NULL, &iosb, FSCTL_SET_REPARSE_POINT, rp, rlen, NULL, 0);
        CHECK(st == 0, "SET retarget after dangling got %#lx", (unsigned long)st);

        /* NtQueryDirectoryFile on the reparse handle must succeed with '.' and '..' */
        BYTE dbuf[1024];
        memset(dbuf, 0xCC, sizeof(dbuf));
        st = pQDir(hdir, NULL, NULL, NULL, &iosb, dbuf, sizeof(dbuf), 1 /* FileDirectoryInformation */, FALSE, NULL, TRUE);
        CHECK(st == 0, "NtQueryDirectoryFile on dir reparse got %#lx", (unsigned long)st);
        if (st == 0) {
            ULONG next1 = *(ULONG *)(dbuf + 0);
            ULONG flen1 = *(ULONG *)(dbuf + 60);
            const WCHAR *fn1 = (const WCHAR *)(dbuf + 64);
            CHECK(flen1 == 2 && fn1[0] == L'.', "first entry not '.'");
            CHECK(next1 > 0 && next1 < sizeof(dbuf) - 72, "bad NextEntryOffset %lu", (unsigned long)next1);
            if (next1 > 0 && next1 < sizeof(dbuf) - 72) {
                ULONG next2 = *(ULONG *)(dbuf + next1 + 0);
                ULONG flen2 = *(ULONG *)(dbuf + next1 + 60);
                const WCHAR *fn2 = (const WCHAR *)(dbuf + next1 + 64);
                CHECK(flen2 == 4 && fn2[0] == L'.' && fn2[1] == L'.' && next2 == 0, "second entry not '..'");
            }
        }

        /* FSCTL_DELETE_REPARSE_POINT with NULL/0 -> STATUS_INVALID_BUFFER_SIZE (0xC0000206) */
        st = pFsCtl(hdir, NULL, NULL, NULL, &iosb, FSCTL_DELETE_REPARSE_POINT, NULL, 0, NULL, 0);
        CHECK(st == (NTSTATUS)0xC0000206, "DELETE NULL/0 got %#lx", (unsigned long)st);

        BYTE del[8] = {0};
        *(ULONG *)del = IO_REPARSE_TAG_MOUNT_POINT;
        st = pFsCtl(hdir, NULL, NULL, NULL, &iosb, FSCTL_DELETE_REPARSE_POINT, del, sizeof(del), NULL, 0);
        CHECK(st == 0, "DELETE mount got %#lx", (unsigned long)st);
        CloseHandle(hdir);
    }

    WCHAR sub[MAX_PATH];
    swprintf(sub, MAX_PATH, L"%ls\\x", non_empty);
    DeleteFileW(sub);
    DeleteFileW(fpath);
    RemoveDirectoryW(non_empty);
    RemoveDirectoryW(link_dir);
    RemoveDirectoryW(real_dir);
    RemoveDirectoryW(base);
}

/* ------------------------------------------------------------------ 2. ntdll:unwind (x64) */
#ifdef _WIN64
typedef NTSTATUS (WINAPI *pRtlVirtualUnwind2_t)(ULONG, ULONG_PTR, ULONG_PTR, PRUNTIME_FUNCTION, PCONTEXT,
                                                BOOLEAN *, PVOID *, PULONG_PTR, PKNONVOLATILE_CONTEXT_POINTERS,
                                                PULONG_PTR, PULONG_PTR, PEXCEPTION_ROUTINE *, ULONG);

static void test_virtual_unwind_614(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pRtlVirtualUnwind2_t pUnwind2 = (pRtlVirtualUnwind2_t)(void *)GetProcAddress(nt, "RtlVirtualUnwind2");
    CHECK(pUnwind2 != NULL, "missing RtlVirtualUnwind2");
    if (!pUnwind2) return;

    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc code_mem failed");
    if (!mem) return;

    /* Function with 0 unwind codes + EHANDLER (Wine unwind.c function_4): pop rbp; ret at offset 1 */
    static const BYTE fn4[] = { 0x55, 0x5D, 0xC3 };
    static const BYTE ui4[] = {
        1 | (UNW_FLAG_EHANDLER << 3), 0x00, 0, 0,
        0x00, 0x02, 0x00, 0x00, /* handler RVA 0x200 */
        0x05, 0x06, 0x07, 0x08, /* handler data */
    };
    memcpy(mem + 0x100, fn4, sizeof(fn4));
    memcpy(mem + 0x300, ui4, sizeof(ui4));

    RUNTIME_FUNCTION rf = { 0x100, 0x100 + sizeof(fn4), 0x300 };
    ULONG64 fake_stack[16];
    for (int i = 0; i < 16; i++) fake_stack[i] = (ULONG64)(i * 8);

    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.Rsp = (ULONG64)(ULONG_PTR)fake_stack;
    ctx.Rip = (ULONG64)(ULONG_PTR)(mem + 0x101);

    /* NHANDLER must NOT overwrite caller's data pointer */
    PVOID data = (PVOID)(ULONG_PTR)0xdeadbeef;
    ULONG64 frame = 0;
    CONTEXT c = ctx;
    PEXCEPTION_ROUTINE h = (PEXCEPTION_ROUTINE)(ULONG_PTR)0xdeadbeef;
    NTSTATUS st = pUnwind2(UNW_FLAG_NHANDLER, (ULONG_PTR)mem, c.Rip, &rf, &c, NULL, &data, &frame, NULL, NULL, NULL, &h, 0);
    CHECK(st == 0 && h == NULL && data == (PVOID)(ULONG_PTR)0xdeadbeef,
          "NHANDLER st=%#lx h=%p data=%p", (unsigned long)st, (void *)h, data);

    /* EHANDLER with ncodes==0 at pop rbp; ret MUST return handler and handler data (not treat as epilog) */
    c = ctx;
    data = (PVOID)(ULONG_PTR)0xdeadbeef;
    h = NULL;
    st = pUnwind2(UNW_FLAG_EHANDLER, (ULONG_PTR)mem, c.Rip, &rf, &c, NULL, &data, &frame, NULL, NULL, NULL, &h, 0);
    CHECK(st == 0 && h == (PEXCEPTION_ROUTINE)(mem + 0x200) && data != NULL && data != (PVOID)(ULONG_PTR)0xdeadbeef,
          "EHANDLER fn4 st=%#lx h=%p data=%p", (unsigned long)st, (void *)h, data);
    if (data && data != (PVOID)(ULONG_PTR)0xdeadbeef)
        CHECK(*(DWORD *)data == 0x08070605u, "fn4 handler data=%#lx", (unsigned long)*(DWORD *)data);

    /* Function with ncodes==1 in epilog: no handler, data untouched */
    static const BYTE ui_ep[] = {
        1 | (UNW_FLAG_EHANDLER << 3), 0x01, 1, 0,
        0x01, 0x50, /* UWOP_PUSH_NONVOL rbp */
        0x00, 0x00, /* pad */
        0x00, 0x02, 0x00, 0x00,
        0x05, 0x06, 0x07, 0x08,
    };
    memcpy(mem + 0x400, ui_ep, sizeof(ui_ep));
    RUNTIME_FUNCTION rf_ep = { 0x100, 0x100 + sizeof(fn4), 0x400 };
    c = ctx;
    data = (PVOID)(ULONG_PTR)0xdeadbeef;
    h = (PEXCEPTION_ROUTINE)(ULONG_PTR)0xdeadbeef;
    st = pUnwind2(UNW_FLAG_EHANDLER, (ULONG_PTR)mem, c.Rip, &rf_ep, &c, NULL, &data, &frame, NULL, NULL, NULL, &h, 0);
    CHECK(st == 0 && h == NULL && data == (PVOID)(ULONG_PTR)0xdeadbeef,
          "epilog unwind2 st=%#lx h=%p data=%p", (unsigned long)st, (void *)h, data);

    c = ctx;
    data = (PVOID)(ULONG_PTR)0xdeadbeef;
    h = RtlVirtualUnwind(UNW_FLAG_EHANDLER, (ULONG64)(ULONG_PTR)mem, c.Rip, &rf_ep, &c, &data, &frame, NULL);
    CHECK(h == NULL && data == (PVOID)(ULONG_PTR)0xdeadbeef, "RtlVirtualUnwind epilog h=%p data=%p", (void *)h, data);

    /* Leaf function (fe == NULL): RtlVirtualUnwind sets *data = NULL */
    c = ctx;
    fake_stack[0] = 0x1234;
    data = (PVOID)(ULONG_PTR)0xdeadbeef;
    h = RtlVirtualUnwind(UNW_FLAG_EHANDLER, (ULONG64)(ULONG_PTR)mem, c.Rip, NULL, &c, &data, &frame, NULL);
    CHECK(h == NULL && data == NULL && c.Rip == 0x1234, "RtlVirtualUnwind leaf h=%p data=%p rip=%#llx", (void *)h, data, (unsigned long long)c.Rip);

    VirtualFree(mem, 0, MEM_RELEASE);
}
#endif

/* ------------------------------------------------------------------ 3. ntdll:virtual (placeholders) */
typedef NTSTATUS (WINAPI *pNtAllocateVirtualMemory_t)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtAllocateVirtualMemoryEx_t)(HANDLE, PVOID *, PSIZE_T, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *pNtFreeVirtualMemory_t)(HANDLE, PVOID *, PSIZE_T, ULONG);
typedef NTSTATUS (WINAPI *pNtQueryVirtualMemory_t)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);

#ifndef MEM_RESERVE_PLACEHOLDER
#define MEM_RESERVE_PLACEHOLDER   0x00040000
#define MEM_REPLACE_PLACEHOLDER   0x00004000
#define MEM_COALESCE_PLACEHOLDERS 0x00000001
#define MEM_PRESERVE_PLACEHOLDER  0x00000002
#endif

static void test_virtual_placeholders(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtAllocateVirtualMemory_t pAlloc = (pNtAllocateVirtualMemory_t)(void *)GetProcAddress(nt, "NtAllocateVirtualMemory");
    pNtAllocateVirtualMemoryEx_t pAllocEx = (pNtAllocateVirtualMemoryEx_t)(void *)GetProcAddress(nt, "NtAllocateVirtualMemoryEx");
    pNtFreeVirtualMemory_t pFree = (pNtFreeVirtualMemory_t)(void *)GetProcAddress(nt, "NtFreeVirtualMemory");
    pNtQueryVirtualMemory_t pQuery = (pNtQueryVirtualMemory_t)(void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    CHECK(pAlloc && pAllocEx && pFree && pQuery, "missing VM Nt APIs");
    if (!pAlloc || !pAllocEx || !pFree || !pQuery) return;

    HANDLE self = GetCurrentProcess();
    void *addr = NULL;
    SIZE_T sz = 0x10000;
    NTSTATUS st;
    MEMORY_BASIC_INFORMATION mbi;

    /* Invalid placeholder combinations */
    st = pAlloc(self, &addr, 0, &sz, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS);
    CHECK(st == (NTSTATUS)0xC000000D, "NtAllocVM placeholder got %#lx", (unsigned long)st);

    st = pAllocEx(self, &addr, &sz, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
    CHECK(st == (NTSTATUS)0xC000000D, "NtAllocVMEx RW placeholder got %#lx", (unsigned long)st);

    SetLastError(0);
    CHECK(VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS) == NULL &&
          GetLastError() == ERROR_INVALID_PARAMETER, "VirtualAlloc placeholder must fail");

    /* Reserve, replace, write, revert to placeholder, replace readonly (zeroed), revert */
    addr = NULL; sz = 0x10000;
    st = pAllocEx(self, &addr, &sz, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, NULL, 0);
    CHECK(st == 0 && addr != NULL && sz == 0x10000, "reserve placeholder st=%#lx addr=%p", (unsigned long)st, addr);
    if (st != 0 || !addr) return;

    st = pAllocEx(self, &addr, &sz, MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
    CHECK(st == 0, "replace placeholder RW st=%#lx", (unsigned long)st);
    if (st == 0) memset(addr, 0xCC, sz);

    st = pFree(self, &addr, &sz, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER);
    CHECK(st == 0, "revert to placeholder st=%#lx", (unsigned long)st);

    sz = 0x10000;
    st = pAllocEx(self, &addr, &sz, MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER, PAGE_READONLY, NULL, 0);
    CHECK(st == 0, "replace placeholder RO st=%#lx", (unsigned long)st);
    if (st == 0) CHECK(*(unsigned int *)addr == 0, "replaced placeholder not zeroed");

    SIZE_T rlen = 0;
    st = pQuery(self, addr, 0, &mbi, sizeof(mbi), &rlen);
    CHECK(st == 0 && mbi.AllocationProtect == PAGE_READONLY && mbi.State == MEM_COMMIT && mbi.RegionSize == 0x10000,
          "query replaced mbi prot=%#lx state=%#lx sz=%#llx", mbi.AllocationProtect, mbi.State, (unsigned long long)mbi.RegionSize);

    sz = 0x10000;
    st = pFree(self, &addr, &sz, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER);
    CHECK(st == 0, "revert2 st=%#lx", (unsigned long)st);

    /* Conflicting/invalid ops on placeholder */
    st = pAllocEx(self, &addr, &sz, MEM_COMMIT, PAGE_READWRITE, NULL, 0);
    CHECK(st == (NTSTATUS)0xC0000018, "direct commit on placeholder got %#lx", (unsigned long)st);
    SIZE_T bad_sz = 0x1000;
    st = pAllocEx(self, &addr, &bad_sz, MEM_RESERVE | MEM_REPLACE_PLACEHOLDER, PAGE_NOACCESS, NULL, 0);
    CHECK(st == (NTSTATUS)0xC0000018, "partial replace got %#lx", (unsigned long)st);
    st = pAllocEx(self, &addr, &sz, MEM_COMMIT | MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
    CHECK(st == (NTSTATUS)0xC000000D, "replace without reserve got %#lx", (unsigned long)st);

    /* Split into 3 placeholders, check error codes, coalesce back, then release */
    st = pFree(self, &addr, &sz, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER);
    CHECK(st == (NTSTATUS)0xC0000018, "split whole placeholder got %#lx", (unsigned long)st);

    SIZE_T zsz = 0;
    st = pFree(self, &addr, &zsz, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER);
    CHECK(st == (NTSTATUS)0xC00000F1, "split zero size got %#lx", (unsigned long)st);

    void *p1 = addr;
    void *p2 = (char *)addr + 0x4000;
    void *p3 = (char *)addr + 0x8000;
    SIZE_T qsz = 0x4000;
    st = pFree(self, &p1, &qsz, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER);
    CHECK(st == 0 && p1 == addr && qsz == 0x4000, "split p1 st=%#lx", (unsigned long)st);
    qsz = 0x4000;
    st = pFree(self, &p2, &qsz, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER);
    CHECK(st == 0 && p2 == (char *)addr + 0x4000 && qsz == 0x4000, "split p2 st=%#lx", (unsigned long)st);

    st = pQuery(self, p1, 0, &mbi, sizeof(mbi), &rlen);
    CHECK(st == 0 && mbi.RegionSize == 0x4000, "p1 size=%#llx", (unsigned long long)mbi.RegionSize);
    st = pQuery(self, p2, 0, &mbi, sizeof(mbi), &rlen);
    CHECK(st == 0 && mbi.RegionSize == 0x4000, "p2 size=%#llx", (unsigned long long)mbi.RegionSize);
    st = pQuery(self, p3, 0, &mbi, sizeof(mbi), &rlen);
    CHECK(st == 0 && mbi.RegionSize == 0x8000, "p3 size=%#llx", (unsigned long long)mbi.RegionSize);

    /* Coalesce error codes */
    st = pFree(self, &p1, &sz, MEM_COALESCE_PLACEHOLDERS);
    CHECK(st == (NTSTATUS)0xC00000F2, "coalesce without MEM_RELEASE got %#lx", (unsigned long)st);
    zsz = 0;
    st = pFree(self, &p1, &zsz, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS);
    CHECK(st == (NTSTATUS)0xC00000F1, "coalesce zero size got %#lx", (unsigned long)st);
    qsz = 0x4000;
    st = pFree(self, &p1, &qsz, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS);
    CHECK(st == (NTSTATUS)0xC0000018, "coalesce single got %#lx", (unsigned long)st);
    st = pFree(self, &p1, &sz, MEM_RELEASE);
    CHECK(st == (NTSTATUS)0xC000001A, "release spanning multiple placeholders got %#lx", (unsigned long)st);

    /* Coalesce all 3 back into 0x10000 */
    sz = 0x10000;
    st = pFree(self, &p1, &sz, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS);
    CHECK(st == 0 && sz == 0x10000 && p1 == addr, "coalesce 3 st=%#lx", (unsigned long)st);
    st = pQuery(self, p1, 0, &mbi, sizeof(mbi), &rlen);
    CHECK(st == 0 && mbi.RegionSize == 0x10000, "coalesced size=%#llx", (unsigned long long)mbi.RegionSize);

    /* M2: Reject invalid flag mixes with placeholder flags */
    {
        void *bad = NULL;
        SIZE_T bsz = 0x10000;
        CHECK(pAllocEx(self, &bad, &bsz, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER | MEM_PHYSICAL, PAGE_NOACCESS, NULL, 0) == (NTSTATUS)0xC000000D,
              "RESERVE_PLACEHOLDER|MEM_PHYSICAL must fail");
        CHECK(pAllocEx(self, &bad, &bsz, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER | MEM_WRITE_WATCH, PAGE_NOACCESS, NULL, 0) == (NTSTATUS)0xC000000D,
              "RESERVE_PLACEHOLDER|MEM_WRITE_WATCH must fail");
        CHECK(pAllocEx(self, &bad, &bsz, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER | MEM_LARGE_PAGES, PAGE_NOACCESS, NULL, 0) == (NTSTATUS)0xC000000D,
              "RESERVE_PLACEHOLDER|MEM_LARGE_PAGES must fail");
        /* L4: MEM_DECOMMIT on an uncommitted placeholder -> STATUS_MEMORY_NOT_ALLOCATED (Windows 11 26100: own-tests of this line, x64 and x86) */
        CHECK(pFree(self, &p1, &sz, MEM_DECOMMIT) == (NTSTATUS)0xC00000A0, "MEM_DECOMMIT on placeholder must fail");
        /* M2: MEM_REPLACE_PLACEHOLDER | MEM_PHYSICAL: PAGE_READONLY fails, PAGE_READWRITE works (Windows 11 26100: own-tests of this line, RUN20 DN 4) */
        CHECK(pAllocEx(self, &p1, &sz, MEM_RESERVE | MEM_REPLACE_PLACEHOLDER | MEM_PHYSICAL, PAGE_READONLY, NULL, 0) == (NTSTATUS)0xC000009A,
              "REPLACE_PLACEHOLDER|MEM_PHYSICAL|PAGE_READONLY must fail");
        CHECK(pAllocEx(self, &p1, &sz, MEM_RESERVE | MEM_REPLACE_PLACEHOLDER | MEM_PHYSICAL, PAGE_READWRITE, NULL, 0) == 0 && p1 == addr && sz == 0x10000,
              "REPLACE_PLACEHOLDER|MEM_PHYSICAL");
    }

    /* Win32 VirtualFree rejects plain MEM_RELEASE with size != 0 */
    SetLastError(0);
    CHECK(!VirtualFree(p1, 0x10000, MEM_RELEASE) && GetLastError() == ERROR_INVALID_PARAMETER,
          "VirtualFree MEM_RELEASE nonzero size must fail");

    /* NtFreeVirtualMemory with addr+0xfff, size=0 releases whole allocation */
    void *unaligned = (char *)p1 + 0xfff;
    zsz = 0;
    st = pFree(self, &unaligned, &zsz, MEM_RELEASE);
    CHECK(st == 0 && unaligned == p1 && zsz == 0x10000, "release +0xfff st=%#lx addr=%p sz=%#llx", (unsigned long)st, unaligned, (unsigned long long)zsz);

    /* H1: an ordinary reservation rejects MEM_PRESERVE_PLACEHOLDER; a partial MEM_RELEASE takes a part out of it, after
     * that its old base is no allocation any more (Windows 11 26100: own-tests of these lines, x64 and x86) */
    addr = NULL; sz = 0x30000;
    st = pAllocEx(self, &addr, &sz, MEM_RESERVE, PAGE_NOACCESS, NULL, 0);
    CHECK(st == 0 && addr != NULL, "plain reserve st=%#lx", (unsigned long)st);
    if (st == 0 && addr) {
        st = pFree(self, &addr, &sz, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER);
        CHECK(st == (NTSTATUS)0xC0000018, "preserve on plain reserve got %#lx", (unsigned long)st);
        void *mid = (char *)addr + 0x10000;
        SIZE_T msz = 0x10000;
        st = pFree(self, &mid, &msz, MEM_RELEASE);
        CHECK(st == 0, "partial middle MEM_RELEASE on non-placeholder got %#lx", (unsigned long)st);
        void *pref = addr;
        msz = 0x10000;
        st = pFree(self, &pref, &msz, MEM_RELEASE);
        CHECK(st == 0, "partial prefix MEM_RELEASE on non-placeholder got %#lx", (unsigned long)st);
        zsz = 0;
        st = pFree(self, &addr, &zsz, MEM_RELEASE);
        CHECK(st == (NTSTATUS)0xC00000A0 && zsz == 0, "free plain reserve st=%#lx sz=%#llx", (unsigned long)st, (unsigned long long)zsz);
    }
}

/* ------------------------------------------------------------------ 4. ntdll:wow64 (KiUserExceptionDispatcher x64) */
#ifdef _WIN64
static void test_kiuser_exception_dispatcher(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    const BYTE *code = (const BYTE *)(void *)GetProcAddress(nt, "KiUserExceptionDispatcher");
    CHECK(code != NULL, "missing KiUserExceptionDispatcher");
    if (!code) return;
    CHECK(code[0] == 0xFC && code[1] == 0x48 && code[2] == 0x8B && code[3] == 0x05,
          "KiUserExceptionDispatcher prologue %02x %02x %02x %02x", code[0], code[1], code[2], code[3]);
    int disp = 0;
    memcpy(&disp, code + 4, 4);
    void *const *hook = (void *const *)(code + 8 + disp);
    CHECK(*hook == NULL, "Wow64PrepareForException hook=%p", *hook);
    /* Wave 647: Windows 10/11 x64 sequence without sub/add rsp,0x20 (CONTEXT P1Home..P6Home is shadow space)
     * followed by E8 rel32 call to in-image RtlDispatchException thunk */
    /* mov rcx/rdx, rsp in the Windows ntdll encoding (48 8B CC / 48 8B D4; 6bb0e0ee) */
    static const BYTE want_mid[] = {
        0x48, 0x85, 0xC0, 0x74, 0x0F,
        0x48, 0x8B, 0xCC, 0x48, 0x81, 0xC1, 0xF0, 0x04, 0x00, 0x00,
        0x48, 0x8B, 0xD4, 0xFF, 0xD0,
    };
    CHECK(!memcmp(code + 8, want_mid, sizeof want_mid) && code[0x29] == 0xE8,
          "KUED call sequence mismatch (%02x %02x ... call=%02x)", code[8], code[9], code[0x29]);
    /* .pdata RUNTIME_FUNCTION must cover call rax return address (+0x1C) through end (+0x30) */
    DWORD64 ibase = 0;
    PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry((DWORD64)(ULONG_PTR)(code + 0x1C), &ibase, NULL);
    CHECK(rf != NULL && ibase != 0 &&
          (ULONG_PTR)(ibase + rf->BeginAddress) <= (ULONG_PTR)code &&
          (ULONG_PTR)(ibase + rf->EndAddress) >= (ULONG_PTR)(code + 0x30),
          "KUED .pdata missing or truncated rf=%p", (void *)rf);
}
#endif

/* ------------------------------------------------------------------ 5. kernel32:actctx (ProgID & section headers) */
struct sxs_strsection_hdr_ {
    DWORD magic;
    ULONG size;
    DWORD unk1[3];
    ULONG count;
    ULONG index_offset;
    DWORD unk2[2];
    ULONG global_offset;
    ULONG global_len;
};
struct sxs_strsection_entry_ {
    ULONG hash;
    ULONG name_offset;
    ULONG name_len;
    ULONG data_offset;
    ULONG data_len;
    ULONG rosterindex;
};
struct sxs_guidsection_hdr_ {
    DWORD magic;
    ULONG size;
    DWORD unk[3];
    ULONG count;
    ULONG index_offset;
    DWORD unk2;
    ULONG names_offset;
    ULONG names_len;
};
struct sxs_guid_index_ {
    GUID guid;
    ULONG data_offset;
    ULONG data_len;
    ULONG rosterindex;
};
struct sxs_progid_data_ {
    ULONG size;
    DWORD reserved;
    ULONG clsid_offset;
};
struct sxs_comclass_data_ {
    ULONG size, flags;
    DWORD model;
    GUID clsid, alias, clsid2, tlbid;
    ULONG name_len, name_offset, progid_len, progid_offset, clr_len, clr_offset;
    DWORD misc[5];
};

static void test_actctx_progid(void)
{
    static const char xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity version=\"1.2.3.4\" name=\"Titania.Test614\" type=\"win32\"/>"
        "<file name=\"testlib614.dll\">"
        "  <comClass clsid=\"{12345678-1234-5678-1234-111122223333}\" threadingModel=\"Neutral\" progid=\"Prog614.Main\">"
        "    <progid>Prog614.Alt</progid>"
        "  </comClass>"
        "</file>"
        "<clrClass clsid=\"{22345678-1234-5678-1234-111122223333}\" name=\"clr614\" progid=\"Clr614.Main\" threadingModel=\"Neutral\">"
        "  <progid>Clr614.Alt</progid>"
        "</clrClass>"
        "</assembly>";
    static const GUID clsid_com = { 0x12345678, 0x1234, 0x5678, { 0x12, 0x34, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33 } };
    static const GUID clsid_clr = { 0x22345678, 0x1234, 0x5678, { 0x12, 0x34, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33 } };

    char tmp[MAX_PATH], mpath[MAX_PATH + 64];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(mpath, sizeof(mpath), "%s\\tt614_actctx_%lu.manifest", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create manifest failed");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    WriteFile(hf, xml, (DWORD)(sizeof(xml) - 1), &wr, NULL);
    CloseHandle(hf);

    ACTCTXA ac;
    memset(&ac, 0, sizeof(ac));
    ac.cbSize = sizeof(ac);
    ac.lpSource = mpath;
    HANDLE hctx = CreateActCtxA(&ac);
    DeleteFileA(mpath);
    CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxA failed err=%lu", GetLastError());
    if (hctx == INVALID_HANDLE_VALUE) return;

    ULONG_PTR cookie = 0;
    CHECK(ActivateActCtx(hctx, &cookie), "ActivateActCtx failed err=%lu", GetLastError());

    /* Section 2: own <file> entry */
    ACTCTX_SECTION_KEYED_DATA kd;
    memset(&kd, 0xFE, sizeof(kd));
    kd.cbSize = sizeof(kd);
    CHECK(FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"testlib614.dll", &kd) &&
          kd.ulAssemblyRosterIndex == 1, "section 2 testlib614.dll failed err=%lu", GetLastError());

    /* Section 7: COM and CLR ProgID redirection + chained Section 4 lookup */
    const char *progids[4] = { "Prog614.Main", "Prog614.Alt", "Clr614.Main", "Clr614.Alt" };
    const GUID *expected[4] = { &clsid_com, &clsid_com, &clsid_clr, &clsid_clr };
    for (int i = 0; i < 4; i++) {
        memset(&kd, 0xFE, sizeof(kd));
        kd.cbSize = sizeof(kd);
        BOOL ok = FindActCtxSectionStringA(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_PROGID_REDIRECTION, progids[i], &kd);
        CHECK(ok, "section 7 %s failed err=%lu", progids[i], GetLastError());
        if (!ok) continue;
        CHECK(kd.ulDataFormatVersion == 1 && kd.lpData != NULL && kd.lpSectionBase != NULL, "section 7 %s bad data", progids[i]);
        const struct sxs_strsection_hdr_ *sh = (const struct sxs_strsection_hdr_ *)kd.lpSectionBase;
        CHECK(sh->magic == 0x64487353u && kd.lpSectionGlobalData == (BYTE *)sh + sh->global_offset &&
              kd.ulSectionGlobalDataLength == sh->global_len, "section 7 %s bad strsection_header", progids[i]);
        /* M3: index_offset must point at real sxs_strsection_entry[] and not alias global_offset */
        CHECK(sh->index_offset == sizeof(*sh) && sh->count >= 4 &&
              sh->global_offset >= sh->index_offset + sh->count * sizeof(struct sxs_strsection_entry_),
              "M3 strsection index/global layout off=%lu cnt=%lu gl=%lu", sh->index_offset, sh->count, sh->global_offset);
        if (sh->global_offset >= sh->index_offset + sh->count * sizeof(struct sxs_strsection_entry_)) {
            const struct sxs_strsection_entry_ *ent = (const struct sxs_strsection_entry_ *)((const BYTE *)sh + sh->index_offset);
            for (ULONG e = 0; e < sh->count; e++) {
                CHECK(ent[e].name_offset + ent[e].name_len <= kd.ulSectionTotalLength &&
                      ent[e].data_offset + ent[e].data_len <= kd.ulSectionTotalLength, "M3 strsection entry OOB");
            }
        }
        const struct sxs_progid_data_ *pd = (const struct sxs_progid_data_ *)kd.lpData;
        CHECK(pd->size == sizeof(*pd) && pd->reserved == 0 && pd->clsid_offset > 0, "section 7 %s bad progid data", progids[i]);
        const GUID *alias = (const GUID *)((const BYTE *)kd.lpSectionBase + pd->clsid_offset);

        ACTCTX_SECTION_KEYED_DATA kd2;
        memset(&kd2, 0, sizeof(kd2));
        kd2.cbSize = sizeof(kd2);
        BOOL ok2 = FindActCtxSectionGuid(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, alias, &kd2);
        CHECK(ok2 && kd2.lpData && kd2.lpSectionBase, "section 4 from %s failed err=%lu", progids[i], GetLastError());
        if (ok2 && kd2.lpData && kd2.lpSectionBase) {
            const struct sxs_guidsection_hdr_ *gh = (const struct sxs_guidsection_hdr_ *)kd2.lpSectionBase;
            CHECK(gh->magic == 0x64487347u && gh->size == sizeof(*gh) && gh->count >= 2, "bad guidsection_header");
            const struct sxs_guid_index_ *idx = (const struct sxs_guid_index_ *)((const BYTE *)kd2.lpSectionBase + gh->index_offset);
            for (ULONG j = 0; j < gh->count; j++) {
                CHECK(idx[j].data_len <= kd2.ulSectionTotalLength &&
                      idx[j].data_offset <= kd2.ulSectionTotalLength - idx[j].data_len, "guid_index OOB");
            }
            const struct sxs_comclass_data_ *cc = (const struct sxs_comclass_data_ *)kd2.lpData;
            CHECK(IsEqualGUID(&cc->clsid, expected[i]), "section 4 wrong clsid for %s", progids[i]);
            if (i < 2) {
                const WCHAR *dll = (const WCHAR *)((const BYTE *)kd2.lpSectionBase + cc->name_offset);
                CHECK(lstrcmpW(dll, L"testlib614.dll") == 0, "section 4 name_offset wrong");
            }
        }
    }

    /* Missing ProgID -> ERROR_SXS_KEY_NOT_FOUND (14007) */
    memset(&kd, 0, sizeof(kd));
    kd.cbSize = sizeof(kd);
    SetLastError(0);
    CHECK(!FindActCtxSectionStringA(0, NULL, ACTIVATION_CONTEXT_SECTION_COM_PROGID_REDIRECTION, "NoSuch.ProgId614", &kd) &&
          GetLastError() == 14007, "missing progid err=%lu", GetLastError());

    DeactivateActCtx(0, cookie);
    ReleaseActCtx(hctx);

    /* H4 & M3: namespace-prefixed <asmv1:file> (roster=1) and dependent assembly <file> (roster=2) */
    {
        char ddir[MAX_PATH + 64], dep_m[MAX_PATH + 96], main_m[MAX_PATH + 96];
        snprintf(ddir, sizeof(ddir), "%s\\tt614_dep_%lu", tmp, (unsigned long)GetCurrentProcessId());
        CreateDirectoryA(ddir, NULL);
        snprintf(dep_m, sizeof(dep_m), "%s\\DepAsm614.manifest", ddir);
        snprintf(main_m, sizeof(main_m), "%s\\Main614.manifest", ddir);
        static const char dep_xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
            "<assemblyIdentity type=\"win32\" name=\"DepAsm614\" version=\"1.0.0.0\"/>"
            "<file name=\"depdll614.dll\"/>"
            "</assembly>";
        static const char main_xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
            "<asmv1:assembly xmlns:asmv1=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
            "<asmv1:assemblyIdentity type=\"win32\" name=\"Main614\" version=\"1.0.0.0\"/>"
            "<asmv1:file name=\"nslib614.dll\"/>"
            "<asmv1:dependency><asmv1:dependentAssembly>"
            "<asmv1:assemblyIdentity type=\"win32\" name=\"DepAsm614\" version=\"1.0.0.0\"/>"
            "</asmv1:dependentAssembly></asmv1:dependency>"
            "</asmv1:assembly>";
        HANDLE hd = CreateFileA(dep_m, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hd != INVALID_HANDLE_VALUE) { WriteFile(hd, dep_xml, (DWORD)(sizeof(dep_xml) - 1), &wr, NULL); CloseHandle(hd); }
        HANDLE hm = CreateFileA(main_m, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hm != INVALID_HANDLE_VALUE) { WriteFile(hm, main_xml, (DWORD)(sizeof(main_xml) - 1), &wr, NULL); CloseHandle(hm); }
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = main_m;
        HANDLE h2 = CreateActCtxA(&ac);
        CHECK(h2 != INVALID_HANDLE_VALUE, "H4/M3 CreateActCtxA failed err=%lu", GetLastError());
        if (h2 != INVALID_HANDLE_VALUE) {
            ULONG_PTR c2 = 0;
            if (ActivateActCtx(h2, &c2)) {
                memset(&kd, 0, sizeof(kd)); kd.cbSize = sizeof(kd);
                CHECK(FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"nslib614.dll", &kd) &&
                      kd.ulAssemblyRosterIndex == 1, "M3 asmv1:file roster=%lu err=%lu", kd.ulAssemblyRosterIndex, GetLastError());
                memset(&kd, 0, sizeof(kd)); kd.cbSize = sizeof(kd);
                CHECK(FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"depdll614.dll", &kd) &&
                      kd.ulAssemblyRosterIndex == 2, "H4 dependent DLL roster=%lu (expected 2) err=%lu", kd.ulAssemblyRosterIndex, GetLastError());
                DeactivateActCtx(0, c2);
            }
            ReleaseActCtx(h2);
        }
        DeleteFileA(main_m);
        DeleteFileA(dep_m);
        RemoveDirectoryA(ddir);
    }
}

/* ------------------------------------------------------------------ 6. kernel32:debugger (CreateRemoteThread) */
static void test_remote_thread(const char *exe_path)
{
    char ev_name[64];
    snprintf(ev_name, sizeof(ev_name), "Local\\tt614_rthread_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
    CHECK(ev != NULL, "CreateEvent failed");
    if (!ev) return;

    char cmd[MAX_PATH + 96];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child %s", exe_path, ev_name);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA child failed err=%lu", GetLastError());
    if (!ok) { CloseHandle(ev); return; }

    /* Allocate executable stub in child: mov eax, 0x42; ret (valid on both x86 and x64!) */
    static const BYTE stub[] = { 0xB8, 0x42, 0x00, 0x00, 0x00, 0xC3 };
    void *rmem = VirtualAllocEx(pi.hProcess, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(rmem != NULL, "VirtualAllocEx failed err=%lu", GetLastError());
    if (rmem) {
        SIZE_T wr = 0;
        CHECK(WriteProcessMemory(pi.hProcess, rmem, stub, sizeof(stub), &wr) && wr == sizeof(stub),
              "WriteProcessMemory failed err=%lu", GetLastError());

        /* Restricted handle without PROCESS_CREATE_THREAD -> ERROR_ACCESS_DENIED */
        HANDLE hlim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
        if (hlim) {
            SetLastError(0);
            HANDLE hb = CreateRemoteThread(hlim, NULL, 0, (LPTHREAD_START_ROUTINE)rmem, NULL, 0, NULL);
            CHECK(hb == NULL && GetLastError() == ERROR_ACCESS_DENIED,
                  "limited handle CreateRemoteThread h=%p err=%lu", hb, GetLastError());
            if (hb) CloseHandle(hb);
            CloseHandle(hlim);
        }

        /* Full process handle -> CreateRemoteThread runs stub in child and exits with 0x42 */
        DWORD rtid = 0;
        HANDLE ht = CreateRemoteThread(pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)rmem, NULL, 0, &rtid);
        CHECK(ht != NULL && rtid != 0, "CreateRemoteThread failed err=%lu", GetLastError());
        if (ht) {
            DWORD w = WaitForSingleObject(ht, 5000);
            DWORD ec = 0;
            CHECK(w == WAIT_OBJECT_0, "remote thread wait=%lu", (unsigned long)w);
            CHECK(GetExitCodeThread(ht, &ec) && ec == 0x42, "remote thread exit code=%#lx", (unsigned long)ec);
            CloseHandle(ht);
        }
        /* H2: fast-exiting remote threads must never race tt_rthread_open_access nor clobber LastError in NtCreateThreadEx */
        {
            typedef NTSTATUS (WINAPI *pNtCreateThreadEx_t)(HANDLE *, ACCESS_MASK, void *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
            pNtCreateThreadEx_t pNcte = (pNtCreateThreadEx_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateThreadEx");
            CHECK(pNcte != NULL, "missing NtCreateThreadEx");
            for (int iter = 0; pNcte && iter < 8; iter++) {
                HANDLE rth = NULL;
                SetLastError(0xdeadbeef);
                NTSTATUS nst = pNcte(&rth, THREAD_ALL_ACCESS, NULL, pi.hProcess, rmem, NULL, 0, 0, 0, 0, NULL);
                DWORD le = GetLastError();
                CHECK(nst == 0 && rth != NULL, "H2 NtCreateThreadEx[%d] st=%#lx h=%p", iter, (unsigned long)nst, rth);
                CHECK(le == 0xdeadbeef, "H2 NtCreateThreadEx[%d] clobbered LastError to %#lx", iter, (unsigned long)le);
                if (rth) {
                    DWORD ec = 0;
                    CHECK(WaitForSingleObject(rth, 5000) == WAIT_OBJECT_0, "H2 wait[%d] failed", iter);
                    CHECK(GetExitCodeThread(rth, &ec) && ec == 0x42, "H2 exit[%d]=%#lx", iter, (unsigned long)ec);
                    CloseHandle(rth);
                }
            }
        }
        VirtualFreeEx(pi.hProcess, rmem, 0, MEM_RELEASE);
    }

    SetEvent(ev);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ev);
}

/* ------------------------------------------------------------------ 7. advapi32:perf (PerfSetCounterSetInfo) */
#ifndef PERF_COUNTERSET_SINGLE_INSTANCE
#define PERF_COUNTERSET_SINGLE_INSTANCE 0
#endif
#ifndef PERF_ATTRIB_BY_REFERENCE
#define PERF_ATTRIB_BY_REFERENCE 0x1ULL
#endif
struct perf_tmpl_614 {
    PERF_COUNTERSET_INFO counterset;
    PERF_COUNTER_INFO counter[2];
};

static void test_perflib_614(void)
{
    static const GUID prov_guid = { 0x61400001, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    static const GUID set_guid  = { 0x61400002, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    HANDLE prov = NULL;
    ULONG ret = PerfStartProvider((LPGUID)&prov_guid, NULL, &prov);
    CHECK(ret == ERROR_SUCCESS && prov != NULL, "PerfStartProvider ret=%lu", (unsigned long)ret);
    if (ret != ERROR_SUCCESS || !prov) return;

    struct perf_tmpl_614 tmpl;
    memset(&tmpl, 0, sizeof(tmpl));
    tmpl.counterset.CounterSetGuid = set_guid;
    tmpl.counterset.ProviderGuid = prov_guid;
    tmpl.counterset.NumCounters = 0;
    tmpl.counterset.InstanceType = PERF_COUNTERSET_SINGLE_INSTANCE;
    ret = PerfSetCounterSetInfo(prov, &tmpl.counterset, sizeof(tmpl.counterset));
    CHECK(ret == ERROR_INVALID_PARAMETER, "NumCounters=0 ret=%lu", (unsigned long)ret);

    tmpl.counterset.NumCounters = 2;
    tmpl.counter[0].CounterId = 1;
    tmpl.counter[0].Type = PERF_COUNTER_COUNTER;
    tmpl.counter[0].Attrib = PERF_ATTRIB_BY_REFERENCE;
    tmpl.counter[0].Size = sizeof(PERF_COUNTER_INFO);
    tmpl.counter[0].DetailLevel = PERF_DETAIL_NOVICE;
    tmpl.counter[0].Offset = 0xdeadbeef;
    tmpl.counter[1] = tmpl.counter[0];
    tmpl.counter[1].CounterId = 2;

    ret = PerfSetCounterSetInfo(prov, &tmpl.counterset, sizeof(tmpl));
    CHECK(ret == ERROR_SUCCESS, "PerfSetCounterSetInfo deadbeef offset ret=%lu", (unsigned long)ret);
    ret = PerfSetCounterSetInfo(prov, &tmpl.counterset, sizeof(tmpl));
    CHECK(ret == ERROR_ALREADY_EXISTS, "duplicate CounterSet ret=%lu", (unsigned long)ret);

    SetLastError(0xdeadbeef);
    PERF_COUNTERSET_INSTANCE *inst = PerfCreateInstance(prov, &set_guid, L"11", 1);
    CHECK(inst != NULL && GetLastError() == 0xdeadbeef, "PerfCreateInstance inst=%p err=%lu", (void *)inst, GetLastError());
    if (inst) {
        CHECK(inst->InstanceId == 1 && inst->InstanceNameSize == 6 &&
              inst->InstanceNameOffset == sizeof(*inst) + sizeof(UINT64) * 2,
              "instance fields id=%lu nsz=%lu noff=%lu", inst->InstanceId, inst->InstanceNameSize, inst->InstanceNameOffset);
        UINT64 c1 = 10, c2 = 20;
        CHECK(PerfSetCounterRefValue(prov, inst, 1, &c1) == ERROR_SUCCESS, "SetRef 1 failed");
        CHECK(PerfSetCounterRefValue(prov, inst, 2, &c2) == ERROR_SUCCESS, "SetRef 2 failed");
        CHECK(PerfSetCounterRefValue(prov, inst, 0, &c1) == ERROR_NOT_FOUND, "SetRef 0 must be NOT_FOUND");
        CHECK(PerfSetULongCounterValue(prov, inst, 1, 5) == ERROR_INVALID_PARAMETER, "SetULong on BY_REF must be INVALID_PARAM");
        CHECK(PerfDeleteInstance(prov, inst) == ERROR_SUCCESS, "PerfDeleteInstance failed");
    }
    CHECK(PerfStopProvider(prov) == ERROR_SUCCESS, "PerfStopProvider failed");
}

/* ------------------------------------------------------------------ 8. dbghelp:minidump */
typedef HRESULT (WINAPI *pSetThreadDescription_t)(HANDLE, PCWSTR);
typedef BOOL (WINAPI *pMiniDumpWriteDump_t)(HANDLE, DWORD, HANDLE, MINIDUMP_TYPE, PMINIDUMP_EXCEPTION_INFORMATION,
                                            PMINIDUMP_USER_STREAM_INFORMATION, PMINIDUMP_CALLBACK_INFORMATION);
typedef BOOL (WINAPI *pMiniDumpReadDumpStream_t)(PVOID, ULONG, PMINIDUMP_DIRECTORY *, PVOID *, ULONG *);

#pragma pack(push, 4)
struct md_thread_name_ { ULONG32 ThreadId; ULONG64 RvaOfThreadName; };
struct md_thread_name_list_ { ULONG32 NumberOfThreadNames; struct md_thread_name_ ThreadNames[1]; };
#pragma pack(pop)

static void test_minidump_614(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE dbg = LoadLibraryA("dbghelp.dll");
    CHECK(dbg != NULL, "LoadLibrary dbghelp failed");
    if (!dbg) return;
    pSetThreadDescription_t pSetDesc = (pSetThreadDescription_t)(void *)GetProcAddress(k32, "SetThreadDescription");
    pMiniDumpWriteDump_t pWrite = (pMiniDumpWriteDump_t)(void *)GetProcAddress(dbg, "MiniDumpWriteDump");
    pMiniDumpReadDumpStream_t pRead = (pMiniDumpReadDumpStream_t)(void *)GetProcAddress(dbg, "MiniDumpReadDumpStream");
    CHECK(pWrite && pRead, "missing MiniDump APIs");
    if (!pWrite || !pRead) { FreeLibrary(dbg); return; }

    static const WCHAR tname[] = L"Titania614Thread";
    if (pSetDesc) pSetDesc(GetCurrentThread(), tname);

    char tmp[MAX_PATH], dpath[MAX_PATH + 64];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(dpath, sizeof(dpath), "%s\\tt614_dump_%lu.dmp", tmp, (unsigned long)GetCurrentProcessId());

    const MINIDUMP_TYPE types[3] = { MiniDumpNormal, MiniDumpWithThreadInfo, MiniDumpWithTokenInformation };
    for (int i = 0; i < 3; i++) {
        HANDLE hf = CreateFileA(dpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create dump file failed");
        if (hf == INVALID_HANDLE_VALUE) continue;
        CHECK(pWrite(GetCurrentProcess(), GetCurrentProcessId(), hf, types[i], NULL, NULL, NULL),
              "MiniDumpWriteDump[%d] failed err=%lu", i, GetLastError());
        HANDLE hmap = CreateFileMappingA(hf, NULL, PAGE_READONLY, 0, 0, NULL);
        BYTE *base = hmap ? (BYTE *)MapViewOfFile(hmap, FILE_MAP_READ, 0, 0, 0) : NULL;
        CHECK(base != NULL, "MapViewOfFile dump failed");
        if (base) {
            MINIDUMP_HEADER *hdr = (MINIDUMP_HEADER *)base;
            CHECK(hdr->Signature == 0x504D444Du && hdr->Flags == (ULONG64)types[i],
                  "dump[%d] sig=%#lx flags=%#llx", i, (unsigned long)hdr->Signature, (unsigned long long)hdr->Flags);

            void *s = NULL; ULONG ssz = 0;
            /* ThreadNamesStream (24) */
            CHECK(pRead(base, 24, NULL, &s, &ssz) && s != NULL, "dump[%d] missing ThreadNamesStream", i);
            if (s && pSetDesc) {
                const struct md_thread_name_list_ *tnl = (const struct md_thread_name_list_ *)s;
                CHECK(ssz == 4 + tnl->NumberOfThreadNames * sizeof(struct md_thread_name_), "bad ThreadNamesStream size");
                int found = 0;
                for (ULONG32 k = 0; k < tnl->NumberOfThreadNames; k++) {
                    if (tnl->ThreadNames[k].ThreadId == GetCurrentThreadId()) {
                        const MINIDUMP_STRING *ms = (const MINIDUMP_STRING *)(base + (ULONG_PTR)tnl->ThreadNames[k].RvaOfThreadName);
                        if (ms->Length == wcslen(tname) * sizeof(WCHAR) && !memcmp(ms->Buffer, tname, ms->Length))
                            found = 1;
                    }
                }
                CHECK(found, "dump[%d] current thread name not in ThreadNamesStream", i);
            }

            /* SystemMemoryInfoStream (21) & ProcessVmCountersStream (22) + M4 field offset check */
            CHECK(pRead(base, 21, NULL, &s, &ssz) && s != NULL && ssz == 488, "dump[%d] missing SystemMemoryInfoStream", i);
            if (s && ssz == 488) {
                const BYTE *smi = (const BYTE *)s;
                USHORT rev = 0; ULONG32 psz = 0, npg = 0;
                memcpy(&rev, smi + 0, 2);
                memcpy(&psz, smi + 8, 4);
                memcpy(&npg, smi + 12, 4);
                CHECK(rev == 1 && psz == 4096 && npg > 0,
                      "M4 SystemMemoryInfoStream rev=%u page=%lu phys=%lu", (unsigned)rev, (unsigned long)psz, (unsigned long)npg);
            }
            CHECK(pRead(base, 22, NULL, &s, &ssz) && s != NULL && ssz > 0, "dump[%d] missing ProcessVmCountersStream", i);

            /* ThreadInfoListStream (17) & TokenStream (19) conditional on dump type */
            BOOL has17 = pRead(base, 17, NULL, &s, &ssz);
            CHECK(has17 == ((types[i] & MiniDumpWithThreadInfo) != 0), "dump[%d] stream 17 mismatch", i);
            BOOL has19 = pRead(base, 19, NULL, &s, &ssz);
            CHECK(has19 == ((types[i] & MiniDumpWithTokenInformation) != 0), "dump[%d] stream 19 mismatch", i);

            /* ThreadListStream context flags must include CONTEXT_ALL */
            if (pRead(base, ThreadListStream, NULL, &s, &ssz) && s) {
                const MINIDUMP_THREAD_LIST *tl = (const MINIDUMP_THREAD_LIST *)s;
                CHECK(tl->NumberOfThreads >= 1, "no threads in ThreadListStream");
                for (ULONG32 k = 0; k < tl->NumberOfThreads; k++) {
                    const CONTEXT *tc = (const CONTEXT *)(base + tl->Threads[k].ThreadContext.Rva);
                    CHECK((tc->ContextFlags & CONTEXT_ALL) == CONTEXT_ALL,
                          "dump[%d] thread[%lu] ContextFlags=%#lx missing CONTEXT_ALL", i, (unsigned long)k, (unsigned long)tc->ContextFlags);
                }
            }
            UnmapViewOfFile(base);
        }
        if (hmap) CloseHandle(hmap);
        CloseHandle(hf);
        DeleteFileA(dpath);
    }
    FreeLibrary(dbg);
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--child") == 0) {
        HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, argv[2]);
        if (ev) {
            WaitForSingleObject(ev, 10000);
            CloseHandle(ev);
        } else {
            Sleep(2000);
        }
        return 0;
    }

    test_reparse_dir_dangling();
#ifdef _WIN64
    test_virtual_unwind_614();
#endif
    test_virtual_placeholders();
#ifdef _WIN64
    test_kiuser_exception_dispatcher();
#endif
    test_actctx_progid();
    test_remote_thread(argv[0]);
    test_perflib_614();
    test_minidump_614();

    if (failures) {
        fprintf(stderr, "CORE_NTDLL_614 FAIL (%d failures)\n", failures);
        return 1;
    }
    printf("CORE_NTDLL_614 OK\n");
    return 0;
}
