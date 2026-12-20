/*
 * Wave 1339 regression test: Live-game regressions from Waves 1316-1334
 *  1. ARC Raiders (src/file.cpp): overlapped buffered regular-file NtReadFile/NtWriteFile with
 *     no Event, no APC, and no IOCP completion key completes synchronously (STATUS_SUCCESS),
 *     while EOF still preserves Win11 STATUS_PENDING/STATUS_END_OF_FILE parity.
 *  2. Aion 2 (src/loader.cpp, src/loader_api.cpp, src/process.cpp): loading/unloading a DLL
 *     with static .tls under TITANIA_DEBUG=1 concurrently with LFH heap churn (munmap) never
 *     self-deadlocks on tt_threads_lock.
 *  3. BDO (src/pipe.cpp, src/iocp.cpp): cross-process overlapped pipe > Q writes respect armed
 *     peer readers (Dekker guard), preserve strict FIFO across >Q and <=Q writes, and are
 *     visible to PeekNamedPipe / FlushFileBuffers.
 *  4. Battle.net (src/pipe.cpp, src/iocp.cpp): exporting one end of an in-process named pipe
 *     pair to a child process (tt_pipe_shared) migrates already-armed overlapped ReadFile /
 *     WriteFile ops onto AF_UNIX / tt_async_io (including IOCP + FILE_SKIP_COMPLETION_PORT_ON_SUCCESS).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fail++; \
    } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS       ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_PENDING
#define STATUS_PENDING       ((NTSTATUS)0x00000103L)
#endif
#ifndef STATUS_END_OF_FILE
#define STATUS_END_OF_FILE   ((NTSTATUS)0xC0000011L)
#endif

typedef NTSTATUS (NTAPI *pNtReadFile_t)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (NTAPI *pNtWriteFile_t)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);

/* ================================================================== Fix 1: ARC Raiders */

static void test_fix1_arc_raiders_nt_file(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtReadFile_t pNtReadFile = (pNtReadFile_t)(void *)GetProcAddress(ntdll, "NtReadFile");
    pNtWriteFile_t pNtWriteFile = (pNtWriteFile_t)(void *)GetProcAddress(ntdll, "NtWriteFile");
    CHECK(pNtReadFile && pNtWriteFile, "resolve NtReadFile/NtWriteFile");
    if (!pNtReadFile || !pNtWriteFile) return;

    char tdir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathA(sizeof tdir, tdir);
    snprintf(fpath, sizeof fpath, "%stt_w1339_arc_%lu.bin", tdir, (unsigned long)GetCurrentProcessId());

    HANDLE h = CreateFileA(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileA overlapped failed err=%lu", (unsigned long)GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;

    static unsigned char wbuf[8192];
    static unsigned char rbuf[8192];
    for (int i = 0; i < (int)sizeof wbuf; i++) wbuf[i] = (unsigned char)((i * 37 + 13) & 0xFF);

    /* NtWriteFile with no event, no APC, no IOCP: must complete synchronously */
    IO_STATUS_BLOCK iosb;
    memset(&iosb, 0xCC, sizeof iosb);
    LARGE_INTEGER off;
    off.QuadPart = 0;
    NTSTATUS st = pNtWriteFile(h, NULL, NULL, NULL, &iosb, wbuf, 4096, &off, NULL);
    CHECK(st == STATUS_SUCCESS, "NtWriteFile(no-ev/no-apc/no-iocp) st=0x%08lx want 0", (unsigned long)st);
    CHECK(iosb.Status == STATUS_SUCCESS && iosb.Information == 4096,
          "NtWriteFile iosb st=0x%08lx info=%lu", (unsigned long)iosb.Status, (unsigned long)iosb.Information);

    off.QuadPart = 4096;
    memset(&iosb, 0xCC, sizeof iosb);
    st = pNtWriteFile(h, NULL, NULL, NULL, &iosb, wbuf + 4096, 4096, &off, NULL);
    CHECK(st == STATUS_SUCCESS && iosb.Status == STATUS_SUCCESS && iosb.Information == 4096,
          "NtWriteFile #2 st=0x%08lx iosb=(0x%08lx,%lu)",
          (unsigned long)st, (unsigned long)iosb.Status, (unsigned long)iosb.Information);

    /* NtReadFile with no event, no APC, no IOCP: must return STATUS_SUCCESS with data filled immediately,
     * and file handle already signaled (o->nt_busy cleared before ov.Internal store). */
    memset(rbuf, 0xAA, sizeof rbuf);
    memset(&iosb, 0xCC, sizeof iosb);
    off.QuadPart = 0;
    st = pNtReadFile(h, NULL, NULL, NULL, &iosb, rbuf, 4096, &off, NULL);
    CHECK(st == STATUS_SUCCESS, "NtReadFile(no-ev/no-apc/no-iocp) st=0x%08lx want 0", (unsigned long)st);
    CHECK(iosb.Status == STATUS_SUCCESS && iosb.Information == 4096,
          "NtReadFile iosb st=0x%08lx info=%lu", (unsigned long)iosb.Status, (unsigned long)iosb.Information);
    CHECK(WaitForSingleObject(h, 0) == WAIT_OBJECT_0, "NtReadFile sync handle not immediately signaled");
    CHECK(memcmp(rbuf, wbuf, 4096) == 0, "NtReadFile buffer mismatch (returned before fill?)");

    /* EOF read with no event/APC/IOCP: must preserve STATUS_END_OF_FILE (may return STATUS_PENDING or STATUS_END_OF_FILE) */
    memset(&iosb, 0xCC, sizeof iosb);
    off.QuadPart = 8192;
    st = pNtReadFile(h, NULL, NULL, NULL, &iosb, rbuf, 4096, &off, NULL);
    if (st == STATUS_PENDING) {
        WaitForSingleObject(h, 3000);
        CHECK(iosb.Status == STATUS_END_OF_FILE && iosb.Information == 0,
              "NtReadFile EOF pending iosb=(0x%08lx,%lu)", (unsigned long)iosb.Status, (unsigned long)iosb.Information);
    } else {
        CHECK(st == STATUS_END_OF_FILE, "NtReadFile EOF st=0x%08lx want EOF/PENDING", (unsigned long)st);
    }

    /* Handle bound to IOCP: NULL ApcContext still completes synchronously; non-NULL ApcContext posts IOCP packet */
    HANDLE iocp = CreateIoCompletionPort(h, NULL, (ULONG_PTR)0x1339, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort failed err=%lu", (unsigned long)GetLastError());
    if (iocp) {
        memset(rbuf, 0x55, sizeof rbuf);
        memset(&iosb, 0xCC, sizeof iosb);
        off.QuadPart = 4096;
        st = pNtReadFile(h, NULL, NULL, NULL, &iosb, rbuf, 4096, &off, NULL);
        CHECK(st == STATUS_SUCCESS && iosb.Status == STATUS_SUCCESS && iosb.Information == 4096 &&
              memcmp(rbuf, wbuf + 4096, 4096) == 0,
              "NtReadFile(iocp + NULL ctx) st=0x%08lx info=%lu", (unsigned long)st, (unsigned long)iosb.Information);

        /* Non-NULL ApcContext posts completion packet */
        memset(rbuf, 0x77, sizeof rbuf);
        memset(&iosb, 0xCC, sizeof iosb);
        off.QuadPart = 0;
        st = pNtReadFile(h, NULL, NULL, (PVOID)(uintptr_t)0xBEEF, &iosb, rbuf, 2048, &off, NULL);
        CHECK(st == STATUS_SUCCESS || st == STATUS_PENDING, "NtReadFile(iocp + ctx) st=0x%08lx", (unsigned long)st);
        DWORD got = 0;
        ULONG_PTR ckey = 0;
        LPOVERLAPPED ov_out = NULL;
        BOOL gq = GetQueuedCompletionStatus(iocp, &got, &ckey, &ov_out, 3000);
        CHECK(gq && ckey == (ULONG_PTR)0x1339 && ov_out == (LPOVERLAPPED)(uintptr_t)0xBEEF && got == 2048,
              "GQCS gq=%d key=%#lx ov=%p got=%lu", (int)gq, (unsigned long)ckey, ov_out, (unsigned long)got);
        CHECK(memcmp(rbuf, wbuf, 2048) == 0, "NtReadFile(iocp + ctx) data mismatch");
        CloseHandle(iocp);
    }

    CloseHandle(h);
    DeleteFileA(fpath);
}

/* ================================================================== Fix 2: Aion 2 */

/* Build a minimal valid native PE DLL (PE32 on i386, PE32+ on x86_64) with a static .tls section. */
static BOOL write_minimal_tls_dll(const char *path)
{
    unsigned char img[0x1000];
    memset(img, 0, sizeof img);

    /* DOS header */
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    /* NT headers (architecture-native) */
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    const uintptr_t img_base = (uintptr_t)0x180000000ULL;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    const uintptr_t img_base = (uintptr_t)0x10000000UL;
#endif
    nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL
#ifdef _WIN64
                                     | IMAGE_FILE_LARGE_ADDRESS_AWARE
#else
                                     | IMAGE_FILE_32BIT_MACHINE
#endif
                                     ;

    nt->OptionalHeader.AddressOfEntryPoint = 0x1000;
    nt->OptionalHeader.ImageBase = img_base;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorOperatingSystemVersion = 6;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = 0x3000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_GUI;
    nt->OptionalHeader.DllCharacteristics = IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    /* TLS directory at RVA 0x2000 */
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress = 0x2000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size = sizeof(IMAGE_TLS_DIRECTORY);

    /* Section 0: .text at RVA 0x1000, raw 0x200 */
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec[0].Name, ".text", 5);
    sec[0].Misc.VirtualSize = 0x200;
    sec[0].VirtualAddress = 0x1000;
    sec[0].SizeOfRawData = 0x200;
    sec[0].PointerToRawData = 0x200;
    sec[0].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

    /* Section 1: .tls at RVA 0x2000, raw 0x400 (writable so reloc/AddressOfIndex work) */
    memcpy(sec[1].Name, ".tls", 4);
    sec[1].Misc.VirtualSize = 0x200;
    sec[1].VirtualAddress = 0x2000;
    sec[1].SizeOfRawData = 0x200;
    sec[1].PointerToRawData = 0x400;
    sec[1].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

    /* DllMain stub: return TRUE */
    unsigned char *code = img + 0x200;
#ifdef _WIN64
    /* mov eax, 1; ret */
    code[0] = 0xB8; code[1] = 0x01; code[2] = 0x00; code[3] = 0x00; code[4] = 0x00; code[5] = 0xC3;
#else
    /* mov eax, 1; ret 12 (stdcall DllMain takes 3 DWORD args) */
    code[0] = 0xB8; code[1] = 0x01; code[2] = 0x00; code[3] = 0x00; code[4] = 0x00;
    code[5] = 0xC2; code[6] = 0x0C; code[7] = 0x00;
#endif

    /* TLS directory at file offset 0x400 (RVA 0x2000); raw data at RVA 0x2080..0x2100; index at RVA 0x2060.
     * Note: use a base relocation block so dynamic relocation fixes up the 3 VA fields in IMAGE_TLS_DIRECTORY! */
    IMAGE_TLS_DIRECTORY *tls = (IMAGE_TLS_DIRECTORY *)(img + 0x400);
    tls->StartAddressOfRawData = img_base + 0x2080;
    tls->EndAddressOfRawData = img_base + 0x2100;
    tls->AddressOfIndex = img_base + 0x2060;
    tls->AddressOfCallBacks = 0;
    tls->SizeOfZeroFill = 64;
    memset(img + 0x480, 0x5A, 0x80);

    /* Base relocation table at RVA 0x2140 (file offset 0x540) for the 3 pointer fields in IMAGE_TLS_DIRECTORY */
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress = 0x2140;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = 16;
    IMAGE_BASE_RELOCATION *rel = (IMAGE_BASE_RELOCATION *)(img + 0x540);
    rel->VirtualAddress = 0x2000;
    rel->SizeOfBlock = 16;
    WORD *entries = (WORD *)(rel + 1);
#ifdef _WIN64
    const WORD rtype = IMAGE_REL_BASED_DIR64 << 12;
#else
    const WORD rtype = IMAGE_REL_BASED_HIGHLOW << 12;
#endif
    entries[0] = rtype | (WORD)offsetof(IMAGE_TLS_DIRECTORY, StartAddressOfRawData);
    entries[1] = rtype | (WORD)offsetof(IMAGE_TLS_DIRECTORY, EndAddressOfRawData);
    entries[2] = rtype | (WORD)offsetof(IMAGE_TLS_DIRECTORY, AddressOfIndex);
    entries[3] = 0;   /* padding */

    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, img, 0x600, &wr, NULL) && wr == 0x600;
    CloseHandle(h);
    return ok;
}

static volatile LONG g_tls_churn_stop = 0;
static DWORD WINAPI tls_heap_churn_thread(LPVOID arg)
{
    (void)arg;
    HANDLE heap = GetProcessHeap();
    void *ptrs[256];
    memset(ptrs, 0, sizeof ptrs);
    unsigned idx = 0;
    while (!InterlockedCompareExchange(&g_tls_churn_stop, 0, 0)) {
        /* Mix LFH-sized blocks (64..2048) and large VirtualAlloc-backed blocks (64K..128K) to exercise munmap */
        for (int i = 0; i < 64; i++) {
            unsigned slot = (idx++) & 255u;
            if (ptrs[slot]) HeapFree(heap, 0, ptrs[slot]);
            SIZE_T sz = (slot & 7u) == 0 ? (65536u + (slot & 3u) * 16384u) : (64u + (slot & 31u) * 48u);
            ptrs[slot] = HeapAlloc(heap, 0, sz);
        }
        Sleep(0);
    }
    for (int i = 0; i < 256; i++) if (ptrs[i]) HeapFree(heap, 0, ptrs[i]);
    return 0;
}

static int child_tls_debug(void)
{
    char tdir[MAX_PATH], dpath[MAX_PATH];
    GetTempPathA(sizeof tdir, tdir);
    snprintf(dpath, sizeof dpath, "%stt_w1339_tls_%lu.dll", tdir, (unsigned long)GetCurrentProcessId());
    if (!write_minimal_tls_dll(dpath)) { printf("FAIL child_tls_debug write dll\n"); return 2; }

    HANDLE threads[8];
    int nthr = 0;
    for (int i = 0; i < 8; i++) {
        threads[i] = CreateThread(NULL, 0, tls_heap_churn_thread, NULL, 0, NULL);
        if (threads[i]) nthr++;
    }
    int ok_loads = 0;
    for (int iter = 0; iter < 48; iter++) {
        HMODULE m = LoadLibraryA(dpath);
        if (!m) { printf("FAIL child_tls_debug LoadLibrary iter=%d err=%lu\n", iter, (unsigned long)GetLastError()); break; }
        ok_loads++;
        if (!FreeLibrary(m)) { printf("FAIL child_tls_debug FreeLibrary iter=%d err=%lu\n", iter, (unsigned long)GetLastError()); break; }
    }
    InterlockedExchange(&g_tls_churn_stop, 1);
    if (nthr > 0) WaitForMultipleObjects((DWORD)nthr, threads, TRUE, 5000);
    for (int i = 0; i < nthr; i++) CloseHandle(threads[i]);
    DeleteFileA(dpath);
    return (ok_loads == 48) ? 0 : 3;
}

static void test_fix2_aion2_tls_munmap_deadlock(void)
{
    char self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" --child-tls-debug", self);

    /* Ensure child runs with TITANIA_DEBUG=1 so munmap's tt_threads_lock debug guard is active */
    char prev_dbg[32] = "";
    DWORD prev_len = GetEnvironmentVariableA("TITANIA_DEBUG", prev_dbg, sizeof prev_dbg);
    SetEnvironmentVariableA("TITANIA_DEBUG", "1");

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);

    if (prev_len > 0) SetEnvironmentVariableA("TITANIA_DEBUG", prev_dbg);
    else SetEnvironmentVariableA("TITANIA_DEBUG", NULL);

    CHECK(ok, "CreateProcess --child-tls-debug failed err=%lu", (unsigned long)GetLastError());
    if (!ok) return;

    DWORD w = WaitForSingleObject(pi.hProcess, 15000);
    CHECK(w == WAIT_OBJECT_0, "child-tls-debug timed out (tt_threads_lock/munmap deadlock!) w=%lu", (unsigned long)w);
    if (w != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 99);
    } else {
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "child-tls-debug exit code=%lu", (unsigned long)code);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ================================================================== Fix 3: BDO cross-process xpw */

static BOOL read_exact_ov(HANDLE h, unsigned char *buf, DWORD want, DWORD timeout_ms)
{
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!ev) return FALSE;
    DWORD got_total = 0;
    while (got_total < want) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        ResetEvent(ev);
        DWORD got = 0;
        BOOL r = ReadFile(h, buf + got_total, want - got_total, &got, &ov);
        if (!r) {
            DWORD e = GetLastError();
            if (e != ERROR_IO_PENDING) { CloseHandle(ev); return FALSE; }
            if (WaitForSingleObject(ev, timeout_ms) != WAIT_OBJECT_0) { CloseHandle(ev); return FALSE; }
            if (!GetOverlappedResult(h, &ov, &got, FALSE)) { CloseHandle(ev); return FALSE; }
        }
        if (got == 0) { CloseHandle(ev); return FALSE; }
        got_total += got;
    }
    CloseHandle(ev);
    return TRUE;
}

static int child_xpw_client(const char *tag)
{
    char pname[128], ev1n[128], ev2n[128], ev3n[128], ev4n[128], ev5n[128];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\tt_w1339_xpw_%s", tag);
    snprintf(ev1n, sizeof ev1n, "Local\\tt_w1339_ev1_%s", tag);
    snprintf(ev2n, sizeof ev2n, "Local\\tt_w1339_ev2_%s", tag);
    snprintf(ev3n, sizeof ev3n, "Local\\tt_w1339_ev3_%s", tag);
    snprintf(ev4n, sizeof ev4n, "Local\\tt_w1339_ev4_%s", tag);
    snprintf(ev5n, sizeof ev5n, "Local\\tt_w1339_ev5_%s", tag);

    HANDLE ev1 = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev1n);
    HANDLE ev2 = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev2n);
    HANDLE ev3 = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev3n);
    HANDLE ev4 = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev4n);
    HANDLE ev5 = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev5n);
    if (!ev1 || !ev2 || !ev3 || !ev4 || !ev5) return 10;

    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (cli == INVALID_HANDLE_VALUE) return 11;

    /* 3a: Wait until server has armed overlapped ReadFile BEFORE writing 12288 bytes (> Q=4096) */
    if (WaitForSingleObject(ev1, 5000) != WAIT_OBJECT_0) return 12;
    static unsigned char b1[12288];
    for (int i = 0; i < (int)sizeof b1; i++) b1[i] = (unsigned char)((i * 7 + 5) & 0xFF);
    OVERLAPPED wov1;
    memset(&wov1, 0, sizeof wov1);
    wov1.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD wr = 0;
    BOOL ok = WriteFile(cli, b1, sizeof b1, &wr, &wov1);
    if (!ok) {
        if (GetLastError() != ERROR_IO_PENDING) return 13;
        if (WaitForSingleObject(wov1.hEvent, 5000) != WAIT_OBJECT_0) return 14;
        if (!GetOverlappedResult(cli, &wov1, &wr, FALSE) || wr != sizeof b1) return 15;
    }

    /* 3b: Wait for server to drain 3a; then write 1000B ('A') <= Q followed by 8192B ('B') > Q */
    if (WaitForSingleObject(ev2, 5000) != WAIT_OBJECT_0) return 16;
    static unsigned char bA[1000], bB[8192];
    memset(bA, 'A', sizeof bA);
    memset(bB, 'B', sizeof bB);
    OVERLAPPED wovA, wovB;
    memset(&wovA, 0, sizeof wovA);
    memset(&wovB, 0, sizeof wovB);
    wovA.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    wovB.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL okA = WriteFile(cli, bA, sizeof bA, &wr, &wovA);
    if (!okA && GetLastError() != ERROR_IO_PENDING) return 17;
    BOOL okB = WriteFile(cli, bB, sizeof bB, &wr, &wovB);
    if (!okB && GetLastError() != ERROR_IO_PENDING) return 18;
    SetEvent(ev3);
    if (!okA && (WaitForSingleObject(wovA.hEvent, 5000) != WAIT_OBJECT_0 || !GetOverlappedResult(cli, &wovA, &wr, FALSE) || wr != sizeof bA)) return 19;
    if (!okB && (WaitForSingleObject(wovB.hEvent, 5000) != WAIT_OBJECT_0 || !GetOverlappedResult(cli, &wovB, &wr, FALSE) || wr != sizeof bB)) return 20;

    /* 3c: Wait for server to drain 3b with NO armed reader; write 8192B ('C') > Q (enters xpw sidecar)
     * followed immediately by 512B ('D') <= Q (must NOT leapfrog 'C' onto AF_UNIX!) and 256B ('E') which
     * we cancel via CancelIoEx while 'C' is still pending in the sidecar. */
    if (WaitForSingleObject(ev4, 5000) != WAIT_OBJECT_0) return 21;
    static unsigned char bC[8192], bD[512], bE[256];
    memset(bC, 'C', sizeof bC);
    memset(bD, 'D', sizeof bD);
    memset(bE, 'E', sizeof bE);
    OVERLAPPED wovC, wovD, wovE;
    memset(&wovC, 0, sizeof wovC);
    memset(&wovD, 0, sizeof wovD);
    memset(&wovE, 0, sizeof wovE);
    wovC.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    wovD.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    wovE.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL okC = WriteFile(cli, bC, sizeof bC, &wr, &wovC);
    if (!okC && GetLastError() != ERROR_IO_PENDING) return 22;
    BOOL okD = WriteFile(cli, bD, sizeof bD, &wr, &wovD);
    if (!okD && GetLastError() != ERROR_IO_PENDING) return 23;
    BOOL okE = WriteFile(cli, bE, sizeof bE, &wr, &wovE);
    if (okE || GetLastError() != ERROR_IO_PENDING) return 27;
    /* CancelIoEx on queued xpw_q write must complete IMMEDIATELY with ERROR_OPERATION_ABORTED while wovC still pends */
    if (!CancelIoEx(cli, &wovE)) return 28;
    if (WaitForSingleObject(wovE.hEvent, 2000) != WAIT_OBJECT_0) return 29;
    if (GetOverlappedResult(cli, &wovE, &wr, FALSE) || GetLastError() != ERROR_OPERATION_ABORTED) return 33;
    SetEvent(ev5);
    if (!okC && (WaitForSingleObject(wovC.hEvent, 5000) != WAIT_OBJECT_0 || !GetOverlappedResult(cli, &wovC, &wr, FALSE) || wr != sizeof bC)) return 24;
    if (!okD && (WaitForSingleObject(wovD.hEvent, 5000) != WAIT_OBJECT_0 || !GetOverlappedResult(cli, &wovD, &wr, FALSE) || wr != sizeof bD)) return 25;
    if (!FlushFileBuffers(cli)) return 26;

    CloseHandle(wov1.hEvent); CloseHandle(wovA.hEvent); CloseHandle(wovB.hEvent);
    CloseHandle(wovC.hEvent); CloseHandle(wovD.hEvent); CloseHandle(wovE.hEvent);
    CloseHandle(cli);
    CloseHandle(ev1); CloseHandle(ev2); CloseHandle(ev3); CloseHandle(ev4); CloseHandle(ev5);
    return 0;
}

static void test_fix3_bdo_xpw_cross_process(void)
{
    char tag[64], pname[128], ev1n[128], ev2n[128], ev3n[128], ev4n[128], ev5n[128];
    snprintf(tag, sizeof tag, "%lu_%lu", (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\tt_w1339_xpw_%s", tag);
    snprintf(ev1n, sizeof ev1n, "Local\\tt_w1339_ev1_%s", tag);
    snprintf(ev2n, sizeof ev2n, "Local\\tt_w1339_ev2_%s", tag);
    snprintf(ev3n, sizeof ev3n, "Local\\tt_w1339_ev3_%s", tag);
    snprintf(ev4n, sizeof ev4n, "Local\\tt_w1339_ev4_%s", tag);
    snprintf(ev5n, sizeof ev5n, "Local\\tt_w1339_ev5_%s", tag);

    HANDLE ev1 = CreateEventA(NULL, TRUE, FALSE, ev1n);
    HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, ev2n);
    HANDLE ev3 = CreateEventA(NULL, TRUE, FALSE, ev3n);
    HANDLE ev4 = CreateEventA(NULL, TRUE, FALSE, ev4n);
    HANDLE ev5 = CreateEventA(NULL, TRUE, FALSE, ev5n);

    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA failed err=%lu", (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    OVERLAPPED cov;
    memset(&cov, 0, sizeof cov);
    cov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL cr = ConnectNamedPipe(srv, &cov);
    DWORD ce = cr ? 0 : GetLastError();
    CHECK(cr || ce == ERROR_IO_PENDING || ce == ERROR_PIPE_CONNECTED, "ConnectNamedPipe err=%lu", (unsigned long)ce);

    char self[MAX_PATH], cmd[MAX_PATH + 128];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" --child-xpw %s", self, tag);
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess --child-xpw failed err=%lu", (unsigned long)GetLastError());
    if (!ok) { CloseHandle(cov.hEvent); CloseHandle(srv); return; }

    if (!cr && ce == ERROR_IO_PENDING) {
        CHECK(WaitForSingleObject(cov.hEvent, 5000) == WAIT_OBJECT_0, "ConnectNamedPipe timeout");
    }
    CloseHandle(cov.hEvent);

    /* 3a: Arm overlapped ReadFile BEFORE child writes 12288B (> Q=4096) */
    static unsigned char r1[12288];
    memset(r1, 0, sizeof r1);
    OVERLAPPED rov1;
    memset(&rov1, 0, sizeof rov1);
    rov1.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD got = 0;
    BOOL rr = ReadFile(srv, r1, sizeof r1, &got, &rov1);
    CHECK(!rr && GetLastError() == ERROR_IO_PENDING, "3a arm ReadFile rr=%d err=%lu", (int)rr, (unsigned long)GetLastError());
    SetEvent(ev1);
    DWORD w = WaitForSingleObject(rov1.hEvent, 5000);
    CHECK(w == WAIT_OBJECT_0, "3a armed ReadFile stranded on >Q cross-process write! w=%lu", (unsigned long)w);
    if (w == WAIT_OBJECT_0) {
        CHECK(GetOverlappedResult(srv, &rov1, &got, FALSE) && got > 0, "3a GetOverlappedResult got=%lu", (unsigned long)got);
        if (got < sizeof r1) {
            CHECK(read_exact_ov(srv, r1 + got, (DWORD)(sizeof r1 - got), 5000), "3a read remaining %lu bytes", (unsigned long)(sizeof r1 - got));
        }
        int bad = 0;
        for (int i = 0; i < (int)sizeof r1; i++) if (r1[i] != (unsigned char)((i * 7 + 5) & 0xFF)) { bad = 1; break; }
        CHECK(!bad, "3a payload mismatch");
    }
    CloseHandle(rov1.hEvent);

    /* 3b: Trigger 1000B ('A') then 8192B ('B') with no armed reader; verify strict FIFO */
    SetEvent(ev2);
    CHECK(WaitForSingleObject(ev3, 5000) == WAIT_OBJECT_0, "3b wait ev3");
    static unsigned char r2[9192];
    memset(r2, 0, sizeof r2);
    CHECK(read_exact_ov(srv, r2, sizeof r2, 5000), "3b read 9192 bytes");
    int badA = 0, badB = 0;
    for (int i = 0; i < 1000; i++) if (r2[i] != 'A') { badA = 1; break; }
    for (int i = 1000; i < 9192; i++) if (r2[i] != 'B') { badB = 1; break; }
    CHECK(!badA && !badB, "3b FIFO corruption badA=%d badB=%d (first=%02x @1000=%02x)", badA, badB, r2[0], r2[1000]);

    /* 3c: Trigger 8192B ('C') into xpw sidecar followed by 512B ('D'); verify PeekNamedPipe + strict FIFO */
    SetEvent(ev4);
    CHECK(WaitForSingleObject(ev5, 5000) == WAIT_OBJECT_0, "3c wait ev5");
    unsigned char pbuf[64];
    memset(pbuf, 0, sizeof pbuf);
    DWORD pread = 0, pavail = 0;
    BOOL pok = PeekNamedPipe(srv, pbuf, sizeof pbuf, &pread, &pavail, NULL);
    CHECK(pok && pavail >= 8192 && pread == 64 && pbuf[0] == 'C' && pbuf[63] == 'C',
          "3c PeekNamedPipe pok=%d avail=%lu read=%lu b0=%02x", (int)pok, (unsigned long)pavail, (unsigned long)pread, pbuf[0]);

    static unsigned char r3[8704];
    memset(r3, 0, sizeof r3);
    CHECK(read_exact_ov(srv, r3, sizeof r3, 5000), "3c read 8704 bytes");
    int badC = 0, badD = 0;
    for (int i = 0; i < 8192; i++) if (r3[i] != 'C') { badC = 1; break; }
    for (int i = 8192; i < 8704; i++) if (r3[i] != 'D') { badD = 1; break; }
    CHECK(!badC && !badD, "3c FIFO corruption badC=%d badD=%d (b0=%02x b8192=%02x)", badC, badD, r3[0], r3[8192]);

    DWORD cw = WaitForSingleObject(pi.hProcess, 5000);
    CHECK(cw == WAIT_OBJECT_0, "child-xpw exit timeout w=%lu", (unsigned long)cw);
    if (cw != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 99);
    else {
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "child-xpw exit code=%lu", (unsigned long)code);
    }
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    CloseHandle(srv);
    CloseHandle(ev1); CloseHandle(ev2); CloseHandle(ev3); CloseHandle(ev4); CloseHandle(ev5);
}

/* ================================================================== Fix 4: Battle.net tt_pipe_shared */

static int child_shared_client(void)
{
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    if (!h || h == INVALID_HANDLE_VALUE) return 30;
    char inbuf[32];
    memset(inbuf, 0, sizeof inbuf);
    DWORD got = 0;
    if (!ReadFile(h, inbuf, 11, &got, NULL) || got != 11 || memcmp(inbuf, "hello-child", 11) != 0) return 31;
    const char *reply = "from-child-ipc";
    DWORD wr = 0;
    if (!WriteFile(h, reply, 14, &wr, NULL) || wr != 14) return 32;
    return 0;
}

static void test_fix4_bnet_tt_pipe_shared(void)
{
    char pname[128];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\tt_w1339_shared_%lu_%lu",
             (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());

    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "shared CreateNamedPipeA err=%lu", (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof sa);
    sa.nLength = sizeof sa;
    sa.bInheritHandle = TRUE;
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, &sa, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "shared CreateFileA client err=%lu", (unsigned long)GetLastError());
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return; }

    /* Bind srv to IOCP with FILE_SKIP_COMPLETION_PORT_ON_SUCCESS (Chromium / Battle.net pattern) */
    HANDLE iocp = CreateIoCompletionPort(srv, NULL, (ULONG_PTR)0xB477, 1);
    CHECK(iocp != NULL, "shared CreateIoCompletionPort err=%lu", (unsigned long)GetLastError());
    CHECK(SetFileCompletionNotificationModes(srv, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS),
          "SetFileCompletionNotificationModes err=%lu", (unsigned long)GetLastError());

    /* Arm overlapped ReadFile on srv BEFORE cli is inherited into child (lands in pipe_conn->dir[1].reads!) */
    char rbuf[64];
    memset(rbuf, 0, sizeof rbuf);
    OVERLAPPED rov;
    memset(&rov, 0, sizeof rov);
    DWORD got = 0;
    BOOL rr = ReadFile(srv, rbuf, sizeof rbuf, &got, &rov);
    CHECK(!rr && GetLastError() == ERROR_IO_PENDING, "shared pre-arm ReadFile rr=%d err=%lu", (int)rr, (unsigned long)GetLastError());

    /* Also write a greeting to child before spawning */
    OVERLAPPED wov;
    memset(&wov, 0, sizeof wov);
    wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD wr = 0;
    BOOL wr_ok = WriteFile(srv, "hello-child", 11, &wr, &wov);
    if (!wr_ok) {
        CHECK(GetLastError() == ERROR_IO_PENDING, "shared WriteFile err=%lu", (unsigned long)GetLastError());
        WaitForSingleObject(wov.hEvent, 3000);
    }

    /* Spawn child inheriting cli as STD_INPUT_HANDLE -> triggers tt_pipe_shared(cli) */
    char self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" --child-shared", self);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = cli;
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    memset(&pi, 0, sizeof pi);
    BOOL pok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(pok, "CreateProcess --child-shared err=%lu", (unsigned long)GetLastError());
    CloseHandle(cli);
    if (!pok) { CloseHandle(wov.hEvent); CloseHandle(iocp); CloseHandle(srv); return; }

    /* Armed ReadFile MUST wake via IOCP when child writes "from-child-ipc" */
    DWORD cbytes = 0;
    ULONG_PTR ckey = 0;
    LPOVERLAPPED cov = NULL;
    BOOL gq = GetQueuedCompletionStatus(iocp, &cbytes, &ckey, &cov, 5000);
    CHECK(gq && ckey == (ULONG_PTR)0xB477 && cov == &rov && cbytes == 14 && memcmp(rbuf, "from-child-ipc", 14) == 0,
          "shared IOCP wakeup failed! gq=%d key=%#lx cov=%p bytes=%lu buf='%.14s'",
          (int)gq, (unsigned long)ckey, cov, (unsigned long)cbytes, rbuf);

    DWORD cw = WaitForSingleObject(pi.hProcess, 5000);
    CHECK(cw == WAIT_OBJECT_0, "child-shared exit timeout w=%lu", (unsigned long)cw);
    if (cw != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 99);
    else {
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "child-shared exit code=%lu", (unsigned long)code);
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(wov.hEvent);
    CloseHandle(iocp);
    CloseHandle(srv);
}

struct spawn_shared_arg {
    HANDLE cli;
    PROCESS_INFORMATION pi;
    BOOL ok;
};
static DWORD WINAPI spawn_shared_helper_thread(LPVOID p)
{
    struct spawn_shared_arg *a = (struct spawn_shared_arg *)p;
    char self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" --child-shared-idle", self);
    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = a->cli;
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    memset(&a->pi, 0, sizeof a->pi);
    a->ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &a->pi);
    return 0;
}

static int child_shared_idle(void)
{
    Sleep(400);
    return 0;
}

static void test_fix4_bnet_tt_pipe_shared_cancel_io(void)
{
    char pname[128];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\tt_w1339_shc_%lu_%lu",
             (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "shc CreateNamedPipeA err=%lu", (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof sa);
    sa.nLength = sizeof sa;
    sa.bInheritHandle = TRUE;
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, &sa, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "shc CreateFileA err=%lu", (unsigned long)GetLastError());
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return; }

    /* Main thread arms ReadFile BEFORE helper thread triggers tt_pipe_shared(cli) via CreateProcess:
     * migrated io_uring op must preserve main thread's issuer so CancelIo(srv) cancels it! */
    char rbuf[64];
    OVERLAPPED rov;
    memset(&rov, 0, sizeof rov);
    rov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD got = 0;
    BOOL rr = ReadFile(srv, rbuf, sizeof rbuf, &got, &rov);
    CHECK(!rr && GetLastError() == ERROR_IO_PENDING, "shc arm ReadFile rr=%d err=%lu", (int)rr, (unsigned long)GetLastError());

    struct spawn_shared_arg arg;
    memset(&arg, 0, sizeof arg);
    arg.cli = cli;
    HANDLE th = CreateThread(NULL, 0, spawn_shared_helper_thread, &arg, 0, NULL);
    CHECK(th != NULL, "shc CreateThread err=%lu", (unsigned long)GetLastError());
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CHECK(arg.ok, "shc helper CreateProcess failed");
    CloseHandle(cli);

    /* CancelIo (same-thread issuer match only!) must cancel the migrated read on io_uring */
    CHECK(CancelIo(srv), "shc CancelIo failed err=%lu", (unsigned long)GetLastError());
    DWORD w = WaitForSingleObject(rov.hEvent, 3000);
    CHECK(w == WAIT_OBJECT_0, "shc migrated read not cancelled by CancelIo! w=%lu", (unsigned long)w);
    if (w == WAIT_OBJECT_0) {
        BOOL gr = GetOverlappedResult(srv, &rov, &got, FALSE);
        CHECK(!gr && GetLastError() == ERROR_OPERATION_ABORTED,
              "shc GetOverlappedResult gr=%d err=%lu want 995", (int)gr, (unsigned long)GetLastError());
    }
    if (arg.ok) {
        WaitForSingleObject(arg.pi.hProcess, 5000);
        CloseHandle(arg.pi.hThread);
        CloseHandle(arg.pi.hProcess);
    }
    CloseHandle(rov.hEvent);
    CloseHandle(srv);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-tls-debug") == 0) return child_tls_debug();
    if (argc >= 3 && strcmp(argv[1], "--child-xpw") == 0) return child_xpw_client(argv[2]);
    if (argc >= 2 && strcmp(argv[1], "--child-shared") == 0) return child_shared_client();
    if (argc >= 2 && strcmp(argv[1], "--child-shared-idle") == 0) return child_shared_idle();

    test_fix1_arc_raiders_nt_file();
    test_fix2_aion2_tls_munmap_deadlock();
    test_fix3_bdo_xpw_cross_process();
    test_fix4_bnet_tt_pipe_shared();
    test_fix4_bnet_tt_pipe_shared_cancel_io();

    if (g_fail == 0) {
        printf("WAVE_1339_LIVEGAME_REGRESSIONS OK\n");
        return 0;
    }
    printf("WAVE_1339_LIVEGAME_REGRESSIONS FAILED (%d)\n", g_fail);
    return 1;
}
