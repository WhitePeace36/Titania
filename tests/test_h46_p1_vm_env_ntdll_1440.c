/*
 * Dual-arch regression test for Hunt 45/46 P1 VM, ProcessEnv & Ntdll Batch:
 *   1. H45-PRF-09 (src/ntdll_vm.cpp): AWE ordered-map range cleanup on VirtualFree,
 *      coalesced hole-punch/zeroing on NtFreeUserPhysicalPages (off tt_nosuspend),
 *      and named memory partition swap-pop reaping.
 *   2. H41-AC-02 (src/ntdll_vm.cpp): Local NtQueryVirtualMemory(MemoryWorkingSetInformation)
 *      checks tt_vm_page_is_private per page on coalesced MEM_MAPPED/MEM_IMAGE regions.
 *   3. H45-SIB-12 (src/ntdll.cpp): NtNotifyChangeMultipleKeys SlaveObjects temporary handle
 *      cleanup on synchronous TerminateThread unwind (ObjRetireGuard) and normal completion.
 *   4. H41-AC-03 (src/ntdll.cpp): Remote NtQueryVirtualMemory(MemoryWorkingSetExInformation) /
 *      K32QueryWorkingSetEx target page residency (untouched, touched, ws-evicted, NOACCESS,
 *      non-valid Shared preservation) and process_env child spawn sanity (H46-UNI-01/04).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;
typedef struct {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} IOSB_;
typedef struct {
    PVOID VirtualAddress;
    ULONG_PTR VirtualAttributes;
} WSE_ENTRY;

typedef NTSTATUS (WINAPI *pNtAllocateUserPhysicalPages)(HANDLE, ULONG_PTR *, ULONG_PTR *);
typedef NTSTATUS (WINAPI *pNtFreeUserPhysicalPages)(HANDLE, ULONG_PTR *, const ULONG_PTR *);
typedef NTSTATUS (WINAPI *pNtMapUserPhysicalPages)(PVOID, ULONG_PTR, const ULONG_PTR *);
typedef NTSTATUS (WINAPI *pNtQueryVirtualMemory)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, SIZE_T *);
typedef NTSTATUS (WINAPI *pNtCreatePartition)(HANDLE, HANDLE *, ACCESS_MASK, OA_ *, ULONG);
typedef NTSTATUS (WINAPI *pNtCreatePartition32)(HANDLE, HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS (WINAPI *pNtOpenPartition)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS (WINAPI *pNtClose)(HANDLE);
typedef NTSTATUS (WINAPI *pNtNotifyChangeMultipleKeys)(
    HANDLE, ULONG, OA_ *, HANDLE, PVOID, PVOID, IOSB_ *, ULONG, BOOLEAN, PVOID, ULONG, BOOLEAN);

static HMODULE g_nt;

static int find_ws_entry(const ULONG_PTR *arr, ULONG_PTR count, uintptr_t page, ULONG_PTR *out_entry)
{
    uintptr_t mask = ~(uintptr_t)0xFFFu;
    for (ULONG_PTR i = 0; i < count; i++) {
        if ((arr[i] & mask) == page) {
            *out_entry = arr[i];
            return 1;
        }
    }
    return 0;
}

static void test_awe_and_partitions(void)
{
    pNtAllocateUserPhysicalPages fnAlloc = (pNtAllocateUserPhysicalPages)(void *)GetProcAddress(g_nt, "NtAllocateUserPhysicalPages");
    pNtFreeUserPhysicalPages fnFree = (pNtFreeUserPhysicalPages)(void *)GetProcAddress(g_nt, "NtFreeUserPhysicalPages");
    pNtMapUserPhysicalPages fnMap = (pNtMapUserPhysicalPages)(void *)GetProcAddress(g_nt, "NtMapUserPhysicalPages");
    pNtClose fnClose = (pNtClose)(void *)GetProcAddress(g_nt, "NtClose");
    CHECK(fnAlloc && fnFree && fnMap && fnClose, "AWE ntdll exports present");
    if (!fnAlloc || !fnFree || !fnMap || !fnClose) return;

    enum { NPAGES = 32 };
    ULONG_PTR pfns[NPAGES];
    ULONG_PTR count = NPAGES;
    NTSTATUS st = fnAlloc(GetCurrentProcess(), &count, pfns);
    CHECK(st == 0 && count == NPAGES, "NtAllocateUserPhysicalPages st=%#lx count=%lu", (unsigned long)st, (unsigned long)count);
    if (st != 0 || count != NPAGES) return;

    void *win1 = VirtualAlloc(NULL, 16 * 4096, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
    void *win2 = VirtualAlloc(NULL, 16 * 4096, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
    CHECK(win1 && win2, "VirtualAlloc MEM_PHYSICAL windows");
    if (win1 && win2) {
        CHECK(fnMap(win1, 16, pfns) == 0, "NtMapUserPhysicalPages win1");
        CHECK(fnMap(win2, 16, pfns + 16) == 0, "NtMapUserPhysicalPages win2");
        for (int i = 0; i < 16; i++) {
            memset((char *)win1 + i * 4096, 0xA5 + i, 4096);
            memset((char *)win2 + i * 4096, 0x5A + i, 4096);
        }
        /* Release win1 while win2 remains mapped (ordered lower_bound range cleanup in tt_awe_on_virtual_free) */
        CHECK(VirtualFree(win1, 0, MEM_RELEASE), "VirtualFree win1");
        win1 = NULL;
        /* win2 contents must stay intact */
        int win2_ok = 1;
        for (int i = 0; i < 16; i++) {
            if (((unsigned char *)win2)[i * 4096] != (unsigned char)(0x5A + i)) win2_ok = 0;
        }
        CHECK(win2_ok, "win2 AWE pages intact after freeing win1");
        CHECK(VirtualFree(win2, 0, MEM_RELEASE), "VirtualFree win2");
        win2 = NULL;
    }

    /* Free PFNs (exercises coalesced fallocate hole-punch/zeroing off tt_nosuspend) */
    ULONG_PTR fcnt = NPAGES;
    st = fnFree(GetCurrentProcess(), &fcnt, pfns);
    CHECK(st == 0 && fcnt == NPAGES, "NtFreeUserPhysicalPages st=%#lx fcnt=%lu", (unsigned long)st, (unsigned long)fcnt);

    /* Reallocate PFNs and verify every byte is zeroed (hole punch cleared previous data) */
    ULONG_PTR pfns2[NPAGES];
    ULONG_PTR count2 = NPAGES;
    st = fnAlloc(GetCurrentProcess(), &count2, pfns2);
    CHECK(st == 0 && count2 == NPAGES, "re-allocate AWE pages st=%#lx", (unsigned long)st);
    void *win3 = VirtualAlloc(NULL, NPAGES * 4096, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
    CHECK(win3 != NULL, "VirtualAlloc win3");
    if (st == 0 && count2 == NPAGES && win3) {
        CHECK(fnMap(win3, NPAGES, pfns2) == 0, "NtMapUserPhysicalPages win3");
        int all_zero = 1;
        const unsigned char *b = (const unsigned char *)win3;
        for (size_t i = 0; i < NPAGES * 4096; i++) {
            if (b[i] != 0) { all_zero = 0; break; }
        }
        CHECK(all_zero, "re-allocated AWE pages are zeroed after hole-punch free");
        CHECK(VirtualFree(win3, 0, MEM_RELEASE), "VirtualFree win3");
    }
    if (st == 0 && count2 == NPAGES) {
        ULONG_PTR f2 = count2;
        CHECK(fnFree(GetCurrentProcess(), &f2, pfns2) == 0, "free re-allocated AWE pages");
    }

    /* Normal non-AWE VirtualFree fast-path skip when g_awe_active == 0 */
    void *plain = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(plain && VirtualFree(plain, 0, MEM_RELEASE), "non-AWE VirtualFree fast-path");

    /* Named partition creation/close/reaping (swap-pop in named_parts) */
    void *rawCreate = (void *)GetProcAddress(g_nt, "NtCreatePartition");
    pNtOpenPartition fnOpenPart = (pNtOpenPartition)(void *)GetProcAddress(g_nt, "NtOpenPartition");
    if (rawCreate && fnOpenPart) {
        int part_ok = 1;
        for (int i = 0; i < 24; i++) {
            WCHAR wname[64];
            int n = swprintf(wname, 64, L"\\BaseNamedObjects\\TT_H46_Part_%lu_%d", (unsigned long)GetCurrentProcessId(), i);
            USTR us = { (USHORT)(n * sizeof(WCHAR)), (USHORT)((n + 1) * sizeof(WCHAR)), wname };
            OA_ oa = { sizeof(oa), NULL, &us, 0x40, NULL, NULL };
            HANDLE hp = NULL;
#ifdef _WIN64
            NTSTATUS pst = ((pNtCreatePartition)rawCreate)(NULL, &hp, 0x0003 /* QUERY|MODIFY */, &oa, 0xFFFFFFFFu);
#else
            NTSTATUS pst = ((pNtCreatePartition32)rawCreate)(NULL, &hp, 0x0003, &oa);
#endif
            if (pst != 0 || !hp) { part_ok = 0; break; }
            HANDLE ho = NULL;
            NTSTATUS ost = fnOpenPart(&ho, 0x0001, &oa);
            if (ost != 0 || !ho) { fnClose(hp); part_ok = 0; break; }
            fnClose(ho);
            fnClose(hp);
        }
        CHECK(part_ok, "named partition create/open/close swap-pop reaping x24");
    }
}

static void test_local_working_set_cow(void)
{
    pNtQueryVirtualMemory fnQVM = (pNtQueryVirtualMemory)(void *)GetProcAddress(g_nt, "NtQueryVirtualMemory");
    CHECK(fnQVM != NULL, "NtQueryVirtualMemory present");
    if (!fnQVM) return;

    /* Create a 4-page file-backed section so we can COW-privatize individual pages inside one coalesced region */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"h46", 0, tmp_file) != 0, "GetTempFileNameW");
    HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW for COW section");
    if (hf == INVALID_HANDLE_VALUE) return;

    char page_buf[4096];
    memset(page_buf, 0x33, sizeof(page_buf));
    for (int i = 0; i < 4; i++) {
        DWORD wr = 0;
        page_buf[0] = (char)('A' + i);
        WriteFile(hf, page_buf, sizeof(page_buf), &wr, NULL);
    }

    HANDLE hmap = CreateFileMappingW(hf, NULL, PAGE_READONLY, 0, 4 * 4096, NULL);
    CHECK(hmap != NULL, "CreateFileMappingW");
    unsigned char *view = hmap ? (unsigned char *)MapViewOfFile(hmap, FILE_MAP_COPY, 0, 0, 4 * 4096) : NULL;
    CHECK(view != NULL, "MapViewOfFile(FILE_MAP_COPY)");
    if (!view) {
        if (hmap) CloseHandle(hmap);
        CloseHandle(hf);
        return;
    }

    /* Set all 4 pages PAGE_READONLY and touch them so all 4 are resident and shared in one coalesced region */
    DWORD oldp = 0;
    CHECK(VirtualProtect(view, 4 * 4096, PAGE_READONLY, &oldp), "VirtualProtect all PAGE_READONLY");
    volatile unsigned char sum = 0;
    for (int i = 0; i < 4; i++) sum += view[i * 4096];
    (void)sum;

    SIZE_T ws_cap = 256 * 1024 * sizeof(ULONG_PTR);
    ULONG_PTR *ws = (ULONG_PTR *)VirtualAlloc(NULL, ws_cap, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ws != NULL, "alloc WS query buffer");
    if (ws) {
        SIZE_T ret_len = 0;
        NTSTATUS st = fnQVM(GetCurrentProcess(), NULL, 1 /* MemoryWorkingSetInformation */, ws, ws_cap, &ret_len);
        CHECK(st == 0 && ws[0] > 0, "NtQueryVirtualMemory(WorkingSetInfo) #1 st=%#lx n=%lu", (unsigned long)st, (unsigned long)ws[0]);
        if (st == 0) {
            for (int i = 0; i < 4; i++) {
                ULONG_PTR ent = 0;
                int found = find_ws_entry(ws + 1, ws[0], (uintptr_t)(view + i * 4096), &ent);
                CHECK(found && ((ent >> 8) & 1u) == 1u && ((ent >> 5) & 7u) >= 1u,
                      "pre-COW page %d found=%d Shared=%u ShareCount=%u",
                      i, found, (unsigned)((ent >> 8) & 1u), (unsigned)((ent >> 5) & 7u));
            }
        }

        /* COW-privatize page 2 ONLY, then restore PAGE_READONLY so all 4 pages coalesce again */
        CHECK(VirtualProtect(view + 2 * 4096, 4096, PAGE_WRITECOPY, &oldp), "VP page 2 WRITECOPY");
        view[2 * 4096] = 0xEE;
        CHECK(VirtualProtect(view + 2 * 4096, 4096, PAGE_READONLY, &oldp), "VP page 2 READONLY");

        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(view, &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.RegionSize >= 4 * 4096,
              "4 pages coalesced into one MBI (RegionSize=%#zx)", (size_t)mbi.RegionSize);

        st = fnQVM(GetCurrentProcess(), NULL, 1, ws, ws_cap, &ret_len);
        CHECK(st == 0, "NtQueryVirtualMemory(WorkingSetInfo) #2 st=%#lx", (unsigned long)st);
        if (st == 0) {
            for (int i = 0; i < 4; i++) {
                ULONG_PTR ent = 0;
                int found = find_ws_entry(ws + 1, ws[0], (uintptr_t)(view + i * 4096), &ent);
                unsigned shared = (unsigned)((ent >> 8) & 1u);
                unsigned sc = (unsigned)((ent >> 5) & 7u);
                if (i == 2) {
                    CHECK(found && shared == 0 && sc == 0, "H41-AC-02: COW page 2 must be private (found=%d shared=%u sc=%u)", found, shared, sc);
                } else {
                    CHECK(found && shared == 1 && sc >= 1, "H41-AC-02: untouched page %d must stay shared (found=%d shared=%u sc=%u)", i, found, shared, sc);
                }
            }
        }

        /* Converse: COW-privatize page 0 and restore PAGE_READONLY -> pages 1 and 3 MUST stay shared! */
        CHECK(VirtualProtect(view, 4096, PAGE_WRITECOPY, &oldp), "VP page 0 WRITECOPY");
        view[0] = 0xDD;
        CHECK(VirtualProtect(view, 4096, PAGE_READONLY, &oldp), "VP page 0 READONLY");

        st = fnQVM(GetCurrentProcess(), NULL, 1, ws, ws_cap, &ret_len);
        CHECK(st == 0, "NtQueryVirtualMemory(WorkingSetInfo) #3 st=%#lx", (unsigned long)st);
        if (st == 0) {
            for (int i = 0; i < 4; i++) {
                ULONG_PTR ent = 0;
                int found = find_ws_entry(ws + 1, ws[0], (uintptr_t)(view + i * 4096), &ent);
                unsigned shared = (unsigned)((ent >> 8) & 1u);
                if (i == 0 || i == 2) {
                    CHECK(found && shared == 0, "H41-AC-02: COW page %d must be private (found=%d shared=%u)", i, found, shared);
                } else {
                    CHECK(found && shared == 1, "H41-AC-02: clean page %d must stay shared after page 0 COW (found=%d shared=%u)", i, found, shared);
                }
            }
        }
        VirtualFree(ws, 0, MEM_RELEASE);
    }

    UnmapViewOfFile(view);
    CloseHandle(hmap);
    CloseHandle(hf);
}

typedef struct {
    pNtNotifyChangeMultipleKeys fn;
    HANDLE hkA;
    HANDLE hkParent;
    WCHAR subName[32];
    HANDLE readyEv;
    NTSTATUS status;
} notify_thr_ctx;

static DWORD WINAPI notify_sync_thread(void *arg)
{
    notify_thr_ctx *c = (notify_thr_ctx *)arg;
    USHORT blen = (USHORT)(wcslen(c->subName) * sizeof(WCHAR));
    USTR us = { blen, (USHORT)(blen + sizeof(WCHAR)), c->subName };
    OA_ oa = { sizeof(oa), c->hkParent, &us, 0x40, NULL, NULL };
    IOSB_ io = { { 0 }, 0 };
    SetEvent(c->readyEv);
    c->status = c->fn(c->hkA, 1, &oa, NULL, NULL, NULL, &io, REG_NOTIFY_CHANGE_LAST_SET, FALSE, NULL, 0, FALSE);
    return 0;
}

static void test_notify_multiple_keys_unwind(void)
{
    pNtNotifyChangeMultipleKeys fn = (pNtNotifyChangeMultipleKeys)(void *)GetProcAddress(g_nt, "NtNotifyChangeMultipleKeys");
    CHECK(fn != NULL, "NtNotifyChangeMultipleKeys present");
    if (!fn) return;

    WCHAR root_path[128];
    swprintf(root_path, 128, L"Software\\TitaniaTest_H46_1440_%lu", (unsigned long)GetCurrentProcessId());
    HKEY hkRoot = NULL, hkA = NULL, hkB = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, root_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hkRoot, NULL) == 0, "create root key");
    CHECK(hkRoot && RegCreateKeyExW(hkRoot, L"KeyA", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hkA, NULL) == 0, "create KeyA");
    CHECK(hkRoot && RegCreateKeyExW(hkRoot, L"KeyB", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hkB, NULL) == 0, "create KeyB");
    if (!hkRoot || !hkA || !hkB) goto cleanup;

    /* 1. Normal synchronous completion triggered via SlaveObjects (KeyB) */
    {
        notify_thr_ctx ctx = { fn, hkA, hkRoot, L"KeyB", CreateEventW(NULL, TRUE, FALSE, NULL), -1 };
        HANDLE th = CreateThread(NULL, 0, notify_sync_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "create normal notify thread");
        if (th) {
            WaitForSingleObject(ctx.readyEv, 5000);
            Sleep(40);
            DWORD val = 1234;
            RegSetValueExW(hkB, L"v", 0, REG_DWORD, (const BYTE *)&val, sizeof(val));
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "normal sync NtNotifyChangeMultipleKeys woke on SlaveObject change");
            CHECK(ctx.status == 0, "normal sync NtNotifyChangeMultipleKeys status=%#lx", (unsigned long)ctx.status);
            CloseHandle(th);
        }
        CloseHandle(ctx.readyEv);
    }

    /* 2. H45-SIB-12: TerminateThread while blocked in synchronous NtNotifyChangeMultipleKeys with SlaveObjects */
    {
        HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD hc_before = 0, hc_after = 0;
        CHECK(GetProcessHandleCount(GetCurrentProcess(), &hc_before), "GetProcessHandleCount before");
        for (int i = 0; i < 16; i++) {
            ResetEvent(ready);
            notify_thr_ctx ctx = { fn, hkA, hkRoot, L"KeyB", ready, -1 };
            HANDLE th = CreateThread(NULL, 0, notify_sync_thread, &ctx, 0, NULL);
            if (!th) { CHECK(0, "CreateThread iter %d", i); break; }
            WaitForSingleObject(ready, 5000);
            Sleep(25);
            TerminateThread(th, 0);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CloseHandle(ready);
        /* Trigger one quick async drain / query */
        CHECK(GetProcessHandleCount(GetCurrentProcess(), &hc_after), "GetProcessHandleCount after");
        CHECK(hc_after <= hc_before + 3, "H45-SIB-12: SlaveObjects sub handle not leaked across 16 TerminateThread unwinds (before=%lu after=%lu)",
              (unsigned long)hc_before, (unsigned long)hc_after);
    }

cleanup:
    if (hkA) CloseHandle(hkA);
    if (hkB) CloseHandle(hkB);
    if (hkRoot) {
        RegDeleteKeyW(hkRoot, L"KeyA");
        RegDeleteKeyW(hkRoot, L"KeyB");
        CloseHandle(hkRoot);
        RegDeleteKeyW(HKEY_CURRENT_USER, root_path);
    }
}

static int run_child_wse(const char *ev_name)
{
    HANDLE hEv = OpenEventA(SYNCHRONIZE, FALSE, ev_name);
    if (!hEv) return 2;

    unsigned char *p_priv = (unsigned char *)VirtualAlloc(NULL, 4 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p_priv) return 3;
    /* page 0: touched */
    p_priv[0] = 0x42;
    /* page 1: untouched committed */
    /* page 2: touched then ws-evicted via PAGE_NOACCESS -> PAGE_READWRITE */
    p_priv[2 * 4096] = 0x99;
    DWORD oldp = 0;
    VirtualProtect(p_priv + 2 * 4096, 4096, PAGE_NOACCESS, &oldp);
    VirtualProtect(p_priv + 2 * 4096, 4096, PAGE_READWRITE, &oldp);
    /* page 3: PAGE_NOACCESS */
    VirtualProtect(p_priv + 3 * 4096, 4096, PAGE_NOACCESS, &oldp);

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"wse", 0, tmp_file);
    HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 4;
    char buf[4096];
    memset(buf, 0x77, sizeof(buf));
    for (int i = 0; i < 32; i++) { DWORD wr = 0; WriteFile(hf, buf, sizeof(buf), &wr, NULL); }
    HANDLE hmap = CreateFileMappingW(hf, NULL, PAGE_READONLY, 0, 32 * 4096, NULL);
    unsigned char *p_sec = hmap ? (unsigned char *)MapViewOfFile(hmap, FILE_MAP_READ, 0, 0, 32 * 4096) : NULL;
    if (!p_sec) return 5;
    /* page 0: touched shared */
    volatile unsigned char ch = p_sec[0];
    (void)ch;
    /* page 20 (+80 KiB, past Linux 64 KiB fault_around_bytes): untouched shared */
    /* page 21: PAGE_NOACCESS shared */
    VirtualProtect(p_sec + 21 * 4096, 4096, PAGE_NOACCESS, &oldp);

    printf("ADDRS %llx %llx\n", (unsigned long long)(uintptr_t)p_priv, (unsigned long long)(uintptr_t)p_sec);
    fflush(stdout);
    WaitForSingleObject(hEv, 15000);
    UnmapViewOfFile(p_sec);
    CloseHandle(hmap);
    CloseHandle(hf);
    VirtualFree(p_priv, 0, MEM_RELEASE);
    CloseHandle(hEv);
    return 0;
}

static void test_remote_working_set_ex(void)
{
    pNtQueryVirtualMemory fnQVM = (pNtQueryVirtualMemory)(void *)GetProcAddress(g_nt, "NtQueryVirtualMemory");
    CHECK(fnQVM != NULL, "NtQueryVirtualMemory present for remote WSE");
    if (!fnQVM) return;

    char ev_name[64];
    snprintf(ev_name, sizeof(ev_name), "Local\\TT_H46_WSE_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hEv = CreateEventA(NULL, TRUE, FALSE, ev_name);
    CHECK(hEv != NULL, "CreateEventA for remote WSE child");
    if (!hEv) return;

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE hRd = NULL, hWr = NULL;
    CHECK(CreatePipe(&hRd, &hWr, &sa, 0), "CreatePipe for child stdout");
    SetHandleInformation(hRd, HANDLE_FLAG_INHERIT, 0);

    char exe[MAX_PATH], cmd[MAX_PATH + 128];
    GetModuleFileNameA(NULL, exe, sizeof(exe));
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-wse %s", exe, ev_name);

    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hWr;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));

    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(hWr);
    CHECK(ok, "spawn remote WSE child process (also exercises process_env startup)");
    if (!ok) {
        CloseHandle(hRd);
        CloseHandle(hEv);
        return;
    }

    char line[256];
    DWORD got = 0, total = 0;
    while (total + 1 < sizeof(line) && ReadFile(hRd, line + total, 1, &got, NULL) && got == 1) {
        if (line[total] == '\n') { total++; break; }
        total++;
    }
    line[total] = '\0';
    CloseHandle(hRd);

    unsigned long long a_priv = 0, a_sec = 0;
    int parsed = (sscanf(line, "ADDRS %llx %llx", &a_priv, &a_sec) == 2);
    CHECK(parsed && a_priv && a_sec, "parsed child addresses: %s", line);
    if (parsed && a_priv && a_sec) {
        HANDLE hp = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pi.dwProcessId);
        CHECK(hp != NULL, "OpenProcess child");
        if (hp) {
            WSE_ENTRY ent[7];
            memset(ent, 0, sizeof(ent));
            ent[0].VirtualAddress = (PVOID)(uintptr_t)(a_priv + 0 * 4096);
            ent[1].VirtualAddress = (PVOID)(uintptr_t)(a_priv + 1 * 4096);
            ent[2].VirtualAddress = (PVOID)(uintptr_t)(a_priv + 2 * 4096);
            ent[3].VirtualAddress = (PVOID)(uintptr_t)(a_priv + 3 * 4096);
            ent[4].VirtualAddress = (PVOID)(uintptr_t)(a_sec  +  0 * 4096);
            ent[5].VirtualAddress = (PVOID)(uintptr_t)(a_sec  + 20 * 4096);
            ent[6].VirtualAddress = (PVOID)(uintptr_t)(a_sec  + 21 * 4096);

            SIZE_T ret_len = 0;
            NTSTATUS st = fnQVM(hp, NULL, 4 /* MemoryWorkingSetExInformation */, ent, sizeof(ent), &ret_len);
            CHECK(st == 0 && ret_len == sizeof(ent), "remote NtQueryVirtualMemory(WorkingSetEx) st=%#lx ret=%zu", (unsigned long)st, (size_t)ret_len);

            /* [0] touched private RW: Valid=1, Shared=0, Prot=PAGE_READWRITE (4) */
            CHECK((ent[0].VirtualAttributes & 1u) == 1u && ((ent[0].VirtualAttributes >> 15) & 1u) == 0u &&
                  ((ent[0].VirtualAttributes >> 4) & 0x7FFu) == PAGE_READWRITE,
                  "H41-AC-03: remote touched private attrs=%#Ix", ent[0].VirtualAttributes);
            /* [1] untouched committed private: Valid=0, Shared=0 */
            CHECK((ent[1].VirtualAttributes & 1u) == 0u && ((ent[1].VirtualAttributes >> 15) & 1u) == 0u,
                  "H41-AC-03: remote untouched committed private must be Valid=0 attrs=%#Ix", ent[1].VirtualAttributes);
            /* [2] ws-evicted private: Valid=0 */
            CHECK((ent[2].VirtualAttributes & 1u) == 0u,
                  "H41-AC-03: remote ws-evicted private must be Valid=0 attrs=%#Ix", ent[2].VirtualAttributes);
            /* [3] PAGE_NOACCESS private: Valid=0, Shared=0 */
            CHECK(ent[3].VirtualAttributes == 0,
                  "H41-AC-03: remote NOACCESS private attrs=%#Ix", ent[3].VirtualAttributes);
            /* [4] touched shared view: Valid=1, Shared=1, ShareCount>=1 */
            CHECK((ent[4].VirtualAttributes & 1u) == 1u && ((ent[4].VirtualAttributes >> 15) & 1u) == 1u &&
                  ((ent[4].VirtualAttributes >> 1) & 7u) >= 1u,
                  "H41-AC-03: remote touched shared attrs=%#Ix", ent[4].VirtualAttributes);
            /* [5] untouched shared view: Valid=0, Shared=1 preserved! */
            CHECK((ent[5].VirtualAttributes & 1u) == 0u && ((ent[5].VirtualAttributes >> 15) & 1u) == 1u,
                  "H41-AC-03: remote untouched shared must be Valid=0 Shared=1 attrs=%#Ix", ent[5].VirtualAttributes);
            /* [6] NOACCESS shared view: Valid=0, Shared=1 preserved! */
            CHECK((ent[6].VirtualAttributes & 1u) == 0u && ((ent[6].VirtualAttributes >> 15) & 1u) == 1u,
                  "H41-AC-03: remote NOACCESS shared must be Valid=0 Shared=1 attrs=%#Ix", ent[6].VirtualAttributes);

            /* Also verify K32QueryWorkingSetEx routes cleanly to the same fixed path */
            PSAPI_WORKING_SET_EX_INFORMATION kws[2];
            memset(kws, 0, sizeof(kws));
            kws[0].VirtualAddress = (PVOID)(uintptr_t)(a_priv + 0 * 4096);
            kws[1].VirtualAddress = (PVOID)(uintptr_t)(a_priv + 1 * 4096);
            CHECK(QueryWorkingSetEx(hp, kws, sizeof(kws)) &&
                  kws[0].VirtualAttributes.Valid == 1 && kws[1].VirtualAttributes.Valid == 0,
                  "H41-AC-03: remote QueryWorkingSetEx touched=%u untouched=%u",
                  (unsigned)kws[0].VirtualAttributes.Valid, (unsigned)kws[1].VirtualAttributes.Valid);

            CloseHandle(hp);
        }
    }

    SetEvent(hEv);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hEv);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--child-wse") == 0)
        return run_child_wse(argv[2]);

    g_nt = GetModuleHandleA("ntdll.dll");
    CHECK(g_nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!g_nt) return 1;

    test_awe_and_partitions();
    test_local_working_set_cow();
    test_notify_multiple_keys_unwind();
    test_remote_working_set_ex();

    printf("test_h46_p1_vm_env_ntdll_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H46_P1_VM_ENV_NTDLL_1440 OK\n");
    return g_fail ? 1 : 0;
}
