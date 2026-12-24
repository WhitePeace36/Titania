/* Regression test for KEXT-REAP-32-1:
 * Bottom-up VM placement starts at vm_start (0x100000), keeping [0x10000, 0x100000)
 * unallocated for normal startup (g_process_heap, VirtualAlloc(NULL)) on both i386
 * and x64 (including TITANIA_ASLR=0), while preserving explicit VirtualAlloc(0x10000). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *pNtFreeVirtualMemory_t)(
    HANDLE ProcessHandle, void **BaseAddress, SIZE_T *RegionSize, ULONG FreeType);

static DWORD g_exp_tls_idx = TLS_OUT_OF_INDEXES;

static DWORD WINAPI reap_worker(void *arg)
{
    (void)arg;
    /* Touch an expansion TLS slot (>= 64) so TEB->TlsExpansionSlots is allocated from
     * g_process_heap and freed by reap_threads -> thread_free_memory -> tt_heap_free. */
    if (g_exp_tls_idx != TLS_OUT_OF_INDEXES) {
        if (!TlsSetValue(g_exp_tls_idx, (void *)(uintptr_t)0x12345))
            return 2;
        if (TlsGetValue(g_exp_tls_idx) != (void *)(uintptr_t)0x12345)
            return 3;
    }
    void *p = HeapAlloc(GetProcessHeap(), 0, 64);
    if (!p) return 4;
    HeapFree(GetProcessHeap(), 0, p);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 4 && strcmp(argv[1], "--child") == 0) {
        /* Touch 24 distinct small LFH size classes on g_process_heap so any shared bottom-up
         * VirtualAlloc pool would expand child's writable LFH slabs past parent's VirtualAlloc(NULL). */
        void *blks[24];
        HANDLE ph = GetProcessHeap();
        for (int i = 0; i < 24; i++)
            blks[i] = HeapAlloc(ph, 0, (SIZE_T)(16 + i * 48));
        HANDLE er = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[2]);
        HANDLE es = OpenEventA(SYNCHRONIZE, FALSE, argv[3]);
        if (er) { SetEvent(er); CloseHandle(er); }
        if (es) { WaitForSingleObject(es, 5000); CloseHandle(es); }
        for (int i = 0; i < 24; i++) if (blks[i]) HeapFree(ph, 0, blks[i]);
        return 0;
    }

    HANDLE heap = GetProcessHeap();
    CHECK((ULONG_PTR)heap >= 0x100000u,
          "GetProcessHeap()=%p must be >= 0x100000", (void *)heap);

    void *va = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(va != NULL && (ULONG_PTR)va >= 0x100000u,
          "VirtualAlloc(NULL, 64K)=%p must be >= 0x100000", va);
    if (va) CHECK(VirtualFree(va, 0, MEM_RELEASE), "VirtualFree(%p) failed", va);

    MEMORY_BASIC_INFORMATION mbi;
    ZeroMemory(&mbi, sizeof mbi);
    SIZE_T q = VirtualQuery((void *)(uintptr_t)0x10000u, &mbi, sizeof mbi);
    CHECK(q == sizeof mbi && mbi.State == MEM_FREE && mbi.RegionSize >= 0x10000u,
          "VirtualQuery(0x10000): q=%lu state=%#lx size=%#lx (want MEM_FREE)",
          (unsigned long)q, (unsigned long)mbi.State, (unsigned long)mbi.RegionSize);

    /* Allocate enough TLS indices to guarantee at least one expansion slot (>= 64). */
    DWORD slots[70];
    int nslots = 0;
    for (int i = 0; i < 70; i++) {
        DWORD idx = TlsAlloc();
        if (idx == TLS_OUT_OF_INDEXES) break;
        slots[nslots++] = idx;
        if (idx >= 64) { g_exp_tls_idx = idx; break; }
    }
    CHECK(g_exp_tls_idx != TLS_OUT_OF_INDEXES && g_exp_tls_idx >= 64,
          "failed to allocate expansion TLS slot (>=64), got %lu", (unsigned long)g_exp_tls_idx);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtFreeVirtualMemory_t pNtFree = nt
        ? (pNtFreeVirtualMemory_t)(void *)GetProcAddress(nt, "NtFreeVirtualMemory") : NULL;
    CHECK(pNtFree != NULL, "NtFreeVirtualMemory missing");
    if (pNtFree) {
        void *base = (void *)(uintptr_t)0x10000u;
        SIZE_T sz = 0;
        NTSTATUS_ st = pNtFree(GetCurrentProcess(), &base, &sz, MEM_RELEASE);
        CHECK(st == (NTSTATUS_)0xC00000A0,
              "NtFreeVirtualMemory(0x10000) returned %#lx, want STATUS_MEMORY_NOT_ALLOCATED (0xC00000A0)",
              (unsigned long)st);
    }

    /* Create/join two sequential threads so the second triggers reap_threads on the first
     * (freeing its TEB->TlsExpansionSlots back to g_process_heap). */
    for (int i = 0; i < 2; i++) {
        HANDLE th = CreateThread(NULL, 0, reap_worker, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread #%d failed (%lu)", i, (unsigned long)GetLastError());
        if (th) {
            DWORD w = WaitForSingleObject(th, 5000);
            DWORD ec = 99;
            GetExitCodeThread(th, &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 0,
                  "worker #%d w=%lu ec=%lu", i, (unsigned long)w, (unsigned long)ec);
            CloseHandle(th);
        }
    }

    for (int i = 0; i < nslots; i++) TlsFree(slots[i]);

    /* Explicit VirtualAlloc((void *)0x10000, ...) must still work. */
    void *low = VirtualAlloc((void *)(uintptr_t)0x10000u, 0x10000,
                             MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(low == (void *)(uintptr_t)0x10000u,
          "explicit VirtualAlloc(0x10000)=%p (err=%lu)", low, (unsigned long)GetLastError());
    if (low) {
        volatile unsigned char *b = (volatile unsigned char *)low;
        b[0] = 0x5A;
        b[0xFFFF] = 0xA5;
        CHECK(b[0] == 0x5A && b[0xFFFF] == 0xA5, "explicit 0x10000 RW mismatch");
        ZeroMemory(&mbi, sizeof mbi);
        CHECK(VirtualQuery(low, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_COMMIT,
              "VirtualQuery(explicit 0x10000) state=%#lx", (unsigned long)mbi.State);
        CHECK(VirtualFree(low, 0, MEM_RELEASE), "VirtualFree(0x10000) failed (%lu)",
              (unsigned long)GetLastError());
        ZeroMemory(&mbi, sizeof mbi);
        CHECK(VirtualQuery((void *)(uintptr_t)0x10000u, &mbi, sizeof mbi) == sizeof mbi &&
              mbi.State == MEM_FREE,
              "0x10000 not MEM_FREE after release (state=%#lx)", (unsigned long)mbi.State);
    }

    /* Parent VirtualAlloc(NULL) must not collide with child's process-heap LFH slabs
     * (wave_849 i386/TITANIA_ASLR=0 regression: WriteProcessMemory on limited handle must
     * return ERROR_NOACCESS instead of ERROR_ACCESS_DENIED on a colliding writable slab). */
    {
        WCHAR self_path[MAX_PATH];
        DWORD pid = GetCurrentProcessId();
        char er_name[64], es_name[64];
        snprintf(er_name, sizeof er_name, "Local\\vmstart1440_r_%lu", (unsigned long)pid);
        snprintf(es_name, sizeof es_name, "Local\\vmstart1440_s_%lu", (unsigned long)pid);
        HANDLE hEr = CreateEventA(NULL, TRUE, FALSE, er_name);
        HANDLE hEs = CreateEventA(NULL, TRUE, FALSE, es_name);
        CHECK(hEr && hEs, "collision child events");
        if (hEr && hEs && GetModuleFileNameW(NULL, self_path, MAX_PATH)) {
            WCHAR cmd[MAX_PATH + 160];
            swprintf(cmd, MAX_PATH + 160, L"\"%ls\" --child %hs %hs", self_path, er_name, es_name);
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            ZeroMemory(&si, sizeof si); si.cb = sizeof si;
            ZeroMemory(&pi, sizeof pi);
            BOOL spawned = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            CHECK(spawned, "spawn collision child (%lu)", (unsigned long)GetLastError());
            if (spawned) {
                CHECK(WaitForSingleObject(hEr, 5000) == WAIT_OBJECT_0, "child ready timeout");
                void *page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                CHECK(page != NULL && (ULONG_PTR)page >= 0x100000u, "parent page=%p", page);
                if (page) {
                    ZeroMemory(&mbi, sizeof mbi);
                    SIZE_T rq = VirtualQueryEx(pi.hProcess, page, &mbi, sizeof mbi);
                    CHECK(rq == sizeof mbi && mbi.State == MEM_FREE,
                          "child@page(%p) collided: rq=%lu state=%#lx prot=%#lx (want MEM_FREE)",
                          page, (unsigned long)rq, (unsigned long)mbi.State, (unsigned long)mbi.Protect);
                    HANDLE hLim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
                    CHECK(hLim != NULL, "OpenProcess(LIMITED) failed (%lu)", (unsigned long)GetLastError());
                    if (hLim) {
                        DWORD v = 42; SIZE_T nio = 0;
                        SetLastError(0);
                        BOOL wpm = WriteProcessMemory(hLim, page, &v, 4, &nio);
                        CHECK(!wpm && GetLastError() == ERROR_NOACCESS,
                              "WPM(hLim, %p) ok=%d gle=%lu (want 0/ERROR_NOACCESS=998)",
                              page, (int)wpm, (unsigned long)GetLastError());
                        CloseHandle(hLim);
                    }
                    VirtualFree(page, 0, MEM_RELEASE);
                }
                SetEvent(hEs);
                WaitForSingleObject(pi.hProcess, 5000);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
        if (hEr) CloseHandle(hEr);
        if (hEs) CloseHandle(hEs);
    }

    if (g_fail) {
        printf("TEST_VM_START_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_VM_START_1440 OK\n");
    return 0;
}
