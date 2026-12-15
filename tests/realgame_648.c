/* Wave 648 — AION 2 NCGuard thread StartAddress vs Win32StartAddress parity:
 *   1. SystemProcessInformation (5): StartAddress == ntdll!RtlUserThreadStart for both main and worker
 *      threads, with non-zero CreateTime (process + threads) and ContextSwitches >= 1.
 *   2. NtQueryInformationThread (ThreadQuerySetWin32StartAddress = 9): returns EXE PE entry point for
 *      main thread and worker proc for CreateThread worker, staying immutable after guest zeroes
 *      PEB->Ldr main-module EntryPoint.
 *   3. NtSetInformationThread (ThreadQuerySetWin32StartAddress = 9): updates kernel-side win32_start.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef LONG NTSTATUS;
#define ST_SUCCESS 0
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct {
    LONGLONG KernelTime, UserTime, CreateTime;
    ULONG WaitTime;
    void *StartAddress;
    HANDLE UniqueProcess, UniqueThread;
    LONG Priority, BasePriority;
    ULONG ContextSwitches, ThreadState, WaitReason, Reserved;
} STI_;
typedef struct {
    ULONG NextEntryOffset, NumberOfThreads;
    LONGLONG WorkingSetPrivateSize;
    ULONG HardFaultCount, NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LONGLONG CreateTime, UserTime, KernelTime;
    USTR_ ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId, InheritedFromUniqueProcessId;
    ULONG HandleCount, SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T VmCounters[12];
    ULONGLONG IoCounters[6];
} SPI_;
_Static_assert(sizeof(STI_) == (sizeof(void *) == 8 ? 0x50 : 0x40), "STI_ size");
_Static_assert(sizeof(SPI_) == (sizeof(void *) == 8 ? 0x100 : 0xB8), "SPI_ size");

typedef struct {
    NTSTATUS ExitStatus;
    void *PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PBI_;

typedef struct {
    LIST_ENTRY InLoadOrderLinks, InMemoryOrderLinks, InInitializationOrderLinks;
    PVOID DllBase, EntryPoint;
    ULONG SizeOfImage;
} LDR_ENTRY_;

typedef struct {
    ULONG Length;
    BOOLEAN Initialized;
    PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
} PEB_LDR_DATA_;

typedef NTSTATUS (WINAPI *pNtQSI)(int, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtQIT)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtSIT)(HANDLE, int, void *, ULONG);
typedef NTSTATUS (WINAPI *pNtQIP)(HANDLE, int, void *, ULONG, ULONG *);

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); g_fail++; } \
} while (0)

typedef struct { HANDLE ready, stop; } worker_ctx;
static DWORD WINAPI worker_proc(LPVOID arg)
{
    worker_ctx *c = (worker_ctx *)arg;
    SetEvent(c->ready);
    WaitForSingleObject(c->stop, 10000);
    return 0;
}

static void *pe_entry_point(HMODULE mod)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    return (void *)(base + nt->OptionalHeader.AddressOfEntryPoint);
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "ntdll handle");
    pNtQSI NtQuerySystemInformation = (pNtQSI)(void *)GetProcAddress(ntdll, "NtQuerySystemInformation");
    pNtQIT NtQueryInformationThread = (pNtQIT)(void *)GetProcAddress(ntdll, "NtQueryInformationThread");
    pNtSIT NtSetInformationThread   = (pNtSIT)(void *)GetProcAddress(ntdll, "NtSetInformationThread");
    pNtQIP NtQueryInformationProcess = (pNtQIP)(void *)GetProcAddress(ntdll, "NtQueryInformationProcess");
    void *rtl_start = (void *)GetProcAddress(ntdll, "RtlUserThreadStart");
    CHECK(NtQuerySystemInformation && NtQueryInformationThread && NtSetInformationThread &&
          NtQueryInformationProcess && rtl_start, "ntdll exports resolved");
    if (g_fail) return 1;

    HMODULE self_mod = GetModuleHandleA(NULL);
    void *exe_ep = pe_entry_point(self_mod);
    CHECK(exe_ep != NULL && exe_ep != rtl_start, "exe PE entry point distinct from RtlUserThreadStart");

    worker_ctx wc = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    DWORD wtid = 0;
    HANDLE hw = CreateThread(NULL, 0, worker_proc, &wc, 0, &wtid);
    CHECK(hw != NULL && wtid != 0, "worker CreateThread");
    CHECK(WaitForSingleObject(wc.ready, 5000) == WAIT_OBJECT_0, "worker ready");

    /* 1. SystemProcessInformation (5): StartAddress == RtlUserThreadStart, CreateTime != 0, ContextSwitches >= 1 */
    ULONG need = 0;
    NTSTATUS st = NtQuerySystemInformation(5, NULL, 0, &need);
    CHECK(st == ST_INFO_LENGTH_MISMATCH && need >= sizeof(SPI_) + 2 * sizeof(STI_), "SPI size query");
    BYTE *buf = (BYTE *)calloc(1, need + 8192);
    CHECK(buf != NULL, "SPI alloc");
    if (buf) {
        ULONG got = 0;
        st = NtQuerySystemInformation(5, buf, need + 8192, &got);
        CHECK(st == ST_SUCCESS && got > 0, "SPI query succeeded");
        DWORD mypid = GetCurrentProcessId(), mytid = GetCurrentThreadId();
        int saw_self = 0, saw_main = 0, saw_worker = 0;
        for (const BYTE *p = buf; ; ) {
            const SPI_ *sp = (const SPI_ *)p;
            if ((DWORD)(ULONG_PTR)sp->UniqueProcessId == mypid) {
                saw_self = 1;
                CHECK(sp->CreateTime != 0, "SPI process CreateTime non-zero");
                CHECK(sp->VmCounters[4] > 0 && sp->VmCounters[1] > 0 && sp->WorkingSetPrivateSize >= 0,
                      "SPI self WorkingSetSize/VirtualSize non-zero");
                const STI_ *ts = (const STI_ *)(p + sizeof(SPI_));
                for (ULONG i = 0; i < sp->NumberOfThreads; i++) {
                    DWORD tid = (DWORD)(ULONG_PTR)ts[i].UniqueThread;
                    if (tid == mytid) {
                        saw_main = 1;
                        CHECK(ts[i].StartAddress == rtl_start, "SPI main StartAddress == RtlUserThreadStart");
                        CHECK(ts[i].StartAddress != exe_ep, "SPI main StartAddress != exe_ep");
                        CHECK(ts[i].CreateTime != 0, "SPI main CreateTime non-zero");
                        CHECK(ts[i].ContextSwitches >= 1, "SPI main ContextSwitches >= 1");
                    } else if (tid == wtid) {
                        saw_worker = 1;
                        CHECK(ts[i].StartAddress == rtl_start, "SPI worker StartAddress == RtlUserThreadStart");
                        CHECK(ts[i].StartAddress != (void *)worker_proc, "SPI worker StartAddress != worker_proc");
                        CHECK(ts[i].CreateTime != 0, "SPI worker CreateTime non-zero");
                        CHECK(ts[i].ContextSwitches >= 1, "SPI worker ContextSwitches >= 1");
                    }
                }
                break;
            }
            if (!sp->NextEntryOffset) break;
            p += sp->NextEntryOffset;
        }
        CHECK(saw_self && saw_main && saw_worker, "SPI saw self process, main thread, and worker thread");
        free(buf);
    }

    /* 2. NtQueryInformationThread(cls=9): EXE EP for main, worker_proc for worker */
    void *main_w32 = NULL, *worker_w32 = NULL;
    CHECK(NtQueryInformationThread(GetCurrentThread(), 9, &main_w32, sizeof main_w32, NULL) == ST_SUCCESS,
          "QIT(9) main succeeded");
    CHECK(main_w32 == exe_ep, "QIT(9) main == exe PE entry point");
    CHECK(NtQueryInformationThread(hw, 9, &worker_w32, sizeof worker_w32, NULL) == ST_SUCCESS,
          "QIT(9) worker succeeded");
    CHECK(worker_w32 == (void *)worker_proc, "QIT(9) worker == worker_proc");

    /* 3. Immutability after guest zeroes PEB->Ldr main-module EntryPoint (AION 2 NCGuard pattern) */
    PBI_ pbi = {0};
    CHECK(NtQueryInformationProcess(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL) == ST_SUCCESS && pbi.PebBaseAddress,
          "NtQueryInformationProcess(PBI)");
    PEB_LDR_DATA_ *ldr = *(PEB_LDR_DATA_ **)((BYTE *)pbi.PebBaseAddress + (sizeof(void *) == 8 ? 0x18 : 0x0C));
    CHECK(ldr != NULL, "PEB->Ldr non-NULL");
    LDR_ENTRY_ *main_ldr = NULL;
    if (ldr) {
        LIST_ENTRY *head = &ldr->InLoadOrderModuleList;
        for (LIST_ENTRY *e = head->Flink; e && e != head; e = e->Flink) {
            LDR_ENTRY_ *le = (LDR_ENTRY_ *)((BYTE *)e - offsetof(LDR_ENTRY_, InLoadOrderLinks));
            if (le->DllBase == (PVOID)self_mod) { main_ldr = le; break; }
        }
    }
    CHECK(main_ldr != NULL, "found main module in PEB->Ldr");
    if (main_ldr) {
        PVOID orig_ep = main_ldr->EntryPoint;
        CHECK(orig_ep == exe_ep, "initial PEB->Ldr main EntryPoint == exe_ep");
        main_ldr->EntryPoint = NULL;
        void *after_zero = NULL;
        CHECK(NtQueryInformationThread(GetCurrentThread(), 9, &after_zero, sizeof after_zero, NULL) == ST_SUCCESS,
              "QIT(9) after PEB->Ldr EntryPoint=NULL succeeded");
        CHECK(after_zero == exe_ep, "QIT(9) stays exe_ep after guest zeroes PEB->Ldr EntryPoint");
        main_ldr->EntryPoint = orig_ep;
    }

    /* 4. NtSetInformationThread(cls=9) updates kernel-side Win32StartAddress */
    void *custom_sa = (void *)(uintptr_t)0x12345670u;
    void *queried_sa = NULL;
    CHECK(NtSetInformationThread(hw, 9, &custom_sa, sizeof custom_sa) == ST_SUCCESS, "SIT(9) succeeded");
    CHECK(NtQueryInformationThread(hw, 9, &queried_sa, sizeof queried_sa, NULL) == ST_SUCCESS &&
          queried_sa == custom_sa, "QIT(9) reflects SIT(9) update");

    SetEvent(wc.stop);
    WaitForSingleObject(hw, 5000);
    CloseHandle(hw);
    CloseHandle(wc.ready);
    CloseHandle(wc.stop);

    if (g_fail) {
        fprintf(stderr, "REALGAME_648 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("REALGAME_648 OK\n");
    return 0;
}
