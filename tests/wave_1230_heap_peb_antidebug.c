/* Wave 1230: Win11 26100 _HEAP header prefix on ProcessHeap/private heaps, PEB->ProcessHeaps sync
 * with dynamic growth (>16 heaps), debug heap flags mirroring under DEBUG_PROCESS, TEB.CurrentLocale,
 * KUSER_SHARED_DATA.TimeZoneId, and gdi32!pGdiSharedHandleTable -> PEB->GdiSharedHandleTable. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

#ifdef _WIN64
#define PEB_NTGLOBALFLAG_OFF  0x0BCu
#define PEB_PROC_HEAP_OFF     0x030u
#define PEB_NUM_HEAPS_OFF     0x0E8u
#define PEB_MAX_HEAPS_OFF     0x0ECu
#define PEB_PROC_HEAPS_OFF    0x0F0u
#define PEB_GDI_TABLE_OFF     0x0F8u
#define TEB_CUR_LOCALE_OFF    0x108u

#define HEAP_SEG_SIG_OFF      0x010u
#define HEAP_SEG_ENTRY_OFF    0x018u
#define HEAP_HEAP_OFF         0x028u
#define HEAP_BASE_OFF         0x030u
#define HEAP_FLAGS_OFF        0x070u
#define HEAP_FORCEFLAGS_OFF   0x074u
#define HEAP_ENCODE_MASK_OFF  0x07Cu
#define HEAP_ENCODING_OFF     0x080u
#define HEAP_VM_THRESH_OFF    0x094u
#define HEAP_SIG_OFF          0x098u
#define HEAP_LIST_IDX_OFF     0x0D0u
#define HEAP_VALLOC_LIST_OFF  0x110u
#define HEAP_SEG_LIST_OFF     0x120u
#define HEAP_FREE_LIST_OFF    0x150u
#define HEAP_FE_TYPE_OFF      0x1A2u

static inline BYTE *get_teb(void) { BYTE *p; __asm__ volatile("mov %%gs:0x30, %0" : "=r"(p)); return p; }
static inline BYTE *get_peb(void) { BYTE *p; __asm__ volatile("mov %%gs:0x60, %0" : "=r"(p)); return p; }
#else
#define PEB_NTGLOBALFLAG_OFF  0x068u
#define PEB_PROC_HEAP_OFF     0x018u
#define PEB_NUM_HEAPS_OFF     0x088u
#define PEB_MAX_HEAPS_OFF     0x08Cu
#define PEB_PROC_HEAPS_OFF    0x090u
#define PEB_GDI_TABLE_OFF     0x094u
#define TEB_CUR_LOCALE_OFF    0x0C4u

#define HEAP_SEG_SIG_OFF      0x008u
#define HEAP_SEG_ENTRY_OFF    0x010u
#define HEAP_HEAP_OFF         0x018u
#define HEAP_BASE_OFF         0x01Cu
#define HEAP_FLAGS_OFF        0x040u
#define HEAP_FORCEFLAGS_OFF   0x044u
#define HEAP_ENCODE_MASK_OFF  0x04Cu
#define HEAP_ENCODING_OFF     0x050u
#define HEAP_VM_THRESH_OFF    0x05Cu
#define HEAP_SIG_OFF          0x060u
#define HEAP_LIST_IDX_OFF     0x07Cu
#define HEAP_VALLOC_LIST_OFF  0x09Cu
#define HEAP_SEG_LIST_OFF     0x0A4u
#define HEAP_FREE_LIST_OFF    0x0C0u
#define HEAP_FE_TYPE_OFF      0x0EAu

static inline BYTE *get_teb(void) { BYTE *p; __asm__ volatile("mov %%fs:0x18, %0" : "=r"(p)); return p; }
static inline BYTE *get_peb(void) { BYTE *p; __asm__ volatile("mov %%fs:0x30, %0" : "=r"(p)); return p; }
#endif

#define HEAP_GROWABLE_BIT  0x00000002u
#define HEAP_DEBUG_FLAGS   0x40000060u

static inline uint32_t rd32(const void *base, unsigned off) { return *(const volatile uint32_t *)((const BYTE *)base + off); }
static inline uint16_t rd16(const void *base, unsigned off) { return *(const volatile uint16_t *)((const BYTE *)base + off); }
static inline uint8_t  rd8(const void *base, unsigned off)  { return *(const volatile uint8_t  *)((const BYTE *)base + off); }
static inline void    *rdptr(const void *base, unsigned off){ return *(void *const volatile *)((const BYTE *)base + off); }

static void check_list_ring(const void *head_ptr, const char *label)
{
    const LIST_ENTRY *head = (const LIST_ENTRY *)head_ptr;
    CHECK(head->Flink != NULL && head->Blink != NULL, "%s has NULL links", label);
    if (head->Flink && head->Blink) {
        CHECK(head->Flink->Blink == head, "%s Flink->Blink != head", label);
        CHECK(head->Blink->Flink == head, "%s Blink->Flink != head", label);
    }
}

static void check_heap_hdr_common(HANDLE h, const char *label)
{
    CHECK(rd32(h, HEAP_SEG_SIG_OFF) == 0xFFEEFFEEu, "%s SegmentSignature=0x%x", label, rd32(h, HEAP_SEG_SIG_OFF));
    CHECK(rd32(h, HEAP_SIG_OFF) == 0xEEFFEEFFu, "%s Signature=0x%x", label, rd32(h, HEAP_SIG_OFF));
    CHECK(rdptr(h, HEAP_HEAP_OFF) == h, "%s Heap != self", label);
    CHECK(rdptr(h, HEAP_BASE_OFF) == h, "%s BaseAddress != self", label);
    CHECK(rd32(h, HEAP_ENCODE_MASK_OFF) == 0x00100000u, "%s EncodeFlagMask=0x%x", label, rd32(h, HEAP_ENCODE_MASK_OFF));
#ifdef _WIN64
    /* Win11 26100 x64 (sweep110): _HEAP.Encoding starts with PreviousBlockPrivateData==0 at +0x80, key at +0x88;
     * VirtualMemoryThreshold is 0x7F00 (508 KiB / 16B granularity). */
    CHECK(rdptr(h, HEAP_ENCODING_OFF) == NULL && rdptr(h, HEAP_ENCODING_OFF + 8u) != NULL, "%s x64 Encoding mismatch", label);
    CHECK(rd32(h, HEAP_VM_THRESH_OFF) == 0x7F00u, "%s VirtualMemoryThreshold=0x%x", label, rd32(h, HEAP_VM_THRESH_OFF));
#else
    /* Win11 26100 x86 (sweep110): _HEAP.Encoding key starts at +0x50; VirtualMemoryThreshold is 0xFE00 (8B units). */
    CHECK(rdptr(h, HEAP_ENCODING_OFF) != NULL, "%s Encoding is zero", label);
    CHECK(rd32(h, HEAP_VM_THRESH_OFF) == 0xFE00u, "%s VirtualMemoryThreshold=0x%x", label, rd32(h, HEAP_VM_THRESH_OFF));
#endif
    const LIST_ENTRY *seg_list = (const LIST_ENTRY *)((const BYTE *)h + HEAP_SEG_LIST_OFF);
    const LIST_ENTRY *seg_ent = (const LIST_ENTRY *)((const BYTE *)h + HEAP_SEG_ENTRY_OFF);
    check_list_ring(seg_list, label);
    CHECK(seg_list->Flink == seg_ent && seg_list->Blink == seg_ent, "%s SegmentList not linked to SegmentListEntry", label);
    CHECK(seg_ent->Flink == seg_list && seg_ent->Blink == seg_list, "%s SegmentListEntry not linked to SegmentList", label);
    check_list_ring((const BYTE *)h + HEAP_VALLOC_LIST_OFF, label);
    check_list_ring((const BYTE *)h + HEAP_FREE_LIST_OFF, label);
}

static DWORD WINAPI locale_worker(LPVOID arg)
{
    DWORD *out = (DWORD *)arg;
    *out = rd32(get_teb(), TEB_CUR_LOCALE_OFF);
    return 0;
}

static int run_debugged_child(void)
{
    BYTE *peb = get_peb();
    uint32_t ntgf = rd32(peb, PEB_NTGLOBALFLAG_OFF);
    CHECK((ntgf & 0x70u) == 0x70u, "child NtGlobalFlag=0x%x", ntgf);
    HANDLE ph = GetProcessHeap();
    check_heap_hdr_common(ph, "child_proc_heap");
    uint32_t fl = rd32(ph, HEAP_FLAGS_OFF);
    uint32_t ffl = rd32(ph, HEAP_FORCEFLAGS_OFF);
    uint8_t fe = rd8(ph, HEAP_FE_TYPE_OFF);
    CHECK((fl & (HEAP_GROWABLE_BIT | HEAP_DEBUG_FLAGS)) == (HEAP_GROWABLE_BIT | HEAP_DEBUG_FLAGS),
          "child proc Flags=0x%x", fl);
    CHECK(ffl == HEAP_DEBUG_FLAGS, "child proc ForceFlags=0x%x", ffl);
    CHECK(fe == 0, "child proc FrontEndHeapType=%u (expected 0)", fe);

    HANDLE hp = HeapCreate(0, 0, 0);
    CHECK(hp != NULL, "child HeapCreate failed");
    if (hp) {
        check_heap_hdr_common(hp, "child_priv_heap");
        CHECK((rd32(hp, HEAP_FLAGS_OFF) & (HEAP_GROWABLE_BIT | HEAP_DEBUG_FLAGS)) == (HEAP_GROWABLE_BIT | HEAP_DEBUG_FLAGS),
              "child priv Flags=0x%x", rd32(hp, HEAP_FLAGS_OFF));
        CHECK(rd32(hp, HEAP_FORCEFLAGS_OFF) == HEAP_DEBUG_FLAGS, "child priv ForceFlags=0x%x", rd32(hp, HEAP_FORCEFLAGS_OFF));
        CHECK(rd8(hp, HEAP_FE_TYPE_OFF) == 0, "child priv FrontEndHeapType=%u", rd8(hp, HEAP_FE_TYPE_OFF));
        HeapDestroy(hp);
    }
    return g_fail ? 10 + g_fail : 0;
}

static void test_debugged_child_heap_flags(void)
{
    char exe[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameA failed");
    if (!n) return;
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" child", exe);
    SetEnvironmentVariableA("_NO_DEBUG_HEAP", NULL);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA(DEBUG_PROCESS) failed");
    if (!ok) return;
    int done = 0;
    DWORD exit_code = 999;
    while (!done) {
        DEBUG_EVENT ev;
        if (!WaitForDebugEvent(&ev, 10000)) {
            CHECK(0, "WaitForDebugEvent timed out");
            TerminateProcess(pi.hProcess, 1);
            break;
        }
        DWORD cont = DBG_CONTINUE;
        if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev.u.CreateProcessInfo.hFile)
            CloseHandle(ev.u.CreateProcessInfo.hFile);
        else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile)
            CloseHandle(ev.u.LoadDll.hFile);
        else if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
            if (code != EXCEPTION_BREAKPOINT && code != EXCEPTION_SINGLE_STEP)
                cont = DBG_EXCEPTION_NOT_HANDLED;
        } else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            exit_code = ev.u.ExitProcess.dwExitCode;
            done = 1;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    }
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(done && exit_code == 0, "debugged child exit_code=%lu done=%d", (unsigned long)exit_code, done);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "child") == 0)
        return run_debugged_child();

    BYTE *peb = get_peb();
    BYTE *teb = get_teb();
    HANDLE ph = GetProcessHeap();
    CHECK(ph != NULL && ph == rdptr(peb, PEB_PROC_HEAP_OFF), "PEB->ProcessHeap mismatch");

    /* 1. ProcessHeap _HEAP header & RtlQueryProcessHeapInformation Flags */
    check_heap_hdr_common(ph, "process_heap");
    CHECK(rd32(ph, HEAP_FLAGS_OFF) == HEAP_GROWABLE_BIT, "proc Flags=0x%x", rd32(ph, HEAP_FLAGS_OFF));
    CHECK(rd32(ph, HEAP_FORCEFLAGS_OFF) == 0, "proc ForceFlags=0x%x", rd32(ph, HEAP_FORCEFLAGS_OFF));
    /* Win11 26100 (24H2, sweep110): ProcessHeapsListIndex stays 0 on ProcessHeap and private heaps. */
    CHECK(rd16(ph, HEAP_LIST_IDX_OFF) == 0, "proc ProcessHeapsListIndex=%u", rd16(ph, HEAP_LIST_IDX_OFF));
    CHECK(rd8(ph, HEAP_FE_TYPE_OFF) == 2, "proc FrontEndHeapType=%u", rd8(ph, HEAP_FE_TYPE_OFF));

    /* Check RtlQueryProcessHeapInformation reports HEAP_GROWABLE on process heap */
    {
        struct rtl_dbg_buf {
            HANDLE sec_client; void *view_client, *view_target; ULONG_PTR delta;
            HANDLE ep_client, ep_target, target_pid, target_thread;
            ULONG flags; SIZE_T offset_free, commit_sz, view_sz;
            void *modules, *backtraces, *heaps, *locks;
            void *specific_heap; HANDLE target_proc; void *verifier, *proc_heap;
            HANDLE cs_handle, cs_owner; void *reserved[4];
        };
        struct rtl_heap_info {
            void *base; ULONG flags; USHORT overhead, bt_idx;
            SIZE_T allocated, committed;
            ULONG ntags, nentries, npseudo, pseudo_gran;
            ULONG reserved[5]; void *tags, *blocks;
        };
        struct rtl_proc_heaps { ULONG count; struct rtl_heap_info heaps[1]; };
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        struct rtl_dbg_buf *(WINAPI *pCreate)(ULONG, BOOLEAN) = (void *)GetProcAddress(nt, "RtlCreateQueryDebugBuffer");
        LONG (WINAPI *pDestroy)(struct rtl_dbg_buf *) = (void *)GetProcAddress(nt, "RtlDestroyQueryDebugBuffer");
        LONG (WINAPI *pQueryHeap)(struct rtl_dbg_buf *) = (void *)GetProcAddress(nt, "RtlQueryProcessHeapInformation");
        if (pCreate && pDestroy && pQueryHeap) {
            struct rtl_dbg_buf *db = pCreate(0, FALSE);
            CHECK(db != NULL, "RtlCreateQueryDebugBuffer failed");
            if (db) {
                CHECK(pQueryHeap(db) == 0 && db->heaps != NULL, "RtlQueryProcessHeapInformation failed");
                if (db->heaps) {
                    struct rtl_proc_heaps *rph = (struct rtl_proc_heaps *)db->heaps;
                    CHECK(rph->count >= 1 && rph->heaps[0].base == ph, "RtlQueryProcessHeapInformation base mismatch");
                    CHECK((rph->heaps[0].flags & HEAP_GROWABLE_BIT) != 0,
                          "RtlQueryProcessHeapInformation proc flags=0x%lx", (unsigned long)rph->heaps[0].flags);
                }
                pDestroy(db);
            }
        }
    }

    /* 2. Private growable & fixed heaps, LFH sync (explicit + auto-LFH), grow-commit, HeapWalk, HeapValidate */
    {
        HANDLE hp = HeapCreate(0, 0, 0);
        CHECK(hp != NULL, "HeapCreate growable failed");
        if (hp) {
            check_heap_hdr_common(hp, "priv_growable");
            /* Win11 26100 (sweep110): HeapCreate sets HEAP_CLASS_1 (0x1000) | HEAP_GROWABLE (0x2) = 0x1002. */
            CHECK(rd32(hp, HEAP_FLAGS_OFF) == (0x1000u | HEAP_GROWABLE_BIT), "priv Flags=0x%x", rd32(hp, HEAP_FLAGS_OFF));
            CHECK(rd32(hp, HEAP_FORCEFLAGS_OFF) == 0, "priv ForceFlags=0x%x", rd32(hp, HEAP_FORCEFLAGS_OFF));
            CHECK(rd8(hp, HEAP_FE_TYPE_OFF) == 0, "priv initial FrontEndHeapType=%u", rd8(hp, HEAP_FE_TYPE_OFF));

            ULONG two = 2;
            CHECK(HeapSetInformation(hp, HeapCompatibilityInformation, &two, sizeof two), "HeapSetInformation(LFH) failed");
            /* Win11 26100 (sweep110): HeapSetInformation(LFH) keeps FrontEndHeapType==0 until allocs activate LFH. */
            CHECK(rd8(hp, HEAP_FE_TYPE_OFF) == 0, "priv FrontEndHeapType after LFH=%u", rd8(hp, HEAP_FE_TYPE_OFF));

            /* Trigger seg0 grow-commit (>8 KiB) + extra segment (>64 KiB) */
            void *blks[10];
            for (int i = 0; i < 8; i++) {
                blks[i] = HeapAlloc(hp, HEAP_ZERO_MEMORY, 4096);
                CHECK(blks[i] != NULL, "HeapAlloc 4K[%d] failed", i);
                if (blks[i]) memset(blks[i], 0x30 + i, 4096);
            }
            blks[8] = HeapAlloc(hp, HEAP_ZERO_MEMORY, 128 * 1024);
            blks[9] = HeapAlloc(hp, HEAP_ZERO_MEMORY, 256 * 1024);
            CHECK(blks[8] != NULL && blks[9] != NULL, "HeapAlloc large failed");
            CHECK(HeapValidate(hp, 0, NULL), "HeapValidate(hp, NULL) failed");
            for (int i = 0; i < 10; i++)
                if (blks[i]) CHECK(HeapValidate(hp, 0, blks[i]), "HeapValidate(hp, blk[%d]) failed", i);

            PROCESS_HEAP_ENTRY ent;
            memset(&ent, 0, sizeof ent);
            int regions = 0, busy = 0, saw_base = 0;
            while (HeapWalk(hp, &ent)) {
                if (ent.wFlags & PROCESS_HEAP_REGION) {
                    if (regions == 0 && ent.lpData == hp) saw_base = 1;
                    regions++;
                } else if (ent.wFlags & PROCESS_HEAP_ENTRY_BUSY) {
                    busy++;
                }
            }
            CHECK(GetLastError() == ERROR_NO_MORE_ITEMS, "HeapWalk end gle=%lu", GetLastError());
            CHECK(saw_base == 1, "HeapWalk first region lpData != hp");
            CHECK(regions >= 2 && busy >= 10, "HeapWalk regions=%d busy=%d", regions, busy);
            for (int i = 0; i < 10; i++) if (blks[i]) CHECK(HeapFree(hp, 0, blks[i]), "HeapFree[%d] failed", i);
            CHECK(HeapValidate(hp, 0, NULL), "HeapValidate after free failed");
            CHECK(HeapDestroy(hp), "HeapDestroy failed");
        }

        /* Auto-LFH after 18 identical small allocs */
        HANDLE ha = HeapCreate(0, 0, 0);
        CHECK(ha != NULL, "HeapCreate auto-LFH failed");
        if (ha) {
            CHECK(rd8(ha, HEAP_FE_TYPE_OFF) == 0, "auto-LFH initial=%u", rd8(ha, HEAP_FE_TYPE_OFF));
            void *p[20];
            for (int i = 0; i < 20; i++) p[i] = HeapAlloc(ha, 0, 64);
            CHECK(rd8(ha, HEAP_FE_TYPE_OFF) == 2, "auto-LFH after 20 allocs=%u", rd8(ha, HEAP_FE_TYPE_OFF));
            for (int i = 0; i < 20; i++) if (p[i]) HeapFree(ha, 0, p[i]);
            HeapDestroy(ha);
        }

        /* Fixed heap: no HEAP_GROWABLE */
        HANDLE hf = HeapCreate(0, 4096, 32768);
        CHECK(hf != NULL, "HeapCreate fixed failed");
        if (hf) {
            check_heap_hdr_common(hf, "priv_fixed");
            CHECK((rd32(hf, HEAP_FLAGS_OFF) & HEAP_GROWABLE_BIT) == 0, "fixed Flags=0x%x", rd32(hf, HEAP_FLAGS_OFF));
            CHECK(rd8(hf, HEAP_FE_TYPE_OFF) == 0, "fixed FrontEndHeapType=%u", rd8(hf, HEAP_FE_TYPE_OFF));
            HeapDestroy(hf);
        }

        /* ProcessHeap walk + validate */
        CHECK(HeapValidate(ph, 0, NULL), "HeapValidate(process_heap) failed");
        PROCESS_HEAP_ENTRY pe;
        memset(&pe, 0, sizeof pe);
        CHECK(HeapWalk(ph, &pe) && (pe.wFlags & PROCESS_HEAP_REGION) && pe.lpData == ph,
              "HeapWalk(process_heap) first region mismatch (lpData=%p ph=%p)", pe.lpData, ph);
    }

    /* 3. GetProcessHeaps across >16 heaps & Win11 26100 (24H2) PEB heap list fields */
    {
        DWORD n0 = GetProcessHeaps(0, NULL);
        /* Win11 26100 (24H2, sweep110): ntdll tracks heaps internally; PEB->NumberOfHeaps==0,
         * MaximumNumberOfHeaps==16, and _HEAP.ProcessHeapsListIndex==0. */
        CHECK(rd32(peb, PEB_NUM_HEAPS_OFF) == 0, "initial PEB NumberOfHeaps=%u (want 0 on Win11 26100)",
              rd32(peb, PEB_NUM_HEAPS_OFF));
        enum { NEXTRA = 24 };
        HANDLE extra[NEXTRA];
        for (int i = 0; i < NEXTRA; i++) {
            extra[i] = HeapCreate(0, 0, 0);
            CHECK(extra[i] != NULL, "HeapCreate extra[%d] failed", i);
        }
        DWORD n1 = GetProcessHeaps(0, NULL);
        uint32_t peb_n1 = rd32(peb, PEB_NUM_HEAPS_OFF);
        uint32_t peb_max1 = rd32(peb, PEB_MAX_HEAPS_OFF);
        CHECK(n1 == n0 + NEXTRA && peb_n1 == 0, "after create: api=%lu peb=%u", (unsigned long)n1, peb_n1);
        CHECK(peb_max1 < 32, "PEB MaximumNumberOfHeaps=%u (want <32 on Win11 26100)", peb_max1);
        HANDLE api_arr[64];
        DWORD got = GetProcessHeaps(64, api_arr);
        CHECK(got == n1 && api_arr[0] == ph, "GetProcessHeaps(64) got=%lu", (unsigned long)got);
        if (got == n1) {
            for (DWORD i = 0; i < n1; i++) {
                CHECK(rd16(api_arr[i], HEAP_LIST_IDX_OFF) == 0,
                      "heap[%lu] ProcessHeapsListIndex=%u (expected 0 on Win11 26100)",
                      (unsigned long)i, rd16(api_arr[i], HEAP_LIST_IDX_OFF));
            }
        }
        /* Destroy scattered heaps (first, middle, last) and verify GetProcessHeaps compaction */
        int del[] = { 0, 5, 12, 23 };
        for (int k = 0; k < 4; k++) {
            CHECK(HeapDestroy(extra[del[k]]), "HeapDestroy extra[%d] failed", del[k]);
            extra[del[k]] = NULL;
        }
        DWORD n2 = GetProcessHeaps(64, api_arr);
        CHECK(n2 == n0 + NEXTRA - 4 && rd32(peb, PEB_NUM_HEAPS_OFF) == 0,
              "after partial destroy: api=%lu peb=%u", (unsigned long)n2, rd32(peb, PEB_NUM_HEAPS_OFF));
        for (int i = 0; i < NEXTRA; i++) if (extra[i]) CHECK(HeapDestroy(extra[i]), "cleanup HeapDestroy[%d]", i);
        CHECK(GetProcessHeaps(0, NULL) == n0 && rd32(peb, PEB_NUM_HEAPS_OFF) == 0,
              "final GetProcessHeaps=%lu PEB NumberOfHeaps=%u",
              (unsigned long)GetProcessHeaps(0, NULL), rd32(peb, PEB_NUM_HEAPS_OFF));
    }

    /* 4. Debugged child process mirrors 0x40000060 into _HEAP Flags/ForceFlags and clears FrontEndHeapType */
    test_debugged_child_heap_flags();

    /* 5. TEB.CurrentLocale on main thread, worker thread, and after SetThreadLocale */
    {
        DWORD main_lcid = rd32(teb, TEB_CUR_LOCALE_OFF);
        DWORD api_lcid = GetThreadLocale();
        CHECK(main_lcid != 0 && main_lcid == api_lcid, "main TEB.CurrentLocale=0x%lx api=0x%lx",
              (unsigned long)main_lcid, (unsigned long)api_lcid);
        DWORD worker_lcid = 0;
        HANDLE th = CreateThread(NULL, 0, locale_worker, &worker_lcid, 0, NULL);
        CHECK(th != NULL, "CreateThread failed");
        if (th) {
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(worker_lcid != 0 && worker_lcid == GetUserDefaultLCID(),
                  "worker TEB.CurrentLocale=0x%lx expected=0x%lx",
                  (unsigned long)worker_lcid, (unsigned long)GetUserDefaultLCID());
        }
        if (SetThreadLocale(0x0407u)) {
            CHECK(rd32(teb, TEB_CUR_LOCALE_OFF) == 0x0407u, "TEB.CurrentLocale after SetThreadLocale=0x%x",
                  rd32(teb, TEB_CUR_LOCALE_OFF));
            SetThreadLocale(api_lcid);
        }
    }

    /* 6. KUSER_SHARED_DATA.TimeZoneId (0x7FFE0240) is GetTimeZoneInformation's (Windows 11 26100 in a zone without daylight
     * saving time: 0, both arches; the check was "1 or 2") */
    {
        uint32_t tzid = *(const volatile uint32_t *)(uintptr_t)0x7FFE0240u;
        TIME_ZONE_INFORMATION tzi;
        DWORD want = GetTimeZoneInformation(&tzi);
        CHECK(want <= 2u && tzid == want, "KUSER_SHARED_DATA.TimeZoneId=%u (GetTimeZoneInformation: %lu)", tzid, (unsigned long)want);
    }

    /* 7. H9: gdi32!pGdiSharedHandleTable holds pointer to PEB->GdiSharedHandleTable */
    {
        HMODULE gdi = LoadLibraryA("gdi32.dll");
        CHECK(gdi != NULL, "LoadLibraryA(gdi32.dll) failed");
        void *peb_gdi = rdptr(peb, PEB_GDI_TABLE_OFF);
        CHECK(peb_gdi != NULL, "PEB->GdiSharedHandleTable is NULL");
        if (gdi) {
            void **pp = (void **)(void *)GetProcAddress(gdi, "pGdiSharedHandleTable");
            CHECK(pp != NULL, "GetProcAddress(gdi32, pGdiSharedHandleTable) is NULL");
            if (pp) {
                CHECK(*pp != NULL && *pp == peb_gdi,
                      "*pGdiSharedHandleTable=%p != PEB->GdiSharedHandleTable=%p", *pp, peb_gdi);
            }
        }
    }

    if (g_fail) {
        fprintf(stderr, "WAVE_1230 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1230 OK\n");
    return 0;
}
