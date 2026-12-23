/*
 * Wave 1209 (Black Ops 4 / Anti-Cheat Host-VMA & Internal-mmap Hiding):
 *   a) x64: VirtualQuery right below NtCurrentTeb() returns MEM_FREE (THREAD_BLOCK syscall/altstack hidden),
 *      VirtualProtect on it fails, while VirtualQuery(NtCurrentTeb()) still returns MEM_COMMIT.
 *      x86: Windows' layout: the TEB lies in one large region, committed from teb-4000h on, reserved below.
 *   b) Full user address-space VirtualQuery walk finds:
 *      - ZERO unexpected MEM_MAPPED host files (/etc/ld.so.cache, locale-archive, shader caches, etc.)
 *      - ZERO non-guest PAGE_EXECUTE* non-MEM_IMAGE regions (Mesa/LLVM/libffi JIT slabs, host exec VMAs)
 *      - ZERO leaked THREAD_BLOCK / internal runtime tables before and after 48 worker threads
 *        exercising SEH/VEH exceptions, GlobalAlloc(GMEM_MOVEABLE), MEM_WRITE_WATCH, and HeapCreate/Destroy
 *        (also exercising lock-free tt_vm_unhide_range slot reuse past the 16-entry THREAD_BLOCK pool).
 *   c) Guest-visible VirtualAlloc + VirtualProtect, MapViewOfFile, HeapCreate(HEAP_CREATE_ENABLE_EXECUTE),
 *      LOAD_LIBRARY_AS_DATAFILE, and 0x7FFE0000 KUSER RO page still report exact Windows State/Protect/Type.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

#ifdef _WIN64
#define THREAD_HIDDEN_SZ 0x51000u   /* SYSSTACK_GUARD(0x1000) + SYSSTACK_SIZE(0x40000) + ALTSTACK_SIZE(0x10000) */
#else
#define THREAD_HIDDEN_SZ 0x10000u   /* ALTSTACK_SIZE(0x10000) */
#endif

static volatile LONG g_veh_hits;
static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0001209u) {
        InterlockedIncrement(&g_veh_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void check_teb_and_hidden_prefix(const char *who)
{
    uintptr_t teb = (uintptr_t)NtCurrentTeb();
    MEMORY_BASIC_INFORMATION m;

    /* TEB itself MUST remain visible as MEM_COMMIT PAGE_READWRITE MEM_PRIVATE. */
    memset(&m, 0, sizeof m);
    CHECK(VirtualQuery((const void *)teb, &m, sizeof m) == sizeof m);
    CHECK(m.State == MEM_COMMIT);
    CHECK(m.Protect == PAGE_READWRITE);
    CHECK(m.Type == MEM_PRIVATE);
    CHECK((uintptr_t)m.BaseAddress == teb);
#ifndef _WIN64
    /* Windows 11 26100 x86, sweep264 q1440.teb.*: all TEBs lie in one reserved region that starts far below them; teb-4000h
     * to teb+2000h (the 64-bit TEB is at teb-2000h) is committed and can be protected, teb-10000h to teb-4000h is reserved. (This expected a region that starts
     * at the TEB with free memory below it.) */
    const void *region = m.AllocationBase;
    CHECK((uintptr_t)region < teb - 0x10000u && m.AllocationProtect == PAGE_READWRITE);
    static const struct { uintptr_t off; DWORD state, protect; SIZE_T size; } below[] = {
        { 0x1000u, MEM_COMMIT, PAGE_READWRITE, 0x3000u }, { 0x2000u, MEM_COMMIT, PAGE_READWRITE, 0x4000u },
        { 0x3000u, MEM_COMMIT, PAGE_READWRITE, 0x5000u }, { 0x10000u, MEM_RESERVE, 0, 0xC000u },
    };
    for (size_t i = 0; i < sizeof(below) / sizeof(below[0]); i++) {
        memset(&m, 0, sizeof m);
        CHECK(VirtualQuery((const void *)(teb - below[i].off), &m, sizeof m) == sizeof m);
        if (m.State != below[i].state || m.Protect != below[i].protect || m.Type != MEM_PRIVATE || m.AllocationBase != region ||
            (uintptr_t)m.BaseAddress != teb - below[i].off || m.RegionSize != below[i].size) {
            printf("FAIL %s: teb-%#zx st=%#lx prot=%#lx type=%#lx base=%p alloc=%p sz=%#zx\n", who, (size_t)below[i].off,
                   (unsigned long)m.State, (unsigned long)m.Protect, (unsigned long)m.Type, m.BaseAddress, m.AllocationBase, (size_t)m.RegionSize);
            fails++;
        }
    }
    DWORD prev = 0;
    CHECK(VirtualProtect((void *)(teb - 0x1000u), 0x1000u, PAGE_READWRITE, &prev) && prev == PAGE_READWRITE);
#else
    /* x64: Windows has the one region there too (sweep264); these lines change together with Titania's layout (CORE-9) */
    CHECK((uintptr_t)m.AllocationBase == teb);

    /* Hidden prefix below TEB MUST report MEM_FREE and reject VirtualProtect. */
    static const uintptr_t offs[] = {
        0x1000u,
        0x10000u,
        0x40000u,
    };
    for (size_t i = 0; i < sizeof(offs) / sizeof(offs[0]); i++) {
        uintptr_t p = teb - offs[i];
        memset(&m, 0, sizeof m);
        CHECK(VirtualQuery((const void *)p, &m, sizeof m) == sizeof m);
        if (m.State != MEM_FREE || m.AllocationBase != NULL || m.Type != 0) {
            printf("FAIL %s: teb-%#zx (%p) st=%#lx prot=%#lx type=%#lx base=%p alloc=%p sz=%#zx\n",
                   who, (size_t)offs[i], (void *)p, (unsigned long)m.State, (unsigned long)m.Protect,
                   (unsigned long)m.Type, m.BaseAddress, m.AllocationBase, (size_t)m.RegionSize);
            fails++;
        }
        /* Free region starting inside [teb - THREAD_HIDDEN_SZ, teb) must end at TEB. */
        CHECK((uintptr_t)m.BaseAddress + (uintptr_t)m.RegionSize == teb);
    }

    DWORD old = 0;
    CHECK(!VirtualProtect((void *)(teb - 0x1000u), 0x1000u, PAGE_READWRITE, &old));
#endif
}

struct worker_info {
    uintptr_t blk_lo;
    uintptr_t blk_hi;
    int bad;
};

static DWORD WINAPI worker_fn(LPVOID arg)
{
    struct worker_info *wi = (struct worker_info *)arg;
    uintptr_t teb = (uintptr_t)NtCurrentTeb();
    wi->blk_lo = teb - THREAD_HIDDEN_SZ;
    wi->blk_hi = teb;

    MEMORY_BASIC_INFORMATION m;
    memset(&m, 0, sizeof m);
    if (VirtualQuery((const void *)(teb - 0x1000u), &m, sizeof m) != sizeof m || m.State != (sizeof(void *) == 8 ? MEM_FREE : MEM_COMMIT))   /* x86: sweep264 q1440.teb.thread */
        wi->bad++;
    memset(&m, 0, sizeof m);
    if (VirtualQuery((const void *)teb, &m, sizeof m) != sizeof m || m.State != MEM_COMMIT)
        wi->bad++;

    /* Exercise GlobalAlloc(GMEM_MOVEABLE) -> mem_entry_new hidden table. */
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 128);
    if (hg) {
        void *gp = GlobalLock(hg);
        if (gp) {
            memset(gp, 0x5A, 128);
            GlobalUnlock(hg);
        } else {
            wi->bad++;
        }
        GlobalFree(hg);
    } else {
        wi->bad++;
    }

    /* Exercise private HeapCreate/HeapAlloc/HeapDestroy + process heap small allocs (LFH). */
    HANDLE hp = HeapCreate(0, 0x1000, 0);
    if (hp) {
        void *b = HeapAlloc(hp, HEAP_ZERO_MEMORY, 64);
        if (b) HeapFree(hp, 0, b);
        else wi->bad++;
        HeapDestroy(hp);
    } else {
        wi->bad++;
    }
    void *pb = HeapAlloc(GetProcessHeap(), 0, 48);
    if (pb) HeapFree(GetProcessHeap(), 0, pb);

    /* Exercise MEM_WRITE_WATCH -> tt_write_watch_add hidden table. */
    BYTE *ww = (BYTE *)VirtualAlloc(NULL, 0x4000, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (ww) {
        ww[0] = 1;
        ww[0x2000] = 2;
        void *addrs[8];
        ULONG_PTR cnt = 8;
        DWORD gran = 0;
        if (GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww, 0x4000, addrs, &cnt, &gran) != 0 || cnt < 2)
            wi->bad++;
        VirtualFree(ww, 0, MEM_RELEASE);
    }

    /* Exercise exception dispatch on this thread. */
    RaiseException(0xE0001209u, 0, 0, NULL);
    return 0;
}

static void walk_clean_address_space(const char *phase, uintptr_t main_teb, uintptr_t api_set_map)
{
    SYSTEM_INFO si;
    memset(&si, 0, sizeof si);
    GetSystemInfo(&si);
    uintptr_t max_addr = (uintptr_t)si.lpMaximumApplicationAddress;

    int mapped_cnt = 0;
    int exec_non_img_cnt = 0;
    int saw_kuser = 0;
    int saw_main_teb = 0;
    int saw_api_set = 0;
    int leaked_main_prefix = 0;

    uintptr_t cur = 0;
    int steps = 0;
    while (cur < max_addr && steps < 200000) {
        MEMORY_BASIC_INFORMATION m;
        memset(&m, 0, sizeof m);
        SIZE_T r = VirtualQuery((const void *)cur, &m, sizeof m);
        if (r != sizeof m || !m.RegionSize) break;
        uintptr_t lo = (uintptr_t)m.BaseAddress;
        uintptr_t hi = lo + (uintptr_t)m.RegionSize;
        if (hi <= cur) break;

        if (m.State != MEM_FREE) {
            if (m.Type == MEM_MAPPED) {
                if (api_set_map && (uintptr_t)m.AllocationBase == api_set_map && m.Protect == PAGE_READONLY) {
                    saw_api_set = 1;
                } else {
                    printf("FAIL [%s]: unexpected MEM_MAPPED at %p..%p (alloc=%p st=%#lx prot=%#lx)\n",
                           phase, (void *)lo, (void *)hi, m.AllocationBase,
                           (unsigned long)m.State, (unsigned long)m.Protect);
                    mapped_cnt++;
                }
            }
            if (m.Type != MEM_IMAGE && (((m.Protect | m.AllocationProtect) & 0xF0u) != 0)) {
                printf("FAIL [%s]: unexpected exec non-MEM_IMAGE at %p..%p (alloc=%p st=%#lx prot=%#lx aprot=%#lx type=%#lx)\n",
                       phase, (void *)lo, (void *)hi, m.AllocationBase,
                       (unsigned long)m.State, (unsigned long)m.Protect,
                       (unsigned long)m.AllocationProtect, (unsigned long)m.Type);
                exec_non_img_cnt++;
            }
            if (lo == (uintptr_t)0x7FFE0000u && m.RegionSize == 0x1000u &&
                m.State == MEM_COMMIT && m.Protect == PAGE_READONLY && m.Type == MEM_PRIVATE) {
                saw_kuser = 1;
            }
            if (main_teb >= lo && main_teb < hi && m.State == MEM_COMMIT) {
                saw_main_teb = 1;
            }
            /* x86: committed from teb-4000h on, reserved below (sweep264 q1440.teb.main_thread) */
            if (sizeof(void *) == 8 ? lo < main_teb && hi > main_teb - THREAD_HIDDEN_SZ
                                    : m.State == MEM_COMMIT && lo < main_teb - 0x4000u && hi > main_teb - THREAD_HIDDEN_SZ) {
                printf("FAIL [%s]: main THREAD_BLOCK hidden prefix leaked at %p..%p (teb=%p)\n",
                       phase, (void *)lo, (void *)hi, (void *)main_teb);
                leaked_main_prefix++;
            }
        }
        cur = hi;
        steps++;
    }

    CHECK(steps < 200000);
    CHECK(mapped_cnt == 0);
    CHECK(exec_non_img_cnt == 0);
    CHECK(saw_kuser == 1);
    CHECK(saw_main_teb == 1);
    if (api_set_map) CHECK(saw_api_set == 1);
    CHECK(leaked_main_prefix == 0);
}

int main(void)
{
    uintptr_t main_teb = (uintptr_t)NtCurrentTeb();
    BYTE *peb = *(BYTE **)(main_teb + (sizeof(void *) == 8 ? 0x60u : 0x30u));
    uintptr_t api_set_map = peb ? (uintptr_t)(*(void **)(peb + (sizeof(void *) == 8 ? 0x68u : 0x38u))) : 0;

    /* (a) Current thread's TEB visible; THREAD_BLOCK prefix below TEB hidden. */
    check_teb_and_hidden_prefix("main");

    /* (b1) Clean address-space walk before worker churn. */
    walk_clean_address_space("initial", main_teb, api_set_map);

    /* (b2) Spawn 48 worker threads in 2 waves (>16 THREAD_BLOCK pool) to test hiding + unhide slot reuse. */
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL);

    struct worker_info infos[48];
    memset(infos, 0, sizeof infos);
    for (int wave = 0; wave < 2; wave++) {
        HANDLE hs[24];
        for (int i = 0; i < 24; i++) {
            hs[i] = CreateThread(NULL, 0, worker_fn, &infos[wave * 24 + i], 0, NULL);
            CHECK(hs[i] != NULL);
        }
        for (int i = 0; i < 24; i++) {
            if (hs[i]) {
                CHECK(WaitForSingleObject(hs[i], 15000) == WAIT_OBJECT_0);
                CloseHandle(hs[i]);
            }
        }
    }
    /* One extra short thread to reap the last ended threads. */
    struct worker_info reaper_info;
    memset(&reaper_info, 0, sizeof reaper_info);
    HANDLE hr = CreateThread(NULL, 0, worker_fn, &reaper_info, 0, NULL);
    CHECK(hr != NULL);
    if (hr) {
        CHECK(WaitForSingleObject(hr, 15000) == WAIT_OBJECT_0);
        CloseHandle(hr);
    }
    RemoveVectoredExceptionHandler(veh);

    CHECK(g_veh_hits == 49);
    for (int i = 0; i < 48; i++) CHECK(infos[i].bad == 0);
    CHECK(reaper_info.bad == 0);

    /* Re-verify clean address space after 49 threads + GlobalAlloc + MEM_WRITE_WATCH + HeapCreate/Destroy + VEH. */
    walk_clean_address_space("post_churn", main_teb, api_set_map);

    /* (c) Verify guest-visible allocations still report exact Windows State / Protect / Type. */
    {
        /* 1. VirtualAlloc + VirtualProtect */
        void *va = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(va != NULL);
        if (va) {
            MEMORY_BASIC_INFORMATION m;
            memset(&m, 0, sizeof m);
            CHECK(VirtualQuery(va, &m, sizeof m) == sizeof m);
            CHECK(m.State == MEM_COMMIT && m.Protect == PAGE_READWRITE && m.AllocationProtect == PAGE_READWRITE && m.Type == MEM_PRIVATE);

            DWORD old = 0;
            CHECK(VirtualProtect(va, 0x1000, PAGE_EXECUTE_READ, &old) && old == PAGE_READWRITE);
            memset(&m, 0, sizeof m);
            CHECK(VirtualQuery(va, &m, sizeof m) == sizeof m);
            CHECK(m.State == MEM_COMMIT && m.Protect == PAGE_EXECUTE_READ && m.AllocationProtect == PAGE_READWRITE && m.Type == MEM_PRIVATE);
            CHECK(m.RegionSize == 0x1000);
            VirtualFree(va, 0, MEM_RELEASE);
        }

        /* 2. MapViewOfFile */
        HANDLE fm = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, NULL);
        CHECK(fm != NULL);
        if (fm) {
            void *mv = MapViewOfFile(fm, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0x10000);
            CHECK(mv != NULL);
            if (mv) {
                MEMORY_BASIC_INFORMATION m;
                memset(&m, 0, sizeof m);
                CHECK(VirtualQuery(mv, &m, sizeof m) == sizeof m);
                CHECK(m.State == MEM_COMMIT && m.Protect == PAGE_READWRITE && m.Type == MEM_MAPPED);
                CHECK(m.BaseAddress == mv && m.AllocationBase == mv && m.RegionSize == 0x10000);
                UnmapViewOfFile(mv);
            }
            CloseHandle(fm);
        }

        /* 3. HeapCreate(HEAP_CREATE_ENABLE_EXECUTE) */
        HANDLE eh = HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, 0x1000, 0);
        CHECK(eh != NULL);
        if (eh) {
            void *eb = HeapAlloc(eh, 0, 64);
            CHECK(eb != NULL);
            if (eb) {
                MEMORY_BASIC_INFORMATION m;
                memset(&m, 0, sizeof m);
                CHECK(VirtualQuery(eb, &m, sizeof m) == sizeof m);
                CHECK(m.State == MEM_COMMIT && m.Protect == PAGE_EXECUTE_READWRITE && m.Type == MEM_PRIVATE);
                HeapFree(eh, 0, eb);
            }
            HeapDestroy(eh);
        }

        /* 4. LOAD_LIBRARY_AS_DATAFILE */
        char exe_path[MAX_PATH];
        DWORD plen = GetModuleFileNameA(NULL, exe_path, MAX_PATH);
        CHECK(plen > 0 && plen < MAX_PATH);
        if (plen > 0 && plen < MAX_PATH) {
            HMODULE df = LoadLibraryExA(exe_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
            CHECK(df != NULL);
            if (df) {
                void *df_base = (void *)((uintptr_t)df & ~(uintptr_t)3u);
                MEMORY_BASIC_INFORMATION m;
                memset(&m, 0, sizeof m);
                CHECK(VirtualQuery(df_base, &m, sizeof m) == sizeof m);
                CHECK(m.State == MEM_COMMIT);
                FreeLibrary(df);
            }
        }

        /* 5. 0x7FFE0000 KUSER RO page */
        {
            MEMORY_BASIC_INFORMATION m;
            memset(&m, 0, sizeof m);
            CHECK(VirtualQuery((const void *)(uintptr_t)0x7FFE0000u, &m, sizeof m) == sizeof m);
            CHECK((uintptr_t)m.BaseAddress == 0x7FFE0000u);
            CHECK((uintptr_t)m.AllocationBase == 0x7FFE0000u);
            CHECK(m.RegionSize == 0x1000u);
            CHECK(m.State == MEM_COMMIT);
            CHECK(m.Protect == PAGE_READONLY);
            CHECK(m.Type == MEM_PRIVATE);
        }
    }

    /* Final clean walk after freeing all guest allocations above. */
    walk_clean_address_space("final", main_teb, api_set_map);

    /* (d) Optional TITANIA_DEBUG=2 check: 70 high-VA RW queries MUST NOT starve PAGE_EXECUTE* logging. */
    char tb_env[8];
    if (GetEnvironmentVariableA("WAVE_1209_TRACE_BUDGET", tb_env, sizeof tb_env) > 0 && tb_env[0] == '1') {
        void *rw_fill = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        void *rwx_pg  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(rw_fill != NULL && rwx_pg != NULL);
#ifdef _WIN64
        void *hi_rw = NULL;
        for (uintptr_t a = 0x7ff02000000ULL; a < 0x7ff10000000ULL && !hi_rw; a += 0x100000)
            hi_rw = VirtualAlloc((void *)a, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(hi_rw != NULL);
#endif
        if (rw_fill && rwx_pg) {
            MEMORY_BASIC_INFORMATION q;
            for (int i = 0; i < 210; i++) VirtualQuery(rw_fill, &q, sizeof q);
#ifdef _WIN64
            if (hi_rw) {
                for (int i = 0; i < 70; i++) VirtualQuery(hi_rw, &q, sizeof q);
            }
#endif
            VirtualQuery(rwx_pg, &q, sizeof q);
            printf("EXEC_PG 0x%llx\n", (unsigned long long)(uintptr_t)rwx_pg);
        }
#ifdef _WIN64
        if (hi_rw) VirtualFree(hi_rw, 0, MEM_RELEASE);
#endif
        if (rw_fill) VirtualFree(rw_fill, 0, MEM_RELEASE);
        if (rwx_pg) VirtualFree(rwx_pg, 0, MEM_RELEASE);
    }

    if (fails) {
        printf("WAVE_1209 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1209 OK\n");
    return 0;
}
