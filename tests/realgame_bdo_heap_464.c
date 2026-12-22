/*
 * Topic 464: Real-Game Pure-Windows-Parity — Isolated VirtualAlloc-backed Windows LFH
 * PROCESS_HEAP, PEB->ProcessParameters->Environment + EnvironmentSize, and universal
 * PROTON_HEAP_ZERO_MEMORY enforcement across Win32 & CRT allocators.
 *
 * Covers:
 *   1. PEB->ProcessHeap == GetProcessHeap(), real 64 KiB-aligned MEM_COMMIT VirtualAlloc handle.
 *   2. BDO XIGNCODE3 regression: allocate & fill multi-KiB (16..64 KiB) buffers with
 *      "SDL_GAMECONTROLLER_IGNORE_DEVICES=0x28de/0x1142,..." + GetEnvironmentStringsW/A churn,
 *      free them, then allocate 0x1a0-byte (416 B) and other small LFH objects without
 *      HEAP_ZERO_MEMORY -> verify fresh LFH slabs are OS-zeroed and NEVER contain bytes
 *      split from freed large chunks!
 *   3. Multi-threaded (4 threads) concurrent HeapAlloc/HeapReAlloc/HeapSize/HeapFree stress
 *      across small (16..16384), medium (16385..65536), and large (>64 KiB..4 MiB) blocks,
 *      plus HEAP_REALLOC_IN_PLACE_ONLY, HeapValidate, HeapWalk, HeapLock/HeapUnlock,
 *      HeapQueryInformation/RtlQueryHeapInformation(HeapCompatibilityInformation == 2).
 *   4. PEB->ProcessParameters->Environment (non-NULL, valid UTF-16 KEY=VALUE\0...\0\0 matching
 *      GetEnvironmentStringsW()) and EnvironmentSize (offset 0x3F0 x64 / 0x290 x86), plus
 *      live updates on SetEnvironmentVariableW add/modify/remove.
 *   5. Universal PROTON_HEAP_ZERO_MEMORY=1 child check: zeroes dirty reused memory across
 *      HeapAlloc (process + private), HeapReAlloc growth (in-place + moving), LocalAlloc,
 *      LocalReAlloc growth, GlobalAlloc, GlobalReAlloc growth, CoTaskMemAlloc/CoTaskMemRealloc,
 *      malloc, realloc growth, and _aligned_malloc.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <malloc.h>
#include <direct.h>

static int g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef void *(WINAPI *CoTaskMemAlloc_t)(SIZE_T);
typedef void *(WINAPI *CoTaskMemRealloc_t)(void *, SIZE_T);
typedef void  (WINAPI *CoTaskMemFree_t)(void *);
typedef NTSTATUS (WINAPI *RtlQueryHeapInformation_t)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (WINAPI *RtlCreateProcessParametersEx_t)(PVOID *, const UNICODE_STRING_ *, const UNICODE_STRING_ *, const UNICODE_STRING_ *, const UNICODE_STRING_ *, PVOID, const UNICODE_STRING_ *, const UNICODE_STRING_ *, const UNICODE_STRING_ *, const UNICODE_STRING_ *, ULONG);
typedef NTSTATUS (WINAPI *RtlDestroyProcessParameters_t)(PVOID);
typedef NTSTATUS (WINAPI *RtlCreateEnvironment_t)(BOOLEAN, WCHAR **);
typedef NTSTATUS (WINAPI *RtlDestroyEnvironment_t)(WCHAR *);
typedef NTSTATUS (WINAPI *RtlSetCurrentEnvironment_t)(WCHAR *, WCHAR **);

static BYTE *get_peb(void)
{
#ifdef _WIN64
    BYTE *peb;
    __asm__("movq %%gs:0x60, %0" : "=r"(peb));
    return peb;
#else
    BYTE *peb;
    __asm__("movl %%fs:0x30, %0" : "=r"(peb));
    return peb;
#endif
}

/* ---- 1 & 2: ProcessHeap identity + BDO LFH segregation regression ---- */
static void test_lfh_segregation(void)
{
    HANDLE ph = GetProcessHeap();
    BYTE *peb = get_peb();
#ifdef _WIN64
    HANDLE peb_heap = *(HANDLE *)(peb + 0x30);
#else
    HANDLE peb_heap = *(HANDLE *)(peb + 0x18);
#endif
    CHECK(ph != NULL);
    CHECK(peb_heap == ph);
    CHECK(((ULONG_PTR)ph & 0xFFFF) == 0);   /* real 64 KiB-aligned Win32 heap handle */
    CHECK(ph != (HANDLE)(ULONG_PTR)0x10000);

    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery(ph, &mbi, sizeof mbi) == sizeof mbi);
    CHECK(mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE);

    /* Query LFH compatibility info on ProcessHeap */
    ULONG compat = 0;
    SIZE_T out_len = 0;
    CHECK(HeapQueryInformation(ph, HeapCompatibilityInformation, &compat, sizeof compat, &out_len) && compat == 2);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    RtlQueryHeapInformation_t pRtlQryHeap = (RtlQueryHeapInformation_t)(void *)GetProcAddress(nt, "RtlQueryHeapInformation");
    if (pRtlQryHeap) {
        ULONG rcompat = 0; SIZE_T rlen = 0;
        CHECK(pRtlQryHeap(ph, 0, &rcompat, sizeof rcompat, &rlen) == 0 && rcompat == 2 && rlen == sizeof(ULONG));
    }

    /* Churn GetEnvironmentStringsW/A and multi-KiB env-sized HeapAlloc buffers poisoned with
     * Steam's exact SDL_GAMECONTROLLER_IGNORE_DEVICES=0x28de/0x1142 ASCII pattern */
    static const char env_poison[] = "SDL_GAMECONTROLLER_IGNORE_DEVICES=0x28de/0x1142,0x28de/0x1142,";
    const size_t plen = sizeof(env_poison) - 1;
    static const SIZE_T big_sizes[] = { 0x4000, 0x4100, 0x6000, 0x8000, 0x10000 };
    void *bigs[16];
    SIZE_T big_lo[16], big_hi[16];
    int nbig = 0;

    for (int r = 0; r < 8; r++) {
        LPWSTR ew = GetEnvironmentStringsW();
        CHECK(ew != NULL);
        if (ew) FreeEnvironmentStringsW(ew);
        LPSTR ea = GetEnvironmentStringsA();
        CHECK(ea != NULL);
        if (ea) FreeEnvironmentStringsA(ea);
    }

    for (int i = 0; i < 15; i++) {
        SIZE_T sz = big_sizes[i % 5];
        BYTE *b = (BYTE *)HeapAlloc(ph, 0, sz);
        CHECK(b != NULL);
        if (!b) continue;
        for (SIZE_T off = 0; off < sz; off += plen) {
            SIZE_T chunk = (sz - off < plen) ? (sz - off) : plen;
            memcpy(b + off, env_poison, chunk);
        }
        bigs[nbig] = b;
        big_lo[nbig] = (ULONG_PTR)b;
        big_hi[nbig] = (ULONG_PTR)b + sz;
        nbig++;
    }
    for (int i = 0; i < nbig; i++) {
        CHECK(HeapFree(ph, 0, bigs[i]));
    }

    /* Now allocate fresh 0x1a0-byte (416 B) objects — exact XIGNCODE3 object size — WITHOUT HEAP_ZERO_MEMORY!
     * Because class 0x1a0 has never been used in this process, EVERY single slot MUST come from a
     * dedicated, fresh OS-zeroed 64 KiB LFH slab and NEVER contain bytes from freed large chunks! */
    void *objs[64];
    int any_nonzero = 0;
    int any_overlap = 0;
    for (int i = 0; i < 64; i++) {
        BYTE *o = (BYTE *)HeapAlloc(ph, 0, 0x1a0);
        objs[i] = o;
        CHECK(o != NULL);
        if (!o) continue;
        CHECK(((ULONG_PTR)o & 15) == 0);
        CHECK(HeapSize(ph, 0, o) == 0x1a0);
        for (int b = 0; b < 0x1a0; b++) {
            if (o[b] != 0) { any_nonzero = 1; break; }
        }
        ULONG_PTR a = (ULONG_PTR)o;
        for (int j = 0; j < nbig; j++) {
            if (a >= big_lo[j] && a < big_hi[j]) any_overlap = 1;
        }
    }
    CHECK(!any_nonzero);
    CHECK(!any_overlap);

    /* Also check another untouched small LFH size class (0x360 = 864 B -> class 896 B;
     * avoids i386 RTL_USER_PROCESS_PARAMETERS 0x2A4 -> 704 B and x64 0x410 -> 1152 B). */
    BYTE *o2 = (BYTE *)HeapAlloc(ph, 0, 0x360);
    CHECK(o2 != NULL && ((ULONG_PTR)o2 & 15) == 0 && HeapSize(ph, 0, o2) == 0x360);
    if (o2) {
        int nz = 0;
        for (int b = 0; b < 0x360; b++) nz |= o2[b];
        CHECK(nz == 0);
        CHECK(HeapFree(ph, 0, o2));
    }

    for (int i = 0; i < 64; i++) {
        if (objs[i]) CHECK(HeapFree(ph, 0, objs[i]));
    }
}

/* ---- 3: Multi-threaded stress + in-place realloc + HeapValidate + HeapWalk + HeapLock ---- */
static volatile LONG g_mt_fails;

static DWORD WINAPI mt_heap_worker(void *arg)
{
    HANDLE ph = GetProcessHeap();
    unsigned seed = 0x9e3779b9u ^ ((unsigned)(ULONG_PTR)arg * 2654435761u);
    void *ptrs[32];
    SIZE_T sizes[32];
    BYTE tags[32];
    memset(ptrs, 0, sizeof ptrs);
    memset(sizes, 0, sizeof sizes);
    memset(tags, 0, sizeof tags);

    static const SIZE_T class_probe[] = {
        16, 24, 48, 96, 256, 416, 512, 1024, 2048, 4096, 8192, 16384,
        16385, 24576, 65536, 262144, 1048576
    };

    for (int iter = 0; iter < 1500; iter++) {
        seed = seed * 1664525u + 1013904223u;
        int idx = (int)((seed >> 8) & 31);
        if (!ptrs[idx]) {
            SIZE_T sz = class_probe[(seed >> 16) % (sizeof(class_probe) / sizeof(class_probe[0]))];
            /* Cap huge 1 MiB allocations so 32-bit stays comfortable */
            if (sz >= 1048576 && (iter & 31) != 0) sz = 24576;
            BYTE *p = (BYTE *)HeapAlloc(ph, 0, sz);
            if (!p || ((ULONG_PTR)p & (2 * sizeof(void *) - 1)) != 0 || HeapSize(ph, 0, p) != sz) {
                InterlockedIncrement(&g_mt_fails);
                if (p) HeapFree(ph, 0, p);
                continue;
            }
            BYTE tag = (BYTE)((seed >> 24) ^ (BYTE)idx ^ 0x5Au);
            p[0] = tag;
            p[sz - 1] = (BYTE)(tag ^ 0xFFu);
            if (sz > 64) p[sz / 2] = (BYTE)(tag ^ 0x33u);
            ptrs[idx] = p;
            sizes[idx] = sz;
            tags[idx] = tag;
        } else if ((seed & 3) == 0) {
            /* ReAlloc across small <-> medium <-> large boundaries */
            SIZE_T old_sz = sizes[idx];
            SIZE_T new_sz = class_probe[(seed >> 20) % (sizeof(class_probe) / sizeof(class_probe[0]))];
            if (new_sz >= 1048576 && (iter & 31) != 0) new_sz = 4096;
            BYTE tag = tags[idx];
            BYTE *p = (BYTE *)ptrs[idx];
            if (p[0] != tag || p[old_sz - 1] != (BYTE)(tag ^ 0xFFu) || HeapSize(ph, 0, p) != old_sz) {
                InterlockedIncrement(&g_mt_fails);
            }
            BYTE *q = (BYTE *)HeapReAlloc(ph, HEAP_ZERO_MEMORY, p, new_sz);
            if (!q || ((ULONG_PTR)q & (2 * sizeof(void *) - 1)) != 0 || HeapSize(ph, 0, q) != new_sz) {
                InterlockedIncrement(&g_mt_fails);
                continue;
            }
            if (q[0] != tag) InterlockedIncrement(&g_mt_fails);
            if (new_sz > old_sz) {
                /* Spot-check HEAP_ZERO_MEMORY on grown tail */
                if (q[old_sz] != 0 || q[new_sz - 1] != 0) InterlockedIncrement(&g_mt_fails);
            }
            q[new_sz - 1] = (BYTE)(tag ^ 0xFFu);
            if (new_sz > 64) q[new_sz / 2] = (BYTE)(tag ^ 0x33u);
            ptrs[idx] = q;
            sizes[idx] = new_sz;
        } else {
            BYTE *p = (BYTE *)ptrs[idx];
            SIZE_T sz = sizes[idx];
            BYTE tag = tags[idx];
            if (p[0] != tag || p[sz - 1] != (BYTE)(tag ^ 0xFFu) ||
                (sz > 64 && p[sz / 2] != (BYTE)(tag ^ 0x33u)) ||
                HeapSize(ph, 0, p) != sz) {
                InterlockedIncrement(&g_mt_fails);
            }
            if (!HeapFree(ph, 0, p)) InterlockedIncrement(&g_mt_fails);
            ptrs[idx] = NULL;
            sizes[idx] = 0;
        }
    }
    for (int i = 0; i < 32; i++) {
        if (ptrs[i] && !HeapFree(ph, 0, ptrs[i])) InterlockedIncrement(&g_mt_fails);
    }
    return 0;
}

static volatile LONG g_lock_done;
static DWORD WINAPI lock_probe_thread(void *arg)
{
    (void)arg;
    HANDLE ph = GetProcessHeap();
    void *p = HeapAlloc(ph, 0, 416);
    if (p) HeapFree(ph, 0, p);
    InterlockedExchange(&g_lock_done, 1);
    return p ? 1 : 0;
}

/* H4: HeapCompact must wait for HeapLock */
static volatile LONG g_compact_done;
static DWORD WINAPI compact_probe_thread(void *arg)
{
    (void)arg;
    HeapCompact(GetProcessHeap(), 0);
    InterlockedExchange(&g_compact_done, 1);
    return 0;
}

/* M1: HeapFree blocked on HeapLock must not clear block magic before unlock */
static volatile LONG g_free_done;
static DWORD WINAPI free_probe_thread(void *arg)
{
    BOOL ok = HeapFree(GetProcessHeap(), 0, arg);
    InterlockedExchange(&g_free_done, ok ? 1 : -1);
    return 0;
}

/* M1: Concurrent double-free race on an LFH block */
static HANDLE g_df_start;
static void *volatile g_df_ptr;
static volatile LONG g_df_ok;
static volatile LONG g_df_err;
static DWORD WINAPI double_free_worker(void *arg)
{
    (void)arg;
    WaitForSingleObject(g_df_start, 10000);
    SetLastError(0);
    if (HeapFree(GetProcessHeap(), 0, g_df_ptr)) {
        InterlockedIncrement(&g_df_ok);
    } else if (GetLastError() == ERROR_INVALID_PARAMETER) {
        InterlockedIncrement(&g_df_err);
    }
    return 0;
}

static void test_mt_and_heap_apis(void)
{
    HANDLE ph = GetProcessHeap();
    g_mt_fails = 0;
    HANDLE ths[4];
    /* H3: Concurrent HeapValidate(ph, 0, NULL) while 4 workers hammer LFH slabs */
    for (int i = 0; i < 4; i++) {
        ths[i] = CreateThread(NULL, 0, mt_heap_worker, (void *)(ULONG_PTR)(i + 1), 0, NULL);
        CHECK(ths[i] != NULL);
    }
    for (int v = 0; v < 24; v++) {
        CHECK(HeapValidate(ph, 0, NULL));
        Sleep(1);
    }
    CHECK(WaitForMultipleObjects(4, ths, TRUE, 60000) == WAIT_OBJECT_0);
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
    CHECK(g_mt_fails == 0);

    /* Large 4 MiB block roundtrip */
    BYTE *huge = (BYTE *)HeapAlloc(ph, HEAP_ZERO_MEMORY, 4u << 20);
    CHECK(huge != NULL && ((ULONG_PTR)huge & 15) == 0 && HeapSize(ph, 0, huge) == (4u << 20));
    if (huge) {
        CHECK(huge[0] == 0 && huge[(4u << 20) - 1] == 0);
        huge[(4u << 20) - 1] = 0xA5;
        CHECK(HeapValidate(ph, 0, huge));
        CHECK(HeapFree(ph, 0, huge));
        CHECK(!HeapValidate(ph, 0, huge));
    }

    /* HEAP_REALLOC_IN_PLACE_ONLY on LFH slot */
    BYTE *ip = (BYTE *)HeapAlloc(ph, 0, 400);   /* class cap = 416 */
    CHECK(ip != NULL);
    if (ip) {
        memset(ip, 0x55, 400);
        /* Grow within same LFH class (400 -> 416) succeeds in place & zeroes new tail */
        BYTE *ip2 = (BYTE *)HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY | HEAP_ZERO_MEMORY, ip, 416);
        CHECK(ip2 == ip && HeapSize(ph, 0, ip) == 416);
        int nz = 0;
        for (int i = 400; i < 416; i++) nz |= ip[i];
        CHECK(nz == 0 && ip[0] == 0x55 && ip[399] == 0x55);
        /* Shrink in place succeeds */
        BYTE *ip3 = (BYTE *)HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY, ip, 128);
        CHECK(ip3 == ip && HeapSize(ph, 0, ip) == 128);
        /* Growing past LFH slot capacity fails cleanly with ERROR_NOT_ENOUGH_MEMORY */
        SetLastError(0xdeadbeef);
        CHECK(HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY, ip, 4096) == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
        CHECK(HeapSize(ph, 0, ip) == 128 && ip[0] == 0x55);
        CHECK(HeapFree(ph, 0, ip));
    }

    /* HeapValidate & HeapWalk on ProcessHeap seeing both LFH small and xheap large blocks */
    BYTE *sm = (BYTE *)HeapAlloc(ph, 0, 333);
    BYTE *lg = (BYTE *)HeapAlloc(ph, 0, 40000);
    HANDLE priv = HeapCreate(0, 0, 0);
    BYTE *pb = priv ? (BYTE *)HeapAlloc(priv, 0, 64) : NULL;
    CHECK(sm && lg && priv && pb);
    CHECK(HeapValidate(ph, 0, NULL));
    CHECK(HeapValidate(ph, 0, sm) && HeapValidate(ph, 0, lg));
    CHECK(!HeapValidate(ph, 0, pb) && !HeapValidate(priv, 0, sm) && !HeapValidate(priv, 0, lg));

    PROCESS_HEAP_ENTRY e;
    memset(&e, 0, sizeof e);
    int regions = 0, saw_sm = 0, saw_lg = 0, steps = 0;
    SetLastError(0xdeadbeef);
    while (steps < 200000 && HeapWalk(ph, &e)) {
        if (steps == 0) CHECK((e.wFlags & PROCESS_HEAP_REGION) && e.lpData == ph);
        steps++;
        if (e.wFlags & PROCESS_HEAP_REGION) regions++;
        else if (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) {
            if (e.lpData == sm && e.cbData == 333) saw_sm = 1;
            if (e.lpData == lg && e.cbData == 40000) saw_lg = 1;
        }
    }
    CHECK(GetLastError() == ERROR_NO_MORE_ITEMS && regions >= 2 && saw_sm && saw_lg);

    if (sm) CHECK(HeapFree(ph, 0, sm));
    if (lg) CHECK(HeapFree(ph, 0, lg));
    if (pb) CHECK(HeapFree(priv, 0, pb));
    if (priv) CHECK(HeapDestroy(priv));

    /* HeapLock / HeapUnlock on ProcessHeap blocks another thread's LFH HeapAlloc, HeapCompact (H4),
     * and HeapFree (M1 — block magic must stay intact until unlock) */
    g_lock_done = 0;
    g_compact_done = 0;
    g_free_done = 0;
    void *locked_blk = HeapAlloc(ph, 0, 416);
    CHECK(locked_blk != NULL);
    CHECK(HeapLock(ph));
    void *self_blk = HeapAlloc(ph, 0, 416);
    CHECK(self_blk != NULL && HeapFree(ph, 0, self_blk));
    HANDLE lt = CreateThread(NULL, 0, lock_probe_thread, NULL, 0, NULL);
    HANDLE ct = CreateThread(NULL, 0, compact_probe_thread, NULL, 0, NULL);
    HANDLE ft = CreateThread(NULL, 0, free_probe_thread, locked_blk, 0, NULL);
    CHECK(lt != NULL && ct != NULL && ft != NULL);
    CHECK(WaitForSingleObject(lt, 150) == WAIT_TIMEOUT && g_lock_done == 0);
    CHECK(g_compact_done == 0);
    CHECK(g_free_done == 0);
    /* M1: locked_blk MUST still validate while main thread holds HeapLock */
    CHECK(HeapValidate(ph, 0, locked_blk) && HeapSize(ph, 0, locked_blk) == 416);
    CHECK(HeapUnlock(ph));
    CHECK(WaitForSingleObject(lt, 10000) == WAIT_OBJECT_0 && g_lock_done == 1);
    CHECK(WaitForSingleObject(ct, 10000) == WAIT_OBJECT_0 && g_compact_done == 1);
    CHECK(WaitForSingleObject(ft, 10000) == WAIT_OBJECT_0 && g_free_done == 1);
    CHECK(!HeapValidate(ph, 0, locked_blk));
    CloseHandle(lt);
    CloseHandle(ct);
    CloseHandle(ft);

    /* M1: Concurrent double-free of an LFH block: exactly 1 succeeds, 1 fails with ERROR_INVALID_PARAMETER */
    g_df_start = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(g_df_start != NULL);
    for (int r = 0; r < 16; r++) {
        g_df_ptr = HeapAlloc(ph, 0, 128);
        g_df_ok = 0;
        g_df_err = 0;
        ResetEvent(g_df_start);
        HANDLE df1 = CreateThread(NULL, 0, double_free_worker, NULL, 0, NULL);
        HANDLE df2 = CreateThread(NULL, 0, double_free_worker, NULL, 0, NULL);
        SetEvent(g_df_start);
        WaitForSingleObject(df1, 10000);
        WaitForSingleObject(df2, 10000);
        CloseHandle(df1);
        CloseHandle(df2);
        CHECK(g_df_ok == 1 && g_df_err == 1);
    }
    CloseHandle(g_df_start);

    /* M2: Interior LFH pointer with fake glibc chunk headers must be rejected safely (never abort) */
    BYTE *fake_host = (BYTE *)HeapAlloc(ph, HEAP_ZERO_MEMORY, 256);
    CHECK(fake_host != NULL);
    if (fake_host) {
        SIZE_T *w = (SIZE_T *)(fake_host + 32);
        w[1] = 0x21;  /* fake glibc size=32 | PREV_INUSE right before fake_host + 48 */
        w[5] = 0x21;  /* fake next chunk size=32 | PREV_INUSE */
        SetLastError(0);
        CHECK(!HeapFree(ph, 0, fake_host + 48) && GetLastError() == ERROR_INVALID_PARAMETER);
        /* L3: Misaligned HeapSize must fail cleanly without faulting */
        SetLastError(0);
        CHECK(HeapSize(ph, 0, fake_host + 1) == (SIZE_T)-1 && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(HeapValidate(ph, 0, fake_host) && HeapFree(ph, 0, fake_host));
    }

    /* L4: HeapSetInformation(priv, HeapCompatibilityInformation, 2) visible via RtlQueryHeapInformation */
    HANDLE priv2 = HeapCreate(0, 0, 0);
    CHECK(priv2 != NULL);
    if (priv2) {
        ULONG two = 2;
        CHECK(HeapSetInformation(priv2, HeapCompatibilityInformation, &two, sizeof two));
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        RtlQueryHeapInformation_t pRtlQryHeap = (RtlQueryHeapInformation_t)(void *)GetProcAddress(nt, "RtlQueryHeapInformation");
        if (pRtlQryHeap) {
            ULONG val = 99; SIZE_T out_sz = 0;
            CHECK(pRtlQryHeap(priv2, 0, &val, sizeof val, &out_sz) == 0 && val == 2 && out_sz == sizeof(ULONG));
        }
        CHECK(HeapDestroy(priv2));
    }

    /* L2 + Category A: CRT allocators (_strdup, _wcsdup, _dupenv_s, _getcwd) live on PROCESS_HEAP */
    {
        char *sd = _strdup("titania_464_strdup");
        CHECK(sd != NULL && strcmp(sd, "titania_464_strdup") == 0 && HeapValidate(ph, 0, sd));
        free(sd);

        WCHAR *wd = _wcsdup(L"titania_464_wcsdup");
        CHECK(wd != NULL && wcscmp(wd, L"titania_464_wcsdup") == 0 && HeapValidate(ph, 0, wd));
        free(wd);

        CHECK(_putenv("TITANIA_DUPENV_464=ok_464") == 0);
        char *de = NULL; size_t del = 0;
        CHECK(_dupenv_s(&de, &del, "TITANIA_DUPENV_464") == 0 && de != NULL && del == 7 &&
              strcmp(de, "ok_464") == 0 && HeapValidate(ph, 0, de));
        free(de);
        CHECK(_putenv("TITANIA_DUPENV_464=") == 0);

        char *cw = _getcwd(NULL, 0);
        CHECK(cw != NULL && cw[0] != 0 && HeapValidate(ph, 0, cw));
        free(cw);

        CHECK(_heapmin() == 0);
    }
}

/* ---- 4: PEB->ProcessParameters->Environment & EnvironmentSize ---- */
static int env_block_contains(const WCHAR *env, const WCHAR *needle)
{
    if (!env) return 0;
    for (const WCHAR *p = env; *p; p += wcslen(p) + 1) {
        if (wcscmp(p, needle) == 0) return 1;
    }
    return 0;
}

static void test_peb_environment(void)
{
    BYTE *peb = get_peb();
#ifdef _WIN64
    BYTE *pp = *(BYTE **)(peb + 0x20);
    const WCHAR *peb_env = *(const WCHAR **)(pp + 0x80);
    ULONG_PTR env_sz = *(ULONG_PTR *)(pp + 0x3F0);
#else
    BYTE *pp = *(BYTE **)(peb + 0x10);
    const WCHAR *peb_env = *(const WCHAR **)(pp + 0x48);
    ULONG_PTR env_sz = *(ULONG_PTR *)(pp + 0x290);
#endif
    CHECK(pp != NULL);
    CHECK(peb_env != NULL);
    CHECK(env_sz >= 0x1000);

    /* Walk PEB->ProcessParameters->Environment and confirm it matches GetEnvironmentStringsW() */
    int peb_count = 0, has_sysroot = 0;
    for (const WCHAR *p = peb_env; p && *p; p += wcslen(p) + 1) {
        peb_count++;
        if (_wcsnicmp(p, L"SystemRoot=", 11) == 0) has_sysroot = 1;
    }
    CHECK(peb_count >= 5 && has_sysroot);

    LPWSTR api_env = GetEnvironmentStringsW();
    CHECK(api_env != NULL);
    int api_count = 0;
    for (const WCHAR *p = api_env; p && *p; p += wcslen(p) + 1) api_count++;
    CHECK(api_count == peb_count);
    if (api_env) CHECK(FreeEnvironmentStringsW(api_env));

    /* Dynamic updates via SetEnvironmentVariableW must update PEB->ProcessParameters->Environment */
    CHECK(SetEnvironmentVariableW(L"TITANIA_BDO_TEST_464", L"0x28de/0x1142_OK"));
#ifdef _WIN64
    peb_env = *(const WCHAR **)(pp + 0x80);
    env_sz = *(ULONG_PTR *)(pp + 0x3F0);
#else
    peb_env = *(const WCHAR **)(pp + 0x48);
    env_sz = *(ULONG_PTR *)(pp + 0x290);
#endif
    CHECK(peb_env != NULL && env_sz >= 0x1000);
    CHECK(env_block_contains(peb_env, L"TITANIA_BDO_TEST_464=0x28de/0x1142_OK"));

    /* Guard: FreeEnvironmentStringsW(peb_env) must NOT unmap live PEB->ProcessParameters->Environment */
    CHECK(FreeEnvironmentStringsW((LPWSTR)peb_env));
    CHECK(env_block_contains(peb_env, L"TITANIA_BDO_TEST_464=0x28de/0x1142_OK"));

    CHECK(SetEnvironmentVariableW(L"TITANIA_BDO_TEST_464", NULL));
#ifdef _WIN64
    peb_env = *(const WCHAR **)(pp + 0x80);
#else
    peb_env = *(const WCHAR **)(pp + 0x48);
#endif
    CHECK(peb_env != NULL && !env_block_contains(peb_env, L"TITANIA_BDO_TEST_464=0x28de/0x1142_OK"));

    /* H1: FreeEnvironmentStringsW on a RETIRED PEB env block must NOT double-free it when ring wraps */
    const WCHAR *retired_candidate = peb_env;
    CHECK(SetEnvironmentVariableW(L"TITANIA_H1_464", L"step0"));   /* moves retired_candidate into peb_env_retired[] */
    CHECK(FreeEnvironmentStringsW((LPWSTR)retired_candidate));      /* must be a safe no-op */
    for (int i = 1; i <= 24; i++) {
        WCHAR val[32];
        swprintf(val, 32, L"step%d", i);
        CHECK(SetEnvironmentVariableW(L"TITANIA_H1_464", val));
    }
    CHECK(SetEnvironmentVariableW(L"TITANIA_H1_464", NULL));

    /* H2: RtlCreateProcessParametersEx(Environment=NULL) + RtlSetCurrentEnvironment concurrent stress */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    RtlCreateProcessParametersEx_t pCreatePP = (RtlCreateProcessParametersEx_t)(void *)GetProcAddress(nt, "RtlCreateProcessParametersEx");
    RtlDestroyProcessParameters_t pDestroyPP = (RtlDestroyProcessParameters_t)(void *)GetProcAddress(nt, "RtlDestroyProcessParameters");
    RtlCreateEnvironment_t pCreateEnv = (RtlCreateEnvironment_t)(void *)GetProcAddress(nt, "RtlCreateEnvironment");
    RtlDestroyEnvironment_t pDestroyEnv = (RtlDestroyEnvironment_t)(void *)GetProcAddress(nt, "RtlDestroyEnvironment");
    RtlSetCurrentEnvironment_t pSetEnv = (RtlSetCurrentEnvironment_t)(void *)GetProcAddress(nt, "RtlSetCurrentEnvironment");
    if (pCreatePP && pDestroyPP && pCreateEnv && pDestroyEnv && pSetEnv) {
        WCHAR *saved_env = NULL;
        WCHAR *clone_env = NULL;
        CHECK(pCreateEnv(TRUE, &clone_env) == 0 && clone_env != NULL);
        if (clone_env) {
            CHECK(pSetEnv(clone_env, &saved_env) == 0 && saved_env != NULL);
            if (saved_env) {
                /* Restore original environment in a single SetEnvironmentStringsW swap */
                WCHAR *discard = NULL;
                CHECK(pSetEnv(saved_env, &discard) == 0);
                if (discard) pDestroyEnv(discard);
            }
        }
        WCHAR img_buf[] = L"C:\\test.exe";
        UNICODE_STRING_ img = { (USHORT)(wcslen(img_buf) * sizeof(WCHAR)), (USHORT)((wcslen(img_buf) + 1) * sizeof(WCHAR)), img_buf };
        for (int i = 0; i < 32; i++) {
            WCHAR val[32];
            swprintf(val, 32, L"pp_%d", i);
            SetEnvironmentVariableW(L"TITANIA_H2_464", val);
            PVOID out_pp = NULL;
            CHECK(pCreatePP(&out_pp, &img, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 1 /* NORMALIZED */) == 0 && out_pp != NULL);
            if (out_pp) pDestroyPP(out_pp);
        }
        SetEnvironmentVariableW(L"TITANIA_H2_464", NULL);
    }
}

/* ---- 5: Universal PROTON_HEAP_ZERO_MEMORY=1 verification (run in child process) ---- */
static int all_zero(const BYTE *p, SIZE_T n)
{
    for (SIZE_T i = 0; i < n; i++) if (p[i] != 0) return 0;
    return 1;
}

static int run_zero_mode_checks(void)
{
    HANDLE ph = GetProcessHeap();

    /* 5a. ProcessHeap HeapAlloc reuse (small LFH + large xheap) */
    BYTE *a = (BYTE *)HeapAlloc(ph, 0, 256);
    CHECK(a != NULL);
    if (a) { memset(a, 0xCC, 256); HeapFree(ph, 0, a); }
    BYTE *a2 = (BYTE *)HeapAlloc(ph, 0, 256);
    CHECK(a2 != NULL && all_zero(a2, 256));
    if (a2) {
        /* 5b. HeapReAlloc growth (within LFH class, across LFH classes, and into large) */
        memset(a2, 0x42, 256);
        /* Pre-dirty a 512B slot so reuse would be non-zero without PROTON_HEAP_ZERO_MEMORY */
        BYTE *d512 = (BYTE *)HeapAlloc(ph, 0, 512);
        if (d512) { memset(d512, 0xEE, 512); HeapFree(ph, 0, d512); }
        BYTE *a3 = (BYTE *)HeapReAlloc(ph, 0, a2, 512);
        CHECK(a3 != NULL && a3[0] == 0x42 && a3[255] == 0x42 && all_zero(a3 + 256, 256));
        /* Shrink then in-place grow with HEAP_REALLOC_IN_PLACE_ONLY */
        if (a3) {
            memset(a3, 0x77, 512);
            BYTE *a4 = (BYTE *)HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY, a3, 300);
            CHECK(a4 == a3);
            BYTE *a5 = (BYTE *)HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY, a4, 512);
            CHECK(a5 == a4 && a5[299] == 0x77 && all_zero(a5 + 300, 212));
            HeapFree(ph, 0, a5);
        }
    }

    /* 5c. Private HeapCreate HeapAlloc + HeapReAlloc */
    HANDLE priv = HeapCreate(0, 0, 0);
    CHECK(priv != NULL);
    if (priv) {
        BYTE *p1 = (BYTE *)HeapAlloc(priv, 0, 200);
        if (p1) { memset(p1, 0xAB, 200); HeapFree(priv, 0, p1); }
        BYTE *p2 = (BYTE *)HeapAlloc(priv, 0, 200);
        CHECK(p2 != NULL && all_zero(p2, 200));
        if (p2) {
            memset(p2, 0x11, 200);
            BYTE *p3 = (BYTE *)HeapReAlloc(priv, 0, p2, 600);
            CHECK(p3 != NULL && p3[0] == 0x11 && p3[199] == 0x11 && all_zero(p3 + 200, 400));
            HeapFree(priv, 0, p3);
        }
        HeapDestroy(priv);
    }

    /* 5d. LocalAlloc / LocalReAlloc (fixed + moveable) */
    BYTE *la = (BYTE *)LocalAlloc(LMEM_FIXED, 192);
    if (la) { memset(la, 0xDD, 192); LocalFree(la); }
    BYTE *la2 = (BYTE *)LocalAlloc(LMEM_FIXED, 192);
    CHECK(la2 != NULL && all_zero(la2, 192));
    if (la2) {
        memset(la2, 0x22, 192);
        BYTE *d384 = (BYTE *)LocalAlloc(LMEM_FIXED, 384);
        if (d384) { memset(d384, 0xBB, 384); LocalFree(d384); }
        BYTE *la3 = (BYTE *)LocalReAlloc(la2, 384, LMEM_MOVEABLE);
        CHECK(la3 != NULL && la3[0] == 0x22 && la3[191] == 0x22 && all_zero(la3 + 192, 192));
        LocalFree(la3);
    }

    /* 5e. GlobalAlloc / GlobalReAlloc */
    BYTE *ga = (BYTE *)GlobalAlloc(GMEM_FIXED, 320);
    if (ga) { memset(ga, 0x99, 320); GlobalFree(ga); }
    BYTE *ga2 = (BYTE *)GlobalAlloc(GMEM_FIXED, 320);
    CHECK(ga2 != NULL && all_zero(ga2, 320));
    if (ga2) {
        memset(ga2, 0x33, 320);
        BYTE *d640 = (BYTE *)GlobalAlloc(GMEM_FIXED, 640);
        if (d640) { memset(d640, 0xAA, 640); GlobalFree(d640); }
        BYTE *ga3 = (BYTE *)GlobalReAlloc(ga2, 640, GMEM_MOVEABLE);
        CHECK(ga3 != NULL && ga3[0] == 0x33 && ga3[319] == 0x33 && all_zero(ga3 + 320, 320));
        GlobalFree(ga3);
    }

    /* 5f. CoTaskMemAlloc / CoTaskMemRealloc */
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL);
    if (ole) {
        CoTaskMemAlloc_t pCoAlloc = (CoTaskMemAlloc_t)(void *)GetProcAddress(ole, "CoTaskMemAlloc");
        CoTaskMemRealloc_t pCoRealloc = (CoTaskMemRealloc_t)(void *)GetProcAddress(ole, "CoTaskMemRealloc");
        CoTaskMemFree_t pCoFree = (CoTaskMemFree_t)(void *)GetProcAddress(ole, "CoTaskMemFree");
        CHECK(pCoAlloc && pCoRealloc && pCoFree);
        if (pCoAlloc && pCoRealloc && pCoFree) {
            BYTE *ca = (BYTE *)pCoAlloc(144);
            if (ca) { memset(ca, 0xEE, 144); pCoFree(ca); }
            BYTE *ca2 = (BYTE *)pCoAlloc(144);
            CHECK(ca2 != NULL && all_zero(ca2, 144));
            if (ca2) {
                memset(ca2, 0x44, 144);
                BYTE *d288 = (BYTE *)pCoAlloc(288);
                if (d288) { memset(d288, 0xCC, 288); pCoFree(d288); }
                BYTE *ca3 = (BYTE *)pCoRealloc(ca2, 288);
                CHECK(ca3 != NULL && ca3[0] == 0x44 && ca3[143] == 0x44 && all_zero(ca3 + 144, 144));
                pCoFree(ca3);
            }
        }
    }

    /* 5g. CRT malloc / realloc / _aligned_malloc */
    BYTE *ma = (BYTE *)malloc(224);
    if (ma) { memset(ma, 0xFE, 224); free(ma); }
    BYTE *ma2 = (BYTE *)malloc(224);
    CHECK(ma2 != NULL && all_zero(ma2, 224));
    if (ma2) {
        memset(ma2, 0x55, 224);
        BYTE *d448 = (BYTE *)malloc(448);
        if (d448) { memset(d448, 0xDD, 448); free(d448); }
        BYTE *ma3 = (BYTE *)realloc(ma2, 448);
        CHECK(ma3 != NULL && ma3[0] == 0x55 && ma3[223] == 0x55 && all_zero(ma3 + 224, 224));
        free(ma3);
    }

    BYTE *al1 = (BYTE *)_aligned_malloc(160, 64);
    if (al1) { memset(al1, 0xBC, 160); _aligned_free(al1); }
    BYTE *al2 = (BYTE *)_aligned_malloc(160, 64);
    CHECK(al2 != NULL && ((ULONG_PTR)al2 & 63) == 0 && all_zero(al2, 160));
    if (al2) _aligned_free(al2);

    /* H5: Grandchild spawned with PROTON_HEAP_ZERO_MEMORY=0 under a =1 parent must NOT zero reused memory */
    {
        WCHAR exe[MAX_PATH];
        DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
        CHECK(n > 0 && n < MAX_PATH);
        WCHAR cmd[MAX_PATH + 32];
        swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child-nozero", exe);
        CHECK(SetEnvironmentVariableW(L"PROTON_HEAP_ZERO_MEMORY", L"0"));
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(SetEnvironmentVariableW(L"PROTON_HEAP_ZERO_MEMORY", L"1"));
        CHECK(ok);
        if (ok) {
            CHECK(WaitForSingleObject(pi.hProcess, 30000) == WAIT_OBJECT_0);
            DWORD code = 99;
            CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    return g_fails;
}

static int run_nozero_mode_checks(void)
{
    HANDLE ph = GetProcessHeap();
    BYTE *a = (BYTE *)HeapAlloc(ph, 0, 256);
    CHECK(a != NULL);
    if (a) { memset(a, 0xCC, 256); HeapFree(ph, 0, a); }
    BYTE *a2 = (BYTE *)HeapAlloc(ph, 0, 256);
    /* tcache LIFO reuses the exact same 256B slot; bytes after the 1-pointer freelist link MUST remain 0xCC! */
    CHECK(a2 == a && a2[32] == 0xCC && a2[255] == 0xCC);
    if (a2) HeapFree(ph, 0, a2);
    return g_fails;
}

static void test_proton_heap_zero_child(void)
{
    WCHAR exe[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH);
    WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child-zero", exe);

    /* Set PROTON_HEAP_ZERO_MEMORY=1 so child inherits it in its environment */
    CHECK(SetEnvironmentVariableW(L"PROTON_HEAP_ZERO_MEMORY", L"1"));
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(SetEnvironmentVariableW(L"PROTON_HEAP_ZERO_MEMORY", NULL));
    CHECK(ok);
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 30000) == WAIT_OBJECT_0);
        DWORD code = 99;
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child-zero") == 0) {
        int r = run_zero_mode_checks();
        if (!r) printf("CHILD_ZERO OK\n");
        return r;
    }
    if (argc > 1 && strcmp(argv[1], "--child-nozero") == 0) {
        int r = run_nozero_mode_checks();
        if (!r) printf("CHILD_NOZERO OK\n");
        return r;
    }

    test_lfh_segregation();
    test_mt_and_heap_apis();
    test_peb_environment();
    test_proton_heap_zero_child();

    if (!g_fails) printf("REALGAME_BDO_HEAP_464 OK\n");
    return g_fails;
}
