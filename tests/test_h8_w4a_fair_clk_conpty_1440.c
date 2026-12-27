/*
 * Hunt-8 Wave 4 Batch 4A regression tests (6 verified bugs):
 *   1. H8LP-8:  RegRwLock reader fairness under continuous writers + shobj & d3dkmt futex lock fairness
 *   2. H8LP-12: Sharded EnumCache concurrent RegEnumKeyEx / RegEnumValue on distinct keys + incremental erase
 *   3. H8P-19:  RegSetValueEx set_value_sz 0xFFFFFFFF/0xFFFFFFFE wraparound rejection + huge value OOM rejection (x64 & i386)
 *   4. H8E-2:   Absolute NT timeouts use KUSER_SHARED_DATA.SystemTime (NtWaitForDebugEvent, mailslot, D3DKMTAcquireKeyedMutex)
 *   5. H8S-2:   ConPTY prunes exited child pidfds (30 spawned/exited children without FD leak)
 *   6. H8-C-7:  DsQueue::Close recovery after TerminateThread/ExitThread in unlocked phase + services host_pid sanity
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <initguid.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#ifndef ERROR_NO_SYSTEM_RESOURCES
#define ERROR_NO_SYSTEM_RESOURCES 1450u
#endif
#ifndef PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
#define PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 0x00020016
#endif

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static uint64_t qpc_freq_hz(void)
{
    static uint64_t f = 0;
    if (!f) {
        LARGE_INTEGER li;
        QueryPerformanceFrequency(&li);
        f = (uint64_t)li.QuadPart;
    }
    return f ? f : 10000000ULL;
}

static uint64_t now_us(void)
{
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    return ((uint64_t)li.QuadPart * 1000000ULL) / qpc_freq_hz();
}

static uint64_t ft_now_100ns(void)
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    return ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
}

/* =========================================================================
 * 1. H8LP-8: RegRwLock reader fairness + shobj & d3dkmt futex lock fairness
 * ========================================================================= */
typedef struct {
    HKEY key;
    volatile LONG stop;
    volatile LONG ops;
} reg_wr_arg;

static DWORD WINAPI reg_writer_thread(void *arg)
{
    reg_wr_arg *a = (reg_wr_arg *)arg;
    DWORD v = 1;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        RegSetValueExA(a->key, "v", 0, REG_DWORD, (const BYTE *)&v, sizeof(v));
        v++;
        InterlockedIncrement(&a->ops);
    }
    return 0;
}

static void test_h8lp8_reg_fairness(void)
{
    const char *sub = "Software\\TitaniaTest_H8W4A_RegFair_1440";
    HKEY k = NULL;
    DWORD disp = 0;
    LONG rc = RegCreateKeyExA(HKEY_CURRENT_USER, sub, 0, NULL, REG_OPTION_VOLATILE,
                              KEY_ALL_ACCESS, NULL, &k, &disp);
    CHECK(rc == ERROR_SUCCESS && k != NULL, "RegCreateKeyExA volatile failed rc=%ld", rc);
    if (rc != ERROR_SUCCESS || !k) return;

    DWORD init = 42;
    rc = RegSetValueExA(k, "v", 0, REG_DWORD, (const BYTE *)&init, sizeof(init));
    CHECK(rc == ERROR_SUCCESS, "RegSetValueExA init failed rc=%ld", rc);

    reg_wr_arg wa = { k, 0, 0 };
    HANDLE wth[2];
    wth[0] = CreateThread(NULL, 0, reg_writer_thread, &wa, 0, NULL);
    wth[1] = CreateThread(NULL, 0, reg_writer_thread, &wa, 0, NULL);
    CHECK(wth[0] && wth[1], "CreateThread reg writers failed");

    /* Wait until writers are actively contending */
    uint64_t t0 = now_us();
    while (InterlockedCompareExchange(&wa.ops, 0, 0) < 50 && now_us() - t0 < 200000ULL)
        Sleep(1);

    uint64_t end = now_us() + 150000ULL;
    uint64_t max_rd_us = 0;
    int reads = 0;
    while (now_us() < end) {
        DWORD val = 0, sz = sizeof(val), type = 0;
        uint64_t s = now_us();
        rc = RegQueryValueExA(k, "v", NULL, &type, (BYTE *)&val, &sz);
        uint64_t dt = now_us() - s;
        if (dt > max_rd_us) max_rd_us = dt;
        CHECK(rc == ERROR_SUCCESS && type == REG_DWORD, "RegQueryValueExA failed rc=%ld", rc);
        reads++;
    }

    InterlockedExchange(&wa.stop, 1);
    WaitForMultipleObjects(2, wth, TRUE, 3000);
    CloseHandle(wth[0]);
    CloseHandle(wth[1]);
    RegCloseKey(k);
    RegDeleteKeyA(HKEY_CURRENT_USER, sub);

    /* Without late-reader gate, continuous writers starve readers for >20-150ms (0-5 reads). */
    CHECK(reads >= 20 && max_rd_us < 25000ULL,
          "H8LP-8 RegRwLock reader starved: reads=%d max_rd_us=%llu writers_ops=%ld",
          reads, (unsigned long long)max_rd_us, wa.ops);
}

typedef struct {
    HANDLE ev;
    volatile LONG stop;
    volatile LONG ops;
} shobj_arg;

static DWORD WINAPI shobj_hammer_thread(void *arg)
{
    shobj_arg *a = (shobj_arg *)arg;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        SetEvent(a->ev);
        ResetEvent(a->ev);
        InterlockedIncrement(&a->ops);
    }
    return 0;
}

static void test_h8lp8_shobj_fairness(void)
{
    char name[96];
    snprintf(name, sizeof(name), "Local\\tt_h8w4a_shobj_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, name);
    CHECK(ev != NULL, "CreateEventA named failed gle=%lu", GetLastError());
    if (!ev) return;

    shobj_arg a = { ev, 0, 0 };
    HANDLE th[2];
    th[0] = CreateThread(NULL, 0, shobj_hammer_thread, &a, 0, NULL);
    th[1] = CreateThread(NULL, 0, shobj_hammer_thread, &a, 0, NULL);
    CHECK(th[0] && th[1], "CreateThread shobj hammer failed");

    uint64_t t0 = now_us();
    while (InterlockedCompareExchange(&a.ops, 0, 0) < 100 && now_us() - t0 < 200000ULL)
        Sleep(1);

    uint64_t end = now_us() + 120000ULL;
    uint64_t max_us = 0;
    int ops = 0;
    while (now_us() < end) {
        uint64_t s = now_us();
        WaitForSingleObject(ev, 0);
        uint64_t dt = now_us() - s;
        if (dt > max_us) max_us = dt;
        ops++;
    }

    InterlockedExchange(&a.stop, 1);
    WaitForMultipleObjects(2, th, TRUE, 3000);
    CloseHandle(th[0]);
    CloseHandle(th[1]);
    CloseHandle(ev);

    CHECK(ops >= 100 && max_us < 25000ULL,
          "H8LP-8 shobj lock starved: ops=%d max_us=%llu hammer=%ld",
          ops, (unsigned long long)max_us, a.ops);
}

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *fn_kmt)(void *);

typedef struct {
    UINT64 InitialValue;
    UINT   hSharedHandle;
    UINT   hKeyedMutex;
    void  *pPrivateRuntimeData;
    UINT   PrivateRuntimeDataSize;
    UINT   Flags;
} KMT_CREATEKM2_;

typedef struct {
    UINT            hKeyedMutex;
    UINT64          Key;
    const LONGLONG *pTimeout;
    UINT64          FenceValue;
} KMT_ACQUIREKM_;

typedef struct { UINT hKeyedMutex; } KMT_DESTROYKM_;

typedef struct {
    fn_kmt acquire;
    UINT hkm;
    volatile LONG stop;
    volatile LONG ops;
} kmt_arg;

static DWORD WINAPI kmt_hammer_thread(void *arg)
{
    kmt_arg *a = (kmt_arg *)arg;
    LONGLONG zero = 0;
    KMT_ACQUIREKM_ acq;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        memset(&acq, 0, sizeof(acq));
        acq.hKeyedMutex = a->hkm;
        acq.Key = 999; /* wrong key -> immediate STATUS_TIMEOUT after kmt_shm_lock/unlock */
        acq.pTimeout = &zero;
        a->acquire(&acq);
        InterlockedIncrement(&a->ops);
    }
    return 0;
}

static void test_h8lp8_d3dkmt_fairness(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibrary(gdi32) failed");
    if (!gdi) return;
    fn_kmt pCreate = (fn_kmt)GetProcAddress(gdi, "D3DKMTCreateKeyedMutex2");
    fn_kmt pAcq    = (fn_kmt)GetProcAddress(gdi, "D3DKMTAcquireKeyedMutex");
    fn_kmt pDest   = (fn_kmt)GetProcAddress(gdi, "D3DKMTDestroyKeyedMutex");
    CHECK(pCreate && pAcq && pDest, "D3DKMT keyed mutex exports missing");
    if (!pCreate || !pAcq || !pDest) return;

    KMT_CREATEKM2_ cr;
    memset(&cr, 0, sizeof(cr));
    cr.InitialValue = 1;
    NTSTATUS_ st = pCreate(&cr);
    CHECK(st == 0 && cr.hKeyedMutex != 0, "D3DKMTCreateKeyedMutex2 failed st=0x%08lx", (unsigned long)st);
    if (st != 0 || !cr.hKeyedMutex) return;

    kmt_arg a = { pAcq, cr.hKeyedMutex, 0, 0 };
    HANDLE th[2];
    th[0] = CreateThread(NULL, 0, kmt_hammer_thread, &a, 0, NULL);
    th[1] = CreateThread(NULL, 0, kmt_hammer_thread, &a, 0, NULL);
    CHECK(th[0] && th[1], "CreateThread kmt hammer failed");

    uint64_t t0 = now_us();
    while (InterlockedCompareExchange(&a.ops, 0, 0) < 100 && now_us() - t0 < 200000ULL)
        Sleep(1);

    uint64_t end = now_us() + 120000ULL;
    uint64_t max_us = 0;
    int ops = 0;
    LONGLONG zero = 0;
    while (now_us() < end) {
        KMT_ACQUIREKM_ acq;
        memset(&acq, 0, sizeof(acq));
        acq.hKeyedMutex = cr.hKeyedMutex;
        acq.Key = 999;
        acq.pTimeout = &zero;
        uint64_t s = now_us();
        st = pAcq(&acq);
        uint64_t dt = now_us() - s;
        if (dt > max_us) max_us = dt;
        CHECK(st == 0x00000102L, "D3DKMTAcquireKeyedMutex unexpected st=0x%08lx", (unsigned long)st);
        ops++;
    }

    InterlockedExchange(&a.stop, 1);
    WaitForMultipleObjects(2, th, TRUE, 3000);
    CloseHandle(th[0]);
    CloseHandle(th[1]);

    KMT_DESTROYKM_ ds = { cr.hKeyedMutex };
    pDest(&ds);

    CHECK(ops >= 100 && max_us < 25000ULL,
          "H8LP-8 d3dkmt shm lock starved: ops=%d max_us=%llu hammer=%ld",
          ops, (unsigned long long)max_us, a.ops);
}

/* =========================================================================
 * 2. H8LP-12: Sharded EnumCache concurrent RegEnumKeyEx / RegEnumValue
 * ========================================================================= */
#define ENUM_KEYS 4
#define ENUM_ITEMS 48

typedef struct {
    HKEY key;
    int tid_idx;
    int fails;
} enum_arg;

static DWORD WINAPI enum_worker_thread(void *arg)
{
    enum_arg *a = (enum_arg *)arg;
    for (int r = 0; r < 15; r++) {
        for (DWORD idx = 0; idx < ENUM_ITEMS; idx++) {
            char name[64];
            DWORD nlen = sizeof(name);
            LONG rc = RegEnumKeyExA(a->key, idx, name, &nlen, NULL, NULL, NULL, NULL);
            if (rc != ERROR_SUCCESS) { a->fails++; break; }
            char vname[64];
            DWORD vnlen = sizeof(vname), vtype = 0, vval = 0, vsz = sizeof(vval);
            rc = RegEnumValueA(a->key, idx, vname, &vnlen, NULL, &vtype, (BYTE *)&vval, &vsz);
            if (rc != ERROR_SUCCESS || vtype != REG_DWORD || vval != idx) { a->fails++; break; }
        }
        char extra[64];
        DWORD elen = sizeof(extra);
        if (RegEnumKeyExA(a->key, ENUM_ITEMS, extra, &elen, NULL, NULL, NULL, NULL) != ERROR_NO_MORE_ITEMS)
            a->fails++;
        elen = sizeof(extra);
        if (RegEnumValueA(a->key, ENUM_ITEMS, extra, &elen, NULL, NULL, NULL, NULL) != ERROR_NO_MORE_ITEMS)
            a->fails++;
    }
    return 0;
}

static void test_h8lp12_enum_cache(void)
{
    const char *root_sub = "Software\\TitaniaTest_H8W4A_Enum_1440";
    HKEY root = NULL;
    LONG rc = RegCreateKeyExA(HKEY_CURRENT_USER, root_sub, 0, NULL, REG_OPTION_VOLATILE,
                              KEY_ALL_ACCESS, NULL, &root, NULL);
    CHECK(rc == ERROR_SUCCESS && root, "RegCreateKeyExA enum root failed rc=%ld", rc);
    if (rc != ERROR_SUCCESS || !root) return;

    HKEY keys[ENUM_KEYS] = {0};
    for (int i = 0; i < ENUM_KEYS; i++) {
        char kname[32];
        snprintf(kname, sizeof(kname), "K%d", i);
        rc = RegCreateKeyExA(root, kname, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &keys[i], NULL);
        CHECK(rc == ERROR_SUCCESS, "create K%d rc=%ld", i, rc);
        for (DWORD j = 0; j < ENUM_ITEMS; j++) {
            char sname[32], vname[32];
            snprintf(sname, sizeof(sname), "sub_%02lu", (unsigned long)j);
            HKEY sk = NULL;
            RegCreateKeyExA(keys[i], sname, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &sk, NULL);
            if (sk) RegCloseKey(sk);
            snprintf(vname, sizeof(vname), "val_%02lu", (unsigned long)j);
            RegSetValueExA(keys[i], vname, 0, REG_DWORD, (const BYTE *)&j, sizeof(j));
        }
    }

    enum_arg args[ENUM_KEYS];
    HANDLE th[ENUM_KEYS];
    for (int i = 0; i < ENUM_KEYS; i++) {
        args[i].key = keys[i];
        args[i].tid_idx = i;
        args[i].fails = 0;
        th[i] = CreateThread(NULL, 0, enum_worker_thread, &args[i], 0, NULL);
    }
    WaitForMultipleObjects(ENUM_KEYS, th, TRUE, 3000);
    for (int i = 0; i < ENUM_KEYS; i++) {
        CloseHandle(th[i]);
        CHECK(args[i].fails == 0, "H8LP-12 enum thread %d fails=%d", i, args[i].fails);
    }

    /* Incremental delete-while-enumerating check (EnumCache gone_gen fast path) */
    for (DWORD left = ENUM_ITEMS; left > 0; left--) {
        char vname[64];
        DWORD vnlen = sizeof(vname);
        rc = RegEnumValueA(keys[0], 0, vname, &vnlen, NULL, NULL, NULL, NULL);
        CHECK(rc == ERROR_SUCCESS, "H8LP-12 inc-delete enum left=%lu rc=%ld", (unsigned long)left, rc);
        if (rc != ERROR_SUCCESS) break;
        rc = RegDeleteValueA(keys[0], vname);
        CHECK(rc == ERROR_SUCCESS, "H8LP-12 inc-delete %s rc=%ld", vname, rc);
    }
    {
        char vname[64];
        DWORD vnlen = sizeof(vname);
        rc = RegEnumValueA(keys[0], 0, vname, &vnlen, NULL, NULL, NULL, NULL);
        CHECK(rc == ERROR_NO_MORE_ITEMS, "H8LP-12 after delete all expected NO_MORE_ITEMS got %ld", rc);
    }

    for (int i = 0; i < ENUM_KEYS; i++) {
        if (!keys[i]) continue;
        for (DWORD j = 0; j < ENUM_ITEMS; j++) {
            char sname[32];
            snprintf(sname, sizeof(sname), "sub_%02lu", (unsigned long)j);
            RegDeleteKeyA(keys[i], sname);
        }
        RegCloseKey(keys[i]);
        char kname[32];
        snprintf(kname, sizeof(kname), "K%d", i);
        RegDeleteKeyA(root, kname);
    }
    RegCloseKey(root);
    RegDeleteKeyA(HKEY_CURRENT_USER, root_sub);
}

/* =========================================================================
 * 3. H8P-19: set_value_sz 0xFFFFFFFF/0xFFFFFFFE wraparound + huge OOM cap
 * ========================================================================= */
static void test_h8p19_reg_set_oom_wrap(void)
{
    const char *sub = "Software\\TitaniaTest_H8W4A_OOM_1440";
    HKEY k = NULL;
    LONG rc = RegCreateKeyExA(HKEY_CURRENT_USER, sub, 0, NULL, REG_OPTION_VOLATILE,
                              KEY_ALL_ACCESS, NULL, &k, NULL);
    CHECK(rc == ERROR_SUCCESS && k, "RegCreateKeyExA oom key failed rc=%ld", rc);
    if (rc != ERROR_SUCCESS || !k) return;

    /* Normal non-terminated string followed by NUL still stores terminator (Windows parity) */
    const char s_ok[] = "abc";
    rc = RegSetValueExA(k, "normal_a", 0, REG_SZ, (const BYTE *)s_ok, 3);
    CHECK(rc == ERROR_SUCCESS, "normal_a set rc=%ld", rc);
    {
        char buf[16] = {0};
        DWORD sz = sizeof(buf), ty = 0;
        rc = RegQueryValueExA(k, "normal_a", NULL, &ty, (BYTE *)buf, &sz);
        CHECK(rc == ERROR_SUCCESS && ty == REG_SZ && sz == 4 && strcmp(buf, "abc") == 0,
              "normal_a query rc=%ld sz=%lu buf=%s", rc, (unsigned long)sz, buf);
    }

    /* Both arches: deterministic <1 ms 2-page guard buffer check for set_value_sz wraparound
     * on 0xFFFFFFFF (ANSI) and 0xFFFFFFFE (UTF-16) -> ERROR_NOACCESS and nothing stored. */
    {
        BYTE *gp = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(gp != NULL, "VirtualAlloc 2-page guard failed gle=%lu", GetLastError());
        if (gp) {
            DWORD oldp = 0, sz = 0;
            VirtualProtect(gp + 4096, 4096, PAGE_NOACCESS, &oldp);
            gp[4094] = 'A'; gp[4095] = 'B';

            rc = RegSetValueExA(k, "wrap_a", 0, REG_SZ, gp + 4094, 0xFFFFFFFFu);
            CHECK(rc == ERROR_NOACCESS, "H8P-19 guard wrap_a expected 998 got %ld", rc);
            CHECK(RegQueryValueExA(k, "wrap_a", NULL, NULL, NULL, &sz) == ERROR_FILE_NOT_FOUND,
                  "H8P-19 wrap_a must not be stored");

            rc = RegSetValueExW(k, L"wrap_w", 0, REG_SZ, gp + 4094, 0xFFFFFFFEu);
            CHECK(rc == ERROR_NOACCESS, "H8P-19 guard wrap_w expected 998 got %ld", rc);
            CHECK(RegQueryValueExW(k, L"wrap_w", NULL, NULL, NULL, &sz) == ERROR_FILE_NOT_FOUND,
                  "H8P-19 wrap_w must not be stored");

            VirtualFree(gp, 0, MEM_RELEASE);
        }
    }

    /* Both arches: 2 MiB REG_BINARY round-trip exercising chunked OP_SET streaming cleanly. */
    {
        const DWORD bsz = 2u << 20;
        BYTE *bin = (BYTE *)malloc(bsz);
        BYTE *rb  = (BYTE *)malloc(bsz);
        CHECK(bin && rb, "malloc 2MiB REG_BINARY");
        if (bin && rb) {
            for (DWORD i = 0; i < bsz; i++) bin[i] = (BYTE)((i * 131u) ^ (i >> 8));
            rc = RegSetValueExA(k, "chunk_bin", 0, REG_BINARY, bin, bsz);
            CHECK(rc == ERROR_SUCCESS, "H8P-19 2MiB chunked OP_SET rc=%ld", rc);
            DWORD qsz = bsz, qty = 0;
            rc = RegQueryValueExA(k, "chunk_bin", NULL, &qty, rb, &qsz);
            CHECK(rc == ERROR_SUCCESS && qty == REG_BINARY && qsz == bsz && memcmp(bin, rb, bsz) == 0,
                  "H8P-19 2MiB chunked query rc=%ld qty=%lu qsz=%lu", rc, (unsigned long)qty, (unsigned long)qsz);
        }
        free(bin);
        free(rb);
    }

#if defined(_WIN64) || defined(__x86_64__)
    /* On x64, genuine Win32 DWORD DataLength bound (> UINT32_MAX UTF-16 bytes) must fail
     * instantaneously with ERROR_NO_SYSTEM_RESOURCES without allocating a 4 GiB snapshot. */
    {
        SIZE_T huge_sz = (SIZE_T)0x100001000ULL;
        BYTE *p = (BYTE *)VirtualAlloc(NULL, huge_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(p != NULL, "VirtualAlloc 4GiB+4KiB failed gle=%lu", GetLastError());
        if (p) {
            DWORD t0 = GetTickCount(), sz = 0;
            rc = RegSetValueExA(k, "ovf_utf16", 0, REG_SZ, p, 0xFFFFFFFFu);
            DWORD dt = GetTickCount() - t0;
            CHECK(rc == ERROR_NO_SYSTEM_RESOURCES && dt < 2000,
                  "H8P-19 RegSetValueExA(0xFFFFFFFF) expected 1450 fast got %ld (%lums)", rc, (unsigned long)dt);
            CHECK(RegQueryValueExA(k, "ovf_utf16", NULL, NULL, NULL, &sz) == ERROR_FILE_NOT_FOUND,
                  "H8P-19 ovf_utf16 must not be stored");
            VirtualFree(p, 0, MEM_RELEASE);
        }
    }
#endif

    RegCloseKey(k);
    RegDeleteKeyA(HKEY_CURRENT_USER, sub);
}

/* =========================================================================
 * 4. H8E-2: Absolute NT timeouts vs KUSER_SHARED_DATA.SystemTime
 * ========================================================================= */
typedef struct {
    ULONG  Length;
    HANDLE RootDirectory;
    void  *ObjectName;
    ULONG  Attributes;
    void  *SecurityDescriptor;
    void  *SecurityQualityOfService;
} NT_OA_;

typedef struct {
    union { NTSTATUS_ Status; void *Pointer; };
    ULONG_PTR Information;
} NT_IOSB_;

typedef NTSTATUS_ (WINAPI *fn_NtCreateDebugObject)(HANDLE *, ULONG, NT_OA_ *, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtWaitForDebugEvent)(HANDLE, BOOLEAN, LARGE_INTEGER *, void *);
typedef NTSTATUS_ (WINAPI *fn_NtSetInformationFile)(HANDLE, NT_IOSB_ *, void *, ULONG, ULONG);

static void test_h8e2_abs_nt_timeout(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandle(ntdll) failed");
    if (!ntdll) return;

    /* 4a. NtWaitForDebugEvent absolute timeout parity against GetSystemTimeAsFileTime */
    fn_NtCreateDebugObject pCreateDbg = (fn_NtCreateDebugObject)GetProcAddress(ntdll, "NtCreateDebugObject");
    fn_NtWaitForDebugEvent pWaitDbg   = (fn_NtWaitForDebugEvent)GetProcAddress(ntdll, "NtWaitForDebugEvent");
    CHECK(pCreateDbg && pWaitDbg, "NtCreateDebugObject/NtWaitForDebugEvent missing");
    if (pCreateDbg && pWaitDbg) {
        HANDLE hdbg = NULL;
        NTSTATUS_ st = pCreateDbg(&hdbg, 0x1F000Fu, NULL, 0);
        CHECK(st == 0 && hdbg != NULL, "NtCreateDebugObject failed st=0x%08lx", (unsigned long)st);
        if (st == 0 && hdbg) {
            BYTE state_buf[256];
            int early = 0;
            for (int i = 0; i < 12; i++) {
                uint64_t t0 = ft_now_100ns();
                LARGE_INTEGER due;
                due.QuadPart = (LONGLONG)(t0 + 20000ULL); /* +2 ms absolute FILETIME */
                st = pWaitDbg(hdbg, FALSE, &due, state_buf);
                uint64_t t1 = ft_now_100ns();
                CHECK(st == 0x00000102L, "NtWaitForDebugEvent abs expected STATUS_TIMEOUT got 0x%08lx", (unsigned long)st);
                if (t1 < (uint64_t)due.QuadPart) early++;
            }
            CHECK(early == 0, "H8E-2 NtWaitForDebugEvent returned early vs GetSystemTimeAsFileTime %d/12 times", early);
            CloseHandle(hdbg);
        }
    }

    /* 4b. Mailslot absolute ReadTimeout via NtSetInformationFile(FileMailslotSetInformation = 27) */
    fn_NtSetInformationFile pSetInfo = (fn_NtSetInformationFile)GetProcAddress(ntdll, "NtSetInformationFile");
    CHECK(pSetInfo != NULL, "NtSetInformationFile missing");
    if (pSetInfo) {
        char mname[96];
        snprintf(mname, sizeof(mname), "\\\\.\\mailslot\\tt_h8w4a_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE ms = CreateMailslotA(mname, 0, 0, NULL);
        CHECK(ms != INVALID_HANDLE_VALUE, "CreateMailslotA failed gle=%lu", GetLastError());
        if (ms != INVALID_HANDLE_VALUE) {
            int early = 0;
            for (int i = 0; i < 10; i++) {
                uint64_t t0 = ft_now_100ns();
                LARGE_INTEGER due;
                due.QuadPart = (LONGLONG)(t0 + 20000ULL); /* +2 ms absolute FILETIME */
                NT_IOSB_ iosb = {0};
                NTSTATUS_ st = pSetInfo(ms, &iosb, &due, sizeof(due), 27 /* FileMailslotSetInformation */);
                CHECK(st == 0, "NtSetInformationFile(FileMailslotSetInformation) st=0x%08lx", (unsigned long)st);
                BYTE rbuf[64];
                DWORD got = 0;
                BOOL ok = ReadFile(ms, rbuf, sizeof(rbuf), &got, NULL);
                DWORD gle = GetLastError();
                uint64_t t1 = ft_now_100ns();
                CHECK(!ok && gle == ERROR_SEM_TIMEOUT, "Mailslot ReadFile expected timeout got ok=%d gle=%lu", ok, (unsigned long)gle);
                if (t1 < (uint64_t)due.QuadPart) early++;
            }
            CHECK(early == 0, "H8E-2 mailslot absolute timeout returned early %d/10 times", early);
            CloseHandle(ms);
        }
    }

    /* 4c. D3DKMTAcquireKeyedMutex absolute timeout parity */
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    if (gdi) {
        fn_kmt pCreate = (fn_kmt)GetProcAddress(gdi, "D3DKMTCreateKeyedMutex2");
        fn_kmt pAcq    = (fn_kmt)GetProcAddress(gdi, "D3DKMTAcquireKeyedMutex");
        fn_kmt pDest   = (fn_kmt)GetProcAddress(gdi, "D3DKMTDestroyKeyedMutex");
        if (pCreate && pAcq && pDest) {
            KMT_CREATEKM2_ cr;
            memset(&cr, 0, sizeof(cr));
            cr.InitialValue = 1;
            if (pCreate(&cr) == 0 && cr.hKeyedMutex) {
                int early = 0;
                for (int i = 0; i < 10; i++) {
                    uint64_t t0 = ft_now_100ns();
                    LONGLONG due = (LONGLONG)(t0 + 20000ULL);
                    KMT_ACQUIREKM_ acq;
                    memset(&acq, 0, sizeof(acq));
                    acq.hKeyedMutex = cr.hKeyedMutex;
                    acq.Key = 999;
                    acq.pTimeout = &due;
                    NTSTATUS_ st = pAcq(&acq);
                    uint64_t t1 = ft_now_100ns();
                    CHECK(st == 0x00000102L, "D3DKMTAcquireKeyedMutex abs expected STATUS_TIMEOUT got 0x%08lx", (unsigned long)st);
                    if (t1 < (uint64_t)due) early++;
                }
                CHECK(early == 0, "H8E-2 D3DKMTAcquireKeyedMutex returned early %d/10 times", early);
                KMT_DESTROYKM_ ds = { cr.hKeyedMutex };
                pDest(&ds);
            }
        }
    }
}

/* =========================================================================
 * 5. H8S-2: ConPTY child pidfd pruning (30 children, zero FD leak)
 * ========================================================================= */
typedef void *HPCON_;
typedef HRESULT (WINAPI *fn_CreatePseudoConsole)(COORD, HANDLE, HANDLE, DWORD, HPCON_ *);
typedef void    (WINAPI *fn_ClosePseudoConsole)(HPCON_);

static int count_open_fds(void)
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(L"Z:\\proc\\self\\fd\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int n = 0;
    do {
        if (fd.cFileName[0] != L'.') n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

static DWORD WINAPI pcon_drain_thread(void *arg)
{
    HANDLE h = (HANDLE)arg;
    char buf[512];
    DWORD got = 0;
    while (ReadFile(h, buf, sizeof(buf), &got, NULL) && got > 0) {}
    return 0;
}

static void test_h8s2_conpty_pidfd_leak(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_CreatePseudoConsole pCreatePC = (fn_CreatePseudoConsole)GetProcAddress(k32, "CreatePseudoConsole");
    fn_ClosePseudoConsole  pClosePC  = (fn_ClosePseudoConsole)GetProcAddress(k32, "ClosePseudoConsole");
    CHECK(pCreatePC && pClosePC, "CreatePseudoConsole/ClosePseudoConsole missing");
    if (!pCreatePC || !pClosePC) return;

    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL;
    CHECK(CreatePipe(&in_r, &in_w, NULL, 0), "CreatePipe in");
    CHECK(CreatePipe(&out_r, &out_w, NULL, 0), "CreatePipe out");

    HPCON_ hpcon = NULL;
    COORD sz = { 80, 25 };
    HRESULT hr = pCreatePC(sz, in_r, out_w, 0, &hpcon);
    CloseHandle(in_r);
    CloseHandle(out_w);
    CHECK(hr == S_OK && hpcon != NULL, "CreatePseudoConsole failed hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !hpcon) {
        CloseHandle(in_w);
        CloseHandle(out_r);
        return;
    }

    HANDLE drainer = CreateThread(NULL, 0, pcon_drain_thread, out_r, 0, NULL);

    char self_exe[MAX_PATH];
    GetModuleFileNameA(NULL, self_exe, sizeof(self_exe));
    char cmdline[MAX_PATH + 32];
    snprintf(cmdline, sizeof(cmdline), "\"%s\" child", self_exe);

    SIZE_T attr_sz = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attr_sz);
    LPPROC_THREAD_ATTRIBUTE_LIST attr = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, attr_sz);
    CHECK(attr != NULL, "HeapAlloc attr");
    CHECK(InitializeProcThreadAttributeList(attr, 1, 0, &attr_sz), "InitProcThreadAttrList");
    CHECK(UpdateProcThreadAttribute(attr, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hpcon, sizeof(hpcon), NULL, NULL),
          "UpdateProcThreadAttribute(PSEUDOCONSOLE)");

    int fds_base = -1;
    enum { TOTAL = 30, BATCH = 5 };
    for (int base = 0; base < TOTAL; base += BATCH) {
        HANDLE procs[BATCH] = {0};
        int launched = 0;
        for (int b = 0; b < BATCH && base + b < TOTAL; b++) {
            STARTUPINFOEXA siex;
            memset(&siex, 0, sizeof(siex));
            siex.StartupInfo.cb = sizeof(siex);
            siex.lpAttributeList = attr;
            PROCESS_INFORMATION pi;
            memset(&pi, 0, sizeof(pi));
            char cmd_mut[MAX_PATH + 32];
            strcpy(cmd_mut, cmdline);
            BOOL ok = CreateProcessA(NULL, cmd_mut, NULL, NULL, FALSE,
                                     EXTENDED_STARTUPINFO_PRESENT, NULL, NULL,
                                     &siex.StartupInfo, &pi);
            CHECK(ok, "CreateProcessA ConPTY child %d failed gle=%lu", base + b, GetLastError());
            if (ok) {
                CloseHandle(pi.hThread);
                procs[launched++] = pi.hProcess;
            }
        }
        if (launched > 0) {
            DWORD wr = WaitForMultipleObjects((DWORD)launched, procs, TRUE, 5000);
            CHECK(wr < WAIT_OBJECT_0 + (DWORD)launched, "ConPTY child batch wait failed wr=%lu", (unsigned long)wr);
            for (int b = 0; b < launched; b++) CloseHandle(procs[b]);
        }
        if (base == 0) fds_base = count_open_fds();
    }

    int fds_after = count_open_fds();
    DeleteProcThreadAttributeList(attr);
    HeapFree(GetProcessHeap(), 0, attr);
    pClosePC(hpcon);
    CloseHandle(in_w);
    if (drainer) {
        WaitForSingleObject(drainer, 2000);
        CloseHandle(drainer);
    }
    CloseHandle(out_r);

    CHECK(fds_base > 0 && fds_after > 0, "count_open_fds failed base=%d after=%d", fds_base, fds_after);
    /* Each unpruned child leaks 1 pidfd (25+ leaked after batch 0). Pruned stays within +/- 5 (batch size). */
    CHECK(fds_after - fds_base <= 6,
          "H8S-2 ConPTY leaked pidfds: base=%d after=%d delta=%d",
          fds_base, fds_after, fds_after - fds_base);
}

/* =========================================================================
 * 6. H8-C-7: DsQueue::Close recovery after TerminateThread + services sanity
 * ========================================================================= */
typedef struct {
    UINT64 SourceType;
    UINT16 Capacity;
    INT8   Priority;
    const char *Name;
    void *Device;
} DS_QUEUE_DESC_;

typedef struct DsQueue_ {
    const struct {
        HRESULT (WINAPI *QueryInterface)(struct DsQueue_ *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(struct DsQueue_ *);
        ULONG   (WINAPI *Release)(struct DsQueue_ *);
        void    (WINAPI *EnqueueRequest)(struct DsQueue_ *, const void *);
        void    (WINAPI *EnqueueStatus)(struct DsQueue_ *, void *, UINT32);
        void    (WINAPI *EnqueueSignal)(struct DsQueue_ *, void *, UINT64);
        void    (WINAPI *Submit)(struct DsQueue_ *);
        void    (WINAPI *CancelRequestsWithTag)(struct DsQueue_ *, UINT64, UINT64);
        void    (WINAPI *Close)(struct DsQueue_ *);
    } *lpVtbl;
} DsQueue_;

typedef struct DsFactory_ {
    const struct {
        HRESULT (WINAPI *QueryInterface)(struct DsFactory_ *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(struct DsFactory_ *);
        ULONG   (WINAPI *Release)(struct DsFactory_ *);
        HRESULT (WINAPI *CreateQueue)(struct DsFactory_ *, const DS_QUEUE_DESC_ *, REFIID, void **);
    } *lpVtbl;
} DsFactory_;

DEFINE_GUID(IID_DsFactory_, 0x6924ea0c, 0xc3cd, 0x4826, 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1);
DEFINE_GUID(IID_DsQueue_,   0xcfdbd83f, 0x9e06, 0x4fda, 0x8e, 0xa5, 0x69, 0x04, 0x21, 0x37, 0xf4, 0x9b);

typedef struct {
    void *lpVtbl;
    HANDLE ev_entered;
    volatile LONG refs;
} MockFence;

static HRESULT WINAPI mf_qi(void *self, REFIID riid, void **ppv) { (void)self; (void)riid; (void)ppv; return E_NOINTERFACE; }
static ULONG   WINAPI mf_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockFence *)self)->refs); }
static ULONG   WINAPI mf_release(void *self)
{
    MockFence *f = (MockFence *)self;
    /* Called during DsQueue::Close()'s leftover release on Thread A: signal main and wait to be terminated! */
    SetEvent(f->ev_entered);
    Sleep(5000);
    return (ULONG)InterlockedDecrement(&f->refs);
}
static HRESULT WINAPI mf_stub(void *self) { (void)self; return S_OK; }

static void *g_mock_fence_vtbl[12] = {
    (void *)mf_qi, (void *)mf_addref, (void *)mf_release,
    (void *)mf_stub, (void *)mf_stub, (void *)mf_stub, (void *)mf_stub,
    (void *)mf_stub, (void *)mf_stub, (void *)mf_stub, (void *)mf_stub, (void *)mf_stub
};

static DWORD WINAPI ds_close_victim_thread(void *arg)
{
    DsQueue_ *q = (DsQueue_ *)arg;
    q->lpVtbl->Close(q);
    return 0;
}

static DWORD WINAPI ds_close_waiter_thread(void *arg)
{
    DsQueue_ *q = (DsQueue_ *)arg;
    q->lpVtbl->Close(q);
    return 0;
}

static void test_h8c7_dstorage_services(void)
{
    HMODULE ds = LoadLibraryA("dstorage.dll");
    CHECK(ds != NULL, "LoadLibrary(dstorage.dll) failed gle=%lu", GetLastError());
    if (ds) {
        typedef HRESULT (WINAPI *fn_DStorageGetFactory)(REFIID, void **);
        fn_DStorageGetFactory pGetFac = (fn_DStorageGetFactory)GetProcAddress(ds, "DStorageGetFactory");
        CHECK(pGetFac != NULL, "DStorageGetFactory missing");
        if (pGetFac) {
            DsFactory_ *fac = NULL;
            HRESULT hr = pGetFac(&IID_DsFactory_, (void **)&fac);
            CHECK(hr == S_OK && fac != NULL, "DStorageGetFactory hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && fac) {
                DS_QUEUE_DESC_ desc;
                memset(&desc, 0, sizeof(desc));
                desc.SourceType = 0; /* file */
                desc.Capacity = 0x80;
                desc.Priority = 0;
                DsQueue_ *q = NULL;
                hr = fac->lpVtbl->CreateQueue(fac, &desc, &IID_DsQueue_, (void **)&q);
                CHECK(hr == S_OK && q != NULL, "CreateQueue hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK && q) {
                    MockFence mf;
                    mf.lpVtbl = g_mock_fence_vtbl;
                    mf.ev_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
                    mf.refs = 1;

                    /* Enqueue without Submit so mf stays in staged_ -> released inside Close() */
                    q->lpVtbl->EnqueueSignal(q, &mf, 1);

                    HANDLE victim = CreateThread(NULL, 0, ds_close_victim_thread, q, 0, NULL);
                    CHECK(victim != NULL, "CreateThread ds victim");
                    DWORD wr = WaitForSingleObject(mf.ev_entered, 2000);
                    CHECK(wr == WAIT_OBJECT_0, "victim did not enter Close() release");

                    /* Terminate victim mid-Close() */
                    TerminateThread(victim, 1);
                    WaitForSingleObject(victim, 2000);
                    CloseHandle(victim);

                    /* Now another thread calls Close(): on unmodified code this hangs forever in !worker_done_ */
                    HANDLE waiter = CreateThread(NULL, 0, ds_close_waiter_thread, q, 0, NULL);
                    CHECK(waiter != NULL, "CreateThread ds waiter");
                    wr = WaitForSingleObject(waiter, 1500);
                    CHECK(wr == WAIT_OBJECT_0,
                          "H8-C-7 DsQueue::Close deadlocked after TerminateThread (wr=%lu)", (unsigned long)wr);
                    if (wr == WAIT_OBJECT_0) {
                        CloseHandle(waiter);
                        q->lpVtbl->Release(q);
                    } else {
                        TerminateThread(waiter, 2);
                        CloseHandle(waiter);
                    }
                    CloseHandle(mf.ev_entered);
                }
                fac->lpVtbl->Release(fac);
            }
        }
        FreeLibrary(ds);
    }

    /* Services host_pid concurrent sanity */
    SC_HANDLE scm1 = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE scm2 = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    CHECK(scm1 != NULL && scm2 != NULL, "OpenSCManagerA failed gle=%lu", GetLastError());
    if (scm1) CloseServiceHandle(scm1);
    if (scm2) CloseServiceHandle(scm2);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "child") == 0)
        return 0;

    test_h8lp8_reg_fairness();
    test_h8lp8_shobj_fairness();
    test_h8lp8_d3dkmt_fairness();
    test_h8lp12_enum_cache();
    test_h8p19_reg_set_oom_wrap();
    test_h8e2_abs_nt_timeout();
    test_h8s2_conpty_pidfd_leak();
    test_h8c7_dstorage_services();

    if (g_fails) {
        printf("TEST_H8_W4A_FAIR_CLK_CONPTY_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H8_W4A_FAIR_CLK_CONPTY_1440 OK\n");
    return 0;
}
