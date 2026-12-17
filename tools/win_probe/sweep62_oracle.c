/*
 * sweep62_oracle.c - Sweep Pack 62: VM/Sync/SDDL/IP-DNS/User32-Msg Fuzzer #28
 *
 * Five stateful domains x 200 steps = 1,000 rows:
 *   1. fuzz.nt_mem_adv  VirtualAlloc/Protect/Query, MEM_WRITE_WATCH + Get/ResetWriteWatch, MEM_RESET,
 *                       CreateFileMappingW/MapViewOfFileEx offset/alignment/protection errors,
 *                       NtQueryVirtualMemory classes 0/1/4 (+ invalid class/address).
 *   2. fuzz.nt_sync_adv SRW locks (Try/blocking, model-guided so nothing can deadlock), condition
 *                       variables (SRW/CS, timeout 0), WaitOnAddress/WakeByAddress, InitOnce state
 *                       machine, waitable timers (manual/auto/cancel), SignalObjectAndWait.
 *   3. fuzz.sec_sddl    SID string round trips, CreateWellKnownSid, Equal/EqualPrefix/Length/Valid/
 *                       CopySid, SDDL <-> security descriptor round trips, BuildExplicitAccessWithNameW
 *                       + SetEntriesInAclW + GetExplicitEntriesFromAclW on a growing ACL.
 *   4. fuzz.iphlp_dns   Rtl IPv4/IPv6 string <-> address (Ex), inet_pton/inet_ntop, DnsValidateName_W,
 *                       ConvertLengthToIpv4Mask/ConvertIpv4MaskToLength, interface LUID <-> GUID,
 *                       GetIpAddrTable size query.
 *   5. fuzz.user_msg    window classes, hidden popup/child windows, window longs, properties,
 *                       geometry, coordinate mapping, AdjustWindowRectEx, posted/sent messages,
 *                       timers, parent/child links.
 *
 * Static imports: kernel32 + CRT only (everything else via LoadLibraryA/GetProcAddress).
 * Every step reseeds from (domain seed, step) and draws its random inputs into R[] before any API
 * call. Each step runs under an exception guard (MSVC __try, MinGW unhandled-exception filter +
 * longjmp) so a fault logs "exc:CODE" for that row. Only status codes, GLE, relative offsets, sizes
 * and hashes are logged (no pointers, handles, PIDs, times, host addresses or interface data).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <accctrl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* ---------------- shared scaffolding ---------------- */
static uint64_t g_rng;
static uint32_t R[8];   /* per-step random inputs, drawn before the step body runs */

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t fnv(const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t fnvw(const WCHAR *s) { return s ? fnv(s, wcslen(s) * sizeof(WCHAR)) : 0; }

typedef void (*VFN)(void);
static VFN gp(HMODULE m, const char *n) { return m ? (VFN)GetProcAddress(m, n) : NULL; }
#define H(x) ((unsigned long)(x))

/* Exception guard: one unexpected fault becomes that step's row instead of killing the pack. */
typedef void (*STEP_FN)(char *val, size_t n);
#ifndef _MSC_VER
static jmp_buf g_jb;
static volatile LONG g_armed;
static volatile DWORD g_exc;
static DWORD g_main_tid;
static LONG WINAPI guard_filter(EXCEPTION_POINTERS *ep)
{
    if (g_armed && GetCurrentThreadId() == g_main_tid) {
        g_armed = 0;
        g_exc = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

static DWORD run_guarded(STEP_FN fn, char *val, size_t n)
{
#ifdef _MSC_VER
    __try { fn(val, n); } __except (EXCEPTION_EXECUTE_HANDLER) { return GetExceptionCode(); }
    return 0;
#else
    if (setjmp(g_jb)) return g_exc;
    g_armed = 1;
    fn(val, n);
    g_armed = 0;
    return 0;
#endif
}

/* Reseeding per step keeps later inputs independent of earlier results that differ from Windows. */
static void run_domain(const char *dom, uint64_t seed, STEP_FN fn)
{
    for (int step = 0; step < 200; step++) {
        char key[48], val[320];
        g_rng = seed ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
        if (!g_rng) g_rng = 1;
        (void)rng_next();
        for (int i = 0; i < 8; i++) R[i] = (uint32_t)(rng_next() >> 32);
        snprintf(key, sizeof(key), "fuzz.%s.%03d", dom, step);
        val[0] = 0;
        DWORD exc = run_guarded(fn, val, sizeof(val));
        if (exc) snprintf(val, sizeof(val), "exc:%08lX", H(exc));
        printf("%s\t%s\t0\t-\n", key, val);
    }
}

/* =========================================================================
 * DOMAIN 1: virtual memory, write watch, sections, NtQueryVirtualMemory
 * ========================================================================= */
#define PG 4096u
static struct {
    BYTE *base[4];
    SIZE_T size[4];
    HANDLE map;
    LONG (NTAPI *Nqvm)(HANDLE, PVOID, int, PVOID, SIZE_T, SIZE_T *);
} g_vm;

static const DWORD kProt[8] = { PAGE_READWRITE, PAGE_READONLY, PAGE_NOACCESS, PAGE_EXECUTE_READWRITE, 0,
                                PAGE_READWRITE | PAGE_GUARD, PAGE_WRITECOPY, PAGE_EXECUTE_READ };

static void vm_free(int i)
{
    if (g_vm.base[i]) VirtualFree(g_vm.base[i], 0, MEM_RELEASE);
    g_vm.base[i] = NULL;
    g_vm.size[i] = 0;
}

/* One region of a slot, relative to the slot base. */
static int vm_query(int i, SIZE_T off, char *out, size_t n)
{
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    SIZE_T r = VirtualQuery(g_vm.base[i] + off, &mbi, sizeof(mbi));
    SIZE_T rel = (SIZE_T)((BYTE *)mbi.BaseAddress - g_vm.base[i]);
    SIZE_T reg = mbi.RegionSize;
    if (rel + reg > g_vm.size[i]) reg = g_vm.size[i] - rel;   /* never describe memory past our slot */
    return snprintf(out, n, "%d:%lu:%d:%lX:%lu:%lX:%lX:%lX", r == sizeof(mbi), (unsigned long)(rel / PG),
                    mbi.AllocationBase == g_vm.base[i], (unsigned long)mbi.AllocationProtect,
                    (unsigned long)(reg / PG), (unsigned long)mbi.State, (unsigned long)mbi.Protect,
                    (unsigned long)mbi.Type);
}

static int vm_page_rw(BYTE *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    return VirtualQuery(p, &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE;
}

static void vm_step(char *val, size_t n)
{
    uint32_t op = R[0] % 10, a = R[1], b = R[2], c = R[3];
    int i = (int)(R[4] % 4);
    char q[96];
    if (op == 0 || (op <= 6 && !g_vm.base[i])) {
        uint32_t kind = a % 5, pi = b % 8;
        SIZE_T pages = 1 + c % 16;
        static const DWORD kType[5] = { MEM_RESERVE, MEM_RESERVE | MEM_COMMIT, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH,
                                        MEM_RESERVE | MEM_WRITE_WATCH, MEM_COMMIT | MEM_WRITE_WATCH };
        vm_free(i);
        SetLastError(0);
        BYTE *p = (BYTE *)VirtualAlloc(NULL, pages * PG, kType[kind], kProt[pi]);
        DWORD e = p ? 0 : GetLastError();
        if (p) { g_vm.base[i] = p; g_vm.size[i] = pages * PG; vm_query(i, 0, q, sizeof(q)); }
        else strcpy(q, "-");
        snprintf(val, n, "alloc:%d:%u:%u:%lu:%d:%lu:%s", i, kind, pi, (unsigned long)pages, p != NULL, H(e), q);
        return;
    }
    if (op <= 6) {
        SIZE_T pages = g_vm.size[i] / PG;
        SIZE_T off = (a % pages) * PG + ((b & 0x30) == 0x30 ? 1 : 0);
        SIZE_T len = (1 + c % 4) * PG - ((c & 0x100) ? 1 : 0);
        if (len > g_vm.size[i] - off) len = g_vm.size[i] - off;   /* never touch memory past our slot */
        if (op == 1) {
            uint32_t pi = b % 8;
            SetLastError(0);
            BYTE *p = (BYTE *)VirtualAlloc(g_vm.base[i] + off, len, MEM_COMMIT, kProt[pi]);
            DWORD e = p ? 0 : GetLastError();
            vm_query(i, 0, q, sizeof(q));
            snprintf(val, n, "commit:%d:%lu:%lu:%u:%d:%ld:%lu:%s", i, (unsigned long)off, (unsigned long)len, pi, p != NULL,
                     p ? (long)(p - g_vm.base[i]) : -1L, H(e), q);
        } else if (op == 2) {
            uint32_t pi = (b >> 8) % 8;
            DWORD old = 0xFFFF;
            SetLastError(0);
            BOOL r = VirtualProtect(g_vm.base[i] + off, len, kProt[pi], &old);
            DWORD e = r ? 0 : GetLastError();
            vm_query(i, off, q, sizeof(q));
            snprintf(val, n, "prot:%d:%lu:%lu:%u:%d:%lu:%lX:%s", i, (unsigned long)off, (unsigned long)len, pi, r, H(e),
                     (unsigned long)(r ? old : 0), q);
        } else if (op == 3) {
            SIZE_T qo = (a % pages) * PG + (b % PG);
            vm_query(i, qo, q, sizeof(q));
            snprintf(val, n, "query:%d:%lu:%s", i, (unsigned long)(qo / PG), q);
        } else if (op == 4) {
            /* Touch a page subset (only pages that are committed read/write), then read the watch. */
            uint32_t touched = 0;
            for (SIZE_T p = 0; p < pages && p < 16; p++)
                if (((a >> p) & 1) && vm_page_rw(g_vm.base[i] + p * PG)) { g_vm.base[i][p * PG + (b % PG)] = (BYTE)c; touched |= 1u << p; }
            PVOID addrs[16];
            ULONG_PTR cnt = (c & 3) == 0 ? 2 : 16;
            ULONG gran = 0;
            UINT r = GetWriteWatch((b & 1) ? WRITE_WATCH_FLAG_RESET : 0, g_vm.base[i], g_vm.size[i], addrs, &cnt, &gran);
            uint32_t pm = 0;
            for (ULONG_PTR k = 0; r == 0 && k < cnt && k < 16; k++) {
                SIZE_T pg = (SIZE_T)((BYTE *)addrs[k] - g_vm.base[i]) / PG;
                pm |= pg < 16 ? 1u << pg : 0x80000000u;
            }
            snprintf(val, n, "watch:%d:%04X:%lu:%u:%lu:%lu:%04X", i, touched, (unsigned long)(b & 1), r,
                     r == 0 ? (unsigned long)cnt : 0, (unsigned long)gran, pm);
        } else if (op == 5) {
            ULONG_PTR cnt = 4;
            ULONG gran = 0;
            UINT r1 = ResetWriteWatch(g_vm.base[i] + off, len);
            UINT r2 = GetWriteWatch(0, g_vm.base[i], g_vm.size[i], NULL, &cnt, &gran);
            UINT r3 = GetWriteWatch(2, g_vm.base[i], g_vm.size[i], NULL, NULL, NULL);
            snprintf(val, n, "rwatch:%d:%lu:%lu:%u:%u:%u", i, (unsigned long)off, (unsigned long)len, r1, r2, r3);
        } else {
            SetLastError(0);
            BYTE *p = (BYTE *)VirtualAlloc(g_vm.base[i] + off, len, MEM_RESET, PAGE_NOACCESS);
            DWORD e = p ? 0 : GetLastError();
            SetLastError(0);
            BYTE *p2 = (BYTE *)VirtualAlloc(g_vm.base[i] + off, len, MEM_RESET | MEM_COMMIT, PAGE_READWRITE);
            DWORD e2 = p2 ? 0 : GetLastError();
            vm_query(i, off, q, sizeof(q));
            snprintf(val, n, "reset:%d:%lu:%lu:%d:%lu:%d:%lu:%s", i, (unsigned long)off, (unsigned long)len, p != NULL,
                     H(e), p2 != NULL, H(e2), q);
        }
        return;
    }
    if (op == 7) {
        static const DWORD kMp[5] = { PAGE_READWRITE, PAGE_READONLY, PAGE_EXECUTE_READWRITE, PAGE_WRITECOPY, 0 };
        static const DWORD kSz[4] = { 0, PG, 65536 + PG, 200000 };
        uint32_t pi = a % 5, si = b % 4;
        SetLastError(0);
        HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, kMp[pi] | ((c & 7) == 0 ? SEC_RESERVE : 0), 0, kSz[si], NULL);
        DWORD e = GetLastError();
        if (m) { if (g_vm.map) CloseHandle(g_vm.map); g_vm.map = m; }   /* a failed create keeps the last section */
        snprintf(val, n, "section:%u:%u:%d:%d:%lu", pi, si, (c & 7) == 0, m != NULL, H(e));
        return;
    }
    if (op == 8) {
        if (!g_vm.map) { snprintf(val, n, "view:nomap"); return; }
        static const DWORD kAcc[5] = { FILE_MAP_WRITE, FILE_MAP_READ, FILE_MAP_EXECUTE | FILE_MAP_READ, FILE_MAP_COPY,
                                       FILE_MAP_ALL_ACCESS };
        static const DWORD kOff[4] = { 0, PG, 65536, 0x100000 };
        static const SIZE_T kLen[3] = { 0, PG, 1 << 20 };
        uint32_t ai = a % 5, oi = b % 4, li = c % 3, hi = R[5] % 3;
        BYTE *hint = NULL;
        if (hi == 1 && g_vm.base[i]) hint = g_vm.base[i];            /* in use */
        else if (hi == 2 && g_vm.base[i]) hint = g_vm.base[i] + PG;  /* not 64K aligned */
        SetLastError(0);
        BYTE *v = (BYTE *)MapViewOfFileEx(g_vm.map, kAcc[ai], 0, kOff[oi], kLen[li], hint);
        DWORD e = v ? 0 : GetLastError();
        char vq[64] = "-";
        if (v) {
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            VirtualQuery(v, &mbi, sizeof(mbi));
            snprintf(vq, sizeof(vq), "%lX:%lX:%lX:%lX", (unsigned long)mbi.AllocationProtect, (unsigned long)mbi.State,
                     (unsigned long)mbi.Protect, (unsigned long)mbi.Type);
            UnmapViewOfFile(v);
        }
        snprintf(val, n, "view:%u:%u:%u:%u:%d:%lu:%s", ai, oi, li, hint ? hi : 0, v != NULL, H(e), vq);
        return;
    }
    /* op 9: section coherence across two views, then NtQueryVirtualMemory classes. */
    uint32_t act = a % 4;
    if (act == 0) {
        HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 2 * PG, NULL);
        BYTE *w = m ? (BYTE *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        BYTE *r = m ? (BYTE *)MapViewOfFile(m, FILE_MAP_READ, 0, 0, PG) : NULL;
        uint32_t h = 0;
        if (w && r) {
            for (unsigned k = 0; k < 64; k++) w[(b + k * 61) % PG] = (BYTE)(c + k);
            h = fnv(r, PG);
        }
        if (w) UnmapViewOfFile(w);
        if (r) UnmapViewOfFile(r);
        if (m) CloseHandle(m);
        snprintf(val, n, "coherent:%d:%d:%d:%08X", m != NULL, w != NULL, r != NULL, h);
        return;
    }
    if (!g_vm.Nqvm) { snprintf(val, n, "nqvm:noapi"); return; }
    BYTE *addr = g_vm.base[i] ? g_vm.base[i] + (b % (g_vm.size[i] / PG)) * PG : (BYTE *)&g_vm;
    if (act == 1) {
        static const SIZE_T kLen[3] = { sizeof(MEMORY_BASIC_INFORMATION), sizeof(MEMORY_BASIC_INFORMATION) - 1, 0 };
        MEMORY_BASIC_INFORMATION mbi;
        SIZE_T ret = 0xFFFF;
        uint32_t li = c % 3, bad = (R[5] % 4) == 0;
        void *qa = bad ? (void *)~(ULONG_PTR)0xFFFF : (void *)addr;
        LONG st = g_vm.Nqvm(GetCurrentProcess(), qa, 0, &mbi, kLen[li], &ret);
        LONG st2 = g_vm.Nqvm(GetCurrentProcess(), addr, 99, &mbi, sizeof(mbi), NULL);
        LONG st3 = g_vm.Nqvm(NULL, addr, 0, &mbi, sizeof(mbi), NULL);
        snprintf(val, n, "nqvm0:%d:%u:%u:%08lX:%lu:%08lX:%08lX", g_vm.base[i] != NULL, li, bad, H(st),
                 (unsigned long)(st == 0 ? ret : 0), H(st2), H(st3));
    } else if (act == 2) {
        /* Class 1 (working set list) with too-small buffers: only the status is host independent. */
        ULONG_PTR buf[2];
        SIZE_T ret = 0;
        LONG st = g_vm.Nqvm(GetCurrentProcess(), NULL, 1, buf, (c & 1) ? sizeof(buf) : 0, &ret);
        snprintf(val, n, "nqvm1:%u:%08lX", c & 1, H(st));
    } else {
        ULONG_PTR wsx[2] = { (ULONG_PTR)addr, 0 };
        LONG st = g_vm.Nqvm(GetCurrentProcess(), NULL, 4, wsx, (c & 1) ? sizeof(wsx) : sizeof(wsx) - 1, NULL);
        snprintf(val, n, "nqvm4:%d:%u:%08lX", g_vm.base[i] != NULL, c & 1, H(st));
    }
}

static void fuzz_nt_mem_adv(void)
{
    memset(&g_vm, 0, sizeof(g_vm));
    g_vm.Nqvm = (LONG (NTAPI *)(HANDLE, PVOID, int, PVOID, SIZE_T, SIZE_T *))gp(GetModuleHandleA("ntdll.dll"), "NtQueryVirtualMemory");
    g_vm.map = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536 + PG, NULL);
    run_domain("nt_mem_adv", 0x4E544D454D363231ULL, vm_step);
    for (int i = 0; i < 4; i++) vm_free(i);
    if (g_vm.map) CloseHandle(g_vm.map);
    g_vm.map = NULL;
}

/* =========================================================================
 * DOMAIN 2: SRW / condition variables / WaitOnAddress / InitOnce / timers
 * ========================================================================= */
static struct {
    SRWLOCK srw[2];
    int ex[2], sh[2];
    CONDITION_VARIABLE cv;
    CRITICAL_SECTION cs;
    INIT_ONCE once;
    int once_st;   /* 0 idle, 1 sync pending, 2 async pending, 3 done */
    volatile LONGLONG word;
    HANDLE timer[2], ev_auto, ev_man, sem, mtx;
    int mtx_own;
    BOOL (WINAPI *Woa)(volatile VOID *, PVOID, SIZE_T, DWORD);
    void (WINAPI *WakeOne)(PVOID);
    void (WINAPI *WakeAll)(PVOID);
} g_sy;

static BOOL CALLBACK sy_once_cb(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once;
    if (ctx) *ctx = (PVOID)(ULONG_PTR)0x6200;
    return param != NULL;
}

static const char *sy_wait_str(DWORD r, char *b, size_t n)
{
    snprintf(b, n, "%lX", H(r));
    return b;
}

static void sy_step(char *val, size_t n)
{
    uint32_t op = R[0] % 12, a = R[1], b = R[2], c = R[3];
    int i = (int)(a % 2);
    SRWLOCK *l = &g_sy.srw[i];
    if (op == 0) {
        int pre = g_sy.ex[i] * 10 + g_sy.sh[i];
        BOOLEAN r = TryAcquireSRWLockExclusive(l);
        if (r) g_sy.ex[i] = 1;
        snprintf(val, n, "tryex:%d:%d:%d", i, pre, r != 0);
    } else if (op == 1) {
        int pre = g_sy.ex[i] * 10 + g_sy.sh[i];
        if (g_sy.sh[i] >= 4) { ReleaseSRWLockShared(l); g_sy.sh[i]--; snprintf(val, n, "trysh:%d:%d:capped", i, pre); return; }
        BOOLEAN r = TryAcquireSRWLockShared(l);
        if (r) g_sy.sh[i]++;
        snprintf(val, n, "trysh:%d:%d:%d", i, pre, r != 0);
    } else if (op == 2) {
        /* Blocking acquire only where a single thread can never wait on itself. */
        const char *what = "skip";
        if (!g_sy.ex[i] && !g_sy.sh[i] && (b & 1)) { AcquireSRWLockExclusive(l); g_sy.ex[i] = 1; what = "ex"; }
        else if (!g_sy.ex[i] && g_sy.sh[i] < 4) { AcquireSRWLockShared(l); g_sy.sh[i]++; what = "sh"; }
        BOOLEAN t1 = TryAcquireSRWLockExclusive(l);
        if (t1) ReleaseSRWLockExclusive(l);
        snprintf(val, n, "acq:%d:%s:%d:%d:%d", i, what, g_sy.ex[i], g_sy.sh[i], t1 != 0);
    } else if (op == 3) {
        const char *what = "none";
        if (g_sy.ex[i]) { ReleaseSRWLockExclusive(l); g_sy.ex[i] = 0; what = "ex"; }
        else if (g_sy.sh[i]) { ReleaseSRWLockShared(l); g_sy.sh[i]--; what = "sh"; }
        BOOLEAN t = TryAcquireSRWLockShared(l);
        if (t) ReleaseSRWLockShared(l);
        snprintf(val, n, "rel:%d:%s:%d", i, what, t != 0);
    } else if (op == 4) {
        int temp = 0;
        ULONG fl = 0;
        if (g_sy.ex[i]) fl = 0;
        else if (g_sy.sh[i]) fl = CONDITION_VARIABLE_LOCKMODE_SHARED;
        else { AcquireSRWLockExclusive(l); temp = 1; }
        if (b & 1) WakeConditionVariable(&g_sy.cv); else WakeAllConditionVariable(&g_sy.cv);
        SetLastError(0);
        BOOL r = SleepConditionVariableSRW(&g_sy.cv, l, 0, fl);
        DWORD e = GetLastError();
        BOOLEAN t = TryAcquireSRWLockExclusive(l);   /* lock must be held again after the call */
        if (t) ReleaseSRWLockExclusive(l);
        if (temp) ReleaseSRWLockExclusive(l);
        snprintf(val, n, "cvsrw:%d:%lu:%d:%d:%lu:%d", i, (unsigned long)fl, temp, r, H(r ? 0 : e), t != 0);
    } else if (op == 5) {
        int depth = 1 + (int)(b % 2);
        for (int k = 0; k < depth; k++) EnterCriticalSection(&g_sy.cs);
        BOOL te = TryEnterCriticalSection(&g_sy.cs);
        SetLastError(0);
        BOOL r = SleepConditionVariableCS(&g_sy.cv, &g_sy.cs, 0);
        DWORD e = GetLastError();
        if (te) LeaveCriticalSection(&g_sy.cs);
        for (int k = 0; k < depth; k++) LeaveCriticalSection(&g_sy.cs);
        snprintf(val, n, "cvcs:%d:%d:%d:%lu", depth, te, r, H(r ? 0 : e));
    } else if (op == 6) {
        if (!g_sy.Woa) { snprintf(val, n, "woa:noapi"); return; }
        static const SIZE_T kSz[7] = { 1, 2, 4, 8, 3, 0, 16 };
        SIZE_T sz = kSz[b % 7];
        if (c & 1) g_sy.word = (LONGLONG)(a & 0xFFFF) * 0x10001;
        LONGLONG cmp = (b & 0x100) ? g_sy.word : g_sy.word ^ 0x10;
        SetLastError(0);
        BOOL r = g_sy.Woa(&g_sy.word, &cmp, sz, 0);
        DWORD e = GetLastError();
        if (c & 2) g_sy.WakeOne((PVOID)&g_sy.word); else g_sy.WakeAll((PVOID)&g_sy.word);
        snprintf(val, n, "woa:%lu:%d:%d:%lu", (unsigned long)sz, (b & 0x100) != 0, r, H(r ? 0 : e));
    } else if (op == 7) {
        uint32_t act = b % 6;
        int pre = g_sy.once_st;
        PVOID ctx = NULL;
        BOOL pend = 2, r = -1;
        DWORD e = 0;
        SetLastError(0);
        if (act == 0 && (pre == 0 || pre == 3)) {
            r = InitOnceExecuteOnce(&g_sy.once, sy_once_cb, (c & 1) ? (PVOID)&g_sy : NULL, &ctx);
            if (r) g_sy.once_st = 3;
        } else if (act == 1 && (pre == 0 || pre == 3)) {
            r = InitOnceBeginInitialize(&g_sy.once, 0, &pend, &ctx);
            if (r && pend) g_sy.once_st = 1;
        } else if (act == 2) {
            r = InitOnceBeginInitialize(&g_sy.once, INIT_ONCE_CHECK_ONLY | ((c & 3) == 0 ? INIT_ONCE_ASYNC : 0), &pend, &ctx);
        } else if (act == 3 && pre != 1) {
            r = InitOnceBeginInitialize(&g_sy.once, INIT_ONCE_ASYNC, &pend, &ctx);
            if (r && pend) g_sy.once_st = 2;
        } else if (act == 4) {
            static const DWORD kFl[4] = { 0, INIT_ONCE_ASYNC, INIT_ONCE_INIT_FAILED, INIT_ONCE_ASYNC | INIT_ONCE_INIT_FAILED };
            DWORD fl = kFl[c % 4];
            r = InitOnceComplete(&g_sy.once, fl, (fl & INIT_ONCE_INIT_FAILED) ? NULL : (PVOID)(ULONG_PTR)(0x100 * (1 + c % 7)));
            if (r) g_sy.once_st = (fl & INIT_ONCE_INIT_FAILED) ? 0 : 3;
            pend = (BOOL)fl;
        } else if (act == 5) {
            InitOnceInitialize(&g_sy.once);
            g_sy.once_st = 0;
            r = TRUE;
        }
        if (r == FALSE) e = GetLastError();
        snprintf(val, n, "once:%u:%d:%d:%d:%lu:%d:%lX", act, pre, r, pend, H(e), g_sy.once_st, (unsigned long)(ULONG_PTR)ctx);
    } else if (op == 8) {
        static const DWORD kFl[4] = { 0, CREATE_WAITABLE_TIMER_MANUAL_RESET, 0x2 /* HIGH_RESOLUTION */, 0x4 };
        static const LONGLONG kDue[3] = { 1 /* absolute, long past */, -36000000000LL /* 1 h */, 0 };
        static const LONG kPer[3] = { 0, 3600000, -1 };
        uint32_t ti = a % 2, fi = b % 4, di = c % 3, pi = (c >> 4) % 3;
        if ((b >> 4) % 3 == 0 || !g_sy.timer[ti]) {
            if (g_sy.timer[ti]) CloseHandle(g_sy.timer[ti]);
            SetLastError(0);
            g_sy.timer[ti] = CreateWaitableTimerExW(NULL, NULL, kFl[fi], TIMER_ALL_ACCESS);
            if (!g_sy.timer[ti]) {
                snprintf(val, n, "tcreate:%u:%u:0:%lu", ti, fi, H(GetLastError()));
                return;
            }
        }
        LARGE_INTEGER due;
        due.QuadPart = kDue[di];
        SetLastError(0);
        BOOL r = SetWaitableTimer(g_sy.timer[ti], &due, kPer[pi], NULL, NULL, FALSE);
        DWORD e = r ? 0 : GetLastError();
        snprintf(val, n, "tset:%u:%u:%u:%u:%d:%lu", ti, fi, di, pi, r, H(e));
    } else if (op == 9) {
        uint32_t ti = a % 2;
        if (!g_sy.timer[ti]) { snprintf(val, n, "twait:none"); return; }
        char w1[12], w2[12], w3[12];
        /* 20 ms covers an asynchronous expiry of an already-due timer; never a 1 h one. */
        DWORD r1 = WaitForSingleObject(g_sy.timer[ti], 20);
        DWORD r2 = WaitForSingleObject(g_sy.timer[ti], 0);
        BOOL c1 = (b & 1) ? CancelWaitableTimer(g_sy.timer[ti]) : -1;
        DWORD r3 = WaitForSingleObject(g_sy.timer[ti], 0);
        snprintf(val, n, "twait:%u:%s:%s:%d:%s", ti, sy_wait_str(r1, w1, 12), sy_wait_str(r2, w2, 12), c1,
                 sy_wait_str(r3, w3, 12));
    } else if (op == 10) {
        HANDLE objs[6] = { g_sy.ev_auto, g_sy.ev_man, g_sy.sem, g_sy.mtx, g_sy.timer[0], NULL };
        uint32_t si = b % 6, wi = c % 4;
        if (si == 3 && !g_sy.mtx_own && (a & 4)) { WaitForSingleObject(g_sy.mtx, 0); g_sy.mtx_own++; }
        if (si == 4 && !objs[4]) si = 5;
        SetLastError(0);
        DWORD r = SignalObjectAndWait(objs[si], objs[wi], 0, FALSE);
        DWORD e = r == WAIT_FAILED ? GetLastError() : 0;
        if (si == 3 && r != WAIT_FAILED) g_sy.mtx_own--;
        if (wi == 3 && r == WAIT_OBJECT_0) g_sy.mtx_own++;
        char w[12];
        snprintf(val, n, "soaw:%u:%u:%s:%lu:%d", si, wi, sy_wait_str(r, w, 12), H(e), g_sy.mtx_own);
    } else {
        uint32_t act = b % 5;
        BOOL r = -1;
        LONG prev = -99;
        DWORD w = 0xFFFF;
        SetLastError(0);
        if (act == 0) r = ResetEvent(g_sy.ev_man);
        else if (act == 1) r = SetEvent((c & 1) ? g_sy.ev_man : g_sy.ev_auto);
        else if (act == 2) r = ReleaseSemaphore(g_sy.sem, (LONG)(c % 4), &prev);
        else if (act == 3) {
            r = ReleaseMutex(g_sy.mtx);
            if (r) g_sy.mtx_own--;
        } else {
            w = WaitForSingleObject((c & 1) ? g_sy.sem : g_sy.mtx, 0);
            if (!(c & 1) && w == WAIT_OBJECT_0) g_sy.mtx_own++;
        }
        DWORD e = r == FALSE ? GetLastError() : 0;
        snprintf(val, n, "obj:%u:%d:%lu:%ld:%lX:%d", act, r, H(e), (long)prev, H(w), g_sy.mtx_own);
    }
}

static void fuzz_nt_sync_adv(void)
{
    memset((void *)&g_sy, 0, sizeof(g_sy));
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    if (!gp(kb, "WaitOnAddress")) kb = LoadLibraryA("api-ms-win-core-synch-l1-2-0.dll");
    g_sy.Woa = (BOOL (WINAPI *)(volatile VOID *, PVOID, SIZE_T, DWORD))gp(kb, "WaitOnAddress");
    g_sy.WakeOne = (void (WINAPI *)(PVOID))gp(kb, "WakeByAddressSingle");
    g_sy.WakeAll = (void (WINAPI *)(PVOID))gp(kb, "WakeByAddressAll");
    if (!g_sy.WakeOne || !g_sy.WakeAll) g_sy.Woa = NULL;
    InitializeSRWLock(&g_sy.srw[0]);
    InitializeSRWLock(&g_sy.srw[1]);
    InitializeConditionVariable(&g_sy.cv);
    InitializeCriticalSection(&g_sy.cs);
    InitOnceInitialize(&g_sy.once);
    g_sy.ev_auto = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_sy.ev_man = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_sy.sem = CreateSemaphoreW(NULL, 1, 2, NULL);
    g_sy.mtx = CreateMutexW(NULL, FALSE, NULL);
    run_domain("nt_sync_adv", 0x53594E4341445632ULL, sy_step);
    for (int i = 0; i < 2; i++) {
        if (g_sy.ex[i]) ReleaseSRWLockExclusive(&g_sy.srw[i]);
        while (g_sy.sh[i]-- > 0) ReleaseSRWLockShared(&g_sy.srw[i]);
        if (g_sy.timer[i]) CloseHandle(g_sy.timer[i]);
    }
    while (g_sy.mtx_own-- > 0) ReleaseMutex(g_sy.mtx);
    DeleteCriticalSection(&g_sy.cs);
    CloseHandle(g_sy.ev_auto); CloseHandle(g_sy.ev_man); CloseHandle(g_sy.sem); CloseHandle(g_sy.mtx);
}

/* =========================================================================
 * DOMAIN 3: SIDs, SDDL, explicit-access ACLs (advapi32.dll)
 * ========================================================================= */
#define SW_MAX_SID 68
static struct {
    BOOL (WINAPI *S2Sid)(LPCWSTR, PSID *);
    BOOL (WINAPI *Sid2S)(PSID, LPWSTR *);
    BOOL (WINAPI *WkSid)(int, PSID, PSID, DWORD *);
    BOOL (WINAPI *Eq)(PSID, PSID);
    BOOL (WINAPI *EqPre)(PSID, PSID);
    DWORD (WINAPI *Len)(PSID);
    BOOL (WINAPI *Valid)(PSID);
    BOOL (WINAPI *Copy)(DWORD, PSID, PSID);
    BOOL (WINAPI *S2Sd)(LPCWSTR, DWORD, PSECURITY_DESCRIPTOR *, ULONG *);
    BOOL (WINAPI *Sd2S)(PSECURITY_DESCRIPTOR, DWORD, SECURITY_INFORMATION, LPWSTR *, ULONG *);
    void (WINAPI *BuildEa)(EXPLICIT_ACCESS_W *, LPWSTR, DWORD, ACCESS_MODE, DWORD);
    DWORD (WINAPI *SetEnt)(ULONG, EXPLICIT_ACCESS_W *, PACL, PACL *);
    DWORD (WINAPI *GetEnt)(PACL, ULONG *, EXPLICIT_ACCESS_W **);
    BOOL (WINAPI *AclInfo)(PACL, LPVOID, DWORD, ACL_INFORMATION_CLASS);
    BOOL (WINAPI *SdDacl)(PSECURITY_DESCRIPTOR, LPBOOL, PACL *, LPBOOL);
    BOOL (WINAPI *SdCtl)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR_CONTROL, LPDWORD);
    BOOL (WINAPI *SdValid)(PSECURITY_DESCRIPTOR);
    DWORD (WINAPI *SdLen)(PSECURITY_DESCRIPTOR);
    BYTE sid[4][SW_MAX_SID];
    int has[4];
    PACL acl;
} g_se;

static uint32_t se_sid_hash(PSID s)
{
    LPWSTR str = NULL;
    uint32_t h = 0;
    if (s && g_se.Sid2S(s, &str)) { h = fnvw(str); LocalFree(str); }
    return h;
}

static void se_acl_info(PACL acl, char *out, size_t n)
{
    ACL_SIZE_INFORMATION si;
    memset(&si, 0, sizeof(si));
    BOOL r = acl ? g_se.AclInfo(acl, &si, sizeof(si), AclSizeInformation) : FALSE;
    snprintf(out, n, "%d:%lu:%lu", r, (unsigned long)si.AceCount, (unsigned long)si.AclBytesInUse);
}

static const WCHAR *const kSidStr[16] = {
    L"S-1-5-18", L"S-1-1-0", L"S-1-5-32-544", L"BA", L"SY", L"WD", L"S-1-5-21-1-2-3-500", L"S-1-0x10-1",
    L"S-1-5", L"S-1-5-", L"s-1-5-18", L"S-1-5-18-", L"S-1-16-12288", L"", L"XX", L"S-2-5-18" };
static const WCHAR *const kSddl[12] = {
    L"O:BAG:SYD:(A;;GA;;;WD)", L"D:P(A;OICI;FA;;;SY)(A;;0x1200a9;;;BU)", L"S:(ML;;NW;;;LW)",
    L"D:(D;;GA;;;AN)(A;;GR;;;AU)", L"D:(A;;XX;;;WD)", L"O:ZZ", L"D:(A;;GA;;;S-1-5-21-1-2-3-4)", L"",
    L"D:", L"D:AI(A;ID;FA;;;BA)", L"O:SYG:BAD:PAI(A;;CCDC;;;IU)S:AI(AU;SAFA;WD;;;WD)", L"D:(A;;GA;;;WD" };

static void se_step(char *val, size_t n)
{
    uint32_t op = R[0] % 10, a = R[1], b = R[2], c = R[3];
    int slot = (int)(R[4] % 4);
    char ai[48];
    if (!g_se.S2Sid) { snprintf(val, n, "noapi"); return; }
    if (op == 0) {
        uint32_t si = a % 16;
        PSID s = NULL;
        SetLastError(0);
        BOOL r = g_se.S2Sid(kSidStr[si], &s);
        DWORD e = r ? 0 : GetLastError();
        DWORD len = 0;
        BOOL v = FALSE;
        uint32_t h = 0;
        if (r && s) {
            len = g_se.Len(s);
            v = g_se.Valid(s);
            h = se_sid_hash(s);
            if (len <= SW_MAX_SID && g_se.Copy(SW_MAX_SID, g_se.sid[slot], s)) g_se.has[slot] = 1;
            LocalFree(s);
        }
        snprintf(val, n, "s2sid:%u:%d:%lu:%lu:%d:%08X:%d", si, r, H(e), (unsigned long)len, v, h, slot);
    } else if (op == 1) {
        int type = (int)(a % 128);
        static const DWORD kCb[3] = { 0, 8, SW_MAX_SID };
        DWORD cb = kCb[b % 3];
        PSID dom = (c & 1) && g_se.has[(slot + 1) % 4] ? (PSID)g_se.sid[(slot + 1) % 4] : NULL;
        BYTE tmp[SW_MAX_SID];
        SetLastError(0);
        BOOL r = g_se.WkSid(type, dom, cb ? tmp : NULL, &cb);
        DWORD e = r ? 0 : GetLastError();
        uint32_t h = r ? se_sid_hash(tmp) : 0;
        if (r && cb <= SW_MAX_SID) { memcpy(g_se.sid[slot], tmp, cb); g_se.has[slot] = 1; }
        snprintf(val, n, "wksid:%d:%d:%d:%lu:%lu:%08X", type, dom != NULL, r, H(e), (unsigned long)cb, h);
    } else if (op == 2) {
        int j = (int)(a % 4);
        if (!g_se.has[slot] || !g_se.has[j]) { snprintf(val, n, "cmp:empty:%d:%d", slot, j); return; }
        PSID x = g_se.sid[slot], y = g_se.sid[j];
        BYTE tmp[SW_MAX_SID];
        DWORD need = g_se.Len(x);
        DWORD cb = (b & 1) ? need : need - 1 - (b % 4);
        SetLastError(0);
        BOOL cr = g_se.Copy(cb, tmp, x);
        DWORD e = cr ? 0 : GetLastError();
        snprintf(val, n, "cmp:%d:%d:%d:%d:%lu:%lu:%d:%d:%lu:%d", slot, j, g_se.Eq(x, y) != 0, g_se.EqPre(x, y) != 0,
                 (unsigned long)need, (unsigned long)g_se.Len(y), g_se.Valid(y) != 0, cr, H(e),
                 cr && memcmp(tmp, x, need) == 0);
    } else if (op == 3) {
        /* Hand-built SIDs: revision, sub-authority count and authority edge cases. */
        BYTE s[SW_MAX_SID + 8];
        memset(s, 0, sizeof(s));
        static const BYTE kRev[3] = { 1, 2, 0 };
        static const BYTE kCnt[5] = { 0, 1, 15, 16, 255 };
        s[0] = kRev[a % 3];
        s[1] = kCnt[b % 5];
        s[7] = (BYTE)(c % 20);
        for (int k = 0; k < 16; k++) s[8 + k * 4] = (BYTE)(k + 1);
        BOOL v = g_se.Valid(s);
        LPWSTR str = NULL;
        SetLastError(0);
        BOOL r = g_se.Sid2S(s, &str);
        DWORD e = r ? 0 : GetLastError();
        uint32_t h = fnvw(str);
        if (str) LocalFree(str);
        snprintf(val, n, "rawsid:%u:%u:%u:%d:%d:%lu:%08X", s[0], s[1], s[7], v != 0, r, H(e), h);
    } else if (op == 4 || op == 5) {
        uint32_t si = a % 12;
        DWORD rev = (b % 5 == 0) ? 2 : 1;
        PSECURITY_DESCRIPTOR sd = NULL;
        ULONG sz = 0;
        SetLastError(0);
        BOOL r = g_se.S2Sd(kSddl[si], rev, (c % 7 == 0) ? NULL : &sd, (b & 2) ? &sz : NULL);
        DWORD e = r ? 0 : GetLastError();
        if (!r || !sd) { snprintf(val, n, "sddl:%u:%lu:%d:%lu", si, (unsigned long)rev, r, H(e)); return; }
        if (op == 4) {
            static const SECURITY_INFORMATION kInfo[5] = { 0x1F, 0x1, 0x6, 0x8 | 0x10, 0x4 };
            SECURITY_INFORMATION inf = kInfo[c % 5];
            LPWSTR str = NULL;
            ULONG len = 0;
            BOOL r2 = g_se.Sd2S(sd, 1, inf, &str, &len);
            uint32_t h = fnvw(str);
            PSECURITY_DESCRIPTOR sd2 = NULL;
            ULONG sz2 = 0;
            BOOL r3 = str ? g_se.S2Sd(str, 1, &sd2, &sz2) : FALSE;
            LPWSTR str2 = NULL;
            BOOL r4 = sd2 ? g_se.Sd2S(sd2, 1, inf, &str2, NULL) : FALSE;
            int same = str && str2 && wcscmp(str, str2) == 0;
            LPWSTR str3 = NULL;
            SetLastError(0);
            BOOL r5 = g_se.Sd2S(sd, 3, inf, &str3, NULL);   /* unknown revision */
            DWORD e5 = r5 ? 0 : GetLastError();
            if (str3) LocalFree(str3);
            if (str) LocalFree(str);
            if (str2) LocalFree(str2);
            if (sd2) LocalFree(sd2);
            snprintf(val, n, "sddl_rt:%u:%lu:%lX:%d:%lu:%08X:%d:%lu:%d:%d:%d:%lu", si, (unsigned long)sz, (unsigned long)inf,
                     r2, (unsigned long)len, h, r3, (unsigned long)sz2, r4, same, r5, H(e5));
        } else {
            BOOL present = 2, def = 2;
            PACL dacl = NULL;
            SECURITY_DESCRIPTOR_CONTROL ctl = 0;
            DWORD rv = 0;
            BOOL r2 = g_se.SdDacl(sd, &present, &dacl, &def);
            BOOL r3 = g_se.SdCtl(sd, &ctl, &rv);
            se_acl_info(dacl, ai, sizeof(ai));
            snprintf(val, n, "sddl_sd:%u:%lu:%d:%d:%d:%d:%X:%lu:%s:%d:%lu", si, (unsigned long)sz, r2, present, def, r3,
                     (unsigned)ctl, (unsigned long)rv, ai, g_se.SdValid(sd) != 0,
                     (unsigned long)g_se.SdLen(sd));
        }
        LocalFree(sd);
    } else if (op == 6 || op == 8) {
        static const WCHAR *const kTrustee[6] = { L"Everyone", L"SYSTEM", L"BUILTIN\\Administrators", L"Administrators",
                                                  L"NoSuchUser_sweep62", L"CREATOR OWNER" };
        static const DWORD kPerm[4] = { GENERIC_READ, GENERIC_ALL, 0x1200A9, 0 };
        static const ACCESS_MODE kMode[5] = { GRANT_ACCESS, SET_ACCESS, DENY_ACCESS, REVOKE_ACCESS, SET_AUDIT_SUCCESS };
        static const DWORD kInh[3] = { NO_INHERITANCE, SUB_CONTAINERS_AND_OBJECTS_INHERIT, INHERIT_ONLY | OBJECT_INHERIT_ACE };
        EXPLICIT_ACCESS_W ea[2];
        ULONG cnt = 1 + (c & 1);
        uint32_t ti[2] = { a % 6, (a >> 8) % 6 }, mi[2] = { b % 5, (b >> 8) % 5 };
        for (ULONG k = 0; k < 2; k++) {
            memset(&ea[k], 0, sizeof(ea[k]));
            g_se.BuildEa(&ea[k], (LPWSTR)kTrustee[ti[k]], kPerm[(c >> (4 + k * 2)) % 4], kMode[mi[k]], kInh[(c >> (8 + k * 2)) % 3]);
            if (op == 8 && g_se.has[(slot + k) % 4]) {
                /* Same entry, but the trustee given as a SID. */
                ea[k].Trustee.TrusteeForm = TRUSTEE_IS_SID;
                ea[k].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
                ea[k].Trustee.ptstrName = (LPWSTR)(void *)g_se.sid[(slot + k) % 4];
            }
        }
        PACL nacl = NULL;
        DWORD rc = g_se.SetEnt(cnt, ea, g_se.acl, (R[5] % 9 == 0) ? NULL : &nacl);
        if (rc == ERROR_SUCCESS && nacl) { if (g_se.acl) LocalFree(g_se.acl); g_se.acl = nacl; }
        else if (nacl) LocalFree(nacl);
        se_acl_info(g_se.acl, ai, sizeof(ai));
        snprintf(val, n, "setent:%d:%lu:%u:%u:%u:%u:%lu:%s", op == 8, (unsigned long)cnt, ti[0], mi[0], ti[1], mi[1],
                 (unsigned long)rc, ai);
    } else if (op == 7) {
        if (!g_se.acl) { snprintf(val, n, "getent:noacl"); return; }
        ULONG cnt = 0xFFFF;
        EXPLICIT_ACCESS_W *list = NULL;
        DWORD rc = g_se.GetEnt(g_se.acl, &cnt, &list);
        uint32_t h = 0;
        if (rc == ERROR_SUCCESS && list) {
            for (ULONG k = 0; k < cnt && k < 64; k++) {
                uint32_t e[5] = { list[k].grfAccessPermissions, (uint32_t)list[k].grfAccessMode, list[k].grfInheritance,
                                  (uint32_t)list[k].Trustee.TrusteeForm,
                                  list[k].Trustee.TrusteeForm == TRUSTEE_IS_SID ? se_sid_hash((PSID)list[k].Trustee.ptstrName) : 0 };
                h = h * 31u + fnv(e, sizeof(e));
            }
            LocalFree(list);
        }
        snprintf(val, n, "getent:%lu:%lu:%08X", (unsigned long)rc,
                 rc == ERROR_SUCCESS ? (unsigned long)cnt : 0, h);
    } else {
        if (g_se.acl) LocalFree(g_se.acl);
        g_se.acl = NULL;
        PACL nacl = NULL;
        DWORD rc = g_se.SetEnt(0, NULL, NULL, &nacl);
        se_acl_info(nacl, ai, sizeof(ai));
        if (rc == ERROR_SUCCESS && (a & 1)) g_se.acl = nacl;
        else if (nacl) LocalFree(nacl);
        snprintf(val, n, "aclreset:%lu:%d:%s", (unsigned long)rc, g_se.acl != NULL, ai);
    }
}

static void fuzz_sec_sddl(void)
{
    HMODULE h = LoadLibraryA("advapi32.dll");
    memset(&g_se, 0, sizeof(g_se));
    g_se.S2Sid = (BOOL (WINAPI *)(LPCWSTR, PSID *))gp(h, "ConvertStringSidToSidW");
    g_se.Sid2S = (BOOL (WINAPI *)(PSID, LPWSTR *))gp(h, "ConvertSidToStringSidW");
    g_se.WkSid = (BOOL (WINAPI *)(int, PSID, PSID, DWORD *))gp(h, "CreateWellKnownSid");
    g_se.Eq = (BOOL (WINAPI *)(PSID, PSID))gp(h, "EqualSid");
    g_se.EqPre = (BOOL (WINAPI *)(PSID, PSID))gp(h, "EqualPrefixSid");
    g_se.Len = (DWORD (WINAPI *)(PSID))gp(h, "GetLengthSid");
    g_se.Valid = (BOOL (WINAPI *)(PSID))gp(h, "IsValidSid");
    g_se.Copy = (BOOL (WINAPI *)(DWORD, PSID, PSID))gp(h, "CopySid");
    g_se.S2Sd = (BOOL (WINAPI *)(LPCWSTR, DWORD, PSECURITY_DESCRIPTOR *, ULONG *))gp(h, "ConvertStringSecurityDescriptorToSecurityDescriptorW");
    g_se.Sd2S = (BOOL (WINAPI *)(PSECURITY_DESCRIPTOR, DWORD, SECURITY_INFORMATION, LPWSTR *, ULONG *))gp(h, "ConvertSecurityDescriptorToStringSecurityDescriptorW");
    g_se.BuildEa = (void (WINAPI *)(EXPLICIT_ACCESS_W *, LPWSTR, DWORD, ACCESS_MODE, DWORD))gp(h, "BuildExplicitAccessWithNameW");
    g_se.SetEnt = (DWORD (WINAPI *)(ULONG, EXPLICIT_ACCESS_W *, PACL, PACL *))gp(h, "SetEntriesInAclW");
    g_se.GetEnt = (DWORD (WINAPI *)(PACL, ULONG *, EXPLICIT_ACCESS_W **))gp(h, "GetExplicitEntriesFromAclW");
    g_se.AclInfo = (BOOL (WINAPI *)(PACL, LPVOID, DWORD, ACL_INFORMATION_CLASS))gp(h, "GetAclInformation");
    g_se.SdDacl = (BOOL (WINAPI *)(PSECURITY_DESCRIPTOR, LPBOOL, PACL *, LPBOOL))gp(h, "GetSecurityDescriptorDacl");
    g_se.SdCtl = (BOOL (WINAPI *)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR_CONTROL, LPDWORD))gp(h, "GetSecurityDescriptorControl");
    g_se.SdValid = (BOOL (WINAPI *)(PSECURITY_DESCRIPTOR))gp(h, "IsValidSecurityDescriptor");
    g_se.SdLen = (DWORD (WINAPI *)(PSECURITY_DESCRIPTOR))gp(h, "GetSecurityDescriptorLength");
    if (!g_se.Sid2S || !g_se.WkSid || !g_se.Eq || !g_se.EqPre || !g_se.Len || !g_se.Valid || !g_se.Copy || !g_se.S2Sd ||
        !g_se.Sd2S || !g_se.BuildEa || !g_se.SetEnt || !g_se.GetEnt || !g_se.AclInfo || !g_se.SdDacl || !g_se.SdCtl ||
        !g_se.SdValid || !g_se.SdLen)
        g_se.S2Sid = NULL;
    run_domain("sec_sddl", 0x5345435344444C32ULL, se_step);
    if (g_se.acl) LocalFree(g_se.acl);
    g_se.acl = NULL;
}

/* =========================================================================
 * DOMAIN 4: IP string conversions, DNS name validation, iphlpapi helpers
 * ========================================================================= */
static struct {
    LONG (NTAPI *V4S2A)(PCWSTR, BOOLEAN, void *, USHORT *);
    LONG (NTAPI *V6S2A)(PCWSTR, void *, ULONG *, USHORT *);
    LONG (NTAPI *V4A2S)(const void *, USHORT, PWSTR, ULONG *);
    LONG (NTAPI *V6A2S)(const void *, ULONG, USHORT, PWSTR, ULONG *);
    int (WINAPI *Pton)(int, const char *, void *);
    const char *(WINAPI *Ntop)(int, const void *, char *, size_t);
    int (WINAPI *WsaErr)(void);
    LONG (WINAPI *DnsValid)(PCWSTR, int);
    DWORD (WINAPI *Len2Mask)(ULONG, ULONG *);
    DWORD (WINAPI *Mask2Len)(ULONG, UINT8 *);
    DWORD (WINAPI *Luid2Guid)(const ULONG64 *, GUID *);
    DWORD (WINAPI *Guid2Luid)(const GUID *, ULONG64 *);
    DWORD (WINAPI *IpTable)(void *, ULONG *, BOOL);
    BYTE v4[4], v6[16];
    ULONG scope;
    USHORT port;
} g_ip;

static const WCHAR *const kV4[12] = { L"1.2.3.4", L"1.2.3.4:80", L"0x7f.1", L"255.255.255.256", L"1.2.3",
                                      L"010.0.0.1", L"0.0.0.0:65535", L"1.2.3.4:65536", L" 1.2.3.4", L"::1",
                                      L"192.168.1.1:0", L"4294967295" };
static const WCHAR *const kV6[12] = { L"::1", L"[fe80::1%3]:443", L"1::2::3", L"::ffff:1.2.3.4", L"[::1]",
                                      L"2001:db8::8a2e:370:7334", L"fe80::1%4294967295", L"[2001:db8::1]:0",
                                      L"1:2:3:4:5:6:7:8:9", L"g::1", L"::", L"[::1]:65536" };
static const char *const kPton[8] = { "1.2.3.4", "::1", "1.2.3", "fe80::1%2", "255.255.255.255", "::ffff:10.0.0.1",
                                      "01.2.3.4", "" };

static void ip_step(char *val, size_t n)
{
    uint32_t op = R[0] % 9, a = R[1], b = R[2], c = R[3];
    WCHAR wb[80];
    char ab[80];
    if (!g_ip.V4S2A) { snprintf(val, n, "noapi"); return; }
    if (op == 0) {
        BYTE ad[4] = { 0xEE, 0xEE, 0xEE, 0xEE };
        USHORT port = 0xEEEE;
        uint32_t si = a % 12;
        LONG st = g_ip.V4S2A(kV4[si], (BOOLEAN)(b & 1), ad, &port);
        if (st == 0) { memcpy(g_ip.v4, ad, 4); g_ip.port = port; }
        snprintf(val, n, "v4s2a:%u:%u:%08lX:%u.%u.%u.%u:%u", si, b & 1, H(st), ad[0], ad[1], ad[2], ad[3], port);
    } else if (op == 1) {
        BYTE ad[16];
        memset(ad, 0xEE, sizeof(ad));
        ULONG scope = 0xEEEE;
        USHORT port = 0xEEEE;
        uint32_t si = a % 12;
        LONG st = g_ip.V6S2A(kV6[si], ad, &scope, &port);
        if (st == 0) { memcpy(g_ip.v6, ad, 16); g_ip.scope = scope; g_ip.port = port; }
        snprintf(val, n, "v6s2a:%u:%08lX:%08X:%lu:%u", si, H(st), fnv(ad, 16), (unsigned long)scope, port);
    } else if (op == 2 || op == 3) {
        static const ULONG kLen[6] = { 0, 1, 8, 16, 22, 65 };
        static const USHORT kPort[3] = { 0, 0x5000, 0xFFFF };
        ULONG len = kLen[a % 6];
        USHORT port = (b & 3) == 3 ? g_ip.port : kPort[b % 3];
        wmemset(wb, L'#', 80);
        LONG st = op == 2 ? g_ip.V4A2S(g_ip.v4, port, wb, &len)
                          : g_ip.V6A2S(g_ip.v6, (c & 1) ? g_ip.scope : 0, port, wb, &len);
        snprintf(val, n, "%s:%u:%u:%08lX:%lu:%08X", op == 2 ? "v4a2s" : "v6a2s", a % 6, port, H(st), (unsigned long)len,
                 st == 0 ? fnvw(wb) : 0);
    } else if (op == 4) {
        if (!g_ip.Pton) { snprintf(val, n, "pton:noapi"); return; }
        static const int kAf[3] = { 2, 23, 99 };
        BYTE out[16];
        memset(out, 0xEE, sizeof(out));
        int af = kAf[b % 3];
        int r = g_ip.Pton(af, kPton[a % 8], out);
        unsigned long e = r < 0 ? (unsigned long)g_ip.WsaErr() : 0;
        if (r == 1 && af == 2) memcpy(g_ip.v4, out, 4);
        if (r == 1 && af == 23) memcpy(g_ip.v6, out, 16);
        snprintf(val, n, "pton:%u:%d:%d:%lX:%08X", a % 8, af, r, e, fnv(out, 16));
    } else if (op == 5) {
        if (!g_ip.Ntop) { snprintf(val, n, "ntop:noapi"); return; }
        static const int kAf[3] = { 2, 23, 99 };
        static const size_t kSz[5] = { 0, 1, 7, 16, 46 };
        int af = kAf[b % 3];
        size_t sz = kSz[a % 5];
        memset(ab, '#', sizeof(ab));
        const char *r = g_ip.Ntop(af, af == 2 ? (const void *)g_ip.v4 : (const void *)g_ip.v6, ab, sz);
        unsigned long e = r ? 0 : (unsigned long)g_ip.WsaErr();
        snprintf(val, n, "ntop:%d:%u:%d:%lX:%08X", af, (unsigned)sz, r != NULL, e, r ? fnv(ab, strlen(ab)) : 0);
    } else if (op == 6) {
        if (!g_ip.DnsValid) { snprintf(val, n, "dns:noapi"); return; }
        static const WCHAR *const kNames[14] = {
            L"example.com", L"a..b", L"*.example.com", L"_ldap._tcp.dc", L"host-1", L"-bad", L"xn--bcher-kva.example",
            L"ex ample", L"1.2.3.4", L"", L"a.b.c.", L"under_score", L"toolonglabel-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com",
            L"*" };
        static const int kFmt[7] = { 0, 1, 2, 3, 4, 5, 99 };
        uint32_t ni = a % 14, fi = b % 7;
        LONG st = g_ip.DnsValid(kNames[ni], kFmt[fi]);
        snprintf(val, n, "dns:%u:%d:%ld", ni, kFmt[fi], (long)st);
    } else if (op == 7) {
        if (!g_ip.Len2Mask) { snprintf(val, n, "mask:noapi"); return; }
        static const ULONG kMask[6] = { 0x00FFFFFFu, 0xFFFFFFFFu, 0, 0x0000FFFFu, 0x00FF00FFu, 0x80FFFFFFu };
        ULONG len = a % 40, mask = 0xEEEEEEEEu;
        UINT8 ml = 0xEE;
        DWORD r1 = g_ip.Len2Mask(len, &mask);
        DWORD r2 = g_ip.Mask2Len((b & 1) && r1 == 0 ? mask : kMask[b % 6], &ml);
        snprintf(val, n, "mask:%lu:%lu:%08lX:%u:%lu:%u", (unsigned long)len, (unsigned long)r1, (unsigned long)mask,
                 b % 6, (unsigned long)r2, ml);
    } else {
        if (!g_ip.Luid2Guid) { snprintf(val, n, "luid:noapi"); return; }
        uint32_t act = a % 4;
        if (act == 3) {
            ULONG sz = 0;
            DWORD r1 = g_ip.IpTable ? g_ip.IpTable(NULL, &sz, FALSE) : 0xFFFF;
            DWORD r2 = g_ip.IpTable ? g_ip.IpTable(NULL, NULL, FALSE) : 0xFFFF;
            snprintf(val, n, "iptable:%lu:%d:%lu", (unsigned long)r1, sz >= 4, (unsigned long)r2);
            return;
        }
        static const ULONG64 kLuid[3] = { 24ULL << 48 /* loopback */, (6ULL << 48) | (0xABCDEFULL << 24), 0 };
        ULONG64 l = kLuid[act], back = 0;
        GUID g;
        memset(&g, 0, sizeof(g));
        DWORD r1 = g_ip.Luid2Guid((b & 3) == 0 ? NULL : &l, &g);
        DWORD r2 = r1 == 0 ? g_ip.Guid2Luid(&g, &back) : g_ip.Guid2Luid(&g, (c & 1) ? &back : NULL);
        snprintf(val, n, "luid:%u:%d:%lu:%lu:%d", act, (b & 3) == 0, (unsigned long)r1, (unsigned long)r2,
                 r1 == 0 && r2 == 0 && back == l);
    }
}

static void fuzz_iphlp_dns(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll"), ws = LoadLibraryA("ws2_32.dll");
    HMODULE ip = LoadLibraryA("iphlpapi.dll"), dn = LoadLibraryA("dnsapi.dll");
    memset(&g_ip, 0, sizeof(g_ip));
    g_ip.V4S2A = (LONG (NTAPI *)(PCWSTR, BOOLEAN, void *, USHORT *))gp(nt, "RtlIpv4StringToAddressExW");
    g_ip.V6S2A = (LONG (NTAPI *)(PCWSTR, void *, ULONG *, USHORT *))gp(nt, "RtlIpv6StringToAddressExW");
    g_ip.V4A2S = (LONG (NTAPI *)(const void *, USHORT, PWSTR, ULONG *))gp(nt, "RtlIpv4AddressToStringExW");
    g_ip.V6A2S = (LONG (NTAPI *)(const void *, ULONG, USHORT, PWSTR, ULONG *))gp(nt, "RtlIpv6AddressToStringExW");
    if (!g_ip.V6S2A || !g_ip.V4A2S || !g_ip.V6A2S) g_ip.V4S2A = NULL;
    int (WINAPI *startup)(WORD, void *) = (int (WINAPI *)(WORD, void *))gp(ws, "WSAStartup");
    int (WINAPI *cleanup)(void) = (int (WINAPI *)(void))gp(ws, "WSACleanup");
    g_ip.Pton = (int (WINAPI *)(int, const char *, void *))gp(ws, "inet_pton");
    g_ip.Ntop = (const char *(WINAPI *)(int, const void *, char *, size_t))gp(ws, "inet_ntop");
    g_ip.WsaErr = (int (WINAPI *)(void))gp(ws, "WSAGetLastError");
    if (!g_ip.WsaErr || !startup || !cleanup) { g_ip.Pton = NULL; g_ip.Ntop = NULL; }
    g_ip.DnsValid = (LONG (WINAPI *)(PCWSTR, int))gp(dn, "DnsValidateName_W");
    g_ip.Len2Mask = (DWORD (WINAPI *)(ULONG, ULONG *))gp(ip, "ConvertLengthToIpv4Mask");
    g_ip.Mask2Len = (DWORD (WINAPI *)(ULONG, UINT8 *))gp(ip, "ConvertIpv4MaskToLength");
    if (!g_ip.Mask2Len) g_ip.Len2Mask = NULL;
    g_ip.Luid2Guid = (DWORD (WINAPI *)(const ULONG64 *, GUID *))gp(ip, "ConvertInterfaceLuidToGuid");
    g_ip.Guid2Luid = (DWORD (WINAPI *)(const GUID *, ULONG64 *))gp(ip, "ConvertInterfaceGuidToLuid");
    if (!g_ip.Guid2Luid) g_ip.Luid2Guid = NULL;
    g_ip.IpTable = (DWORD (WINAPI *)(void *, ULONG *, BOOL))gp(ip, "GetIpAddrTable");
    static BYTE wsa[1024];   /* WSADATA */
    int ws_ok = g_ip.Pton && startup(0x0202, wsa) == 0;
    static const BYTE kV4Init[4] = { 10, 0, 0, 1 };
    memcpy(g_ip.v4, kV4Init, 4);
    g_ip.v6[15] = 1;
    run_domain("iphlp_dns", 0x4950484C50444E32ULL, ip_step);
    if (ws_ok) cleanup();
}

/* =========================================================================
 * DOMAIN 5: user32 classes, windows, properties, geometry, messages, timers
 * ========================================================================= */
static struct {
    ATOM (WINAPI *RegEx)(const WNDCLASSEXW *);
    BOOL (WINAPI *InfoEx)(HINSTANCE, LPCWSTR, WNDCLASSEXW *);
    BOOL (WINAPI *Unreg)(LPCWSTR, HINSTANCE);
    HWND (WINAPI *Create)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
    BOOL (WINAPI *Destroy)(HWND);
    LONG_PTR (WINAPI *SetLong)(HWND, int, LONG_PTR);
    LONG_PTR (WINAPI *GetLong)(HWND, int);
    BOOL (WINAPI *SetProp)(HWND, LPCWSTR, HANDLE);
    HANDLE (WINAPI *GetProp)(HWND, LPCWSTR);
    HANDLE (WINAPI *RemProp)(HWND, LPCWSTR);
    int (WINAPI *EnumProps)(HWND, PROPENUMPROCEXW, LPARAM);
    BOOL (WINAPI *SetPos)(HWND, HWND, int, int, int, int, UINT);
    BOOL (WINAPI *Move)(HWND, int, int, int, int, BOOL);
    BOOL (WINAPI *WinRect)(HWND, RECT *);
    BOOL (WINAPI *CliRect)(HWND, RECT *);
    BOOL (WINAPI *C2S)(HWND, POINT *);
    BOOL (WINAPI *S2C)(HWND, POINT *);
    BOOL (WINAPI *Adjust)(RECT *, DWORD, BOOL, DWORD);
    BOOL (WINAPI *Post)(HWND, UINT, WPARAM, LPARAM);
    BOOL (WINAPI *Peek)(MSG *, HWND, UINT, UINT, UINT);
    LRESULT (WINAPI *SendTo)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, PDWORD_PTR);
    UINT_PTR (WINAPI *SetTmr)(HWND, UINT_PTR, UINT, TIMERPROC);
    BOOL (WINAPI *KillTmr)(HWND, UINT_PTR);
    BOOL (WINAPI *IsWin)(HWND);
    HWND (WINAPI *Parent)(HWND);
    HWND (WINAPI *SetPar)(HWND, HWND);
    HWND (WINAPI *Desktop)(void);
    HINSTANCE inst;
    HWND w[4], dead;
} g_um;

static LRESULT (WINAPI *p_DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
static const WCHAR *const kCls[2] = { L"Sweep62A", L"Sweep62B" };

static LRESULT CALLBACK um_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m >= WM_APP && m < WM_APP + 64) return (LRESULT)(w * 3 + (WPARAM)l + (m - WM_APP));
    return p_DefWindowProcW(h, m, w, l);
}

static int um_idx(HWND h)
{
    if (!h) return -1;
    for (int i = 0; i < 4; i++) if (g_um.w[i] == h) return i;
    if (h == g_um.Desktop()) return 8;
    return 9;
}

typedef struct { int cnt; uint32_t sum; } UM_PROPS;
static BOOL CALLBACK um_prop_cb(HWND h, LPWSTR name, HANDLE data, ULONG_PTR lp)
{
    (void)h;
    UM_PROPS *p = (UM_PROPS *)lp;
    if (!IS_INTRESOURCE(name) && wcsncmp(name, L"sw62", 4) == 0) {
        uint32_t e[2] = { fnvw(name), (uint32_t)(ULONG_PTR)data };
        p->cnt++;
        p->sum += fnv(e, sizeof(e));
    }
    return TRUE;
}

static void um_drain(HWND h)
{
    MSG m;
    for (int k = 0; k < 256 && g_um.Peek(&m, h, WM_APP, WM_APP + 63, PM_REMOVE); k++) {}
}

static void um_step(char *val, size_t n)
{
    uint32_t op = R[0] % 15, a = R[1], b = R[2], c = R[3];
    int i = (int)(R[4] % 4);
    if (!g_um.RegEx) { snprintf(val, n, "noapi"); return; }
    for (int k = 0; k < 4; k++) if (g_um.w[k] && !g_um.IsWin(g_um.w[k])) g_um.w[k] = NULL;
    /* Most window ops on an empty slot create the window first; a third keep the dead-handle path. */
    if (!g_um.w[i] && op >= 4 && op != 9 && op != 14 && R[7] % 3) op = 3;
    HWND h = g_um.w[i];
    HWND tgt = h ? h : g_um.dead;
    if (op == 0) {
        uint32_t k = a % 2;
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = (b % 5 == 0) ? 0 : sizeof(wc);
        wc.style = (b & 2) ? CS_DBLCLKS : 0;
        wc.lpfnWndProc = um_proc;
        wc.cbWndExtra = k == 0 ? 16 : 0;
        wc.hInstance = g_um.inst;
        wc.lpszClassName = kCls[k];
        SetLastError(0);
        ATOM at = g_um.RegEx(&wc);
        DWORD e = at ? 0 : GetLastError();
        snprintf(val, n, "reg:%u:%lu:%d:%lu", k, (unsigned long)wc.cbSize, at != 0, H(e));
    } else if (op == 1) {
        static const WCHAR *const kQ[4] = { L"Sweep62A", L"Sweep62B", L"Button", L"NoSuchClass62" };
        uint32_t qi = a % 4;
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = (b % 4 == 0) ? 0 : sizeof(wc);
        SetLastError(0);
        BOOL r = g_um.InfoEx(qi == 2 ? NULL : g_um.inst, kQ[qi], &wc) != 0;   /* returns the class atom */
        DWORD e = r ? 0 : GetLastError();
        if (qi < 2)
            snprintf(val, n, "info:%u:%lu:%d:%lu:%X:%d:%d", qi, (unsigned long)(b % 4 == 0 ? 0 : 1), r, H(e),
                     r ? wc.style : 0, r ? wc.cbWndExtra : -1, r && wc.lpfnWndProc == um_proc);
        else
            snprintf(val, n, "info:%u:%lu:%d:%lu", qi, (unsigned long)(b % 4 == 0 ? 0 : 1), r, H(e));
    } else if (op == 2) {
        uint32_t k = a % 2;
        SetLastError(0);
        BOOL r = g_um.Unreg(kCls[k], g_um.inst);
        DWORD e = r ? 0 : GetLastError();
        snprintf(val, n, "unreg:%u:%d:%lu", k, r, H(e));
    } else if (op == 3) {
        uint32_t k = a % 3;
        int child = i != 0 && g_um.w[0] && (b & 1);
        DWORD style = child ? WS_CHILD | ((b & 2) ? WS_BORDER : 0) : WS_POPUP;
        DWORD ex = (b & 4) ? WS_EX_TOOLWINDOW : 0;
        int x = (int)(c % 400) - 50, y = (int)((c >> 9) % 300), cx = 50 + (int)(R[5] % 300), cy = 40 + (int)(R[6] % 200);
        if (h) { um_drain(h); g_um.Destroy(h); g_um.w[i] = NULL; }
        SetLastError(0);
        HWND nh = g_um.Create(ex, k < 2 ? kCls[k] : L"NoSuchClass62", L"sweep62", style, x, y, cx, cy,
                              child ? g_um.w[0] : NULL, NULL, g_um.inst, NULL);
        DWORD e = nh ? 0 : GetLastError();
        g_um.w[i] = nh;
        snprintf(val, n, "create:%d:%u:%d:%lX:%d:%d:%d:%d:%d:%lu", i, k, child, (unsigned long)ex, x, y, cx, cy, nh != NULL, H(e));
    } else if (op == 4) {
        static const int kIdx[6] = { GWLP_USERDATA, 0, 8, 16, -100, GWLP_ID };
        uint32_t ii = a % 6;
        LONG_PTR v = (LONG_PTR)(LONG)(b & 0x7FFFFFFF);
        SetLastError(0);
        LONG_PTR prev = g_um.SetLong(tgt, kIdx[ii], v);
        DWORD e1 = GetLastError();
        SetLastError(0);
        LONG_PTR got = g_um.GetLong(tgt, kIdx[ii]);
        DWORD e2 = GetLastError();
        LONG_PTR st = g_um.GetLong(tgt, GWL_STYLE), exs = g_um.GetLong(tgt, GWL_EXSTYLE);
        snprintf(val, n, "long:%d:%d:%lX:%lu:%lX:%lu:%lX:%lX", h != NULL, kIdx[ii], (unsigned long)prev, H(e1),
                 (unsigned long)got, H(e2), (unsigned long)st, (unsigned long)exs);
    } else if (op == 5) {
        static const WCHAR *const kP[3] = { L"sw62a", L"sw62b", L"sw62c" };
        uint32_t pi = a % 3, act = b % 3;
        HANDLE v = (HANDLE)(ULONG_PTR)(1 + c % 1000);
        SetLastError(0);
        BOOL r = act == 0 ? g_um.SetProp(tgt, kP[pi], v) : TRUE;
        DWORD e = r ? 0 : GetLastError();
        HANDLE got = act == 2 ? g_um.RemProp(tgt, kP[pi]) : g_um.GetProp(tgt, kP[pi]);
        snprintf(val, n, "prop:%d:%u:%u:%d:%lu:%lu", h != NULL, pi, act, r, H(e), (unsigned long)(ULONG_PTR)got);
    } else if (op == 6) {
        UM_PROPS p = { 0, 0 };
        int r = g_um.EnumProps(tgt, um_prop_cb, (LPARAM)&p);
        snprintf(val, n, "enumprops:%d:%d:%d:%08X", h != NULL, r, p.cnt, p.sum);
    } else if (op == 7) {
        int x = (int)(a % 600) - 100, y = (int)(b % 400) - 50, cx = (int)(c % 500) - 20, cy = (int)(R[5] % 400) - 20;
        UINT fl = SWP_NOZORDER | SWP_NOACTIVATE | ((R[6] % 4) == 0 ? SWP_NOMOVE : 0) | ((R[6] % 4) == 1 ? SWP_NOSIZE : 0);
        int mv = (R[6] >> 8) & 1;
        SetLastError(0);
        BOOL r = mv ? g_um.Move(tgt, x, y, cx, cy, FALSE) : g_um.SetPos(tgt, NULL, x, y, cx, cy, fl);
        DWORD e = r ? 0 : GetLastError();
        RECT wr = { -1, -1, -1, -1 }, cr = { -1, -1, -1, -1 };
        BOOL r1 = g_um.WinRect(tgt, &wr), r2 = g_um.CliRect(tgt, &cr);
        snprintf(val, n, "geom:%d:%d:%X:%d:%d:%d:%d:%d:%lu:%d:%ld,%ld,%ld,%ld:%d:%ld,%ld", h != NULL, mv, fl, x, y, cx, cy, r,
                 H(e), r1, (long)wr.left, (long)wr.top, (long)wr.right, (long)wr.bottom, r2, (long)cr.right, (long)cr.bottom);
    } else if (op == 8) {
        POINT p1 = { (LONG)(a % 500) - 100, (LONG)(b % 500) - 100 }, p2 = p1;
        BOOL r1 = g_um.C2S(tgt, &p1);
        BOOL r2 = g_um.S2C(tgt, &p2);
        snprintf(val, n, "map:%d:%d:%ld,%ld:%d:%ld,%ld", h != NULL, r1, (long)p1.x, (long)p1.y, r2, (long)p2.x, (long)p2.y);
    } else if (op == 9) {
        static const DWORD kSt[6] = { WS_POPUP, WS_OVERLAPPEDWINDOW, WS_CHILD | WS_BORDER, WS_CAPTION,
                                      WS_POPUP | WS_THICKFRAME, WS_DLGFRAME };
        static const DWORD kEx[4] = { 0, WS_EX_CLIENTEDGE, WS_EX_TOOLWINDOW, WS_EX_DLGMODALFRAME };
        RECT rc = { 100, 100, 300, 250 };
        uint32_t si = a % 6, ei = b % 4, menu = c & 1;
        BOOL r = g_um.Adjust(&rc, kSt[si], (BOOL)menu, kEx[ei]);
        snprintf(val, n, "adjust:%u:%u:%u:%d:%ld,%ld,%ld,%ld", si, ei, menu, r, (long)(100 - rc.left), (long)(100 - rc.top),
                 (long)(rc.right - 300), (long)(rc.bottom - 250));
    } else if (op == 10) {
        uint32_t mode = a % 4;   /* 0/1 window, 2 thread queue, 3 dead window */
        HWND dst = mode == 2 ? NULL : mode == 3 ? g_um.dead : tgt;
        UINT msg = WM_APP + (b % 64);
        SetLastError(0);
        BOOL r = g_um.Post(dst, msg, (WPARAM)(c % 1000), (LPARAM)(R[5] % 1000));
        DWORD e = r ? 0 : GetLastError();
        MSG m;
        memset(&m, 0, sizeof(m));
        HWND filt = mode == 2 ? (HWND)-1 : (h ? h : NULL);
        BOOL pk = FALSE;
        if (mode == 2 || h) pk = g_um.Peek(&m, filt, WM_APP, WM_APP + 63, (R[6] & 1) ? PM_REMOVE : PM_NOREMOVE);
        snprintf(val, n, "post:%u:%d:%d:%lu:%d:%d:%u:%lu:%ld", mode, h != NULL, r, H(e), pk, pk ? um_idx(m.hwnd) : -2,
                 pk ? m.message - WM_APP : 0, pk ? (unsigned long)m.wParam : 0, pk ? (long)m.lParam : 0);
    } else if (op == 11) {
        static const UINT kFl[3] = { SMTO_NORMAL, SMTO_ABORTIFHUNG, SMTO_BLOCK };
        DWORD_PTR res = 0xEEEE;
        SetLastError(0);
        LRESULT r = g_um.SendTo(tgt, WM_APP + (a % 64), (WPARAM)(b % 1000), (LPARAM)(c % 1000), kFl[R[5] % 3],
                                (R[6] & 1) ? 100 : 0, &res);
        DWORD e = r ? 0 : GetLastError();
        snprintf(val, n, "smto:%d:%d:%lu:%lu", h != NULL, r != 0, H(e), (unsigned long)res);
    } else if (op == 12) {
        static const UINT kEl[3] = { 0, 10, 100000 };
        UINT_PTR id = 1 + a % 4;
        uint32_t mode = b % 3;   /* 0 set on window, 1 kill on window, 2 thread timer set+kill */
        SetLastError(0);
        if (mode == 2) {
            UINT_PTR t = g_um.SetTmr(NULL, 0, kEl[c % 3], NULL);
            BOOL k = t ? g_um.KillTmr(NULL, t) : FALSE;
            BOOL k2 = g_um.KillTmr(NULL, 0x7FFF0000u);
            snprintf(val, n, "ttimer:%d:%d:%d", t != 0, k, k2);
            return;
        }
        UINT_PTR r = mode == 0 ? g_um.SetTmr(tgt, id, kEl[c % 3], NULL) : (UINT_PTR)g_um.KillTmr(tgt, id);
        DWORD e = r ? 0 : GetLastError();
        snprintf(val, n, "timer:%d:%u:%lu:%lu:%lu", h != NULL, mode, (unsigned long)id, (unsigned long)r, H(e));
    } else if (op == 13) {
        int j = (int)(a % 5);   /* 4 = desktop (NULL) */
        HWND np = j < 4 ? g_um.w[j] : NULL;
        BOOL iw = g_um.IsWin(tgt), iwd = g_um.IsWin(g_um.dead);
        HWND gp0 = g_um.Parent(tgt);
        int doit = h && (b & 1) && (j == 4 || np);
        SetLastError(0);
        HWND old = doit ? g_um.SetPar(h, np) : NULL;
        DWORD e = doit && !old ? GetLastError() : 0;
        HWND gp1 = g_um.Parent(tgt);
        snprintf(val, n, "parent:%d:%d:%d:%d:%d:%d:%d:%lu:%d", i, j, iw, iwd, um_idx(gp0), doit, um_idx(old), H(e), um_idx(gp1));
    } else {
        if (!h) { snprintf(val, n, "destroy:%d:none", i); return; }
        um_drain(h);
        SetLastError(0);
        BOOL r = g_um.Destroy(h);
        DWORD e = r ? 0 : GetLastError();
        int alive = 0;
        for (int k = 0; k < 4; k++) if (g_um.w[k] && g_um.IsWin(g_um.w[k])) alive |= 1 << k;
        snprintf(val, n, "destroy:%d:%d:%lu:%X", i, r, H(e), alive);
    }
}

static void fuzz_user_msg(void)
{
    HMODULE u = LoadLibraryA("user32.dll");
    memset(&g_um, 0, sizeof(g_um));
    g_um.inst = GetModuleHandleW(NULL);
    p_DefWindowProcW = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))gp(u, "DefWindowProcW");
    g_um.RegEx = (ATOM (WINAPI *)(const WNDCLASSEXW *))gp(u, "RegisterClassExW");
    g_um.InfoEx = (BOOL (WINAPI *)(HINSTANCE, LPCWSTR, WNDCLASSEXW *))gp(u, "GetClassInfoExW");
    g_um.Unreg = (BOOL (WINAPI *)(LPCWSTR, HINSTANCE))gp(u, "UnregisterClassW");
    g_um.Create = (HWND (WINAPI *)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID))gp(u, "CreateWindowExW");
    g_um.Destroy = (BOOL (WINAPI *)(HWND))gp(u, "DestroyWindow");
#ifdef _WIN64
    g_um.SetLong = (LONG_PTR (WINAPI *)(HWND, int, LONG_PTR))gp(u, "SetWindowLongPtrW");
    g_um.GetLong = (LONG_PTR (WINAPI *)(HWND, int))gp(u, "GetWindowLongPtrW");
#else
    g_um.SetLong = (LONG_PTR (WINAPI *)(HWND, int, LONG_PTR))gp(u, "SetWindowLongW");
    g_um.GetLong = (LONG_PTR (WINAPI *)(HWND, int))gp(u, "GetWindowLongW");
#endif
    g_um.SetProp = (BOOL (WINAPI *)(HWND, LPCWSTR, HANDLE))gp(u, "SetPropW");
    g_um.GetProp = (HANDLE (WINAPI *)(HWND, LPCWSTR))gp(u, "GetPropW");
    g_um.RemProp = (HANDLE (WINAPI *)(HWND, LPCWSTR))gp(u, "RemovePropW");
    g_um.EnumProps = (int (WINAPI *)(HWND, PROPENUMPROCEXW, LPARAM))gp(u, "EnumPropsExW");
    g_um.SetPos = (BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT))gp(u, "SetWindowPos");
    g_um.Move = (BOOL (WINAPI *)(HWND, int, int, int, int, BOOL))gp(u, "MoveWindow");
    g_um.WinRect = (BOOL (WINAPI *)(HWND, RECT *))gp(u, "GetWindowRect");
    g_um.CliRect = (BOOL (WINAPI *)(HWND, RECT *))gp(u, "GetClientRect");
    g_um.C2S = (BOOL (WINAPI *)(HWND, POINT *))gp(u, "ClientToScreen");
    g_um.S2C = (BOOL (WINAPI *)(HWND, POINT *))gp(u, "ScreenToClient");
    g_um.Adjust = (BOOL (WINAPI *)(RECT *, DWORD, BOOL, DWORD))gp(u, "AdjustWindowRectEx");
    g_um.Post = (BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM))gp(u, "PostMessageW");
    g_um.Peek = (BOOL (WINAPI *)(MSG *, HWND, UINT, UINT, UINT))gp(u, "PeekMessageW");
    g_um.SendTo = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, PDWORD_PTR))gp(u, "SendMessageTimeoutW");
    g_um.SetTmr = (UINT_PTR (WINAPI *)(HWND, UINT_PTR, UINT, TIMERPROC))gp(u, "SetTimer");
    g_um.KillTmr = (BOOL (WINAPI *)(HWND, UINT_PTR))gp(u, "KillTimer");
    g_um.IsWin = (BOOL (WINAPI *)(HWND))gp(u, "IsWindow");
    g_um.Parent = (HWND (WINAPI *)(HWND))gp(u, "GetParent");
    g_um.SetPar = (HWND (WINAPI *)(HWND, HWND))gp(u, "SetParent");
    g_um.Desktop = (HWND (WINAPI *)(void))gp(u, "GetDesktopWindow");
    if (!p_DefWindowProcW || !g_um.InfoEx || !g_um.Unreg || !g_um.Create || !g_um.Destroy || !g_um.SetLong ||
        !g_um.GetLong || !g_um.SetProp || !g_um.GetProp || !g_um.RemProp || !g_um.EnumProps || !g_um.SetPos ||
        !g_um.Move || !g_um.WinRect || !g_um.CliRect || !g_um.C2S || !g_um.S2C || !g_um.Adjust || !g_um.Post ||
        !g_um.Peek || !g_um.SendTo || !g_um.SetTmr || !g_um.KillTmr || !g_um.IsWin || !g_um.Parent || !g_um.SetPar ||
        !g_um.Desktop)
        g_um.RegEx = NULL;
    if (g_um.RegEx) {
        /* A handle that is guaranteed dead: create and destroy a window of a scratch class. */
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = um_proc;
        wc.hInstance = g_um.inst;
        wc.lpszClassName = L"Sweep62Scratch";
        g_um.RegEx(&wc);
        g_um.dead = g_um.Create(0, L"Sweep62Scratch", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, g_um.inst, NULL);
        if (g_um.dead) g_um.Destroy(g_um.dead);
        else g_um.dead = (HWND)(ULONG_PTR)0xDEAD0;
        g_um.Unreg(L"Sweep62Scratch", g_um.inst);
        for (int k = 0; k < 2; k++) {
            wc.cbWndExtra = k == 0 ? 16 : 0;
            wc.lpszClassName = kCls[k];
            g_um.RegEx(&wc);
        }
    }
    run_domain("user_msg", 0x555345524D534732ULL, um_step);
    for (int k = 0; k < 4; k++)
        if (g_um.w[k] && g_um.IsWin(g_um.w[k])) { um_drain(g_um.w[k]); g_um.Destroy(g_um.w[k]); }
    if (g_um.RegEx) {
        MSG m;
        for (int k = 0; k < 256 && g_um.Peek(&m, (HWND)-1, WM_APP, WM_APP + 63, PM_REMOVE); k++) {}
        for (int k = 0; k < 2; k++) g_um.Unreg(kCls[k], g_um.inst);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    SetUnhandledExceptionFilter(guard_filter);
#endif
    printf("# sweep62_oracle: 5 stateful fuzzers x 200 steps = 1000 transitions\n");
    fuzz_nt_mem_adv();
    fuzz_nt_sync_adv();
    fuzz_sec_sddl();
    fuzz_iphlp_dns();
    fuzz_user_msg();
    return 0;
}
