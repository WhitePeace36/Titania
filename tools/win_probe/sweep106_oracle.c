/*
 * sweep106_oracle.c - Wave #23 Sweep Pack 106:
 *                     Deep Game / Anti-Cheat / Loader / Crypto / Net / COM Edge Cases
 *                     (5 domains x 200 steps = 1,000 stateful Win11 26100 probes)
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless, offline, deterministic:
 *   1. fuzz.s106_vm_seh_sync      (200 steps): VirtualAlloc/Alloc2/Protect/Query/Lock,
 *                                              FlushInstructionCache, FileMapping/MapViewOfFile,
 *                                              PAGE_GUARD, MEM_WRITE_WATCH, WaitOnAddress,
 *                                              InitOnce, WaitableTimerEx, SRWLOCK/CS, VEH order.
 *   2. fuzz.s106_loader_pe_actctx (200 steps): GetModuleHandleEx, LoadLibraryEx flags,
 *                                              GetModuleFileName truncation/GLE, resources,
 *                                              Create/Activate/Query/FindActCtx, DllDirectory,
 *                                              GetProcAddress, RtlPcToFileHeader, VerifyVersionInfo.
 *   3. fuzz.s106_crypto_cert_bcrypt(200 steps): BCrypt hash/HMAC/AES-CBC/ECB/GCM/PBKDF2/HKDF/
 *                                              ECDSA/ECDH, CryptEncode/DecodeObjectEx ASN.1,
 *                                              CertStrToName/NameToStr, CertCreateCertificateContext,
 *                                              CertGetNameString, CryptProtect/UnprotectData.
 *   4. fuzz.s106_ws2_pipe_iocp    (200 steps): Loopback-only non-blocking WSASocket/bind/
 *                                              getsockname/setsockopt/getsockopt/ioctlsocket/
 *                                              WSAIoctl/WSAEventSelect/select/WSAPoll/numeric
 *                                              getaddrinfo, named pipes, TransactNamedPipe, IOCP.
 *   5. fuzz.s106_ole_com_xml_js   (200 steps): VariantChangeTypeEx/VarFormat/VarParseNumFromStr,
 *                                              SafeArray multi-dim/lock/copy/redim/FADF_*, BSTR,
 *                                              CoInitializeEx apartment switches, IStream,
 *                                              CLSID/GUID/ProgID, IXMLDOMDocument2 XPath/NS, Stg.
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress).
 * Compiles cleanly with MSVC (/O2 /std:c11) and MinGW-w64 (x64 & x86, -O2 -Wall -Wextra -Werror).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <ole2.h>
#include <objidl.h>
#include <oaidl.h>
#include <oleauto.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#if defined(_MSC_VER) && defined(_M_IX86)
#pragma optimize("y", off)
#endif

static uint64_t g_rng = 1;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static int step_catch(DWORD c)
{
    if (c == EXCEPTION_STACK_OVERFLOW || c == EXCEPTION_BREAKPOINT ||
        c == EXCEPTION_SINGLE_STEP || c == EXCEPTION_GUARD_PAGE)
        return 0;
    if ((c & 0xE0000000u) == 0xC0000000u) return 1;
    if ((c & 0xF0000000u) == 0x80000000u) return 1;
    if (c >= 1u && c <= 0xFFFFu) return 1;
    return 0;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#define GUARD_TRY __try { for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#define GUARD_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } g_step_armed = 0; }
#endif

#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)
#define H(x) ((unsigned long)(x))
#define VSLOT(obj, idx) ((*(void ***)(obj))[(idx)])

static WCHAR   g_tmp[MAX_PATH];
static WCHAR   g_scratch[MAX_PATH];
static HMODULE g_kbase;
static HMODULE g_ntdll;
static HMODULE g_ole32;
static HMODULE g_oleaut32;

static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *p_CoUninitialize)(void);
static void    (WINAPI *p_CoTaskMemFree)(LPVOID);

static void com_release(void *p)
{
    if (p) IUnknown_Release((IUnknown *)p);
}

static void common_init(void)
{
    DWORD n = GetTempPathW(MAX_PATH, g_tmp);
    if (!n || n >= MAX_PATH - 64) {
        g_tmp[0] = 0;
        g_scratch[0] = 0;
    } else {
        if (g_tmp[n - 1] != L'\\') { g_tmp[n] = L'\\'; g_tmp[n + 1] = 0; }
        _snwprintf(g_scratch, MAX_PATH, L"%ssw106_%lu\\", g_tmp, (unsigned long)GetCurrentProcessId());
        g_scratch[MAX_PATH - 1] = 0;
        CreateDirectoryW(g_scratch, NULL);
    }
    g_kbase    = GetModuleHandleA("kernelbase.dll");
    g_ntdll    = GetModuleHandleA("ntdll.dll");
    g_ole32    = LoadLibraryA("ole32.dll");
    g_oleaut32 = LoadLibraryA("oleaut32.dll");

    LOAD(g_ole32, CoInitializeEx);
    LOAD(g_ole32, CoUninitialize);
    LOAD(g_ole32, CoTaskMemFree);

    if (p_CoInitializeEx) p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
}

static void common_cleanup(void)
{
    if (g_scratch[0]) RemoveDirectoryW(g_scratch);
    if (p_CoUninitialize) p_CoUninitialize();
}

typedef void (*SW_STEPFN)(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap);

static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    volatile int step;
    for (step = 0; step < 200; step++) {
        char k[64], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        {
            volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
            STEP_TRY
            if (!ok) { emit(k, stage, "0", "-"); continue; }
            fn(op, a, b, c, d, v, sizeof(v));
            emit(k, v, "0", "-");
            STEP_END(k)
        }
    }
}

/* ============================================================================
 * DOMAIN 1: fuzz.s106_vm_seh_sync (200 steps)
 * ============================================================================ */

static PVOID (WINAPI *p_VirtualAlloc2)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, void *, ULONG);
static BOOL  (WINAPI *p_WaitOnAddress)(volatile VOID *, PVOID, SIZE_T, DWORD);
static VOID  (WINAPI *p_WakeByAddressSingle)(PVOID);
static VOID  (WINAPI *p_WakeByAddressAll)(PVOID);

typedef struct {
    volatile DWORD *addr;
    DWORD new_val;
    int wake_all;
} S106_WAKE_CTX;

static DWORD WINAPI s106_wake_thr(LPVOID arg)
{
    S106_WAKE_CTX *ctx = (S106_WAKE_CTX *)arg;
    InterlockedExchange((volatile LONG *)ctx->addr, (LONG)ctx->new_val);
    if (ctx->wake_all) {
        if (p_WakeByAddressAll) p_WakeByAddressAll((PVOID)ctx->addr);
    } else {
        if (p_WakeByAddressSingle) p_WakeByAddressSingle((PVOID)ctx->addr);
    }
    return 0;
}

static BOOL CALLBACK s106_initonce_cb(PINIT_ONCE io, PVOID param, PVOID *ctx)
{
    (void)io;
    uintptr_t v = (uintptr_t)param;
    if (v == 0) return FALSE;
    if (ctx) *ctx = (PVOID)(uintptr_t)0x1061u;
    return TRUE;
}

static volatile DWORD g_veh_log;
static volatile DWORD g_veh_seq;
#define S106_EXC_CUSTOM 0xE0001060u

static LONG CALLBACK s106_veh_a(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != S106_EXC_CUSTOM) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_log = (g_veh_log << 4) | 1u;
    g_veh_seq++;
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG CALLBACK s106_veh_b(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != S106_EXC_CUSTOM) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_log = (g_veh_log << 4) | 2u;
    g_veh_seq++;
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG CALLBACK s106_veh_stop(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != S106_EXC_CUSTOM) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_log = (g_veh_log << 4) | 3u;
    g_veh_seq++;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void d1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* VirtualAlloc / VirtualProtect / VirtualQuery / VirtualFree */
        static const DWORD prots[5] = { PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE };
        BYTE *base = (BYTE *)VirtualAlloc(NULL, 16384, MEM_RESERVE, PAGE_NOACCESS);
        MEMORY_BASIC_INFORMATION m1, m2;
        memset(&m1, 0, sizeof(m1)); memset(&m2, 0, sizeof(m2));
        SIZE_T q1 = base ? VirtualQuery(base, &m1, sizeof(m1)) : 0;
        BYTE *cm = base ? (BYTE *)VirtualAlloc(base, 4096, MEM_COMMIT, PAGE_READWRITE) : NULL;
        DWORD oldp = 0;
        BOOL pr = (cm != NULL) ? VirtualProtect(cm, 4096, prots[a % 5], &oldp) : FALSE;
        SIZE_T q2 = cm ? VirtualQuery(cm, &m2, sizeof(m2)) : 0;
        BOOL dc = base ? VirtualFree(base, 4096, MEM_DECOMMIT) : FALSE;
        BOOL rl = base ? VirtualFree(base, 0, MEM_RELEASE) : FALSE;
        snprintf(out, cap, "va:%d:%d:%lX:%d:%lX:%d:%lX:%d:%d",
                 base != NULL, q1 > 0, H(m1.State), pr ? 1 : 0, H(oldp), q2 > 0, H(m2.Protect), dc ? 1 : 0, rl ? 1 : 0);
        return;
    }
    case 1: { /* VirtualAlloc2 + VirtualLock/Unlock + FlushInstructionCache + MEM_RESET */
        void *p2 = NULL;
        DWORD e2 = 0;
        if (p_VirtualAlloc2) {
            SetLastError(0);
            p2 = p_VirtualAlloc2(GetCurrentProcess(), NULL, (a & 1) ? 4096u : 0u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, NULL, 0);
            e2 = p2 ? 0u : GetLastError();
        }
        BOOL lk = p2 ? VirtualLock(p2, 4096) : FALSE;
        BOOL ulk = (p2 && lk) ? VirtualUnlock(p2, 4096) : FALSE;
        BOOL fl = p2 ? FlushInstructionCache(GetCurrentProcess(), p2, 64) : FALSE;
        void *rst = p2 ? VirtualAlloc(p2, 4096, MEM_RESET, PAGE_READWRITE) : NULL;
        if (p2) VirtualFree(p2, 0, MEM_RELEASE);
        snprintf(out, cap, "va2:%d:%lu:%d:%d:%d:%d", p2 != NULL, H(e2), lk ? 1 : 0, ulk ? 1 : 0, fl ? 1 : 0, rst != NULL);
        return;
    }
    case 2: { /* CreateFileMappingW / MapViewOfFile / FILE_MAP_COPY / UnmapViewOfFile */
        HANDLE fm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 8192, NULL);
        BYTE *v1 = fm ? (BYTE *)MapViewOfFile(fm, FILE_MAP_ALL_ACCESS, 0, 0, 4096) : NULL;
        BYTE *v2 = fm ? (BYTE *)MapViewOfFile(fm, (a & 1) ? FILE_MAP_COPY : FILE_MAP_READ, 0, 0, 4096) : NULL;
        int coh = -1, cow = -1;
        DWORD vtype = 0;
        if (v1 && v2) {
            v1[0] = 0x5Au;
            coh = (v2[0] == 0x5Au);
            if (a & 1) {
                v2[0] = 0xA5u;
                cow = (v1[0] == 0x5Au && v2[0] == 0xA5u);
            }
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            if (VirtualQuery(v1, &mbi, sizeof(mbi))) vtype = mbi.Type;
        }
        BOOL u1 = v1 ? UnmapViewOfFile(v1) : FALSE;
        BOOL u2 = v2 ? UnmapViewOfFile(v2) : FALSE;
        SetLastError(0);
        BOOL ubad = UnmapViewOfFile((void *)(uintptr_t)0x10000);
        DWORD ebad = ubad ? 0u : GetLastError();
        if (fm) CloseHandle(fm);
        snprintf(out, cap, "map:%d:%d:%d:%lX:%d:%d:%d:%lu", fm != NULL, coh, cow, H(vtype), u1 ? 1 : 0, u2 ? 1 : 0, ubad ? 1 : 0, H(ebad));
        return;
    }
    case 3: { /* MEM_WRITE_WATCH + GetWriteWatch/ResetWriteWatch + PAGE_GUARD */
        BYTE *ww = (BYTE *)VirtualAlloc(NULL, 4 * 4096, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
        ULONG_PTR cnt1 = 8, cnt2 = 8;
        PVOID addrs[8];
        DWORD gran = 0;
        UINT r1 = 999, r2 = 999, r3 = 999;
        int off0 = -1, off1 = -1;
        if (ww) {
            ww[0] = 1;
            ww[2 * 4096] = 2;
            r1 = GetWriteWatch((a & 1) ? WRITE_WATCH_FLAG_RESET : 0u, ww, 4 * 4096, addrs, &cnt1, &gran);
            if (r1 == 0 && cnt1 >= 1) off0 = (int)(((BYTE *)addrs[0] - ww) / 4096);
            if (r1 == 0 && cnt1 >= 2) off1 = (int)(((BYTE *)addrs[1] - ww) / 4096);
            if (!(a & 1)) r3 = ResetWriteWatch(ww, 4 * 4096);
            r2 = GetWriteWatch(0, ww, 4 * 4096, addrs, &cnt2, &gran);
            VirtualFree(ww, 0, MEM_RELEASE);
        }
        BYTE *gp = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        DWORD oldp = 0, p_before = 0, p_after = 0;
        BOOL rpm = FALSE;
        if (gp) {
            gp[0] = 0x77;
            VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            if (VirtualQuery(gp, &mbi, sizeof(mbi))) p_before = mbi.Protect;
            BYTE tmp = 0; SIZE_T nr = 0;
            rpm = ReadProcessMemory(GetCurrentProcess(), gp, &tmp, 1, &nr);
            memset(&mbi, 0, sizeof(mbi));
            if (VirtualQuery(gp, &mbi, sizeof(mbi))) p_after = mbi.Protect;
            VirtualFree(gp, 0, MEM_RELEASE);
        }
        snprintf(out, cap, "ww:%u:%lu:%d:%d:%u:%lu:%u:%lX:%d:%lX",
                 r1, H(cnt1), off0, off1, r2, H(cnt2), r3, H(p_before), rpm ? 1 : 0, H(p_after));
        return;
    }
    case 4: { /* WaitOnAddress / WakeByAddressSingle / WakeByAddressAll */
        if (!p_WaitOnAddress) { snprintf(out, cap, "nowoa"); return; }
        volatile DWORD val = 10;
        DWORD cmp_diff = 20, cmp_same = 10;
        BOOL r1 = p_WaitOnAddress(&val, &cmp_diff, 4, 0); /* differs -> immediate TRUE */
        SetLastError(0);
        BOOL r2 = p_WaitOnAddress(&val, &cmp_same, 4, 0); /* equal + timeout 0 -> FALSE / ERROR_TIMEOUT */
        DWORD e2 = r2 ? 0u : GetLastError();
        SetLastError(0);
        BOOL r3 = p_WaitOnAddress(&val, &cmp_same, 3, 0); /* invalid size 3 -> ERROR_INVALID_PARAMETER */
        DWORD e3 = r3 ? 0u : GetLastError();
        S106_WAKE_CTX wctx = { &val, 99u, (int)(a & 1) };
        HANDLE th = CreateThread(NULL, 0, s106_wake_thr, &wctx, 0, NULL);
        BOOL r4 = FALSE;
        if (th) {
            do {
                r4 = p_WaitOnAddress(&val, &cmp_same, 4, 500);
            } while (r4 && InterlockedCompareExchange((volatile LONG *)&val, 10, 10) == 10);
            WaitForSingleObject(th, 1000);
            CloseHandle(th);
        }
        snprintf(out, cap, "woa:%d:%d:%lu:%d:%lu:%d:%lu", r1 ? 1 : 0, r2 ? 1 : 0, H(e2), r3 ? 1 : 0, H(e3), r4 ? 1 : 0, H(val));
        return;
    }
    case 5: { /* InitOnceExecuteOnce / InitOnceBeginInitialize / InitOnceComplete */
        INIT_ONCE io;
        InitOnceInitialize(&io);
        PVOID ctx = NULL;
        BOOL r0 = InitOnceExecuteOnce(&io, s106_initonce_cb, NULL, &ctx); /* cb returns FALSE */
        BOOL r1 = InitOnceExecuteOnce(&io, s106_initonce_cb, (PVOID)(uintptr_t)1, &ctx);
        PVOID ctx2 = NULL;
        BOOL pend = FALSE;
        BOOL r2 = InitOnceBeginInitialize(&io, INIT_ONCE_CHECK_ONLY, &pend, &ctx2);
        INIT_ONCE io2;
        InitOnceInitialize(&io2);
        BOOL p2 = FALSE, r3 = FALSE, r4 = FALSE;
        r3 = InitOnceBeginInitialize(&io2, 0, &p2, NULL);
        if (r3 && p2) r4 = InitOnceComplete(&io2, 0, (PVOID)(uintptr_t)0x1062u);
        PVOID ctx3 = NULL; BOOL p3 = FALSE;
        BOOL r5 = InitOnceBeginInitialize(&io2, INIT_ONCE_CHECK_ONLY, &p3, &ctx3);
        snprintf(out, cap, "io:%d:%d:%d:%lX:%d:%d:%d:%d:%lX",
                 r0 ? 1 : 0, r1 ? 1 : 0, r2 ? 1 : 0, H((uintptr_t)ctx2), r3 ? 1 : 0, p2 ? 1 : 0, r4 ? 1 : 0, r5 ? 1 : 0, H((uintptr_t)ctx3));
        return;
    }
    case 6: { /* CreateWaitableTimerExW / SetWaitableTimer / CancelWaitableTimer */
        DWORD fl = (a % 3 == 0) ? CREATE_WAITABLE_TIMER_MANUAL_RESET : ((a % 3 == 1) ? 0u : 0xFFFFu);
        SetLastError(0);
        HANDLE tm = CreateWaitableTimerExW(NULL, NULL, fl, TIMER_ALL_ACCESS);
        DWORD e0 = tm ? 0u : GetLastError();
        BOOL st = FALSE, cn = FALSE;
        DWORD w1 = 999, w2 = 999;
        if (tm) {
            LARGE_INTEGER due;
            due.QuadPart = 0; /* immediate */
            st = SetWaitableTimer(tm, &due, 0, NULL, NULL, FALSE);
            w1 = WaitForSingleObject(tm, 50);
            w2 = WaitForSingleObject(tm, 0);
            cn = CancelWaitableTimer(tm);
            CloseHandle(tm);
        }
        snprintf(out, cap, "wtm:%d:%lu:%d:%lu:%lu:%d", tm != NULL, H(e0), st ? 1 : 0, H(w1), H(w2), cn ? 1 : 0);
        return;
    }
    case 7: { /* SRWLOCK + CRITICAL_SECTION try/spin/recursion */
        SRWLOCK srw;
        InitializeSRWLock(&srw);
        AcquireSRWLockExclusive(&srw);
        int t1 = TryAcquireSRWLockExclusive(&srw) ? 1 : 0;
        int t2 = TryAcquireSRWLockShared(&srw) ? 1 : 0;
        ReleaseSRWLockExclusive(&srw);
        AcquireSRWLockShared(&srw);
        int t3 = TryAcquireSRWLockShared(&srw) ? 1 : 0;
        int t4 = TryAcquireSRWLockExclusive(&srw) ? 1 : 0;
        if (t3) ReleaseSRWLockShared(&srw);
        ReleaseSRWLockShared(&srw);
        CRITICAL_SECTION cs;
        BOOL ci = InitializeCriticalSectionEx(&cs, 4000, CRITICAL_SECTION_NO_DEBUG_INFO);
        DWORD ps = 0;
        int te1 = 0, te2 = 0;
        if (ci) {
            ps = SetCriticalSectionSpinCount(&cs, 2000);
            te1 = TryEnterCriticalSection(&cs) ? 1 : 0;
            te2 = TryEnterCriticalSection(&cs) ? 1 : 0;
            if (te2) LeaveCriticalSection(&cs);
            if (te1) LeaveCriticalSection(&cs);
            DeleteCriticalSection(&cs);
        }
        snprintf(out, cap, "sync:%d:%d:%d:%d:%d:%lu:%d:%d", t1, t2, t3, t4, ci ? 1 : 0, H(ps), te1, te2);
        return;
    }
    case 8: { /* CreateEventExW / CreateSemaphoreExW / WaitForMultipleObjects edge cases */
        HANDLE ev1 = CreateEventExW(NULL, NULL, CREATE_EVENT_MANUAL_RESET | CREATE_EVENT_INITIAL_SET, EVENT_ALL_ACCESS);
        HANDLE sem = CreateSemaphoreExW(NULL, 1, 2, NULL, 0, SEMAPHORE_ALL_ACCESS);
        LONG prev = -1;
        BOOL rs1 = sem ? ReleaseSemaphore(sem, 1, &prev) : FALSE;
        SetLastError(0);
        BOOL rs2 = sem ? ReleaseSemaphore(sem, 1, NULL) : FALSE; /* max count exceeded -> ERROR_TOO_MANY_POSTS */
        DWORD es2 = rs2 ? 0u : GetLastError();
        HANDLE arr[2] = { ev1, (a & 1) ? ev1 : sem };
        SetLastError(0);
        DWORD w = (ev1 && sem) ? WaitForMultipleObjects(2, arr, (b & 1) ? TRUE : FALSE, 0) : WAIT_FAILED;
        DWORD ew = (w == WAIT_FAILED) ? GetLastError() : 0u;
        if (sem) CloseHandle(sem);
        if (ev1) CloseHandle(ev1);
        snprintf(out, cap, "wmo:%d:%ld:%d:%lu:%lu:%lu", rs1 ? 1 : 0, (long)prev, rs2 ? 1 : 0, H(es2), H(w), H(ew));
        return;
    }
    case 9: { /* AddVectoredExceptionHandler priority/order + RemoveVectoredExceptionHandler */
        g_veh_log = 0;
        g_veh_seq = 0;
        PVOID hstop = AddVectoredExceptionHandler(0, s106_veh_stop);
        PVOID hb = AddVectoredExceptionHandler((a & 1) ? 0u : 1u, s106_veh_b);
        PVOID ha = AddVectoredExceptionHandler((b & 1) ? 1u : 0u, s106_veh_a);
        RaiseException(S106_EXC_CUSTOM, 0, 0, NULL);
        ULONG ra = ha ? RemoveVectoredExceptionHandler(ha) : 0;
        ULONG rb = hb ? RemoveVectoredExceptionHandler(hb) : 0;
        ULONG rs = hstop ? RemoveVectoredExceptionHandler(hstop) : 0;
        ULONG rbad = RemoveVectoredExceptionHandler(NULL);
        snprintf(out, cap, "veh:%04lX:%lu:%d:%d:%d:%lu", H(g_veh_log), H(g_veh_seq), ra != 0, rb != 0, rs != 0, H(rbad));
        return;
    }
    }
}

static void fuzz_s106_vm_seh_sync(void)
{
    HMODULE m_synch = LoadLibraryA("api-ms-win-core-synch-l1-2-0.dll");
    LOAD(g_kbase, VirtualAlloc2);
    LOAD(m_synch ? m_synch : g_kbase, WaitOnAddress);
    LOAD(m_synch ? m_synch : g_kbase, WakeByAddressSingle);
    LOAD(m_synch ? m_synch : g_kbase, WakeByAddressAll);
    run_domain("s106_vm_seh_sync", 0x1060101ULL, 10, 1, "ok", d1_step);
}

/* ============================================================================
 * DOMAIN 2: fuzz.s106_loader_pe_actctx (200 steps)
 * ============================================================================ */

static PVOID (WINAPI *p_AddDllDirectory)(PCWSTR);
static BOOL  (WINAPI *p_RemoveDllDirectory)(PVOID);
static PVOID (WINAPI *p_RtlPcToFileHeader)(PVOID, PVOID *);

static int g_enum_res_cnt;

static BOOL CALLBACK s106_enum_res_cb(HMODULE mod, LPCWSTR type, LPWSTR name, LONG_PTR lp)
{
    (void)mod; (void)type; (void)name; (void)lp;
    g_enum_res_cnt++;
    return g_enum_res_cnt < 16;
}

static WCHAR g_manifest_path[MAX_PATH];

static void d2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* GetModuleHandleExW */
        HMODULE hm = NULL;
        DWORD fls[5] = {
            0u,
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, /* invalid combo */
            GET_MODULE_HANDLE_EX_FLAG_PIN
        };
        DWORD fl = fls[a % 5];
        LPCWSTR arg = (a % 5 == 2) ? (LPCWSTR)(void *)d2_step : ((b & 1) ? L"kernel32.dll" : L"nosuch106.dll");
        SetLastError(0);
        BOOL r1 = GetModuleHandleExW(fl, arg, (c % 7 == 0) ? NULL : &hm);
        DWORD e1 = r1 ? 0u : GetLastError();
        int eq_k32 = (hm != NULL && hm == GetModuleHandleW(L"kernel32.dll"));
        int eq_self = (hm != NULL && hm == GetModuleHandleW(NULL));
        if (r1 && hm && fl == 0u) FreeLibrary(hm);
        snprintf(out, cap, "gmhe:%d:%lu:%d:%d:%d", r1 ? 1 : 0, H(e1), hm != NULL, eq_k32, eq_self);
        return;
    }
    case 1: { /* LoadLibraryExW flags + low-bit tagging */
        static const DWORD flags[5] = {
            DONT_RESOLVE_DLL_REFERENCES,
            LOAD_LIBRARY_AS_DATAFILE,
            LOAD_LIBRARY_AS_IMAGE_RESOURCE,
            LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE,
            LOAD_WITH_ALTERED_SEARCH_PATH
        };
        DWORD fl = flags[a % 5];
        SetLastError(0);
        HMODULE hm = LoadLibraryExW((b % 4 == 0) ? L"nosuch106_mod.dll" : L"version.dll", NULL, fl);
        DWORD e1 = hm ? 0u : GetLastError();
        unsigned tag = hm ? (unsigned)((uintptr_t)hm & 3u) : 9u;
        SetLastError(0);
        FARPROC fp = hm ? GetProcAddress(hm, "GetFileVersionInfoSizeW") : NULL;
        DWORD e2 = fp ? 0u : GetLastError();
        if (hm) FreeLibrary(hm);
        snprintf(out, cap, "llex:%d:%lu:%u:%d:%lu", hm != NULL, H(e1), tag, fp != NULL, H(e2));
        return;
    }
    case 2: { /* GetModuleFileNameW truncation + GLE */
        HMODULE hm = (a % 3 == 0) ? NULL : ((a % 3 == 1) ? GetModuleHandleW(L"kernel32.dll") : (HMODULE)(uintptr_t)0x1234);
        DWORD capw = (b % 4 == 0) ? 0u : ((b % 4 == 1) ? 1u : ((b % 4 == 2) ? 4u : MAX_PATH));
        WCHAR buf[MAX_PATH];
        memset(buf, 0, sizeof(buf));
        SetLastError(0);
        DWORD r1 = GetModuleFileNameW(hm, buf, capw);
        DWORD e1 = GetLastError();
        int has_ext = (capw == MAX_PATH && r1 > 4 && (_wcsicmp(buf + r1 - 4, L".exe") == 0 || _wcsicmp(buf + r1 - 4, L".dll") == 0));
        int norm_r = (capw == MAX_PATH) ? (r1 > 0) : (int)r1;
        snprintf(out, cap, "gmfn:%d:%lu:%d", norm_r, H(e1), has_ext);
        return;
    }
    case 3: { /* FindResourceExW / SizeofResource / LoadResource / LockResource */
        HMODULE hm = (a & 1) ? LoadLibraryExW(L"version.dll", NULL, LOAD_LIBRARY_AS_DATAFILE) : GetModuleHandleW(L"kernel32.dll");
        LPCWSTR rtype = (b % 3 == 1) ? MAKEINTRESOURCEW(999) : MAKEINTRESOURCEW(16);
        LPCWSTR rname = (b % 3 == 2) ? MAKEINTRESOURCEW(999) : MAKEINTRESOURCEW(1);
        SetLastError(0);
        HRSRC hr = hm ? FindResourceExW(hm, rtype, rname, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US)) : NULL;
        if (!hr && b % 3 == 0 && hm) hr = FindResourceW(hm, rname, rtype);
        DWORD e1 = hr ? 0u : GetLastError();
        DWORD rsz = (hm && hr) ? SizeofResource(hm, hr) : 0;
        HGLOBAL hg = (hm && hr) ? LoadResource(hm, hr) : NULL;
        const BYTE *p = hg ? (const BYTE *)LockResource(hg) : NULL;
        int has_sig = 0;
        if (p && rsz >= 64) {
            for (DWORD i = 0; i + 4 <= 64; i += 2) {
                DWORD sig = 0;
                memcpy(&sig, p + i, 4);
                if (sig == 0xFEEF04BDu) { has_sig = 1; break; }
            }
        }
        if ((a & 1) && hm) FreeLibrary(hm);
        snprintf(out, cap, "res:%d:%lu:%d:%d", hr != NULL, H(e1), rsz > 0, has_sig);
        return;
    }
    case 4: { /* CreateActCtxW / ActivateActCtx / GetCurrentActCtx / DeactivateActCtx / ReleaseActCtx */
        ACTCTXW ac;
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = (a % 4 == 0) ? 4u : (ULONG)sizeof(ac);
        ac.lpSource = (a % 4 == 1) ? L"C:\\NoSuch106.manifest" : g_manifest_path;
        SetLastError(0);
        HANDLE hctx = CreateActCtxW(&ac);
        DWORD e1 = (hctx != INVALID_HANDLE_VALUE) ? 0u : GetLastError();
        ULONG_PTR cookie = 0;
        BOOL act = FALSE, cur_ok = FALSE, deact = FALSE;
        if (hctx != INVALID_HANDLE_VALUE) {
            act = ActivateActCtx(hctx, &cookie);
            if (act) {
                HANDLE cur = NULL;
                if (GetCurrentActCtx(&cur)) {
                    cur_ok = (cur == hctx);
                    if (cur) ReleaseActCtx(cur);
                }
                deact = DeactivateActCtx(0, cookie);
            }
            ReleaseActCtx(hctx);
        }
        snprintf(out, cap, "act:%d:%lu:%d:%d:%d", hctx != INVALID_HANDLE_VALUE, H(e1), act ? 1 : 0, cur_ok ? 1 : 0, deact ? 1 : 0);
        return;
    }
    case 5: { /* QueryActCtxW + FindActCtxSectionStringW */
        ACTCTXW ac;
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = g_manifest_path;
        HANDLE hctx = CreateActCtxW(&ac);
        BOOL q1 = FALSE, f1 = FALSE, f2 = FALSE;
        SIZE_T wr = 0;
        DWORD ef2 = 0;
        if (hctx != INVALID_HANDLE_VALUE) {
            BYTE qbuf[256];
            memset(qbuf, 0, sizeof(qbuf));
            q1 = QueryActCtxW(0, hctx, NULL, ActivationContextBasicInformation, qbuf, sizeof(qbuf), &wr);
            ULONG_PTR cookie = 0;
            if (ActivateActCtx(hctx, &cookie)) {
                ACTCTX_SECTION_KEYED_DATA kd;
                memset(&kd, 0, sizeof(kd));
                kd.cbSize = sizeof(kd);
                f1 = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"fake106.dll", &kd);
                memset(&kd, 0, sizeof(kd));
                kd.cbSize = sizeof(kd);
                SetLastError(0);
                f2 = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"missing106.dll", &kd);
                ef2 = f2 ? 0u : GetLastError();
                DeactivateActCtx(0, cookie);
            }
            ReleaseActCtx(hctx);
        }
        snprintf(out, cap, "qact:%d:%d:%d:%d:%d:%lu", hctx != INVALID_HANDLE_VALUE, q1 ? 1 : 0, wr > 0, f1 ? 1 : 0, f2 ? 1 : 0, H(ef2));
        return;
    }
    case 6: { /* AddDllDirectory / RemoveDllDirectory + SetDllDirectoryW / GetDllDirectoryW */
        PVOID cook = NULL;
        DWORD ea = 0;
        BOOL rm = FALSE;
        if (p_AddDllDirectory && p_RemoveDllDirectory) {
            SetLastError(0);
            cook = p_AddDllDirectory((a & 1) ? g_scratch : L"relative_dir");
            ea = cook ? 0u : GetLastError();
            if (cook) rm = p_RemoveDllDirectory(cook);
        }
        BOOL s1 = SetDllDirectoryW(g_scratch);
        WCHAR gd[MAX_PATH] = L"";
        DWORD r1 = GetDllDirectoryW((b & 1) ? 0u : MAX_PATH, (b & 1) ? NULL : gd);
        BOOL s2 = SetDllDirectoryW(NULL);
        DWORD r2 = GetDllDirectoryW(MAX_PATH, gd);
        snprintf(out, cap, "ddir:%d:%lu:%d:%d:%d:%d:%lu", cook != NULL, H(ea), rm ? 1 : 0, s1 ? 1 : 0, r1 > 0, s2 ? 1 : 0, H(r2));
        return;
    }
    case 7: { /* GetProcAddress edge cases */
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        static const char *names[5] = { "GetCurrentProcessId", "getcurrentprocessid", "HeapAlloc", "", "NoSuchExport106" };
        const char *nm = (a % 6 == 5) ? MAKEINTRESOURCEA(1) : names[a % 5];
        SetLastError(0);
        FARPROC fp = GetProcAddress((b % 7 == 0) ? (HMODULE)(uintptr_t)0x1234 : k32, nm);
        DWORD e1 = fp ? 0u : GetLastError();
        snprintf(out, cap, "gpa:%d:%lu", fp != NULL, H(e1));
        return;
    }
    case 8: { /* GetModuleHandleW implicit .dll & case insensitivity */
        static const WCHAR *mns[6] = { L"KERNEL32", L"kernel32.dll", L"kernel32.DLL", L"kernel32.", L"", NULL };
        SetLastError(0);
        HMODULE hm = GetModuleHandleW(mns[a % 6]);
        DWORD e1 = hm ? 0u : GetLastError();
        int is_k32 = (hm != NULL && hm == GetModuleHandleW(L"kernel32.dll"));
        int is_exe = (hm != NULL && hm == GetModuleHandleW(NULL));
        snprintf(out, cap, "gmh:%d:%lu:%d:%d", hm != NULL, H(e1), is_k32, is_exe);
        return;
    }
    case 9: { /* RtlPcToFileHeader + EnumResourceNamesW + VerifyVersionInfoW */
        PVOID base = NULL;
        PVOID r1 = p_RtlPcToFileHeader ? p_RtlPcToFileHeader((a & 1) ? (PVOID)(void *)d2_step : (PVOID)(uintptr_t)0x1234, &base) : NULL;
        g_enum_res_cnt = 0;
        BOOL er = EnumResourceNamesW(GetModuleHandleW(L"kernel32.dll"), MAKEINTRESOURCEW(16), s106_enum_res_cb, 0);
        OSVERSIONINFOEXW ovi;
        memset(&ovi, 0, sizeof(ovi));
        ovi.dwOSVersionInfoSize = sizeof(ovi);
        ovi.dwMajorVersion = (b & 1) ? 6u : 99u;
        ULONGLONG mask = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
        SetLastError(0);
        BOOL vv = VerifyVersionInfoW(&ovi, VER_MAJORVERSION, mask);
        DWORD ev = vv ? 0u : GetLastError();
        snprintf(out, cap, "pe:%d:%d:%d:%d:%d:%lu", r1 != NULL, base == (PVOID)GetModuleHandleW(NULL), er ? 1 : 0, g_enum_res_cnt > 0, vv ? 1 : 0, H(ev));
        return;
    }
    }
}

static void fuzz_s106_loader_pe_actctx(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    LOAD(k32, AddDllDirectory);
    LOAD(k32, RemoveDllDirectory);
    LOAD(g_ntdll, RtlPcToFileHeader);

    g_manifest_path[0] = 0;
    if (g_scratch[0]) {
        _snwprintf(g_manifest_path, MAX_PATH, L"%stest106.manifest", g_scratch);
        g_manifest_path[MAX_PATH - 1] = 0;
        static const char xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
            "  <assemblyIdentity type=\"win32\" name=\"Titania.Probe106\" version=\"1.0.0.0\"/>\r\n"
            "  <file name=\"fake106.dll\"/>\r\n"
            "</assembly>\r\n";
        HANDLE h = CreateFileW(g_manifest_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            WriteFile(h, xml, (DWORD)(sizeof(xml) - 1), &nw, NULL);
            CloseHandle(h);
        }
    }

    run_domain("s106_loader_pe_actctx", 0x1060202ULL, 10, g_manifest_path[0] != 0, "nomani", d2_step);

    if (g_manifest_path[0]) DeleteFileW(g_manifest_path);
}

/* ============================================================================
 * DOMAIN 3: fuzz.s106_crypto_cert_bcrypt (200 steps)
 * ============================================================================ */

static struct {
    HMODULE m_bc;
    HMODULE m_cr;
} D3;

/* bcrypt */
static LONG (WINAPI *p_BCryptOpenAlgorithmProvider)(BCRYPT_ALG_HANDLE *, LPCWSTR, LPCWSTR, ULONG);
static LONG (WINAPI *p_BCryptCloseAlgorithmProvider)(BCRYPT_ALG_HANDLE, ULONG);
static LONG (WINAPI *p_BCryptGetProperty)(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG *, ULONG);
static LONG (WINAPI *p_BCryptSetProperty)(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG);
static LONG (WINAPI *p_BCryptCreateHash)(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
static LONG (WINAPI *p_BCryptHashData)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
static LONG (WINAPI *p_BCryptFinishHash)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
static LONG (WINAPI *p_BCryptDuplicateHash)(BCRYPT_HASH_HANDLE, BCRYPT_HASH_HANDLE *, PUCHAR, ULONG, ULONG);
static LONG (WINAPI *p_BCryptDestroyHash)(BCRYPT_HASH_HANDLE);
static LONG (WINAPI *p_BCryptGenerateSymmetricKey)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
static LONG (WINAPI *p_BCryptEncrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, VOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
static LONG (WINAPI *p_BCryptDecrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, VOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
static LONG (WINAPI *p_BCryptDestroyKey)(BCRYPT_KEY_HANDLE);
static LONG (WINAPI *p_BCryptDeriveKeyPBKDF2)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, ULONGLONG, PUCHAR, ULONG, ULONG);
static LONG (WINAPI *p_BCryptKeyDerivation)(BCRYPT_KEY_HANDLE, BCryptBufferDesc *, PUCHAR, ULONG, ULONG *, ULONG);
static LONG (WINAPI *p_BCryptGenerateKeyPair)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE *, ULONG, ULONG);
static LONG (WINAPI *p_BCryptFinalizeKeyPair)(BCRYPT_KEY_HANDLE, ULONG);
static LONG (WINAPI *p_BCryptSignHash)(BCRYPT_KEY_HANDLE, VOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
static LONG (WINAPI *p_BCryptVerifySignature)(BCRYPT_KEY_HANDLE, VOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
static LONG (WINAPI *p_BCryptExportKey)(BCRYPT_KEY_HANDLE, BCRYPT_KEY_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG *, ULONG);
static LONG (WINAPI *p_BCryptImportKeyPair)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE, LPCWSTR, BCRYPT_KEY_HANDLE *, PUCHAR, ULONG, ULONG);
static LONG (WINAPI *p_BCryptSecretAgreement)(BCRYPT_KEY_HANDLE, BCRYPT_KEY_HANDLE, BCRYPT_SECRET_HANDLE *, ULONG);
static LONG (WINAPI *p_BCryptDeriveKey)(BCRYPT_SECRET_HANDLE, LPCWSTR, BCryptBufferDesc *, PUCHAR, ULONG, ULONG *, ULONG);
static LONG (WINAPI *p_BCryptDestroySecret)(BCRYPT_SECRET_HANDLE);

/* crypt32 */
static BOOL           (WINAPI *p_CryptEncodeObjectEx)(DWORD, LPCSTR, const void *, DWORD, PCRYPT_ENCODE_PARA, void *, DWORD *);
static BOOL           (WINAPI *p_CryptDecodeObjectEx)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, PCRYPT_DECODE_PARA, void *, DWORD *);
static BOOL           (WINAPI *p_CertStrToNameW)(DWORD, LPCWSTR, DWORD, void *, BYTE *, DWORD *, LPCWSTR *);
static DWORD          (WINAPI *p_CertNameToStrW)(DWORD, PCERT_NAME_BLOB, DWORD, LPWSTR, DWORD);
static PCCERT_CONTEXT (WINAPI *p_CertCreateCertificateContext)(DWORD, const BYTE *, DWORD);
static BOOL           (WINAPI *p_CertFreeCertificateContext)(PCCERT_CONTEXT);
static DWORD          (WINAPI *p_CertGetNameStringW)(PCCERT_CONTEXT, DWORD, DWORD, void *, LPWSTR, DWORD);
static DWORD          (WINAPI *p_CertGetPublicKeyLength)(DWORD, PCERT_PUBLIC_KEY_INFO);
static HCERTSTORE     (WINAPI *p_CertOpenStore)(LPCSTR, DWORD, HCRYPTPROV_LEGACY, DWORD, const void *);
static BOOL           (WINAPI *p_CertCloseStore)(HCERTSTORE, DWORD);
static BOOL           (WINAPI *p_CertAddCertificateContextToStore)(HCERTSTORE, PCCERT_CONTEXT, DWORD, PCCERT_CONTEXT *);
static PCCERT_CONTEXT (WINAPI *p_CertFindCertificateInStore)(HCERTSTORE, DWORD, DWORD, DWORD, const void *, PCCERT_CONTEXT);
static BOOL           (WINAPI *p_CryptProtectData)(DATA_BLOB *, LPCWSTR, DATA_BLOB *, PVOID, CRYPTPROTECT_PROMPTSTRUCT *, DWORD, DATA_BLOB *);
static BOOL           (WINAPI *p_CryptUnprotectData)(DATA_BLOB *, LPWSTR *, DATA_BLOB *, PVOID, CRYPTPROTECT_PROMPTSTRUCT *, DWORD, DATA_BLOB *);
static BOOL           (WINAPI *p_CryptBinaryToStringW)(const BYTE *, DWORD, DWORD, LPWSTR, DWORD *);
static BOOL           (WINAPI *p_CryptStringToBinaryW)(LPCWSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);

/* Valid self-signed ECDSA P-256 X.509 v3 DER certificate (CN=TitaniaTest, O=Titania, C=US) */
static const BYTE k_test_cert_der[418] = {
    0x30, 0x82, 0x01, 0x9E, 0x30, 0x82, 0x01, 0x44, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x5D,
    0xEA, 0x1D, 0x8C, 0xCA, 0xBB, 0xBE, 0x91, 0xC2, 0x1F, 0xA8, 0xEC, 0xC9, 0xA6, 0xCA, 0x3D, 0xF3,
    0xD1, 0x77, 0x08, 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x30,
    0x35, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10,
    0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x07, 0x54, 0x69, 0x74, 0x61, 0x6E, 0x69, 0x61,
    0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0B, 0x54, 0x69, 0x74, 0x61, 0x6E,
    0x69, 0x61, 0x54, 0x65, 0x73, 0x74, 0x30, 0x1E, 0x17, 0x0D, 0x32, 0x36, 0x31, 0x32, 0x31, 0x38,
    0x31, 0x36, 0x34, 0x38, 0x34, 0x33, 0x5A, 0x17, 0x0D, 0x33, 0x36, 0x31, 0x32, 0x31, 0x35, 0x31,
    0x36, 0x34, 0x38, 0x34, 0x33, 0x5A, 0x30, 0x35, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04,
    0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x07,
    0x54, 0x69, 0x74, 0x61, 0x6E, 0x69, 0x61, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0C, 0x0B, 0x54, 0x69, 0x74, 0x61, 0x6E, 0x69, 0x61, 0x54, 0x65, 0x73, 0x74, 0x30, 0x59, 0x30,
    0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE,
    0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x03, 0x77, 0x41, 0xE7, 0x07, 0xC0, 0x54, 0x6F,
    0xEA, 0x93, 0x61, 0x79, 0x5A, 0x6B, 0x53, 0x4A, 0x2A, 0xAB, 0xA4, 0xC1, 0x63, 0x51, 0x4C, 0x94,
    0x88, 0xB8, 0x7B, 0x99, 0xB0, 0x7B, 0x6F, 0x75, 0x35, 0x99, 0xA0, 0xAE, 0x48, 0x56, 0x88, 0x52,
    0x06, 0xFC, 0xA1, 0xAF, 0x0E, 0x49, 0x98, 0xFA, 0xBB, 0xF7, 0x52, 0x6D, 0x97, 0xD8, 0xE1, 0x96,
    0x04, 0x69, 0xDD, 0x95, 0x0E, 0x85, 0x53, 0xE1, 0xA3, 0x32, 0x30, 0x30, 0x30, 0x1D, 0x06, 0x03,
    0x55, 0x1D, 0x0E, 0x04, 0x16, 0x04, 0x14, 0x1C, 0x49, 0x86, 0x4B, 0xFA, 0xE2, 0xF4, 0x93, 0xF9,
    0xA7, 0x67, 0xF0, 0x96, 0xFC, 0x58, 0x6B, 0xEC, 0x07, 0xB2, 0xA5, 0x30, 0x0F, 0x06, 0x03, 0x55,
    0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF, 0x30, 0x0A, 0x06, 0x08,
    0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20, 0x39,
    0x30, 0x68, 0x36, 0x81, 0xD2, 0x96, 0x52, 0xEB, 0xC8, 0xFF, 0x0F, 0x5B, 0x6D, 0x32, 0xDC, 0x2A,
    0x6D, 0x80, 0x56, 0xE7, 0x74, 0xF7, 0x4B, 0xEA, 0xDC, 0x1A, 0x6D, 0x0E, 0x06, 0xCD, 0xEA, 0x02,
    0x21, 0x00, 0xA2, 0xB1, 0x25, 0x5B, 0x8F, 0x60, 0x93, 0x65, 0x6F, 0x8C, 0x09, 0x47, 0x34, 0x95,
    0xE2, 0xAF, 0x79, 0xD8, 0x74, 0xEF, 0x50, 0x15, 0x9A, 0x7C, 0xD3, 0xAA, 0x6F, 0xA2, 0xE6, 0x2A,
    0x87, 0x9E,
};

static void d3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)d;
    switch (op) {
    case 0: { /* BCryptOpenAlgorithmProvider / GetProperty / SetProperty */
        static const LPCWSTR algs[6] = { L"SHA256", L"SHA384", L"SHA512", L"AES", L"ECDSA_P256", L"NOSUCH106" };
        BCRYPT_ALG_HANDLE ha = NULL;
        LONG s1 = p_BCryptOpenAlgorithmProvider ? p_BCryptOpenAlgorithmProvider(&ha, algs[a % 6], NULL, (b & 1) && (a % 6 < 3) ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0u) : -1;
        DWORD val = 0, cb = 0;
        LONG s2 = -1, s3 = -1;
        if (s1 == 0 && ha) {
            LPCWSTR prop = (a % 6 < 3) ? BCRYPT_HASH_LENGTH : ((a % 6 == 3) ? BCRYPT_BLOCK_LENGTH : BCRYPT_OBJECT_LENGTH);
            s2 = p_BCryptGetProperty(ha, prop, (PUCHAR)&val, (c % 4 == 0) ? 2u : 4u, &cb, 0);
            if (a % 6 == 3) {
                const WCHAR *mode = (b & 1) ? BCRYPT_CHAIN_MODE_GCM : L"ChainingModeBogus";
                s3 = p_BCryptSetProperty(ha, BCRYPT_CHAINING_MODE, (PUCHAR)mode, (ULONG)((wcslen(mode) + 1) * sizeof(WCHAR)), 0);
            }
            p_BCryptCloseAlgorithmProvider(ha, 0);
        }
        snprintf(out, cap, "bop:%08lX:%08lX:%lu:%lu:%08lX", H(s1), H(s2), H(val), H(cb), H(s3));
        return;
    }
    case 1: { /* BCrypt Hash + HMAC + DuplicateHash */
        if (!p_BCryptOpenAlgorithmProvider || !p_BCryptCreateHash) { snprintf(out, cap, "nobc"); return; }
        LPCWSTR alg = (a % 3 == 0) ? L"SHA256" : ((a % 3 == 1) ? L"SHA384" : L"SHA512");
        int hmac = (b & 1);
        BCRYPT_ALG_HANDLE ha = NULL;
        LONG s1 = p_BCryptOpenAlgorithmProvider(&ha, alg, NULL, hmac ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0u);
        BYTE dig1[64], dig2[64];
        memset(dig1, 0, sizeof(dig1)); memset(dig2, 0, sizeof(dig2));
        LONG s2 = -1, s3 = -1, s4 = -1;
        int dup_eq = 0;
        if (s1 == 0 && ha) {
            DWORD hlen = 0, cb = 0;
            p_BCryptGetProperty(ha, BCRYPT_HASH_LENGTH, (PUCHAR)&hlen, 4, &cb, 0);
            static BYTE key[16] = "titania_hmac_k!";
            BCRYPT_HASH_HANDLE hh = NULL, hd = NULL;
            s2 = p_BCryptCreateHash(ha, &hh, NULL, 0, hmac ? key : NULL, hmac ? 15u : 0u, 0);
            if (s2 == 0 && hh) {
                p_BCryptHashData(hh, (PUCHAR)"abc", 3, 0);
                if (p_BCryptDuplicateHash) s3 = p_BCryptDuplicateHash(hh, &hd, NULL, 0, 0);
                p_BCryptHashData(hh, (PUCHAR)"def", 3, 0);
                s4 = p_BCryptFinishHash(hh, dig1, hlen, 0);
                if (s3 == 0 && hd) {
                    p_BCryptHashData(hd, (PUCHAR)"def", 3, 0);
                    if (p_BCryptFinishHash(hd, dig2, hlen, 0) == 0) dup_eq = (memcmp(dig1, dig2, hlen) == 0);
                    p_BCryptDestroyHash(hd);
                }
                p_BCryptDestroyHash(hh);
            }
            p_BCryptCloseAlgorithmProvider(ha, 0);
        }
        snprintf(out, cap, "bhsh:%08lX:%08lX:%08lX:%08lX:%d:%02X%02X", H(s1), H(s2), H(s3), H(s4), dup_eq, dig1[0], dig1[1]);
        return;
    }
    case 2: { /* BCrypt AES-CBC / AES-ECB encrypt/decrypt round-trip */
        if (!p_BCryptOpenAlgorithmProvider || !p_BCryptGenerateSymmetricKey) { snprintf(out, cap, "nobc"); return; }
        BCRYPT_ALG_HANDLE ha = NULL;
        LONG s1 = p_BCryptOpenAlgorithmProvider(&ha, L"AES", NULL, 0);
        LONG s2 = -1, s3 = -1, s4 = -1;
        ULONG clen = 0, plen = 0;
        BYTE ct[48], pt[48];
        memset(ct, 0, sizeof(ct)); memset(pt, 0, sizeof(pt));
        int match = 0;
        if (s1 == 0 && ha) {
            const WCHAR *mode = (a & 1) ? BCRYPT_CHAIN_MODE_CBC : BCRYPT_CHAIN_MODE_ECB;
            p_BCryptSetProperty(ha, BCRYPT_CHAINING_MODE, (PUCHAR)mode, (ULONG)((wcslen(mode) + 1) * sizeof(WCHAR)), 0);
            BYTE key[16] = { 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 };
            BCRYPT_KEY_HANDLE hk = NULL;
            s2 = p_BCryptGenerateSymmetricKey(ha, &hk, NULL, 0, key, 16, 0);
            if (s2 == 0 && hk) {
                BYTE msg[16] = "TitaniaAES106!!";
                BYTE iv1[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
                BYTE iv2[16];
                memcpy(iv2, iv1, 16);
                ULONG fl = (b & 1) ? BCRYPT_BLOCK_PADDING : 0u;
                ULONG mlen = (b & 1) ? 13u : 16u;
                s3 = p_BCryptEncrypt(hk, msg, mlen, NULL, (a & 1) ? iv1 : NULL, (a & 1) ? 16u : 0u, ct, sizeof(ct), &clen, fl);
                if (s3 == 0) {
                    s4 = p_BCryptDecrypt(hk, ct, clen, NULL, (a & 1) ? iv2 : NULL, (a & 1) ? 16u : 0u, pt, sizeof(pt), &plen, fl);
                    if (s4 == 0 && plen == mlen && memcmp(pt, msg, mlen) == 0) match = 1;
                }
                p_BCryptDestroyKey(hk);
            }
            p_BCryptCloseAlgorithmProvider(ha, 0);
        }
        snprintf(out, cap, "baes:%08lX:%08lX:%08lX:%lu:%08lX:%d:%02X%02X", H(s1), H(s2), H(s3), H(clen), H(s4), match, ct[0], ct[1]);
        return;
    }
    case 3: { /* BCrypt AES-GCM + tampered tag check */
        if (!p_BCryptOpenAlgorithmProvider || !p_BCryptGenerateSymmetricKey) { snprintf(out, cap, "nobc"); return; }
        BCRYPT_ALG_HANDLE ha = NULL;
        LONG s1 = p_BCryptOpenAlgorithmProvider(&ha, L"AES", NULL, 0);
        LONG s2 = -1, s3 = -1, s4 = -1;
        BYTE ct[32], pt[32], tag[16];
        memset(ct, 0, sizeof(ct)); memset(pt, 0, sizeof(pt)); memset(tag, 0, sizeof(tag));
        int match = 0;
        if (s1 == 0 && ha) {
            const WCHAR *mode = BCRYPT_CHAIN_MODE_GCM;
            p_BCryptSetProperty(ha, BCRYPT_CHAINING_MODE, (PUCHAR)mode, (ULONG)((wcslen(mode) + 1) * sizeof(WCHAR)), 0);
            BYTE key[16] = { 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F };
            BCRYPT_KEY_HANDLE hk = NULL;
            if (p_BCryptGenerateSymmetricKey(ha, &hk, NULL, 0, key, 16, 0) == 0 && hk) {
                BYTE nonce[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
                BYTE aad[9] = "AAD_106!";
                BYTE msg[15] = "HelloGCM106msg";
                BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
                BCRYPT_INIT_AUTH_MODE_INFO(ai);
                ai.pbNonce = nonce; ai.cbNonce = 12;
                ai.pbAuthData = aad; ai.cbAuthData = 8;
                ai.pbTag = tag; ai.cbTag = 16;
                ULONG cl = 0, pl = 0;
                s2 = p_BCryptEncrypt(hk, msg, 14, &ai, NULL, 0, ct, sizeof(ct), &cl, 0);
                if (s2 == 0) {
                    s3 = p_BCryptDecrypt(hk, ct, cl, &ai, NULL, 0, pt, sizeof(pt), &pl, 0);
                    if (s3 == 0 && pl == 14 && memcmp(pt, msg, 14) == 0) match = 1;
                    tag[0] ^= 0xFFu;
                    s4 = p_BCryptDecrypt(hk, ct, cl, &ai, NULL, 0, pt, sizeof(pt), &pl, 0);
                }
                p_BCryptDestroyKey(hk);
            }
            p_BCryptCloseAlgorithmProvider(ha, 0);
        }
        snprintf(out, cap, "bgcm:%08lX:%08lX:%08lX:%d:%08lX:%02X%02X", H(s1), H(s2), H(s3), match, H(s4), ct[0], ct[1]);
        return;
    }
    case 4: { /* BCrypt PBKDF2 + HKDF */
        if (!p_BCryptOpenAlgorithmProvider || !p_BCryptDeriveKeyPBKDF2) { snprintf(out, cap, "nobc"); return; }
        BCRYPT_ALG_HANDLE ha = NULL;
        LONG s1 = p_BCryptOpenAlgorithmProvider(&ha, L"SHA256", NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
        BYTE dk[32];
        memset(dk, 0, sizeof(dk));
        LONG s2 = -1;
        if (s1 == 0 && ha) {
            BYTE pw[8] = "pass106";
            BYTE salt[8] = "salt106";
            s2 = p_BCryptDeriveKeyPBKDF2(ha, pw, 7, salt, 7, 10, dk, 32, 0);
            p_BCryptCloseAlgorithmProvider(ha, 0);
        }
        LONG s3 = -1, s4 = -1;
        BYTE hkout[32];
        memset(hkout, 0, sizeof(hkout));
        BCRYPT_ALG_HANDLE hka = NULL;
        if (p_BCryptGenerateSymmetricKey && p_BCryptKeyDerivation &&
            p_BCryptOpenAlgorithmProvider(&hka, L"HKDF", NULL, 0) == 0 && hka) {
            BCRYPT_KEY_HANDLE hk = NULL;
            BYTE ikm[16] = "ikm_titania_106";
            if (p_BCryptGenerateSymmetricKey(hka, &hk, NULL, 0, ikm, 15, 0) == 0 && hk) {
                const WCHAR *ha_nm = L"SHA256";
                p_BCryptSetProperty(hk, L"HkdfHashAlgorithm", (PUCHAR)ha_nm, (ULONG)((wcslen(ha_nm) + 1) * sizeof(WCHAR)), 0);
                BYTE hs[4] = "slt";
                s3 = p_BCryptSetProperty(hk, L"HkdfSaltAndFinalize", hs, 3, 0);
                if (s3 == 0) {
                    BYTE info[4] = "inf";
                    BCryptBuffer b1 = { 3, KDF_HKDF_INFO, info };
                    BCryptBufferDesc bd = { BCRYPTBUFFER_VERSION, 1, &b1 };
                    ULONG outl = 0;
                    s4 = p_BCryptKeyDerivation(hk, &bd, hkout, 32, &outl, 0);
                }
                p_BCryptDestroyKey(hk);
            }
            p_BCryptCloseAlgorithmProvider(hka, 0);
        }
        snprintf(out, cap, "bkdf:%08lX:%08lX:%02X%02X:%08lX:%08lX:%02X%02X", H(s1), H(s2), dk[0], dk[1], H(s3), H(s4), hkout[0], hkout[1]);
        return;
    }
    case 5: { /* BCrypt ECDSA_P256 sign/verify + ECDH_P256 secret agreement */
        if (!p_BCryptOpenAlgorithmProvider || !p_BCryptGenerateKeyPair || !p_BCryptFinalizeKeyPair) { snprintf(out, cap, "nobc"); return; }
        if (a & 1) {
            BCRYPT_ALG_HANDLE ha = NULL;
            LONG s1 = p_BCryptOpenAlgorithmProvider(&ha, L"ECDSA_P256", NULL, 0);
            LONG s2 = -1, s3 = -1, s4 = -1, s5 = -1;
            if (s1 == 0 && ha) {
                BCRYPT_KEY_HANDLE kp = NULL;
                if (p_BCryptGenerateKeyPair(ha, &kp, 256, 0) == 0 && kp) {
                    s2 = p_BCryptFinalizeKeyPair(kp, 0);
                    BYTE hash[32];
                    memset(hash, 0x42, sizeof(hash));
                    BYTE sig[128]; ULONG slen = 0;
                    if (s2 == 0 && p_BCryptSignHash) s3 = p_BCryptSignHash(kp, NULL, hash, 32, sig, sizeof(sig), &slen, 0);
                    if (s3 == 0 && p_BCryptVerifySignature) {
                        s4 = p_BCryptVerifySignature(kp, NULL, hash, 32, sig, slen, 0);
                        sig[0] ^= 1u;
                        s5 = p_BCryptVerifySignature(kp, NULL, hash, 32, sig, slen, 0);
                    }
                    p_BCryptDestroyKey(kp);
                }
                p_BCryptCloseAlgorithmProvider(ha, 0);
            }
            snprintf(out, cap, "ecdsa:%08lX:%08lX:%08lX:%08lX:%08lX", H(s1), H(s2), H(s3), H(s4), H(s5));
        } else {
            BCRYPT_ALG_HANDLE ha = NULL;
            LONG s1 = p_BCryptOpenAlgorithmProvider(&ha, L"ECDH_P256", NULL, 0);
            LONG s2 = -1, s3 = -1;
            int eq = 0;
            if (s1 == 0 && ha && p_BCryptExportKey && p_BCryptImportKeyPair && p_BCryptSecretAgreement && p_BCryptDeriveKey && p_BCryptDestroySecret) {
                BCRYPT_KEY_HANDLE k1 = NULL, k2 = NULL, pub1 = NULL, pub2 = NULL;
                if (p_BCryptGenerateKeyPair(ha, &k1, 256, 0) == 0 && p_BCryptFinalizeKeyPair(k1, 0) == 0 &&
                    p_BCryptGenerateKeyPair(ha, &k2, 256, 0) == 0 && p_BCryptFinalizeKeyPair(k2, 0) == 0) {
                    BYTE b1[128], b2[128]; ULONG l1 = 0, l2 = 0;
                    if (p_BCryptExportKey(k1, NULL, BCRYPT_ECCPUBLIC_BLOB, b1, sizeof(b1), &l1, 0) == 0 &&
                        p_BCryptExportKey(k2, NULL, BCRYPT_ECCPUBLIC_BLOB, b2, sizeof(b2), &l2, 0) == 0 &&
                        p_BCryptImportKeyPair(ha, NULL, BCRYPT_ECCPUBLIC_BLOB, &pub1, b1, l1, 0) == 0 &&
                        p_BCryptImportKeyPair(ha, NULL, BCRYPT_ECCPUBLIC_BLOB, &pub2, b2, l2, 0) == 0) {
                        BCRYPT_SECRET_HANDLE sec1 = NULL, sec2 = NULL;
                        s2 = p_BCryptSecretAgreement(k1, pub2, &sec1, 0);
                        s3 = p_BCryptSecretAgreement(k2, pub1, &sec2, 0);
                        if (s2 == 0 && s3 == 0 && sec1 && sec2) {
                            const WCHAR *sh = L"SHA256";
                            BCryptBuffer pb = { (ULONG)((wcslen(sh) + 1) * sizeof(WCHAR)), KDF_HASH_ALGORITHM, (PVOID)sh };
                            BCryptBufferDesc pd = { BCRYPTBUFFER_VERSION, 1, &pb };
                            BYTE d1[32], d2[32]; ULONG dl1 = 0, dl2 = 0;
                            if (p_BCryptDeriveKey(sec1, BCRYPT_KDF_HASH, &pd, d1, 32, &dl1, 0) == 0 &&
                                p_BCryptDeriveKey(sec2, BCRYPT_KDF_HASH, &pd, d2, 32, &dl2, 0) == 0 &&
                                dl1 == 32 && dl2 == 32 && memcmp(d1, d2, 32) == 0)
                                eq = 1;
                        }
                        if (sec1) p_BCryptDestroySecret(sec1);
                        if (sec2) p_BCryptDestroySecret(sec2);
                    }
                }
                if (pub1) p_BCryptDestroyKey(pub1);
                if (pub2) p_BCryptDestroyKey(pub2);
                if (k1) p_BCryptDestroyKey(k1);
                if (k2) p_BCryptDestroyKey(k2);
                p_BCryptCloseAlgorithmProvider(ha, 0);
            }
            snprintf(out, cap, "ecdh:%08lX:%08lX:%08lX:%d", H(s1), H(s2), H(s3), eq);
        }
        return;
    }
    case 6: { /* CryptEncodeObjectEx / CryptDecodeObjectEx ASN.1 edge cases */
        if (!p_CryptEncodeObjectEx || !p_CryptDecodeObjectEx) { snprintf(out, cap, "nocr"); return; }
        CERT_BASIC_CONSTRAINTS2_INFO bc;
        memset(&bc, 0, sizeof(bc));
        bc.fCA = (a & 1) ? TRUE : FALSE;
        bc.fPathLenConstraint = TRUE;
        bc.dwPathLenConstraint = b % 4;
        BYTE *enc = NULL;
        DWORD enclen = 0;
        BOOL r1 = p_CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc, CRYPT_ENCODE_ALLOC_FLAG, NULL, &enc, &enclen);
        CERT_BASIC_CONSTRAINTS2_INFO *dec = NULL;
        DWORD declen = 0;
        BOOL r2 = FALSE;
        int match = 0;
        if (r1 && enc) {
            r2 = p_CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, enc, (c % 4 == 0) ? 1u : enclen, CRYPT_DECODE_ALLOC_FLAG, NULL, &dec, &declen);
            if (r2 && dec) {
                match = (dec->fCA == bc.fCA && dec->dwPathLenConstraint == bc.dwPathLenConstraint);
                LocalFree(dec);
            }
            LocalFree(enc);
        }
        int iv = 123456;
        BYTE ibuf[16]; DWORD ilen = (c % 3 == 0) ? 1u : 16u;
        SetLastError(0);
        BOOL r3 = p_CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, &iv, 0, NULL, ibuf, &ilen);
        DWORD e3 = r3 ? 0u : GetLastError();
        snprintf(out, cap, "asn:%d:%lu:%d:%d:%d:%lu:%lu", r1 ? 1 : 0, H(enclen), r2 ? 1 : 0, match, r3 ? 1 : 0, H(e3), H(ilen));
        return;
    }
    case 7: { /* CertStrToNameW / CertNameToStrW */
        if (!p_CertStrToNameW || !p_CertNameToStrW) { snprintf(out, cap, "nocr"); return; }
        static const WCHAR *dns[4] = { L"CN=Titania, O=Test, C=US", L"CN=\"A, B\", O=Org", L"INVALID==SYNTAX", L"" };
        BYTE blob_buf[256];
        DWORD blen = sizeof(blob_buf);
        LPCWSTR errp = NULL;
        SetLastError(0);
        BOOL r1 = p_CertStrToNameW(X509_ASN_ENCODING, dns[a % 4], CERT_X500_NAME_STR, NULL, blob_buf, &blen, &errp);
        DWORD e1 = r1 ? 0u : GetLastError();
        WCHAR outstr[256] = L"";
        DWORD r2 = 0;
        if (r1) {
            CERT_NAME_BLOB nb = { blen, blob_buf };
            DWORD style = (b & 1) ? (CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG) : CERT_SIMPLE_NAME_STR;
            r2 = p_CertNameToStrW(X509_ASN_ENCODING, &nb, style, outstr, (c % 4 == 0) ? 4u : 256u);
        }
        snprintf(out, cap, "x500:%d:%lu:%lu:%lu:%04X", r1 ? 1 : 0, H(e1), H(blen), H(r2), (unsigned)outstr[0]);
        return;
    }
    case 8: { /* CertCreateCertificateContext / CertGetNameStringW / CertOpenStore(MEMORY) / Find */
        if (!p_CertCreateCertificateContext || !p_CertFreeCertificateContext) { snprintf(out, cap, "nocr"); return; }
        DWORD clen = (a % 5 == 0) ? 12u : (DWORD)sizeof(k_test_cert_der);
        SetLastError(0);
        PCCERT_CONTEXT cc = p_CertCreateCertificateContext(X509_ASN_ENCODING, k_test_cert_der, clen);
        DWORD e1 = cc ? 0u : GetLastError();
        WCHAR nm[64] = L"";
        DWORD nlen = 0, pklen = 0;
        int found = 0;
        if (cc) {
            if (p_CertGetNameStringW) nlen = p_CertGetNameStringW(cc, (b & 1) ? CERT_NAME_SIMPLE_DISPLAY_TYPE : CERT_NAME_RDN_TYPE, 0, NULL, nm, 64);
            if (p_CertGetPublicKeyLength) pklen = p_CertGetPublicKeyLength(X509_ASN_ENCODING, &cc->pCertInfo->SubjectPublicKeyInfo);
            if (p_CertOpenStore && p_CertAddCertificateContextToStore && p_CertFindCertificateInStore && p_CertCloseStore) {
                HCERTSTORE st = p_CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
                if (st) {
                    p_CertAddCertificateContextToStore(st, cc, CERT_STORE_ADD_ALWAYS, NULL);
                    PCCERT_CONTEXT fc = p_CertFindCertificateInStore(st, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_W, L"TitaniaTest", NULL);
                    if (fc) { found = 1; p_CertFreeCertificateContext(fc); }
                    p_CertCloseStore(st, 0);
                }
            }
            p_CertFreeCertificateContext(cc);
        }
        snprintf(out, cap, "cert:%d:%lu:%lu:%lu:%d:%04X", cc != NULL, H(e1), H(nlen), H(pklen), found, (unsigned)nm[0]);
        return;
    }
    case 9: { /* CryptProtectData / CryptUnprotectData + CryptBinaryToStringW / CryptStringToBinaryW */
        if (!p_CryptProtectData || !p_CryptUnprotectData) { snprintf(out, cap, "nocr"); return; }
        BYTE plain[16] = "DPAPI_secret106";
        BYTE ent[8] = "ent_106";
        DATA_BLOB inb = { 15, plain }, entb = { 7, ent }, encb = { 0, NULL }, decb = { 0, NULL };
        BOOL r1 = p_CryptProtectData(&inb, L"Desc106", (a & 1) ? &entb : NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &encb);
        LPWSTR descr = NULL;
        BOOL r2 = FALSE;
        int match = 0, dm = 0;
        if (r1 && encb.pbData) {
            r2 = p_CryptUnprotectData(&encb, &descr, (a & 1) ? &entb : NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &decb);
            if (r2 && decb.pbData) {
                match = (decb.cbData == 15 && memcmp(decb.pbData, plain, 15) == 0);
                dm = (descr != NULL && wcscmp(descr, L"Desc106") == 0);
                LocalFree(decb.pbData);
            }
            if (descr) LocalFree(descr);
            LocalFree(encb.pbData);
        }
        WCHAR b64[64] = L""; DWORD cch = 64;
        BOOL b1 = p_CryptBinaryToStringW ? p_CryptBinaryToStringW(plain, 15, (b & 1) ? CRYPT_STRING_BASE64 : CRYPT_STRING_HEXRAW, b64, &cch) : FALSE;
        BYTE rb[32]; DWORD rbl = sizeof(rb);
        BOOL b2 = (b1 && p_CryptStringToBinaryW) ? p_CryptStringToBinaryW(b64, 0, (b & 1) ? CRYPT_STRING_BASE64 : CRYPT_STRING_HEXRAW, rb, &rbl, NULL, NULL) : FALSE;
        int bmatch = (b2 && rbl == 15 && memcmp(rb, plain, 15) == 0);
        snprintf(out, cap, "dpapi:%d:%d:%d:%d:%d:%d:%d", r1 ? 1 : 0, r2 ? 1 : 0, match, dm, b1 ? 1 : 0, b2 ? 1 : 0, bmatch);
        return;
    }
    }
}

static void fuzz_s106_crypto_cert_bcrypt(void)
{
    int ok;
    memset(&D3, 0, sizeof(D3));
    GUARD_TRY
    D3.m_bc = LoadLibraryA("bcrypt.dll");
    D3.m_cr = LoadLibraryA("crypt32.dll");

    LOAD(D3.m_bc, BCryptOpenAlgorithmProvider);
    LOAD(D3.m_bc, BCryptCloseAlgorithmProvider);
    LOAD(D3.m_bc, BCryptGetProperty);
    LOAD(D3.m_bc, BCryptSetProperty);
    LOAD(D3.m_bc, BCryptCreateHash);
    LOAD(D3.m_bc, BCryptHashData);
    LOAD(D3.m_bc, BCryptFinishHash);
    LOAD(D3.m_bc, BCryptDuplicateHash);
    LOAD(D3.m_bc, BCryptDestroyHash);
    LOAD(D3.m_bc, BCryptGenerateSymmetricKey);
    LOAD(D3.m_bc, BCryptEncrypt);
    LOAD(D3.m_bc, BCryptDecrypt);
    LOAD(D3.m_bc, BCryptDestroyKey);
    LOAD(D3.m_bc, BCryptDeriveKeyPBKDF2);
    LOAD(D3.m_bc, BCryptKeyDerivation);
    LOAD(D3.m_bc, BCryptGenerateKeyPair);
    LOAD(D3.m_bc, BCryptFinalizeKeyPair);
    LOAD(D3.m_bc, BCryptSignHash);
    LOAD(D3.m_bc, BCryptVerifySignature);
    LOAD(D3.m_bc, BCryptExportKey);
    LOAD(D3.m_bc, BCryptImportKeyPair);
    LOAD(D3.m_bc, BCryptSecretAgreement);
    LOAD(D3.m_bc, BCryptDeriveKey);
    LOAD(D3.m_bc, BCryptDestroySecret);

    LOAD(D3.m_cr, CryptEncodeObjectEx);
    LOAD(D3.m_cr, CryptDecodeObjectEx);
    LOAD(D3.m_cr, CertStrToNameW);
    LOAD(D3.m_cr, CertNameToStrW);
    LOAD(D3.m_cr, CertCreateCertificateContext);
    LOAD(D3.m_cr, CertFreeCertificateContext);
    LOAD(D3.m_cr, CertGetNameStringW);
    LOAD(D3.m_cr, CertGetPublicKeyLength);
    LOAD(D3.m_cr, CertOpenStore);
    LOAD(D3.m_cr, CertCloseStore);
    LOAD(D3.m_cr, CertAddCertificateContextToStore);
    LOAD(D3.m_cr, CertFindCertificateInStore);
    LOAD(D3.m_cr, CryptProtectData);
    LOAD(D3.m_cr, CryptUnprotectData);
    LOAD(D3.m_cr, CryptBinaryToStringW);
    LOAD(D3.m_cr, CryptStringToBinaryW);
    GUARD_END

    ok = (D3.m_bc != NULL || D3.m_cr != NULL);
    run_domain("s106_crypto_cert_bcrypt", 0x1060303ULL, 10, ok, "nodll", d3_step);
}

/* ============================================================================
 * DOMAIN 4: fuzz.s106_ws2_pipe_iocp (200 steps)
 * Loopback-only non-blocking ws2_32 + named pipes + IOCP (ZERO external DNS!)
 * ============================================================================ */

static struct {
    HMODULE m_ws2;
    int     wsa_ok;
    DWORD   pipe_seq;
} D4;

static int    (WSAAPI *p_WSAStartup)(WORD, LPWSADATA);
static int    (WSAAPI *p_WSACleanup)(void);
static int    (WSAAPI *p_WSAGetLastError)(void);
static SOCKET (WSAAPI *p_WSASocketW)(int, int, int, LPWSAPROTOCOL_INFOW, GROUP, DWORD);
static int    (WSAAPI *p_bind)(SOCKET, const struct sockaddr *, int);
static int    (WSAAPI *p_listen)(SOCKET, int);
static SOCKET (WSAAPI *p_accept)(SOCKET, struct sockaddr *, int *);
static int    (WSAAPI *p_connect)(SOCKET, const struct sockaddr *, int);
static int    (WSAAPI *p_send)(SOCKET, const char *, int, int);
static int    (WSAAPI *p_recv)(SOCKET, char *, int, int);
static int    (WSAAPI *p_sendto)(SOCKET, const char *, int, int, const struct sockaddr *, int);
static int    (WSAAPI *p_recvfrom)(SOCKET, char *, int, int, struct sockaddr *, int *);
static int    (WSAAPI *p_shutdown)(SOCKET, int);
static int    (WSAAPI *p_closesocket)(SOCKET);
static int    (WSAAPI *p_getsockname)(SOCKET, struct sockaddr *, int *);
static int    (WSAAPI *p_setsockopt)(SOCKET, int, int, const char *, int);
static int    (WSAAPI *p_getsockopt)(SOCKET, int, int, char *, int *);
static int    (WSAAPI *p_ioctlsocket)(SOCKET, long, u_long *);
static int    (WSAAPI *p_WSAIoctl)(SOCKET, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
static int    (WSAAPI *p_select)(int, fd_set *, fd_set *, fd_set *, const struct timeval *);
static int    (WSAAPI *p_WSAPoll)(LPWSAPOLLFD, ULONG, INT);
static WSAEVENT (WSAAPI *p_WSACreateEvent)(void);
static BOOL   (WSAAPI *p_WSACloseEvent)(WSAEVENT);
static int    (WSAAPI *p_WSAEventSelect)(SOCKET, WSAEVENT, long);
static DWORD  (WSAAPI *p_WSAWaitForMultipleEvents)(DWORD, const WSAEVENT *, BOOL, DWORD, BOOL);
static int    (WSAAPI *p_WSAEnumNetworkEvents)(SOCKET, WSAEVENT, LPWSANETWORKEVENTS);
static INT    (WSAAPI *p_GetAddrInfoW)(PCWSTR, PCWSTR, const ADDRINFOW *, PADDRINFOW *);
static VOID   (WSAAPI *p_FreeAddrInfoW)(PADDRINFOW);
static INT    (WSAAPI *p_InetPtonW)(INT, PCWSTR, PVOID);
static PCWSTR (WSAAPI *p_InetNtopW)(INT, const VOID *, PWSTR, size_t);
static int    (WSAAPI *p_WSASend)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
static int    (WSAAPI *p_WSARecv)(SOCKET, LPWSABUF, DWORD, LPDWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);

static const GUID G_WSAID_ACCEPTEX  = { 0xb5367df1, 0xcbac, 0x11cf, { 0x95,0xca,0x00,0x80,0x5f,0x48,0xa1,0x92 } };
static const GUID G_WSAID_CONNECTEX = { 0x25a207b9, 0xddf3, 0x4660, { 0x8e,0xe9,0x76,0xe5,0x8c,0x74,0x06,0x3e } };

static void make_pipe_name(WCHAR *buf, size_t cap)
{
    D4.pipe_seq++;
    _snwprintf(buf, cap, L"\\\\.\\pipe\\titania_s106_%lu_%lu", (unsigned long)GetCurrentProcessId(), (unsigned long)D4.pipe_seq);
    buf[cap - 1] = 0;
}

static void d4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* WSASocketW + bind (127.0.0.1:0 / [::1]:0) + getsockname + duplicate bind check */
        if (!D4.wsa_ok) { snprintf(out, cap, "nowsa"); return; }
        int fam = (a % 3 == 0) ? AF_INET : ((a % 3 == 1) ? AF_INET6 : 999);
        int typ = (b & 1) ? SOCK_STREAM : SOCK_DGRAM;
        SOCKET s = p_WSASocketW(fam, typ, 0, NULL, 0, WSA_FLAG_OVERLAPPED);
        int e0 = (s == INVALID_SOCKET) ? p_WSAGetLastError() : 0;
        int br = -1, gnr = -1, port_ok = 0;
        if (s != INVALID_SOCKET) {
            if (fam == AF_INET) {
                struct sockaddr_in sa;
                memset(&sa, 0, sizeof(sa));
                sa.sin_family = AF_INET;
                sa.sin_addr.s_addr = 0x0100007Fu; /* 127.0.0.1 little-endian */
                sa.sin_port = 0;
                br = p_bind(s, (const struct sockaddr *)&sa, sizeof(sa));
                int sl = sizeof(sa);
                gnr = p_getsockname(s, (struct sockaddr *)&sa, &sl);
                port_ok = (gnr == 0 && sa.sin_port != 0);
            } else {
                struct sockaddr_in6 sa6;
                memset(&sa6, 0, sizeof(sa6));
                sa6.sin6_family = AF_INET6;
                sa6.sin6_addr.s6_addr[15] = 1; /* ::1 */
                br = p_bind(s, (const struct sockaddr *)&sa6, sizeof(sa6));
                int sl = sizeof(sa6);
                gnr = p_getsockname(s, (struct sockaddr *)&sa6, &sl);
                port_ok = (gnr == 0 && sa6.sin6_port != 0);
            }
            p_closesocket(s);
        }
        snprintf(out, cap, "sock:%d:%d:%d:%d:%d", s != INVALID_SOCKET, e0, br, gnr, port_ok);
        return;
    }
    case 1: { /* setsockopt / getsockopt / ioctlsocket / WSAIoctl */
        if (!D4.wsa_ok) { snprintf(out, cap, "nowsa"); return; }
        SOCKET s = p_WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        int r1 = -1, r2 = -1, r3 = -1, r4 = -1, r5 = -1, val = 0, styp = 0;
        if (s != INVALID_SOCKET) {
            int on = 1;
            r1 = p_setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&on, sizeof(on));
            int vl = sizeof(val);
            r2 = p_getsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char *)&val, &vl);
            int sl = sizeof(styp);
            r3 = p_getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&styp, &sl);
            u_long nb = 1, avail = 99;
            r4 = p_ioctlsocket(s, FIONBIO, &nb);
            p_ioctlsocket(s, FIONREAD, &avail);
            int bad = 1;
            r5 = p_setsockopt(s, SOL_SOCKET, 0x7FFF, (const char *)&bad, sizeof(bad));
            p_closesocket(s);
        }
        snprintf(out, cap, "sopt:%d:%d:%d:%d:%d:%d:%d", r1, r2, val != 0, r3, styp, r4, r5);
        return;
    }
    case 2: { /* Loopback non-blocking TCP connect/accept/send/recv + select/WSAPoll */
        if (!D4.wsa_ok) { snprintf(out, cap, "nowsa"); return; }
        SOCKET ls = p_WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0);
        SOCKET cs = p_WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0);
        SOCKET as = INVALID_SOCKET;
        int ok_conn = 0, sent = -1, recvd = -1, eof = -1, pollr = -1;
        if (ls != INVALID_SOCKET && cs != INVALID_SOCKET) {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = 0x0100007Fu;
            int sl = sizeof(sa);
            if (p_bind(ls, (const struct sockaddr *)&sa, sizeof(sa)) == 0 &&
                p_listen(ls, 2) == 0 &&
                p_getsockname(ls, (struct sockaddr *)&sa, &sl) == 0) {
                u_long nb = 1;
                p_ioctlsocket(ls, FIONBIO, &nb);
                p_ioctlsocket(cs, FIONBIO, &nb);
                int cr = p_connect(cs, (const struct sockaddr *)&sa, sizeof(sa));
                if (cr == 0 || p_WSAGetLastError() == WSAEWOULDBLOCK) {
                    if ((a & 1) && p_WSAPoll) {
                        WSAPOLLFD pfd = { ls, POLLRDNORM, 0 };
                        pollr = p_WSAPoll(&pfd, 1, 100);
                    } else {
                        fd_set rf;
                        FD_ZERO(&rf);
                        FD_SET(ls, &rf);
                        struct timeval tv = { 0, 100000 };
                        pollr = p_select(0, &rf, NULL, NULL, &tv);
                    }
                    as = p_accept(ls, NULL, NULL);
                    if (as != INVALID_SOCKET) {
                        ok_conn = 1;
                        p_ioctlsocket(as, FIONBIO, &nb);
                        fd_set wf;
                        FD_ZERO(&wf);
                        FD_SET(cs, &wf);
                        struct timeval tv2 = { 0, 100000 };
                        p_select(0, NULL, &wf, NULL, &tv2);
                        sent = p_send(cs, "titania106", 10, 0);
                        p_shutdown(cs, SD_SEND);
                        fd_set rf2;
                        FD_ZERO(&rf2);
                        FD_SET(as, &rf2);
                        struct timeval tv3 = { 0, 100000 };
                        p_select(0, &rf2, NULL, NULL, &tv3);
                        char rb[32];
                        memset(rb, 0, sizeof(rb));
                        recvd = p_recv(as, rb, sizeof(rb), 0);
                        if (recvd == 10) {
                            FD_ZERO(&rf2); FD_SET(as, &rf2);
                            struct timeval tv4 = { 0, 100000 };
                            p_select(0, &rf2, NULL, NULL, &tv4);
                            eof = p_recv(as, rb, sizeof(rb), 0);
                        }
                    }
                }
            }
        }
        if (as != INVALID_SOCKET) p_closesocket(as);
        if (cs != INVALID_SOCKET) p_closesocket(cs);
        if (ls != INVALID_SOCKET) p_closesocket(ls);
        snprintf(out, cap, "tcp:%d:%d:%d:%d:%d", pollr > 0, ok_conn, sent, recvd, eof);
        return;
    }
    case 3: { /* Loopback UDP + WSAEventSelect + WSAEnumNetworkEvents + WSAEMSGSIZE */
        if (!D4.wsa_ok) { snprintf(out, cap, "nowsa"); return; }
        SOCKET s1 = p_WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, 0);
        SOCKET s2 = p_WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, 0);
        WSAEVENT ev = p_WSACreateEvent ? p_WSACreateEvent() : NULL;
        int es = -1, sent = -1, recvd = -1, rerr = 0, got_rd = 0;
        if (s1 != INVALID_SOCKET && s2 != INVALID_SOCKET && ev) {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = 0x0100007Fu;
            int sl = sizeof(sa);
            if (p_bind(s1, (const struct sockaddr *)&sa, sizeof(sa)) == 0 &&
                p_getsockname(s1, (struct sockaddr *)&sa, &sl) == 0) {
                es = p_WSAEventSelect(s1, ev, FD_READ);
                sent = p_sendto(s2, "0123456789abcdef", 16, 0, (const struct sockaddr *)&sa, sizeof(sa));
                if (p_WSAWaitForMultipleEvents(1, &ev, FALSE, 100, FALSE) == WSA_WAIT_EVENT_0) {
                    WSANETWORKEVENTS ne;
                    memset(&ne, 0, sizeof(ne));
                    if (p_WSAEnumNetworkEvents(s1, ev, &ne) == 0) got_rd = ((ne.lNetworkEvents & FD_READ) != 0);
                    char buf[32];
                    int capr = (a & 1) ? 4 : 32; /* 4 triggers WSAEMSGSIZE */
                    recvd = p_recvfrom(s1, buf, capr, 0, NULL, NULL);
                    if (recvd < 0) rerr = p_WSAGetLastError();
                }
            }
        }
        if (ev && p_WSACloseEvent) p_WSACloseEvent(ev);
        if (s1 != INVALID_SOCKET) p_closesocket(s1);
        if (s2 != INVALID_SOCKET) p_closesocket(s2);
        snprintf(out, cap, "udp:%d:%d:%d:%d:%d", es, sent, got_rd, recvd, rerr);
        return;
    }
    case 4: { /* Numeric-only GetAddrInfoW (AI_NUMERICHOST!) + InetPtonW / InetNtopW */
        if (!D4.wsa_ok) { snprintf(out, cap, "nowsa"); return; }
        static const WCHAR *ips[4] = { L"127.0.0.1", L"::1", L"999.1.1.1", L"" };
        ADDRINFOW hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_flags = AI_NUMERICHOST;
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        INT r1 = p_GetAddrInfoW ? p_GetAddrInfoW(ips[a % 4], L"8080", &hints, &res) : -1;
        int fam = 0;
        if (r1 == 0 && res) {
            fam = res->ai_family;
            if (p_FreeAddrInfoW) p_FreeAddrInfoW(res);
        }
        BYTE ab[16];
        memset(ab, 0, sizeof(ab));
        int af = (b & 1) ? AF_INET : AF_INET6;
        INT r2 = p_InetPtonW ? p_InetPtonW(af, (b & 1) ? L"127.0.0.1" : L"::1", ab) : -1;
        WCHAR nbuf[64] = L"";
        PCWSTR r3 = (r2 == 1 && p_InetNtopW) ? p_InetNtopW(af, ab, nbuf, 64) : NULL;
        snprintf(out, cap, "gai:%d:%d:%d:%d:%04X", r1, fam, r2, r3 != NULL, (unsigned)nbuf[0]);
        return;
    }
    case 5: { /* Named pipes: CreateNamedPipeW + overlapped Connect + Write/Peek/Read/Disconnect */
        WCHAR pn[128];
        make_pipe_name(pn, 128);
        DWORD pmode = (a & 1) ? (PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT) : (PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT);
        HANDLE hs = CreateNamedPipeW(pn, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, pmode, 1, 1024, 1024, 0, NULL);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE hc = INVALID_HANDLE_VALUE;
        DWORD avail = 0, left = 0, nw = 0, nr = 0;
        BOOL pk = FALSE, rd = FALSE, dc = FALSE;
        if (hs != INVALID_HANDLE_VALUE && ev) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = ev;
            ConnectNamedPipe(hs, &ov);
            hc = CreateFileW(pn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (hc != INVALID_HANDLE_VALUE) {
                WaitForSingleObject(ev, 200);
                WriteFile(hc, "HELLOPIPE", 9, &nw, NULL);
                pk = PeekNamedPipe(hs, NULL, 0, NULL, &avail, &left);
                OVERLAPPED ovr;
                memset(&ovr, 0, sizeof(ovr));
                ovr.hEvent = ev;
                ResetEvent(ev);
                char buf[32];
                rd = ReadFile(hs, buf, (b & 1) ? 4u : 32u, &nr, &ovr);
                if (!rd && GetLastError() == ERROR_IO_PENDING) {
                    if (WaitForSingleObject(ev, 200) == WAIT_OBJECT_0) rd = GetOverlappedResult(hs, &ovr, &nr, FALSE);
                }
                CloseHandle(hc);
                hc = INVALID_HANDLE_VALUE;
            }
            dc = DisconnectNamedPipe(hs);
        }
        if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
        if (ev) CloseHandle(ev);
        snprintf(out, cap, "pipe:%d:%lu:%lu:%lu:%d:%lu:%d", pk ? 1 : 0, H(nw), H(avail), H(left), rd ? 1 : 0, H(nr), dc ? 1 : 0);
        return;
    }
    case 6: { /* Named pipe: SetNamedPipeHandleState + GetNamedPipeInfo + overlapped TransactNamedPipe */
        WCHAR pn[128];
        make_pipe_name(pn, 128);
        HANDLE hs = CreateNamedPipeW(pn, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 1024, 1024, 0, NULL);
        HANDLE evs = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE evc = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE hc = INVALID_HANDLE_VALUE;
        DWORD pflags = 0, tgot = 0;
        BOOL sh = FALSE, gi = FALSE, tr = FALSE, rep_ok = FALSE;
        if (hs != INVALID_HANDLE_VALUE && evs && evc) {
            OVERLAPPED ovc;
            memset(&ovc, 0, sizeof(ovc)); ovc.hEvent = evs;
            ConnectNamedPipe(hs, &ovc);
            hc = CreateFileW(pn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
            if (hc != INVALID_HANDLE_VALUE) {
                WaitForSingleObject(evs, 200);
                DWORD rm = PIPE_READMODE_MESSAGE;
                sh = SetNamedPipeHandleState(hc, &rm, NULL, NULL);
                gi = GetNamedPipeInfo(hc, &pflags, NULL, NULL, NULL);
                OVERLAPPED ovt, ovr, ovw;
                memset(&ovt, 0, sizeof(ovt)); ovt.hEvent = evc;
                char req[5] = "PING", rep[16];
                memset(rep, 0, sizeof(rep));
                tr = TransactNamedPipe(hc, req, 4, rep, sizeof(rep), &tgot, &ovt);
                DWORD te = tr ? 0u : GetLastError();
                if (!tr && te == ERROR_IO_PENDING) {
                    char sbuf[16]; DWORD sr = 0, sw = 0;
                    memset(&ovr, 0, sizeof(ovr)); ovr.hEvent = evs; ResetEvent(evs);
                    if (ReadFile(hs, sbuf, sizeof(sbuf), &sr, &ovr) || GetLastError() == ERROR_IO_PENDING) {
                        if (WaitForSingleObject(evs, 200) == WAIT_OBJECT_0) GetOverlappedResult(hs, &ovr, &sr, FALSE);
                    }
                    memset(&ovw, 0, sizeof(ovw)); ovw.hEvent = evs; ResetEvent(evs);
                    if (WriteFile(hs, "PONG", 4, &sw, &ovw) || GetLastError() == ERROR_IO_PENDING) {
                        if (WaitForSingleObject(evs, 200) == WAIT_OBJECT_0) GetOverlappedResult(hs, &ovw, &sw, FALSE);
                    }
                    if (WaitForSingleObject(evc, 200) == WAIT_OBJECT_0) tr = GetOverlappedResult(hc, &ovt, &tgot, FALSE);
                }
                rep_ok = (tr && tgot == 4 && memcmp(rep, "PONG", 4) == 0);
                CancelIo(hc);
                CloseHandle(hc);
                hc = INVALID_HANDLE_VALUE;
            }
            CancelIo(hs);
        }
        if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
        if (evs) CloseHandle(evs);
        if (evc) CloseHandle(evc);
        snprintf(out, cap, "xact:%d:%d:%lX:%d:%lu:%d", sh ? 1 : 0, gi ? 1 : 0, H(pflags), tr ? 1 : 0, H(tgot), rep_ok ? 1 : 0);
        return;
    }
    case 7: { /* IOCP: CreateIoCompletionPort + PostQueuedCompletionStatus + GetQueuedCompletionStatus(Ex) */
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        BOOL p1 = FALSE, p2 = FALSE, g1 = FALSE, gx = FALSE, gemp = FALSE;
        DWORD b1 = 0, eemp = 0;
        ULONG_PTR k1 = 0;
        LPOVERLAPPED ov1 = NULL;
        ULONG rem = 0;
        if (iocp) {
            p1 = PostQueuedCompletionStatus(iocp, 111, (ULONG_PTR)0x106A, (LPOVERLAPPED)(uintptr_t)0x2000);
            p2 = PostQueuedCompletionStatus(iocp, 222, (ULONG_PTR)0x106B, (LPOVERLAPPED)(uintptr_t)0x3000);
            if (a & 1) {
                OVERLAPPED_ENTRY ents[4];
                memset(ents, 0, sizeof(ents));
                gx = GetQueuedCompletionStatusEx(iocp, ents, 4, &rem, 0, FALSE);
                if (gx && rem >= 1) { b1 = ents[0].dwNumberOfBytesTransferred; k1 = ents[0].lpCompletionKey; }
            } else {
                g1 = GetQueuedCompletionStatus(iocp, &b1, &k1, &ov1, 0);
                DWORD b2 = 0; ULONG_PTR k2 = 0; LPOVERLAPPED ov2 = NULL;
                GetQueuedCompletionStatus(iocp, &b2, &k2, &ov2, 0);
            }
            SetLastError(0);
            OVERLAPPED_ENTRY e0[1];
            ULONG rem0 = 0;
            gemp = GetQueuedCompletionStatusEx(iocp, e0, (b % 4 == 0) ? 0u : 1u, &rem0, 0, FALSE);
            eemp = gemp ? 0u : GetLastError();
            CloseHandle(iocp);
        }
        snprintf(out, cap, "iocp:%d:%d:%d:%d:%lu:%lu:%lX:%d:%lu",
                 p1 ? 1 : 0, p2 ? 1 : 0, g1 ? 1 : 0, gx ? 1 : 0, H(rem), H(b1), H(k1), gemp ? 1 : 0, H(eemp));
        return;
    }
    case 8: { /* IOCP bound to overlapped named pipe + CancelIoEx */
        WCHAR pn[128];
        make_pipe_name(pn, 128);
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        HANDLE hs = CreateNamedPipeW(pn, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 1024, 1024, 0, NULL);
        HANDLE hc = INVALID_HANDLE_VALUE;
        BOOL bind_ok = FALSE, gq1 = FALSE, gq2 = FALSE, can = FALSE;
        DWORD nb = 0, ab_err = 0;
        ULONG_PTR ck = 0;
        OVERLAPPED ovc, ovr;
        char rbuf[16];
        memset(&ovc, 0, sizeof(ovc)); memset(&ovr, 0, sizeof(ovr));
        memset(rbuf, 0, sizeof(rbuf));
        if (iocp && hs != INVALID_HANDLE_VALUE) {
            bind_ok = (CreateIoCompletionPort(hs, iocp, (ULONG_PTR)0x5555, 0) == iocp);
            ConnectNamedPipe(hs, &ovc);
            hc = CreateFileW(pn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (hc != INVALID_HANDLE_VALUE) {
                LPOVERLAPPED pout = NULL;
                gq1 = GetQueuedCompletionStatus(iocp, &nb, &ck, &pout, 200);
                if (a & 1) {
                    DWORD nw = 0;
                    WriteFile(hc, "IOCP!", 5, &nw, NULL);
                    ReadFile(hs, rbuf, sizeof(rbuf), NULL, &ovr);
                    gq2 = GetQueuedCompletionStatus(iocp, &nb, &ck, &pout, 200);
                } else {
                    ReadFile(hs, rbuf, sizeof(rbuf), NULL, &ovr);
                    can = CancelIoEx(hs, &ovr);
                    SetLastError(0);
                    gq2 = GetQueuedCompletionStatus(iocp, &nb, &ck, &pout, 200);
                    ab_err = gq2 ? 0u : GetLastError();
                }
                CloseHandle(hc);
                hc = INVALID_HANDLE_VALUE;
            }
            CancelIo(hs);
        }
        if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
        if (iocp) CloseHandle(iocp);
        snprintf(out, cap, "piocp:%d:%d:%d:%lu:%lX:%d:%lu", bind_ok ? 1 : 0, gq1 ? 1 : 0, gq2 ? 1 : 0, H(nb), H(ck), can ? 1 : 0, H(ab_err));
        return;
    }
    case 9: { /* ws2_32 WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER) for AcceptEx / ConnectEx */
        if (!D4.wsa_ok || !p_WSAIoctl) { snprintf(out, cap, "nowsa"); return; }
        SOCKET s = p_WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        int r1 = -1, r2 = -1;
        void *fn1 = NULL, *fn2 = NULL;
        DWORD br1 = 0, br2 = 0;
        if (s != INVALID_SOCKET) {
            GUID g1 = G_WSAID_ACCEPTEX, g2 = G_WSAID_CONNECTEX;
            r1 = p_WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g1, sizeof(g1), &fn1, sizeof(fn1), &br1, NULL, NULL);
            r2 = p_WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g2, sizeof(g2), &fn2, sizeof(fn2), &br2, NULL, NULL);
            p_closesocket(s);
        }
        snprintf(out, cap, "wext:%d:%d:%d:%d", r1, fn1 != NULL, r2, fn2 != NULL);
        return;
    }
    }
}

static void fuzz_s106_ws2_pipe_iocp(void)
{
    memset(&D4, 0, sizeof(D4));
    GUARD_TRY
    D4.m_ws2 = LoadLibraryA("ws2_32.dll");
    LOAD(D4.m_ws2, WSAStartup);
    LOAD(D4.m_ws2, WSACleanup);
    LOAD(D4.m_ws2, WSAGetLastError);
    LOAD(D4.m_ws2, WSASocketW);
    LOAD(D4.m_ws2, bind);
    LOAD(D4.m_ws2, listen);
    LOAD(D4.m_ws2, accept);
    LOAD(D4.m_ws2, connect);
    LOAD(D4.m_ws2, send);
    LOAD(D4.m_ws2, recv);
    LOAD(D4.m_ws2, sendto);
    LOAD(D4.m_ws2, recvfrom);
    LOAD(D4.m_ws2, shutdown);
    LOAD(D4.m_ws2, closesocket);
    LOAD(D4.m_ws2, getsockname);
    LOAD(D4.m_ws2, setsockopt);
    LOAD(D4.m_ws2, getsockopt);
    LOAD(D4.m_ws2, ioctlsocket);
    LOAD(D4.m_ws2, WSAIoctl);
    LOAD(D4.m_ws2, select);
    LOAD(D4.m_ws2, WSAPoll);
    LOAD(D4.m_ws2, WSACreateEvent);
    LOAD(D4.m_ws2, WSACloseEvent);
    LOAD(D4.m_ws2, WSAEventSelect);
    LOAD(D4.m_ws2, WSAWaitForMultipleEvents);
    LOAD(D4.m_ws2, WSAEnumNetworkEvents);
    LOAD(D4.m_ws2, GetAddrInfoW);
    LOAD(D4.m_ws2, FreeAddrInfoW);
    LOAD(D4.m_ws2, InetPtonW);
    LOAD(D4.m_ws2, InetNtopW);
    LOAD(D4.m_ws2, WSASend);
    LOAD(D4.m_ws2, WSARecv);

    if (p_WSAStartup) {
        WSADATA wd;
        memset(&wd, 0, sizeof(wd));
        D4.wsa_ok = (p_WSAStartup(MAKEWORD(2, 2), &wd) == 0);
    }
    GUARD_END

    run_domain("s106_ws2_pipe_iocp", 0x1060404ULL, 10, 1, "ok", d4_step);

    if (D4.wsa_ok && p_WSACleanup) p_WSACleanup();
}

/* ============================================================================
 * DOMAIN 5: fuzz.s106_ole_com_xml_js (200 steps)
 * ============================================================================ */

static const GUID G_CLSID_DOMDocument60  = { 0x88D96A05, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID G_CLSID_DOMDocument30  = { 0xF5078F32, 0xC551, 0x11D3, { 0x89,0xB9,0x00,0x00,0xF8,0x1F,0xE2,0x21 } };
static const GUID G_IID_IXMLDOMDocument2 = { 0x2933BF95, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };

/* oleaut32 */
static void    (WINAPI *p_VariantInit)(VARIANTARG *);
static HRESULT (WINAPI *p_VariantClear)(VARIANTARG *);
static HRESULT (WINAPI *p_VariantCopy)(VARIANTARG *, const VARIANTARG *);
static HRESULT (WINAPI *p_VariantChangeTypeEx)(VARIANTARG *, const VARIANTARG *, LCID, USHORT, VARTYPE);
static HRESULT (WINAPI *p_VarFormat)(LPVARIANT, LPOLESTR, int, int, ULONG, BSTR *);
static HRESULT (WINAPI *p_VarParseNumFromStr)(LPCOLESTR, LCID, ULONG, NUMPARSE *, BYTE *);
static HRESULT (WINAPI *p_VarNumFromParseNum)(NUMPARSE *, BYTE *, ULONG, VARIANT *);
static HRESULT (WINAPI *p_VarCmp)(LPVARIANT, LPVARIANT, LCID, ULONG);
static HRESULT (WINAPI *p_VarAdd)(LPVARIANT, LPVARIANT, LPVARIANT);
static HRESULT (WINAPI *p_VarDiv)(LPVARIANT, LPVARIANT, LPVARIANT);
static SAFEARRAY *(WINAPI *p_SafeArrayCreate)(VARTYPE, UINT, SAFEARRAYBOUND *);
static SAFEARRAY *(WINAPI *p_SafeArrayCreateVector)(VARTYPE, LONG, ULONG);
static UINT    (WINAPI *p_SafeArrayGetDim)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayGetLBound)(SAFEARRAY *, UINT, LONG *);
static HRESULT (WINAPI *p_SafeArrayGetUBound)(SAFEARRAY *, UINT, LONG *);
static UINT    (WINAPI *p_SafeArrayGetElemsize)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayPutElement)(SAFEARRAY *, LONG *, void *);
static HRESULT (WINAPI *p_SafeArrayGetElement)(SAFEARRAY *, LONG *, void *);
static HRESULT (WINAPI *p_SafeArrayLock)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayUnlock)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayCopy)(SAFEARRAY *, SAFEARRAY **);
static HRESULT (WINAPI *p_SafeArrayRedim)(SAFEARRAY *, SAFEARRAYBOUND *);
static HRESULT (WINAPI *p_SafeArrayDestroy)(SAFEARRAY *);
static BSTR    (WINAPI *p_SysAllocString)(const OLECHAR *);
static BSTR    (WINAPI *p_SysAllocStringLen)(const OLECHAR *, UINT);
static BSTR    (WINAPI *p_SysAllocStringByteLen)(LPCSTR, UINT);
static INT     (WINAPI *p_SysReAllocString)(BSTR *, const OLECHAR *);
static UINT    (WINAPI *p_SysStringLen)(BSTR);
static UINT    (WINAPI *p_SysStringByteLen)(BSTR);
static void    (WINAPI *p_SysFreeString)(BSTR);

/* ole32 */
static HRESULT (WINAPI *p_CoGetApartmentType)(int *, int *);
static HRESULT (WINAPI *p_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
static HRESULT (WINAPI *p_CreateStreamOnHGlobal)(HGLOBAL, BOOL, LPSTREAM *);
static HRESULT (WINAPI *p_GetHGlobalFromStream)(LPSTREAM, HGLOBAL *);
static HRESULT (WINAPI *p_CLSIDFromString)(LPCOLESTR, LPCLSID);
static HRESULT (WINAPI *p_IIDFromString)(LPCOLESTR, LPIID);
static int     (WINAPI *p_StringFromGUID2)(REFGUID, LPOLESTR, int);
static HRESULT (WINAPI *p_ProgIDFromCLSID)(REFCLSID, LPOLESTR *);
static HRESULT (WINAPI *p_CLSIDFromProgID)(LPCOLESTR, LPCLSID);
static HRESULT (WINAPI *p_CoCreateGuid)(GUID *);
static HRESULT (WINAPI *p_CreateILockBytesOnHGlobal)(HGLOBAL, BOOL, LPLOCKBYTES *);
static HRESULT (WINAPI *p_StgCreateDocfileOnILockBytes)(ILockBytes *, DWORD, DWORD, IStorage **);

typedef struct {
    HRESULT h1, h2, h3, h4, h5;
    int apt1, apt2;
} S106_APT_RES;

static DWORD WINAPI s106_apt_thr(LPVOID arg)
{
    S106_APT_RES *r = (S106_APT_RES *)arg;
    int q = 0;
    r->h1 = p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    r->h2 = p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    r->h3 = p_CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (p_CoGetApartmentType) p_CoGetApartmentType(&r->apt1, &q);
    p_CoUninitialize();
    p_CoUninitialize();
    r->h4 = p_CoInitializeEx(NULL, COINIT_MULTITHREADED);
    r->h5 = p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (p_CoGetApartmentType) p_CoGetApartmentType(&r->apt2, &q);
    p_CoUninitialize();
    return 0;
}

static void d5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t cap)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* VariantChangeTypeEx */
        if (!p_VariantInit || !p_VariantClear || !p_VariantChangeTypeEx) { snprintf(out, cap, "nooa"); return; }
        VARIANT v1, v2;
        p_VariantInit(&v1); p_VariantInit(&v2);
        V_VT(&v1) = VT_I4;
        V_I4(&v1) = (a & 1) ? 42 : 70000;
        VARTYPE dsts[5] = { VT_BSTR, VT_I2, VT_BOOL, VT_R8, VT_UI1 };
        VARTYPE dt = dsts[b % 5];
        HRESULT hr = p_VariantChangeTypeEx(&v2, &v1, 0x0409, 0, dt);
        int vlen = (SUCCEEDED(hr) && V_VT(&v2) == VT_BSTR && p_SysStringLen) ? (int)p_SysStringLen(V_BSTR(&v2)) : -1;
        VARIANT v3;
        p_VariantInit(&v3);
        HRESULT h2 = SUCCEEDED(hr) ? p_VariantChangeTypeEx(&v3, &v2, 0x0409, 0, VT_I4) : E_FAIL;
        LONG back = SUCCEEDED(h2) ? V_I4(&v3) : -1;
        p_VariantClear(&v3); p_VariantClear(&v2); p_VariantClear(&v1);
        snprintf(out, cap, "vct:%08lX:%d:%08lX:%ld", H(hr), vlen, H(h2), (long)back);
        return;
    }
    case 1: { /* VarFormat + VarParseNumFromStr + VarNumFromParseNum + VarCmp + VarAdd/VarDiv */
        if (!p_VariantInit || !p_VariantClear) { snprintf(out, cap, "nooa"); return; }
        VARIANT v1, v2, vr;
        p_VariantInit(&v1); p_VariantInit(&v2); p_VariantInit(&vr);
        V_VT(&v1) = VT_I4; V_I4(&v1) = 123;
        V_VT(&v2) = VT_I4; V_I4(&v2) = (a & 1) ? 0 : 4;
        BSTR fb = NULL;
        WCHAR fmt[] = L"00000";
        HRESULT hf = p_VarFormat ? p_VarFormat(&v1, fmt, 0, 0, 0, &fb) : E_NOTIMPL;
        int flen = (fb && p_SysStringLen) ? (int)p_SysStringLen(fb) : -1;
        if (fb && p_SysFreeString) p_SysFreeString(fb);
        NUMPARSE np;
        BYTE digs[32];
        memset(&np, 0, sizeof(np)); memset(digs, 0, sizeof(digs));
        np.cDig = 32;
        np.dwInFlags = NUMPRS_STD;
        HRESULT hp = p_VarParseNumFromStr ? p_VarParseNumFromStr((b & 1) ? L"-123.5" : L"notnum", 0x0409, 0, &np, digs) : E_NOTIMPL;
        VARIANT vn; p_VariantInit(&vn);
        HRESULT hn = (SUCCEEDED(hp) && p_VarNumFromParseNum) ? p_VarNumFromParseNum(&np, digs, VTBIT_R8, &vn) : E_FAIL;
        HRESULT hc = p_VarCmp ? p_VarCmp(&v1, &v2, 0x0409, 0) : E_NOTIMPL;
        HRESULT hd = p_VarDiv ? p_VarDiv(&v1, &v2, &vr) : E_NOTIMPL;
        p_VariantClear(&vn); p_VariantClear(&vr);
        snprintf(out, cap, "vfn:%08lX:%d:%08lX:%08lX:%08lX:%08lX", H(hf), flen, H(hp), H(hn), H(hc), H(hd));
        return;
    }
    case 2: { /* SafeArrayCreate multi-dim with negative lbound + Put/Get/Bounds */
        if (!p_SafeArrayCreate || !p_SafeArrayDestroy) { snprintf(out, cap, "nooa"); return; }
        SAFEARRAYBOUND bnds[2] = { { 3, -1 }, { 4, 2 } };
        SAFEARRAY *sa = p_SafeArrayCreate(VT_I4, 2, bnds);
        UINT dim = 0, esz = 0;
        LONG lb = 0, ub = 0, outv = 0;
        HRESULT hput = E_FAIL, hget = E_FAIL, hbad = E_FAIL;
        if (sa) {
            dim = p_SafeArrayGetDim(sa);
            esz = p_SafeArrayGetElemsize(sa);
            p_SafeArrayGetLBound(sa, 1, &lb);
            p_SafeArrayGetUBound(sa, 1, &ub);
            LONG idx[2] = { 0, 3 };
            LONG val = 0x1065;
            hput = p_SafeArrayPutElement(sa, idx, &val);
            hget = p_SafeArrayGetElement(sa, idx, &outv);
            LONG bidx[2] = { 99, 99 };
            hbad = p_SafeArrayGetElement(sa, bidx, &outv);
            p_SafeArrayDestroy(sa);
        }
        snprintf(out, cap, "sa2:%u:%u:%ld:%ld:%08lX:%08lX:%lX:%08lX", dim, esz, (long)lb, (long)ub, H(hput), H(hget), H(outv), H(hbad));
        return;
    }
    case 3: { /* SafeArray Lock/Copy/Redim/FADF_* flags */
        if (!p_SafeArrayCreateVector || !p_SafeArrayDestroy) { snprintf(out, cap, "nooa"); return; }
        SAFEARRAY *sa = p_SafeArrayCreateVector(VT_I4, 0, 3);
        HRESULT hl1 = E_FAIL, hdes_lk = E_FAIL, hred = E_FAIL, hcp = E_FAIL;
        LONG ub2 = -1;
        USHORT feat = 0;
        if (sa) {
            feat = sa->fFeatures;
            LONG i0 = 0, v0 = 777;
            p_SafeArrayPutElement(sa, &i0, &v0);
            hl1 = p_SafeArrayLock(sa);
            hdes_lk = p_SafeArrayDestroy(sa); /* must fail DISP_E_ARRAYISLOCKED */
            p_SafeArrayUnlock(sa);
            SAFEARRAYBOUND nb = { 5, 0 };
            hred = p_SafeArrayRedim(sa, &nb);
            p_SafeArrayGetUBound(sa, 1, &ub2);
            SAFEARRAY *cp = NULL;
            hcp = p_SafeArrayCopy(sa, &cp);
            if (cp) p_SafeArrayDestroy(cp);
            p_SafeArrayDestroy(sa);
        }
        snprintf(out, cap, "salk:%04X:%08lX:%08lX:%08lX:%ld:%08lX", (unsigned)feat, H(hl1), H(hdes_lk), H(hred), (long)ub2, H(hcp));
        return;
    }
    case 4: { /* BSTR edge cases: SysAllocStringByteLen odd bytes + embedded NULs + NULL */
        if (!p_SysAllocStringByteLen || !p_SysFreeString) { snprintf(out, cap, "nooa"); return; }
        static const char raw[5] = { 'a', '\0', 'b', '\0', 'c' };
        BSTR b1 = p_SysAllocStringByteLen(raw, 5);
        UINT l1 = p_SysStringLen(b1), bl1 = p_SysStringByteLen(b1);
        BSTR b2 = p_SysAllocStringLen(NULL, 6);
        UINT l2 = p_SysStringLen(b2);
        p_SysReAllocString(&b2, L"hi");
        UINT l3 = p_SysStringLen(b2);
        UINT ln = p_SysStringLen(NULL), bln = p_SysStringByteLen(NULL);
        p_SysFreeString(b1);
        p_SysFreeString(b2);
        p_SysFreeString(NULL);
        snprintf(out, cap, "bstr:%u:%u:%u:%u:%u:%u", l1, bl1, l2, l3, ln, bln);
        return;
    }
    case 5: { /* CoInitializeEx apartment switches on isolated worker thread */
        if (!p_CoInitializeEx || !p_CoUninitialize) { snprintf(out, cap, "noole"); return; }
        S106_APT_RES r;
        memset(&r, 0, sizeof(r));
        r.apt1 = -1; r.apt2 = -1;
        HANDLE th = CreateThread(NULL, 0, s106_apt_thr, &r, 0, NULL);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
        snprintf(out, cap, "apt:%08lX:%08lX:%08lX:%d:%08lX:%08lX:%d",
                 H(r.h1), H(r.h2), H(r.h3), r.apt1, H(r.h4), H(r.h5), r.apt2);
        return;
    }
    case 6: { /* CreateStreamOnHGlobal / IStream Seek/SetSize/Stat/Clone/CopyTo */
        if (!p_CreateStreamOnHGlobal) { snprintf(out, cap, "noole"); return; }
        IStream *s1 = NULL, *s2 = NULL, *cl = NULL;
        HRESULT h1 = p_CreateStreamOnHGlobal(NULL, TRUE, &s1);
        HRESULT h2 = p_CreateStreamOnHGlobal(NULL, TRUE, &s2);
        HRESULT hs_neg = E_FAIL, hcl = E_FAIL, hcp = E_FAIL;
        ULONG nr = 0;
        ULONGLONG sz = 0;
        if (SUCCEEDED(h1) && s1) {
            ULONG nw = 0;
            IStream_Write(s1, "Stream106!", 10, &nw);
            LARGE_INTEGER neg; neg.QuadPart = -100;
            hs_neg = IStream_Seek(s1, neg, STREAM_SEEK_SET, NULL);
            LARGE_INTEGER z = { { 0, 0 } };
            IStream_Seek(s1, z, STREAM_SEEK_SET, NULL);
            STATSTG st; memset(&st, 0, sizeof(st));
            if (SUCCEEDED(IStream_Stat(s1, &st, STATFLAG_NONAME))) sz = st.cbSize.QuadPart;
            hcl = IStream_Clone(s1, &cl);
            if (SUCCEEDED(hcl) && cl) {
                char buf[16];
                IStream_Read(cl, buf, 6, &nr);
                IStream_Release(cl);
            }
            if (SUCCEEDED(h2) && s2) {
                ULARGE_INTEGER cb; cb.QuadPart = 10;
                hcp = IStream_CopyTo(s1, s2, cb, NULL, NULL);
            }
        }
        if (s1) IStream_Release(s1);
        if (s2) IStream_Release(s2);
        snprintf(out, cap, "istm:%08lX:%08lX:%llu:%08lX:%lu:%08lX", H(h1), H(hs_neg), (unsigned long long)sz, H(hcl), H(nr), H(hcp));
        return;
    }
    case 7: { /* CLSIDFromString / StringFromGUID2 / ProgIDFromCLSID / CLSIDFromProgID / CoCreateGuid */
        GUID g1, g2, g3;
        memset(&g1, 0, sizeof(g1)); memset(&g2, 0, sizeof(g2)); memset(&g3, 0, sizeof(g3));
        HRESULT h1 = p_CLSIDFromString ? p_CLSIDFromString((a & 1) ? L"{88D96A05-F192-11D4-A65F-0040963251E5}" : L"bad-guid", &g1) : E_NOTIMPL;
        WCHAR sbuf[48] = L"";
        int r2 = p_StringFromGUID2 ? p_StringFromGUID2(&G_CLSID_DOMDocument60, sbuf, (b & 1) ? 10 : 48) : -1;
        LPOLESTR pid = NULL;
        HRESULT h3 = p_ProgIDFromCLSID ? p_ProgIDFromCLSID(&G_CLSID_DOMDocument60, &pid) : E_NOTIMPL;
        HRESULT h4 = (SUCCEEDED(h3) && pid && p_CLSIDFromProgID) ? p_CLSIDFromProgID(pid, &g2) : E_FAIL;
        int eq = (SUCCEEDED(h4) && memcmp(&g2, &G_CLSID_DOMDocument60, sizeof(GUID)) == 0);
        if (pid && p_CoTaskMemFree) p_CoTaskMemFree(pid);
        HRESULT h5 = p_CoCreateGuid ? p_CoCreateGuid(&g3) : E_NOTIMPL;
        int v4 = (SUCCEEDED(h5) && ((g3.Data3 >> 12) == 4));
        snprintf(out, cap, "guid:%08lX:%d:%08lX:%08lX:%d:%08lX:%d", H(h1), r2, H(h3), H(h4), eq, H(h5), v4);
        return;
    }
    case 8: { /* IXMLDOMDocument2: loadXML + attributes + CDATA + namespaces + XPath + parseError */
        if (!p_CoCreateInstance || !p_SysAllocString || !p_SysFreeString) { snprintf(out, cap, "noxml"); return; }
        void *doc = NULL;
        HRESULT h1 = p_CoCreateInstance(&G_CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &G_IID_IXMLDOMDocument2, &doc);
        if (FAILED(h1)) h1 = p_CoCreateInstance(&G_CLSID_DOMDocument30, NULL, CLSCTX_INPROC_SERVER, &G_IID_IXMLDOMDocument2, &doc);
        VARIANT_BOOL ok = 0;
        LONG ncnt = -1, perr = 0;
        int txok = 0;
        if (SUCCEEDED(h1) && doc) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_PutAsync)(void *, VARIANT_BOOL);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_LoadXml)(void *, BSTR, VARIANT_BOOL *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_SetProp)(void *, BSTR, VARIANT);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_SelNodes)(void *, BSTR, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_SelOne)(void *, BSTR, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetErr)(void *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetLong)(void *, LONG *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetBstr)(void *, BSTR *);

            ((PFN_PutAsync)VSLOT(doc, 63))(doc, VARIANT_FALSE);
            const WCHAR *xstr = (a % 3 == 0)
                ? L"<root xmlns:t='urn:t'><t:item id='1'>one</t:item><t:item id='2'><![CDATA[two&2]]></t:item></root>"
                : ((a % 3 == 1) ? L"<root><item id='2'>hi</item></root>" : L"<broken><unclosed>");
            BSTR bx = p_SysAllocString(xstr);
            ((PFN_LoadXml)VSLOT(doc, 65))(doc, bx, &ok);
            p_SysFreeString(bx);
            if (ok == VARIANT_TRUE) {
                if (a % 3 == 0) {
                    BSTR pk = p_SysAllocString(L"SelectionNamespaces");
                    VARIANT pv; p_VariantInit(&pv);
                    V_VT(&pv) = VT_BSTR; V_BSTR(&pv) = p_SysAllocString(L"xmlns:t='urn:t'");
                    ((PFN_SetProp)VSLOT(doc, 80))(doc, pk, pv);
                    p_VariantClear(&pv);
                    p_SysFreeString(pk);
                }
                BSTR xp = p_SysAllocString((a % 3 == 0) ? L"//t:item" : L"//item[@id='2']");
                void *nl = NULL;
                if (SUCCEEDED(((PFN_SelNodes)VSLOT(doc, 36))(doc, xp, &nl)) && nl) {
                    ((PFN_GetLong)VSLOT(nl, 8))(nl, &ncnt);
                    com_release(nl);
                }
                p_SysFreeString(xp);
                BSTR xp2 = p_SysAllocString((a % 3 == 0) ? L"//t:item[@id='2']" : L"//item[@id='2']");
                void *nd = NULL;
                if (SUCCEEDED(((PFN_SelOne)VSLOT(doc, 37))(doc, xp2, &nd)) && nd) {
                    BSTR tx = NULL;
                    if (SUCCEEDED(((PFN_GetBstr)VSLOT(nd, 26))(nd, &tx)) && tx) {
                        txok = (wcscmp(tx, (a % 3 == 0) ? L"two&2" : L"hi") == 0);
                        p_SysFreeString(tx);
                    }
                    com_release(nd);
                }
                p_SysFreeString(xp2);
            } else {
                void *pe = NULL;
                if (SUCCEEDED(((PFN_GetErr)VSLOT(doc, 60))(doc, &pe)) && pe) {
                    ((PFN_GetLong)VSLOT(pe, 7))(pe, &perr);
                    com_release(pe);
                }
            }
            com_release(doc);
        }
        snprintf(out, cap, "dom:%08lX:%d:%ld:%d:%d", H(h1), ok == VARIANT_TRUE, (long)ncnt, txok, perr != 0);
        return;
    }
    case 9: { /* In-memory Compound Storage (CreateILockBytesOnHGlobal + StgCreateDocfileOnILockBytes) */
        if (!p_CreateILockBytesOnHGlobal || !p_StgCreateDocfileOnILockBytes) { snprintf(out, cap, "nostg"); return; }
        ILockBytes *lb = NULL;
        IStorage *stg = NULL;
        HRESULT h1 = p_CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
        HRESULT h2 = (SUCCEEDED(h1) && lb) ? p_StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) : E_FAIL;
        HRESULT h3 = E_FAIL, h4 = E_FAIL, h5 = E_FAIL;
        ULONG nr = 0;
        if (SUCCEEDED(h2) && stg) {
            IStream *stm = NULL;
            h3 = IStorage_CreateStream(stg, L"Data106", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
            if (SUCCEEDED(h3) && stm) {
                ULONG nw = 0;
                IStream_Write(stm, "StgPayload", 10, &nw);
                LARGE_INTEGER z = { { 0, 0 } };
                IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
                char rb[16];
                IStream_Read(stm, rb, 10, &nr);
                IStream_Release(stm);
            }
            h4 = IStorage_RenameElement(stg, L"Data106", L"Data106R");
            h5 = IStorage_DestroyElement(stg, L"Data106R");
            IStorage_Commit(stg, STGC_DEFAULT);
            IStorage_Release(stg);
        }
        if (lb) ILockBytes_Release(lb);
        snprintf(out, cap, "stg:%08lX:%08lX:%08lX:%lu:%08lX:%08lX", H(h1), H(h2), H(h3), H(nr), H(h4), H(h5));
        return;
    }
    }
}

static void fuzz_s106_ole_com_xml_js(void)
{
    int ok;
    GUARD_TRY
    LOAD(g_oleaut32, VariantInit);
    LOAD(g_oleaut32, VariantClear);
    LOAD(g_oleaut32, VariantCopy);
    LOAD(g_oleaut32, VariantChangeTypeEx);
    LOAD(g_oleaut32, VarFormat);
    LOAD(g_oleaut32, VarParseNumFromStr);
    LOAD(g_oleaut32, VarNumFromParseNum);
    LOAD(g_oleaut32, VarCmp);
    LOAD(g_oleaut32, VarAdd);
    LOAD(g_oleaut32, VarDiv);
    LOAD(g_oleaut32, SafeArrayCreate);
    LOAD(g_oleaut32, SafeArrayCreateVector);
    LOAD(g_oleaut32, SafeArrayGetDim);
    LOAD(g_oleaut32, SafeArrayGetLBound);
    LOAD(g_oleaut32, SafeArrayGetUBound);
    LOAD(g_oleaut32, SafeArrayGetElemsize);
    LOAD(g_oleaut32, SafeArrayPutElement);
    LOAD(g_oleaut32, SafeArrayGetElement);
    LOAD(g_oleaut32, SafeArrayLock);
    LOAD(g_oleaut32, SafeArrayUnlock);
    LOAD(g_oleaut32, SafeArrayCopy);
    LOAD(g_oleaut32, SafeArrayRedim);
    LOAD(g_oleaut32, SafeArrayDestroy);
    LOAD(g_oleaut32, SysAllocString);
    LOAD(g_oleaut32, SysAllocStringLen);
    LOAD(g_oleaut32, SysAllocStringByteLen);
    LOAD(g_oleaut32, SysReAllocString);
    LOAD(g_oleaut32, SysStringLen);
    LOAD(g_oleaut32, SysStringByteLen);
    LOAD(g_oleaut32, SysFreeString);

    LOAD(g_ole32, CoGetApartmentType);
    LOAD(g_ole32, CoCreateInstance);
    LOAD(g_ole32, CreateStreamOnHGlobal);
    LOAD(g_ole32, GetHGlobalFromStream);
    LOAD(g_ole32, CLSIDFromString);
    LOAD(g_ole32, IIDFromString);
    LOAD(g_ole32, StringFromGUID2);
    LOAD(g_ole32, ProgIDFromCLSID);
    LOAD(g_ole32, CLSIDFromProgID);
    LOAD(g_ole32, CoCreateGuid);
    LOAD(g_ole32, CreateILockBytesOnHGlobal);
    LOAD(g_ole32, StgCreateDocfileOnILockBytes);
    GUARD_END

    ok = (g_ole32 != NULL && g_oleaut32 != NULL);
    run_domain("s106_ole_com_xml_js", 0x1060505ULL, 10, ok, "nodll", d5_step);
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    common_init();
    printf("# sweep106_oracle: 5 stateful Wave #23 domains x 200 steps = 1000 transitions\n");
    fuzz_s106_vm_seh_sync();
    fuzz_s106_loader_pe_actctx();
    fuzz_s106_crypto_cert_bcrypt();
    fuzz_s106_ws2_pipe_iocp();
    fuzz_s106_ole_com_xml_js();
    common_cleanup();
    fflush(stdout);
    return 0;
}
