/*
 * sweep31_oracle.c - Sweep Pack 31: Loader, TLS/FLS, SEH/VEH, Unwind &
 *                    VM / Section / Context Behavioral Contracts
 *
 * Strictly OFFLINE, headless, and CI-safe. Probes live Windows 11 10.0.26100
 * behavioral invariants across:
 *   1. Loader: LoadLibraryExW (AS_DATAFILE / AS_IMAGE_RESOURCE low-bit tag,
 *      GetModuleFileNameW, GetProcAddress), GetModuleHandleExW (FROM_ADDRESS,
 *      UNCHANGED_REFCOUNT, PIN), forwarded exports & GetProcAddress error codes.
 *   2. TLS & FLS: TlsAlloc/TlsGetValue GLE clearing & invalid-index GLE,
 *      per-thread isolation, FlsAlloc destructor firing on thread exit & FlsFree.
 *   3. VEH, VCH & Hardware Exceptions: AddVectoredExceptionHandler first/last
 *      ordering, AddVectoredContinueHandler firing on CONTINUE_EXECUTION,
 *      PAGE_NOACCESS read/write ExceptionInformation[0..1], PAGE_GUARD one-shot
 *      STATUS_GUARD_PAGE_VIOLATION clearing PAGE_GUARD.
 *   4. Unwind & Backtrace: RtlCaptureStackBackTrace frame-in-module check,
 *      x64 RtlLookupFunctionEntry & image-base match.
 *   5. VM, Section Views & Thread Context: shared vs FILE_MAP_COPY (COW)
 *      coherence, MEM_RESERVE + middle MEM_COMMIT region splitting,
 *      MEM_RESET protection preservation, GetThreadContext on suspended thread.
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC
 * (cl /nologo /O2 /std:c11) and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define GLE_SENTINEL 0x55AA1234u

static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
}

static void emit(const char *k, const char *r, const char *g, const char *ex)
{
    printf("%s\t%s\t%s\t%s\n", k, r, g, (ex && ex[0]) ? ex : "-");
}

static void emit_int(const char *k, long long v, DWORD gle, const char *ex)
{
    char rb[32], gb[24];
    snprintf(rb, sizeof(rb), "%lld", v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(k, rb, gb, ex);
}

/* ============================================================================
 * 1. Loader Contracts
 * ============================================================================ */
static void probe_loader(void)
{
    /* 1a. LoadLibraryExW(LOAD_LIBRARY_AS_DATAFILE) low-bit tag & API behavior */
    {
        HMODULE df = LoadLibraryExW(L"version.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
        uintptr_t tag = (uintptr_t)df & 3u;
        WCHAR fn[MAX_PATH];
        SetLastError(GLE_SENTINEL);
        DWORD fn_r = GetModuleFileNameW(df, fn, MAX_PATH);
        DWORD fn_g = GetLastError();
        SetLastError(GLE_SENTINEL);
        FARPROC fp = GetProcAddress(df, "GetFileVersionInfoW");
        DWORD fp_g = GetLastError();
        BOOL fr = df ? FreeLibrary(df) : FALSE;
        char ex[128];
        snprintf(ex, sizeof(ex), "nz=%d,tag=%u,gmf=%lu:0x%lx,gpa=%d:0x%lx,free=%d",
                 df != NULL, (unsigned)tag, (unsigned long)fn_r, (unsigned long)fn_g,
                 fp != NULL, (unsigned long)fp_g, (int)fr);
        emit("ldr.load_as_datafile", "OK", "-", ex);
    }

    /* 1b. LoadLibraryExW(LOAD_LIBRARY_AS_IMAGE_RESOURCE) low-bit tag */
    {
        HMODULE ir = LoadLibraryExW(L"version.dll", NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        uintptr_t tag = (uintptr_t)ir & 3u;
        BOOL fr = ir ? FreeLibrary(ir) : FALSE;
        char ex[64];
        snprintf(ex, sizeof(ex), "nz=%d,tag=%u,free=%d", ir != NULL, (unsigned)tag, (int)fr);
        emit("ldr.load_as_image_res", "OK", "-", ex);
    }

    /* 1c. GetModuleHandleExW(FROM_ADDRESS | UNCHANGED_REFCOUNT) & PIN */
    {
        HMODULE hm = NULL;
        BOOL ok1 = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                      GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                      (LPCWSTR)(uintptr_t)&probe_loader, &hm);
        int eq_self = (hm == GetModuleHandleW(NULL));

        HMODULE hpin = NULL;
        LoadLibraryW(L"version.dll");
        BOOL ok2 = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN, L"version.dll", &hpin);
        FreeLibrary(hpin);
        FreeLibrary(hpin);
        HMODULE still = GetModuleHandleW(L"version.dll");
        char ex[96];
        snprintf(ex, sizeof(ex), "from_addr=%d:%d,pin=%d,still=%d",
                 (int)ok1, eq_self, (int)ok2, still == hpin && still != NULL);
        emit("ldr.get_module_handle_ex", "OK", "-", ex);
    }

    /* 1d. Forwarded export resolution & GetProcAddress error codes */
    {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        FARPROC f1 = GetProcAddress(k32, "DecodePointer");
        FARPROC f2 = GetProcAddress(nt, "RtlDecodePointer");
        SetLastError(GLE_SENTINEL);
        FARPROC bad = GetProcAddress(k32, "TitaniaNoSuchExport31");
        DWORD bad_g = GetLastError();
        SetLastError(GLE_SENTINEL);
        FARPROC nullm = GetProcAddress(NULL, "CreateFileW");
        DWORD nullm_g = GetLastError();
        char ex[128];
        snprintf(ex, sizeof(ex), "fwd_eq=%d,bad=%d:0x%lx,nullm=%d:0x%lx",
                 (f1 != NULL && f1 == f2), bad != NULL, (unsigned long)bad_g,
                 nullm != NULL, (unsigned long)nullm_g);
        emit("ldr.getprocaddr_fwd_err", "OK", "-", ex);
    }
}

/* ============================================================================
 * 2. TLS & FLS Contracts
 * ============================================================================ */
static DWORD g_tls_idx = TLS_OUT_OF_INDEXES;
static DWORD g_fls_idx = FLS_OUT_OF_INDEXES;
static LONG  g_fls_cb_count = 0;
static uintptr_t g_fls_cb_last = 0;

static void WINAPI fls_dtor(PVOID data)
{
    InterlockedIncrement(&g_fls_cb_count);
    g_fls_cb_last = (uintptr_t)data;
}

static DWORD WINAPI tls_fls_worker(LPVOID arg)
{
    (void)arg;
    LPVOID v0 = TlsGetValue(g_tls_idx);
    TlsSetValue(g_tls_idx, (LPVOID)(uintptr_t)0xBEEF);
    LPVOID v1 = TlsGetValue(g_tls_idx);
    FlsSetValue(g_fls_idx, (PVOID)(uintptr_t)0xCAFE);
    return (v0 == NULL && v1 == (LPVOID)(uintptr_t)0xBEEF) ? 1u : 0u;
}

static void probe_tls_fls(void)
{
    /* 2a. TlsAlloc / TlsGetValue GLE clearing / invalid index / thread isolation */
    {
        g_tls_idx = TlsAlloc();
        SetLastError(GLE_SENTINEL);
        LPVOID initv = TlsGetValue(g_tls_idx);
        DWORD g_init = GetLastError();
        TlsSetValue(g_tls_idx, (LPVOID)(uintptr_t)0x1234);
        SetLastError(GLE_SENTINEL);
        LPVOID v_main = TlsGetValue(g_tls_idx);
        DWORD g_main = GetLastError();
        SetLastError(GLE_SENTINEL);
        LPVOID v_bad = TlsGetValue(999999u);
        DWORD g_bad = GetLastError();

        /* Worker thread sees NULL initially and does not clobber main thread's slot */
        g_fls_idx = FlsAlloc(fls_dtor);
        g_fls_cb_count = 0; g_fls_cb_last = 0;
        HANDLE th = CreateThread(NULL, 0, tls_fls_worker, NULL, 0, NULL);
        WaitForSingleObject(th, 5000);
        DWORD wrc = 0; GetExitCodeThread(th, &wrc);
        CloseHandle(th);
        LPVOID v_after = TlsGetValue(g_tls_idx);
        TlsFree(g_tls_idx);

        char ex[160];
        snprintf(ex, sizeof(ex), "init=%d:0x%lx,main=%d:0x%lx,bad=%d:0x%lx,wrc=%lu,iso=%d",
                 initv == NULL, (unsigned long)g_init,
                 v_main == (LPVOID)(uintptr_t)0x1234, (unsigned long)g_main,
                 v_bad == NULL, (unsigned long)g_bad,
                 (unsigned long)wrc, v_after == (LPVOID)(uintptr_t)0x1234);
        emit("tls.gle_and_isolation", "OK", "-", ex);

        /* 2b. FLS destructor fired on worker thread exit AND on FlsFree for main thread */
        LONG c_exit = g_fls_cb_count;
        uintptr_t l_exit = g_fls_cb_last;
        FlsSetValue(g_fls_idx, (PVOID)(uintptr_t)0xF00D);
        BOOL ff = FlsFree(g_fls_idx);
        snprintf(ex, sizeof(ex), "exit=%ld:0x%lx,free=%d:%ld:0x%lx",
                 (long)c_exit, (unsigned long)l_exit, (int)ff,
                 (long)g_fls_cb_count, (unsigned long)g_fls_cb_last);
        emit("fls.dtor_exit_and_free", "OK", "-", ex);
    }
}

/* ============================================================================
 * 3. VEH, VCH & Hardware Exception Contracts (NOACCESS + PAGE_GUARD)
 * ============================================================================ */
static char g_eh_seq[128];
static void *g_fault_addr = NULL;
static ULONG_PTR g_av_rw = 99;
static int g_av_addr_eq = 0;
static DWORD g_guard_code = 0;

static void eh_add(const char *s)
{
    size_t c = strlen(g_eh_seq), n = strlen(s);
    if (c + n + 2 < sizeof(g_eh_seq)) {
        if (c) g_eh_seq[c++] = ',';
        memcpy(g_eh_seq + c, s, n + 1);
    }
}

static LONG CALLBACK veh_first(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0003101u) {
        eh_add("VEH1");
        return EXCEPTION_CONTINUE_SEARCH;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG CALLBACK veh_last(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0003101u) {
        eh_add("VEH2");
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG CALLBACK vch_handler(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0003101u) {
        eh_add("VCH");
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG CALLBACK veh_mem(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == EXCEPTION_ACCESS_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2 &&
        (void *)ep->ExceptionRecord->ExceptionInformation[1] == g_fault_addr) {
        g_av_rw = ep->ExceptionRecord->ExceptionInformation[0];
        g_av_addr_eq = 1;
        DWORD oldp = 0;
        VirtualProtect(g_fault_addr, 4096, PAGE_READWRITE, &oldp);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == STATUS_GUARD_PAGE_VIOLATION) {
        g_guard_code = code;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void probe_exceptions_and_unwind(void)
{
    /* 3a. VEH first/last ordering + VCH on EXCEPTION_CONTINUE_EXECUTION */
    {
        g_eh_seq[0] = 0;
        PVOID h2 = AddVectoredExceptionHandler(0, veh_last);
        PVOID h1 = AddVectoredExceptionHandler(1, veh_first);
        PVOID hc = AddVectoredContinueHandler(1, vch_handler);
        RaiseException(0xE0003101u, 0, 0, NULL);
        RemoveVectoredContinueHandler(hc);
        RemoveVectoredExceptionHandler(h1);
        RemoveVectoredExceptionHandler(h2);
        emit("eh.veh_order_and_vch", "OK", "-", g_eh_seq);
    }

    /* 3b. Hardware PAGE_NOACCESS read (info[0]=0) & write (info[0]=1) + PAGE_GUARD one-shot */
    {
        volatile uint32_t *pg = (volatile uint32_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        g_fault_addr = (void *)pg;
        PVOID hm = AddVectoredExceptionHandler(1, veh_mem);

        g_av_rw = 99; g_av_addr_eq = 0;
        uint32_t tmp = *pg; (void)tmp;
        ULONG_PTR r_rw = g_av_rw; int r_eq = g_av_addr_eq;

        DWORD oldp = 0;
        VirtualProtect((void *)pg, 4096, PAGE_READONLY, &oldp);
        g_av_rw = 99; g_av_addr_eq = 0;
        *pg = 0x12345678u;
        ULONG_PTR w_rw = g_av_rw; int w_eq = g_av_addr_eq;

        /* PAGE_GUARD fires STATUS_GUARD_PAGE_VIOLATION once and auto-clears PAGE_GUARD */
        VirtualProtect((void *)pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
        g_guard_code = 0;
        uint32_t g1 = *pg; (void)g1;
        DWORD gc1 = g_guard_code;
        MEMORY_BASIC_INFORMATION mbi;
        VirtualQuery((void *)pg, &mbi, sizeof(mbi));
        g_guard_code = 0;
        uint32_t g2 = *pg; (void)g2;
        DWORD gc2 = g_guard_code;

        RemoveVectoredExceptionHandler(hm);
        VirtualFree((void *)pg, 0, MEM_RELEASE);

        char ex[160];
        snprintf(ex, sizeof(ex), "rd=%llu:%d,wr=%llu:%d,grd1=0x%lx,prot=0x%lx,grd2=0x%lx",
                 (unsigned long long)r_rw, r_eq, (unsigned long long)w_rw, w_eq,
                 (unsigned long)gc1, (unsigned long)mbi.Protect, (unsigned long)gc2);
        emit("eh.av_rw_and_page_guard", "OK", "-", ex);
    }

    /* 3c. RtlCaptureStackBackTrace & x64 RtlLookupFunctionEntry */
    {
        typedef USHORT (WINAPI *pCapture)(ULONG, ULONG, PVOID *, PULONG);
        pCapture cap = (pCapture)gpa(L"ntdll.dll", "RtlCaptureStackBackTrace");
        void *frames[8] = { 0 };
        ULONG hash = 0;
        USHORT nf = cap ? cap(0, 8, frames, &hash) : 0;
        HMODULE m0 = NULL;
        BOOL f0_ok = nf > 0 ? GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                                 GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                                 (LPCWSTR)frames[0], &m0) : FALSE;
        int f0_self = (f0_ok && m0 == GetModuleHandleW(NULL));
#ifdef _WIN64
        DWORD64 base = 0;
        PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry((DWORD64)(uintptr_t)&probe_exceptions_and_unwind, &base, NULL);
        int lfe_ok = (rf != NULL && base == (DWORD64)(uintptr_t)GetModuleHandleW(NULL));
#else
        int lfe_ok = 1; /* x86 uses FS:[0] SEH, not x64 PDATA */
#endif
        char ex[96];
        snprintf(ex, sizeof(ex), "nf_ge2=%d,f0_self=%d,lfe=%d", nf >= 2, f0_self, lfe_ok);
        emit("eh.backtrace_and_unwind", "OK", "-", ex);
    }
}

/* ============================================================================
 * 4. VM, Section Views (Shared vs COW) & Suspended Thread Context
 * ============================================================================ */
static DWORD WINAPI idle_worker(LPVOID arg)
{
    WaitForSingleObject((HANDLE)arg, 10000);
    return 0;
}

static void probe_vm_and_context(void)
{
    /* 4a. File mapping: shared views coherent, FILE_MAP_COPY isolated */
    {
        HANDLE fm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, NULL);
        uint32_t *v1 = (uint32_t *)MapViewOfFile(fm, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
        uint32_t *v2 = (uint32_t *)MapViewOfFile(fm, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
        uint32_t *vc = (uint32_t *)MapViewOfFile(fm, FILE_MAP_COPY, 0, 0, 4096);
        *v1 = 0x11223344u;
        uint32_t seen_shared = *v2;
        uint32_t seen_cow_pre = *vc;
        *vc = 0xAABBCCDDu;
        uint32_t after_v1 = *v1;
        uint32_t after_vc = *vc;
        MEMORY_BASIC_INFORMATION mbi;
        VirtualQuery(vc, &mbi, sizeof(mbi));
        UnmapViewOfFile(vc); UnmapViewOfFile(v2); UnmapViewOfFile(v1); CloseHandle(fm);
        char ex[128];
        snprintf(ex, sizeof(ex), "sh=%d,cow_pre=%d,v1_same=%d,vc_mod=%d,cow_prot=0x%lx",
                 seen_shared == 0x11223344u, seen_cow_pre == 0x11223344u,
                 after_v1 == 0x11223344u, after_vc == 0xAABBCCDDu,
                 (unsigned long)mbi.Protect);
        emit("vm.section_shared_and_cow", "OK", "-", ex);
    }

    /* 4b. MEM_RESERVE + middle MEM_COMMIT splits into 3 VirtualQuery regions + MEM_RESET */
    {
        BYTE *base = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_RESERVE, PAGE_READWRITE);
        VirtualAlloc(base + 4096, 4096, MEM_COMMIT, PAGE_READONLY);
        MEMORY_BASIC_INFORMATION m0, m1, m2;
        VirtualQuery(base, &m0, sizeof(m0));
        VirtualQuery(base + 4096, &m1, sizeof(m1));
        VirtualQuery(base + 8192, &m2, sizeof(m2));
        /* MEM_RESET on committed RW page keeps State==MEM_COMMIT and Protect==PAGE_READWRITE */
        DWORD op = 0;
        VirtualProtect(base + 4096, 4096, PAGE_READWRITE, &op);
        void *mr = VirtualAlloc(base + 4096, 4096, MEM_RESET, PAGE_READWRITE);
        MEMORY_BASIC_INFORMATION m3;
        VirtualQuery(base + 4096, &m3, sizeof(m3));
        VirtualFree(base, 0, MEM_RELEASE);
        char ex[160];
        snprintf(ex, sizeof(ex), "r0=0x%lx:%lu:0x%lx,r1=0x%lx:%lu:0x%lx,r2=0x%lx:%lu,ab_eq=%d,rst=%d:0x%lx:0x%lx",
                 (unsigned long)m0.State, (unsigned long)m0.RegionSize, (unsigned long)m0.Protect,
                 (unsigned long)m1.State, (unsigned long)m1.RegionSize, (unsigned long)m1.Protect,
                 (unsigned long)m2.State, (unsigned long)m2.RegionSize,
                 (m0.AllocationBase == base && m1.AllocationBase == base && m2.AllocationBase == base),
                 mr == (void *)(base + 4096), (unsigned long)m3.State, (unsigned long)m3.Protect);
        emit("vm.reserve_split_and_reset", "OK", "-", ex);
    }

    /* 4c. GetThreadContext on suspended worker thread */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, idle_worker, ev, CREATE_SUSPENDED, NULL);
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        SetLastError(GLE_SENTINEL);
        BOOL gok = GetThreadContext(th, &ctx);
        DWORD ggle = GetLastError();
#ifdef _WIN64
        int ip_nz = (ctx.Rip != 0), sp_nz = (ctx.Rsp != 0);
#else
        int ip_nz = (ctx.Eip != 0), sp_nz = (ctx.Esp != 0);
#endif
        DWORD rc = ResumeThread(th);
        SetEvent(ev);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CloseHandle(ev);
        char ex[96];
        snprintf(ex, sizeof(ex), "ip_nz=%d,sp_nz=%d,res_cnt=%lu", ip_nz, sp_nz, (unsigned long)rc);
        emit_int("ctx.suspended_worker", (long long)gok, ggle, ex);
    }
}

int main(void)
{
    printf("key\tret\tgle\textra\n");
    probe_loader();
    probe_tls_fls();
    probe_exceptions_and_unwind();
    probe_vm_and_context();
    return 0;
}
