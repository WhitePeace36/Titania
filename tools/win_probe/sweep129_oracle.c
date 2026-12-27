/*
 * sweep129_oracle.c - Sweep 129 Windows 11 26100 Deep Weird / Lenient Real-OSS Oracle (82 probes)
 *
 *   S129-WO-01..82: 82 brand-new weird/lenient & real-OSS Win11 26100 probes across 7 groups,
 *                   zero duplicates of Sweeps 120-128:
 *     Grp 1 (WO-01..12): Loader / TLS / FLS / SEH / VEH / Debugger / System Info
 *     Grp 2 (WO-13..24): NT Syscalls / Kernel Objects / Sync / Pipes / File Mapping
 *     Grp 3 (WO-25..36): Process / Job / Environment / Console / Pipe / StdHandles
 *     Grp 4 (WO-37..48): GDI Paths / Clipping / Transforms / Palettes / Bitmaps / Regions
 *     Grp 5 (WO-49..60): User32 / Input / Caret / Cursor / Icon / Accelerators / Monitors / Placement
 *     Grp 6 (WO-61..71): COM / OLE / Variant / SafeArray / TypeLib / Moniker / PropSys / Shell
 *     Grp 7 (WO-72..82): Crypto / ASN.1 / Cert / Wintrust / WinSock2 / DNS / WinHTTP / RTL / Fibers
 *
 * Strict C11 compatibility for BOTH MSVC VS 2022/2026 (cl /O2 /std:c11) and MinGW-w64
 * (-O2 -std=c11 -Wall -Wextra -Werror -Wpointer-arith -Wvla).
 */
#include "q1440.h"
#include <ws2tcpip.h>
#include <limits.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <wincrypt.h>

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "uuid.lib")
#endif

#define S129_SENT 0x13572468u

static const char *fe(DWORD e, char b[16])
{
    if (e == S129_SENT || e == SEED) { strcpy(b, "kept"); return b; }
    snprintf(b, 16, "%lu", (unsigned long)e);
    return b;
}

static void **vtbl_of(void *obj) { return *(void ***)obj; }

static ULONG com_rel(void *obj)
{
    typedef ULONG (STDMETHODCALLTYPE *fn_t)(void *);
    return obj ? ((fn_t)vtbl_of(obj)[2])(obj) : 0;
}

static void w2a(const WCHAR *ws, char *dst, int cap)
{
    int i = 0;
    if (!ws) { dst[0] = 0; return; }
    while (ws[i] && i < cap - 1) {
        WCHAR c = ws[i];
        dst[i] = (c >= 0x20 && c < 0x7F && c != '\t' && c != '\r' && c != '\n') ? (char)c : '?';
        i++;
    }
    dst[i] = 0;
}

static int write_file_bytes(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD nw = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = len ? WriteFile(h, data, len, &nw, NULL) : TRUE;
    CloseHandle(h);
    return ok && nw == len;
}

static void make_temp_dir(WCHAR out[MAX_PATH], const WCHAR *tag)
{
    WCHAR base[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, base);
    if (!n || n >= MAX_PATH - 40) wcscpy(base, L"C:\\");
    swprintf(out, MAX_PATH, L"%ls%ls_%lu", base, tag, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(out, NULL);
}

/* ============================================================================
 * GROUP 1: Loader / TLS / FLS / SEH / VEH / Debugger / System Info (WO-01..12)
 * ============================================================================ */

static char g_veh_log[16];
static volatile LONG g_veh_pos;

static void veh_push(char c)
{
    LONG p = InterlockedIncrement(&g_veh_pos) - 1;
    if (p >= 0 && p < 15) { g_veh_log[p] = c; g_veh_log[p + 1] = 0; }
}

static LONG CALLBACK veh_A(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0x20001234u) veh_push('A');
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK veh_B(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0x20001234u) veh_push('B');
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK veh_C(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0x20001234u) veh_push('C');
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK veh_D(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0x20001234u) veh_push('D');
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK veh_T(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0x20001234u) {
        veh_push('T');
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static volatile LONG g_fls_cb_count;
static volatile ULONG_PTR g_fls_cb_last;
static volatile DWORD g_fls_cb_tid;

static VOID WINAPI fls_cb(PVOID lpFlsData)
{
    InterlockedIncrement(&g_fls_cb_count);
    g_fls_cb_last = (ULONG_PTR)lpFlsData;
    g_fls_cb_tid = GetCurrentThreadId();
}

typedef struct {
    DWORD idx_free;
    DWORD idx_exit;
    HANDLE ev_ready;
    HANDLE ev_go;
    DWORD tid;
} FlsWorkerCtx;

static DWORD WINAPI fls_worker(LPVOID arg)
{
    FlsWorkerCtx *c = (FlsWorkerCtx *)arg;
    c->tid = GetCurrentThreadId();
    FlsSetValue(c->idx_free, (PVOID)(ULONG_PTR)0x2222u);
    FlsSetValue(c->idx_exit, (PVOID)(ULONG_PTR)0x3333u);
    SetEvent(c->ev_ready);
    WaitForSingleObject(c->ev_go, 5000);
    return 0;
}

typedef struct { DWORD mode; } ErrModeCtx;
static DWORD WINAPI errmode_worker(LPVOID arg)
{
    ErrModeCtx *c = (ErrModeCtx *)arg;
    c->mode = GetThreadErrorMode();
    return 0;
}

static void grp_wo_loader(int arg)
{
    (void)arg;

    /* S129-WO-01: VEH First=1 LIFO vs First=0 FIFO + Remove(NULL) / double-remove / Add(NULL) */
    if (CASE("S129-WO-01.veh_vch_ordering_remove_null_double")) {
        PVOID hA, hB, hC, hD, hT, hNull, hVchNull;
        ULONG r_null, r_ok, r_dbl;
        DWORD e_null, e_dbl, e_addn, e_vchn;
        char b1[16], b2[16], b3[16], b4[16];

        g_veh_pos = 0; g_veh_log[0] = 0;
        hA = AddVectoredExceptionHandler(1, veh_A);
        hB = AddVectoredExceptionHandler(1, veh_B);
        hC = AddVectoredExceptionHandler(0, veh_C);
        hD = AddVectoredExceptionHandler(0, veh_D);
        hT = AddVectoredExceptionHandler(0, veh_T);
        RaiseException(0x20001234u, 0, 0, NULL);
        if (hT) RemoveVectoredExceptionHandler(hT);
        if (hD) RemoveVectoredExceptionHandler(hD);
        if (hC) RemoveVectoredExceptionHandler(hC);
        if (hB) RemoveVectoredExceptionHandler(hB);

        SetLastError(S129_SENT); r_ok  = hA ? RemoveVectoredExceptionHandler(hA) : 0;
        SetLastError(S129_SENT); r_dbl = hA ? RemoveVectoredExceptionHandler(hA) : 0; e_dbl = GetLastError();
        SetLastError(S129_SENT); r_null = RemoveVectoredExceptionHandler(NULL); e_null = GetLastError();
        SetLastError(S129_SENT); hNull = AddVectoredExceptionHandler(1, NULL); e_addn = GetLastError();
        if (hNull) RemoveVectoredExceptionHandler(hNull);
        SetLastError(S129_SENT); hVchNull = AddVectoredContinueHandler(0, NULL); e_vchn = GetLastError();
        if (hVchNull) RemoveVectoredContinueHandler(hVchNull);

        g_ret = 1; g_err = 0;
        ROW("ord=%s rok=%lu rdbl=%lu/%s rnull=%lu/%s addn=%d/%s vchn=%d/%s",
            g_veh_log, (unsigned long)r_ok, (unsigned long)r_dbl, fe(e_dbl, b1),
            (unsigned long)r_null, fe(e_null, b2), hNull != NULL, fe(e_addn, b3),
            hVchNull != NULL, fe(e_vchn, b4));
    }

    /* S129-WO-02: FLS_OUT_OF_INDEXES, unallocated index, FlsFree NULL vs live worker vs thread exit */
    if (CASE("S129-WO-02.fls_out_of_indexes_free_vs_thread_exit")) {
        DWORD e_seti, e_geti, e_freei, e_getu;
        int r_seti, r_freei;
        PVOID v_geti, v_getu;
        DWORD idx0, idx_f, idx_x, main_tid = GetCurrentThreadId();
        LONG cb_null, cb_free_n, cb_exit_n;
        int free_on_caller = 0, exit_on_worker = 0;
        FlsWorkerCtx ctx;
        HANDLE th;
        char b1[16], b2[16], b3[16], b4[16];

        SetLastError(S129_SENT); r_seti = FlsSetValue(FLS_OUT_OF_INDEXES, (PVOID)1) ? 1 : 0; e_seti = GetLastError();
        SetLastError(S129_SENT); v_geti = FlsGetValue(FLS_OUT_OF_INDEXES); e_geti = GetLastError();
        SetLastError(S129_SENT); r_freei = FlsFree(FLS_OUT_OF_INDEXES) ? 1 : 0; e_freei = GetLastError();
        SetLastError(S129_SENT); v_getu = FlsGetValue(9999); e_getu = GetLastError();

        /* Setting NULL then FlsFree should not invoke callback */
        g_fls_cb_count = 0;
        idx0 = FlsAlloc(fls_cb);
        FlsSetValue(idx0, NULL);
        FlsFree(idx0);
        cb_null = g_fls_cb_count;

        /* Live worker + FlsFree vs thread exit */
        idx_f = FlsAlloc(fls_cb);
        idx_x = FlsAlloc(fls_cb);
        ctx.idx_free = idx_f; ctx.idx_exit = idx_x; ctx.tid = 0;
        ctx.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        ctx.ev_go    = CreateEventW(NULL, TRUE, FALSE, NULL);
        FlsSetValue(idx_f, (PVOID)(ULONG_PTR)0x1111u);

        th = CreateThread(NULL, 0, fls_worker, &ctx, 0, NULL);
        WaitForSingleObject(ctx.ev_ready, 5000);

        g_fls_cb_count = 0; g_fls_cb_tid = 0;
        FlsFree(idx_f);
        cb_free_n = g_fls_cb_count;
        free_on_caller = (g_fls_cb_tid == main_tid);

        g_fls_cb_count = 0; g_fls_cb_tid = 0; g_fls_cb_last = 0;
        SetEvent(ctx.ev_go);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        cb_exit_n = g_fls_cb_count;
        exit_on_worker = (g_fls_cb_tid == ctx.tid && g_fls_cb_last == 0x3333u);

        FlsFree(idx_x);
        CloseHandle(ctx.ev_ready); CloseHandle(ctx.ev_go);

        g_ret = 1; g_err = 0;
        ROW("seti=%d/%s geti=%d/%s freei=%d/%s getu=%d/%s cbnull=%ld cbfree=%ld/%d cbexit=%ld/%d",
            r_seti, fe(e_seti, b1), v_geti != NULL, fe(e_geti, b2),
            r_freei, fe(e_freei, b3), v_getu != NULL, fe(e_getu, b4),
            (long)cb_null, (long)cb_free_n, free_on_caller, (long)cb_exit_n, exit_on_worker);
    }

    /* S129-WO-03: TlsGetValue LastError clearing on valid/unallocated/out-of-range + TlsFree unalloc */
    if (CASE("S129-WO-03.tls_get_set_lasterr_and_high_index")) {
        DWORD idx = TlsAlloc();
        PVOID v1, v2, v_bad, v_hi;
        DWORD e1, e2, e_bad, e_hi, e_shi, e_fbad;
        int r_shi, r_fbad;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16];

        SetLastError(S129_SENT); v1 = TlsGetValue(idx); e1 = GetLastError();
        TlsSetValue(idx, (PVOID)(ULONG_PTR)0x42u);
        SetLastError(S129_SENT); v2 = TlsGetValue(idx); e2 = GetLastError();
        SetLastError(S129_SENT); v_bad = TlsGetValue(TLS_OUT_OF_INDEXES); e_bad = GetLastError();
        SetLastError(S129_SENT); v_hi  = TlsGetValue(1088); e_hi = GetLastError();
        SetLastError(S129_SENT); r_shi = TlsSetValue(1088, (PVOID)1) ? 1 : 0; e_shi = GetLastError();
        SetLastError(S129_SENT); r_fbad = TlsFree(TLS_OUT_OF_INDEXES) ? 1 : 0; e_fbad = GetLastError();
        TlsFree(idx);

        g_ret = 1; g_err = 0;
        ROW("v1=%d/%s v2=%lu/%s bad=%d/%s hi=%d/%s shi=%d/%s fbad=%d/%s",
            v1 != NULL, fe(e1, b1), (unsigned long)(ULONG_PTR)v2, fe(e2, b2),
            v_bad != NULL, fe(e_bad, b3), v_hi != NULL, fe(e_hi, b4),
            r_shi, fe(e_shi, b5), r_fbad, fe(e_fbad, b6));
    }

    /* S129-WO-04: GetProcAddress empty / ord0 / ord65535 / whitespace / case / NULL / bad HMODULE */
    if (CASE("S129-WO-04.getprocaddress_empty_ord0_65536_ws")) {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        FARPROC p_emp, p_o0, p_o65, p_tws, p_lws, p_case, p_hash, p_null, p_bad;
        DWORD e_emp, e_o0, e_o65, e_tws, e_lws, e_case, e_hash, e_null, e_bad;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16], b7[16], b8[16], b9[16];

        SetLastError(S129_SENT); p_emp  = GetProcAddress(k32, ""); e_emp = GetLastError();
        SetLastError(S129_SENT); p_o0   = GetProcAddress(k32, (LPCSTR)(ULONG_PTR)0); e_o0 = GetLastError();
        SetLastError(S129_SENT); p_o65  = GetProcAddress(k32, (LPCSTR)(ULONG_PTR)65535); e_o65 = GetLastError();
        SetLastError(S129_SENT); p_tws  = GetProcAddress(k32, "GetLastError "); e_tws = GetLastError();
        SetLastError(S129_SENT); p_lws  = GetProcAddress(k32, " GetLastError"); e_lws = GetLastError();
        SetLastError(S129_SENT); p_case = GetProcAddress(k32, "getlasterror"); e_case = GetLastError();
        SetLastError(S129_SENT); p_hash = GetProcAddress(k32, "#1"); e_hash = GetLastError();
        SetLastError(S129_SENT); p_null = GetProcAddress(NULL, "GetLastError"); e_null = GetLastError();
        SetLastError(S129_SENT); p_bad  = GetProcAddress((HMODULE)(ULONG_PTR)0x1234, "GetLastError"); e_bad = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("emp=%d/%s o0=%d/%s o65=%d/%s tws=%d/%s lws=%d/%s cs=%d/%s hash=%d/%s nul=%d/%s bad=%d/%s",
            p_emp != NULL, fe(e_emp, b1), p_o0 != NULL, fe(e_o0, b2),
            p_o65 != NULL, fe(e_o65, b3), p_tws != NULL, fe(e_tws, b4),
            p_lws != NULL, fe(e_lws, b5), p_case != NULL, fe(e_case, b6),
            p_hash != NULL, fe(e_hash, b7), p_null != NULL, fe(e_null, b8),
            p_bad != NULL, fe(e_bad, b9));
    }

    /* S129-WO-05: DisableThreadLibraryCalls on EXE, NULL, invalid HMODULE, datafile */
    if (CASE("S129-WO-05.disable_thread_lib_calls_and_mod_edges")) {
        HMODULE exe = GetModuleHandleW(NULL);
        HMODULE df = LoadLibraryExW(L"kernel32.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
        int r_exe, r_null, r_bad, r_df;
        DWORD e_exe, e_null, e_bad, e_df;
        char b1[16], b2[16], b3[16], b4[16];

        SetLastError(S129_SENT); r_exe  = DisableThreadLibraryCalls(exe) ? 1 : 0; e_exe = GetLastError();
        SetLastError(S129_SENT); r_null = DisableThreadLibraryCalls(NULL) ? 1 : 0; e_null = GetLastError();
        SetLastError(S129_SENT); r_bad  = DisableThreadLibraryCalls((HMODULE)(ULONG_PTR)0x1234) ? 1 : 0; e_bad = GetLastError();
        SetLastError(S129_SENT); r_df   = df ? (DisableThreadLibraryCalls(df) ? 1 : 0) : -1; e_df = GetLastError();
        if (df) FreeLibrary(df);

        g_ret = 1; g_err = 0;
        ROW("exe=%d/%s nul=%d/%s bad=%d/%s df=%d/%s",
            r_exe, fe(e_exe, b1), r_null, fe(e_null, b2),
            r_bad, fe(e_bad, b3), r_df, fe(e_df, b4));
    }

    /* S129-WO-06: SetErrorMode / GetErrorMode / GetThreadErrorMode / SetThreadErrorMode inheritance */
    if (CASE("S129-WO-06.error_mode_proc_vs_thread_inherit")) {
        UINT orig_p = SetErrorMode(0);
        UINT p1, p2;
        DWORD tm0, tm1, oldm = 0x9999u, e_bad, e_null;
        int r_set, r_bad, r_null;
        ErrModeCtx ctx;
        HANDLE th;
        char b1[16], b2[16];

        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
        p1 = GetErrorMode();
        tm0 = GetThreadErrorMode();
        r_set = SetThreadErrorMode(SEM_NOGPFAULTERRORBOX, &oldm) ? 1 : 0;
        tm1 = GetThreadErrorMode();

        ctx.mode = 0xFFFFu;
        th = CreateThread(NULL, 0, errmode_worker, &ctx, 0, NULL);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);

        SetLastError(S129_SENT); r_bad  = SetThreadErrorMode(0xFFFFFFFFu, &oldm) ? 1 : 0; e_bad = GetLastError();
        SetLastError(S129_SENT); r_null = SetThreadErrorMode(0, NULL) ? 1 : 0; e_null = GetLastError();
        p2 = SetErrorMode(orig_p);

        g_ret = 1; g_err = 0;
        ROW("p1=%X p2=%X tm0=%lX rset=%d old=%lX tm1=%lX inh=%lX bad=%d/%s nul=%d/%s",
            p1, p2, (unsigned long)tm0, r_set, (unsigned long)oldm, (unsigned long)tm1,
            (unsigned long)ctx.mode, r_bad, fe(e_bad, b1), r_null, fe(e_null, b2));
    }

    /* S129-WO-07: IsDebuggerPresent / CheckRemoteDebuggerPresent / NtQIP DebugPort/Flags/Obj */
    if (CASE("S129-WO-07.debugger_present_and_peb_beingdebugged")) {
        typedef NTS (NTAPI *fn_ntqip)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        fn_ntqip pQip = (fn_ntqip)GET(g_nt, "NtQueryInformationProcess");
        BOOL dbg = 99, dbg2 = 99;
        int idp, r_cur, r_nul, r_nout, r_bad;
        DWORD e_nul, e_nout, e_bad;
        ULONG_PTR dport = 0x55;
        ULONG dflags = 0x55, rlen = 0;
        HANDLE dobj = (HANDLE)(ULONG_PTR)0x55;
        NTS st_port = -1, st_flags = -1, st_obj = -1;
        char b1[16], b2[16], b3[16];

        idp = (int)IsDebuggerPresent();
        r_cur = CheckRemoteDebuggerPresent(GetCurrentProcess(), &dbg) ? 1 : 0;
        SetLastError(S129_SENT); r_nul  = CheckRemoteDebuggerPresent(NULL, &dbg2) ? 1 : 0; e_nul = GetLastError();
        SetLastError(S129_SENT); r_nout = CheckRemoteDebuggerPresent(GetCurrentProcess(), NULL) ? 1 : 0; e_nout = GetLastError();
        SetLastError(S129_SENT); r_bad  = CheckRemoteDebuggerPresent((HANDLE)(ULONG_PTR)0x1234, &dbg2) ? 1 : 0; e_bad = GetLastError();
        if (pQip) {
            st_port  = pQip(GetCurrentProcess(), 7,  &dport,  (ULONG)sizeof dport,  &rlen);
            st_flags = pQip(GetCurrentProcess(), 31, &dflags, (ULONG)sizeof dflags, &rlen);
            st_obj   = pQip(GetCurrentProcess(), 30, &dobj,   (ULONG)sizeof dobj,   &rlen);
        }

        g_ret = 1; g_err = 0;
        ROW("idp=%d cur=%d:%d nul=%d/%s nout=%d/%s bad=%d/%s dp=%08lX:%lu df=%08lX:%lu do=%08lX",
            idp, r_cur, (int)dbg, r_nul, fe(e_nul, b1), r_nout, fe(e_nout, b2),
            r_bad, fe(e_bad, b3), (unsigned long)st_port, (unsigned long)dport,
            (unsigned long)st_flags, (unsigned long)dflags, (unsigned long)st_obj);
    }

    /* S129-WO-08: GetSystemInfo / GetNativeSystemInfo / IsWow64Process / IsWow64Process2 */
    if (CASE("S129-WO-08.sysinfo_native_and_wow64_process2")) {
        typedef BOOL (WINAPI *fn_iw2)(HANDLE, USHORT *, USHORT *);
        fn_iw2 pIw2 = (fn_iw2)GET(g_k32, "IsWow64Process2");
        SYSTEM_INFO si, nsi;
        BOOL w = 99;
        USHORT pm = 0xFFFF, nm = 0xFFFF, pm2 = 0xFFFF;
        int r_w, r_wn, r_wo = -1, r_w2 = -1, r_w2n = -1, r_w2b = -1;
        DWORD e_wn, e_wo = 0, e_w2b = 0, exc_wo = 0;
        char b1[16], b2[16], b3[16];

        memset(&si, 0, sizeof si); memset(&nsi, 0, sizeof nsi);
        GetSystemInfo(&si);
        GetNativeSystemInfo(&nsi);
        r_w = IsWow64Process(GetCurrentProcess(), &w) ? 1 : 0;
        SetLastError(S129_SENT); r_wn = IsWow64Process(NULL, &w) ? 1 : 0; e_wn = GetLastError();
        g_exc = 0;
        TRY {
            SetLastError(S129_SENT);
            r_wo = IsWow64Process(GetCurrentProcess(), NULL) ? 1 : 0;
            e_wo = GetLastError();
        } CATCH
        exc_wo = g_exc; g_exc = 0;
        if (pIw2) {
            r_w2  = pIw2(GetCurrentProcess(), &pm, &nm) ? 1 : 0;
            r_w2n = pIw2(GetCurrentProcess(), &pm2, NULL) ? 1 : 0;
            SetLastError(S129_SENT); r_w2b = pIw2(NULL, &pm2, &nm) ? 1 : 0; e_w2b = GetLastError();
        }

        g_ret = 1; g_err = 0;
        ROW("si=%u:%lu:%lu nsi=%u:%lu w=%d:%d wn=%d/%s wo=%d/%s/%08lX w2=%d:%04X/%04X w2n=%d:%04X w2b=%d/%s",
            (unsigned)si.wProcessorArchitecture, (unsigned long)si.dwPageSize,
            (unsigned long)si.dwAllocationGranularity,
            (unsigned)nsi.wProcessorArchitecture, (unsigned long)nsi.dwPageSize,
            r_w, (int)w, r_wn, fe(e_wn, b1), r_wo, fe(e_wo, b2), (unsigned long)exc_wo,
            r_w2, (unsigned)pm, (unsigned)nm, r_w2n, (unsigned)pm2, r_w2b, fe(e_w2b, b3));
    }

    /* S129-WO-09: GetModuleHandleExW FROM_ADDRESS (code vs stack), PIN|UNCHANGED conflict, NULL out, bad flag */
    if (CASE("S129-WO-09.getmodulehandleex_addr_stack_conflicts")) {
        HMODULE hm1 = NULL, hm2 = (HMODULE)1, hm3 = (HMODULE)1, hm4 = (HMODULE)1;
        int stack_var = 0;
        int r1, r2, r3, r4, r5;
        DWORD e2, e3, e4, e5;
        char b2[16], b3[16], b4[16], b5[16];

        r1 = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                (LPCWSTR)(ULONG_PTR)&grp_wo_loader, &hm1) ? 1 : 0;
        SetLastError(S129_SENT);
        r2 = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                (LPCWSTR)&stack_var, &hm2) ? 1 : 0;
        e2 = GetLastError();
        SetLastError(S129_SENT);
        r3 = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                L"kernel32.dll", &hm3) ? 1 : 0;
        e3 = GetLastError();
        SetLastError(S129_SENT);
        r4 = GetModuleHandleExW(0, NULL, NULL) ? 1 : 0;
        e4 = GetLastError();
        SetLastError(S129_SENT);
        r5 = GetModuleHandleExW(0x8000u, L"kernel32.dll", &hm4) ? 1 : 0;
        e5 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("code=%d:%d stk=%d/%s:%d pin=%d/%s nul=%d/%s flg=%d/%s",
            r1, hm1 == GetModuleHandleW(NULL), r2, fe(e2, b2), hm2 == NULL,
            r3, fe(e3, b3), r4, fe(e4, b4), r5, fe(e5, b5));
    }

    /* S129-WO-10: RaiseException param clamping (20 -> 15), NULL args w/ count, GetCurrentThreadStackLimits */
    if (CASE("S129-WO-10.raise_exception_clamp_and_stack_limits")) {
        typedef VOID (WINAPI *fn_sl)(PULONG_PTR, PULONG_PTR);
        fn_sl pSl = (fn_sl)GET(g_k32, "GetCurrentThreadStackLimits");
        ULONG_PTR args[20];
        ULONG_PTR lo = 0, hi = 0, sp = (ULONG_PTR)&lo;
        DWORD n20 = 0, n_nul = 0, exc1 = 0, exc2 = 0;
        int sl_ok = 0;
        int i;

        for (i = 0; i < 20; i++) args[i] = (ULONG_PTR)(0x100 + i);
        g_exc = 0; g_xn = 99;
        TRY { RaiseException(0xE0001111u, 0, 20, args); } CATCH
        exc1 = g_exc; n20 = g_xn;

        g_exc = 0; g_xn = 99;
        TRY { RaiseException(0xE0002222u, 0, 3, NULL); } CATCH
        exc2 = g_exc; n_nul = g_xn;
        g_exc = 0;

        if (pSl) {
            pSl(&lo, &hi);
            sl_ok = (lo != 0 && lo < sp && sp < hi && (lo & 0xFFFu) == 0 && (hi & 0xFFFu) == 0);
        }

        g_ret = 1; g_err = 0;
        ROW("e1=%08lX:%lu e2=%08lX:%lu sl=%d",
            (unsigned long)exc1, (unsigned long)n20,
            (unsigned long)exc2, (unsigned long)n_nul, sl_ok);
    }

    /* S129-WO-11: EncodePointer / EncodeSystemPointer / RtlGet/Set/RestoreLastWin32Error sync */
    if (CASE("S129-WO-11.encode_sys_pointer_and_rtl_lasterr")) {
        typedef PVOID (WINAPI *fn_ep)(PVOID);
        typedef DWORD (NTAPI *fn_rget)(void);
        typedef void  (NTAPI *fn_rset)(DWORD);
        fn_ep pEsp = (fn_ep)GET(g_k32, "EncodeSystemPointer");
        fn_ep pDsp = (fn_ep)GET(g_k32, "DecodeSystemPointer");
        fn_rget pRget = (fn_rget)GET(g_nt, "RtlGetLastWin32Error");
        fn_rset pRset = (fn_rset)GET(g_nt, "RtlSetLastWin32Error");
        fn_rset pRres = (fn_rset)GET(g_nt, "RtlRestoreLastWin32Error");
        PVOID p = (PVOID)(ULONG_PTR)0x123456u;
        PVOID ep = EncodePointer(p), en = EncodePointer(NULL);
        PVOID esp = pEsp ? pEsp(p) : NULL;
        int rt_p = (DecodePointer(ep) == p && ep != p);
        int rt_n = (DecodePointer(en) == NULL);
        int rt_s = (pEsp && pDsp && pDsp(esp) == p && esp != p);
        int diff_cookie = (esp != ep);
        DWORD g1 = 0, g2 = 0, g3 = 0;

        if (pRset && pRget && pRres) {
            pRset(777u); g1 = GetLastError();
            SetLastError(888u); g2 = pRget();
            pRres(999u); g3 = GetLastError();
        }

        g_ret = 1; g_err = 0;
        ROW("rtp=%d rtn=%d rts=%d diff=%d rtl=%lu/%lu/%lu",
            rt_p, rt_n, rt_s, diff_cookie,
            (unsigned long)g1, (unsigned long)g2, (unsigned long)g3);
    }

    /* S129-WO-12: DEP policy, EnumSystemFirmwareTables unknown provider, IsProcessorFeaturePresent(255) */
    if (CASE("S129-WO-12.dep_policy_firmware_and_proc_feature")) {
        typedef BOOL (WINAPI *fn_gdep)(HANDLE, LPDWORD, PBOOL);
        typedef UINT (WINAPI *fn_efw)(DWORD, PVOID, DWORD);
        typedef UINT (WINAPI *fn_gfw)(DWORD, DWORD, PVOID, DWORD);
        fn_gdep pGdep = (fn_gdep)GET(g_k32, "GetProcessDEPPolicy");
        fn_efw  pEfw  = (fn_efw)GET(g_k32, "EnumSystemFirmwareTables");
        fn_gfw  pGfw  = (fn_gfw)GET(g_k32, "GetSystemFirmwareTable");
        DWORD fl = 0, e_dep = 0, e_efw = 0, e_gfw = 0, e_pf;
        BOOL perm = 0;
        int r_dep = -1, pf10, pf255;
        UINT u_efw = 0, u_gfw = 0;
        char b1[16], b2[16], b3[16], b4[16];

        if (pGdep) {
            SetLastError(S129_SENT);
            r_dep = pGdep(GetCurrentProcess(), &fl, &perm) ? 1 : 0;
            e_dep = GetLastError();
        }
        if (pEfw) {
            SetLastError(S129_SENT);
            u_efw = pEfw(0x58585858u, NULL, 0); /* 'XXXX' */
            e_efw = GetLastError();
        }
        if (pGfw) {
            SetLastError(S129_SENT);
            u_gfw = pGfw(0x58585858u, 0, NULL, 0);
            e_gfw = GetLastError();
        }
        pf10 = IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE) ? 1 : 0;
        SetLastError(S129_SENT); pf255 = IsProcessorFeaturePresent(255) ? 1 : 0; e_pf = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("dep=%d/%s efw=%u/%s gfw=%u/%s pf=%d/%d/%s",
            r_dep, fe(e_dep, b1), u_efw, fe(e_efw, b2), u_gfw, fe(e_gfw, b3),
            pf10, pf255, fe(e_pf, b4));
    }
}

/* ============================================================================
 * GROUP 2: NT Syscalls / Kernel Objects / Sync / Pipes / File Mapping (WO-13..24)
 * ============================================================================ */

static void grp_wo_nt_sync(int arg)
{
    (void)arg;

    /* S129-WO-13: CreateFileMappingW INVALID_HANDLE_VALUE sz0 / PAGE_READONLY, MapViewOfFile unaligned, FlushViewOfFile */
    if (CASE("S129-WO-13.filemapping_anon_sz0_ro_and_offset_align")) {
        HANDLE m0, mro, mrw;
        void *v_unalign1, *v_unalign4k, *v_ok;
        DWORD e_m0, e_mro, e_u1, e_u4k, e_fb, e_fs, e_unm;
        int r_fb, r_fs, r_unm;
        char stk[64];
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16], b7[16];

        memset(stk, 0, sizeof stk);
        SetLastError(S129_SENT); m0 = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0, NULL); e_m0 = GetLastError();
        if (m0) CloseHandle(m0);
        SetLastError(S129_SENT); mro = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READONLY, 0, 4096, NULL); e_mro = GetLastError();
        if (mro) CloseHandle(mro);

        mrw = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 131072, NULL);
        SetLastError(S129_SENT); v_unalign1  = mrw ? MapViewOfFile(mrw, FILE_MAP_READ, 0, 1, 4096) : NULL; e_u1 = GetLastError();
        SetLastError(S129_SENT); v_unalign4k = mrw ? MapViewOfFile(mrw, FILE_MAP_READ, 0, 4096, 4096) : NULL; e_u4k = GetLastError();
        v_ok = mrw ? MapViewOfFile(mrw, FILE_MAP_READ, 0, 65536, 4096) : NULL;
        if (v_unalign1) UnmapViewOfFile(v_unalign1);
        if (v_unalign4k) UnmapViewOfFile(v_unalign4k);
        if (v_ok) UnmapViewOfFile(v_ok);
        if (mrw) CloseHandle(mrw);

        SetLastError(S129_SENT); r_fb  = FlushViewOfFile((void *)(ULONG_PTR)0x12340000u, 4096) ? 1 : 0; e_fb = GetLastError();
        SetLastError(S129_SENT); r_fs  = FlushViewOfFile(stk, 16) ? 1 : 0; e_fs = GetLastError();
        SetLastError(S129_SENT); r_unm = UnmapViewOfFile(stk) ? 1 : 0; e_unm = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("m0=%d/%s mro=%d/%s u1=%d/%s u4k=%d/%s ok=%d fb=%d/%s fs=%d/%s unm=%d/%s",
            m0 != NULL, fe(e_m0, b1), mro != NULL, fe(e_mro, b2),
            v_unalign1 != NULL, fe(e_u1, b3), v_unalign4k != NULL, fe(e_u4k, b4),
            v_ok != NULL, r_fb, fe(e_fb, b5), r_fs, fe(e_fs, b6), r_unm, fe(e_unm, b7));
    }

    /* S129-WO-14: OpenEvent/Mutex/Semaphore dwDesiredAccess=0 & backslash outside Global\/Local\ */
    if (CASE("S129-WO-14.open_sync_access0_and_backslash_names")) {
        WCHAR evn[64], mun[64], smn[64];
        HANDLE he, hm, hs, oe0, om0, os0, oeb, ceb, oen, oee;
        DWORD e_oe0, e_om0, e_os0, e_oeb, e_ceb, e_oen, e_oee;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16], b7[16];

        swprintf(evn, 64, L"Local\\S129_Ev_%lu", (unsigned long)GetCurrentProcessId());
        swprintf(mun, 64, L"Local\\S129_Mu_%lu", (unsigned long)GetCurrentProcessId());
        swprintf(smn, 64, L"Local\\S129_Sm_%lu", (unsigned long)GetCurrentProcessId());
        he = CreateEventW(NULL, TRUE, FALSE, evn);
        hm = CreateMutexW(NULL, FALSE, mun);
        hs = CreateSemaphoreW(NULL, 1, 2, smn);

        SetLastError(S129_SENT); oe0 = OpenEventW(0, FALSE, evn); e_oe0 = GetLastError();
        SetLastError(S129_SENT); om0 = OpenMutexW(0, FALSE, mun); e_om0 = GetLastError();
        SetLastError(S129_SENT); os0 = OpenSemaphoreW(0, FALSE, smn); e_os0 = GetLastError();
        SetLastError(S129_SENT); oeb = OpenEventW(SYNCHRONIZE, FALSE, L"Foo\\Bar"); e_oeb = GetLastError();
        SetLastError(S129_SENT); ceb = CreateEventW(NULL, TRUE, FALSE, L"Foo\\Bar"); e_ceb = GetLastError();
        SetLastError(S129_SENT); oen = OpenEventW(EVENT_ALL_ACCESS, FALSE, NULL); e_oen = GetLastError();
        SetLastError(S129_SENT); oee = OpenEventW(EVENT_ALL_ACCESS, FALSE, L""); e_oee = GetLastError();

        if (oe0) CloseHandle(oe0);
        if (om0) CloseHandle(om0);
        if (os0) CloseHandle(os0);
        if (oeb) CloseHandle(oeb);
        if (ceb) CloseHandle(ceb);
        if (oen) CloseHandle(oen);
        if (oee) CloseHandle(oee);
        if (he) CloseHandle(he);
        if (hm) CloseHandle(hm);
        if (hs) CloseHandle(hs);

        g_ret = 1; g_err = 0;
        ROW("oe0=%d/%s om0=%d/%s os0=%d/%s oeb=%d/%s ceb=%d/%s oen=%d/%s oee=%d/%s",
            oe0 != NULL, fe(e_oe0, b1), om0 != NULL, fe(e_om0, b2),
            os0 != NULL, fe(e_os0, b3), oeb != NULL, fe(e_oeb, b4),
            ceb != NULL, fe(e_ceb, b5), oen != NULL, fe(e_oen, b6),
            oee != NULL, fe(e_oee, b7));
    }

    /* S129-WO-15: ReleaseSemaphore 0/neg/overflow & ReleaseMutex unowned/recursive/wrong-handle */
    if (CASE("S129-WO-15.release_sem_mutex_overflow_unowned")) {
        HANDLE hs = CreateSemaphoreW(NULL, 1, 2, NULL);
        HANDLE hm = CreateMutexW(NULL, FALSE, NULL);
        HANDLE he = CreateEventW(NULL, TRUE, FALSE, NULL);
        LONG prev = 99;
        int s0, sn, sov, sok, sov2, mu0, mu1, mu2, mu3, mwrong;
        DWORD es0, esn, esov, esov2, emu0, emu3, emw;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16], b7[16];

        SetLastError(S129_SENT); s0 = ReleaseSemaphore(hs, 0, &prev) ? 1 : 0; es0 = GetLastError();
        SetLastError(S129_SENT); sn = ReleaseSemaphore(hs, -1, &prev) ? 1 : 0; esn = GetLastError();
        SetLastError(S129_SENT); sov = ReleaseSemaphore(hs, 2, &prev) ? 1 : 0; esov = GetLastError();
        sok = ReleaseSemaphore(hs, 1, NULL) ? 1 : 0;
        SetLastError(S129_SENT); sov2 = ReleaseSemaphore(hs, 1, &prev) ? 1 : 0; esov2 = GetLastError();

        SetLastError(S129_SENT); mu0 = ReleaseMutex(hm) ? 1 : 0; emu0 = GetLastError();
        WaitForSingleObject(hm, 1000);
        WaitForSingleObject(hm, 1000);
        mu1 = ReleaseMutex(hm) ? 1 : 0;
        mu2 = ReleaseMutex(hm) ? 1 : 0;
        SetLastError(S129_SENT); mu3 = ReleaseMutex(hm) ? 1 : 0; emu3 = GetLastError();
        SetLastError(S129_SENT); mwrong = ReleaseMutex(he) ? 1 : 0; emw = GetLastError();

        CloseHandle(hs); CloseHandle(hm); CloseHandle(he);

        g_ret = 1; g_err = 0;
        ROW("s0=%d/%s sn=%d/%s sov=%d/%s:%ld sok=%d sov2=%d/%s mu=%d/%s,%d,%d,%d/%s mw=%d/%s",
            s0, fe(es0, b1), sn, fe(esn, b2), sov, fe(esov, b3), (long)prev,
            sok, sov2, fe(esov2, b4), mu0, fe(emu0, b5), mu1, mu2,
            mu3, fe(emu3, b6), mwrong, fe(emw, b7));
    }

    /* S129-WO-16: CreateNamedPipeW nMaxInstances 0/256/255, WaitNamedPipeW nonexistent, SetNamedPipeHandleState on anon pipe */
    if (CASE("S129-WO-16.namedpipe_maxinst_0_256_wait_nonexist")) {
        WCHAR pn[80], pmiss[80];
        HANDLE p0, p256, p255, pbad, ar = NULL, aw = NULL;
        DWORD e0, e256, ebad, ew1, ew2, ean_nw, ean_msg, mode;
        int w1, w2, r_nw, r_msg;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16], b7[16];

        swprintf(pn, 80, L"\\\\.\\pipe\\S129_NP_%lu", (unsigned long)GetCurrentProcessId());
        swprintf(pmiss, 80, L"\\\\.\\pipe\\S129_NoPipe_%lu", (unsigned long)GetCurrentProcessId());

        SetLastError(S129_SENT); p0   = CreateNamedPipeW(pn, PIPE_ACCESS_DUPLEX, 0, 0, 4096, 4096, 0, NULL); e0 = GetLastError();
        SetLastError(S129_SENT); p256 = CreateNamedPipeW(pn, PIPE_ACCESS_DUPLEX, 0, 256, 4096, 4096, 0, NULL); e256 = GetLastError();
        p255 = CreateNamedPipeW(pn, PIPE_ACCESS_DUPLEX, 0, PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, NULL);
        SetLastError(S129_SENT); pbad = CreateNamedPipeW(L"C:\\notapipe", PIPE_ACCESS_DUPLEX, 0, 1, 4096, 4096, 0, NULL); ebad = GetLastError();
        if (p0 != INVALID_HANDLE_VALUE) CloseHandle(p0);
        if (p256 != INVALID_HANDLE_VALUE) CloseHandle(p256);
        if (p255 != INVALID_HANDLE_VALUE) CloseHandle(p255);
        if (pbad != INVALID_HANDLE_VALUE) CloseHandle(pbad);

        SetLastError(S129_SENT); w1 = WaitNamedPipeW(pmiss, 10) ? 1 : 0; ew1 = GetLastError();
        SetLastError(S129_SENT); w2 = WaitNamedPipeW(L"C:\\notapipe", 10) ? 1 : 0; ew2 = GetLastError();

        CreatePipe(&ar, &aw, NULL, 0);
        mode = PIPE_NOWAIT;
        SetLastError(S129_SENT); r_nw = SetNamedPipeHandleState(ar, &mode, NULL, NULL) ? 1 : 0; ean_nw = GetLastError();
        mode = PIPE_READMODE_MESSAGE;
        SetLastError(S129_SENT); r_msg = SetNamedPipeHandleState(ar, &mode, NULL, NULL) ? 1 : 0; ean_msg = GetLastError();
        CloseHandle(ar); CloseHandle(aw);

        g_ret = 1; g_err = 0;
        ROW("p0=%d/%s p256=%d/%s p255=%d pbad=%d/%s w1=%d/%s w2=%d/%s nw=%d/%s msg=%d/%s",
            p0 != INVALID_HANDLE_VALUE, fe(e0, b1),
            p256 != INVALID_HANDLE_VALUE, fe(e256, b2),
            p255 != INVALID_HANDLE_VALUE,
            pbad != INVALID_HANDLE_VALUE, fe(ebad, b3),
            w1, fe(ew1, b4), w2, fe(ew2, b5),
            r_nw, fe(ean_nw, b6), r_msg, fe(ean_msg, b7));
    }

    /* S129-WO-17: CancelIoEx with no pending I/O (ERROR_NOT_FOUND=1168) vs CancelIo (TRUE) */
    if (CASE("S129-WO-17.cancelioex_no_pending_and_bad_handle")) {
        WCHAR dir[MAX_PATH], fp[MAX_PATH];
        HANDLE hf, he;
        OVERLAPPED ov;
        int c1, c2, c3, c4, cio;
        DWORD e1, e2, e3, e4, ecio;
        char b1[16], b2[16], b3[16], b4[16], b5[16];

        make_temp_dir(dir, L"s129cio");
        swprintf(fp, MAX_PATH, L"%ls\\f.bin", dir);
        hf = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
        he = CreateEventW(NULL, TRUE, FALSE, NULL);
        memset(&ov, 0, sizeof ov);

        SetLastError(S129_SENT); c1 = CancelIoEx(hf, NULL) ? 1 : 0; e1 = GetLastError();
        SetLastError(S129_SENT); c2 = CancelIoEx(hf, &ov) ? 1 : 0; e2 = GetLastError();
        SetLastError(S129_SENT); c3 = CancelIoEx(he, NULL) ? 1 : 0; e3 = GetLastError();
        SetLastError(S129_SENT); c4 = CancelIoEx(INVALID_HANDLE_VALUE, NULL) ? 1 : 0; e4 = GetLastError();
        SetLastError(S129_SENT); cio = CancelIo(hf) ? 1 : 0; ecio = GetLastError();

        CloseHandle(hf); CloseHandle(he);
        DeleteFileW(fp); RemoveDirectoryW(dir);

        g_ret = 1; g_err = 0;
        ROW("c1=%d/%s c2=%d/%s c3=%d/%s c4=%d/%s cio=%d/%s",
            c1, fe(e1, b1), c2, fe(e2, b2), c3, fe(e3, b3), c4, fe(e4, b4), cio, fe(ecio, b5));
    }

    /* S129-WO-18: NtWaitForSingleObject / NtWaitForMultipleObjects bad counts, dup WaitAll, invalid WaitType */
    if (CASE("S129-WO-18.nt_wait_single_multiple_bad_args")) {
        typedef NTS (NTAPI *fn_w1)(HANDLE, BOOLEAN, PLARGE_INTEGER);
        typedef NTS (NTAPI *fn_wm)(ULONG, HANDLE *, ULONG, BOOLEAN, PLARGE_INTEGER);
        fn_w1 pW1 = (fn_w1)GET(g_nt, "NtWaitForSingleObject");
        fn_wm pWm = (fn_wm)GET(g_nt, "NtWaitForMultipleObjects");
        HANDLE he = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE dup[2];
        LARGE_INTEGER zero;
        NTS s_nul = -1, s_cur = -1, s_c0 = -1, s_c65 = -1, s_dup = -1, s_wt = -1;

        zero.QuadPart = 0;
        dup[0] = he; dup[1] = he;
        if (pW1 && pWm) {
            s_nul = pW1(NULL, FALSE, &zero);
            s_cur = pW1(GetCurrentProcess(), FALSE, &zero);
            s_c0  = pWm(0, dup, 1 /*WaitAny*/, FALSE, &zero);
            s_c65 = pWm(65, dup, 1, FALSE, &zero);
            s_dup = pWm(2, dup, 0 /*WaitAll*/, FALSE, &zero);
            s_wt  = pWm(1, dup, 99, FALSE, &zero);
        }
        CloseHandle(he);

        g_ret = 1; g_err = 0;
        ROW("nul=%08lX cur=%08lX c0=%08lX c65=%08lX dup=%08lX wt=%08lX",
            (unsigned long)s_nul, (unsigned long)s_cur, (unsigned long)s_c0,
            (unsigned long)s_c65, (unsigned long)s_dup, (unsigned long)s_wt);
    }

    /* S129-WO-19: NtCreateSection bad flags/prot/size + NtQuerySection undersized & wrong handle */
    if (CASE("S129-WO-19.nt_create_open_section_and_query")) {
        typedef NTS (NTAPI *fn_cs)(PHANDLE, ACCESS_MASK, OAttr *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
        typedef NTS (NTAPI *fn_qs)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
        fn_cs pCs = (fn_cs)GET(g_nt, "NtCreateSection");
        fn_qs pQs = (fn_qs)GET(g_nt, "NtQuerySection");
        HANDLE hSec = NULL, hBad = NULL, he = CreateEventW(NULL, TRUE, FALSE, NULL);
        LARGE_INTEGER sz4k, sz0;
        NTS s_a0 = -1, s_p0 = -1, s_sz0 = -1, s_ok = -1, s_sm = -1, s_wr = -1;
        BYTE qbuf[64];
        SIZE_T rlen = 0;

        sz4k.QuadPart = 4096; sz0.QuadPart = 0;
        if (pCs && pQs) {
            s_a0  = pCs(&hBad, SECTION_ALL_ACCESS, NULL, &sz4k, PAGE_READWRITE, 0, NULL);
            if (hBad) { CloseHandle(hBad); hBad = NULL; }
            s_p0  = pCs(&hBad, SECTION_ALL_ACCESS, NULL, &sz4k, 0, SEC_COMMIT, NULL);
            if (hBad) { CloseHandle(hBad); hBad = NULL; }
            s_sz0 = pCs(&hBad, SECTION_ALL_ACCESS, NULL, &sz0, PAGE_READWRITE, SEC_COMMIT, NULL);
            if (hBad) { CloseHandle(hBad); hBad = NULL; }
            s_ok  = pCs(&hSec, SECTION_ALL_ACCESS, NULL, &sz4k, PAGE_READWRITE, SEC_COMMIT, NULL);
            s_sm  = hSec ? pQs(hSec, 0, qbuf, 4, &rlen) : -1;
            s_wr  = pQs(he, 0, qbuf, sizeof qbuf, &rlen);
            if (hSec) CloseHandle(hSec);
        }
        CloseHandle(he);

        g_ret = 1; g_err = 0;
        ROW("a0=%08lX p0=%08lX sz0=%08lX ok=%08lX sm=%08lX wr=%08lX",
            (unsigned long)s_a0, (unsigned long)s_p0, (unsigned long)s_sz0,
            (unsigned long)s_ok, (unsigned long)s_sm, (unsigned long)s_wr);
    }

    /* S129-WO-20: NtCreateEvent bad type + NtQueryEvent/Mutant/Semaphore basic info & cross-type */
    if (CASE("S129-WO-20.nt_create_event_mutant_sem_query")) {
        typedef NTS (NTAPI *fn_ce)(PHANDLE, ACCESS_MASK, OAttr *, ULONG, BOOLEAN);
        typedef NTS (NTAPI *fn_q)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        fn_ce pCe = (fn_ce)GET(g_nt, "NtCreateEvent");
        fn_q  pQe = (fn_q)GET(g_nt, "NtQueryEvent");
        fn_q  pQm = (fn_q)GET(g_nt, "NtQueryMutant");
        fn_q  pQs = (fn_q)GET(g_nt, "NtQuerySemaphore");
        HANDLE hBad = NULL;
        HANDLE he = CreateEventW(NULL, TRUE, TRUE, NULL);
        HANDLE hm = CreateMutexW(NULL, TRUE, NULL);
        HANDLE hs = CreateSemaphoreW(NULL, 3, 7, NULL);
        struct { LONG type; LONG state; } evi = { -1, -1 };
        struct { LONG cur; BOOLEAN owned; BOOLEAN aband; } mui = { -9, 9, 9 };
        struct { LONG cur; LONG maxc; } smi = { -1, -1 };
        ULONG rl = 0;
        NTS s_bt = -1, s_qe = -1, s_qesm = -1, s_qm = -1, s_qs = -1, s_xt = -1;

        if (pCe && pQe && pQm && pQs) {
            s_bt = pCe(&hBad, EVENT_ALL_ACCESS, NULL, 2, FALSE);
            if (hBad) CloseHandle(hBad);
            s_qe   = pQe(he, 0, &evi, (ULONG)sizeof evi, &rl);
            s_qesm = pQe(he, 0, &evi, 4, &rl);
            s_qm   = pQm(hm, 0, &mui, (ULONG)sizeof mui, &rl);
            s_qs   = pQs(hs, 0, &smi, (ULONG)sizeof smi, &rl);
            s_xt   = pQe(hm, 0, &evi, (ULONG)sizeof evi, &rl);
        }
        CloseHandle(he); CloseHandle(hm); CloseHandle(hs);

        g_ret = 1; g_err = 0;
        ROW("bt=%08lX qe=%08lX:%ld/%ld qsm=%08lX qm=%08lX:%ld/%u/%u qs=%08lX:%ld/%ld xt=%08lX",
            (unsigned long)s_bt, (unsigned long)s_qe, (long)evi.type, (long)evi.state,
            (unsigned long)s_qesm, (unsigned long)s_qm, (long)mui.cur, (unsigned)mui.owned, (unsigned)mui.aband,
            (unsigned long)s_qs, (long)smi.cur, (long)smi.maxc, (unsigned long)s_xt);
    }

    /* S129-WO-21: NtDuplicateObject DesiredAccess=0, DUPLICATE_CLOSE_SOURCE w/ NULL target, NtClose(NULL) */
    if (CASE("S129-WO-21.nt_duplicate_object_options_and_access")) {
        typedef NTS (NTAPI *fn_dup)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
        typedef NTS (NTAPI *fn_cls)(HANDLE);
        fn_dup pDup = (fn_dup)GET(g_nt, "NtDuplicateObject");
        fn_cls pCls = (fn_cls)GET(g_nt, "NtClose");
        HANDLE he = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE he2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE h0 = NULL;
        NTS s_d0 = -1, s_cs = -1, s_cnul = -1, s_after = -1;
        int r_set0 = -1;
        DWORD e_set0 = 0;
        char b1[16];

        if (pDup && pCls) {
            s_d0 = pDup(GetCurrentProcess(), he, GetCurrentProcess(), &h0, 0, 0, 0);
            if (h0) {
                SetLastError(S129_SENT);
                r_set0 = SetEvent(h0) ? 1 : 0;
                e_set0 = GetLastError();
                CloseHandle(h0);
            }
            s_cs = pDup(GetCurrentProcess(), he2, NULL, NULL, 0, 0, DUPLICATE_CLOSE_SOURCE);
            s_after = pCls(he2);
            s_cnul = pCls(NULL);
        } else {
            CloseHandle(he2);
        }
        CloseHandle(he);

        g_ret = 1; g_err = 0;
        ROW("d0=%08lX set0=%d/%s cs=%08lX aft=%08lX cnul=%08lX",
            (unsigned long)s_d0, r_set0, fe(e_set0, b1),
            (unsigned long)s_cs, (unsigned long)s_after, (unsigned long)s_cnul);
    }

    /* S129-WO-22: WaitableTimer negative period, cancel unarmed, NtQueryTimer before/after due */
    if (CASE("S129-WO-22.create_waitable_timer_and_cancel_query")) {
        typedef NTS (NTAPI *fn_qt)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        fn_qt pQt = (fn_qt)GET(g_nt, "NtQueryTimer");
        HANDLE ht = CreateWaitableTimerW(NULL, TRUE, NULL);
        LARGE_INTEGER due;
        struct { LARGE_INTEGER rem; BOOLEAN state; } tbi1, tbi2;
        ULONG rl = 0;
        int r_neg, r_can;
        DWORD e_neg;
        NTS s_q1 = -1, s_q2 = -1, s_qsm = -1;
        char b1[16];

        memset(&tbi1, 0, sizeof tbi1); memset(&tbi2, 0, sizeof tbi2);
        due.QuadPart = -10000; /* 1 ms */
        SetLastError(S129_SENT); r_neg = SetWaitableTimer(ht, &due, -5, NULL, NULL, FALSE) ? 1 : 0; e_neg = GetLastError();
        r_can = CancelWaitableTimer(ht) ? 1 : 0;
        if (pQt) s_q1 = pQt(ht, 0, &tbi1, (ULONG)sizeof tbi1, &rl);
        due.QuadPart = -1; /* immediate */
        SetWaitableTimer(ht, &due, 0, NULL, NULL, FALSE);
        WaitForSingleObject(ht, 2000);
        if (pQt) {
            s_q2  = pQt(ht, 0, &tbi2, (ULONG)sizeof tbi2, &rl);
            s_qsm = pQt(ht, 0, &tbi2, 4, &rl);
        }
        CloseHandle(ht);

        g_ret = 1; g_err = 0;
        ROW("neg=%d/%s can=%d q1=%08lX:%u q2=%08lX:%u qsm=%08lX",
            r_neg, fe(e_neg, b1), r_can,
            (unsigned long)s_q1, (unsigned)tbi1.state,
            (unsigned long)s_q2, (unsigned)tbi2.state, (unsigned long)s_qsm);
    }

    /* S129-WO-23: CreateIoCompletionPort invalid combos, PostQueuedCompletionStatus round-trip & timeout */
    if (CASE("S129-WO-23.io_completion_port_invalid_and_post")) {
        HANDLE hp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        HANDLE he = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE h_bad1, h_bad2;
        DWORD nb = 0, e_b1, e_b2, e_to, e_pn;
        ULONG_PTR key = 0;
        LPOVERLAPPED pov = (LPOVERLAPPED)(ULONG_PTR)0x99u;
        int r_post, r_get, r_to, r_pn;
        char b1[16], b2[16], b3[16], b4[16];

        SetLastError(S129_SENT); h_bad1 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, hp, 1, 0); e_b1 = GetLastError();
        SetLastError(S129_SENT); h_bad2 = CreateIoCompletionPort(he, NULL, 1, 0); e_b2 = GetLastError();
        r_post = PostQueuedCompletionStatus(hp, 42, 0x1234u, (LPOVERLAPPED)(ULONG_PTR)0x5678u) ? 1 : 0;
        r_get  = GetQueuedCompletionStatus(hp, &nb, &key, &pov, 100) ? 1 : 0;
        {
            LPOVERLAPPED pov2 = (LPOVERLAPPED)(ULONG_PTR)0x99u;
            DWORD nb2 = 77;
            ULONG_PTR key2 = 88;
            SetLastError(S129_SENT);
            r_to = GetQueuedCompletionStatus(hp, &nb2, &key2, &pov2, 0) ? 1 : 0;
            e_to = GetLastError();
            r_to = (r_to << 1) | (pov2 == NULL);
        }
        SetLastError(S129_SENT); r_pn = PostQueuedCompletionStatus(NULL, 1, 0, NULL) ? 1 : 0; e_pn = GetLastError();
        if (h_bad1 && h_bad1 != hp) CloseHandle(h_bad1);
        if (h_bad2) CloseHandle(h_bad2);
        CloseHandle(he); CloseHandle(hp);

        g_ret = 1; g_err = 0;
        ROW("b1=%d/%s b2=%d/%s post=%d get=%d:%lu:%lX:%lX to=%d/%s pn=%d/%s",
            h_bad1 != NULL, fe(e_b1, b1), h_bad2 != NULL, fe(e_b2, b2),
            r_post, r_get, (unsigned long)nb, (unsigned long)key, (unsigned long)(ULONG_PTR)pov,
            r_to, fe(e_to, b3), r_pn, fe(e_pn, b4));
    }

    /* S129-WO-24: NtCreateKeyedEvent odd key rejection + SRWLock TryAcquire shared/excl + WakeCV no waiters */
    if (CASE("S129-WO-24.keyed_event_and_rtl_acquire_srw_shared")) {
        typedef NTS (NTAPI *fn_cke)(PHANDLE, ACCESS_MASK, OAttr *, ULONG);
        typedef NTS (NTAPI *fn_rke)(HANDLE, PVOID, BOOLEAN, PLARGE_INTEGER);
        fn_cke pCke = (fn_cke)GET(g_nt, "NtCreateKeyedEvent");
        fn_rke pRke = (fn_rke)GET(g_nt, "NtReleaseKeyedEvent");
        HANDLE hKe = NULL;
        NTS s_cke = -1, s_odd = -1;
        SRWLOCK srw = SRWLOCK_INIT;
        CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
        int te_while_sh, ts_while_sh, te_while_ex, ts_while_ex;
        DWORD e_cv;
        char b1[16];

        if (pCke && pRke) {
            s_cke = pCke(&hKe, GENERIC_READ | GENERIC_WRITE, NULL, 0);
            if (hKe) {
                LARGE_INTEGER zero; zero.QuadPart = 0;
                s_odd = pRke(hKe, (PVOID)(ULONG_PTR)1u, FALSE, &zero);
                CloseHandle(hKe);
            }
        }
        AcquireSRWLockShared(&srw);
        te_while_sh = TryAcquireSRWLockExclusive(&srw) ? 1 : 0;
        ts_while_sh = TryAcquireSRWLockShared(&srw) ? 1 : 0;
        if (ts_while_sh) ReleaseSRWLockShared(&srw);
        ReleaseSRWLockShared(&srw);

        AcquireSRWLockExclusive(&srw);
        te_while_ex = TryAcquireSRWLockExclusive(&srw) ? 1 : 0;
        ts_while_ex = TryAcquireSRWLockShared(&srw) ? 1 : 0;
        ReleaseSRWLockExclusive(&srw);

        SetLastError(S129_SENT);
        WakeConditionVariable(&cv);
        WakeAllConditionVariable(&cv);
        e_cv = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("cke=%08lX odd=%08lX srw=%d,%d,%d,%d cv=%s",
            (unsigned long)s_cke, (unsigned long)s_odd,
            te_while_sh, ts_while_sh, te_while_ex, ts_while_ex, fe(e_cv, b1));
    }
}

/* ============================================================================
 * GROUP 3: Process / Job / Environment / Console / Pipe / StdHandles (WO-25..36)
 * ============================================================================ */

static void grp_wo_proc_env(int arg)
{
    (void)arg;

    /* S129-WO-25: GetStdHandle(0x12345), SetStdHandle invalid id & round-trip arbitrary handle value */
    if (CASE("S129-WO-25.stdhandle_invalid_and_roundtrip")) {
        HANDLE h_bad, orig, rt;
        int r_sbad, r_s1, r_s2;
        DWORD e_gbad, e_sbad;
        char b1[16], b2[16];

        SetLastError(S129_SENT); h_bad = GetStdHandle(0x12345u); e_gbad = GetLastError();
        SetLastError(S129_SENT); r_sbad = SetStdHandle(0x12345u, NULL) ? 1 : 0; e_sbad = GetLastError();

        orig = GetStdHandle(STD_ERROR_HANDLE);
        r_s1 = SetStdHandle(STD_ERROR_HANDLE, (HANDLE)(ULONG_PTR)0x1234u) ? 1 : 0;
        rt   = GetStdHandle(STD_ERROR_HANDLE);
        r_s2 = SetStdHandle(STD_ERROR_HANDLE, orig) ? 1 : 0;

        g_ret = 1; g_err = 0;
        ROW("gbad=%d/%s sbad=%d/%s rt=%d:%d:%d",
            h_bad == INVALID_HANDLE_VALUE, fe(e_gbad, b1),
            r_sbad, fe(e_sbad, b2), r_s1, rt == (HANDLE)(ULONG_PTR)0x1234u, r_s2);
    }

    /* S129-WO-26: CreatePipe nSize=0 + GetFileType(pipe/inv/event) + Set/GetHandleInformation edges */
    if (CASE("S129-WO-26.createpipe_sz0_filetype_and_handleinfo")) {
        HANDLE hr = NULL, hw = NULL, he = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD ft_r, ft_w, ft_inv, ft_ev, e_inv, e_ev, e_si, e_sm, e_gn, e_go = 0, fl = 0;
        int r_si, r_sm, r_gn, r_go = -1;
        DWORD exc_go = 0;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16];

        CreatePipe(&hr, &hw, NULL, 0);
        ft_r = GetFileType(hr);
        ft_w = GetFileType(hw);
        SetLastError(S129_SENT); ft_inv = GetFileType(INVALID_HANDLE_VALUE); e_inv = GetLastError();
        SetLastError(S129_SENT); ft_ev  = GetFileType(he); e_ev = GetLastError();

        SetLastError(S129_SENT); r_si = SetHandleInformation(INVALID_HANDLE_VALUE, HANDLE_FLAG_INHERIT, 0) ? 1 : 0; e_si = GetLastError();
        SetLastError(S129_SENT); r_sm = SetHandleInformation(hr, 0xFFFF0000u, 0) ? 1 : 0; e_sm = GetLastError();
        SetLastError(S129_SENT); r_gn = GetHandleInformation(NULL, &fl) ? 1 : 0; e_gn = GetLastError();
        g_exc = 0;
        TRY {
            SetLastError(S129_SENT);
            r_go = GetHandleInformation(hr, NULL) ? 1 : 0;
            e_go = GetLastError();
        } CATCH
        exc_go = g_exc; g_exc = 0;

        CloseHandle(hr); CloseHandle(hw); CloseHandle(he);

        g_ret = 1; g_err = 0;
        ROW("ft=%lu,%lu inv=%lu/%s ev=%lu/%s si=%d/%s sm=%d/%s gn=%d/%s go=%d/%s/%08lX",
            (unsigned long)ft_r, (unsigned long)ft_w,
            (unsigned long)ft_inv, fe(e_inv, b1),
            (unsigned long)ft_ev, fe(e_ev, b2),
            r_si, fe(e_si, b3), r_sm, fe(e_sm, b4),
            r_gn, fe(e_gn, b5), r_go, fe(e_go, b6), (unsigned long)exc_go);
    }

    /* S129-WO-27: GetProcessTimes / GetThreadTimes partial NULL out-ptrs + bad handles + CycleTime */
    if (CASE("S129-WO-27.process_and_thread_times_partial_null")) {
        FILETIME c, e, k, u;
        ULONG64 pcyc = 0, tcyc = 0;
        int rp_ok, rp_bad, rt_ok, rt_bad, rp_nul = -1, rt_nul = -1, r_pc, r_tc;
        DWORD ep_bad, et_bad, ep_nul = 0, et_nul = 0, exc_p = 0, exc_t = 0;
        char b1[16], b2[16], b3[16], b4[16];

        memset(&c, 0, sizeof c); memset(&e, 0, sizeof e);
        rp_ok = GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u) ? 1 : 0;
        rp_ok = (rp_ok << 1) | ((c.dwHighDateTime | c.dwLowDateTime) != 0 && (e.dwHighDateTime | e.dwLowDateTime) == 0);
        SetLastError(S129_SENT); rp_bad = GetProcessTimes(NULL, &c, &e, &k, &u) ? 1 : 0; ep_bad = GetLastError();

        memset(&c, 0, sizeof c); memset(&e, 0, sizeof e);
        rt_ok = GetThreadTimes(GetCurrentThread(), &c, &e, &k, &u) ? 1 : 0;
        rt_ok = (rt_ok << 1) | ((c.dwHighDateTime | c.dwLowDateTime) != 0 && (e.dwHighDateTime | e.dwLowDateTime) == 0);
        SetLastError(S129_SENT); rt_bad = GetThreadTimes(NULL, &c, &e, &k, &u) ? 1 : 0; et_bad = GetLastError();

        g_exc = 0;
        TRY {
            SetLastError(S129_SENT);
            rp_nul = GetProcessTimes(GetCurrentProcess(), &c, NULL, NULL, NULL) ? 1 : 0;
            ep_nul = GetLastError();
        } CATCH
        exc_p = g_exc;

        g_exc = 0;
        TRY {
            SetLastError(S129_SENT);
            rt_nul = GetThreadTimes(GetCurrentThread(), &c, NULL, NULL, NULL) ? 1 : 0;
            et_nul = GetLastError();
        } CATCH
        exc_t = g_exc; g_exc = 0;

        r_pc = QueryProcessCycleTime(GetCurrentProcess(), &pcyc) ? 1 : 0;
        r_tc = QueryThreadCycleTime(GetCurrentThread(), &tcyc) ? 1 : 0;

        g_ret = 1; g_err = 0;
        ROW("p=%d pb=%d/%s t=%d tb=%d/%s pn=%d/%s/%08lX tn=%d/%s/%08lX cyc=%d/%d",
            rp_ok, rp_bad, fe(ep_bad, b1), rt_ok, rt_bad, fe(et_bad, b2),
            rp_nul, fe(ep_nul, b3), (unsigned long)exc_p,
            rt_nul, fe(et_nul, b4), (unsigned long)exc_t,
            r_pc && pcyc > 0, r_tc && tcyc > 0);
    }

    /* S129-WO-28: GetPriorityClass(NULL), SetPriorityClass invalid, Get/SetProcessAffinityMask(0 / ~sm) */
    if (CASE("S129-WO-28.priority_class_and_affinity_mask_edges")) {
        DWORD pc_nul, pc_bad, e_pcn, e_pcb, e_sp0, e_spb, e_spn, e_sa0, e_sao, e_gan;
        int r_sp0, r_spb, r_spn, r_ga, r_sa0, r_sao, r_gan;
        DWORD_PTR pm = 0, sm = 0;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16], b7[16], b8[16];

        SetLastError(S129_SENT); pc_nul = GetPriorityClass(NULL); e_pcn = GetLastError();
        SetLastError(S129_SENT); pc_bad = GetPriorityClass((HANDLE)(ULONG_PTR)0x1234); e_pcb = GetLastError();
        SetLastError(S129_SENT); r_sp0  = SetPriorityClass(GetCurrentProcess(), 0) ? 1 : 0; e_sp0 = GetLastError();
        SetLastError(S129_SENT); r_spb  = SetPriorityClass(GetCurrentProcess(), 0x123456u) ? 1 : 0; e_spb = GetLastError();
        SetLastError(S129_SENT); r_spn  = SetPriorityClass(NULL, NORMAL_PRIORITY_CLASS) ? 1 : 0; e_spn = GetLastError();

        r_ga = GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm) ? 1 : 0;
        r_ga = (r_ga << 1) | (pm != 0 && (pm & ~sm) == 0);
        SetLastError(S129_SENT); r_sa0 = SetProcessAffinityMask(GetCurrentProcess(), 0) ? 1 : 0; e_sa0 = GetLastError();
        SetLastError(S129_SENT); r_sao = SetProcessAffinityMask(GetCurrentProcess(), ~sm ? ~sm : 0) ? 1 : 0; e_sao = GetLastError();
        SetLastError(S129_SENT); r_gan = GetProcessAffinityMask(NULL, &pm, &sm) ? 1 : 0; e_gan = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("pcn=%lu/%s pcb=%lu/%s sp0=%d/%s spb=%d/%s spn=%d/%s ga=%d sa0=%d/%s sao=%d/%s gan=%d/%s",
            (unsigned long)pc_nul, fe(e_pcn, b1), (unsigned long)pc_bad, fe(e_pcb, b2),
            r_sp0, fe(e_sp0, b3), r_spb, fe(e_spb, b4), r_spn, fe(e_spn, b5),
            r_ga, r_sa0, fe(e_sa0, b6), r_sao, fe(e_sao, b7), r_gan, fe(e_gan, b8));
    }

    /* S129-WO-29: QueryFullProcessImageNameW/A undersized lpdwSize mutation, PROCESS_NAME_NATIVE, bad flags */
    if (CASE("S129-WO-29.query_full_process_imagename_flags_and_shortbuf")) {
        WCHAR wbuf[MAX_PATH], nbuf[MAX_PATH];
        char abuf[MAX_PATH];
        DWORD sz_full = MAX_PATH, sz0 = 0, sz4 = 4, sz_exact, sz_n = MAX_PATH, sz_bad = MAX_PATH, sz_a4 = 4;
        int r_ok, r0, r4, r_ex, r_nat, r_bf, r_bh, r_a4;
        DWORD e0, e4, e_ex, e_bf, e_bh, e_a4;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16];

        r_ok = QueryFullProcessImageNameW(GetCurrentProcess(), 0, wbuf, &sz_full) ? 1 : 0;
        SetLastError(S129_SENT); r0 = QueryFullProcessImageNameW(GetCurrentProcess(), 0, wbuf, &sz0) ? 1 : 0; e0 = GetLastError();
        SetLastError(S129_SENT); r4 = QueryFullProcessImageNameW(GetCurrentProcess(), 0, wbuf, &sz4) ? 1 : 0; e4 = GetLastError();
        sz_exact = sz_full; /* missing space for NUL */
        SetLastError(S129_SENT); r_ex = QueryFullProcessImageNameW(GetCurrentProcess(), 0, wbuf, &sz_exact) ? 1 : 0; e_ex = GetLastError();
        r_nat = QueryFullProcessImageNameW(GetCurrentProcess(), PROCESS_NAME_NATIVE, nbuf, &sz_n) ? 1 : 0;
        r_nat = (r_nat << 1) | (r_nat && wcsncmp(nbuf, L"\\Device\\", 8) == 0);
        SetLastError(S129_SENT); r_bf = QueryFullProcessImageNameW(GetCurrentProcess(), 2, wbuf, &sz_bad) ? 1 : 0; e_bf = GetLastError();
        sz_bad = MAX_PATH;
        SetLastError(S129_SENT); r_bh = QueryFullProcessImageNameW(NULL, 0, wbuf, &sz_bad) ? 1 : 0; e_bh = GetLastError();
        SetLastError(S129_SENT); r_a4 = QueryFullProcessImageNameA(GetCurrentProcess(), 0, abuf, &sz_a4) ? 1 : 0; e_a4 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("ok=%d z0=%d/%s:%lu z4=%d/%s:%lu ex=%d/%s:%d nat=%d bf=%d/%s bh=%d/%s a4=%d/%s:%lu",
            r_ok && sz_full > 4,
            r0, fe(e0, b1), (unsigned long)sz0,
            r4, fe(e4, b2), (unsigned long)sz4,
            r_ex, fe(e_ex, b3), sz_exact == sz_full,
            r_nat, r_bf, fe(e_bf, b4), r_bh, fe(e_bh, b5),
            r_a4, fe(e_a4, b6), (unsigned long)sz_a4);
    }

    /* S129-WO-30: SearchPathW lpExtension without dot vs with dot, existing ext, short buf, empty filename */
    if (CASE("S129-WO-30.searchpath_ext_dot_nodot_null_filepart")) {
        WCHAR dir[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH], out[MAX_PATH];
        LPWSTR fp = NULL;
        DWORD r_dot, r_nodot, r_hasext, r_sm, r_emp;
        DWORD e_nodot, e_emp;
        int has_ok, sm_ok;
        char b1[16], b2[16];

        make_temp_dir(dir, L"s129sp");
        swprintf(f1, MAX_PATH, L"%ls\\s129test.foo", dir);
        swprintf(f2, MAX_PATH, L"%ls\\s129test.bar", dir);
        write_file_bytes(f1, "x", 1);
        write_file_bytes(f2, "y", 1);

        r_dot = SearchPathW(dir, L"s129test", L".foo", MAX_PATH, out, NULL);
        SetLastError(S129_SENT); r_nodot = SearchPathW(dir, L"s129test", L"foo", MAX_PATH, out, NULL); e_nodot = GetLastError();
        r_hasext = SearchPathW(dir, L"s129test.bar", L".foo", MAX_PATH, out, &fp);
        has_ok = (r_hasext > 0 && fp && _wcsicmp(fp, L"s129test.bar") == 0);
        r_sm = SearchPathW(dir, L"s129test", L".foo", 4, out, &fp);
        sm_ok = (r_sm == r_dot + 1);
        SetLastError(S129_SENT); r_emp = SearchPathW(dir, L"", L".foo", MAX_PATH, out, NULL); e_emp = GetLastError();

        DeleteFileW(f1); DeleteFileW(f2); RemoveDirectoryW(dir);

        g_ret = 1; g_err = 0;
        ROW("dot=%d nodot=%lu/%s has=%d sm=%d emp=%lu/%s",
            r_dot > 0, (unsigned long)r_nodot, fe(e_nodot, b1),
            has_ok, sm_ok, (unsigned long)r_emp, fe(e_emp, b2));
    }

    /* S129-WO-31: Environment empty string value vs NULL delete, '=' in name, empty name, case-insensitive */
    if (CASE("S129-WO-31.env_get_set_case_empty_and_block")) {
        WCHAR buf[32];
        DWORD g_miss, g_emp, g_del, g_ci;
        DWORD e_miss, e_emp, e_del, e_eq, e_en;
        int s_emp, s_del, s_eq, s_en;
        char b1[16], b2[16], b3[16], b4[16], b5[16];

        SetLastError(S129_SENT); g_miss = GetEnvironmentVariableW(L"S129_NO_SUCH_VAR", buf, 32); e_miss = GetLastError();
        s_emp = SetEnvironmentVariableW(L"S129_EMP_VAR", L"") ? 1 : 0;
        SetLastError(S129_SENT); g_emp = GetEnvironmentVariableW(L"S129_EMP_VAR", buf, 32); e_emp = GetLastError();
        SetEnvironmentVariableW(L"S129_EMP_VAR", L"AbC");
        g_ci = GetEnvironmentVariableW(L"s129_emp_var", buf, 32);
        s_del = SetEnvironmentVariableW(L"S129_EMP_VAR", NULL) ? 1 : 0;
        SetLastError(S129_SENT); g_del = GetEnvironmentVariableW(L"S129_EMP_VAR", buf, 32); e_del = GetLastError();

        SetLastError(S129_SENT); s_eq = SetEnvironmentVariableW(L"S129=BAD", L"x") ? 1 : 0; e_eq = GetLastError();
        SetLastError(S129_SENT); s_en = SetEnvironmentVariableW(L"", L"x") ? 1 : 0; e_en = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("miss=%lu/%s semp=%d gemp=%lu/%s ci=%lu:%d sdel=%d gdel=%lu/%s eq=%d/%s en=%d/%s",
            (unsigned long)g_miss, fe(e_miss, b1), s_emp, (unsigned long)g_emp, fe(e_emp, b2),
            (unsigned long)g_ci, wcscmp(buf, L"AbC") == 0,
            s_del, (unsigned long)g_del, fe(e_del, b3),
            s_eq, fe(e_eq, b4), s_en, fe(e_en, b5));
    }

    /* S129-WO-32: GetCommandLineW/A, GetStartupInfoW, GetProcessId/GetThreadId/GetProcessIdOfThread(NULL) */
    if (CASE("S129-WO-32.get_command_line_and_startupinfo_fields")) {
        STARTUPINFOW si;
        DWORD p_ok, p_nul, t_ok, t_nul, pt_ok, pt_nul;
        DWORD ep, et, ept;
        char b1[16], b2[16], b3[16];

        memset(&si, 0xCC, sizeof si);
        GetStartupInfoW(&si);
        p_ok  = (GetProcessId(GetCurrentProcess()) == GetCurrentProcessId());
        SetLastError(S129_SENT); p_nul = GetProcessId(NULL); ep = GetLastError();
        t_ok  = (GetThreadId(GetCurrentThread()) == GetCurrentThreadId());
        SetLastError(S129_SENT); t_nul = GetThreadId(NULL); et = GetLastError();
        pt_ok = (GetProcessIdOfThread(GetCurrentThread()) == GetCurrentProcessId());
        SetLastError(S129_SENT); pt_nul = GetProcessIdOfThread(NULL); ept = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("cmd=%d/%d cb=%d p=%lu:%lu/%s t=%lu:%lu/%s pt=%lu:%lu/%s",
            GetCommandLineW() && GetCommandLineW()[0] != 0,
            GetCommandLineA() && GetCommandLineA()[0] != 0,
            si.cb == sizeof(si),
            (unsigned long)p_ok, (unsigned long)p_nul, fe(ep, b1),
            (unsigned long)t_ok, (unsigned long)t_nul, fe(et, b2),
            (unsigned long)pt_ok, (unsigned long)pt_nul, fe(ept, b3));
    }

    /* S129-WO-33: GetComputerNameExW invalid format & shortbuf (ERROR_MORE_DATA=234) vs GetComputerNameW (111) */
    if (CASE("S129-WO-33.get_computer_name_ex_all_formats_shortbuf")) {
        WCHAR buf[128];
        DWORD sz = 0, sz1 = 1, sz_bad = 128, sz_cn1 = 1, sz_full = 128;
        int r0, r1, r_full, r_bad, r_cn1;
        DWORD e0, e1, e_bad, e_cn1;
        char b1[16], b2[16], b3[16], b4[16];

        SetLastError(S129_SENT); r0 = GetComputerNameExW(ComputerNameNetBIOS, NULL, &sz) ? 1 : 0; e0 = GetLastError();
        SetLastError(S129_SENT); r1 = GetComputerNameExW(ComputerNameNetBIOS, buf, &sz1) ? 1 : 0; e1 = GetLastError();
        r_full = GetComputerNameExW(ComputerNameNetBIOS, buf, &sz_full) ? 1 : 0;
        SetLastError(S129_SENT); r_bad = GetComputerNameExW((COMPUTER_NAME_FORMAT)99, buf, &sz_bad) ? 1 : 0; e_bad = GetLastError();
        SetLastError(S129_SENT); r_cn1 = GetComputerNameW(buf, &sz_cn1) ? 1 : 0; e_cn1 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("r0=%d/%s:%d r1=%d/%s:%d full=%d bad=%d/%s cn1=%d/%s:%d",
            r0, fe(e0, b1), sz == sz_full + 1,
            r1, fe(e1, b2), sz1 == sz_full + 1,
            r_full && sz_full > 0,
            r_bad, fe(e_bad, b3),
            r_cn1, fe(e_cn1, b4), sz_cn1 == sz_full + 1);
    }

    /* S129-WO-34: JobObject wrong cbLength, invalid LimitFlags, empty PID list, TerminateJobObject empty */
    if (CASE("S129-WO-34.job_object_assign_and_limits_validation")) {
        HANDLE hj = CreateJobObjectW(NULL, NULL);
        JOBOBJECT_BASIC_LIMIT_INFORMATION bli;
        JOBOBJECT_BASIC_PROCESS_ID_LIST plist;
        DWORD rl = 0, e_len, e_flg;
        int r_len, r_flg, r_pid, r_term;
        char b1[16], b2[16];

        memset(&bli, 0, sizeof bli);
        SetLastError(S129_SENT);
        r_len = SetInformationJobObject(hj, JobObjectExtendedLimitInformation, &bli, 8) ? 1 : 0;
        e_len = GetLastError();

        bli.LimitFlags = 0xFFFFFFFFu;
        SetLastError(S129_SENT);
        r_flg = SetInformationJobObject(hj, JobObjectBasicLimitInformation, &bli, sizeof bli) ? 1 : 0;
        e_flg = GetLastError();

        memset(&plist, 0xCC, sizeof plist);
        r_pid = QueryInformationJobObject(hj, JobObjectBasicProcessIdList, &plist, sizeof plist, &rl) ? 1 : 0;
        r_term = TerminateJobObject(hj, 42) ? 1 : 0;
        CloseHandle(hj);

        g_ret = 1; g_err = 0;
        ROW("len=%d/%s flg=%d/%s pid=%d:%lu/%lu term=%d",
            r_len, fe(e_len, b1), r_flg, fe(e_flg, b2),
            r_pid, (unsigned long)plist.NumberOfAssignedProcesses, (unsigned long)plist.NumberOfProcessIdsInList,
            r_term);
    }

    /* S129-WO-35: GetCurrentDirectoryW / GetTempPathW / GetSystemDirectoryW undersized & SetCurrentDirectoryW("") */
    if (CASE("S129-WO-35.get_temp_path_and_get_current_dir_edges")) {
        WCHAR buf[16];
        DWORD cd0, cd3, tp0, tp2, sd1, wd1;
        int scd_emp, cd_untouch, tp_untouch;
        DWORD e_scd;
        char b1[16];

        cd0 = GetCurrentDirectoryW(0, NULL);
        buf[0] = L'X'; buf[1] = L'Y'; buf[2] = 0;
        cd3 = GetCurrentDirectoryW(2, buf);
        cd_untouch = (buf[0] == L'X');

        tp0 = GetTempPathW(0, NULL);
        buf[0] = L'Z'; buf[1] = 0;
        tp2 = GetTempPathW(2, buf);
        tp_untouch = (buf[0] == L'Z');

        sd1 = GetSystemDirectoryW(buf, 1);
        wd1 = GetWindowsDirectoryW(buf, 1);

        SetLastError(S129_SENT); scd_emp = SetCurrentDirectoryW(L"") ? 1 : 0; e_scd = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("cd=%d:%d tp=%d:%d sd=%d wd=%d scd=%d/%s",
            cd0 > 2 && cd3 == cd0, cd_untouch,
            tp0 > 2 && tp2 == tp0, tp_untouch,
            sd1 > 2, wd1 > 2, scd_emp, fe(e_scd, b1));
    }

    /* S129-WO-36: Pipe handle with GetFileSizeEx, SetFilePointerEx, GetFileInformationByHandle, GetFinalPathNameByHandleW */
    if (CASE("S129-WO-36.pipe_filesize_seek_fileinfo_finalpath")) {
        HANDLE hr = NULL, hw = NULL;
        LARGE_INTEGER li, zero, np;
        BY_HANDLE_FILE_INFORMATION fi;
        WCHAR fp[MAX_PATH];
        DWORD e_sz, e_sk, e_fi, e_fp, e_bad, r_fp, sz_bad;
        int r_sz, r_sk, r_fi;
        char b1[16], b2[16], b3[16], b4[16], b5[16];

        CreatePipe(&hr, &hw, NULL, 0);
        li.QuadPart = -1; zero.QuadPart = 0; np.QuadPart = -1;
        SetLastError(S129_SENT); r_sz = GetFileSizeEx(hr, &li) ? 1 : 0; e_sz = GetLastError();
        SetLastError(S129_SENT); r_sk = SetFilePointerEx(hr, zero, &np, FILE_CURRENT) ? 1 : 0; e_sk = GetLastError();
        SetLastError(S129_SENT); r_fi = GetFileInformationByHandle(hr, &fi) ? 1 : 0; e_fi = GetLastError();
        SetLastError(S129_SENT); r_fp = GetFinalPathNameByHandleW(hr, fp, MAX_PATH, 0); e_fp = GetLastError();
        SetLastError(S129_SENT); sz_bad = GetFileSize(INVALID_HANDLE_VALUE, NULL); e_bad = GetLastError();
        CloseHandle(hr); CloseHandle(hw);

        g_ret = 1; g_err = 0;
        ROW("sz=%d/%s:%lld sk=%d/%s fi=%d/%s fp=%lu/%s bad=%d/%s",
            r_sz, fe(e_sz, b1), (long long)li.QuadPart,
            r_sk, fe(e_sk, b2), r_fi, fe(e_fi, b3),
            (unsigned long)r_fp, fe(e_fp, b4),
            sz_bad == INVALID_FILE_SIZE, fe(e_bad, b5));
    }
}

/* ============================================================================
 * GROUP 4: GDI Paths / Clipping / Transforms / Palettes / Bitmaps / Regions (WO-37..48)
 * ============================================================================ */

static void grp_wo_gdi(int arg)
{
    (void)arg;

    /* S129-WO-37: BeginPath/EndPath/GetPath/FlattenPath/WidenPath/StrokeAndFillPath empty vs open */
    if (CASE("S129-WO-37.gdi_path_empty_open_stroke_flatten_widen")) {
        HDC dc = CreateCompatibleDC(NULL);
        int gp0, ep0, gp_open, gp_emp, fl_emp, wd_emp, sf_emp, gp_tri, sf_tri, gp_aft;
        DWORD e_gp0, e_ep0, e_open, e_aft;
        char b1[16], b2[16], b3[16], b4[16];

        SetLastError(S129_SENT); gp0 = GetPath(dc, NULL, NULL, 0); e_gp0 = GetLastError();
        SetLastError(S129_SENT); ep0 = EndPath(dc) ? 1 : 0; e_ep0 = GetLastError();

        BeginPath(dc);
        SetLastError(S129_SENT); gp_open = GetPath(dc, NULL, NULL, 0); e_open = GetLastError();
        EndPath(dc);
        gp_emp = GetPath(dc, NULL, NULL, 0);
        fl_emp = FlattenPath(dc) ? 1 : 0;
        wd_emp = WidenPath(dc) ? 1 : 0;
        sf_emp = StrokeAndFillPath(dc) ? 1 : 0;

        BeginPath(dc);
        MoveToEx(dc, 0, 0, NULL);
        LineTo(dc, 10, 0);
        LineTo(dc, 10, 10);
        CloseFigure(dc);
        EndPath(dc);
        gp_tri = GetPath(dc, NULL, NULL, 0);
        sf_tri = StrokeAndFillPath(dc) ? 1 : 0;
        SetLastError(S129_SENT); gp_aft = GetPath(dc, NULL, NULL, 0); e_aft = GetLastError();

        DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("gp0=%d/%s ep0=%d/%s opn=%d/%s emp=%d:%d,%d,%d tri=%d:%d aft=%d/%s",
            gp0, fe(e_gp0, b1), ep0, fe(e_ep0, b2), gp_open, fe(e_open, b3),
            gp_emp, fl_emp, wd_emp, sf_emp, gp_tri, sf_tri, gp_aft, fe(e_aft, b4));
    }

    /* S129-WO-38: SetWorldTransform singular / GM_COMPATIBLE rejection / ModifyWorldTransform NULL MWT_IDENTITY */
    if (CASE("S129-WO-38.gdi_world_transform_singular_and_compatible")) {
        HDC dc = CreateCompatibleDC(NULL);
        XFORM ident = { 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f };
        XFORM sing  = { 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f };
        XFORM refl  = { -1.0f, 0.0f, 0.0f, 1.0f, 5.0f, 0.0f };
        int s_comp, m_comp, s_sing, s_refl, gm_nonid, m_id_nul, m_lm_nul, m_bad, gm_id;

        s_comp = SetWorldTransform(dc, &ident) ? 1 : 0;
        m_comp = ModifyWorldTransform(dc, NULL, MWT_IDENTITY) ? 1 : 0;

        SetGraphicsMode(dc, GM_ADVANCED);
        s_sing = SetWorldTransform(dc, &sing) ? 1 : 0;
        s_refl = SetWorldTransform(dc, &refl) ? 1 : 0;
        gm_nonid = SetGraphicsMode(dc, GM_COMPATIBLE);
        m_id_nul = ModifyWorldTransform(dc, NULL, MWT_IDENTITY) ? 1 : 0;
        m_lm_nul = ModifyWorldTransform(dc, NULL, MWT_LEFTMULTIPLY) ? 1 : 0;
        m_bad    = ModifyWorldTransform(dc, &ident, 99) ? 1 : 0;
        gm_id    = SetGraphicsMode(dc, GM_COMPATIBLE);

        DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("comp=%d,%d sing=%d refl=%d gmn=%d mid=%d mlm=%d mbad=%d gmi=%d",
            s_comp, m_comp, s_sing, s_refl, gm_nonid, m_id_nul, m_lm_nul, m_bad, gm_id);
    }

    /* S129-WO-39: CreatePalette palNumEntries=0, bad version, ResizePalette, Set/GetPaletteEntries range */
    if (CASE("S129-WO-39.gdi_palette_zero_entries_and_range")) {
        LOGPALETTE lp;
        HPALETTE hp0, hpbad;
        PALETTEENTRY pe[5];
        UINT g0, s_ov, g_oor, g_cnt, near_i;
        int r_rsz;

        memset(&lp, 0, sizeof lp);
        lp.palVersion = 0x0300; lp.palNumEntries = 0;
        hp0 = CreatePalette(&lp);
        lp.palVersion = 0x0200;
        hpbad = CreatePalette(&lp);

        memset(pe, 0, sizeof pe);
        pe[0].peRed = 255; pe[1].peGreen = 255;
        g0    = hp0 ? GetPaletteEntries(hp0, 0, 4, pe) : 99;
        r_rsz = hp0 ? (ResizePalette(hp0, 4) ? 1 : 0) : -1;
        s_ov  = hp0 ? SetPaletteEntries(hp0, 2, 5, pe) : 99;
        g_oor = hp0 ? GetPaletteEntries(hp0, 10, 4, pe) : 99;
        g_cnt = hp0 ? GetPaletteEntries(hp0, 0, 0, NULL) : 99;
        near_i = hp0 ? GetNearestPaletteIndex(hp0, RGB(255, 0, 0)) : 99;

        if (hp0) DeleteObject(hp0);
        if (hpbad) DeleteObject(hpbad);

        g_ret = 1; g_err = 0;
        ROW("hp0=%d bad=%d g0=%u rsz=%d sov=%u oor=%u cnt=%u near=%u",
            hp0 != NULL, hpbad != NULL, g0, r_rsz, s_ov, g_oor, g_cnt, near_i);
    }

    /* S129-WO-40: GetClipRgn none(0) vs set(1), SelectClipRgn(NULL), Exclude/Offset/IntersectClipRect */
    if (CASE("S129-WO-40.gdi_cliprgn_none_select_offset_exclude_intersect")) {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP hb = CreateCompatibleBitmap(dc, 100, 100);
        HBITMAP old = (HBITMAP)SelectObject(dc, hb);
        HRGN hr = CreateRectRgn(0, 0, 1, 1);
        RECT box;
        int g0, sel_n0, exc1, g1, off1, ic_ok, ic_dis, gbox, sel_n1, g2;

        g0 = GetClipRgn(dc, hr);
        sel_n0 = SelectClipRgn(dc, NULL);
        exc1 = ExcludeClipRect(dc, 0, 0, 10, 10);
        g1 = GetClipRgn(dc, hr);
        off1 = OffsetClipRgn(dc, 5, 5);
        ic_ok = IntersectClipRect(dc, 20, 20, 40, 40);
        ic_dis = IntersectClipRect(dc, 0, 0, 5, 5);
        gbox = GetClipBox(dc, &box);
        sel_n1 = SelectClipRgn(dc, NULL);
        g2 = GetClipRgn(dc, hr);

        SelectObject(dc, old);
        DeleteObject(hr); DeleteObject(hb); DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("g0=%d sn0=%d exc=%d g1=%d off=%d ic=%d,%d box=%d:%ld,%ld sn1=%d g2=%d",
            g0, sel_n0, exc1, g1, off1, ic_ok, ic_dis, gbox,
            (long)(box.right - box.left), (long)(box.bottom - box.top), sel_n1, g2);
    }

    /* S129-WO-41: CreateBitmap(0,0,1,1,NULL) 1x1 fallback, neg dims, odd bpp + GetDIBits biBitCount=0 info query */
    if (CASE("S129-WO-41.gdi_createbitmap_zero_neg_and_dibits_query")) {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP b00, b0n, bneg, bp0, bb0, bb3, b44;
        BITMAP bm00, bm3;
        BITMAPINFO bi;
        int r_dib, r_sd;

        b00  = CreateBitmap(0, 0, 1, 1, NULL);
        b0n  = CreateBitmap(0, 10, 1, 1, NULL);
        bneg = CreateBitmap(-5, 10, 1, 1, NULL);
        bp0  = CreateBitmap(10, 10, 0, 1, NULL);
        bb0  = CreateBitmap(10, 10, 1, 0, NULL);
        bb3  = CreateBitmap(10, 10, 1, 3, NULL);
        memset(&bm00, 0, sizeof bm00);
        memset(&bm3, 0, sizeof bm3);
        if (b00) GetObjectW(b00, sizeof bm00, &bm00);
        if (bb3) GetObjectW(bb3, sizeof bm3, &bm3);

        b44 = CreateBitmap(4, 4, 1, 32, NULL);
        memset(&bi, 0, sizeof bi);
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biBitCount = 0;
        r_dib = b44 ? GetDIBits(dc, b44, 0, 4, NULL, &bi, DIB_RGB_COLORS) : 0;
        r_sd  = SetDIBitsToDevice(dc, 0, 0, 4, 4, 0, 0, 0, 4, NULL, &bi, DIB_RGB_COLORS);

        if (b00) DeleteObject(b00);
        if (b0n) DeleteObject(b0n);
        if (bneg) DeleteObject(bneg);
        if (bp0) DeleteObject(bp0);
        if (bb0) DeleteObject(bb0);
        if (bb3) DeleteObject(bb3);
        if (b44) DeleteObject(b44);
        DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("b00=%d:%ldx%ld/%u b0n=%d neg=%d p0=%d b0=%d b3=%d:%u dib=%d:%ldx%ld/%u sd=%d",
            b00 != NULL, (long)bm00.bmWidth, (long)bm00.bmHeight, (unsigned)bm00.bmBitsPixel,
            b0n != NULL, bneg != NULL, bp0 != NULL, bb0 != NULL,
            bb3 != NULL, (unsigned)bm3.bmBitsPixel,
            r_dib != 0, (long)bi.bmiHeader.biWidth, (long)bi.bmiHeader.biHeight,
            (unsigned)bi.bmiHeader.biBitCount, r_sd);
    }

    /* S129-WO-42: Region EqualRgn/PtInRegion/RectInRegion/OffsetRgn/CombineRgn edges */
    if (CASE("S129-WO-42.gdi_region_ext_combine_equal_ptin_rectin")) {
        HRGN e1 = CreateRectRgn(0, 0, 0, 0);
        HRGN e2 = CreateRectRgn(5, 5, 5, 5);
        HRGN r  = CreateRectRgn(0, 0, 10, 10);
        HRGN d  = CreateRectRgn(0, 0, 1, 1);
        RECT touch = { 10, 0, 20, 10 };
        RECT inv   = { 10, 10, 0, 0 };
        int eq_e, pt_in, pt_edge, rc_touch, rc_inv, off_e, c_diff, c_copy, c_and_n;

        eq_e    = EqualRgn(e1, e2) ? 1 : 0;
        pt_in   = PtInRegion(r, 0, 0) ? 1 : 0;
        pt_edge = PtInRegion(r, 10, 10) ? 1 : 0;
        rc_touch = RectInRegion(r, &touch) ? 1 : 0;
        rc_inv   = RectInRegion(r, &inv) ? 1 : 0;
        off_e   = OffsetRgn(e1, 5, 5);
        c_diff  = CombineRgn(d, r, r, RGN_DIFF);
        c_copy  = CombineRgn(d, r, NULL, RGN_COPY);
        c_and_n = CombineRgn(d, r, NULL, RGN_AND);

        DeleteObject(e1); DeleteObject(e2); DeleteObject(r); DeleteObject(d);

        g_ret = 1; g_err = 0;
        ROW("eq=%d pt=%d,%d rc=%d,%d off=%d comb=%d,%d,%d",
            eq_e, pt_in, pt_edge, rc_touch, rc_inv, off_e, c_diff, c_copy, c_and_n);
    }

    /* S129-WO-43: Default DC attributes + invalid setter return values */
    if (CASE("S129-WO-43.gdi_text_align_bkmode_rop2_poly_fillmode")) {
        HDC dc = CreateCompatibleDC(NULL);
        UINT ta = GetTextAlign(dc);
        int bk = GetBkMode(dc), rop = GetROP2(dc), pf = GetPolyFillMode(dc);
        int sb = GetStretchBltMode(dc), mm = GetMapMode(dc), ad = GetArcDirection(dc);
        COLORREF bkc = GetBkColor(dc), tc = GetTextColor(dc);
        int s_bk, s_rop0, s_rop17, s_pf, s_sb, s_mm;

        s_bk    = SetBkMode(dc, 99);
        s_rop0  = SetROP2(dc, 0);
        s_rop17 = SetROP2(dc, 17);
        s_pf    = SetPolyFillMode(dc, 99);
        s_sb    = SetStretchBltMode(dc, 99);
        s_mm    = SetMapMode(dc, 99);

        DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("def=%u,%d,%d,%d,%d,%d,%d:%06lX,%06lX inv=%d,%d,%d,%d,%d,%d",
            ta, bk, rop, pf, sb, mm, ad, (unsigned long)bkc, (unsigned long)tc,
            s_bk, s_rop0, s_rop17, s_pf, s_sb, s_mm);
    }

    /* S129-WO-44: Window/Viewport extents in MM_TEXT vs MM_ANISOTROPIC + div-by-zero ScaleWindowExtEx */
    if (CASE("S129-WO-44.gdi_viewport_window_org_ext_scale")) {
        HDC dc = CreateCompatibleDC(NULL);
        SIZE old = { -1, -1 };
        POINT pt = { 10, 20 };
        int sw_txt, sv_txt, sw_0, sc_z, sw_ok, sv_ok;

        sw_txt = SetWindowExtEx(dc, 100, 100, &old) ? 1 : 0;
        sv_txt = SetViewportExtEx(dc, 200, 200, &old) ? 1 : 0;
        SetMapMode(dc, MM_ANISOTROPIC);
        sw_0  = SetWindowExtEx(dc, 0, 100, &old) ? 1 : 0;
        sw_ok = SetWindowExtEx(dc, 10, 10, &old) ? 1 : 0;
        sv_ok = SetViewportExtEx(dc, 20, 40, &old) ? 1 : 0;
        sc_z  = ScaleWindowExtEx(dc, 2, 0, 1, 1, &old) ? 1 : 0;
        OffsetWindowOrgEx(dc, 5, 5, NULL);
        LPtoDP(dc, &pt, 1);

        DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("txt=%d,%d z=%d,%d ok=%d,%d dp=%ld,%ld",
            sw_txt, sv_txt, sw_0, sc_z, sw_ok, sv_ok, (long)pt.x, (long)pt.y);
    }

    /* S129-WO-45: GetObjectType across all GDI types + GetCurrentObject(OBJ_REGION/99) */
    if (CASE("S129-WO-45.gdi_get_object_type_and_current_object")) {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP hb = CreateCompatibleBitmap(dc, 2, 2);
        HBRUSH hbr = CreateSolidBrush(RGB(1, 2, 3));
        HPEN hp = CreatePen(PS_SOLID, 1, RGB(4, 5, 6));
        LOGBRUSH lb = { BS_SOLID, RGB(4, 5, 6), 0 };
        HPEN hep = ExtCreatePen(PS_GEOMETRIC | PS_SOLID, 2, &lb, 0, NULL);
        HRGN hr = CreateRectRgn(0, 0, 2, 2);
        DWORD t_dc, t_hb, t_hbr, t_hp, t_hep, t_hr, t_nul, t_del;
        HGDIOBJ c_bmp, c_rgn, c_99;
        DWORD e_rgn;
        char b1[16];

        t_dc  = GetObjectType(dc);
        t_hb  = GetObjectType(hb);
        t_hbr = GetObjectType(hbr);
        t_hp  = GetObjectType(hp);
        t_hep = GetObjectType(hep);
        t_hr  = GetObjectType(hr);
        t_nul = GetObjectType(NULL);
        DeleteObject(hr);
        t_del = GetObjectType(hr);

        c_bmp = GetCurrentObject(dc, OBJ_BITMAP);
        SetLastError(S129_SENT); c_rgn = GetCurrentObject(dc, OBJ_REGION); e_rgn = GetLastError();
        c_99  = GetCurrentObject(dc, 99);

        DeleteObject(hep); DeleteObject(hp); DeleteObject(hbr); DeleteObject(hb); DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("t=%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu cur=%d,%d/%s,%d",
            (unsigned long)t_dc, (unsigned long)t_hb, (unsigned long)t_hbr,
            (unsigned long)t_hp, (unsigned long)t_hep, (unsigned long)t_hr,
            (unsigned long)t_nul, (unsigned long)t_del,
            c_bmp != NULL, c_rgn != NULL, fe(e_rgn, b1), c_99 != NULL);
    }

    /* S129-WO-46: CreateBrushIndirect BS_NULL/BS_HATCHED bad hatch, CreatePatternBrush copy, DeleteObject(stock) */
    if (CASE("S129-WO-46.gdi_create_solid_pattern_brush_and_logbrush")) {
        LOGBRUSH lb_n = { BS_NULL, 0, 0 };
        LOGBRUSH lb_h = { BS_HATCHED, RGB(10, 20, 30), 99 };
        LOGBRUSH out;
        HBRUSH bn = CreateBrushIndirect(&lb_n);
        HBRUSH bh = CreateBrushIndirect(&lb_h);
        HBITMAP hb = CreateBitmap(2, 2, 1, 1, NULL);
        HBRUSH bp = CreatePatternBrush(hb);
        HGDIOBJ st_ok = GetStockObject(WHITE_BRUSH);
        HGDIOBJ st_bad;
        int g_sz, del_st, st_still, bp_ok;
        DWORD e_st;
        char b1[16];

        DeleteObject(hb);
        memset(&out, 0, sizeof out);
        g_sz = bn ? GetObjectW(bn, sizeof out, &out) : 0;
        bp_ok = (bp && GetObjectType(bp) == OBJ_BRUSH);
        SetLastError(S129_SENT); st_bad = GetStockObject(999); e_st = GetLastError();
        del_st = DeleteObject(st_ok) ? 1 : 0;
        st_still = (GetObjectType(st_ok) == OBJ_BRUSH);

        if (bn) DeleteObject(bn);
        if (bh) DeleteObject(bh);
        if (bp) DeleteObject(bp);

        g_ret = 1; g_err = 0;
        ROW("bn=%d:%d/%u bh=%d bp=%d stbad=%d/%s delst=%d/%d",
            bn != NULL, g_sz, out.lbStyle, bh != NULL, bp_ok,
            st_bad != NULL, fe(e_st, b1), del_st, st_still);
    }

    /* S129-WO-47: Default LOGFONT, GetTextFaceW 0/trunc, GetTextMetricsW, GetCharWidth32W inverted range */
    if (CASE("S129-WO-47.gdi_font_charset_pitch_textmetrics_kerning")) {
        HDC dc = CreateCompatibleDC(NULL);
        LOGFONTW lf;
        HFONT hf, old;
        WCHAR face[64], f2[2];
        TEXTMETRICW tm;
        int n0, n2, r_tm, w_ok, w_inv, cw = -1;

        memset(&lf, 0, sizeof lf);
        hf = CreateFontIndirectW(&lf);
        old = (HFONT)SelectObject(dc, hf);
        n0 = GetTextFaceW(dc, 0, NULL);
        GetTextFaceW(dc, 64, face);
        f2[0] = L'Q'; f2[1] = L'Q';
        n2 = GetTextFaceW(dc, 2, f2);
        memset(&tm, 0, sizeof tm);
        r_tm = GetTextMetricsW(dc, &tm) ? 1 : 0;
        w_ok  = GetCharWidth32W(dc, L'A', L'A', &cw) ? 1 : 0;
        w_inv = GetCharWidth32W(dc, L'Z', L'A', &cw) ? 1 : 0;

        SelectObject(dc, old);
        DeleteObject(hf); DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("hf=%d n0=%d n2=%d:%d tm=%d:%d cw=%d:%d,%d",
            hf != NULL, n0 > 1, n2, f2[1] == 0,
            r_tm, tm.tmHeight > 0 && tm.tmAveCharWidth > 0, w_ok, cw > 0, w_inv);
    }

    /* S129-WO-48: 4x4 32-bit DIBSection GetPixel OOB CLR_INVALID, SetPixelV, BitBlt WHITENESS/DSTINVERT, PatBlt */
    if (CASE("S129-WO-48.gdi_pixel_dib_bitblt_stretchblt_rop")) {
        HDC dc = CreateCompatibleDC(NULL);
        BITMAPINFO bi;
        DWORD *bits = NULL;
        HBITMAP hb, old;
        COLORREF p_in, p_neg, p_oob, p_set, p_wh, p_inv, p_pat;

        memset(&bi, 0, sizeof bi);
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = 4;
        bi.bmiHeader.biHeight = -4;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        hb = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
        old = (HBITMAP)SelectObject(dc, hb);

        if (bits) bits[2 * 4 + 1] = 0x00FF0000u; /* RGB(255,0,0) in BGRA -> x=1,y=2 */
        p_in  = GetPixel(dc, 1, 2);
        p_neg = GetPixel(dc, -1, 0);
        p_oob = GetPixel(dc, 4, 0);
        SetPixelV(dc, 2, 2, RGB(0, 255, 0));
        p_set = GetPixel(dc, 2, 2);
        BitBlt(dc, 0, 0, 4, 4, NULL, 0, 0, WHITENESS);
        p_wh  = GetPixel(dc, 0, 0);
        BitBlt(dc, 0, 0, 4, 4, NULL, 0, 0, DSTINVERT);
        p_inv = GetPixel(dc, 0, 0);
        SelectObject(dc, GetStockObject(DC_BRUSH));
        SetDCBrushColor(dc, RGB(12, 34, 56));
        PatBlt(dc, 0, 0, 4, 4, PATCOPY);
        p_pat = GetPixel(dc, 1, 1);

        SelectObject(dc, old);
        DeleteObject(hb); DeleteDC(dc);

        g_ret = 1; g_err = 0;
        ROW("in=%06lX neg=%08lX oob=%08lX set=%06lX wh=%06lX inv=%06lX pat=%06lX",
            (unsigned long)p_in, (unsigned long)p_neg, (unsigned long)p_oob,
            (unsigned long)p_set, (unsigned long)p_wh, (unsigned long)p_inv, (unsigned long)p_pat);
    }
}

/* ============================================================================
 * GROUP 5: User32 / Input / Caret / Cursor / Icon / Accel / Monitors / Placement (WO-49..60)
 * ============================================================================ */

static const WCHAR S129_CLS[] = L"S129ProbeWndCls";

static void ensure_s129_class(void)
{
    static int done = 0;
    WNDCLASSW wc;
    if (done) return;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = S129_CLS;
    RegisterClassW(&wc);
    done = 1;
}

static void grp_wo_user32(int arg)
{
    (void)arg;
    ensure_s129_class();

    /* S129-WO-49: CreateAcceleratorTableW(NULL, 0) / count=0 / neg + CopyAcceleratorTableW(h, NULL, 0/100) */
    if (CASE("S129-WO-49.u32_accel_null_zero_and_copy_count")) {
        ACCEL a[2] = { { FVIRTKEY, 'A', 101 }, { FVIRTKEY | FCONTROL, 'B', 102 } };
        HACCEL h_n0, h_a0, h_neg, h_ok;
        int c0, c100, cnul, dnul;
        DWORD e_n0, e_neg, e_cnul, e_dnul;
        char b1[16], b2[16], b3[16], b4[16];

        SetLastError(S129_SENT); h_n0  = CreateAcceleratorTableW(NULL, 0); e_n0 = GetLastError();
        h_a0  = CreateAcceleratorTableW(a, 0);
        SetLastError(S129_SENT); h_neg = CreateAcceleratorTableW(a, -1); e_neg = GetLastError();
        h_ok  = CreateAcceleratorTableW(a, 2);

        c0   = h_ok ? CopyAcceleratorTableW(h_ok, NULL, 0) : -1;
        c100 = h_ok ? CopyAcceleratorTableW(h_ok, NULL, 100) : -1;
        SetLastError(S129_SENT); cnul = CopyAcceleratorTableW(NULL, NULL, 0); e_cnul = GetLastError();
        SetLastError(S129_SENT); dnul = DestroyAcceleratorTable(NULL) ? 1 : 0; e_dnul = GetLastError();

        if (h_n0) DestroyAcceleratorTable(h_n0);
        if (h_a0) DestroyAcceleratorTable(h_a0);
        if (h_neg) DestroyAcceleratorTable(h_neg);
        if (h_ok) DestroyAcceleratorTable(h_ok);

        g_ret = 1; g_err = 0;
        ROW("n0=%d/%s a0=%d neg=%d/%s ok=%d c=%d,%d cnul=%d/%s dnul=%d/%s",
            h_n0 != NULL, fe(e_n0, b1), h_a0 != NULL, h_neg != NULL, fe(e_neg, b2),
            h_ok != NULL, c0, c100, cnul, fe(e_cnul, b3), dnul, fe(e_dnul, b4));
    }

    /* S129-WO-50: CreateIconIndirect hbmMask=NULL vs mono icon vs cursor hotspot + CopyImage 0x0/LR_COPYRETURNORG */
    if (CASE("S129-WO-50.u32_icon_indirect_null_mask_and_copyimage")) {
        ICONINFO ii, out;
        HBITMAP mask = CreateBitmap(16, 32, 1, 1, NULL);
        HBITMAP bmp8 = CreateBitmap(8, 6, 1, 32, NULL);
        HICON i_nm, i_mo, i_cur;
        HANDLE cp_b, cp_n, cp_org, cp_bad;
        BITMAP bm;
        DWORD e_nm, e_cpn, e_bad;
        char b1[16], b2[16], b3[16];

        memset(&ii, 0, sizeof ii);
        ii.fIcon = TRUE;
        SetLastError(S129_SENT); i_nm = CreateIconIndirect(&ii); e_nm = GetLastError();

        ii.hbmMask = mask;
        i_mo = CreateIconIndirect(&ii);

        ii.fIcon = FALSE; ii.xHotspot = 3; ii.yHotspot = 7;
        i_cur = CreateIconIndirect(&ii);
        memset(&out, 0, sizeof out);
        if (i_cur && GetIconInfo(i_cur, &out)) {
            if (out.hbmMask) DeleteObject(out.hbmMask);
            if (out.hbmColor) DeleteObject(out.hbmColor);
        }

        cp_b = CopyImage(bmp8, IMAGE_BITMAP, 0, 0, 0);
        memset(&bm, 0, sizeof bm);
        if (cp_b) GetObjectW(cp_b, sizeof bm, &bm);
        SetLastError(S129_SENT); cp_n = CopyImage(NULL, IMAGE_BITMAP, 0, 0, 0); e_cpn = GetLastError();
        cp_org = i_mo ? CopyImage(i_mo, IMAGE_ICON, 0, 0, LR_COPYRETURNORG) : NULL;
        SetLastError(S129_SENT); cp_bad = CopyImage(bmp8, 99, 0, 0, 0); e_bad = GetLastError();

        if (cp_b) DeleteObject(cp_b);
        if (cp_org && cp_org != i_mo) DestroyIcon((HICON)cp_org);
        if (i_nm) DestroyIcon(i_nm);
        if (i_mo) DestroyIcon(i_mo);
        if (i_cur) DestroyIcon(i_cur);
        DeleteObject(mask); DeleteObject(bmp8);

        g_ret = 1; g_err = 0;
        ROW("nm=%d/%s mo=%d cur=%d:%lu,%lu cpb=%d:%ldx%ld cpn=%d/%s org=%d bad=%d/%s",
            i_nm != NULL, fe(e_nm, b1), i_mo != NULL,
            i_cur != NULL && !out.fIcon, (unsigned long)out.xHotspot, (unsigned long)out.yHotspot,
            cp_b != NULL, (long)bm.bmWidth, (long)bm.bmHeight,
            cp_n != NULL, fe(e_cpn, b2), cp_org == i_mo, cp_bad != NULL, fe(e_bad, b3));
    }

    /* S129-WO-51: Get/SetWindowPlacement bad length + SetWindowPos/MoveWindow invalid HWND & hWndInsertAfter */
    if (CASE("S129-WO-51.u32_window_placement_bad_length_and_pos")) {
        HWND hw = CreateWindowExW(0, S129_CLS, L"wp", WS_OVERLAPPEDWINDOW, 10, 10, 100, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
        HWND bad = (HWND)(ULONG_PTR)0x123456u;
        WINDOWPLACEMENT wp;
        int g0, gm1, s0, gbad, swp_b, mv_b, swp_ia, swp_noz;
        DWORD e_g0, e_s0, e_gb, e_swpb, e_mvb, e_ia;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16];

        memset(&wp, 0, sizeof wp); wp.length = 0;
        SetLastError(S129_SENT); g0 = GetWindowPlacement(hw, &wp) ? 1 : 0; e_g0 = GetLastError();
        wp.length = sizeof(wp) - 1;
        gm1 = GetWindowPlacement(hw, &wp) ? 1 : 0;
        wp.length = sizeof(wp);
        GetWindowPlacement(hw, &wp);
        wp.length = 0;
        SetLastError(S129_SENT); s0 = SetWindowPlacement(hw, &wp) ? 1 : 0; e_s0 = GetLastError();
        wp.length = sizeof(wp);
        SetLastError(S129_SENT); gbad = GetWindowPlacement(bad, &wp) ? 1 : 0; e_gb = GetLastError();

        SetLastError(S129_SENT); swp_b = SetWindowPos(bad, NULL, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE) ? 1 : 0; e_swpb = GetLastError();
        SetLastError(S129_SENT); mv_b  = MoveWindow(bad, 0, 0, 10, 10, FALSE) ? 1 : 0; e_mvb = GetLastError();
        SetLastError(S129_SENT); swp_ia = SetWindowPos(hw, bad, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE) ? 1 : 0; e_ia = GetLastError();
        swp_noz = SetWindowPos(hw, bad, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER) ? 1 : 0;

        DestroyWindow(hw);

        g_ret = 1; g_err = 0;
        ROW("g0=%d/%s gm1=%d s0=%d/%s gb=%d/%s swpb=%d/%s mvb=%d/%s ia=%d/%s noz=%d",
            g0, fe(e_g0, b1), gm1, s0, fe(e_s0, b2), gbad, fe(e_gb, b3),
            swp_b, fe(e_swpb, b4), mv_b, fe(e_mvb, b5), swp_ia, fe(e_ia, b6), swp_noz);
    }

    /* S129-WO-52: LastError preservation for IsWindow/Visible/Enabled/Iconic/Zoomed/Unicode/Child on invalid HWND */
    if (CASE("S129-WO-52.u32_hwnd_state_queries_invalid_lasterr")) {
        HWND hw = CreateWindowExW(0, S129_CLS, L"st", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, GetModuleHandleW(NULL), NULL);
        HWND bad = (HWND)(ULONG_PTR)0x123456u;
        int r_w, r_v, r_e, r_i, r_z, r_u, r_c1, r_c2;
        DWORD ew, ev, ee, ei, ez, eu, ec1, ec2;
        char b1[16], b2[16], b3[16], b4[16], b5[16], b6[16], b7[16], b8[16];

        SetLastError(S129_SENT); r_w  = IsWindow(bad) ? 1 : 0; ew = GetLastError();
        SetLastError(S129_SENT); r_v  = IsWindowVisible(bad) ? 1 : 0; ev = GetLastError();
        SetLastError(S129_SENT); r_e  = IsWindowEnabled(bad) ? 1 : 0; ee = GetLastError();
        SetLastError(S129_SENT); r_i  = IsIconic(bad) ? 1 : 0; ei = GetLastError();
        SetLastError(S129_SENT); r_z  = IsZoomed(bad) ? 1 : 0; ez = GetLastError();
        SetLastError(S129_SENT); r_u  = IsWindowUnicode(bad) ? 1 : 0; eu = GetLastError();
        SetLastError(S129_SENT); r_c1 = IsChild(bad, hw) ? 1 : 0; ec1 = GetLastError();
        SetLastError(S129_SENT); r_c2 = IsChild(hw, bad) ? 1 : 0; ec2 = GetLastError();

        DestroyWindow(hw);

        g_ret = 1; g_err = 0;
        ROW("w=%d/%s v=%d/%s e=%d/%s i=%d/%s z=%d/%s u=%d/%s c1=%d/%s c2=%d/%s",
            r_w, fe(ew, b1), r_v, fe(ev, b2), r_e, fe(ee, b3), r_i, fe(ei, b4),
            r_z, fe(ez, b5), r_u, fe(eu, b6), r_c1, fe(ec1, b7), r_c2, fe(ec2, b8));
    }

    /* S129-WO-53: GetParent vs GetAncestor(GA_PARENT/GA_ROOT/GA_ROOTOWNER) on desk/top/owned/child/grandchild */
    if (CASE("S129-WO-53.u32_parent_vs_getancestor_hierarchy")) {
        HINSTANCE hi = GetModuleHandleW(NULL);
        HWND desk = GetDesktopWindow();
        HWND top  = CreateWindowExW(0, S129_CLS, L"top", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, hi, NULL);
        HWND own  = CreateWindowExW(0, S129_CLS, L"own", WS_POPUP, 0, 0, 80, 80, top, NULL, hi, NULL);
        HWND chd  = CreateWindowExW(0, S129_CLS, L"chd", WS_CHILD, 0, 0, 40, 40, own, NULL, hi, NULL);
        HWND gch  = CreateWindowExW(0, S129_CLS, L"gch", WS_CHILD, 0, 0, 20, 20, chd, NULL, hi, NULL);
        HWND bad_a;
        DWORD e_ba;
        char b1[16];
        int id_d = 0, id_t = 0, id_o = 0, id_c = 0, id_g = 0;

        /* Encode relationships as compact bitmasks:
           0=NULL, 1=desk, 2=top, 3=own, 4=chd, 5=gch, 9=other */
#define WTAG(h) ((h)==NULL?0:(h)==desk?1:(h)==top?2:(h)==own?3:(h)==chd?4:(h)==gch?5:9)
        id_d = WTAG(GetParent(desk))*1000 + WTAG(GetAncestor(desk, GA_PARENT))*100 + WTAG(GetAncestor(desk, GA_ROOT))*10 + WTAG(GetAncestor(desk, GA_ROOTOWNER));
        id_t = WTAG(GetParent(top))*1000  + WTAG(GetAncestor(top, GA_PARENT))*100  + WTAG(GetAncestor(top, GA_ROOT))*10  + WTAG(GetAncestor(top, GA_ROOTOWNER));
        id_o = WTAG(GetParent(own))*1000  + WTAG(GetAncestor(own, GA_PARENT))*100  + WTAG(GetAncestor(own, GA_ROOT))*10  + WTAG(GetAncestor(own, GA_ROOTOWNER));
        id_c = WTAG(GetParent(chd))*1000  + WTAG(GetAncestor(chd, GA_PARENT))*100  + WTAG(GetAncestor(chd, GA_ROOT))*10  + WTAG(GetAncestor(chd, GA_ROOTOWNER));
        id_g = WTAG(GetParent(gch))*1000  + WTAG(GetAncestor(gch, GA_PARENT))*100  + WTAG(GetAncestor(gch, GA_ROOT))*10  + WTAG(GetAncestor(gch, GA_ROOTOWNER));
        SetLastError(S129_SENT); bad_a = GetAncestor(top, 99); e_ba = GetLastError();
#undef WTAG

        DestroyWindow(gch); DestroyWindow(chd); DestroyWindow(own); DestroyWindow(top);

        g_ret = 1; g_err = 0;
        ROW("d=%04d t=%04d o=%04d c=%04d g=%04d bad=%d/%s",
            id_d, id_t, id_o, id_c, id_g, bad_a != NULL, fe(e_ba, b1));
    }

    /* S129-WO-54: MapWindowPoints cPoints=0, NULL pts w/ 0, invalid from/to HWND, desktop identity */
    if (CASE("S129-WO-54.u32_mapwindowpoints_cpoints0_and_invalid")) {
        HWND hw = CreateWindowExW(0, S129_CLS, L"mw", WS_OVERLAPPEDWINDOW, 10, 20, 80, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
        HWND bad = (HWND)(ULONG_PTR)0x123456u;
        POINT pt = { 7, 9 };
        int r0, rn0, rb1, rb2, rid;
        DWORD e0, en0, eb1, eb2;
        char b1[16], b2[16], b3[16], b4[16];

        SetLastError(S129_SENT); r0  = MapWindowPoints(hw, HWND_DESKTOP, &pt, 0); e0 = GetLastError();
        SetLastError(S129_SENT); rn0 = MapWindowPoints(hw, HWND_DESKTOP, NULL, 0); en0 = GetLastError();
        SetLastError(S129_SENT); rb1 = MapWindowPoints(bad, hw, &pt, 1); eb1 = GetLastError();
        SetLastError(S129_SENT); rb2 = MapWindowPoints(hw, bad, &pt, 1); eb2 = GetLastError();
        rid = MapWindowPoints(HWND_DESKTOP, HWND_DESKTOP, &pt, 1);

        DestroyWindow(hw);

        g_ret = 1; g_err = 0;
        ROW("r0=%d/%s rn0=%d/%s rb1=%d/%s rb2=%d/%s id=%d:%ld,%ld",
            r0, fe(e0, b1), rn0, fe(en0, b2), rb1, fe(eb1, b3), rb2, fe(eb2, b4),
            rid, (long)pt.x, (long)pt.y);
    }

    /* S129-WO-55: GetKeyboardState, GetKeyNameTextW scancode 0/A/size0, VkKeyScanExW ASCII & unmappable U+2603 */
    if (CASE("S129-WO-55.u32_kbd_state_keynametext_vkkeyscanex")) {
        BYTE ks[256];
        WCHAR kn[32];
        HKL hkl = LoadKeyboardLayoutW(L"00000409", 0);
        int r_ks, k0, kA, kA0;
        SHORT vk_a, vk_A, vk_snow, vk_snow2;
        char kA_a[16];

        memset(ks, 0, sizeof ks);
        r_ks = GetKeyboardState(ks) ? 1 : 0;
        k0   = GetKeyNameTextW(0, kn, 32);
        kn[0] = 0;
        kA   = GetKeyNameTextW(0x001E0000, kn, 32);
        w2a(kn, kA_a, sizeof kA_a);
        kA0  = GetKeyNameTextW(0x001E0000, kn, 0);
        vk_a = VkKeyScanExW(L'a', hkl);
        vk_A = VkKeyScanExW(L'A', hkl);
        vk_snow  = VkKeyScanExW(0x2603, hkl);
        vk_snow2 = VkKeyScanW(0x2603);

        g_ret = 1; g_err = 0;
        ROW("ks=%d k0=%d kA=%d:%s kA0=%d vk=%04X,%04X,%04X,%04X",
            r_ks, k0, kA > 0, kA_a, kA0,
            (unsigned)(USHORT)vk_a, (unsigned)(USHORT)vk_A,
            (unsigned)(USHORT)vk_snow, (unsigned)(USHORT)vk_snow2);
    }

    /* S129-WO-56: MonitorFromPoint/Rect/Window far offscreen + invalid flags + GetMonitorInfoW cbSize=0 */
    if (CASE("S129-WO-56.u32_monitor_far_offscreen_and_flags")) {
        POINT farpt = { -99999, -99999 };
        RECT  farrc = { -99999, -99999, -99990, -99990 };
        HWND  bad   = (HWND)(ULONG_PTR)0x123456u;
        HMONITOR mp_n, mp_p, mp_r, mp_99, mr_n, mr_p, mw_n, mw_p;
        MONITORINFOEXW mi;
        int mi0, mi1, mi2;
        DWORD e_99;
        char b1[16];

        mp_n  = MonitorFromPoint(farpt, MONITOR_DEFAULTTONULL);
        mp_p  = MonitorFromPoint(farpt, MONITOR_DEFAULTTOPRIMARY);
        mp_r  = MonitorFromPoint(farpt, MONITOR_DEFAULTTONEAREST);
        SetLastError(S129_SENT); mp_99 = MonitorFromPoint(farpt, 99); e_99 = GetLastError();
        mr_n  = MonitorFromRect(&farrc, MONITOR_DEFAULTTONULL);
        mr_p  = MonitorFromRect(&farrc, MONITOR_DEFAULTTOPRIMARY);
        mw_n  = MonitorFromWindow(bad, MONITOR_DEFAULTTONULL);
        mw_p  = MonitorFromWindow(bad, MONITOR_DEFAULTTOPRIMARY);

        memset(&mi, 0, sizeof mi);
        mi.cbSize = 0;
        mi0 = mp_p ? (GetMonitorInfoW(mp_p, (LPMONITORINFO)&mi) ? 1 : 0) : -1;
        mi.cbSize = sizeof(MONITORINFO);
        mi1 = mp_p ? (GetMonitorInfoW(mp_p, (LPMONITORINFO)&mi) ? 1 : 0) : -1;
        mi.cbSize = sizeof(MONITORINFOEXW);
        mi2 = mp_p ? (GetMonitorInfoW(mp_p, (LPMONITORINFO)&mi) ? 1 : 0) : -1;

        g_ret = 1; g_err = 0;
        ROW("pt=%d,%d,%d,%d/%s rc=%d,%d mw=%d,%d mi=%d,%d,%d",
            mp_n != NULL, mp_p != NULL, mp_r != NULL, mp_99 != NULL, fe(e_99, b1),
            mr_n != NULL, mr_p != NULL, mw_n != NULL, mw_p != NULL, mi0, mi1, mi2);
    }

    /* S129-WO-57: GetSystemMetrics(-1/9999) LastError + GetWindowRect/GetClientRect invalid HWND */
    if (CASE("S129-WO-57.u32_system_metrics_and_getwindowrect_client")) {
        HWND hw = CreateWindowExW(0, S129_CLS, L"sm", WS_OVERLAPPEDWINDOW, 0, 0, 120, 90, NULL, NULL, GetModuleHandleW(NULL), NULL);
        HWND bad = (HWND)(ULONG_PTR)0x123456u;
        RECT rc;
        int sm_m1, sm_hi, wr_b, cr_b, cr_ok;
        DWORD e_m1, e_wr, e_cr;
        char b1[16], b2[16], b3[16];

        SetLastError(S129_SENT); sm_m1 = GetSystemMetrics(-1); e_m1 = GetLastError();
        sm_hi = GetSystemMetrics(9999);
        SetLastError(S129_SENT); wr_b = GetWindowRect(bad, &rc) ? 1 : 0; e_wr = GetLastError();
        SetLastError(S129_SENT); cr_b = GetClientRect(bad, &rc) ? 1 : 0; e_cr = GetLastError();
        cr_ok = GetClientRect(hw, &rc) ? 1 : 0;
        cr_ok = (cr_ok << 1) | (rc.left == 0 && rc.top == 0);

        DestroyWindow(hw);

        g_ret = 1; g_err = 0;
        ROW("cx=%d cy=%d cm=%d m1=%d/%s hi=%d wrb=%d/%s crb=%d/%s cr=%d",
            GetSystemMetrics(SM_CXSCREEN) > 0, GetSystemMetrics(SM_CYSCREEN) > 0,
            GetSystemMetrics(SM_CMONITORS) >= 1,
            sm_m1, fe(e_m1, b1), sm_hi, wr_b, fe(e_wr, b2), cr_b, fe(e_cr, b3), cr_ok);
    }

    /* S129-WO-58: Set/GetWindowLongPtrW GWLP_USERDATA LastError clearing, bad index 999 (1413), bad HWND (1400) */
    if (CASE("S129-WO-58.u32_window_long_ptr_invalid_and_userdata")) {
        HWND hw = CreateWindowExW(0, S129_CLS, L"wl", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, GetModuleHandleW(NULL), NULL);
        HWND bad = (HWND)(ULONG_PTR)0x123456u;
        LONG_PTR r_set, r_get, r_sbad, r_gbad, r_bh;
        DWORD e_set, e_sbad, e_gbad, e_bh;
        char b1[16], b2[16], b3[16], b4[16];

        SetLastError(S129_SENT); r_set = SetWindowLongPtrW(hw, GWLP_USERDATA, 0x12345); e_set = GetLastError();
        r_get = GetWindowLongPtrW(hw, GWLP_USERDATA);
        SetLastError(S129_SENT); r_sbad = SetWindowLongPtrW(hw, 999, 1); e_sbad = GetLastError();
        SetLastError(S129_SENT); r_gbad = GetWindowLongPtrW(hw, 999); e_gbad = GetLastError();
        SetLastError(S129_SENT); r_bh   = GetWindowLongPtrW(bad, GWL_STYLE); e_bh = GetLastError();

        DestroyWindow(hw);

        g_ret = 1; g_err = 0;
        ROW("set=%ld/%s get=%lX sbad=%ld/%s gbad=%ld/%s bh=%ld/%s",
            (long)r_set, fe(e_set, b1), (unsigned long)r_get,
            (long)r_sbad, fe(e_sbad, b2), (long)r_gbad, fe(e_gbad, b3),
            (long)r_bh, fe(e_bh, b4));
    }

    /* S129-WO-59: SetTimer/KillTimer double-kill & bad HWND, PostQuitMessage, ReplyMessage/InSendMessage */
    if (CASE("S129-WO-59.u32_timer_kill_postquit_and_insendmsg")) {
        HWND hw = CreateWindowExW(0, S129_CLS, L"tm", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, GetModuleHandleW(NULL), NULL);
        HWND bad = (HWND)(ULONG_PTR)0x123456u;
        UINT_PTR tid;
        int k1, k2, kb, pq_ok, r_rep, ism;
        DWORD e_k2, e_kb, ismx;
        MSG msg;
        char b1[16], b2[16];

        tid = SetTimer(hw, 42, 60000, NULL);
        k1 = KillTimer(hw, 42) ? 1 : 0;
        SetLastError(S129_SENT); k2 = KillTimer(hw, 42) ? 1 : 0; e_k2 = GetLastError();
        SetLastError(S129_SENT); kb = KillTimer(bad, 42) ? 1 : 0; e_kb = GetLastError();

        PostQuitMessage(77);
        memset(&msg, 0, sizeof msg);
        pq_ok = (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE) && msg.message == WM_QUIT && msg.wParam == 77);
        r_rep = ReplyMessage(123) ? 1 : 0;
        ism   = InSendMessage() ? 1 : 0;
        ismx  = InSendMessageEx(NULL);

        DestroyWindow(hw);

        g_ret = 1; g_err = 0;
        ROW("tid=%lu k1=%d k2=%d/%s kb=%d/%s pq=%d rep=%d ism=%d/%lu",
            (unsigned long)tid, k1, k2, fe(e_k2, b1), kb, fe(e_kb, b2),
            pq_ok, r_rep, ism, (unsigned long)ismx);
    }

    /* S129-WO-60: ShowCursor delta symmetry, GetCursorPos, GetClipCursor, CreateCaret(BAD_HWND), SetCaretPos */
    if (CASE("S129-WO-60.u32_cursor_clip_show_and_caret_edges")) {
        HWND bad = (HWND)(ULONG_PTR)0x123456u;
        POINT pt = { 0, 0 };
        RECT rc = { 0, 0, 0, 0 };
        int c1, c2, r_cp, r_cc, r_cb, r_sc;
        DWORD e_cb, e_sc;
        char b1[16], b2[16];

        c1 = ShowCursor(TRUE);
        c2 = ShowCursor(FALSE);
        r_cp = GetCursorPos(&pt) ? 1 : 0;
        r_cc = GetClipCursor(&rc) ? 1 : 0;
        SetLastError(S129_SENT); r_cb = CreateCaret(bad, NULL, 2, 10) ? 1 : 0; e_cb = GetLastError();
        SetLastError(S129_SENT); r_sc = SetCaretPos(10, 20) ? 1 : 0; e_sc = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("sc=%d cp=%d cc=%d:%d cb=%d/%s scp=%d/%s blk=%d dbl=%d",
            (c1 - c2) == 1, r_cp, r_cc, (rc.right > rc.left && rc.bottom > rc.top),
            r_cb, fe(e_cb, b1), r_sc, fe(e_sc, b2),
            GetCaretBlinkTime() > 0, GetDoubleClickTime() > 0);
    }
}

/* ============================================================================
 * GROUP 6: COM / OLE / Variant / SafeArray / TypeLib / Moniker / PropSys / Shell (WO-61..71)
 * ============================================================================ */

typedef struct { GUID fmtid; DWORD pid; } S129PropKey;

static void grp_wo_com_shell(int arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    /* S129-WO-61: VariantClear bad vt=0x1234, VariantCopy bad src, VariantCopyInd BYREF NULL & self-copy */
    if (CASE("S129-WO-61.oleaut_variant_badvt_copy_copyind_byref_null")) {
        VARIANT v, dst, src, inner;
        HRESULT h_clr, h_cpb, h_ind_i4, h_ind_bs, h_ind_vv, h_self;
        VARTYPE vt_clr, vt_cpb;
        int self_ok = 0;

        VariantInit(&v); V_VT(&v) = 0x1234;
        h_clr = VariantClear(&v);
        vt_clr = V_VT(&v);

        VariantInit(&dst); V_VT(&dst) = VT_I4; V_I4(&dst) = 77;
        VariantInit(&src); V_VT(&src) = 0x1234;
        h_cpb = VariantCopy(&dst, &src);
        vt_cpb = V_VT(&dst);

        VariantInit(&src); V_VT(&src) = VT_BYREF | VT_I4; V_I4REF(&src) = NULL;
        VariantInit(&dst);
        h_ind_i4 = VariantCopyInd(&dst, &src);

        VariantInit(&src); V_VT(&src) = VT_BYREF | VT_BSTR; V_BSTRREF(&src) = NULL;
        VariantInit(&dst);
        h_ind_bs = VariantCopyInd(&dst, &src);

        /* Double indirection: VT_BYREF|VT_VARIANT -> VT_BYREF|VT_I4 */
        {
            LONG val = 55;
            VariantInit(&inner); V_VT(&inner) = VT_BYREF | VT_I4; V_I4REF(&inner) = &val;
            VariantInit(&src); V_VT(&src) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&src) = &inner;
            VariantInit(&dst);
            h_ind_vv = VariantCopyInd(&dst, &src);
            VariantClear(&dst);
        }

        /* Self-copy of VT_BSTR */
        VariantInit(&v); V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"hello");
        h_self = VariantCopy(&v, &v);
        self_ok = (V_VT(&v) == VT_BSTR && V_BSTR(&v) && wcscmp(V_BSTR(&v), L"hello") == 0);
        VariantClear(&v);

        g_ret = 1; g_err = 0;
        ROW("clr=%08lX:%04X cpb=%08lX:%04X indi4=%08lX indbs=%08lX indvv=%08lX self=%08lX:%d",
            (unsigned long)h_clr, (unsigned)vt_clr,
            (unsigned long)h_cpb, (unsigned)vt_cpb,
            (unsigned long)h_ind_i4, (unsigned long)h_ind_bs,
            (unsigned long)h_ind_vv, (unsigned long)h_self, self_ok);
    }

    /* S129-WO-62: SafeArray unbalanced unlock (E_UNEXPECTED), locked destroy, GetVartype matrix, bad dim */
    if (CASE("S129-WO-62.oleaut_safearray_unbalanced_unlock_and_vartype")) {
        SAFEARRAYBOUND bnd = { 2, 0 };
        SAFEARRAY *sa_i4  = SafeArrayCreate(VT_I4, 1, &bnd);
        SAFEARRAY *sa_var = SafeArrayCreate(VT_VARIANT, 1, &bnd);
        SAFEARRAY *sa_unk = SafeArrayCreate(VT_UNKNOWN, 1, &bnd);
        SAFEARRAY *sa_bs  = SafeArrayCreate(VT_BSTR, 1, &bnd);
        SAFEARRAY *sa_raw = NULL;
        VARTYPE vt_i4 = 0, vt_var = 0, vt_unk = 0, vt_bs = 0, vt_raw = 0;
        HRESULT h_unl0, h_desl, h_vi4, h_vvar, h_vunk, h_vbs, h_vraw, h_lb0, h_ub2;
        LONG lb = 0, ub = 0;

        h_unl0 = SafeArrayUnlock(sa_i4);
        SafeArrayLock(sa_i4);
        h_desl = SafeArrayDestroy(sa_i4);
        SafeArrayUnlock(sa_i4);

        h_vi4  = SafeArrayGetVartype(sa_i4,  &vt_i4);
        h_vvar = SafeArrayGetVartype(sa_var, &vt_var);
        h_vunk = SafeArrayGetVartype(sa_unk, &vt_unk);
        h_vbs  = SafeArrayGetVartype(sa_bs,  &vt_bs);

        SafeArrayAllocDescriptor(1, &sa_raw);
        if (sa_raw) {
            sa_raw->cbElements = 4;
            sa_raw->rgsabound[0] = bnd;
            SafeArrayAllocData(sa_raw);
            h_vraw = SafeArrayGetVartype(sa_raw, &vt_raw);
        } else {
            h_vraw = E_OUTOFMEMORY;
        }

        h_lb0 = SafeArrayGetLBound(sa_i4, 0, &lb);
        h_ub2 = SafeArrayGetUBound(sa_i4, 2, &ub);

        SafeArrayDestroy(sa_i4); SafeArrayDestroy(sa_var);
        SafeArrayDestroy(sa_unk); SafeArrayDestroy(sa_bs);
        if (sa_raw) SafeArrayDestroy(sa_raw);

        g_ret = 1; g_err = 0;
        ROW("unl=%08lX desl=%08lX vt=%08lX:%u,%08lX:%u,%08lX:%u,%08lX:%u,%08lX lb0=%08lX ub2=%08lX",
            (unsigned long)h_unl0, (unsigned long)h_desl,
            (unsigned long)h_vi4, (unsigned)vt_i4,
            (unsigned long)h_vvar, (unsigned)vt_var,
            (unsigned long)h_vunk, (unsigned)vt_unk,
            (unsigned long)h_vbs, (unsigned)vt_bs,
            (unsigned long)h_vraw,
            (unsigned long)h_lb0, (unsigned long)h_ub2);
    }

    /* S129-WO-63: CreateFileMoniker("") & dotdot normalization + CreateClassMoniker GetClassID/GetDisplayName/IsEqual */
    if (CASE("S129-WO-63.ole32_file_and_class_moniker_edges")) {
        static const GUID clsid_git = { 0x00000323, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
        static const GUID clsid_cmk = { 0x0000031A, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
        IBindCtx *pbc = NULL;
        IMoniker *fm_emp = NULL, *fm_dot = NULL, *cmk = NULL;
        LPOLESTR dn_emp = NULL, dn_dot = NULL, dn_cmk = NULL;
        DWORD sys_f = 0, sys_c = 0;
        CLSID cid = { 0 };
        HRESULT h_emp, h_dot, h_cmk, h_eq1 = E_FAIL, h_eq2 = E_FAIL;
        char a_emp[32], a_dot[64], a_cmk[64];

        CreateBindCtx(0, &pbc);
        h_emp = CreateFileMoniker(L"", &fm_emp);
        if (fm_emp && pbc) IMoniker_GetDisplayName(fm_emp, pbc, NULL, &dn_emp);
        h_dot = CreateFileMoniker(L"C:\\temp\\..\\foo.txt", &fm_dot);
        if (fm_dot && pbc) {
            IMoniker_GetDisplayName(fm_dot, pbc, NULL, &dn_dot);
            IMoniker_IsSystemMoniker(fm_dot, &sys_f);
        }
        h_cmk = CreateClassMoniker(&clsid_git, &cmk);
        if (cmk && pbc) {
            IMoniker_GetClassID(cmk, &cid);
            IMoniker_IsSystemMoniker(cmk, &sys_c);
            IMoniker_GetDisplayName(cmk, pbc, NULL, &dn_cmk);
            h_eq1 = IMoniker_IsEqual(cmk, cmk);
            if (fm_dot) h_eq2 = IMoniker_IsEqual(cmk, fm_dot);
        }

        w2a(dn_emp, a_emp, sizeof a_emp);
        w2a(dn_dot, a_dot, sizeof a_dot);
        w2a(dn_cmk, a_cmk, sizeof a_cmk);
        if (dn_emp) CoTaskMemFree(dn_emp);
        if (dn_dot) CoTaskMemFree(dn_dot);
        if (dn_cmk) CoTaskMemFree(dn_cmk);
        if (fm_emp) com_rel(fm_emp);
        if (fm_dot) com_rel(fm_dot);
        if (cmk) com_rel(cmk);
        if (pbc) com_rel(pbc);

        g_ret = 1; g_err = 0;
        ROW("emp=%08lX:[%s] dot=%08lX:%lu:[%s] cmk=%08lX:%d:%lu:%08lX,%08lX:[%s]",
            (unsigned long)h_emp, a_emp,
            (unsigned long)h_dot, (unsigned long)sys_f, a_dot,
            (unsigned long)h_cmk, IsEqualGUID(&cid, &clsid_cmk), (unsigned long)sys_c,
            (unsigned long)h_eq1, (unsigned long)h_eq2, a_cmk);
    }

    /* S129-WO-64: PropVariantClear bad vt=0x1234 & NULL + PSPropertyKeyFromString / PSStringFromPropertyKey */
    if (CASE("S129-WO-64.propsys_propvariant_badvt_and_key_string")) {
        typedef HRESULT (WINAPI *fn_pkfs)(LPCWSTR, S129PropKey *);
        typedef HRESULT (WINAPI *fn_sfpk)(const S129PropKey *, LPWSTR, UINT);
        HMODULE hps = LoadLibraryW(L"propsys.dll");
        fn_pkfs pPkfs = hps ? (fn_pkfs)GET(hps, "PSPropertyKeyFromString") : NULL;
        fn_sfpk pSfpk = hps ? (fn_sfpk)GET(hps, "PSStringFromPropertyKey") : NULL;
        PROPVARIANT pv;
        S129PropKey pk;
        WCHAR buf[64];
        char abuf[64];
        HRESULT h_pvb, h_pvn, h_ok = E_NOTIMPL, h_rt = E_NOTIMPL, h_sm = E_NOTIMPL;
        HRESULT h_emp = E_NOTIMPL, h_bad = E_NOTIMPL, h_nopid = E_NOTIMPL, h_neg = E_NOTIMPL, h_pid0 = E_NOTIMPL;
        VARTYPE vt_aft;

        memset(&pv, 0, sizeof pv); pv.vt = 0x1234;
        h_pvb = PropVariantClear(&pv);
        vt_aft = pv.vt;
        h_pvn = PropVariantClear(NULL);

        memset(&pk, 0, sizeof pk); buf[0] = 0; abuf[0] = 0;
        if (pPkfs && pSfpk) {
            h_ok = pPkfs(L"{F29F85E0-4FF9-1068-AB91-08002B27B3D9} 2", &pk);
            h_rt = pSfpk(&pk, buf, 64);
            w2a(buf, abuf, sizeof abuf);
            h_sm    = pSfpk(&pk, buf, 10);
            h_emp   = pPkfs(L"", &pk);
            h_bad   = pPkfs(L"not-a-guid 1", &pk);
            h_nopid = pPkfs(L"{F29F85E0-4FF9-1068-AB91-08002B27B3D9}", &pk);
            h_neg   = pPkfs(L"{F29F85E0-4FF9-1068-AB91-08002B27B3D9} -1", &pk);
            h_pid0  = pPkfs(L"{F29F85E0-4FF9-1068-AB91-08002B27B3D9} 0", &pk);
        }
        if (hps) FreeLibrary(hps);

        g_ret = 1; g_err = 0;
        ROW("pvb=%08lX:%04X pvn=%08lX ok=%08lX rt=%08lX:[%s] sm=%08lX emp=%08lX bad=%08lX np=%08lX neg=%08lX p0=%08lX",
            (unsigned long)h_pvb, (unsigned)vt_aft, (unsigned long)h_pvn,
            (unsigned long)h_ok, (unsigned long)h_rt, abuf, (unsigned long)h_sm,
            (unsigned long)h_emp, (unsigned long)h_bad, (unsigned long)h_nopid,
            (unsigned long)h_neg, (unsigned long)h_pid0);
    }

    /* S129-WO-65: CoGetClassObject nonexistent/NULL/ctx0 + CoCreateGuid uniqueness & RFC4122 bits */
    if (CASE("S129-WO-65.ole32_cogetclassobject_and_cocreateguid_bits")) {
        static const GUID bogus = { 0x12345678, 0x9ABC, 0x4DEF, { 0x80,0x11,0x22,0x33,0x44,0x55,0x66,0x77 } };
        void *pv = NULL;
        GUID g1, g2;
        HRESULT h_nr, h_npv, h_ctx0, h_g1, h_g2, h_gn = E_FAIL;
        DWORD exc_gn = 0;

        h_nr   = CoGetClassObject(&bogus, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, &pv);
        if (pv) { com_rel(pv); pv = NULL; }
        h_npv  = CoGetClassObject(&bogus, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, NULL);
        h_ctx0 = CoGetClassObject(&bogus, 0, NULL, &IID_IClassFactory, &pv);
        if (pv) { com_rel(pv); pv = NULL; }

        memset(&g1, 0, sizeof g1); memset(&g2, 0, sizeof g2);
        h_g1 = CoCreateGuid(&g1);
        h_g2 = CoCreateGuid(&g2);
        g_exc = 0;
        TRY { h_gn = CoCreateGuid(NULL); } CATCH
        exc_gn = g_exc; g_exc = 0;

        g_ret = 1; g_err = 0;
        ROW("nr=%08lX npv=%08lX ctx0=%08lX g=%08lX,%08lX uniq=%d ver=%u var=%u gn=%08lX/%08lX",
            (unsigned long)h_nr, (unsigned long)h_npv, (unsigned long)h_ctx0,
            (unsigned long)h_g1, (unsigned long)h_g2,
            memcmp(&g1, &g2, sizeof g1) != 0,
            (unsigned)((g1.Data3 >> 12) & 0xF), (unsigned)((g1.Data4[0] >> 6) & 0x3),
            (unsigned long)h_gn, (unsigned long)exc_gn);
    }

    /* S129-WO-66: SHCreateMemStream(NULL,0) neg Seek SET/CUR/END, past-EOF write zero-fill, SetSize, Stat, bad origin */
    if (CASE("S129-WO-66.shlwapi_memstream_neg_seek_setsize_stat")) {
        IStream *ps = SHCreateMemStream(NULL, 0);
        LARGE_INTEGER li;
        ULARGE_INTEGER np, usz;
        STATSTG st;
        BYTE buf[16];
        ULONG nr = 0, nw = 0;
        HRESULT hs_set, hs_cur, hs_end, hs_past, h_rd, h_wr, h_ss1, h_ss2, h_st, hs_bad;
        int zfill_ok = 0;

        li.QuadPart = -1; np.QuadPart = 99;
        hs_set = IStream_Seek(ps, li, STREAM_SEEK_SET, &np);
        hs_cur = IStream_Seek(ps, li, STREAM_SEEK_CUR, &np);
        hs_end = IStream_Seek(ps, li, STREAM_SEEK_END, &np);

        li.QuadPart = 10;
        hs_past = IStream_Seek(ps, li, STREAM_SEEK_SET, &np);
        h_rd = ps->lpVtbl->Read(ps, buf, 4, &nr);
        h_wr = ps->lpVtbl->Write(ps, "AB", 2, &nw);

        memset(&st, 0, sizeof st);
        h_st = IStream_Stat(ps, &st, STATFLAG_NONAME);

        /* Verify bytes 0..9 are zero and 10..11 are 'A','B' */
        li.QuadPart = 0; IStream_Seek(ps, li, STREAM_SEEK_SET, NULL);
        memset(buf, 0xEE, sizeof buf);
        ps->lpVtbl->Read(ps, buf, 12, &nr);
        zfill_ok = (nr == 12 && buf[0] == 0 && buf[9] == 0 && buf[10] == 'A' && buf[11] == 'B');

        usz.QuadPart = 4;  h_ss1 = IStream_SetSize(ps, usz);
        usz.QuadPart = 20; h_ss2 = IStream_SetSize(ps, usz);
        li.QuadPart = 0;
        hs_bad = IStream_Seek(ps, li, 99, &np);

        com_rel(ps);

        g_ret = 1; g_err = 0;
        ROW("neg=%08lX,%08lX,%08lX past=%08lX rd=%08lX:%lu wr=%08lX st=%08lX:%llu:%lu:%d zf=%d ss=%08lX,%08lX bo=%08lX",
            (unsigned long)hs_set, (unsigned long)hs_cur, (unsigned long)hs_end,
            (unsigned long)hs_past, (unsigned long)h_rd, (unsigned long)nr, (unsigned long)h_wr,
            (unsigned long)h_st, (unsigned long long)st.cbSize.QuadPart, (unsigned long)st.type, st.pwcsName == NULL,
            zfill_ok, (unsigned long)h_ss1, (unsigned long)h_ss2, (unsigned long)hs_bad);
    }

    /* S129-WO-67: VarUI1FromStr / VarI4FromStr / VarBoolFromStr overflow, VB hex/oct, empty */
    if (CASE("S129-WO-67.oleaut_var_from_str_vb_hex_oct_overflow")) {
        BYTE u1 = 0;
        LONG i1 = 0, i2 = 0, i3 = 0, i4 = 0;
        VARIANT_BOOL b1 = 0, b2 = 1, b3 = 0;
        HRESULT hu_ov, hu_neg, hi_sp, hi_hex, hi_oct, hi_emp, hb_t, hb_f, hb_bad;

        hu_ov  = VarUI1FromStr(L"256", 0x0409, 0, &u1);
        hu_neg = VarUI1FromStr(L"-1",  0x0409, 0, &u1);
        hi_sp  = VarI4FromStr(L"  +42  ", 0x0409, 0, &i1);
        hi_hex = VarI4FromStr(L"&HFF",    0x0409, 0, &i2);
        hi_oct = VarI4FromStr(L"&O77",    0x0409, 0, &i3);
        hi_emp = VarI4FromStr(L"",        0x0409, 0, &i4);
        hb_t   = VarBoolFromStr(L"True",  0x0409, 0, &b1);
        hb_f   = VarBoolFromStr(L"False", 0x0409, 0, &b2);
        hb_bad = VarBoolFromStr(L"maybe", 0x0409, 0, &b3);

        g_ret = 1; g_err = 0;
        ROW("u1=%08lX,%08lX sp=%08lX:%ld hex=%08lX:%ld oct=%08lX:%ld emp=%08lX b=%08lX:%d,%08lX:%d,%08lX",
            (unsigned long)hu_ov, (unsigned long)hu_neg,
            (unsigned long)hi_sp, (long)i1, (unsigned long)hi_hex, (long)i2,
            (unsigned long)hi_oct, (long)i3, (unsigned long)hi_emp,
            (unsigned long)hb_t, (int)b1, (unsigned long)hb_f, (int)b2, (unsigned long)hb_bad);
    }

    /* S129-WO-68: LoadTypeLibEx missing, LoadRegTypeLib unregistered, CreateDispTypeInfo empty INTERFACEDATA */
    if (CASE("S129-WO-68.oleaut_create_disp_typeinfo_and_typelib")) {
        static const GUID bogus_tl = { 0xAABBCCDD, 0x1122, 0x3344, { 0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC } };
        ITypeLib *ptl = NULL;
        ITypeInfo *pti = NULL;
        INTERFACEDATA idata = { NULL, 0 };
        TYPEATTR *pta = NULL;
        HRESULT h_lt, h_lr, h_cd, h_ga = E_FAIL;
        int tk = -1, cf = -1;

        h_lt = LoadTypeLibEx(L"C:\\s129_no_such_typelib.tlb", REGKIND_NONE, &ptl);
        if (ptl) { com_rel(ptl); ptl = NULL; }
        h_lr = LoadRegTypeLib(&bogus_tl, 1, 0, 0, &ptl);
        if (ptl) { com_rel(ptl); ptl = NULL; }
        h_cd = CreateDispTypeInfo(&idata, 0x0409, &pti);
        if (pti) {
            h_ga = ITypeInfo_GetTypeAttr(pti, &pta);
            if (SUCCEEDED(h_ga) && pta) {
                tk = (int)pta->typekind;
                cf = (int)pta->cFuncs;
                ITypeInfo_ReleaseTypeAttr(pti, pta);
            }
            com_rel(pti);
        }

        g_ret = 1; g_err = 0;
        ROW("lt=%08lX lr=%08lX cd=%08lX ga=%08lX:%d/%d",
            (unsigned long)h_lt, (unsigned long)h_lr, (unsigned long)h_cd,
            (unsigned long)h_ga, tk, cf);
    }

    /* S129-WO-69: Shlwapi PathQuoteSpacesW, PathUnquoteSpacesW, PathRemoveBlanksW, PathIsRelativeW */
    if (CASE("S129-WO-69.shlwapi_path_quote_unquote_blanks_relative")) {
        WCHAR q1[32] = L"nospace";
        WCHAR q2[32] = L"has space";
        WCHAR q3[32] = L"\"already\"";
        WCHAR u1[32] = L"\"abc\"";
        WCHAR u2[32] = L"\"abc";
        WCHAR rb[32] = L" \t hi there \t ";
        char aq1[32], aq2[32], aq3[32], au1[32], au2[32], arb[32];
        int r1, r2, r3, r4, r5, r6;

        PathQuoteSpacesW(q1);
        PathQuoteSpacesW(q2);
        PathQuoteSpacesW(q3);
        PathUnquoteSpacesW(u1);
        PathUnquoteSpacesW(u2);
        PathRemoveBlanksW(rb);

        r1 = PathIsRelativeW(L"") ? 1 : 0;
        r2 = PathIsRelativeW(L"foo") ? 1 : 0;
        r3 = PathIsRelativeW(L"\\foo") ? 1 : 0;
        r4 = PathIsRelativeW(L"C:foo") ? 1 : 0;
        r5 = PathIsRelativeW(L"C:\\foo") ? 1 : 0;
        r6 = PathIsRelativeW(L"\\\\srv\\shr") ? 1 : 0;

        w2a(q1, aq1, sizeof aq1); w2a(q2, aq2, sizeof aq2); w2a(q3, aq3, sizeof aq3);
        w2a(u1, au1, sizeof au1); w2a(u2, au2, sizeof au2); w2a(rb, arb, sizeof arb);

        g_ret = 1; g_err = 0;
        ROW("q=[%s|%s|%s] u=[%s|%s] rb=[%s] rel=%d,%d,%d,%d,%d,%d",
            aq1, aq2, aq3, au1, au2, arb, r1, r2, r3, r4, r5, r6);
    }

    /* S129-WO-70: WriteClassStm / ReadClassStm roundtrip & truncated 4B stream + CoGetTreatAsClass */
    if (CASE("S129-WO-70.ole32_class_stm_and_treat_as_class")) {
        static const GUID g_in = { 0x11223344, 0x5566, 0x7788, { 0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01 } };
        IStream *ps = NULL, *ps4 = NULL;
        GUID g_out = { 0 }, g_ta = { 0 };
        LARGE_INTEGER z = { { 0, 0 } };
        ULONG nw = 0;
        HRESULT h_wr, h_rd, h_rd4, h_ta;

        CreateStreamOnHGlobal(NULL, TRUE, &ps);
        h_wr = WriteClassStm(ps, &g_in);
        IStream_Seek(ps, z, STREAM_SEEK_SET, NULL);
        h_rd = ReadClassStm(ps, &g_out);
        com_rel(ps);

        CreateStreamOnHGlobal(NULL, TRUE, &ps4);
        ps4->lpVtbl->Write(ps4, "ABCD", 4, &nw);
        IStream_Seek(ps4, z, STREAM_SEEK_SET, NULL);
        h_rd4 = ReadClassStm(ps4, &g_ta);
        com_rel(ps4);

        memset(&g_ta, 0, sizeof g_ta);
        h_ta = CoGetTreatAsClass(&g_in, &g_ta);

        g_ret = 1; g_err = 0;
        ROW("wr=%08lX rd=%08lX:%d rd4=%08lX ta=%08lX:%d",
            (unsigned long)h_wr, (unsigned long)h_rd, IsEqualGUID(&g_in, &g_out),
            (unsigned long)h_rd4, (unsigned long)h_ta, IsEqualGUID(&g_in, &g_ta));
    }

    /* S129-WO-71: SHGetStockIconInfo cbSize=0, invalid siid=9999, valid flags=0 & SHGSI_ICONLOCATION */
    if (CASE("S129-WO-71.shell_shgetstockiconinfo_validation")) {
        typedef struct {
            DWORD cbSize;
            HICON hIcon;
            int   iSysImageIndex;
            int   iIcon;
            WCHAR szPath[MAX_PATH];
        } S129StockIconInfo;
        typedef HRESULT (WINAPI *fn_sii)(UINT, UINT, S129StockIconInfo *);
        HMODULE hsh = LoadLibraryW(L"shell32.dll");
        fn_sii pSii = hsh ? (fn_sii)GET(hsh, "SHGetStockIconInfo") : NULL;
        S129StockIconInfo sii;
        HRESULT h_cb0 = E_NOTIMPL, h_bad = E_NOTIMPL, h_f0 = E_NOTIMPL, h_loc = E_NOTIMPL;
        int has_path = 0;

        if (pSii) {
            memset(&sii, 0, sizeof sii); sii.cbSize = 0;
            h_cb0 = pSii(0, 0, &sii);
            sii.cbSize = sizeof sii;
            h_bad = pSii(9999, 0, &sii);
            memset(&sii, 0, sizeof sii); sii.cbSize = sizeof sii;
            h_f0  = pSii(0, 0, &sii);
            memset(&sii, 0, sizeof sii); sii.cbSize = sizeof sii;
            h_loc = pSii(0, 0x000001000u /*SHGSI_ICONLOCATION*/, &sii);
            has_path = (sii.szPath[0] != 0);
        }
        if (hsh) FreeLibrary(hsh);

        g_ret = 1; g_err = 0;
        ROW("cb0=%08lX bad=%08lX f0=%08lX loc=%08lX:%d",
            (unsigned long)h_cb0, (unsigned long)h_bad, (unsigned long)h_f0,
            (unsigned long)h_loc, has_path);
    }

    CoUninitialize();
}

/* ============================================================================
 * GROUP 7: Crypto / ASN.1 / Cert / Wintrust / WinSock2 / DNS / WinHTTP / RTL / Fibers (WO-72..82)
 * ============================================================================ */

typedef struct {
    DWORD  dwStructSize;
    LPWSTR lpszScheme;       DWORD dwSchemeLength;
    int    nScheme;
    LPWSTR lpszHostName;     DWORD dwHostNameLength;
    WORD   nPort;
    LPWSTR lpszUserName;     DWORD dwUserNameLength;
    LPWSTR lpszPassword;     DWORD dwPasswordLength;
    LPWSTR lpszUrlPath;      DWORD dwUrlPathLength;
    LPWSTR lpszExtraInfo;    DWORD dwExtraInfoLength;
} S129WinHttpUrlComp;

typedef struct {
    DWORD   cbStruct;
    LPCWSTR pcwszFilePath;
    HANDLE  hFile;
    GUID   *pgKnownSubject;
} S129WtFileInfo;

typedef struct {
    DWORD   cbStruct;
    LPVOID  pPolicyCallbackData;
    LPVOID  pSIPClientData;
    DWORD   dwUIChoice;
    DWORD   fdwRevocationChecks;
    DWORD   dwUnionChoice;
    void   *pFile;
    DWORD   dwStateAction;
    HANDLE  hWVTStateData;
    WCHAR  *pwszURLReference;
    DWORD   dwProvFlags;
    DWORD   dwUIContext;
    void   *pSignatureSettings;
} S129WtData;

static VOID WINAPI dummy_fiber_fn(PVOID p) { (void)p; }

static void grp_wo_net_crypto(int arg)
{
    WSADATA wd;
    (void)arg;
    WSAStartup(MAKEWORD(2, 2), &wd);

    /* S129-WO-72: CryptDecodeObjectEx truncated DER / unknown type / enc=0 + CryptEncodeObjectEx NULL struct & roundtrip */
    if (CASE("S129-WO-72.crypt32_decode_truncated_der_and_unknown_type")) {
        const BYTE trunc_der[2] = { 0x02, 0x0A }; /* INTEGER claiming 10 bytes, 0 present */
        const BYTE ok_der[3]    = { 0x02, 0x01, 0x2A }; /* INTEGER 42 */
        void *pv = NULL;
        DWORD cb = 0, e_tr, e_unk, e_enc0, e_enul = 0, exc_en = 0;
        int r_tr, r_unk, r_enc0, r_enul = -1, r_rt = 0;
        CERT_NAME_VALUE nv;
        BYTE *enc = NULL;
        DWORD cb_enc = 0;
        char b1[16], b2[16], b3[16], b4[16];

        SetLastError(S129_SENT);
        r_tr = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, trunc_der, 2, CRYPT_DECODE_ALLOC_FLAG, NULL, &pv, &cb) ? 1 : 0;
        e_tr = GetLastError();
        if (pv) { LocalFree(pv); pv = NULL; }

        cb = 0;
        SetLastError(S129_SENT);
        r_unk = CryptDecodeObjectEx(X509_ASN_ENCODING, (LPCSTR)(ULONG_PTR)99999u, ok_der, 3, 0, NULL, NULL, &cb) ? 1 : 0;
        e_unk = GetLastError();

        cb = 0;
        SetLastError(S129_SENT);
        r_enc0 = CryptDecodeObjectEx(0, X509_INTEGER, ok_der, 3, 0, NULL, NULL, &cb) ? 1 : 0;
        e_enc0 = GetLastError();

        g_exc = 0;
        TRY {
            cb = 0; pv = NULL;
            SetLastError(S129_SENT);
            r_enul = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, NULL, CRYPT_ENCODE_ALLOC_FLAG, NULL, &pv, &cb) ? 1 : 0;
            e_enul = GetLastError();
            if (pv) { LocalFree(pv); pv = NULL; }
        } CATCH
        exc_en = g_exc; g_exc = 0;

        memset(&nv, 0, sizeof nv);
        nv.dwValueType = CERT_RDN_PRINTABLE_STRING;
        nv.Value.pbData = (BYTE *)"S129";
        nv.Value.cbData = 4;
        if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_NAME_VALUE, &nv, CRYPT_ENCODE_ALLOC_FLAG, NULL, &enc, &cb_enc) && enc) {
            CERT_NAME_VALUE *dec = NULL;
            DWORD cb_dec = 0;
            if (CryptDecodeObjectEx(X509_ASN_ENCODING, X509_NAME_VALUE, enc, cb_enc, CRYPT_DECODE_ALLOC_FLAG, NULL, &dec, &cb_dec) && dec) {
                r_rt = (dec->dwValueType == CERT_RDN_PRINTABLE_STRING && dec->Value.cbData == 4 && memcmp(dec->Value.pbData, "S129", 4) == 0);
                LocalFree(dec);
            }
            LocalFree(enc);
        }

        g_ret = 1; g_err = 0;
        ROW("tr=%d/%s unk=%d/%s enc0=%d/%s enul=%d/%s/%08lX rt=%d",
            r_tr, fe(e_tr, b1), r_unk, fe(e_unk, b2), r_enc0, fe(e_enc0, b3),
            r_enul, fe(e_enul, b4), (unsigned long)exc_en, r_rt);
    }

    /* S129-WO-73: CertStrToNameW empty string, INVALID_NO_EQ, unknown RDN key, undersized buf */
    if (CASE("S129-WO-73.crypt32_certstrtoname_empty_and_invalid_rdn")) {
        BYTE buf[4];
        DWORD cb_emp = 0, cb_noeq = 0, cb_unk = 0, cb_sm = 4;
        LPCWSTR errp = NULL;
        int r_emp, r_noeq, r_unk, r_sm;
        DWORD e_noeq, e_unk, e_sm;
        int off_noeq = -1;
        char b1[16];

        r_emp = CertStrToNameW(X509_ASN_ENCODING, L"", CERT_X500_NAME_STR, NULL, NULL, &cb_emp, NULL) ? 1 : 0;
        {
            const WCHAR *s = L"INVALID_NO_EQ";
            SetLastError(S129_SENT);
            r_noeq = CertStrToNameW(X509_ASN_ENCODING, s, CERT_X500_NAME_STR, NULL, NULL, &cb_noeq, &errp) ? 1 : 0;
            e_noeq = GetLastError();
            if (errp) off_noeq = (int)(errp - s);
        }
        SetLastError(S129_SENT);
        r_unk = CertStrToNameW(X509_ASN_ENCODING, L"UNKNOWNKEY=val", CERT_X500_NAME_STR, NULL, NULL, &cb_unk, NULL) ? 1 : 0;
        e_unk = GetLastError();

        SetLastError(S129_SENT);
        r_sm = CertStrToNameW(X509_ASN_ENCODING, L"CN=Test, O=Org", CERT_X500_NAME_STR, NULL, buf, &cb_sm, NULL) ? 1 : 0;
        e_sm = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("emp=%d:%lu noeq=%d/%08lX:%d unk=%d/%08lX sm=%d/%s:%d",
            r_emp, (unsigned long)cb_emp, r_noeq, (unsigned long)e_noeq, off_noeq,
            r_unk, (unsigned long)e_unk, r_sm, fe(e_sm, b1), cb_sm > 4);
    }

    /* S129-WO-74: WinVerifyTrust missing file, unknown action GUID, cbStruct=0, bad dwUnionChoice */
    if (CASE("S129-WO-74.wintrust_winverifytrust_null_and_missing_file")) {
        typedef LONG (WINAPI *fn_wvt)(HWND, GUID *, LPVOID);
        static GUID g_act_v2 = { 0x00AAC56B, 0xCD44, 0x11d0, { 0x8C,0xC2,0x00,0xC0,0x4F,0xC2,0x95,0xEE } };
        static GUID g_act_unk = { 0x11111111, 0x2222, 0x3333, { 0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB } };
        HMODULE hwt = LoadLibraryW(L"wintrust.dll");
        fn_wvt pWvt = hwt ? (fn_wvt)GET(hwt, "WinVerifyTrust") : NULL;
        S129WtFileInfo fi;
        S129WtData wtd;
        LONG r_miss = -1, r_unk = -1, r_cb0 = -1, r_uc = -1;

        if (pWvt) {
            memset(&fi, 0, sizeof fi);
            fi.cbStruct = sizeof fi;
            fi.pcwszFilePath = L"C:\\s129_no_such_signed_file.exe";

            memset(&wtd, 0, sizeof wtd);
            wtd.cbStruct = sizeof wtd;
            wtd.dwUIChoice = 2; /* WTD_UI_NONE */
            wtd.fdwRevocationChecks = 0;
            wtd.dwUnionChoice = 1; /* WTD_CHOICE_FILE */
            wtd.pFile = &fi;
            wtd.dwStateAction = 0;

            r_miss = pWvt((HWND)INVALID_HANDLE_VALUE, &g_act_v2, &wtd);
            r_unk  = pWvt((HWND)INVALID_HANDLE_VALUE, &g_act_unk, &wtd);

            wtd.cbStruct = 0;
            r_cb0 = pWvt((HWND)INVALID_HANDLE_VALUE, &g_act_v2, &wtd);

            wtd.cbStruct = sizeof wtd;
            wtd.dwUnionChoice = 99;
            r_uc = pWvt((HWND)INVALID_HANDLE_VALUE, &g_act_v2, &wtd);
        }
        if (hwt) FreeLibrary(hwt);

        g_ret = 1; g_err = 0;
        ROW("miss=%08lX unk=%08lX cb0=%08lX uc=%08lX",
            (unsigned long)r_miss, (unsigned long)r_unk,
            (unsigned long)r_cb0, (unsigned long)r_uc);
    }

    /* S129-WO-75: WSAGetLastError/SetLastError sync + socket() invalid af/type/proto & mismatch */
    if (CASE("S129-WO-75.ws2_lasterr_sync_and_invalid_socket_triple")) {
        DWORD g_from_wsa;
        int w_from_gle;
        SOCKET s1, s2, s3, s4, s5;
        int e1, e2, e3, e4, e5;

        WSASetLastError(12345); g_from_wsa = GetLastError();
        SetLastError(54321);    w_from_gle = WSAGetLastError();

        s1 = socket(9999, SOCK_STREAM, 0); e1 = WSAGetLastError();
        s2 = socket(AF_INET, 9999, 0);     e2 = WSAGetLastError();
        s3 = socket(AF_INET, SOCK_STREAM, 9999); e3 = WSAGetLastError();
        s4 = socket(AF_INET, SOCK_STREAM, IPPROTO_UDP); e4 = WSAGetLastError();
        s5 = socket(AF_INET, SOCK_DGRAM,  IPPROTO_TCP); e5 = WSAGetLastError();
        if (s1 != INVALID_SOCKET) closesocket(s1);
        if (s2 != INVALID_SOCKET) closesocket(s2);
        if (s3 != INVALID_SOCKET) closesocket(s3);
        if (s4 != INVALID_SOCKET) closesocket(s4);
        if (s5 != INVALID_SOCKET) closesocket(s5);

        g_ret = 1; g_err = 0;
        ROW("sync=%lu,%d af=%d/%d ty=%d/%d pr=%d/%d m1=%d/%d m2=%d/%d",
            (unsigned long)g_from_wsa, w_from_gle,
            s1 != INVALID_SOCKET, e1, s2 != INVALID_SOCKET, e2,
            s3 != INVALID_SOCKET, e3, s4 != INVALID_SOCKET, e4,
            s5 != INVALID_SOCKET, e5);
    }

    /* S129-WO-76: getsockopt/setsockopt SO_TYPE/SO_ERROR/bad opt/bad level/INVALID_SOCKET + ioctlsocket FIONREAD */
    if (CASE("S129-WO-76.ws2_sockopt_type_error_invalid_and_fionread")) {
        SOCKET tcp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        SOCKET udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        int tv = 0, uv = 0, ol = sizeof(int), val = 1;
        u_long avail = 99;
        int gt, gu, st_ro, se_ro, g_bopt, g_blvl, g_inv, io_ok, io_bad, io_inv;
        int e_st, e_se, e_bo, e_bl, e_in, e_ib, e_ii;

        gt = getsockopt(tcp, SOL_SOCKET, SO_TYPE, (char *)&tv, &ol);
        ol = sizeof(int);
        gu = getsockopt(udp, SOL_SOCKET, SO_TYPE, (char *)&uv, &ol);
        st_ro  = setsockopt(tcp, SOL_SOCKET, SO_TYPE,  (char *)&val, sizeof val); e_st = WSAGetLastError();
        se_ro  = setsockopt(tcp, SOL_SOCKET, SO_ERROR, (char *)&val, sizeof val); e_se = WSAGetLastError();
        ol = sizeof(int);
        g_bopt = getsockopt(tcp, SOL_SOCKET, 0x7777, (char *)&val, &ol); e_bo = WSAGetLastError();
        ol = sizeof(int);
        g_blvl = getsockopt(tcp, 0x7777, SO_TYPE, (char *)&val, &ol); e_bl = WSAGetLastError();
        ol = sizeof(int);
        g_inv  = getsockopt(INVALID_SOCKET, SOL_SOCKET, SO_TYPE, (char *)&val, &ol); e_in = WSAGetLastError();

        io_ok  = ioctlsocket(tcp, FIONREAD, &avail);
        io_bad = ioctlsocket(tcp, 0x12345678L, &avail); e_ib = WSAGetLastError();
        io_inv = ioctlsocket(INVALID_SOCKET, FIONREAD, &avail); e_ii = WSAGetLastError();

        closesocket(tcp); closesocket(udp);

        g_ret = 1; g_err = 0;
        ROW("ty=%d:%d,%d:%d ro=%d/%d,%d/%d bo=%d/%d bl=%d/%d inv=%d/%d io=%d:%lu,%d/%d,%d/%d",
            gt, tv, gu, uv, st_ro, e_st, se_ro, e_se, g_bopt, e_bo, g_blvl, e_bl, g_inv, e_in,
            io_ok, (unsigned long)avail, io_bad, e_ib, io_inv, e_ii);
    }

    /* S129-WO-77: DnsValidateName_W matrix across Domain(0)/DomainLabel(1)/HostFull(2)/HostLabel(3) */
    if (CASE("S129-WO-77.dns_validate_name_deep_rfc_edges")) {
        typedef DWORD (WINAPI *fn_dvn)(LPCWSTR, int);
        HMODULE hdns = LoadLibraryW(L"dnsapi.dll");
        fn_dvn pDvn = hdns ? (fn_dvn)GET(hdns, "DnsValidateName_W") : NULL;
        WCHAR l63[64], l64[65];
        DWORD r_lh0 = 99, r_lh3 = 99, r_th3 = 99, r_un0 = 99, r_un3 = 99;
        DWORD r_63 = 99, r_64 = 99, r_td0 = 99, r_td3 = 99, r_emp0 = 99, r_dd = 99, r_num3 = 99;
        int i;

        for (i = 0; i < 63; i++) l63[i] = L'a';
        l63[63] = 0;
        for (i = 0; i < 64; i++) l64[i] = L'a';
        l64[64] = 0;

        if (pDvn) {
            r_lh0  = pDvn(L"-lead", 0);
            r_lh3  = pDvn(L"-lead", 3);
            r_th3  = pDvn(L"trail-", 3);
            r_un0  = pDvn(L"_under", 0);
            r_un3  = pDvn(L"_under", 3);
            r_63   = pDvn(l63, 3);
            r_64   = pDvn(l64, 3);
            r_td0  = pDvn(L"host.", 0);
            r_td3  = pDvn(L"host.", 3);
            r_emp0 = pDvn(L"", 0);
            r_dd   = pDvn(L"a..b", 0);
            r_num3 = pDvn(L"123", 3);
        }
        if (hdns) FreeLibrary(hdns);

        g_ret = 1; g_err = 0;
        ROW("lh=%lu,%lu th=%lu un=%lu,%lu len=%lu,%lu td=%lu,%lu emp=%lu dd=%lu num=%lu",
            (unsigned long)r_lh0, (unsigned long)r_lh3, (unsigned long)r_th3,
            (unsigned long)r_un0, (unsigned long)r_un3, (unsigned long)r_63, (unsigned long)r_64,
            (unsigned long)r_td0, (unsigned long)r_td3, (unsigned long)r_emp0,
            (unsigned long)r_dd, (unsigned long)r_num3);
    }

    /* S129-WO-78: WinHttpCreateUrl missing/empty host, default port 80/443 omission vs explicit, IPv6, shortbuf */
    if (CASE("S129-WO-78.winhttp_create_url_host_port_omission")) {
        typedef BOOL (WINAPI *fn_wcu)(S129WinHttpUrlComp *, DWORD, LPWSTR, LPDWORD);
        HMODULE hwh = LoadLibraryW(L"winhttp.dll");
        fn_wcu pWcu = hwh ? (fn_wcu)GET(hwh, "WinHttpCreateUrl") : NULL;
        S129WinHttpUrlComp uc;
        WCHAR w1[128], w2[128], w3[128], w4[128], w5[128], w6[128];
        char a1[64], a2[64], a3[64], a4[64], a5[64];
        DWORD len, e_nh = 0, e_eh = 0, e_sm = 0, len_sm = 4;
        int r_nh = -1, r_eh = -1, r_sm = -1;
        char b1[16], b2[16], b3[16];

        a1[0] = a2[0] = a3[0] = a4[0] = a5[0] = 0;
        if (pWcu) {
            memset(&uc, 0, sizeof uc); uc.dwStructSize = sizeof uc; uc.nScheme = 1; /* HTTP */
            len = 128; SetLastError(S129_SENT); r_nh = pWcu(&uc, 0, w1, &len) ? 1 : 0; e_nh = GetLastError();

            uc.lpszHostName = L""; uc.dwHostNameLength = 0;
            len = 128; SetLastError(S129_SENT); r_eh = pWcu(&uc, 0, w1, &len) ? 1 : 0; e_eh = GetLastError();

            uc.lpszHostName = L"ex.com"; uc.dwHostNameLength = 6; uc.lpszUrlPath = L"/a"; uc.dwUrlPathLength = 2;
            uc.nScheme = 1; uc.nPort = 80;   len = 128; if (pWcu(&uc, 0, w1, &len)) w2a(w1, a1, sizeof a1);
            uc.nScheme = 2; uc.nPort = 443;  len = 128; if (pWcu(&uc, 0, w2, &len)) w2a(w2, a2, sizeof a2);
            uc.nScheme = 1; uc.nPort = 443;  len = 128; if (pWcu(&uc, 0, w3, &len)) w2a(w3, a3, sizeof a3);
            uc.nScheme = 2; uc.nPort = 80;   len = 128; if (pWcu(&uc, 0, w4, &len)) w2a(w4, a4, sizeof a4);
            uc.nScheme = 1; uc.nPort = 8080; uc.lpszHostName = L"::1"; uc.dwHostNameLength = 3; uc.lpszUrlPath = L"/"; uc.dwUrlPathLength = 1;
            len = 128; if (pWcu(&uc, 0, w5, &len)) w2a(w5, a5, sizeof a5);

            SetLastError(S129_SENT); r_sm = pWcu(&uc, 0, w6, &len_sm) ? 1 : 0; e_sm = GetLastError();
        }
        if (hwh) FreeLibrary(hwh);

        g_ret = 1; g_err = 0;
        ROW("nh=%d/%s eh=%d/%s h80=[%s] s443=[%s] h443=[%s] s80=[%s] v6=[%s] sm=%d/%s:%lu",
            r_nh, fe(e_nh, b1), r_eh, fe(e_eh, b2), a1, a2, a3, a4, a5,
            r_sm, fe(e_sm, b3), (unsigned long)len_sm);
    }

    /* S129-WO-79: BCryptHash one-shot + BCryptCreateHash auto-alloc (NULL pbHashObject) + hash-after-finish */
    if (CASE("S129-WO-79.bcrypt_oneshot_autoalloc_and_postfinish")) {
        typedef NTS (WINAPI *fn_open)(PVOID *, LPCWSTR, LPCWSTR, ULONG);
        typedef NTS (WINAPI *fn_close)(PVOID, ULONG);
        typedef NTS (WINAPI *fn_hash)(PVOID, PUCHAR, ULONG, PUCHAR, ULONG, PUCHAR, ULONG);
        typedef NTS (WINAPI *fn_ch)(PVOID, PVOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
        typedef NTS (WINAPI *fn_hd)(PVOID, PUCHAR, ULONG, ULONG);
        typedef NTS (WINAPI *fn_fh)(PVOID, PUCHAR, ULONG, ULONG);
        typedef NTS (WINAPI *fn_dh)(PVOID);
        HMODULE hbc = LoadLibraryW(L"bcrypt.dll");
        fn_open  pOpen = hbc ? (fn_open)GET(hbc, "BCryptOpenAlgorithmProvider") : NULL;
        fn_close pCls  = hbc ? (fn_close)GET(hbc, "BCryptCloseAlgorithmProvider") : NULL;
        fn_hash  pHash = hbc ? (fn_hash)GET(hbc, "BCryptHash") : NULL;
        fn_ch    pCh   = hbc ? (fn_ch)GET(hbc, "BCryptCreateHash") : NULL;
        fn_hd    pHd   = hbc ? (fn_hd)GET(hbc, "BCryptHashData") : NULL;
        fn_fh    pFh   = hbc ? (fn_fh)GET(hbc, "BCryptFinishHash") : NULL;
        fn_dh    pDh   = hbc ? (fn_dh)GET(hbc, "BCryptDestroyHash") : NULL;
        PVOID hAlg = NULL, hH = NULL;
        BYTE msg[3] = { 'a', 'b', 'c' }, d1[32], d2[32];
        NTS s_one = -1, s_badlen = -1, s_auto = -1, s_fin = -1, s_after = -1;
        int match = 0;

        memset(d1, 0, sizeof d1); memset(d2, 0, sizeof d2);
        if (pOpen && pCls && pCh && pHd && pFh && pDh) {
            if (pOpen(&hAlg, L"SHA256", NULL, 0) == 0 && hAlg) {
                if (pHash) {
                    s_one    = pHash(hAlg, NULL, 0, msg, 3, d1, 32);
                    s_badlen = pHash(hAlg, NULL, 0, msg, 3, d1, 16);
                }
                s_auto = pCh(hAlg, &hH, NULL, 0, NULL, 0, 0);
                if (s_auto == 0 && hH) {
                    pHd(hH, msg, 3, 0);
                    s_fin   = pFh(hH, d2, 32, 0);
                    s_after = pHd(hH, msg, 3, 0);
                    pDh(hH);
                }
                match = (d2[0] == 0xBA && d2[1] == 0x78 && d2[31] == 0xAD && (!pHash || memcmp(d1, d2, 32) == 0));
                pCls(hAlg, 0);
            }
        }
        if (hbc) FreeLibrary(hbc);

        g_ret = 1; g_err = 0;
        ROW("one=%08lX bad=%08lX auto=%08lX fin=%08lX aft=%08lX eq=%d",
            (unsigned long)s_one, (unsigned long)s_badlen,
            (unsigned long)s_auto, (unsigned long)s_fin,
            (unsigned long)s_after, match);
    }

    /* S129-WO-80: Loopback TCP MSG_PEEK partial/full + FIONREAD + shutdown(SD_SEND) EOF & WSAESHUTDOWN + double bind */
    if (CASE("S129-WO-80.ws2_loopback_peek_fionread_shutdown_bind")) {
        SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        SOCKET c = INVALID_SOCKET, a = INVALID_SOCKET;
        struct sockaddr_in sa;
        int slen = sizeof sa;
        int r_b2, e_b2, n_p1 = -1, n_p2 = -1, n_rd = -1, n_eof = -1, r_s_aft = -1, e_saft = 0, r_shbad = -1, e_shbad = 0;
        u_long av1 = 99, av2 = 99;
        char b1[8], b2[8], b3[8], beof[4];

        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        bind(ls, (struct sockaddr *)&sa, sizeof sa);
        r_b2 = bind(ls, (struct sockaddr *)&sa, sizeof sa); e_b2 = WSAGetLastError();
        getsockname(ls, (struct sockaddr *)&sa, &slen);
        listen(ls, 2);

        c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        connect(c, (struct sockaddr *)&sa, sizeof sa);
        a = accept(ls, NULL, NULL);

        send(c, "HELLO", 5, 0);
        {
            /* Wait up to 200ms via select for readability so loopback is 100% race-free */
            fd_set rfds; struct timeval tv = { 0, 200000 };
            FD_ZERO(&rfds); FD_SET(a, &rfds);
            select(0, &rfds, NULL, NULL, &tv);
        }
        memset(b1, 0, sizeof b1); memset(b2, 0, sizeof b2); memset(b3, 0, sizeof b3);
        n_p1 = recv(a, b1, 2, MSG_PEEK);
        n_p2 = recv(a, b2, 5, MSG_PEEK);
        ioctlsocket(a, FIONREAD, &av1);
        n_rd = recv(a, b3, 5, 0);
        ioctlsocket(a, FIONREAD, &av2);

        shutdown(c, SD_SEND);
        r_s_aft = send(c, "X", 1, 0); e_saft = WSAGetLastError();
        n_eof = recv(a, beof, 1, 0);
        r_shbad = shutdown(a, 99); e_shbad = WSAGetLastError();

        closesocket(a); closesocket(c); closesocket(ls);

        g_ret = 1; g_err = 0;
        ROW("b2=%d/%d p1=%d:%s p2=%d:%s av=%lu,%lu rd=%d:%s eof=%d saft=%d/%d shb=%d/%d",
            r_b2, e_b2, n_p1, b1, n_p2, b2, (unsigned long)av1, (unsigned long)av2,
            n_rd, b3, n_eof, r_s_aft, e_saft, r_shbad, e_shbad);
    }

    /* S129-WO-81: RtlUTF8ToUnicodeN & RtlUnicodeToUTF8N invalid sequences (STATUS_SOME_NOT_MAPPED + U+FFFD) & shortbuf */
    if (CASE("S129-WO-81.nt_rtl_utf8_unicode_n_replacement_and_shortbuf")) {
        typedef NTS (NTAPI *fn_u82u)(PWSTR, ULONG, PULONG, const char *, ULONG);
        typedef NTS (NTAPI *fn_u2u8)(char *, ULONG, PULONG, PCWSTR, ULONG);
        fn_u82u p82u = (fn_u82u)GET(g_nt, "RtlUTF8ToUnicodeN");
        fn_u2u8 pu28 = (fn_u2u8)GET(g_nt, "RtlUnicodeToUTF8N");
        const char bad_u8[3] = { 'A', (char)0xFF, 'B' };
        const WCHAR lone_sur[3] = { L'A', 0xD800, L'B' };
        WCHAR wout[8];
        BYTE u8out[16];
        ULONG n1 = 0, n2 = 0, n3 = 0, n4 = 0;
        NTS s_bad8 = -1, s_sm8 = -1, s_sur = -1, s_sm16 = -1;

        memset(wout, 0, sizeof wout); memset(u8out, 0, sizeof u8out);
        if (p82u && pu28) {
            s_bad8 = p82u(wout, sizeof wout, &n1, bad_u8, 3);
            s_sm8  = p82u(wout, 2, &n2, "ABCD", 4);
            s_sur  = pu28((char *)u8out, sizeof u8out, &n3, lone_sur, 6);
            s_sm16 = pu28((char *)u8out, 2, &n4, L"ABCD", 8);
        }

        g_ret = 1; g_err = 0;
        ROW("b8=%08lX:%lu:%04X,%04X sm8=%08lX:%lu sur=%08lX:%lu:%02X%02X%02X sm16=%08lX:%lu",
            (unsigned long)s_bad8, (unsigned long)n1, (unsigned)wout[0], (unsigned)wout[1],
            (unsigned long)s_sm8, (unsigned long)n2,
            (unsigned long)s_sur, (unsigned long)n3,
            (unsigned)u8out[1], (unsigned)u8out[2], (unsigned)u8out[3],
            (unsigned long)s_sm16, (unsigned long)n4);
    }

    /* S129-WO-82: IsThreadAFiber / ConvertThreadToFiber double-convert (1280) / ConvertFiberToThread double (1281) / CreateFiberEx bad flags */
    if (CASE("S129-WO-82.kernel32_fiber_double_convert_and_bad_flags")) {
        int f0, f1, f2, c2t1, c2t2;
        PVOID fib1, fib2, cfib, badf;
        DWORD e_fib2, e_c2t2, e_badf;
        char b1[16], b2[16], b3[16];

        f0 = IsThreadAFiber() ? 1 : 0;
        fib1 = ConvertThreadToFiber((PVOID)(ULONG_PTR)0x777u);
        f1 = IsThreadAFiber() ? 1 : 0;
        cfib = GetCurrentFiber();
        SetLastError(S129_SENT); fib2 = ConvertThreadToFiber(NULL); e_fib2 = GetLastError();
        SetLastError(S129_SENT); badf = CreateFiberEx(0, 0, 0xFFFFu, dummy_fiber_fn, NULL); e_badf = GetLastError();
        if (badf) DeleteFiber(badf);

        c2t1 = ConvertFiberToThread() ? 1 : 0;
        f2 = IsThreadAFiber() ? 1 : 0;
        SetLastError(S129_SENT); c2t2 = ConvertFiberToThread() ? 1 : 0; e_c2t2 = GetLastError();

        g_ret = 1; g_err = 0;
        ROW("f=%d,%d,%d eq=%d fib2=%d/%s badf=%d/%s c2t=%d,%d/%s",
            f0, f1, f2, fib1 != NULL && cfib == fib1,
            fib2 != NULL, fe(e_fib2, b1), badf != NULL, fe(e_badf, b2),
            c2t1, c2t2, fe(e_c2t2, b3));
    }

    WSACleanup();
}

static const Group g_groups[] = {
    { "env",         grp_env,           0, 0, 15000 },
    { "wo_loader",   grp_wo_loader,     0, 0, 20000 },
    { "wo_nt_sync",  grp_wo_nt_sync,    0, 0, 20000 },
    { "wo_proc_env", grp_wo_proc_env,   0, 0, 20000 },
    { "wo_gdi",      grp_wo_gdi,        0, 0, 20000 },
    { "wo_user32",   grp_wo_user32,     0, 0, 20000 },
    { "wo_com_shell",grp_wo_com_shell,  0, 0, 20000 },
    { "wo_net_crypto",grp_wo_net_crypto,0, 0, 20000 }
};

int main(int argc, char **argv)
{
    (void)SKIPROW;
    (void)ROWST;
    return frame_main(argc, argv, g_groups, (int)(sizeof g_groups / sizeof g_groups[0]), "s129");
}
