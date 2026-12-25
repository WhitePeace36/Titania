/* Hunt-11 Wave 1G regression tests (H11C-1..H11C-7):
 *   H11C-1: tt_nosuspend restored AFTER VCH & EXCEPTION_NONCONTINUABLE raise (x64 & i386, frame & top-level filter)
 *   H11C-2: i386 handler_no_code probes nest_record fields & return address safely (no signal-stack host fault)
 *   H11C-3: _fcloseall, _rmtmp, tt_crt_flush_all_exit drop files_mutex before guest setvbuf/IPH/nanosleep & non-blocking cs_init_mutex
 *   H11C-4: RtlUpcaseUnicodeString / RtlDowncaseUnicodeString with alloc==TRUE && dst==src
 *   H11C-5: _mbscat_s preserves valid DBCS trail bytes in lead-byte range (CP936 / CP932) while stripping genuine lone leads
 *   H11C-6: tt_crt_inherit_fds rejects count > size - sizeof(int) (i386 pointer wrap / OOB bypass) while keeping valid inheritance
 *   H11C-7: fmt_string %wZ / %Z under O_SAFE_PTRS (DbgPrint) single-read prevents guest-header TOCTOU AV
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <io.h>
#include <fcntl.h>
#include <errno.h>
#include <mbctype.h>
#include <mbstring.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } USTR;
typedef struct { USHORT Length; USHORT MaximumLength; char *Buffer; } ASTR;

typedef LONG (WINAPI *pRtlUpcaseUnicodeString)(USTR *, const USTR *, BOOLEAN);
typedef LONG (WINAPI *pRtlDowncaseUnicodeString)(USTR *, const USTR *, BOOLEAN);
typedef void (WINAPI *pRtlFreeUnicodeString)(USTR *);
typedef ULONG (__cdecl *pDbgPrintEx)(ULONG, ULONG, const char *, ...);
typedef int (__cdecl *p_mbscat_s)(unsigned char *, size_t, const unsigned char *);
typedef int (__cdecl *p_setmbcp)(int);
typedef int (__cdecl *p_fcloseall)(void);
typedef int (__cdecl *p_rmtmp)(void);
typedef void (__cdecl *iph_fn)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned, uintptr_t);
typedef iph_fn (__cdecl *p_set_invalid_parameter_handler)(iph_fn);

typedef HDC (WINAPI *pCreateCompatibleDC)(HDC);
typedef BOOL (WINAPI *pDeleteDC)(HDC);
typedef HBITMAP (WINAPI *pCreateDIBSection)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
typedef HGDIOBJ (WINAPI *pSelectObject)(HDC, HGDIOBJ);
typedef BOOL (WINAPI *pDeleteObject)(HGDIOBJ);
typedef COLORREF (WINAPI *pSetPixel)(HDC, int, int, COLORREF);
typedef LONGLONG (WINAPI *pTitaniaRegionTest)(int, DWORD);

static FARPROC gp(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, fn) : NULL;
}

static int run_self(const char *arg, const char *arg2, DWORD *exit_code)
{
    char exe[MAX_PATH], cmd[MAX_PATH * 2];
    if (!GetModuleFileNameA(NULL, exe, sizeof(exe))) return 0;
    if (arg2) snprintf(cmd, sizeof(cmd), "\"%s\" %s \"%s\"", exe, arg, arg2);
    else snprintf(cmd, sizeof(cmd), "\"%s\" %s", exe, arg);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0;
    DWORD w = WaitForSingleObject(pi.hProcess, 4000);
    DWORD ec = 0xDEAD;
    if (w != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 0xDEAD);
        WaitForSingleObject(pi.hProcess, 1000);
    } else {
        GetExitCodeProcess(pi.hProcess, &ec);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    *exit_code = ec;
    return w == WAIT_OBJECT_0;
}

/* ================================================================== H11C-1 */
typedef struct {
    HDC hdc;
    HANDLE hfile;
    HANDLE hmap;
    HBITMAP hbm;
    HGDIOBJ old_bm;
    void *bits;
    pSetPixel fn_SetPixel;
    HANDLE hit_ev;
    HANDLE done_ev;
    volatile LONG go_flag;
    volatile LONG spin_cnt;
    volatile LONG vch_hits;
    volatile LONG probe_timed_out;
    int mode; /* 0 = top-level filter + VCH, 1 = frame handler + VCH, 2 = frame noncontinuable */
    volatile LONG nc_hits;
    volatile DWORD nc_codes[2];
    char dib_base[MAX_PATH];
} H1cState;

static H1cState g_h1c;

static void h1c_grow_file(void)
{
    if (g_h1c.hfile) {
        SetFilePointer(g_h1c.hfile, 65536, NULL, FILE_BEGIN);
        SetEndOfFile(g_h1c.hfile);
    }
}

static void h1c_probe_suspend_in_vch(void)
{
    InterlockedExchange(&g_h1c.go_flag, 0);
    SetEvent(g_h1c.hit_ev);
    ULONGLONG t0 = GetTickCount64();
    while (!InterlockedCompareExchange(&g_h1c.go_flag, 0, 0)) {
        InterlockedIncrement(&g_h1c.spin_cnt);
        if (GetTickCount64() - t0 >= 400) {
            InterlockedIncrement(&g_h1c.probe_timed_out);
            break;
        }
        YieldProcessor();
    }
}

static LONG CALLBACK h1c_vch(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_IN_PAGE_ERROR) return EXCEPTION_CONTINUE_SEARCH;
    if (g_h1c.mode == 0 || g_h1c.mode == 1) {
        InterlockedIncrement(&g_h1c.vch_hits);
        h1c_probe_suspend_in_vch();
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG WINAPI h1c_top_filter(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_IN_PAGE_ERROR && g_h1c.hfile) {
        h1c_grow_file();
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

void h1c_do_fault_call(void)
{
    g_h1c.fn_SetPixel(g_h1c.hdc, 5, 100, 0x00112233u);
}

#ifdef _WIN64
static CONTEXT g_h1c_unwind_ctx;
void h1c_call_frame(void);
extern char h1c_frame_resume[];
__asm__(
    ".text\n"
    ".globl h1c_call_frame\n"
    ".def h1c_call_frame; .scl 2; .type 32; .endef\n"
    ".seh_proc h1c_call_frame\n"
    "h1c_call_frame:\n"
    "\tsubq $40, %rsp\n"
    "\t.seh_stackalloc 40\n"
    "\t.seh_endprologue\n"
    "\t.seh_handler h1c_frame_handler, @except, @unwind\n"
    "\tcall h1c_do_fault_call\n"
    "\tnop\n"
    ".globl h1c_frame_resume\n"
    "h1c_frame_resume:\n"
    "\tnop\n"
    "\taddq $40, %rsp\n"
    "\tret\n"
    "\t.seh_endproc\n"
);

EXCEPTION_DISPOSITION h1c_frame_handler(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    (void)ctx;
    if (rec->ExceptionFlags & EXCEPTION_UNWINDING) return ExceptionContinueSearch;
    if (g_h1c.mode == 1 && rec->ExceptionCode == STATUS_IN_PAGE_ERROR) {
        h1c_grow_file();
        return ExceptionContinueExecution;
    }
    if (g_h1c.mode == 2) {
        LONG idx = InterlockedIncrement(&g_h1c.nc_hits) - 1;
        if (idx < 2) g_h1c.nc_codes[idx] = rec->ExceptionCode;
        if (idx == 0 && rec->ExceptionCode == STATUS_IN_PAGE_ERROR) {
            h1c_grow_file();
            rec->ExceptionFlags |= EXCEPTION_NONCONTINUABLE;
            return ExceptionContinueExecution;
        }
        RtlUnwindEx(frame, h1c_frame_resume, rec, NULL, &g_h1c_unwind_ctx, dc->HistoryTable);
    }
    return ExceptionContinueSearch;
}
#else
static jmp_buf g_h1c_jmp;
static EXCEPTION_DISPOSITION __cdecl h1c_frame_handler32(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, void *disp)
{
    (void)frame; (void)ctx; (void)disp;
    if (rec->ExceptionFlags & EXCEPTION_UNWINDING) return ExceptionContinueSearch;
    if (g_h1c.mode == 1 && rec->ExceptionCode == STATUS_IN_PAGE_ERROR) {
        h1c_grow_file();
        return ExceptionContinueExecution;
    }
    if (g_h1c.mode == 2) {
        LONG idx = InterlockedIncrement(&g_h1c.nc_hits) - 1;
        if (idx < 2) g_h1c.nc_codes[idx] = rec->ExceptionCode;
        if (idx == 0 && rec->ExceptionCode == STATUS_IN_PAGE_ERROR) {
            h1c_grow_file();
            rec->ExceptionFlags |= EXCEPTION_NONCONTINUABLE;
            return ExceptionContinueExecution;
        }
        longjmp(g_h1c_jmp, 1);
    }
    return ExceptionContinueSearch;
}
static void h1c_call_frame(void)
{
    EXCEPTION_REGISTRATION_RECORD rec;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    rec.Handler = (PEXCEPTION_ROUTINE)h1c_frame_handler32;
    rec.Next = tib->ExceptionList;
    tib->ExceptionList = &rec;
    if (setjmp(g_h1c_jmp) == 0) {
        h1c_do_fault_call();
    }
    tib->ExceptionList = rec.Next;
}
#endif

static int h1c_setup_dib(const char *base_path, int idx)
{
    pCreateCompatibleDC pCDC = (pCreateCompatibleDC)(void *)gp("gdi32.dll", "CreateCompatibleDC");
    pCreateDIBSection pCDS = (pCreateDIBSection)(void *)gp("gdi32.dll", "CreateDIBSection");
    pSelectObject pSO = (pSelectObject)(void *)gp("gdi32.dll", "SelectObject");
    g_h1c.fn_SetPixel = (pSetPixel)(void *)gp("gdi32.dll", "SetPixel");
    if (!pCDC || !pCDS || !pSO || !g_h1c.fn_SetPixel) return 0;

    char fpath[MAX_PATH], rpath[MAX_PATH], cpath[MAX_PATH];
    snprintf(fpath, sizeof(fpath), "%s.%d", base_path, idx);
    snprintf(rpath, sizeof(rpath), "%s.%d.ready", base_path, idx);
    snprintf(cpath, sizeof(cpath), "%s.%d.cut", base_path, idx);
    g_h1c.hfile = CreateFileA(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_h1c.hfile == INVALID_HANDLE_VALUE) { g_h1c.hfile = NULL; return 0; }
    h1c_grow_file();

    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = 64;
    bi.bmiHeader.biHeight = -256;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 24;
    bi.bmiHeader.biCompression = BI_RGB;

    g_h1c.hdc = pCDC(NULL);
    g_h1c.hmap = CreateFileMappingA(g_h1c.hfile, NULL, PAGE_READWRITE, 0, 0, NULL);
    g_h1c.hbm = g_h1c.hmap ? pCDS(g_h1c.hdc, &bi, DIB_RGB_COLORS, &g_h1c.bits, g_h1c.hmap, 0) : NULL;
    if (!g_h1c.hdc || !g_h1c.hbm || !g_h1c.bits) return 0;
    g_h1c.old_bm = pSO(g_h1c.hdc, g_h1c.hbm);

    /* Signal host helper to truncate the mapped file to 4096 bytes so row 100 raises SIGBUS inside gdi_guard */
    HANDLE hr = CreateFileA(rpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hr != INVALID_HANDLE_VALUE) CloseHandle(hr);
    for (int i = 0; i < 300; i++) {
        if (GetFileAttributesA(cpath) != INVALID_FILE_ATTRIBUTES) return 1;
        Sleep(5);
    }
    return 0;
}

static void h1c_teardown_dib(void)
{
    pSelectObject pSO = (pSelectObject)(void *)gp("gdi32.dll", "SelectObject");
    pDeleteObject pDO = (pDeleteObject)(void *)gp("gdi32.dll", "DeleteObject");
    pDeleteDC pDD = (pDeleteDC)(void *)gp("gdi32.dll", "DeleteDC");
    h1c_grow_file();
    if (g_h1c.hdc && g_h1c.old_bm && pSO) pSO(g_h1c.hdc, g_h1c.old_bm);
    if (g_h1c.hbm && pDO) pDO(g_h1c.hbm);
    if (g_h1c.hmap) CloseHandle(g_h1c.hmap);
    if (g_h1c.hfile) CloseHandle(g_h1c.hfile);
    if (g_h1c.hdc && pDD) pDD(g_h1c.hdc);
    g_h1c.hdc = NULL; g_h1c.hfile = NULL; g_h1c.hmap = NULL; g_h1c.hbm = NULL; g_h1c.old_bm = NULL; g_h1c.bits = NULL;
}

static DWORD WINAPI h1c_worker(void *param)
{
    (void)param;
    if (g_h1c.mode == 0) {
        h1c_do_fault_call();
    } else {
        h1c_call_frame();
    }
    SetEvent(g_h1c.done_ev);
    return 0;
}

static void test_h11c1_vch_suspend_mode(const char *dib_base, int mode, const char *label)
{
    memset(&g_h1c, 0, sizeof(g_h1c));
    g_h1c.mode = mode;
    if (!h1c_setup_dib(dib_base, mode)) { CHECK(0, "H11C-1 %s: DIB setup/cut failed", label); h1c_teardown_dib(); return; }
    g_h1c.hit_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_h1c.done_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    PVOID vh = AddVectoredContinueHandler(1, h1c_vch);
    LPTOP_LEVEL_EXCEPTION_FILTER prev_top = NULL;
    if (mode == 0) prev_top = SetUnhandledExceptionFilter(h1c_top_filter);

    HANDLE th = CreateThread(NULL, 0, h1c_worker, NULL, 0, NULL);
    CHECK(th != NULL, "H11C-1 %s: CreateThread", label);
    if (th) {
        DWORD w = WaitForSingleObject(g_h1c.hit_ev, 2000);
        CHECK(w == WAIT_OBJECT_0, "H11C-1 %s: VCH hit event (w=%lu)", label, (unsigned long)w);
        if (w == WAIT_OBJECT_0) {
            DWORD sc = SuspendThread(th);
            CHECK(sc != (DWORD)-1, "H11C-1 %s: SuspendThread", label);
            LONG s1 = InterlockedCompareExchange(&g_h1c.spin_cnt, 0, 0);
            Sleep(30);
            LONG s2 = InterlockedCompareExchange(&g_h1c.spin_cnt, 0, 0);
            CHECK(s1 == s2, "H11C-1 %s: worker kept spinning while suspended (s1=%ld s2=%ld, tt_nosuspend leaked >0!)", label, (long)s1, (long)s2);
            InterlockedExchange(&g_h1c.go_flag, 1);
            if (sc != (DWORD)-1) ResumeThread(th);
        }
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
    }
    CHECK(g_h1c.vch_hits == 1, "H11C-1 %s: vch_hits=%ld (want 1)", label, (long)g_h1c.vch_hits);
    CHECK(g_h1c.probe_timed_out == 0, "H11C-1 %s: SuspendThread blocked in VCH (tt_nosuspend leaked >0!)", label);

    if (mode == 0) SetUnhandledExceptionFilter(prev_top);
    RemoveVectoredContinueHandler(vh);
    CloseHandle(g_h1c.hit_ev);
    CloseHandle(g_h1c.done_ev);
    h1c_teardown_dib();
}

static int child_h11c1_noncontinuable(const char *dib_base)
{
    memset(&g_h1c, 0, sizeof(g_h1c));
    g_h1c.mode = 2;
    if (!h1c_setup_dib(dib_base, 2)) { h1c_teardown_dib(); return 10; }
    h1c_call_frame();
    h1c_teardown_dib();
    if (g_h1c.nc_hits != 2) { fprintf(stderr, "nc_hits=%ld\n", (long)g_h1c.nc_hits); return 11; }
    if (g_h1c.nc_codes[0] != STATUS_IN_PAGE_ERROR) { fprintf(stderr, "nc_codes[0]=%#lx\n", (unsigned long)g_h1c.nc_codes[0]); return 12; }
    if (g_h1c.nc_codes[1] != STATUS_NONCONTINUABLE_EXCEPTION) { fprintf(stderr, "nc_codes[1]=%#lx\n", (unsigned long)g_h1c.nc_codes[1]); return 13; }
    return 0;
}

static void test_h11c1(const char *dib_base)
{
    CHECK(dib_base != NULL, "H11C-1 requires dib_base path from runner");
    if (!dib_base) return;
    test_h11c1_vch_suspend_mode(dib_base, 0, "unhandled+VCH");
    test_h11c1_vch_suspend_mode(dib_base, 1, "frame+VCH");
    DWORD ec = 0xDEAD;
    int ok = run_self("--child-h11c1-nc", dib_base, &ec);
    CHECK(ok && ec == 0, "H11C-1 frame EXCEPTION_NONCONTINUABLE under nosuspend: ok=%d ec=%#lx", ok, (unsigned long)ec);
}

/* ================================================================== H11C-2 */
#ifndef _WIN64
static BYTE *g_h1c2_nx;
static void *g_h1c2_noacc;
static EXCEPTION_REGISTRATION_RECORD *g_h1c2_saved_chain;
static volatile LONG g_h1c2_veh_hits;

static LONG CALLBACK h1c2_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        (BYTE *)(uintptr_t)ep->ContextRecord->Eip == g_h1c2_nx) {
        NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
        tib->ExceptionList = g_h1c2_saved_chain;
        if (g_h1c2_noacc) {
            DWORD old = 0;
            VirtualProtect(g_h1c2_noacc, 4096, PAGE_READWRITE, &old);
        }
        InterlockedIncrement(&g_h1c2_veh_hits);
        ep->ContextRecord->Eip = *(DWORD *)(uintptr_t)ep->ContextRecord->Esp;
        ep->ContextRecord->Esp += 4;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

__attribute__((noinline)) static void h1c2_call_nx(void *bad_chain)
{
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    g_h1c2_saved_chain = tib->ExceptionList;
    tib->ExceptionList = (EXCEPTION_REGISTRATION_RECORD *)bad_chain;
    ((void (*)(void))(void *)g_h1c2_nx)();
    tib->ExceptionList = g_h1c2_saved_chain;
}

static int child_h11c2_i386(void)
{
    volatile char hole[16384];
    memset((void *)hole, 0, sizeof(hole));
    uintptr_t p = ((uintptr_t)hole + 4095u) & ~(uintptr_t)4095u;
    /* Ensure there is a readable page right before p for the straddling subcase */
    if (p < (uintptr_t)hole + 4096u) p += 4096u;
    g_h1c2_noacc = (void *)p;
    g_h1c2_nx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_h1c2_nx) return 20;
    g_h1c2_nx[0] = 0xC3; /* ret */

    PVOID vh = AddVectoredExceptionHandler(1, h1c2_veh);
    DWORD old = 0;
    /* Subcase A: fs:[0] points directly to PAGE_NOACCESS on this stack above esp */
    g_h1c2_veh_hits = 0;
    if (!VirtualProtect(g_h1c2_noacc, 4096, PAGE_NOACCESS, &old)) return 21;
    h1c2_call_nx(g_h1c2_noacc);
    if (g_h1c2_veh_hits != 1) return 22;

    /* Subcase B: fs:[0] straddles boundary (r.Next/r.Handler readable, frame/listed in PAGE_NOACCESS) */
    g_h1c2_veh_hits = 0;
    if (!VirtualProtect(g_h1c2_noacc, 4096, PAGE_NOACCESS, &old)) return 23;
    h1c2_call_nx((char *)g_h1c2_noacc - 8);
    if (g_h1c2_veh_hits != 1) return 24;

    RemoveVectoredExceptionHandler(vh);
    VirtualFree(g_h1c2_nx, 0, MEM_RELEASE);
    return 0;
}
#endif

static void test_h11c2(void)
{
#ifndef _WIN64
    DWORD ec = 0xDEAD;
    int ok = run_self("--child-h11c2", NULL, &ec);
    CHECK(ok && ec == 0, "H11C-2 i386 handler_no_code probe: ok=%d ec=%#lx", ok, (unsigned long)ec);
#endif
}

/* ================================================================== H11C-3 */
static char *g_h1c3_buf;
static volatile LONG g_h1c3_veh_hits;

static LONG CALLBACK h1c3_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION && g_h1c3_buf &&
        ep->ExceptionRecord->NumberParameters >= 2) {
        uintptr_t addr = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
        uintptr_t base = (uintptr_t)g_h1c3_buf;
        if (addr >= base && addr < base + 4096u) {
            DWORD old = 0;
            VirtualProtect(g_h1c3_buf, 4096, PAGE_READWRITE, &old);
            InterlockedIncrement(&g_h1c3_veh_hits);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int child_h11c3_fcloseall(void)
{
    p_fcloseall fn_fcloseall = (p_fcloseall)(void *)gp("msvcrt.dll", "_fcloseall");
    if (!fn_fcloseall) return 30;
    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof(dir), dir);
    GetTempFileNameA(dir, "h3a", 0, path);
    FILE *f = fopen(path, "w");
    if (!f) return 31;
    g_h1c3_buf = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_h1c3_buf) return 32;
    setvbuf(f, g_h1c3_buf, _IOFBF, 4096);
    fwrite("hello-fcloseall", 1, 15, f);
    PVOID vh = AddVectoredExceptionHandler(1, h1c3_veh);
    g_h1c3_veh_hits = 0;
    DWORD old = 0;
    VirtualProtect(g_h1c3_buf, 4096, PAGE_NOACCESS, &old);
    int closed = fn_fcloseall();
    RemoveVectoredExceptionHandler(vh);
    VirtualFree(g_h1c3_buf, 0, MEM_RELEASE);
    g_h1c3_buf = NULL;
    DeleteFileA(path);
    if (g_h1c3_veh_hits < 1 || closed < 1) return 33;
    return 0;
}

static int child_h11c3_rmtmp(void)
{
    p_rmtmp fn_rmtmp = (p_rmtmp)(void *)gp("msvcrt.dll", "_rmtmp");
    if (!fn_rmtmp) return 34;
    FILE *f = tmpfile();
    if (!f) return 35;
    _setmode(_fileno(f), _O_TEXT);
    g_h1c3_buf = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_h1c3_buf) return 36;
    setvbuf(f, g_h1c3_buf, _IOFBF, 4096);
    fwrite("hello-rmtmp", 1, 11, f);
    PVOID vh = AddVectoredExceptionHandler(1, h1c3_veh);
    g_h1c3_veh_hits = 0;
    DWORD old = 0;
    VirtualProtect(g_h1c3_buf, 4096, PAGE_NOACCESS, &old);
    int removed = fn_rmtmp();
    RemoveVectoredExceptionHandler(vh);
    VirtualFree(g_h1c3_buf, 0, MEM_RELEASE);
    g_h1c3_buf = NULL;
    if (g_h1c3_veh_hits < 1 || removed < 1) return 37;
    return 0;
}

static int child_h11c3_exit_flush(const char *path)
{
    pTitaniaRegionTest fn_rt = (pTitaniaRegionTest)(void *)gp("kernel32.dll", "TitaniaRegionTest");
    if (!fn_rt) return 37;
    FILE *f = fopen(path, "w");
    if (!f) return 38;
    g_h1c3_buf = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_h1c3_buf) return 39;
    setvbuf(f, g_h1c3_buf, _IOFBF, 4096);
    fwrite("exitflush", 1, 9, f);
    PVOID vh = AddVectoredExceptionHandler(1, h1c3_veh);
    g_h1c3_veh_hits = 0;
    DWORD old = 0;
    VirtualProtect(g_h1c3_buf, 4096, PAGE_NOACCESS, &old);
    /* Directly invoke tt_crt_flush_all_exit(0) via test hook op 17 (requires TITANIA_TEST_HOOKS=1) */
    if (fn_rt(17, 0) != 0) return 40;
    RemoveVectoredExceptionHandler(vh);
    fclose(f);
    VirtualFree(g_h1c3_buf, 0, MEM_RELEASE);
    g_h1c3_buf = NULL;
    return g_h1c3_veh_hits >= 1 ? 0 : 41;
}

static volatile LONG g_iph_called;
static volatile LONG g_iph_worker_ok;
static char g_iph_path[MAX_PATH];

static DWORD WINAPI h1c3_iph_worker(void *param)
{
    (void)param;
    FILE *f = fopen(g_iph_path, "wb");
    if (f) {
        fclose(f);
        InterlockedExchange(&g_iph_worker_ok, 1);
    }
    return 0;
}

static void __cdecl h1c3_iph(const wchar_t *expr, const wchar_t *fn, const wchar_t *file, unsigned line, uintptr_t res)
{
    (void)expr; (void)fn; (void)file; (void)line; (void)res;
    if (InterlockedIncrement(&g_iph_called) == 1) {
        HANDLE th = CreateThread(NULL, 0, h1c3_iph_worker, NULL, 0, NULL);
        if (th) {
            if (WaitForSingleObject(th, 1000) != WAIT_OBJECT_0) {
                TerminateThread(th, 1);
            }
            CloseHandle(th);
        }
    }
}

static int child_h11c3_iph_nolock(void)
{
    p_set_invalid_parameter_handler fn_set_iph = (p_set_invalid_parameter_handler)(void *)gp("ucrtbase.dll", "_set_invalid_parameter_handler");
    p_fcloseall fn_fcloseall = (p_fcloseall)(void *)gp("msvcrt.dll", "_fcloseall");
    if (!fn_set_iph || !fn_fcloseall) return 41;
    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof(dir), dir);
    GetTempFileNameA(dir, "h3i", 0, path);
    GetTempFileNameA(dir, "h3w", 0, g_iph_path);
    FILE *f = fopen(path, "wb");
    if (!f) return 42;
    /* Closing underlying fd makes _fcloseall -> _close(fd) fire invalid-parameter handler */
    _close(_fileno(f));
    iph_fn prev = fn_set_iph(h1c3_iph);
    fn_fcloseall();
    fn_set_iph(prev);
    DeleteFileA(path);
    DeleteFileA(g_iph_path);
    if (!g_iph_called) return 43;
    if (!g_iph_worker_ok) return 44; /* deadlocked on files_mutex! */
    return 0;
}

static void test_h11c3(void)
{
    DWORD ec = 0xDEAD;
    int ok = run_self("--child-h11c3-fcloseall", NULL, &ec);
    CHECK(ok && ec == 0, "H11C-3 _fcloseall setvbuf fault: ok=%d ec=%#lx", ok, (unsigned long)ec);

    ok = run_self("--child-h11c3-rmtmp", NULL, &ec);
    CHECK(ok && ec == 0, "H11C-3 _rmtmp setvbuf fault: ok=%d ec=%#lx", ok, (unsigned long)ec);

    ok = run_self("--child-h11c3-iph", NULL, &ec);
    CHECK(ok && ec == 0, "H11C-3 _fcloseall IPH off files_mutex: ok=%d ec=%#lx", ok, (unsigned long)ec);

    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof(dir), dir);
    GetTempFileNameA(dir, "h3e", 0, path);
    ok = run_self("--child-h11c3-exit", path, &ec);
    CHECK(ok && ec == 0, "H11C-3 exit flush setvbuf fault: ok=%d ec=%#lx", ok, (unsigned long)ec);
    if (ok && ec == 0) {
        FILE *f = fopen(path, "rb");
        char buf[32] = {0};
        size_t n = f ? fread(buf, 1, sizeof(buf) - 1, f) : 0;
        if (f) fclose(f);
        CHECK(n == 9 && memcmp(buf, "exitflush", 9) == 0, "H11C-3 exit flush data: n=%zu '%s'", n, buf);
    }
    DeleteFileA(path);
}

/* ================================================================== H11C-4 */
static void test_h11c4(void)
{
    pRtlUpcaseUnicodeString fn_up = (pRtlUpcaseUnicodeString)(void *)gp("ntdll.dll", "RtlUpcaseUnicodeString");
    pRtlDowncaseUnicodeString fn_dn = (pRtlDowncaseUnicodeString)(void *)gp("ntdll.dll", "RtlDowncaseUnicodeString");
    pRtlFreeUnicodeString fn_free = (pRtlFreeUnicodeString)(void *)gp("ntdll.dll", "RtlFreeUnicodeString");
    CHECK(fn_up && fn_dn && fn_free, "H11C-4 resolve Rtl*UnicodeString");
    if (!fn_up || !fn_dn || !fn_free) return;

    /* dst == src && alloc == TRUE: RtlUpcaseUnicodeString */
    WCHAR orig_up[] = L"Hello, World! 123";
    USTR u = { (USHORT)(17 * sizeof(WCHAR)), (USHORT)(18 * sizeof(WCHAR)), orig_up };
    LONG st = fn_up(&u, &u, TRUE);
    CHECK(st == 0, "H11C-4 Upcase(dst==src, TRUE) st=%#lx", (unsigned long)st);
    CHECK(u.Buffer != NULL && u.Buffer != orig_up, "H11C-4 Upcase allocated new buffer");
    CHECK(u.Length == 34 && u.MaximumLength == 36, "H11C-4 Upcase len=%u max=%u", u.Length, u.MaximumLength);
    if (u.Buffer) {
        CHECK(wcscmp(u.Buffer, L"HELLO, WORLD! 123") == 0, "H11C-4 Upcase content mismatch");
        CHECK(wcscmp(orig_up, L"Hello, World! 123") == 0, "H11C-4 Upcase mutated original buffer");
        fn_free(&u);
    }

    /* dst == src && alloc == TRUE: RtlDowncaseUnicodeString */
    WCHAR orig_dn[] = L"HELLO, World! 123";
    USTR d = { (USHORT)(17 * sizeof(WCHAR)), (USHORT)(18 * sizeof(WCHAR)), orig_dn };
    st = fn_dn(&d, &d, TRUE);
    CHECK(st == 0, "H11C-4 Downcase(dst==src, TRUE) st=%#lx", (unsigned long)st);
    CHECK(d.Buffer != NULL && d.Buffer != orig_dn, "H11C-4 Downcase allocated new buffer");
    CHECK(d.Length == 34 && d.MaximumLength == 36, "H11C-4 Downcase len=%u max=%u", d.Length, d.MaximumLength);
    if (d.Buffer) {
        CHECK(wcscmp(d.Buffer, L"hello, world! 123") == 0, "H11C-4 Downcase content mismatch");
        CHECK(wcscmp(orig_dn, L"HELLO, World! 123") == 0, "H11C-4 Downcase mutated original buffer");
        fn_free(&d);
    }

    /* Edge case: empty string dst == src && alloc == TRUE */
    USTR e = { 0, 0, NULL };
    st = fn_up(&e, &e, TRUE);
    CHECK(st == 0 && e.Length == 0 && e.MaximumLength == 2 && e.Buffer && e.Buffer[0] == 0, "H11C-4 Upcase empty");
    if (e.Buffer) fn_free(&e);

    /* Edge case: in-place dst == src && alloc == FALSE */
    WCHAR ip[] = L"AbCdEf";
    USTR uip = { (USHORT)(6 * sizeof(WCHAR)), (USHORT)(7 * sizeof(WCHAR)), ip };
    st = fn_up(&uip, &uip, FALSE);
    CHECK(st == 0 && uip.Buffer == ip && wcscmp(ip, L"ABCDEF") == 0, "H11C-4 Upcase in-place FALSE");
    st = fn_dn(&uip, &uip, FALSE);
    CHECK(st == 0 && uip.Buffer == ip && wcscmp(ip, L"abcdef") == 0, "H11C-4 Downcase in-place FALSE");
}

/* ================================================================== H11C-5 */
static void test_h11c5(void)
{
    p_mbscat_s fn_cat = (p_mbscat_s)(void *)gp("msvcrt.dll", "_mbscat_s");
    p_setmbcp fn_setcp = (p_setmbcp)(void *)gp("msvcrt.dll", "_setmbcp");
    CHECK(fn_cat && fn_setcp, "H11C-5 resolve _mbscat_s/_setmbcp");
    if (!fn_cat || !fn_setcp) return;

    /* CP936 (GBK): 0xB0 0xA1 ("啊") and 0xB0 0xA2 ("阿") both have trail bytes in lead range 0x81..0xFE */
    CHECK(fn_setcp(936) == 0, "H11C-5 _setmbcp(936)");
    unsigned char dst[32] = { 0xB0, 0xA1, 0x00 };
    const unsigned char src[] = { 0xB0, 0xA2, 0x00 };
    errno = 0;
    int r = fn_cat(dst, sizeof(dst), src);
    CHECK(r == 0 && errno == 0, "H11C-5 CP936 valid DBCS: r=%d errno=%d", r, errno);
    CHECK(dst[0] == 0xB0 && dst[1] == 0xA1 && dst[2] == 0xB0 && dst[3] == 0xA2 && dst[4] == 0,
          "H11C-5 CP936 bytes: %02x %02x %02x %02x %02x", dst[0], dst[1], dst[2], dst[3], dst[4]);

    /* Genuine lone lead in dst (0xB0 0xA1 0xB0) still stripped with EILSEQ */
    unsigned char d_lone[32] = { 0xB0, 0xA1, 0xB0, 0x00 };
    errno = 0;
    r = fn_cat(d_lone, sizeof(d_lone), (const unsigned char *)"X");
    CHECK(r == EILSEQ && errno == EILSEQ, "H11C-5 CP936 lone lead in d: r=%d errno=%d", r, errno);
    CHECK(d_lone[0] == 0xB0 && d_lone[1] == 0xA1 && d_lone[2] == 'X' && d_lone[3] == 0,
          "H11C-5 CP936 lone lead in d bytes: %02x %02x %02x %02x", d_lone[0], d_lone[1], d_lone[2], d_lone[3]);

    /* Genuine lone lead in src (0xB0 0xA1 0xB0) still stripped with EILSEQ */
    unsigned char d_ok[32] = { 'A', 0x00 };
    const unsigned char s_lone[] = { 0xB0, 0xA1, 0xB0, 0x00 };
    errno = 0;
    r = fn_cat(d_ok, sizeof(d_ok), s_lone);
    CHECK(r == EILSEQ && errno == EILSEQ, "H11C-5 CP936 lone lead in s: r=%d errno=%d", r, errno);
    CHECK(d_ok[0] == 'A' && d_ok[1] == 0xB0 && d_ok[2] == 0xA1 && d_ok[3] == 0,
          "H11C-5 CP936 lone lead in s bytes: %02x %02x %02x %02x", d_ok[0], d_ok[1], d_ok[2], d_ok[3]);

    /* CP932 (Shift-JIS): 0x88 0x9F ("亜") has trail byte 0x9F in lead range 0x81..0x9F */
    CHECK(fn_setcp(932) == 0, "H11C-5 _setmbcp(932)");
    unsigned char sj[32] = { 0x88, 0x9F, 0x00 };
    const unsigned char sj_s[] = { 0x88, 0x9F, 0x00 };
    errno = 0;
    r = fn_cat(sj, sizeof(sj), sj_s);
    CHECK(r == 0 && errno == 0, "H11C-5 CP932 valid DBCS: r=%d errno=%d", r, errno);
    CHECK(sj[0] == 0x88 && sj[1] == 0x9F && sj[2] == 0x88 && sj[3] == 0x9F && sj[4] == 0,
          "H11C-5 CP932 bytes: %02x %02x %02x %02x %02x", sj[0], sj[1], sj[2], sj[3], sj[4]);

    fn_setcp(_MB_CP_ANSI);
}

/* ================================================================== H11C-6 */
static int child_h11c6_bad(void)
{
    intptr_t osf = _get_osfhandle(3);
    if (osf != -1) {
        fprintf(stderr, "H11C-6 child_bad: bogus fd 3 inherited! osf=%#Ix\n", (size_t)osf);
        return 60;
    }
    return 0;
}

static int child_h11c6_ok(void)
{
    intptr_t osf = _get_osfhandle(3);
    if (osf == -1 || osf == 0) {
        fprintf(stderr, "H11C-6 child_ok: valid fd 3 NOT inherited! osf=%#Ix\n", (size_t)osf);
        return 61;
    }
    char buf[8] = {0};
    int rd = _read(3, buf, 4);
    if (rd != 4 || memcmp(buf, "INHR", 4) != 0) {
        fprintf(stderr, "H11C-6 child_ok: read failed rd=%d\n", rd);
        return 62;
    }
    return 0;
}

static void test_h11c6(void)
{
    char exe[MAX_PATH], dir[MAX_PATH], path[MAX_PATH], cmd[MAX_PATH * 2];
    if (!GetModuleFileNameA(NULL, exe, sizeof(exe))) { CHECK(0, "H11C-6 GetModuleFileNameA"); return; }
    GetTempPathA(sizeof(dir), dir);
    GetTempFileNameA(dir, "h6f", 0, path);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "H11C-6 CreateFileA");
    if (h == INVALID_HANDLE_VALUE) { DeleteFileA(path); return; }
    DWORD wr = 0;
    WriteFile(h, "INHR", 4, &wr, NULL);
    SetFilePointer(h, 0, NULL, FILE_BEGIN);

    /* Crafted blob: count = 0xFFFFFFFC wraps hs = flags + count back to blob on i386 */
    BYTE bad_blob[24];
    memset(bad_blob, 0, sizeof(bad_blob));
    unsigned bad_count = 0xFFFFFFFCu;
    memcpy(bad_blob, &bad_count, 4);
    bad_blob[7] = 0x01; /* flags[3] = FOPEN */
    DWORD h32 = (DWORD)(uintptr_t)h;
    memcpy(bad_blob + 12, &h32, 4); /* hs[3] when hs wraps to bad_blob on i386 */

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.cbReserved2 = sizeof(bad_blob);
    si.lpReserved2 = bad_blob;
    memset(&pi, 0, sizeof(pi));
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-h11c6-bad", exe);
    BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "H11C-6 CreateProcessA bad_blob");
    if (ok) {
        DWORD w = WaitForSingleObject(pi.hProcess, 4000);
        DWORD ec = 0xDEAD;
        if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
        else TerminateProcess(pi.hProcess, 0xDEAD);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "H11C-6 bad_blob rejected: w=%lu ec=%#lx", (unsigned long)w, (unsigned long)ec);
    }

    /* Valid blob: count = 4, flags[3] = 0x01, handle at offset 4 + 4 + 3*sizeof(HANDLE) */
    BYTE ok_blob[4 + 4 + 4 * sizeof(HANDLE)];
    memset(ok_blob, 0, sizeof(ok_blob));
    unsigned ok_count = 4;
    memcpy(ok_blob, &ok_count, 4);
    ok_blob[4 + 3] = 0x01;
    memcpy(ok_blob + 4 + 4 + 3 * sizeof(HANDLE), &h, sizeof(HANDLE));
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.cbReserved2 = (WORD)sizeof(ok_blob);
    si.lpReserved2 = ok_blob;
    memset(&pi, 0, sizeof(pi));
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-h11c6-ok", exe);
    ok = CreateProcessA(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "H11C-6 CreateProcessA ok_blob");
    if (ok) {
        DWORD w = WaitForSingleObject(pi.hProcess, 4000);
        DWORD ec = 0xDEAD;
        if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
        else TerminateProcess(pi.hProcess, 0xDEAD);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "H11C-6 ok_blob inherited: w=%lu ec=%#lx", (unsigned long)w, (unsigned long)ec);
    }

    CloseHandle(h);
    DeleteFileA(path);
}

/* ================================================================== H11C-7 */
static USTR g_h1c7_us;
static WCHAR g_h1c7_valid[8] = L"ABCD";
static volatile LONG g_h1c7_stop;
static volatile LONG g_h1c7_av_hits;
static jmp_buf g_h1c7_jmp;
static volatile LONG g_h1c7_armed;

static LONG CALLBACK h1c7_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        InterlockedCompareExchange(&g_h1c7_armed, 0, 0)) {
        InterlockedIncrement(&g_h1c7_av_hits);
        longjmp(g_h1c7_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI h1c7_flipper(void *param)
{
    (void)param;
    while (!InterlockedCompareExchange(&g_h1c7_stop, 0, 0)) {
        g_h1c7_us.Buffer = g_h1c7_valid;
        g_h1c7_us.Length = 8;
        MemoryBarrier();
        g_h1c7_us.Buffer = (WCHAR *)(uintptr_t)0x1000u;
        g_h1c7_us.Length = 0xFFFEu;
        MemoryBarrier();
    }
    return 0;
}

static void test_h11c7(void)
{
    pDbgPrintEx fn_dbg = (pDbgPrintEx)(void *)gp("ntdll.dll", "DbgPrintEx");
    CHECK(fn_dbg != NULL, "H11C-7 resolve DbgPrintEx");
    if (!fn_dbg) return;

    /* Static checks: valid %wZ/%Z and bad %wZ buffer */
    USTR good_u = { 8, 10, g_h1c7_valid };
    ASTR good_a = { 4, 5, (char *)"test" };
    USTR bad_u = { 8, 8, (WCHAR *)(uintptr_t)0x1000u };
    CHECK(fn_dbg(101, 0, "%wZ", &good_u) == 0, "H11C-7 DbgPrintEx valid %%wZ");
    CHECK(fn_dbg(101, 0, "%Z", &good_a) == 0, "H11C-7 DbgPrintEx valid %%Z");
    CHECK(fn_dbg(101, 0, "%wZ", &bad_u) == (ULONG)STATUS_ACCESS_VIOLATION, "H11C-7 DbgPrintEx bad %%wZ returns AV");

    /* Race test: flipper toggles Buffer/Length concurrently during DbgPrintEx("%wZ") */
    g_h1c7_us.Length = 8;
    g_h1c7_us.MaximumLength = 10;
    g_h1c7_us.Buffer = g_h1c7_valid;
    g_h1c7_stop = 0;
    g_h1c7_av_hits = 0;

    PVOID vh = AddVectoredExceptionHandler(1, h1c7_veh);
    HANDLE th = CreateThread(NULL, 0, h1c7_flipper, NULL, 0, NULL);
    CHECK(th != NULL, "H11C-7 CreateThread flipper");
    if (th) {
        for (int i = 0; i < 8000 && !g_h1c7_av_hits; i++) {
            InterlockedExchange(&g_h1c7_armed, 1);
            if (setjmp(g_h1c7_jmp) == 0) {
                ULONG st = fn_dbg(101, 0, "%wZ", &g_h1c7_us);
                (void)st;
            }
            InterlockedExchange(&g_h1c7_armed, 0);
        }
        InterlockedExchange(&g_h1c7_stop, 1);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
    }
    RemoveVectoredExceptionHandler(vh);
    CHECK(g_h1c7_av_hits == 0, "H11C-7 DbgPrintEx %%wZ TOCTOU AV hits=%ld (want 0)", (long)g_h1c7_av_hits);
}

int main(int argc, char **argv)
{
    if (argc >= 2) {
        if (!strcmp(argv[1], "--child-h11c1-nc") && argc >= 3) return child_h11c1_noncontinuable(argv[2]);
#ifndef _WIN64
        if (!strcmp(argv[1], "--child-h11c2")) return child_h11c2_i386();
#endif
        if (!strcmp(argv[1], "--child-h11c3-fcloseall")) return child_h11c3_fcloseall();
        if (!strcmp(argv[1], "--child-h11c3-rmtmp")) return child_h11c3_rmtmp();
        if (!strcmp(argv[1], "--child-h11c3-iph")) return child_h11c3_iph_nolock();
        if (!strcmp(argv[1], "--child-h11c3-exit") && argc >= 3) return child_h11c3_exit_flush(argv[2]);
        if (!strcmp(argv[1], "--child-h11c6-bad")) return child_h11c6_bad();
        if (!strcmp(argv[1], "--child-h11c6-ok")) return child_h11c6_ok();
    }

    const char *dib_base = (argc >= 2 && argv[1][0] != '-') ? argv[1] : NULL;
    test_h11c1(dib_base);
    test_h11c2();
    test_h11c3();
    test_h11c4();
    test_h11c5();
    test_h11c6();
    test_h11c7();

    if (g_fail) {
        fprintf(stderr, "TEST_H11_W1G_SEH_CRT_1440 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H11_W1G_SEH_CRT_1440 OK\n");
    return 0;
}
