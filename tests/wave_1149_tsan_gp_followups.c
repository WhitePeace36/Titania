/* Wave 1149: Regression test for deferred TSan data races, signal-safety bugs,
 * SetThreadDescription comm race, and lock-held / unprobed-pointer guard-page fixes.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <stdint.h>
#include "linux_id.h"

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

typedef LONG NTSTATUS;
#define ST_OK ((NTSTATUS)0x00000000L)
#define ST_AV ((NTSTATUS)0xC0000005L)
#define GP(mod, name) ((void *)GetProcAddress((mod), (name)))

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_;

typedef struct {
    union {
        NTSTATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

/* ---- VEH helper for fault-injection ---- */
static jmp_buf g_jb;
static volatile int g_veh_armed;
static volatile DWORD g_veh_code;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        g_veh_armed = 0;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_AV_OR_ERR(stmt, err_ok_expr, label) do { \
    volatile int caught_ = 0; \
    g_veh_code = 0; \
    g_veh_armed = 1; \
    if (!setjmp(g_jb)) { \
        stmt; \
        g_veh_armed = 0; \
    } else { \
        caught_ = 1; \
    } \
    CHECK(caught_ || (err_ok_expr), "%s: neither AV nor expected error (caught=%d)", (label), caught_); \
} while (0)

/* ---- 1. suspend_handler errno preservation + susp_ctx release/acquire ---- */
static volatile LONG g_susp_stop;
static volatile LONG g_susp_errs;

static DWORD WINAPI suspend_errno_worker(void *arg)
{
    HANDLE ready = (HANDLE)arg;
    SetEvent(ready);
    while (!InterlockedCompareExchange(&g_susp_stop, 0, 0)) {
        SetLastError(0);
        DWORD attr = GetFileAttributesA("Z:\\nonexistent_w1149_no_such_path_98765");
        DWORD le = GetLastError();
        if (attr != INVALID_FILE_ATTRIBUTES || (le != ERROR_FILE_NOT_FOUND && le != ERROR_PATH_NOT_FOUND)) {
            InterlockedIncrement(&g_susp_errs);
            break;
        }
    }
    return 0;
}

static DWORD WINAPI noop_spin_worker(void *arg)
{
    HANDLE go = (HANDLE)arg;
    WaitForSingleObject(go, 5000);
    return 0;
}

static void test_suspend_errno_and_ctx(void)
{
    HANDLE ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ready != NULL, "CreateEvent ready");
    g_susp_stop = 0;
    g_susp_errs = 0;
    HANDLE th = CreateThread(NULL, 0, suspend_errno_worker, ready, 0, NULL);
    CHECK(th != NULL, "CreateThread suspend_errno_worker");
    if (th) {
        WaitForSingleObject(ready, 5000);
        int ok_ctx = 0;
        for (int i = 0; i < 60; i++) {
            DWORD prev = SuspendThread(th);
            if (prev != (DWORD)-1) {
                CONTEXT ctx;
                memset(&ctx, 0, sizeof ctx);
                ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
                if (GetThreadContext(th, &ctx)) ok_ctx++;
                ResumeThread(th);
            }
            if ((i & 7) == 0) Sleep(1);
        }
        InterlockedExchange(&g_susp_stop, 1);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "suspend worker join");
        CHECK(ok_ctx >= 40, "GetThreadContext succeeded %d/60", ok_ctx);
        CHECK(g_susp_errs == 0, "suspend worker observed corrupted errno/LastError (%ld)", (long)g_susp_errs);
        CloseHandle(th);
    }
    CloseHandle(ready);

    /* Fresh thread immediate SuspendThread + GetThreadContext (susp_ctx/susp_shown first alloc) */
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 10; i++) {
        HANDLE t = CreateThread(NULL, 0, noop_spin_worker, go, 0, NULL);
        CHECK(t != NULL, "CreateThread fresh %d", i);
        if (!t) continue;
        DWORD prev = SuspendThread(t);
        CHECK(prev == 0, "fresh SuspendThread %d prev=%lu", i, (unsigned long)prev);
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_CONTROL;
        CHECK(GetThreadContext(t, &ctx), "fresh GetThreadContext %d", i);
        CHECK(ResumeThread(t) == 1, "fresh ResumeThread %d", i);
        SetEvent(go);
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "fresh join %d", i);
        ResetEvent(go);
        CloseHandle(t);
    }
    CloseHandle(go);
}

/* ---- 2. thread_bind stack_base/pthread vs VirtualQuery host_private ---- */
static volatile LONG g_vq_stop;

static DWORD WINAPI vq_scanner_thread(void *arg)
{
    volatile int local_var = 0;
    (void)arg;
    while (!InterlockedCompareExchange(&g_vq_stop, 0, 0)) {
        MEMORY_BASIC_INFORMATION mbi;
        VirtualQuery((const void *)&local_var, &mbi, sizeof mbi);
    }
    return 0;
}

static DWORD WINAPI tiny_worker(void *arg)
{
    return (DWORD)(uintptr_t)arg;
}

static void test_thread_bind_virtualquery(void)
{
    g_vq_stop = 0;
    HANDLE scan = CreateThread(NULL, 0, vq_scanner_thread, NULL, 0, NULL);
    CHECK(scan != NULL, "CreateThread vq_scanner");
    for (int i = 0; i < 30; i++) {
        HANDLE w = CreateThread(NULL, 0, tiny_worker, (void *)(uintptr_t)(i + 1), 0, NULL);
        CHECK(w != NULL, "CreateThread tiny %d", i);
        if (w) {
            CHECK(WaitForSingleObject(w, 5000) == WAIT_OBJECT_0, "join tiny %d", i);
            CloseHandle(w);
        }
    }
    InterlockedExchange(&g_vq_stop, 1);
    if (scan) {
        CHECK(WaitForSingleObject(scan, 5000) == WAIT_OBJECT_0, "join vq_scanner");
        CloseHandle(scan);
    }
}

/* ---- 3. tt_prefix ready before hbroker / tt_spawn_child_init ---- */
static void test_prefix_before_hbroker(void)
{
    char ev_name[64];
    snprintf(ev_name, sizeof ev_name, "Local\\w1149_pfx_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hNamed = CreateEventA(NULL, TRUE, FALSE, ev_name);
    CHECK(hNamed != NULL, "CreateEvent named");

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE hInh = CreateEventA(&sa, TRUE, FALSE, NULL);
    HANDLE hDupSrc = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(hInh != NULL && hDupSrc != NULL, "CreateEvent inh/dup");

    char exe[MAX_PATH];
    DWORD el = GetModuleFileNameA(NULL, exe, sizeof exe);
    CHECK(el > 0 && el < sizeof exe, "GetModuleFileNameA");

    char cmd[MAX_PATH + 160];
    snprintf(cmd, sizeof cmd, "\"%s\" --child-broker %s %llu",
             exe, ev_name, (unsigned long long)(uintptr_t)hInh);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA child-broker le=%lu", (unsigned long)GetLastError());
    if (ok) {
        /* Immediately hit child's hbroker while child is starting up */
        HANDLE hRemote = NULL;
        BOOL dup_ok = DuplicateHandle(GetCurrentProcess(), hDupSrc, pi.hProcess, &hRemote,
                                      0, FALSE, DUPLICATE_SAME_ACCESS);
        CHECK(dup_ok && hRemote != NULL, "DuplicateHandle into starting child le=%lu", (unsigned long)GetLastError());
        SetEvent(hInh);
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "child-broker wait");
        DWORD code = 99;
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0, "child-broker exit=%lu", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(hDupSrc);
    CloseHandle(hInh);
    CloseHandle(hNamed);
}

static int run_child_broker(const char *ev_name, const char *inh_str)
{
    HANDLE hNamed = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev_name);
    if (!hNamed) {
        printf("CHILD FAIL: OpenEventA(%s) le=%lu\n", ev_name, (unsigned long)GetLastError());
        return 2;
    }
    HANDLE hInh = (HANDLE)(uintptr_t)strtoull(inh_str, NULL, 10);
    DWORD w = WaitForSingleObject(hInh, 5000);
    CloseHandle(hNamed);
    if (w != WAIT_OBJECT_0) {
        printf("CHILD FAIL: WaitForSingleObject(hInh) w=%lu\n", (unsigned long)w);
        return 3;
    }
    return 0;
}

/* ---- 4. pipe slot_state / client_pid concurrency + FilePipeLocalInformation ---- */
typedef NTSTATUS (WINAPI *NtQueryInfoFile_t)(HANDLE, IO_STATUS_BLOCK_ *, PVOID, ULONG, ULONG);

struct pipe_ctx {
    WCHAR name[96];
    volatile LONG ready;
    volatile LONG errs;
};

static DWORD WINAPI pipe_client_thread(void *arg)
{
    struct pipe_ctx *c = (struct pipe_ctx *)arg;
    while (!InterlockedCompareExchange(&c->ready, 0, 0)) Sleep(0);
    for (int i = 0; i < 25; i++) {
        HANDLE h = INVALID_HANDLE_VALUE;
        for (int tries = 0; tries < 200; tries++) {
            h = CreateFileW(c->name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (h != INVALID_HANDLE_VALUE) break;
            Sleep(1);
        }
        if (h == INVALID_HANDLE_VALUE) { InterlockedIncrement(&c->errs); break; }
        ULONG spid = 0;
        if (!GetNamedPipeServerProcessId(h, &spid) || spid != GetCurrentProcessId())
            InterlockedIncrement(&c->errs);
        BYTE b = (BYTE)i;
        DWORD nw = 0;
        WriteFile(h, &b, 1, &nw, NULL);
        CloseHandle(h);
    }
    return 0;
}

static void test_pipe_slot_state(void)
{
    struct pipe_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    swprintf(ctx.name, 96, L"\\\\.\\pipe\\w1149_pipe_%lu", (unsigned long)GetCurrentProcessId());

    HANDLE srv = CreateNamedPipeW(ctx.name, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 1000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW le=%lu", (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    NtQueryInfoFile_t pNtQIF = (NtQueryInfoFile_t)GP(GetModuleHandleA("ntdll.dll"), "NtQueryInformationFile");
    HANDLE cli = CreateThread(NULL, 0, pipe_client_thread, &ctx, 0, NULL);
    CHECK(cli != NULL, "CreateThread pipe_client");
    InterlockedExchange(&ctx.ready, 1);

    for (int i = 0; i < 25; i++) {
        BOOL ok = ConnectNamedPipe(srv, NULL);
        if (!ok && GetLastError() != ERROR_PIPE_CONNECTED) {
            CHECK(0, "ConnectNamedPipe iter %d le=%lu", i, (unsigned long)GetLastError());
            break;
        }
        ULONG cpid = 0;
        CHECK(GetNamedPipeClientProcessId(srv, &cpid) && cpid == GetCurrentProcessId(),
              "GetNamedPipeClientProcessId iter %d cpid=%lu", i, (unsigned long)cpid);
        if (pNtQIF) {
            IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
            ULONG local_info[10] = { 0 };
            NTSTATUS st = pNtQIF(srv, &iosb, local_info, sizeof local_info, 24 /* FilePipeLocalInformation */);
            CHECK(st == ST_OK && local_info[3] >= 1, "FilePipeLocalInformation st=%#lx inst=%lu",
                  (unsigned long)st, (unsigned long)local_info[3]);
        }
        BYTE b = 0;
        DWORD nr = 0;
        ReadFile(srv, &b, 1, &nr, NULL);
        DisconnectNamedPipe(srv);
    }
    if (cli) {
        CHECK(WaitForSingleObject(cli, 10000) == WAIT_OBJECT_0, "join pipe_client");
        CloseHandle(cli);
    }
    CHECK(ctx.errs == 0, "pipe_client errs=%ld", (long)ctx.errs);
    CloseHandle(srv);
}

/* ---- 5. user32_window destroy_window windows[idx] concurrency ---- */
static volatile HWND g_cur_hwnd;
static volatile LONG g_win_stop;

static DWORD WINAPI win_reader_thread(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_win_stop, 0, 0)) {
        HWND h = g_cur_hwnd;
        if (h) {
            (void)IsWindow(h);
            (void)PostMessageW(h, WM_NULL, 0, 0);
        }
        (void)GetGuiResources(GetCurrentProcess(), GR_USEROBJECTS);
    }
    return 0;
}

static void test_window_destroy_concurrency(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1149WinCls";
    RegisterClassW(&wc);

    g_cur_hwnd = NULL;
    g_win_stop = 0;
    HANDLE rdr = CreateThread(NULL, 0, win_reader_thread, NULL, 0, NULL);
    CHECK(rdr != NULL, "CreateThread win_reader");
    for (int i = 0; i < 50; i++) {
        HWND h = CreateWindowExW(0, L"W1149WinCls", L"", 0, 0, 0, 0, 0,
                                 HWND_MESSAGE, NULL, wc.hInstance, NULL);
        CHECK(h != NULL, "CreateWindowExW %d", i);
        g_cur_hwnd = h;
        if (h) DestroyWindow(h);
        g_cur_hwnd = NULL;
    }
    InterlockedExchange(&g_win_stop, 1);
    if (rdr) {
        CHECK(WaitForSingleObject(rdr, 5000) == WAIT_OBJECT_0, "join win_reader");
        CloseHandle(rdr);
    }
}

/* ---- 6. SetThreadDescription immediate-after-CreateThread comm race + copy_description ---- */
typedef HRESULT (WINAPI *SetThreadDescription_t)(HANDLE, PCWSTR);
typedef NTSTATUS (WINAPI *NtQueryInfoThread_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static void test_thread_description_comm(void *ro_page)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    SetThreadDescription_t pSetDesc = (SetThreadDescription_t)GP(k32, "SetThreadDescription");
    NtQueryInfoThread_t pNtQIT = (NtQueryInfoThread_t)GP(nt, "NtQueryInformationThread");
    CHECK(pSetDesc != NULL, "GetProcAddress SetThreadDescription");
    if (!pSetDesc) return;

    HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 10; i++) {
        HANDLE volatile th = CreateThread(NULL, 0, noop_spin_worker, go, 0, NULL);
        CHECK(th != NULL, "CreateThread desc %d", i);
        if (!th) continue;
        HRESULT hr = pSetDesc(th, L"w1149thr");
        CHECK(SUCCEEDED(hr), "SetThreadDescription %d hr=%#lx", i, (unsigned long)hr);
        DWORD tid = GetThreadId(th);
        char path[96], comm[32] = "";
        DWORD nr = 0;
        snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%lu\\comm", linux_id(tid));
        HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            ReadFile(f, comm, sizeof comm - 1, &nr, NULL);
            CloseHandle(f);
            comm[nr] = 0;
        }
        CHECK(!strncmp(comm, "w1149thr", 8), "SetThreadDescription comm iter %d tid=%lu got='%s'",
              i, (unsigned long)tid, comm);

        if (i == 0 && pNtQIT) {
            ULONG retlen = 0;
            volatile NTSTATUS st = 0;
            EXPECT_AV_OR_ERR(st = pNtQIT(th, 38 /* ThreadNameInformation */, ro_page, 128, &retlen),
                             st == ST_AV, "NtQueryInformationThread(ThreadNameInfo, ro_page)");
            BYTE buf[128];
            st = pNtQIT(th, 38, buf, sizeof buf, &retlen);
            CHECK(st == ST_OK, "NtQueryInformationThread(ThreadNameInfo, valid) st=%#lx", (unsigned long)st);
        }
        SetEvent(go);
        WaitForSingleObject(th, 5000);
        ResetEvent(go);
        CloseHandle(th);
    }
    CloseHandle(go);
}

/* ---- 7. Guard-page / lock-held fault-injection tests ---- */
typedef struct DummyUnk {
    const struct DummyUnkVtbl *lpVtbl;
    LONG refs;
} DummyUnk;

typedef struct DummyUnkVtbl {
    HRESULT (WINAPI *QueryInterface)(DummyUnk *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(DummyUnk *);
    ULONG   (WINAPI *Release)(DummyUnk *);
} DummyUnkVtbl;

static HRESULT WINAPI dummy_qi(DummyUnk *s, const GUID *iid, void **out) { (void)s; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI dummy_addref(DummyUnk *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI dummy_release(DummyUnk *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static const DummyUnkVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *ReadAt)(void *, ULARGE_INTEGER, void *, ULONG, ULONG *);
    HRESULT (WINAPI *WriteAt)(void *, ULARGE_INTEGER, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Flush)(void *);
    HRESULT (WINAPI *SetSize)(void *, ULARGE_INTEGER);
    HRESULT (WINAPI *LockRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *UnlockRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *Stat)(void *, void *, DWORD);
} ILockBytesVtbl_;

typedef struct { const ILockBytesVtbl_ *lpVtbl; } ILockBytes_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetGUID)(void *, const GUID *);
} ICreateErrorInfoVtbl_;

typedef struct { const ICreateErrorInfoVtbl_ *lpVtbl; } ICreateErrorInfo_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *get_Name)(void *, WCHAR **);
    HRESULT (WINAPI *put_Name)(void *, WCHAR *);
    HRESULT (WINAPI *get_Size)(void *, int64_t *);
    HRESULT (WINAPI *put_Size)(void *, int64_t);
    HRESULT (WINAPI *get_Bold)(void *, BOOL *);
} IFontVtbl_;

typedef struct { const IFontVtbl_ *lpVtbl; } IFont_;

typedef struct {
    UINT cbSizeofstruct;
    WCHAR *lpstrName;
    int64_t cySize;
    SHORT sWeight;
    SHORT sCharset;
    BOOL fItalic;
    BOOL fUnderline;
    BOOL fStrikethrough;
} FONTDESC_;

static LRESULT CALLBACK dummy_sub_proc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    return DefWindowProcW(h, m, w, l);
}

static void test_guardpage_faults(BYTE *noacc, BYTE *ro, BYTE *ro_edge, BYTE *rw_edge)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    HMODULE oleaut = LoadLibraryA("oleaut32.dll");
    HMODULE comctl = LoadLibraryA("comctl32.dll");

    /* ntdll_proc_rtl: RtlCheckPortableOperatingSystem (was unprobed under lock!) */
    {
        typedef NTSTATUS (WINAPI *fn_t)(BOOLEAN *);
        fn_t fn = (fn_t)GP(nt, "RtlCheckPortableOperatingSystem");
        if (fn) {
            CHECK(fn((BOOLEAN *)ro) == ST_AV, "RtlCheckPortableOperatingSystem(ro)");
            CHECK(fn((BOOLEAN *)noacc) == ST_AV, "RtlCheckPortableOperatingSystem(noacc)");
            BOOLEAN b = 2;
            CHECK(fn(&b) == ST_OK, "RtlCheckPortableOperatingSystem(valid)");
        }
    }
    /* ntdll_proc_rtl: FeatureConfiguration + UMS */
    {
        typedef NTSTATUS (WINAPI *qfc_t)(ULONG, ULONG, ULONG64 *, void *);
        typedef NTSTATUS (WINAPI *qafc_t)(ULONG, ULONG64 *, void *, SIZE_T *);
        typedef NTSTATUS (WINAPI *cucl_t)(void **);
        typedef NTSTATUS (WINAPI *ducl_t)(void *);
        typedef NTSTATUS (WINAPI *guce_t)(void *, HANDLE *);
        typedef NTSTATUS (WINAPI *cutc_t)(void **);
        qfc_t qfc = (qfc_t)GP(nt, "RtlQueryFeatureConfiguration");
        qafc_t qafc = (qafc_t)GP(nt, "RtlQueryAllFeatureConfigurations");
        cucl_t cucl = (cucl_t)GP(nt, "RtlCreateUmsCompletionList");
        ducl_t ducl = (ducl_t)GP(nt, "RtlDeleteUmsCompletionList");
        guce_t guce = (guce_t)GP(nt, "RtlGetUmsCompletionListEvent");
        cutc_t cutc = (cutc_t)GP(nt, "RtlCreateUmsThreadContext");
        if (qfc) CHECK(qfc(1, 0, (ULONG64 *)ro, NULL) == ST_AV, "RtlQueryFeatureConfiguration(ro)");
        if (qafc) CHECK(qafc(0, (ULONG64 *)ro, NULL, NULL) == ST_AV, "RtlQueryAllFeatureConfigurations(ro)");
        if (cucl) {
            CHECK(cucl((void **)ro) == ST_AV, "RtlCreateUmsCompletionList(ro)");
            CHECK(cucl((void **)rw_edge) == ST_AV, "RtlCreateUmsCompletionList(rw_edge)");
            void *lst = NULL;
            if (cucl(&lst) == ST_OK && lst) {
                if (guce) CHECK(guce(lst, (HANDLE *)ro) == ST_AV, "RtlGetUmsCompletionListEvent(ro)");
                if (ducl) ducl(lst);
            }
        }
        if (cutc) CHECK(cutc((void **)ro) == ST_AV, "RtlCreateUmsThreadContext(ro)");
    }
    /* ntdll_ldr: LdrSetImplicitPathOptions */
    {
        typedef NTSTATUS (WINAPI *fn_t)(ULONG, ULONG *);
        fn_t fn = (fn_t)GP(nt, "LdrSetImplicitPathOptions");
        if (fn) {
            CHECK(fn(0, (ULONG *)ro) == ST_AV, "LdrSetImplicitPathOptions(ro)");
            CHECK(fn(0, (ULONG *)rw_edge) == ST_AV, "LdrSetImplicitPathOptions(rw_edge)");
            ULONG prev = 0;
            CHECK(fn(0, &prev) == ST_OK, "LdrSetImplicitPathOptions(valid)");
        }
    }
    /* ntdll_nls_ext: RtlResetRtlTranslations */
    {
        typedef void (WINAPI *fn_t)(const void *);
        fn_t fn = (fn_t)GP(nt, "RtlResetRtlTranslations");
        if (fn) {
            fn(noacc);
            fn(ro_edge);
        }
    }
    /* ntdll_rtl_range: PointerMapping & PropertyStore */
    {
        typedef NTSTATUS (WINAPI *cx_pm_t)(void *, void *, void *, void **);
        typedef NTSTATUS (WINAPI *qr_pm_t)(void *, void **);
        typedef NTSTATUS (WINAPI *cx_ps_t)(const ULONG *, void *, void *, void **);
        typedef NTSTATUS (WINAPI *qr_ps_t)(const ULONG *, void **);
        cx_pm_t cx_pm = (cx_pm_t)GP(nt, "RtlCompareExchangePointerMapping");
        qr_pm_t q_pm = (qr_pm_t)GP(nt, "RtlQueryPointerMapping");
        qr_pm_t r_pm = (qr_pm_t)GP(nt, "RtlRemovePointerMapping");
        cx_ps_t cx_ps = (cx_ps_t)GP(nt, "RtlCompareExchangePropertyStore");
        qr_ps_t q_ps = (qr_ps_t)GP(nt, "RtlQueryPropertyStore");
        qr_ps_t r_ps = (qr_ps_t)GP(nt, "RtlRemovePropertyStore");
        void *key = (void *)(uintptr_t)0x11490001u, *val = (void *)(uintptr_t)0xCAFEu, *out = NULL;
        if (cx_pm && q_pm && r_pm) {
            CHECK(cx_pm(key, val, NULL, NULL) == ST_OK, "cx_pm insert");
            CHECK(q_pm(key, (void **)ro) == ST_AV, "RtlQueryPointerMapping(ro)");
            CHECK(r_pm(key, (void **)ro) == ST_AV, "RtlRemovePointerMapping(ro)");
            CHECK(q_pm(key, &out) == ST_OK && out == val, "RtlQueryPointerMapping(valid)");
            CHECK(r_pm(key, &out) == ST_OK && out == val, "RtlRemovePointerMapping(valid)");
        }
        ULONG pkey = 0x11490002u;
        if (cx_ps && q_ps && r_ps) {
            CHECK(cx_ps(&pkey, val, NULL, NULL) == ST_OK, "cx_ps insert");
            CHECK(q_ps(&pkey, (void **)ro) == ST_AV, "RtlQueryPropertyStore(ro)");
            CHECK(r_ps(&pkey, (void **)ro) == ST_AV, "RtlRemovePropertyStore(ro)");
            CHECK(r_ps(&pkey, &out) == ST_OK && out == val, "RtlRemovePropertyStore(valid)");
        }
    }
    /* ntdll_sec_syscalls: RtlQueryProtectedPolicy */
    {
        typedef NTSTATUS (WINAPI *set_t)(const GUID *, ULONG_PTR, ULONG_PTR *);
        typedef NTSTATUS (WINAPI *get_t)(const GUID *, ULONG_PTR *);
        set_t sp = (set_t)GP(nt, "RtlSetProtectedPolicy");
        get_t gp = (get_t)GP(nt, "RtlQueryProtectedPolicy");
        GUID g = { 0x11491149, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        if (sp && gp) {
            CHECK(sp(&g, 0x42, NULL) == ST_OK, "RtlSetProtectedPolicy");
            CHECK(gp(&g, (ULONG_PTR *)ro) == ST_AV, "RtlQueryProtectedPolicy(ro)");
            ULONG_PTR v = 0;
            CHECK(gp(&g, &v) == ST_OK && v == 0x42, "RtlQueryProtectedPolicy(valid)");
        }
    }
    /* ntdll_trace_ext: RtlTraceDatabase* */
    {
        typedef void *(WINAPI *cr_t)(ULONG, SIZE_T, ULONG, ULONG, void *);
        typedef BOOLEAN (WINAPI *add_t)(void *, ULONG, void **, void **);
        typedef BOOLEAN (WINAPI *en_t)(void *, void *, void **);
        typedef BOOLEAN (WINAPI *des_t)(void *);
        cr_t cr = (cr_t)GP(nt, "RtlTraceDatabaseCreate");
        add_t add = (add_t)GP(nt, "RtlTraceDatabaseAdd");
        add_t fnd = (add_t)GP(nt, "RtlTraceDatabaseFind");
        en_t en = (en_t)GP(nt, "RtlTraceDatabaseEnumerate");
        des_t des = (des_t)GP(nt, "RtlTraceDatabaseDestroy");
        if (cr && add && fnd && en && des) {
            void *db = cr(16, 65536, 0, 0, NULL);
            CHECK(db != NULL, "RtlTraceDatabaseCreate");
            if (db) {
                void *frame = (void *)(uintptr_t)0x123456;
                void *blk = NULL;
                CHECK(!add(db, 1, &frame, (void **)ro), "RtlTraceDatabaseAdd(ro)");
                CHECK(add(db, 1, &frame, &blk) && blk != NULL, "RtlTraceDatabaseAdd(valid)");
                CHECK(!fnd(db, 1, &frame, (void **)ro), "RtlTraceDatabaseFind(ro)");
                CHECK(!en(db, ro, (void **)ro), "RtlTraceDatabaseEnumerate(ro)");
                CHECK(des(db), "RtlTraceDatabaseDestroy");
            }
        }
    }
    /* ntdll_vm: NtOpenPartition */
    {
        typedef NTSTATUS (WINAPI *fn_t)(HANDLE *, DWORD, const OBJECT_ATTRIBUTES_ *);
        fn_t fn = (fn_t)GP(nt, "NtOpenPartition");
        if (fn) {
            CHECK(fn((HANDLE *)ro, 1, NULL) == ST_AV, "NtOpenPartition(ro)");
        }
    }
    /* ntdll: NtQueryDirectoryFile */
    {
        typedef NTSTATUS (WINAPI *qdf_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *,
                                         void *, ULONG, int, BOOLEAN, UNICODE_STRING_ *, BOOLEAN);
        qdf_t qdf = (qdf_t)GP(nt, "NtQueryDirectoryFile");
        char tmpdir[MAX_PATH];
        DWORD tl = GetTempPathA(sizeof tmpdir, tmpdir);
        if (qdf && tl > 0) {
            HANDLE hd = CreateFileA(tmpdir, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            if (hd != INVALID_HANDLE_VALUE) {
                IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
                BYTE dirbuf[512];
                CHECK(qdf(hd, NULL, NULL, NULL, (IO_STATUS_BLOCK_ *)ro, dirbuf, sizeof dirbuf, 1, TRUE, NULL, TRUE)
                      == ST_AV, "NtQueryDirectoryFile(ro iosb)");
                CHECK(qdf(hd, NULL, NULL, NULL, &iosb, ro, 128, 1, TRUE, NULL, TRUE)
                      == ST_AV, "NtQueryDirectoryFile(ro buf)");
                NTSTATUS st = qdf(hd, NULL, NULL, NULL, &iosb, dirbuf, sizeof dirbuf, 1, TRUE, NULL, TRUE);
                CHECK(st == ST_OK || st == (NTSTATUS)0x80000006L /* STATUS_NO_MORE_FILES */,
                      "NtQueryDirectoryFile(valid) st=%#lx", (unsigned long)st);
                CloseHandle(hd);
            }
        }
    }
    /* console_input: GetNumberOfConsoleInputEvents */
    {
        HANDLE hin = GetStdHandle(STD_INPUT_HANDLE);
        SetLastError(0);
        volatile BOOL ok = TRUE;
        volatile DWORD le = 0;
        EXPECT_AV_OR_ERR(ok = GetNumberOfConsoleInputEvents(hin, (DWORD *)ro); le = GetLastError(),
                         !ok && (le == ERROR_NOACCESS || le == ERROR_INVALID_HANDLE),
                         "GetNumberOfConsoleInputEvents(ro)");
    }
    /* process_thread: SetThreadGroupAffinity */
    {
        typedef BOOL (WINAPI *stga_t)(HANDLE, const void *, void *);
        stga_t fn = (stga_t)GP(k32, "SetThreadGroupAffinity");
        if (fn) {
            SetLastError(0);
            BOOL ok = fn(GetCurrentThread(), noacc, NULL);
            CHECK(!ok && GetLastError() == ERROR_NOACCESS, "SetThreadGroupAffinity(noacc) ok=%d le=%lu",
                  ok, (unsigned long)GetLastError());
        }
    }
    /* ole32_ext: CoRegisterChannelHook (was fatal SIGSEGV under g_com_ext_lock!) */
    if (ole32) {
        typedef HRESULT (WINAPI *crch_t)(const GUID *, void *);
        crch_t crch = (crch_t)GP(ole32, "CoRegisterChannelHook");
        if (crch) {
            DummyUnk unk = { &g_dummy_vtbl, 1 };
            volatile HRESULT hr = S_OK;
            EXPECT_AV_OR_ERR(hr = crch((const GUID *)noacc, &unk), FAILED(hr), "CoRegisterChannelHook(noacc)");
            GUID g = { 0x1149ABCD, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
            hr = crch(&g, &unk);
            CHECK(hr == S_OK, "CoRegisterChannelHook(valid) hr=%#lx", (unsigned long)hr);
        }
        /* ole32_lockbytes: CreateILockBytesOnHGlobal + WriteAt/ReadAt/GetHGlobalFromILockBytes */
        typedef HRESULT (WINAPI *cilb_t)(HGLOBAL, BOOL, ILockBytes_ **);
        typedef HRESULT (WINAPI *ghlb_t)(ILockBytes_ *, HGLOBAL *);
        cilb_t cilb = (cilb_t)GP(ole32, "CreateILockBytesOnHGlobal");
        ghlb_t ghlb = (ghlb_t)GP(ole32, "GetHGlobalFromILockBytes");
        if (cilb && ghlb) {
            ILockBytes_ *lb = NULL;
            if (cilb(NULL, TRUE, &lb) == S_OK && lb) {
                ULARGE_INTEGER off;
                off.QuadPart = 0;
                ULONG n = 0;
                volatile HRESULT hr = S_OK;
                EXPECT_AV_OR_ERR(hr = lb->lpVtbl->WriteAt(lb, off, noacc, 16, &n), FAILED(hr), "ILockBytes::WriteAt(noacc)");
                hr = lb->lpVtbl->WriteAt(lb, off, "w1149", 5, &n);
                CHECK(hr == S_OK && n == 5, "ILockBytes::WriteAt(valid) hr=%#lx n=%lu", (unsigned long)hr, (unsigned long)n);
                EXPECT_AV_OR_ERR(hr = lb->lpVtbl->ReadAt(lb, off, ro, 5, &n), FAILED(hr), "ILockBytes::ReadAt(ro)");
                EXPECT_AV_OR_ERR(hr = ghlb(lb, (HGLOBAL *)ro), FAILED(hr), "GetHGlobalFromILockBytes(ro)");
                char rd[8] = "";
                hr = lb->lpVtbl->ReadAt(lb, off, rd, 5, &n);
                CHECK(hr == S_OK && n == 5 && !memcmp(rd, "w1149", 5), "ILockBytes::ReadAt(valid)");
                HGLOBAL hg = NULL;
                hr = ghlb(lb, &hg);
                CHECK(hr == S_OK && hg != NULL, "GetHGlobalFromILockBytes(valid)");
                lb->lpVtbl->Release(lb);
            }
        }
    }
    /* oleaut32: CreateErrorInfo::SetGUID + oleaut32_ext: OleCreateFontIndirect IFont::get_* */
    if (oleaut) {
        typedef HRESULT (WINAPI *cei_t)(ICreateErrorInfo_ **);
        cei_t pcei = (cei_t)GP(oleaut, "CreateErrorInfo");
        if (pcei) {
            ICreateErrorInfo_ *cei = NULL;
            if (pcei(&cei) == S_OK && cei) {
                volatile HRESULT hr = S_OK;
                EXPECT_AV_OR_ERR(hr = cei->lpVtbl->SetGUID(cei, (const GUID *)noacc), FAILED(hr), "ICreateErrorInfo::SetGUID(noacc)");
                GUID g = { 0x11490003, 0, 0, { 0 } };
                hr = cei->lpVtbl->SetGUID(cei, &g);
                CHECK(hr == S_OK, "ICreateErrorInfo::SetGUID(valid)");
                cei->lpVtbl->Release(cei);
            }
        }
        typedef HRESULT (WINAPI *ocfi_t)(const FONTDESC_ *, const GUID *, void **);
        ocfi_t pocfi = (ocfi_t)GP(oleaut, "OleCreateFontIndirect");
        if (pocfi) {
            static const GUID IID_IFont_ = { 0xbef6e002, 0xa874, 0x101a, { 0x8b, 0xba, 0x00, 0xaa, 0x00, 0x30, 0x0c, 0xab } };
            WCHAR fname[] = L"Arial";
            FONTDESC_ fd;
            memset(&fd, 0, sizeof fd);
            fd.cbSizeofstruct = sizeof fd;
            fd.lpstrName = fname;
            fd.cySize = 100000;
            fd.sWeight = 700;
            IFont_ *font = NULL;
            if (pocfi(&fd, &IID_IFont_, (void **)&font) == S_OK && font) {
                volatile HRESULT hr = S_OK;
                EXPECT_AV_OR_ERR(hr = font->lpVtbl->get_Size(font, (int64_t *)ro), FAILED(hr), "IFont::get_Size(ro)");
                EXPECT_AV_OR_ERR(hr = font->lpVtbl->get_Bold(font, (BOOL *)ro), FAILED(hr), "IFont::get_Bold(ro)");
                EXPECT_AV_OR_ERR(hr = font->lpVtbl->get_Name(font, (WCHAR **)ro), FAILED(hr), "IFont::get_Name(ro)");
                BOOL bold = FALSE;
                CHECK(font->lpVtbl->get_Bold(font, &bold) == S_OK && bold == TRUE, "IFont::get_Bold(valid)");
                font->lpVtbl->Release(font);
            }
        }
    }
    /* comctl32: GetWindowSubclass(ro) */
    if (comctl) {
        typedef BOOL (WINAPI *sws_t)(HWND, LRESULT (CALLBACK *)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR), UINT_PTR, DWORD_PTR);
        typedef BOOL (WINAPI *gws_t)(HWND, LRESULT (CALLBACK *)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR), UINT_PTR, DWORD_PTR *);
        typedef BOOL (WINAPI *rws_t)(HWND, LRESULT (CALLBACK *)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR), UINT_PTR);
        sws_t psws = (sws_t)GP(comctl, "SetWindowSubclass");
        gws_t pgws = (gws_t)GP(comctl, "GetWindowSubclass");
        rws_t prws = (rws_t)GP(comctl, "RemoveWindowSubclass");
        if (psws && pgws && prws) {
            HWND h = CreateWindowExW(0, L"W1149WinCls", L"", 0, 0, 0, 0, 0,
                                     HWND_MESSAGE, NULL, GetModuleHandleW(NULL), NULL);
            if (h) {
                CHECK(psws(h, dummy_sub_proc, 1, 0x1149), "SetWindowSubclass");
                volatile BOOL ok = TRUE;
                EXPECT_AV_OR_ERR(ok = pgws(h, dummy_sub_proc, 1, (DWORD_PTR *)ro), !ok, "GetWindowSubclass(ro)");
                DWORD_PTR ref = 0;
                CHECK(pgws(h, dummy_sub_proc, 1, &ref) && ref == 0x1149, "GetWindowSubclass(valid)");
                prws(h, dummy_sub_proc, 1);
                DestroyWindow(h);
            }
        }
    }
}

int main(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[1], "--child-broker"))
        return run_child_broker(argv[2], argv[3]);

    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    BYTE *ro_pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *rw_pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(noacc && ro_pair && rw_pair, "VirtualAlloc fixtures");
    if (!noacc || !ro_pair || !rw_pair) return 1;

    DWORD old = 0;
    VirtualProtect(ro_pair, 4096, PAGE_READONLY, &old);
    VirtualProtect(ro_pair + 4096, 4096, PAGE_NOACCESS, &old);
    VirtualProtect(rw_pair + 4096, 4096, PAGE_NOACCESS, &old);

    void *vh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    test_suspend_errno_and_ctx();
    test_thread_bind_virtualquery();
    test_prefix_before_hbroker();
    test_pipe_slot_state();
    test_window_destroy_concurrency();
    test_thread_description_comm(ro_pair);
    test_guardpage_faults(noacc, ro_pair, ro_pair + 4096 - 1, rw_pair + 4096 - 1);

    if (vh) RemoveVectoredExceptionHandler(vh);
    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(ro_pair, 0, MEM_RELEASE);
    VirtualFree(rw_pair, 0, MEM_RELEASE);

    if (g_fails) {
        printf("WAVE_1149 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_1149 OK\n");
    return 0;
}
