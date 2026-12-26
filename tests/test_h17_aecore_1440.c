/*
 * Regression test for Hunt-17 H17S-ATEND Core + Memory Partition / StartupInfo P1s:
 *   - SIB-H17AE-1  (src/console_input.cpp): read_undo PlainLock + deferred tt_sio_on unlink
 *   - SIB-H17AE-2  (src/httpapi.cpp): sync_op_undo PlainLock
 *   - SIB-H17AE-3  (src/kernel32_p3_ext.cpp): mailslot_sync_undo PlainLock + mailslot_core_release plain
 *   - SIB-H17AE-6  (src/file_path.cpp): copy_state::cleanup at_end=false (off tt_nosuspend)
 *   - SIB-H17AE-9  (src/power_events.cpp): clear_running / clear_teller PlainLock
 *   - SIB-H17AE-10 (src/kernel32_p3_ext.cpp): undo_ums_list PlainLock
 *   - SIB-H17AE-11 (src/video_device_handles.cpp): rollback_host PlainLock
 *   - H17E-1       (src/ntdll_vm.cpp): Memory Partition handle-resurrection TOCTOU + OBJ_INHERIT atomic
 *   - H17E-10      (src/ntdll_vm.cpp): NtCreatePartition OBJ_PERMANENT SeCreatePermanentPrivilege check
 *   - H17E-7       (src/process_env.cpp): GetStartupInfoA guest-heap strings + fault-safe PEB string probe
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <winternl.h>
#include <initguid.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    HANDLE h;
    HANDLE done;
    DWORD prev;
} SuspCheck;

static DWORD WINAPI susp_helper(void *p)
{
    SuspCheck *sc = (SuspCheck *)p;
    sc->prev = SuspendThread(sc->h);
    if (sc->prev != (DWORD)-1) ResumeThread(sc->h);
    SetEvent(sc->done);
    return 0;
}

static void check_thread_suspendable(HANDLE thr, const char *label)
{
    SuspCheck sc;
    sc.h = thr;
    sc.done = CreateEventA(NULL, TRUE, FALSE, NULL);
    sc.prev = (DWORD)-1;
    HANDLE h = CreateThread(NULL, 0, susp_helper, &sc, 0, NULL);
    DWORD w = WaitForSingleObject(sc.done, 500);
    CHECK(w == WAIT_OBJECT_0 && sc.prev != (DWORD)-1,
          "%s: thread not suspendable (wait=%lu prev=%lu)", label, (unsigned long)w, (unsigned long)sc.prev);
    if (w == WAIT_OBJECT_0) WaitForSingleObject(h, 500);
    CloseHandle(h);
    CloseHandle(sc.done);
}

/* ============================================================================
 * 1. H17E-7: GetStartupInfoA guest-heap strings + fault-safe PEB probe
 * ============================================================================ */
static int is_guest_heap_str(const char *s, const char *expect, const char *label)
{
    if (!s) {
        printf("FAIL: %s is NULL\n", label);
        return 0;
    }
    if (strcmp(s, expect) != 0) {
        printf("FAIL: %s got '%s', expected '%s'\n", label, s, expect);
        return 0;
    }
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    SIZE_T r = VirtualQuery(s, &mbi, sizeof(mbi));
    if (r != sizeof(mbi) || mbi.State != MEM_COMMIT) {
        printf("FAIL: %s=%p not committed guest VM (vq=%lu state=%#lx)\n",
               label, (const void *)s, (unsigned long)r, (unsigned long)mbi.State);
        return 0;
    }
#ifdef _WIN64
    if ((uintptr_t)s >= (uintptr_t)0x7FFFFFFEFFFFULL) {
        printf("FAIL: %s=%p above x64 guest ceiling\n", label, (const void *)s);
        return 0;
    }
#else
    if ((uintptr_t)s >= (uintptr_t)0x80000000UL) {
        printf("FAIL: %s=%p >= 2GiB on non-LAA i386\n", label, (const void *)s);
        return 0;
    }
#endif
    if (!HeapValidate(GetProcessHeap(), 0, s)) {
        printf("FAIL: %s=%p not a valid GetProcessHeap() block\n", label, (const void *)s);
        return 0;
    }
    return 1;
}

static int child_si_guest(void)
{
    STARTUPINFOA a1, a2;
    STARTUPINFOW w1, w2;
    memset(&a1, 0, sizeof(a1));
    memset(&a2, 0, sizeof(a2));
    memset(&w1, 0, sizeof(w1));
    memset(&w2, 0, sizeof(w2));
    GetStartupInfoA(&a1);
    GetStartupInfoW(&w1);
    int ok = 1;
    ok &= is_guest_heap_str(a1.lpDesktop, "", "lpDesktop(empty)");
    ok &= is_guest_heap_str(a1.lpTitle, "H17Title", "lpTitle");
    ok &= is_guest_heap_str(a1.lpReserved, "H17Res", "lpReserved");

    /* Once-cached ANSI parity: mutating PEB->ProcessParameters->StartingX affects W only */
    BYTE *pp = (BYTE *)NtCurrentTeb()->ProcessEnvironmentBlock->ProcessParameters;
    DWORD *dwx = (DWORD *)(pp + (sizeof(void *) == 8 ? 0x88 : 0x4C));
    DWORD orig = *dwx;
    *dwx = ~orig;
    GetStartupInfoA(&a2);
    GetStartupInfoW(&w2);
    *dwx = orig;
    if (a2.dwX != a1.dwX || w2.dwX != ~orig) {
        printf("FAIL: once-cached parity broken (a1=%lu a2=%lu w2=%lu)\n",
               (unsigned long)a1.dwX, (unsigned long)a2.dwX, (unsigned long)w2.dwX);
        ok = 0;
    }
    fflush(stdout);
    return ok ? 0 : 11;
}

static int child_si_badpeb(void)
{
    /* Reserve and free a page so we have a guaranteed unmapped guest address */
    void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    if (unmapped) VirtualFree(unmapped, 0, MEM_RELEASE);
    else unmapped = (void *)(uintptr_t)0x00120000;

    /* Corrupt DesktopInfo.Buffer BEFORE the first GetStartupInfoA call */
    BYTE *pp = (BYTE *)NtCurrentTeb()->ProcessEnvironmentBlock->ProcessParameters;
    UNICODE_STRING *desk = (UNICODE_STRING *)(pp + (sizeof(void *) == 8 ? 0xC0 : 0x78));
    desk->Buffer = (PWSTR)unmapped;
    desk->Length = 16;
    desk->MaximumLength = 16;

    STARTUPINFOA si;
    memset(&si, 0xCC, sizeof(si));
    GetStartupInfoA(&si);
    if (si.lpDesktop != NULL) {
        printf("FAIL: badpeb expected lpDesktop==NULL, got %p\n", (void *)si.lpDesktop);
        fflush(stdout);
        return 12;
    }
    return 0;
}

static void test_startup_info_h17e7(const char *self)
{
    /* Subtest A: guest-heap pointers for empty + non-empty strings */
    {
        char cmd[MAX_PATH + 64];
        char empty[] = "";
        char title[] = "H17Title";
        char res[] = "H17Res";
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        si.lpDesktop = empty;
        si.lpTitle = title;
        si.lpReserved = res;
        snprintf(cmd, sizeof(cmd), "\"%s\" --si-guest", self);
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
              "H17E-7 CreateProcess(--si-guest) err=%lu", (unsigned long)GetLastError());
        if (pi.hProcess) {
            DWORD w = WaitForSingleObject(pi.hProcess, 4000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 0, "H17E-7 --si-guest w=%lu ec=%lu", (unsigned long)w, (unsigned long)ec);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    }
    /* Subtest B: unprobed PEB->ProcessParameters->DesktopInfo.Buffer */
    {
        char cmd[MAX_PATH + 64];
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        snprintf(cmd, sizeof(cmd), "\"%s\" --si-badpeb", self);
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
              "H17E-7 CreateProcess(--si-badpeb) err=%lu", (unsigned long)GetLastError());
        if (pi.hProcess) {
            DWORD w = WaitForSingleObject(pi.hProcess, 4000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 0, "H17E-7 --si-badpeb w=%lu ec=%#lx", (unsigned long)w, (unsigned long)ec);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    }
}

/* ============================================================================
 * 2. H17E-1 + H17E-10: Memory Partition TOCTOU, OBJ_INHERIT, OBJ_PERMANENT
 * ============================================================================ */
#ifdef _WIN64
typedef NTSTATUS (WINAPI *pfn_NtCreatePartition)(HANDLE, HANDLE *, ACCESS_MASK, const OBJECT_ATTRIBUTES *, ULONG);
#else
typedef NTSTATUS (WINAPI *pfn_NtCreatePartition)(HANDLE, HANDLE *, ACCESS_MASK, const OBJECT_ATTRIBUTES *);
#endif
typedef NTSTATUS (WINAPI *pfn_NtOpenPartition)(HANDLE *, ACCESS_MASK, const OBJECT_ATTRIBUTES *);
typedef NTSTATUS (WINAPI *pfn_NtManagePartition)(HANDLE, HANDLE, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *pfn_NtClose)(HANDLE);

static pfn_NtCreatePartition g_NtCreatePartition;
static pfn_NtOpenPartition g_NtOpenPartition;
static pfn_NtManagePartition g_NtManagePartition;
static pfn_NtClose g_NtClose;

static NTSTATUS call_create_part(HANDLE parent, HANDLE *out, ACCESS_MASK acc, const OBJECT_ATTRIBUTES *oa)
{
#ifdef _WIN64
    return g_NtCreatePartition(parent, out, acc, oa, 0);
#else
    return g_NtCreatePartition(parent, out, acc, oa);
#endif
}

typedef struct {
    UNICODE_STRING name;
    volatile LONG stop;
    volatile LONG opens;
    volatile LONG bad_queries;
} PartRaceCtx;

static DWORD WINAPI part_opener_thread(void *arg)
{
    PartRaceCtx *c = (PartRaceCtx *)arg;
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &c->name, OBJ_CASE_INSENSITIVE | 0x80 /* OBJ_OPENIF */, NULL, NULL);
    OBJECT_ATTRIBUTES oa_open;
    InitializeObjectAttributes(&oa_open, &c->name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    ULONG iter = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE h = NULL;
        NTSTATUS st;
        if ((iter++ & 1u) == 0)
            st = g_NtOpenPartition(&h, 0x000F0003u, &oa_open);
        else
            st = call_create_part(NULL, &h, 0x000F0003u, &oa);
        if ((st == 0 || st == 0x40000000 /* STATUS_OBJECT_NAME_EXISTS */) && h) {
            InterlockedIncrement(&c->opens);
            BYTE info[256];
            memset(info, 0, sizeof(info));
            NTSTATUS qst = g_NtManagePartition(h, NULL, 0, info, sizeof(info));
            if (qst != 0) InterlockedIncrement(&c->bad_queries);
            g_NtClose(h);
        }
    }
    return 0;
}

static void test_partitions_h17e1_e10(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    g_NtCreatePartition = (pfn_NtCreatePartition)GetProcAddress(ntdll, "NtCreatePartition");
    g_NtOpenPartition = (pfn_NtOpenPartition)GetProcAddress(ntdll, "NtOpenPartition");
    g_NtManagePartition = (pfn_NtManagePartition)GetProcAddress(ntdll, "NtManagePartition");
    g_NtClose = (pfn_NtClose)GetProcAddress(ntdll, "NtClose");
    CHECK(g_NtCreatePartition && g_NtOpenPartition && g_NtManagePartition && g_NtClose,
          "Nt*Partition exports missing");
    if (!g_NtCreatePartition || !g_NtOpenPartition || !g_NtManagePartition || !g_NtClose) return;

    /* H17E-10: OBJ_PERMANENT without SeCreatePermanentPrivilege must return STATUS_PRIVILEGE_NOT_HELD */
    {
        WCHAR wname[128];
        swprintf(wname, 128, L"\\BaseNamedObjects\\H17PermPart_%lu", (unsigned long)GetCurrentProcessId());
        UNICODE_STRING us;
        us.Buffer = wname;
        us.Length = (USHORT)(wcslen(wname) * sizeof(WCHAR));
        us.MaximumLength = us.Length + sizeof(WCHAR);
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | 0x10 /* OBJ_PERMANENT */, NULL, NULL);
        HANDLE h = NULL;
        NTSTATUS st = call_create_part(NULL, &h, 0x000F0003u, &oa);
        CHECK(st == (NTSTATUS)0xC0000061 /* STATUS_PRIVILEGE_NOT_HELD */,
              "H17E-10 OBJ_PERMANENT expected 0xC0000061, got %#lx", (unsigned long)st);
        if (st == 0 && h) g_NtClose(h);

        /* Unnamed OBJ_PERMANENT also requires SeCreatePermanentPrivilege */
        OBJECT_ATTRIBUTES oa_un;
        InitializeObjectAttributes(&oa_un, NULL, 0x10 /* OBJ_PERMANENT */, NULL, NULL);
        h = NULL;
        st = call_create_part(NULL, &h, 0x000F0003u, &oa_un);
        CHECK(st == (NTSTATUS)0xC0000061,
              "H17E-10 unnamed OBJ_PERMANENT expected 0xC0000061, got %#lx", (unsigned long)st);
        if (st == 0 && h) g_NtClose(h);
    }

    /* Atomic OBJ_INHERIT on NtCreatePartition & NtOpenPartition */
    {
        WCHAR wname[128];
        swprintf(wname, 128, L"\\BaseNamedObjects\\H17InhPart_%lu", (unsigned long)GetCurrentProcessId());
        UNICODE_STRING us;
        us.Buffer = wname;
        us.Length = (USHORT)(wcslen(wname) * sizeof(WCHAR));
        us.MaximumLength = us.Length + sizeof(WCHAR);
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_INHERIT, NULL, NULL);
        HANDLE h1 = NULL, h2 = NULL;
        NTSTATUS st = call_create_part(NULL, &h1, 0x000F0003u, &oa);
        CHECK(st == 0 && h1 != NULL, "H17E-1 create inherit part st=%#lx", (unsigned long)st);
        DWORD fl = 0;
        CHECK(GetHandleInformation(h1, &fl) && (fl & HANDLE_FLAG_INHERIT), "H17E-1 create OBJ_INHERIT flag=%#lx", (unsigned long)fl);
        st = g_NtOpenPartition(&h2, 0x000F0003u, &oa);
        CHECK(st == 0 && h2 != NULL, "H17E-1 open inherit part st=%#lx", (unsigned long)st);
        fl = 0;
        CHECK(GetHandleInformation(h2, &fl) && (fl & HANDLE_FLAG_INHERIT), "H17E-1 open OBJ_INHERIT flag=%#lx", (unsigned long)fl);
        if (h2) g_NtClose(h2);
        if (h1) g_NtClose(h1);
    }

    /* H17E-1: concurrent create/close vs reopen race */
    {
        WCHAR wname[128];
        swprintf(wname, 128, L"\\BaseNamedObjects\\H17RacePart_%lu", (unsigned long)GetCurrentProcessId());
        PartRaceCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.name.Buffer = wname;
        ctx.name.Length = (USHORT)(wcslen(wname) * sizeof(WCHAR));
        ctx.name.MaximumLength = ctx.name.Length + sizeof(WCHAR);
        HANDLE t = CreateThread(NULL, 0, part_opener_thread, &ctx, 0, NULL);
        CHECK(t != NULL, "H17E-1 CreateThread opener");
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &ctx.name, OBJ_CASE_INSENSITIVE, NULL, NULL);
        for (int i = 0; i < 600; i++) {
            HANDLE h = NULL;
            NTSTATUS st = call_create_part(NULL, &h, 0x000F0003u, &oa);
            if (st == 0 && h) g_NtClose(h);
        }
        InterlockedExchange(&ctx.stop, 1);
        if (t) {
            WaitForSingleObject(t, 3000);
            CloseHandle(t);
        }
        CHECK(ctx.bad_queries == 0, "H17E-1 bad_queries=%ld", (long)ctx.bad_queries);
        HANDLE chk = NULL;
        NTSTATUS st = g_NtOpenPartition(&chk, 0x000F0003u, &oa);
        CHECK(st == (NTSTATUS)0xC0000034 /* STATUS_OBJECT_NAME_NOT_FOUND */,
              "H17E-1 zombie partition left behind st=%#lx", (unsigned long)st);
        if (chk) g_NtClose(chk);
    }
}

/* ============================================================================
 * 3. SIB-H17AE-1: console_input.cpp read_undo PlainLock + deferred sio unlink
 * ============================================================================ */
typedef struct {
    HANDLE hIn;
    HANDLE started;
} ConReadCtx;

static DWORD WINAPI con_read_thread(void *arg)
{
    ConReadCtx *c = (ConReadCtx *)arg;
    INPUT_RECORD ir;
    DWORD got = 0;
    SetEvent(c->started);
    ReadConsoleInputW(c->hIn, &ir, 1, &got);
    return 0;
}

static void test_console_atend(void)
{
    HANDLE hIn = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hIn == INVALID_HANDLE_VALUE) return;
    FlushConsoleInputBuffer(hIn);

    ConReadCtx ctx = { hIn, CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE t = CreateThread(NULL, 0, con_read_thread, &ctx, 0, NULL);
    CHECK(t != NULL, "SIB-H17AE-1 CreateThread");
    if (t) {
        WaitForSingleObject(ctx.started, 2000);
        Sleep(25);
        CHECK(TerminateThread(t, 0) != 0, "SIB-H17AE-1 TerminateThread");
        CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0, "SIB-H17AE-1 join");
        CloseHandle(t);
    }
    CloseHandle(ctx.started);

    /* Verify console queue & CancelIoEx (sio_on_head) are completely healthy afterwards */
    INPUT_RECORD ir;
    memset(&ir, 0, sizeof(ir));
    ir.EventType = KEY_EVENT;
    ir.Event.KeyEvent.bKeyDown = TRUE;
    ir.Event.KeyEvent.wRepeatCount = 1;
    ir.Event.KeyEvent.wVirtualKeyCode = 'Z';
    ir.Event.KeyEvent.uChar.UnicodeChar = L'Z';
    DWORD wr = 0, rd = 0;
    CHECK(WriteConsoleInputW(hIn, &ir, 1, &wr) && wr == 1, "SIB-H17AE-1 post-term WriteConsoleInputW");
    INPUT_RECORD got;
    memset(&got, 0, sizeof(got));
    CHECK(ReadConsoleInputW(hIn, &got, 1, &rd) && rd == 1 && got.Event.KeyEvent.uChar.UnicodeChar == L'Z',
          "SIB-H17AE-1 post-term ReadConsoleInputW rd=%lu ch=%u", (unsigned long)rd, (unsigned)got.Event.KeyEvent.uChar.UnicodeChar);

    /* Second reader + CancelIoEx verifies sio_on_head traversal is intact */
    ConReadCtx ctx2 = { hIn, CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE t2 = CreateThread(NULL, 0, con_read_thread, &ctx2, 0, NULL);
    if (t2) {
        WaitForSingleObject(ctx2.started, 2000);
        Sleep(25);
        CancelIoEx(hIn, NULL);
        CHECK(WaitForSingleObject(t2, 2000) == WAIT_OBJECT_0, "SIB-H17AE-1 CancelIoEx reader exit");
        CloseHandle(t2);
    }
    CloseHandle(ctx2.started);
    CloseHandle(hIn);
}

/* ============================================================================
 * 4. SIB-H17AE-2: httpapi.cpp sync_op_undo PlainLock
 * ============================================================================ */
typedef struct { WORD major, minor; } HTTPAPI_VER_;
typedef ULONG (WINAPI *pfn_HttpInitialize)(HTTPAPI_VER_, ULONG, void *);
typedef ULONG (WINAPI *pfn_HttpTerminate)(ULONG, void *);
typedef ULONG (WINAPI *pfn_HttpCreateRequestQueue)(HTTPAPI_VER_, LPCWSTR, void *, ULONG, HANDLE *);
typedef ULONG (WINAPI *pfn_HttpCloseRequestQueue)(HANDLE);
typedef ULONG (WINAPI *pfn_HttpReceiveHttpRequest)(HANDLE, ULONGLONG, ULONG, void *, ULONG, ULONG *, LPOVERLAPPED);

typedef struct {
    pfn_HttpReceiveHttpRequest fn;
    HANDLE q;
    HANDLE started;
} HttpRecvCtx;

static DWORD WINAPI http_recv_thread(void *arg)
{
    HttpRecvCtx *c = (HttpRecvCtx *)arg;
    BYTE buf[1024];
    ULONG got = 0;
    SetEvent(c->started);
    c->fn(c->q, 0, 0, buf, sizeof(buf), &got, NULL);
    return 0;
}

static void test_httpapi_atend(void)
{
    HMODULE mod = LoadLibraryA("httpapi.dll");
    CHECK(mod != NULL, "SIB-H17AE-2 LoadLibrary(httpapi.dll)");
    if (!mod) return;
    pfn_HttpInitialize pInit = (pfn_HttpInitialize)GetProcAddress(mod, "HttpInitialize");
    pfn_HttpTerminate pTerm = (pfn_HttpTerminate)GetProcAddress(mod, "HttpTerminate");
    pfn_HttpCreateRequestQueue pCreateQ = (pfn_HttpCreateRequestQueue)GetProcAddress(mod, "HttpCreateRequestQueue");
    pfn_HttpCloseRequestQueue pCloseQ = (pfn_HttpCloseRequestQueue)GetProcAddress(mod, "HttpCloseRequestQueue");
    pfn_HttpReceiveHttpRequest pRecv = (pfn_HttpReceiveHttpRequest)GetProcAddress(mod, "HttpReceiveHttpRequest");
    if (!pInit || !pTerm || !pCreateQ || !pCloseQ || !pRecv) { FreeLibrary(mod); return; }

    HTTPAPI_VER_ ver = { 2, 0 };
    ULONG rc = pInit(ver, 1 /* HTTP_INITIALIZE_SERVER */, NULL);
    CHECK(rc == NO_ERROR, "SIB-H17AE-2 HttpInitialize rc=%lu", (unsigned long)rc);
    HANDLE q = NULL;
    rc = pCreateQ(ver, NULL, NULL, 0, &q);
    CHECK(rc == NO_ERROR && q != NULL, "SIB-H17AE-2 HttpCreateRequestQueue rc=%lu", (unsigned long)rc);
    if (rc == NO_ERROR && q) {
        HttpRecvCtx ctx = { pRecv, q, CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE t = CreateThread(NULL, 0, http_recv_thread, &ctx, 0, NULL);
        CHECK(t != NULL, "SIB-H17AE-2 CreateThread");
        if (t) {
            WaitForSingleObject(ctx.started, 2000);
            Sleep(25);
            CHECK(TerminateThread(t, 0) != 0, "SIB-H17AE-2 TerminateThread");
            CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0, "SIB-H17AE-2 join");
            CloseHandle(t);
        }
        CloseHandle(ctx.started);
        CHECK(pCloseQ(q) == NO_ERROR, "SIB-H17AE-2 HttpCloseRequestQueue");
    }
    pTerm(1, NULL);
    FreeLibrary(mod);
}

/* ============================================================================
 * 5. SIB-H17AE-3: kernel32_p3_ext.cpp mailslot_sync_undo PlainLock
 * ============================================================================ */
typedef struct {
    HANDLE slot;
    HANDLE started;
} MailslotCtx;

static DWORD WINAPI mailslot_read_thread(void *arg)
{
    MailslotCtx *c = (MailslotCtx *)arg;
    BYTE buf[128];
    DWORD got = 0;
    SetEvent(c->started);
    ReadFile(c->slot, buf, sizeof(buf), &got, NULL);
    return 0;
}

static void test_mailslot_atend(void)
{
    WCHAR name[128];
    swprintf(name, 128, L"\\\\.\\mailslot\\h17_ae3_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE slot = CreateMailslotW(name, 0, MAILSLOT_WAIT_FOREVER, NULL);
    CHECK(slot != INVALID_HANDLE_VALUE, "SIB-H17AE-3 CreateMailslotW err=%lu", (unsigned long)GetLastError());
    if (slot == INVALID_HANDLE_VALUE) return;

    MailslotCtx ctx = { slot, CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE t = CreateThread(NULL, 0, mailslot_read_thread, &ctx, 0, NULL);
    CHECK(t != NULL, "SIB-H17AE-3 CreateThread");
    if (t) {
        WaitForSingleObject(ctx.started, 2000);
        Sleep(25);
        CHECK(TerminateThread(t, 0) != 0, "SIB-H17AE-3 TerminateThread");
        CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0, "SIB-H17AE-3 join");
        CloseHandle(t);
    }
    CloseHandle(ctx.started);
    CHECK(CloseHandle(slot) != 0, "SIB-H17AE-3 CloseHandle");
}

/* ============================================================================
 * 6. SIB-H17AE-6: file_path.cpp copy_state::cleanup at_end=false
 * ============================================================================ */
static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_tid;
static volatile DWORD g_seh_code;

static LONG CALLBACK seh_veh(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() == g_seh_tid && ep->ExceptionRecord->ExceptionCode == g_seh_code) {
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD CALLBACK copy_throw_cb(LARGE_INTEGER total, LARGE_INTEGER xfer, LARGE_INTEGER ssz,
                                    LARGE_INTEGER sxfer, DWORD snum, DWORD reason,
                                    HANDLE src, HANDLE dst, LPVOID data)
{
    (void)total; (void)xfer; (void)ssz; (void)sxfer; (void)snum; (void)reason; (void)src; (void)dst; (void)data;
    RaiseException(0xE0001440u, 0, 0, NULL);
    return PROGRESS_CONTINUE;
}

static void test_copyfile_atend(void)
{
    WCHAR dir[MAX_PATH], src[MAX_PATH], dst[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(src, MAX_PATH, L"%sh17_ae6_src_%lu.bin", dir, (unsigned long)GetCurrentProcessId());
    swprintf(dst, MAX_PATH, L"%sh17_ae6_dst_%lu.bin", dir, (unsigned long)GetCurrentProcessId());

    HANDLE f = CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "SIB-H17AE-6 create src");
    if (f == INVALID_HANDLE_VALUE) return;
    char data[256];
    memset(data, 'A', sizeof(data));
    DWORD wr = 0;
    WriteFile(f, data, sizeof(data), &wr, NULL);
    CloseHandle(f);

    g_seh_tid = GetCurrentThreadId();
    g_seh_code = 0xE0001440u;
    void *veh = AddVectoredExceptionHandler(1, seh_veh);
    int caught = 0;
    if (setjmp(g_seh_jmp) == 0) {
        CopyFileExW(src, dst, copy_throw_cb, NULL, NULL, 0);
    } else {
        caught = 1;
    }
    RemoveVectoredExceptionHandler(veh);
    g_seh_tid = 0;
    CHECK(caught == 1, "SIB-H17AE-6 SEH unwind in CopyFileExW");

    /* Destination file must have been closed & deleted by copy_state::cleanup off tt_nosuspend */
    CHECK(GetFileAttributesW(dst) == INVALID_FILE_ATTRIBUTES, "SIB-H17AE-6 dst cleaned up");
    CHECK(DeleteFileW(src) != 0, "SIB-H17AE-6 src handle closed (err=%lu)", (unsigned long)GetLastError());

    /* Verify thread has no leaked tt_nosuspend after SEH unwind */
    HANDLE cur = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &cur, 0, FALSE, DUPLICATE_SAME_ACCESS);
    if (cur) {
        check_thread_suspendable(cur, "SIB-H17AE-6 post-SEH");
        CloseHandle(cur);
    }
}

/* ============================================================================
 * 7. SIB-H17AE-9: power_events.cpp clear_running / clear_teller PlainLock
 * ============================================================================ */
static const GUID kGUID_ACDC_POWER_SOURCE = {
    0x5d3e9a59u, 0xe9d5u, 0x4b00u, { 0xa6, 0xbd, 0xff, 0x34, 0xff, 0x51, 0x65, 0x48 }
};
typedef ULONG (CALLBACK *pfn_DeviceNotify)(PVOID, ULONG, PVOID);
typedef struct {
    pfn_DeviceNotify Callback;
    PVOID Context;
} DEV_NOTIFY_SUB_;
typedef DWORD (WINAPI *pfn_PowerSettingRegisterNotification)(LPCGUID, DWORD, HANDLE, void **);
typedef DWORD (WINAPI *pfn_PowerSettingUnregisterNotification)(void *);

static HANDLE g_pwr_entered;

static ULONG CALLBACK pwr_cb(PVOID ctx, ULONG type, PVOID setting)
{
    (void)type; (void)setting;
    int mode = (int)(uintptr_t)ctx;
    SetEvent(g_pwr_entered);
    if (mode == 1) ExitThread(0); /* exercises at_end=true clear_running + clear_teller */
    return 0;
}

static void test_power_events_atend(void)
{
    HMODULE mod = LoadLibraryA("powrprof.dll");
    if (!mod) return;
    pfn_PowerSettingRegisterNotification pReg =
        (pfn_PowerSettingRegisterNotification)GetProcAddress(mod, "PowerSettingRegisterNotification");
    pfn_PowerSettingUnregisterNotification pUnreg =
        (pfn_PowerSettingUnregisterNotification)GetProcAddress(mod, "PowerSettingUnregisterNotification");
    if (!pReg || !pUnreg) { FreeLibrary(mod); return; }

    g_pwr_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    DEV_NOTIFY_SUB_ sub = { pwr_cb, (PVOID)(uintptr_t)1 };
    void *reg = NULL;
    DWORD rc = pReg(&kGUID_ACDC_POWER_SOURCE, 2 /* DEVICE_NOTIFY_CALLBACK */, (HANDLE)&sub, &reg);
    CHECK(rc == ERROR_SUCCESS && reg != NULL, "SIB-H17AE-9 PowerSettingRegisterNotification rc=%lu", (unsigned long)rc);
    if (rc == ERROR_SUCCESS && reg) {
        CHECK(WaitForSingleObject(g_pwr_entered, 1500) == WAIT_OBJECT_0, "SIB-H17AE-9 cb1 entered");
        Sleep(25);
        rc = pUnreg(reg);
        CHECK(rc == ERROR_SUCCESS, "SIB-H17AE-9 PowerSettingUnregisterNotification rc=%lu", (unsigned long)rc);
    }
    /* Second registration verifies clear_teller cleared teller_on so a new teller starts cleanly */
    ResetEvent(g_pwr_entered);
    DEV_NOTIFY_SUB_ sub2 = { pwr_cb, (PVOID)(uintptr_t)0 };
    void *reg2 = NULL;
    rc = pReg(&kGUID_ACDC_POWER_SOURCE, 2, (HANDLE)&sub2, &reg2);
    CHECK(rc == ERROR_SUCCESS && reg2 != NULL, "SIB-H17AE-9 reg2 rc=%lu", (unsigned long)rc);
    if (rc == ERROR_SUCCESS && reg2) {
        CHECK(WaitForSingleObject(g_pwr_entered, 1500) == WAIT_OBJECT_0, "SIB-H17AE-9 cb2 entered after clear_teller");
        CHECK(pUnreg(reg2) == ERROR_SUCCESS, "SIB-H17AE-9 unreg2");
    }
    CloseHandle(g_pwr_entered);
    FreeLibrary(mod);
}

/* ============================================================================
 * 8. SIB-H17AE-10: kernel32_p3_ext.cpp undo_ums_list PlainLock
 * ============================================================================ */
typedef struct {
    ULONG UmsVersion;
    void *CompletionList;
    void (WINAPI *SchedulerProc)(DWORD, ULONG_PTR, void *);
    void *SchedulerParam;
} UMS_STARTUP_INFO_;

typedef BOOL (WINAPI *pfn_CreateUmsCompletionList)(void **);
typedef BOOL (WINAPI *pfn_DeleteUmsCompletionList)(void *);
typedef BOOL (WINAPI *pfn_EnterUmsSchedulingMode)(UMS_STARTUP_INFO_ *);

static void WINAPI ums_throw_proc(DWORD reason, ULONG_PTR payload, void *param)
{
    (void)reason; (void)payload; (void)param;
    RaiseException(0xE0001441u, 0, 0, NULL);
}

typedef struct {
    pfn_EnterUmsSchedulingMode fn;
    void *lst;
    HANDLE entered;
    HANDLE never;
} UmsTermCtx;

static void WINAPI ums_block_proc(DWORD reason, ULONG_PTR payload, void *param)
{
    (void)reason; (void)payload;
    UmsTermCtx *c = (UmsTermCtx *)param;
    SetEvent(c->entered);
    WaitForSingleObject(c->never, INFINITE);
}

static DWORD WINAPI ums_term_thread(void *arg)
{
    UmsTermCtx *c = (UmsTermCtx *)arg;
    UMS_STARTUP_INFO_ si = { 0x0100u, c->lst, ums_block_proc, c };
    c->fn(&si);
    return 0;
}

static void test_ums_atend(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_CreateUmsCompletionList pCreate = (pfn_CreateUmsCompletionList)GetProcAddress(k32, "CreateUmsCompletionList");
    pfn_DeleteUmsCompletionList pDelete = (pfn_DeleteUmsCompletionList)GetProcAddress(k32, "DeleteUmsCompletionList");
    pfn_EnterUmsSchedulingMode pEnter = (pfn_EnterUmsSchedulingMode)GetProcAddress(k32, "EnterUmsSchedulingMode");
    if (!pCreate || !pDelete || !pEnter) return;

    void *lst = NULL;
    CHECK(pCreate(&lst) && lst != NULL, "SIB-H17AE-10 CreateUmsCompletionList");
    if (!lst) return;

    /* SEH unwind inside EnterUmsSchedulingMode */
    g_seh_tid = GetCurrentThreadId();
    g_seh_code = 0xE0001441u;
    void *veh = AddVectoredExceptionHandler(1, seh_veh);
    int caught = 0;
    if (setjmp(g_seh_jmp) == 0) {
        UMS_STARTUP_INFO_ si = { 0x0100u, lst, ums_throw_proc, NULL };
        pEnter(&si);
    } else {
        caught = 1;
    }
    RemoveVectoredExceptionHandler(veh);
    g_seh_tid = 0;
    CHECK(caught == 1, "SIB-H17AE-10 SEH unwind in EnterUmsSchedulingMode");

    /* TerminateThread inside EnterUmsSchedulingMode -> undo_ums_list (at_end=true, PlainLock) */
    UmsTermCtx ctx = { pEnter, lst, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE t = CreateThread(NULL, 0, ums_term_thread, &ctx, 0, NULL);
    if (t) {
        CHECK(WaitForSingleObject(ctx.entered, 2000) == WAIT_OBJECT_0, "SIB-H17AE-10 entered UMS");
        CHECK(TerminateThread(t, 0) != 0, "SIB-H17AE-10 TerminateThread");
        CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0, "SIB-H17AE-10 join");
        CloseHandle(t);
    }
    CloseHandle(ctx.entered);
    CloseHandle(ctx.never);

    /* lst->refs must be back to 1 so DeleteUmsCompletionList succeeds */
    CHECK(pDelete(lst) != 0, "SIB-H17AE-10 DeleteUmsCompletionList failed err=%lu", (unsigned long)GetLastError());
}

/* ============================================================================
 * 9. SIB-H17AE-11: video_device_handles.cpp rollback_host PlainLock
 * ============================================================================ */
static const GUID kIID_TestQI = { 0x22334455u, 0x6677u, 0x8899u, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CloseDeviceHandle)(void *, HANDLE);
    HRESULT (WINAPI *GetVideoService)(void *, HANDLE, REFIID, void **);
    HRESULT (WINAPI *LockDevice)(void *, HANDLE, REFIID, void **, BOOL);
    HRESULT (WINAPI *OpenDeviceHandle)(void *, HANDLE *);
    HRESULT (WINAPI *ResetDevice)(void *, IUnknown *, UINT);
    HRESULT (WINAPI *TestDevice)(void *, HANDLE);
    HRESULT (WINAPI *UnlockDevice)(void *, HANDLE, BOOL);
} VdhMgrVtbl;
typedef struct { VdhMgrVtbl *lpVtbl; } VdhMgr;

typedef struct FakeDev FakeDev;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeDev *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeDev *);
    ULONG   (WINAPI *Release)(FakeDev *);
} FakeDevVtbl;
struct FakeDev {
    FakeDevVtbl *lpVtbl;
    LONG refs;
    int block_qi;
    HANDLE entered;
    HANDLE never;
};

static HRESULT WINAPI fdev_qi(FakeDev *self, REFIID riid, void **out)
{
    (void)riid;
    if (self->block_qi) {
        SetEvent(self->entered);
        WaitForSingleObject(self->never, INFINITE);
    }
    InterlockedIncrement(&self->refs);
    *out = self;
    return S_OK;
}
static ULONG WINAPI fdev_addref(FakeDev *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI fdev_release(FakeDev *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static FakeDevVtbl g_fdev_vtbl = { fdev_qi, fdev_addref, fdev_release };

typedef struct {
    VdhMgr *mgr;
    HANDLE h;
} VdhCtx;

static DWORD WINAPI vdh_thread(void *arg)
{
    VdhCtx *c = (VdhCtx *)arg;
    void *out = NULL;
    c->mgr->lpVtbl->LockDevice(c->mgr, c->h, &kIID_TestQI, &out, FALSE);
    return 0;
}

static void test_vdh_atend(void)
{
    HMODULE mod = LoadLibraryA("mfplat.dll");
    if (!mod) return;
    typedef HRESULT (WINAPI *pfn_CreateMgr)(UINT *, void **);
    pfn_CreateMgr pCreate = (pfn_CreateMgr)GetProcAddress(mod, "MFCreateDXGIDeviceManager");
    if (!pCreate) { FreeLibrary(mod); return; }

    UINT tok = 0;
    VdhMgr *mgr = NULL;
    CHECK(pCreate(&tok, (void **)&mgr) == S_OK && mgr != NULL, "SIB-H17AE-11 MFCreateDXGIDeviceManager");
    if (!mgr) { FreeLibrary(mod); return; }

    FakeDev dev = { &g_fdev_vtbl, 1, 0, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    CHECK(mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&dev, tok) == S_OK, "SIB-H17AE-11 ResetDevice");
    HANDLE h = NULL;
    CHECK(mgr->lpVtbl->OpenDeviceHandle(mgr, &h) == S_OK && h != NULL, "SIB-H17AE-11 OpenDeviceHandle");

    dev.block_qi = 1;
    VdhCtx ctx = { mgr, h };
    HANDLE t = CreateThread(NULL, 0, vdh_thread, &ctx, 0, NULL);
    if (t) {
        CHECK(WaitForSingleObject(dev.entered, 2000) == WAIT_OBJECT_0, "SIB-H17AE-11 entered QI");
        dev.block_qi = 0;
        CHECK(TerminateThread(t, 0) != 0, "SIB-H17AE-11 TerminateThread");
        CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0, "SIB-H17AE-11 join");
        CloseHandle(t);
    }

    void *got = NULL;
    HRESULT hr = mgr->lpVtbl->LockDevice(mgr, h, &kIID_TestQI, &got, FALSE);
    CHECK(hr == S_OK && got == &dev, "SIB-H17AE-11 unlocked after TerminateThread hr=%#lx", (unsigned long)hr);
    if (got) ((IUnknown *)got)->lpVtbl->Release((IUnknown *)got);
    mgr->lpVtbl->UnlockDevice(mgr, h, FALSE);
    mgr->lpVtbl->CloseDeviceHandle(mgr, h);
    mgr->lpVtbl->Release(mgr);
    CloseHandle(dev.entered);
    CloseHandle(dev.never);
    FreeLibrary(mod);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--si-guest") == 0) return child_si_guest();
    if (argc >= 2 && strcmp(argv[1], "--si-badpeb") == 0) return child_si_badpeb();

    test_startup_info_h17e7(argv[0]);
    test_partitions_h17e1_e10();
    test_console_atend();
    test_httpapi_atend();
    test_mailslot_atend();
    test_copyfile_atend();
    test_power_events_atend();
    test_ums_atend();
    test_vdh_atend();

    if (g_fails) {
        printf("TEST_H17_AECORE_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H17_AECORE_1440 OK\n");
    return 0;
}
