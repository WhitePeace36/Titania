/* Regression tests for Hunt-16 Core Systemic Siblings:
 * - SIB-H16W-5:  src/httpapi.cpp (sync Http* stack waiters + fallback cv)
 * - SIB-H16W-1:  src/console_input.cpp (readers stack waiter + fd0_busy)
 * - SIB-H16W-6:  src/kernel32_p3_ext.cpp (mailslot c->sync_waits stack waiter)
 * - SIB-H16W-9:  src/xusb.cpp (h->syncs stack waiter)
 * - H16D-6:      src/xusb.cpp (wait_sync post-block raw write to guest out)
 * - H16J-3:      src/kernel32_p3_ext.cpp (tx_copy_file_unix < 4 KiB stack frame)
 * - SIB-H16SA-5: src/debugapi.cpp (NtCreateDebugObject SA TOCTOU)
 * - SIB-H16SA-8: src/file.cpp (create_file_sa & tt_file_open_unix_id SA TOCTOU)
 * - SIB-H16SA-10:src/ktm.cpp (KTM Create* SA TOCTOU)
 * - SIB-H16SA-15:src/registry.cpp (RegCreateKeyExW SA TOCTOU)
 * - SIB-H16SA-17:src/shobj.cpp (CreatePrivateNamespaceW SA TOCTOU)
 * - SIB-H16F-3:  src/dsound_capture.cpp (non-LAA i386 WAVEDEVICEMAPPING_A/W)
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0601
#include <winsock2.h>
#include <windows.h>
#include <setupapi.h>
#include <http.h>
#include <ktmw32.h>
#include <aclapi.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

/* ------------------------------------------------------------------
 * Shared SetThreadContext stack-redirection harness for H16S-STACK-WAITER
 * ------------------------------------------------------------------ */
static HANDLE g_redir_entered;
static HANDLE g_redir_done;
static volatile LONG g_redir_fill_byte;
static volatile LONG g_redir_corrupted;

void __attribute__((used, noinline)) redirect_target_body(void)
{
    volatile unsigned char canary[8192];
    unsigned char fill = (unsigned char)InterlockedCompareExchange(&g_redir_fill_byte, 0, 0);
    for (size_t i = 0; i < sizeof(canary); i++) canary[i] = fill;
    SetEvent(g_redir_entered);
    WaitForSingleObject(g_redir_done, 5000);
    LONG bad = 0;
    for (size_t i = 0; i < sizeof(canary); i++) {
        if (canary[i] != fill) { bad = 1; break; }
    }
    InterlockedExchange(&g_redir_corrupted, bad);
    ExitThread(bad ? 99u : 0u);
}

#ifdef __x86_64__
static void __attribute__((naked)) redirect_trampoline(void)
{
    __asm__ volatile(
        "andq $-16, %%rsp\n\t"
        "subq $32, %%rsp\n\t"
        "call redirect_target_body\n\t"
        "int3\n\t"
        ::: "memory"
    );
}
#else
static void __attribute__((naked)) redirect_trampoline(void)
{
    __asm__ volatile(
        "andl $-16, %%esp\n\t"
        "subl $16, %%esp\n\t"
        "call _redirect_target_body\n\t"
        "int3\n\t"
        ::: "memory"
    );
}
#endif

typedef struct {
    void *set_event_fn;          /* x64: 0   i386: 0  */
    HANDLE ev_start;             /* x64: 8   i386: 4  */
    void *api_fn;                /* x64: 16  i386: 8  */
    uintptr_t nargs;             /* x64: 24  i386: 12 */
    uintptr_t a[8];              /* x64: 32  i386: 16 */
    volatile uintptr_t fiber_sp; /* x64: 96  i386: 48 */
} JitApiCall;

/* Tiny VirtualAlloc(PAGE_EXECUTE_READWRITE) fiber entry that calls SetEvent(ev_start) and then
 * tail-jumps to api_fn(a[0..nargs-1]) with a NOP-preceded return address (tt::call_before == false)
 * so SetThreadContext takes the immediate (!at_pe) unwind path out of the blocking wait. */
static void *make_jit_fiber_entry(void)
{
    static void *s_stub = NULL;
    if (s_stub) return s_stub;
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!p) return NULL;
#ifdef __x86_64__
    /* rcx = JitApiCall *c (ms_abi, rsp % 16 == 8 on entry):
     *   push rbx                 ; 53  (rsp % 16 == 0)
     *   mov rbx, rcx             ; 48 89 cb
     *   mov [rbx+96], rsp        ; 48 89 63 60
     *   sub rsp, 32              ; 48 83 ec 20
     *   mov rcx, [rbx+8]         ; 48 8b 4b 08
     *   call qword ptr [rbx]     ; ff 13
     *   sub rsp, 32              ; 48 83 ec 20  (total 64: 32 shadow + 32 stack args, rsp % 16 == 0)
     *   ...
     *   lea r10, [rip+21]        ; 4c 8d 15 15 00 00 00 -> after_nops
     *   push r10                 ; 41 52
     *   jmp qword ptr [rbx+16]   ; ff 63 10
     *   <16x nop>
     * after_nops:
     *   add rsp, 64              ; 48 83 c4 40
     *   pop rbx                  ; 5b
     *   ret                      ; c3
     */
    static const BYTE code[] = {
        0x53,
        0x48, 0x89, 0xcb,
        0x48, 0x89, 0x63, 0x60,
        0x48, 0x83, 0xec, 0x20,
        0x48, 0x8b, 0x4b, 0x08,
        0xff, 0x13,
        0x48, 0x83, 0xec, 0x20,
        0x48, 0x8b, 0x43, 0x40,
        0x48, 0x89, 0x44, 0x24, 0x20,
        0x48, 0x8b, 0x43, 0x48,
        0x48, 0x89, 0x44, 0x24, 0x28,
        0x48, 0x8b, 0x43, 0x50,
        0x48, 0x89, 0x44, 0x24, 0x30,
        0x48, 0x8b, 0x43, 0x58,
        0x48, 0x89, 0x44, 0x24, 0x38,
        0x48, 0x8b, 0x4b, 0x20,
        0x48, 0x8b, 0x53, 0x28,
        0x4c, 0x8b, 0x43, 0x30,
        0x4c, 0x8b, 0x4b, 0x38,
        0x4c, 0x8d, 0x15, 0x15, 0x00, 0x00, 0x00,
        0x41, 0x52,
        0xff, 0x63, 0x10,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x48, 0x83, 0xc4, 0x40,
        0x5b,
        0xc3
    };
    memcpy(p, code, sizeof(code));
#else
    /* __stdcall fiber entry: [esp+4] = JitApiCall *c:
     *   push ebx                 ; 53
     *   mov ebx, [esp+8]         ; 8b 5c 24 08
     *   mov [ebx+48], esp        ; 89 63 30
     *   push dword ptr [ebx+4]   ; ff 73 04
     *   call dword ptr [ebx]     ; ff 13
     *   mov ecx, [ebx+12]        ; 8b 4b 0c  (nargs)
     * loop:
     *   test ecx, ecx            ; 85 c9
     *   jz call_api              ; 74 07
     *   dec ecx                  ; 49
     *   push dword ptr [ebx+ecx*4+16] ; ff 74 8b 10
     *   jmp loop                 ; eb f5
     * call_api:
     *   push imm32 (after_nops)  ; 68 <u32>
     *   jmp dword ptr [ebx+8]    ; ff 63 08
     *   <16x nop>
     * after_nops:
     *   pop ebx                  ; 5b
     *   ret 4                    ; c2 04 00
     */
    static const BYTE code[] = {
        0x53,
        0x8b, 0x5c, 0x24, 0x08,
        0x89, 0x63, 0x30,
        0xff, 0x73, 0x04,
        0xff, 0x13,
        0x8b, 0x4b, 0x0c,
        0x85, 0xc9,
        0x74, 0x07,
        0x49,
        0xff, 0x74, 0x8b, 0x10,
        0xeb, 0xf5,
        0x68, 0x00, 0x00, 0x00, 0x00,
        0xff, 0x63, 0x08,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x5b,
        0xc2, 0x04, 0x00
    };
    memcpy(p, code, sizeof(code));
    uint32_t ret32 = (uint32_t)(uintptr_t)(p + sizeof(code) - 4);
    memcpy(p + 28, &ret32, 4);
#endif
    s_stub = p;
    return s_stub;
}

static DWORD WINAPI fiber_thread_wrap(void *p)
{
    ConvertThreadToFiber(NULL);
    LPFIBER_START_ROUTINE entry = (LPFIBER_START_ROUTINE)make_jit_fiber_entry();
    if (!entry) return 2;
    LPVOID f = CreateFiber(0, entry, p);
    if (!f) return 2;
    SwitchToFiber(f);
    return 1;
}

static HANDLE start_jit_api_worker(JitApiCall *c)
{
    c->set_event_fn = (void *)(uintptr_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetEvent");
    c->fiber_sp = 0;
    return CreateThread(NULL, 0, fiber_thread_wrap, c, 0, NULL);
}

static int redirect_blocked_thread(HANDLE th, HANDLE ev_starting, JitApiCall *c, unsigned char fill_byte)
{
    if (WaitForSingleObject(ev_starting, 3000) != WAIT_OBJECT_0) {
        CHECK(0, "worker never started");
        return 0;
    }
    Sleep(60);
    InterlockedExchange(&g_redir_fill_byte, (LONG)fill_byte);
    InterlockedExchange(&g_redir_corrupted, 0);
    ResetEvent(g_redir_entered);
    ResetEvent(g_redir_done);

    if (SuspendThread(th) == (DWORD)-1) {
        CHECK(0, "SuspendThread err=%lu", (unsigned long)GetLastError());
        return 0;
    }
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    if (!GetThreadContext(th, &ctx)) {
        ResumeThread(th);
        CHECK(0, "GetThreadContext err=%lu", (unsigned long)GetLastError());
        return 0;
    }
    uintptr_t fsp = c ? c->fiber_sp : 0;
#ifdef __x86_64__
    ctx.Rip = (DWORD64)(uintptr_t)&redirect_trampoline;
    if (fsp) ctx.Rsp = (DWORD64)((fsp - 64) & ~(uintptr_t)15);
#else
    ctx.Eip = (DWORD)(uintptr_t)&redirect_trampoline;
    if (fsp) ctx.Esp = (DWORD)((fsp - 64) & ~(uintptr_t)15);
#endif
    if (!SetThreadContext(th, &ctx)) {
        ResumeThread(th);
        CHECK(0, "SetThreadContext err=%lu", (unsigned long)GetLastError());
        return 0;
    }
    ResumeThread(th);
    if (WaitForSingleObject(g_redir_entered, 3000) != WAIT_OBJECT_0) {
        DWORD ec = 0xDEAD;
        GetExitCodeThread(th, &ec);
        CHECK(0, "redirected thread never reached trampoline (ec=%#lx)", (unsigned long)ec);
        return 0;
    }
    return 1;
}

static int finish_redirected_thread(HANDLE th, const char *label)
{
    SetEvent(g_redir_done);
    DWORD wr = WaitForSingleObject(th, 3000);
    DWORD ec = 0xDEAD;
    if (wr == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
    CHECK(wr == WAIT_OBJECT_0 && ec == 0 && InterlockedCompareExchange(&g_redir_corrupted, 0, 0) == 0,
          "%s: redirected thread wr=%lu ec=%lu corrupted=%ld",
          label, (unsigned long)wr, (unsigned long)ec, (long)g_redir_corrupted);
    return wr == WAIT_OBJECT_0 && ec == 0;
}

/* ------------------------------------------------------------------
 * 1. SIB-H16W-5: src/httpapi.cpp sync PendingOp stack waiter
 * ------------------------------------------------------------------ */
static void test_httpapi_waiter(void)
{
    HTTPAPI_VERSION v = { 1, 0 };
    ULONG rc = HttpInitialize(v, HTTP_INITIALIZE_SERVER, NULL);
    CHECK(rc == NO_ERROR, "HttpInitialize failed: %lu", (unsigned long)rc);
    if (rc != NO_ERROR) return;

    HANDLE q = NULL;
    rc = HttpCreateHttpHandle(&q, 0);
    CHECK(rc == NO_ERROR && q != NULL, "HttpCreateHttpHandle failed: %lu", (unsigned long)rc);
    if (rc != NO_ERROR || !q) { HttpTerminate(HTTP_INITIALIZE_SERVER, NULL); return; }

    HANDLE ev_start = CreateEventW(NULL, TRUE, FALSE, NULL);
    static BYTE req_buf[4096];
    ULONG got = 0;
    JitApiCall call;
    memset(&call, 0, sizeof(call));
    call.ev_start = ev_start;
    call.api_fn = (void *)(uintptr_t)GetProcAddress(GetModuleHandleW(L"httpapi.dll"), "HttpReceiveHttpRequest");
#ifdef __x86_64__
    call.nargs = 7;
    call.a[0] = (uintptr_t)q;
    call.a[1] = 0;
    call.a[2] = 0;
    call.a[3] = (uintptr_t)req_buf;
    call.a[4] = sizeof(req_buf);
    call.a[5] = (uintptr_t)&got;
    call.a[6] = 0;
#else
    /* i386: RequestId is 64-bit (2 dwords) -> 8 dwords total */
    call.nargs = 8;
    call.a[0] = (uintptr_t)q;
    call.a[1] = 0;
    call.a[2] = 0;
    call.a[3] = 0;
    call.a[4] = (uintptr_t)req_buf;
    call.a[5] = sizeof(req_buf);
    call.a[6] = (uintptr_t)&got;
    call.a[7] = 0;
#endif
    HANDLE th = start_jit_api_worker(&call);
    CHECK(th != NULL, "CreateThread http_recv_worker failed");
    if (th) {
        if (redirect_blocked_thread(th, ev_start, &call, 0x5Au)) {
            /* Cancel & close while redirected thread sits on overwritten stack */
            CancelIoEx(q, NULL);
            CloseHandle(q);
            q = NULL;
            finish_redirected_thread(th, "httpapi");
        }
        CloseHandle(th);
    }
    if (q) CloseHandle(q);
    CloseHandle(ev_start);
    HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
}

/* ------------------------------------------------------------------
 * 2. SIB-H16W-1: src/console_input.cpp readers stack waiter
 * ------------------------------------------------------------------ */
static void test_console_waiter(void)
{
    HANDLE hIn = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hIn == INVALID_HANDLE_VALUE) {
        AllocConsole();
        hIn = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                          FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    }
    CHECK(hIn != INVALID_HANDLE_VALUE, "CONIN$ open failed err=%lu", (unsigned long)GetLastError());
    if (hIn == INVALID_HANDLE_VALUE) return;

    FlushConsoleInputBuffer(hIn);
    HANDLE ev_start = CreateEventW(NULL, TRUE, FALSE, NULL);
    INPUT_RECORD rec;
    DWORD rec_got = 0;
    JitApiCall call;
    memset(&call, 0, sizeof(call));
    call.ev_start = ev_start;
    call.api_fn = (void *)(uintptr_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "ReadConsoleInputW");
    call.nargs = 4;
    call.a[0] = (uintptr_t)hIn;
    call.a[1] = (uintptr_t)&rec;
    call.a[2] = 1;
    call.a[3] = (uintptr_t)&rec_got;
    HANDLE th = start_jit_api_worker(&call);
    CHECK(th != NULL, "CreateThread con_read_worker failed");
    if (th) {
        if (redirect_blocked_thread(th, ev_start, &call, 0x5Au)) {
            /* Writing input invokes serve_readers() -> r->attempt()! */
            INPUT_RECORD ir;
            memset(&ir, 0, sizeof(ir));
            ir.EventType = KEY_EVENT;
            ir.Event.KeyEvent.bKeyDown = TRUE;
            ir.Event.KeyEvent.wRepeatCount = 1;
            ir.Event.KeyEvent.wVirtualKeyCode = 'A';
            ir.Event.KeyEvent.uChar.UnicodeChar = L'A';
            DWORD written = 0;
            CHECK(WriteConsoleInputW(hIn, &ir, 1, &written) && written == 1,
                  "WriteConsoleInputW failed err=%lu", (unsigned long)GetLastError());
            finish_redirected_thread(th, "console");

            /* Verify console input queue still works cleanly after redirected waiter exits */
            ir.Event.KeyEvent.wVirtualKeyCode = 'B';
            ir.Event.KeyEvent.uChar.UnicodeChar = L'B';
            CHECK(WriteConsoleInputW(hIn, &ir, 1, &written) && written == 1,
                  "post-redirect WriteConsoleInputW failed");
            INPUT_RECORD got_ir;
            DWORD got = 0;
            CHECK(ReadConsoleInputW(hIn, &got_ir, 1, &got) && got == 1 &&
                  got_ir.EventType == KEY_EVENT && got_ir.Event.KeyEvent.uChar.UnicodeChar == L'B',
                  "post-redirect ReadConsoleInputW failed got=%lu ch=%u",
                  (unsigned long)got, (unsigned)got_ir.Event.KeyEvent.uChar.UnicodeChar);
        }
        CloseHandle(th);
    }
    CloseHandle(ev_start);
    CloseHandle(hIn);
}

/* ------------------------------------------------------------------
 * 3. SIB-H16W-6: src/kernel32_p3_ext.cpp mailslot sync_waits waiter
 * ------------------------------------------------------------------ */
static void test_mailslot_waiter(void)
{
    WCHAR name[128];
    swprintf(name, 128, L"\\\\.\\mailslot\\h16_sib_core_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hSlot = CreateMailslotW(name, 0, MAILSLOT_WAIT_FOREVER, NULL);
    CHECK(hSlot != INVALID_HANDLE_VALUE, "CreateMailslotW failed err=%lu", (unsigned long)GetLastError());
    if (hSlot == INVALID_HANDLE_VALUE) return;

    HANDLE ev_start = CreateEventW(NULL, TRUE, FALSE, NULL);
    BYTE sbuf[256];
    DWORD sgot = 0;
    JitApiCall call;
    memset(&call, 0, sizeof(call));
    call.ev_start = ev_start;
    call.api_fn = (void *)(uintptr_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "ReadFile");
    call.nargs = 5;
    call.a[0] = (uintptr_t)hSlot;
    call.a[1] = (uintptr_t)sbuf;
    call.a[2] = sizeof(sbuf);
    call.a[3] = (uintptr_t)&sgot;
    call.a[4] = 0;
    HANDLE th = start_jit_api_worker(&call);
    CHECK(th != NULL, "CreateThread slot_read_worker failed");
    if (th) {
        /* Fill canary with 0x00 so !sw->cancelled is true if dangling -> CloseHandle writes 0x01 into canary */
        if (redirect_blocked_thread(th, ev_start, &call, 0x00u)) {
            CancelIoEx(hSlot, NULL);
            CloseHandle(hSlot);
            hSlot = INVALID_HANDLE_VALUE;
            finish_redirected_thread(th, "mailslot");
        }
        CloseHandle(th);
    }
    if (hSlot != INVALID_HANDLE_VALUE) CloseHandle(hSlot);
    CloseHandle(ev_start);
}

/* ------------------------------------------------------------------
 * 4. SIB-H16W-9 & H16D-6: src/xusb.cpp sync waiter + post-block write
 * ------------------------------------------------------------------ */
static const GUID T_GUID_DEVINTERFACE_XUSB = {
    0xec87f1e3u, 0xc13bu, 0x4100u, { 0xb5, 0xf7, 0x8b, 0x84, 0xd5, 0x42, 0x60, 0xcb }
};

static HANDLE open_first_xusb(void)
{
    HDEVINFO di = SetupDiGetClassDevsW(&T_GUID_DEVINTERFACE_XUSB, NULL, NULL,
                                       DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (di == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    SP_DEVICE_INTERFACE_DATA did;
    did.cbSize = sizeof(did);
    HANDLE h = INVALID_HANDLE_VALUE;
    for (DWORD idx = 0; SetupDiEnumDeviceInterfaces(di, NULL, &T_GUID_DEVINTERFACE_XUSB, idx, &did); idx++) {
        BYTE buf[1024];
        SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;
        det->cbSize = sizeof(*det);
        if (SetupDiGetDeviceInterfaceDetailW(di, &did, det, sizeof(buf), NULL, NULL)) {
            /* Select Xbox 360 pad (VID_045E&PID_028E, event7) which fake_xusb.py drives on go1 */
            if (wcsstr(det->DevicePath, L"028e") || wcsstr(det->DevicePath, L"028E")) {
                h = CreateFileW(det->DevicePath, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
                if (h != INVALID_HANDLE_VALUE) break;
            }
        }
    }
    SetupDiDestroyDeviceInfoList(di);
    return h;
}

typedef struct {
    HANDLE hx;
    HANDLE ev_start;
    void *out_buf;
    DWORD ioctl;
    BOOL ok;
    DWORD err;
} XusbWaitArgs;

static DWORD WINAPI xusb_wait_worker(void *arg)
{
    XusbWaitArgs *a = (XusbWaitArgs *)arg;
    BYTE in[4] = { 0x03, 0x01, 0x00, 0x00 };
    DWORD ret = 0;
    DWORD out_len = (a->ioctl == 0x8000E388u) ? 24u : 29u;
    SetEvent(a->ev_start);
    a->ok = DeviceIoControl(a->hx, a->ioctl, in, 4, a->out_buf, out_len, &ret, NULL);
    a->err = GetLastError();
    return 0;
}

static void test_xusb(void)
{
    const char *xdir = getenv("H16_XUSB_DIR");
    if (!xdir || !*xdir) return;

    HANDLE hx = open_first_xusb();
    CHECK(hx != INVALID_HANDLE_VALUE, "open_first_xusb failed err=%lu", (unsigned long)GetLastError());
    if (hx == INVALID_HANDLE_VALUE) return;

    /* Part A (SIB-H16W-9): SetThreadContext redirect while blocked in wait_sync */
    {
        BYTE in4[4] = { 0x03, 0x01, 0x00, 0x00 };
        BYTE out[32];
        DWORD xret = 0;
        HANDLE ev_start = CreateEventW(NULL, TRUE, FALSE, NULL);
        JitApiCall call;
        memset(&call, 0, sizeof(call));
        call.ev_start = ev_start;
        call.api_fn = (void *)(uintptr_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "DeviceIoControl");
        call.nargs = 8;
        call.a[0] = (uintptr_t)hx;
        call.a[1] = 0x8000E388u /* WAIT_SYSTEM_EVENT */;
        call.a[2] = (uintptr_t)in4;
        call.a[3] = 4;
        call.a[4] = (uintptr_t)out;
        call.a[5] = 24;
        call.a[6] = (uintptr_t)&xret;
        call.a[7] = 0;
        HANDLE th = start_jit_api_worker(&call);
        CHECK(th != NULL, "CreateThread xusb redirect worker failed");
        if (th) {
            if (redirect_blocked_thread(th, ev_start, &call, 0x00u)) {
                CancelIoEx(hx, NULL);
                finish_redirected_thread(th, "xusb");
            } else {
                CancelIoEx(hx, NULL);
                WaitForSingleObject(th, 2000);
            }
            CloseHandle(th);
        }
        CloseHandle(ev_start);
    }

    /* Part B (H16D-6): write-protect guest out while blocked in wait_sync(WAIT_FOR_INPUT) */
    {
        /* Prime h->have_last with GET_STATE so WAIT_FOR_INPUT blocks waiting for go1 */
        BYTE in3[3] = { 0x03, 0x01, 0x00 };
        BYTE st[32];
        DWORD ret = 0;
        CHECK(DeviceIoControl(hx, 0x8000E00Cu /* GET_STATE */, in3, 3, st, 29, &ret, NULL) && ret == 29,
              "xusb GET_STATE failed err=%lu", (unsigned long)GetLastError());

        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc xusb out page failed");
        if (page) {
            HANDLE ev_start = CreateEventW(NULL, TRUE, FALSE, NULL);
            XusbWaitArgs args = { hx, ev_start, page, 0x8000E3ACu /* WAIT_FOR_INPUT */, TRUE, 0 };
            HANDLE th = CreateThread(NULL, 0, xusb_wait_worker, &args, 0, NULL);
            CHECK(th != NULL, "CreateThread xusb H16D-6 worker failed");
            if (th) {
                WaitForSingleObject(ev_start, 3000);
                Sleep(50);
                DWORD oldp = 0;
                CHECK(VirtualProtect(page, 4096, PAGE_READONLY, &oldp),
                      "VirtualProtect PAGE_READONLY failed err=%lu", (unsigned long)GetLastError());
                /* Tell fake_xusb.py to emit button A input (go1) */
                char go1[512];
                snprintf(go1, sizeof(go1), "Z:%s/go1", xdir);
                HANDLE hf = CreateFileA(go1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                CHECK(hf != INVALID_HANDLE_VALUE, "create %s failed err=%lu", go1, (unsigned long)GetLastError());
                if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

                DWORD wr = WaitForSingleObject(th, 3000);
                CHECK(wr == WAIT_OBJECT_0, "xusb H16D-6 worker timed out");
                CHECK(!args.ok && args.err == ERROR_NOACCESS,
                      "H16D-6 expected FALSE/ERROR_NOACCESS(998), got ok=%d err=%lu",
                      (int)args.ok, (unsigned long)args.err);
                CloseHandle(th);
            }
            CloseHandle(ev_start);
            VirtualFree(page, 0, MEM_RELEASE);
        }
    }

    CloseHandle(hx);
}

/* ------------------------------------------------------------------
 * 5. H16J-3: src/kernel32_p3_ext.cpp tx_copy_file_unix < 4 KiB frame
 * ------------------------------------------------------------------ */
typedef struct {
    WCHAR path[MAX_PATH];
    int ok;
    DWORD err;
} TxfStackArgs;

static void __attribute__((noinline)) call_txf_near_guard(TxfStackArgs *a, HANDLE tx, size_t pad_bytes)
{
    volatile BYTE *pad = (volatile BYTE *)__builtin_alloca(pad_bytes);
    for (size_t i = 0; i < pad_bytes; i += 2048) pad[i] = 1;
    if (pad_bytes) pad[pad_bytes - 1] = 1;

    HANDLE hf = CreateFileTransactedW(a->path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL, tx, NULL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        a->err = GetLastError();
        return;
    }
    const char msg[] = "txf_updated";
    DWORD wr = 0;
    BOOL w = WriteFile(hf, msg, sizeof(msg) - 1, &wr, NULL);
    CloseHandle(hf);
    BOOL c = w && CommitTransaction(tx);
    if (!c) a->err = GetLastError();
    a->ok = c ? 1 : 0;
}

static DWORD WINAPI txf_stack_worker(void *arg)
{
    TxfStackArgs *a = (TxfStackArgs *)arg;
    HANDLE tx = CreateTransaction(NULL, NULL, 0, 0, 0, 0, NULL);
    if (tx == INVALID_HANDLE_VALUE) { a->err = GetLastError(); return 0; }

    /* Place SP within ~1.5 KiB above the stack PAGE_GUARD (after setting exactly 1 PAGE_GUARD page)
     * so an unprobed 16 KiB frame (tx_copy_file_unix) skips past the 4 KiB guard page into MEM_RESERVE! */
    volatile BYTE marker = 0;
    uintptr_t sp = (uintptr_t)&marker;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    size_t pad = 64;
    if (VirtualQuery((void *)sp, &mbi, sizeof(mbi))) {
        uintptr_t base = (uintptr_t)mbi.BaseAddress;
        MEMORY_BASIC_INFORMATION below;
        memset(&below, 0, sizeof(below));
        while (base > 4096 && VirtualQuery((void *)(base - 4096), &below, sizeof(below)) &&
               below.State == MEM_COMMIT && !(below.Protect & PAGE_GUARD)) {
            if ((uintptr_t)below.BaseAddress >= base) break;
            base = (uintptr_t)below.BaseAddress;
        }
        if (base > 4096 && VirtualQuery((void *)(base - 4096), &below, sizeof(below)) &&
            (below.Protect & PAGE_GUARD)) {
            uintptr_t room = sp - base;
            pad = (room > 2048) ? (size_t)(room - 2048) : 64;
        }
    }
    call_txf_near_guard(a, tx, pad);
    CloseHandle(tx);
    return 0;
}

static void test_txf_stack_frame(void)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(path, MAX_PATH, L"%sh16_txf_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "seed txf file failed err=%lu", (unsigned long)GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    WriteFile(hf, "seed_data", 9, &wr, NULL);
    CloseHandle(hf);

    TxfStackArgs args;
    memset(&args, 0, sizeof(args));
    wcscpy(args.path, path);
    HANDLE th = CreateThread(NULL, 0, txf_stack_worker, &args, 0, NULL);
    CHECK(th != NULL, "CreateThread txf_stack_worker failed");
    if (th) {
        DWORD w = WaitForSingleObject(th, 5000);
        CHECK(w == WAIT_OBJECT_0 && args.ok == 1,
              "H16J-3 tx_copy_file_unix near guard page failed w=%lu ok=%d err=%lu",
              (unsigned long)w, args.ok, (unsigned long)args.err);
        CloseHandle(th);
    }
    DeleteFileW(path);
}

/* ------------------------------------------------------------------
 * 6. H16S-SA-TOCTOU: ktm, file, registry, shobj, debugapi
 * ------------------------------------------------------------------ */
typedef struct {
    volatile LONG stop;
    volatile BYTE *sd_rev;
    volatile BOOL *sa_inh;
} SaFlipArgs;

static DWORD WINAPI sa_flip_worker(void *arg)
{
    SaFlipArgs *a = (SaFlipArgs *)arg;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        *a->sd_rev = 99;
        *a->sd_rev = 1;
    }
    return 0;
}

static int sd_has_empty_dacl(const void *sd_buf)
{
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = NULL;
    if (!GetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)sd_buf, &present, &dacl, &defaulted))
        return 0;
    return present && dacl != NULL && dacl->AceCount == 0;
}

static int handle_got_nobody_dacl(HANDLE h)
{
    BYTE buf[512];
    DWORD need = 0;
    if (!GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)buf, sizeof(buf), &need))
        return 0;
    return sd_has_empty_dacl(buf);
}

static int key_got_nobody_dacl(HKEY hk)
{
    BYTE buf[512];
    DWORD sz = sizeof(buf);
    if (RegGetKeySecurity(hk, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)buf, &sz) != ERROR_SUCCESS)
        return 0;
    return sd_has_empty_dacl(buf);
}

typedef struct {
    USHORT Length, MaximumLength;
    PWSTR Buffer;
} T_UNICODE_STRING;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    T_UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} T_OBJECT_ATTRIBUTES;

typedef LONG (WINAPI *PFN_NtCreateDebugObject)(HANDLE *, ACCESS_MASK, T_OBJECT_ATTRIBUTES *, ULONG);
typedef HANDLE (WINAPI *PFN_OpenFileById)(HANDLE, const FILE_ID_DESCRIPTOR *, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD);

static void test_sa_toctou(void)
{
    /* Build a valid self-relative SD with a 1-ACE Everyone GENERIC_ALL DACL */
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid),
          "AllocateAndInitializeSid failed");
    if (!world_sid) return;

    BYTE acl_buf[128];
    PACL acl = (PACL)acl_buf;
    CHECK(InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION), "InitializeAcl failed");
    CHECK(AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, world_sid), "AddAccessAllowedAce failed");

    SECURITY_DESCRIPTOR abs_sd;
    CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION), "InitSD failed");
    CHECK(SetSecurityDescriptorDacl(&abs_sd, TRUE, acl, FALSE), "SetSDDacl failed");

    BYTE sr_sd[256];
    DWORD sr_len = sizeof(sr_sd);
    CHECK(MakeSelfRelativeSD(&abs_sd, (PSECURITY_DESCRIPTOR)sr_sd, &sr_len), "MakeSelfRelativeSD failed");
    FreeSid(world_sid);

    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sr_sd;
    sa.bInheritHandle = TRUE;

    SaFlipArgs fl = { 0, &sr_sd[0], &sa.bInheritHandle };
    HANDLE fth = CreateThread(NULL, 0, sa_flip_worker, &fl, 0, NULL);
    CHECK(fth != NULL, "CreateThread sa_flip_worker failed");

    const int ITERS = 3000;
    const int MAX_OK = 400;

    /* 6a. KTM CreateTransaction (SIB-H16SA-10) */
    int ktm_bad = 0, ktm_ok = 0;
    for (int i = 0; i < ITERS && ktm_ok < MAX_OK && !ktm_bad; i++) {
        HANDLE h = CreateTransaction(&sa, NULL, 0, 0, 0, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            ktm_ok++;
            if (handle_got_nobody_dacl(h)) ktm_bad++;
            CloseHandle(h);
        }
    }
    CHECK(ktm_bad == 0, "SIB-H16SA-10 CreateTransaction SA TOCTOU produced empty nobody-DACL (%d/%d)", ktm_bad, ktm_ok);

    /* 6b. CreateFileW (SIB-H16SA-8) */
    WCHAR tmp_dir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    int file_bad = 0, file_ok = 0;
    for (int i = 0; i < ITERS && file_ok < MAX_OK && !file_bad; i++) {
        swprintf(fpath, MAX_PATH, L"%sh16_sa_%lu_%d.tmp", tmp_dir, (unsigned long)GetCurrentProcessId(), i);
        HANDLE h = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            file_ok++;
            if (handle_got_nobody_dacl(h)) file_bad++;
            CloseHandle(h);
        }
    }
    CHECK(file_bad == 0, "SIB-H16SA-8 CreateFileW SA TOCTOU produced empty nobody-DACL (%d/%d)", file_bad, file_ok);

    /* 6c. RegCreateKeyExW (SIB-H16SA-15) */
    int reg_bad = 0, reg_ok = 0;
    WCHAR kname[128];
    for (int i = 0; i < ITERS && reg_ok < MAX_OK && !reg_bad; i++) {
        swprintf(kname, 128, L"Software\\TitaniaTestH16SA_%lu_%d", (unsigned long)GetCurrentProcessId(), i);
        HKEY hk = NULL;
        DWORD disp = 0;
        LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, kname, 0, NULL, REG_OPTION_VOLATILE,
                                  KEY_ALL_ACCESS, &sa, &hk, &disp);
        if (rc == ERROR_SUCCESS && hk) {
            reg_ok++;
            if (key_got_nobody_dacl(hk)) reg_bad++;
            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, kname);
        }
    }
    CHECK(reg_bad == 0, "SIB-H16SA-15 RegCreateKeyExW SA TOCTOU produced empty nobody-DACL (%d/%d)", reg_bad, reg_ok);

    /* 6d. CreatePrivateNamespaceW (SIB-H16SA-17) */
    int pns_bad = 0, pns_ok = 0;
    SID_IDENTIFIER_AUTHORITY wa2 = SECURITY_WORLD_SID_AUTHORITY;
    PSID wsid2 = NULL;
    if (AllocateAndInitializeSid(&wa2, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &wsid2)) {
        for (int i = 0; i < ITERS && pns_ok < MAX_OK && !pns_bad; i++) {
            WCHAR bname[96], aname[96];
            swprintf(bname, 96, L"H16PnsBd_%lu_%d", (unsigned long)GetCurrentProcessId(), i);
            swprintf(aname, 96, L"H16PnsAl_%lu_%d", (unsigned long)GetCurrentProcessId(), i);
            HANDLE bd = CreateBoundaryDescriptorW(bname, 0);
            if (!bd) break;
            if (AddSIDToBoundaryDescriptor(&bd, wsid2)) {
                HANDLE ns = CreatePrivateNamespaceW(&sa, bd, aname);
                if (ns) {
                    pns_ok++;
                    if (handle_got_nobody_dacl(ns)) pns_bad++;
                    ClosePrivateNamespace(ns, PRIVATE_NAMESPACE_FLAG_DESTROY);
                }
            }
            DeleteBoundaryDescriptor(bd);
        }
        FreeSid(wsid2);
    }
    CHECK(pns_bad == 0, "SIB-H16SA-17 CreatePrivateNamespaceW SA TOCTOU produced empty nobody-DACL (%d/%d)", pns_bad, pns_ok);

    /* 6e. NtCreateDebugObject (SIB-H16SA-5) */
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    PFN_NtCreateDebugObject pNtCreateDebugObject =
        (PFN_NtCreateDebugObject)(uintptr_t)GetProcAddress(ntdll, "NtCreateDebugObject");
    int dbg_bad = 0, dbg_ok = 0;
    if (pNtCreateDebugObject) {
        T_OBJECT_ATTRIBUTES oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        oa.SecurityDescriptor = sr_sd;
        for (int i = 0; i < ITERS && dbg_ok < MAX_OK && !dbg_bad; i++) {
            HANDLE hd = NULL;
            LONG st = pNtCreateDebugObject(&hd, 0x001F000Fu /* DEBUG_ALL_ACCESS */, &oa, 0);
            if (st == 0 && hd) {
                dbg_ok++;
                if (handle_got_nobody_dacl(hd)) dbg_bad++;
                CloseHandle(hd);
            }
        }
    }
    CHECK(dbg_bad == 0, "SIB-H16SA-5 NtCreateDebugObject SA TOCTOU produced empty nobody-DACL (%d/%d)", dbg_bad, dbg_ok);

    InterlockedExchange(&fl.stop, 1);
    if (fth) { WaitForSingleObject(fth, 3000); CloseHandle(fth); }
    sr_sd[0] = 1;

    /* Functional check: KTM TM/RM/Enlistment + OpenFileById with valid SA */
    {
        HANDLE htm = CreateTransactionManager(&sa, NULL, TRANSACTION_MANAGER_VOLATILE, 0);
        CHECK(htm != INVALID_HANDLE_VALUE, "CreateTransactionManager valid SA failed err=%lu", (unsigned long)GetLastError());
        if (htm != INVALID_HANDLE_VALUE) {
            CHECK(!handle_got_nobody_dacl(htm), "CreateTransactionManager got empty DACL");
            GUID rmid = { 0x11223344u, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
            HANDLE hrm = CreateResourceManager(&sa, &rmid, RESOURCE_MANAGER_VOLATILE, htm, L"rm");
            CHECK(hrm != INVALID_HANDLE_VALUE, "CreateResourceManager valid SA failed err=%lu", (unsigned long)GetLastError());
            if (hrm != INVALID_HANDLE_VALUE) {
                CHECK(!handle_got_nobody_dacl(hrm), "CreateResourceManager got empty DACL");
                HANDLE htx = CreateTransaction(&sa, NULL, 0, 0, 0, 0, NULL);
                if (htx != INVALID_HANDLE_VALUE) {
                    HANDLE henl = CreateEnlistment(&sa, hrm, htx, TRANSACTION_NOTIFY_COMMIT, 0, NULL);
                    CHECK(henl != INVALID_HANDLE_VALUE, "CreateEnlistment valid SA failed err=%lu", (unsigned long)GetLastError());
                    if (henl != INVALID_HANDLE_VALUE) {
                        CHECK(!handle_got_nobody_dacl(henl), "CreateEnlistment got empty DACL");
                        CloseHandle(henl);
                    }
                    CloseHandle(htx);
                }
                CloseHandle(hrm);
            }
            CloseHandle(htm);
        }
    }
    {
        swprintf(fpath, MAX_PATH, L"%sh16_ofbi_%lu.tmp", tmp_dir, (unsigned long)GetCurrentProcessId());
        HANDLE h1 = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h1 != INVALID_HANDLE_VALUE) {
            BY_HANDLE_FILE_INFORMATION fi;
            if (GetFileInformationByHandle(h1, &fi)) {
                PFN_OpenFileById pOpenFileById =
                    (PFN_OpenFileById)(uintptr_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "OpenFileById");
                if (pOpenFileById) {
                    FILE_ID_DESCRIPTOR fid;
                    memset(&fid, 0, sizeof(fid));
                    fid.dwSize = sizeof(fid);
                    fid.Type = FileIdType;
                    fid.FileId.LowPart = fi.nFileIndexLow;
                    fid.FileId.HighPart = fi.nFileIndexHigh;
                    sa.bInheritHandle = TRUE;
                    HANDLE h2 = pOpenFileById(h1, &fid, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, &sa, 0);
                    CHECK(h2 != INVALID_HANDLE_VALUE, "OpenFileById with SA failed err=%lu", (unsigned long)GetLastError());
                    if (h2 != INVALID_HANDLE_VALUE) {
                        DWORD flg = 0;
                        CHECK(GetHandleInformation(h2, &flg) && (flg & HANDLE_FLAG_INHERIT),
                              "OpenFileById did not preserve bInheritHandle (flg=%#lx)", (unsigned long)flg);
                        CloseHandle(h2);
                    }
                }
            }
            CloseHandle(h1);
            DeleteFileW(fpath);
        }
    }
}

/* ------------------------------------------------------------------
 * 7. SIB-H16F-3: src/dsound_capture.cpp WAVEDEVICEMAPPING_A/W non-LAA i386
 * ------------------------------------------------------------------ */
static const GUID T_CLSID_DirectSoundPrivate = {
    0x11ab3ec0u, 0x25ecu, 0x11d1u, { 0xa4, 0xd8, 0x00, 0xc0, 0x4f, 0xc2, 0x8a, 0xca }
};
static const GUID T_IID_IKsPropertySet = {
    0x31efac30u, 0x515cu, 0x11d0u, { 0xa9, 0xaa, 0x00, 0xaa, 0x00, 0x61, 0xbe, 0x93 }
};
static const GUID T_DSPROPSETID_DirectSoundDevice = {
    0x84624f82u, 0x25ecu, 0x11d1u, { 0xa4, 0xd8, 0x00, 0xc0, 0x4f, 0xc2, 0x8a, 0xca }
};

typedef struct T_IKsPropertySet T_IKsPropertySet;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IKsPropertySet *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IKsPropertySet *);
    ULONG   (WINAPI *Release)(T_IKsPropertySet *);
    HRESULT (WINAPI *Get)(T_IKsPropertySet *, REFGUID, ULONG, void *, ULONG, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Set)(T_IKsPropertySet *, REFGUID, ULONG, void *, ULONG, void *, ULONG);
    HRESULT (WINAPI *QuerySupport)(T_IKsPropertySet *, REFGUID, ULONG, ULONG *);
} T_IKsPropertySetVtbl;
struct T_IKsPropertySet { const T_IKsPropertySetVtbl *lpVtbl; };

typedef struct {
    DWORD Type;
    DWORD DataFlow;
    GUID DeviceId;
    LPSTR Description;
    LPSTR Module;
    LPSTR Interface;
    ULONG WaveDeviceId;
} T_DSDESC_A;

typedef struct {
    DWORD Type;
    DWORD DataFlow;
    GUID DeviceId;
    LPWSTR Description;
    LPWSTR Module;
    LPWSTR Interface;
    ULONG WaveDeviceId;
} T_DSDESC_W;

typedef struct {
    LPSTR DeviceName;
    DWORD DataFlow;
    GUID DeviceId;
} T_DSWAVEMAP_A;

typedef struct {
    LPWSTR DeviceName;
    DWORD DataFlow;
    GUID DeviceId;
} T_DSWAVEMAP_W;

typedef HRESULT (WINAPI *PFN_DllGetClassObject)(REFCLSID, REFIID, void **);

static void test_dsound_wavemap(void)
{
    HMODULE mod = LoadLibraryA("dsound.dll");
    CHECK(mod != NULL, "LoadLibraryA(dsound.dll) failed err=%lu", (unsigned long)GetLastError());
    if (!mod) return;
    PFN_DllGetClassObject pGCO = (PFN_DllGetClassObject)(uintptr_t)GetProcAddress(mod, "DllGetClassObject");
    CHECK(pGCO != NULL, "GetProcAddress(DllGetClassObject) failed");
    if (!pGCO) { FreeLibrary(mod); return; }

    IClassFactory *cf = NULL;
    HRESULT hr = pGCO(&T_CLSID_DirectSoundPrivate, &IID_IClassFactory, (void **)&cf);
    CHECK(SUCCEEDED(hr) && cf != NULL, "DllGetClassObject(DirectSoundPrivate) hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !cf) { FreeLibrary(mod); return; }

    T_IKsPropertySet *ps = NULL;
    hr = IClassFactory_CreateInstance(cf, NULL, &T_IID_IKsPropertySet, (void **)&ps);
    IClassFactory_Release(cf);
    CHECK(SUCCEEDED(hr) && ps != NULL, "CreateInstance(IKsPropertySet) hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !ps) { FreeLibrary(mod); return; }

    /* DESCRIPTION_A -> WAVEDEVICEMAPPING_A using PrivateProps' own host-heap Description pointer */
    T_DSDESC_A da;
    memset(&da, 0, sizeof(da));
    ULONG ret = 0;
    hr = ps->lpVtbl->Get(ps, &T_DSPROPSETID_DirectSoundDevice, 5 /* DESCRIPTION_A */, NULL, 0, &da, sizeof(da), &ret);
    CHECK(hr == S_OK && da.Description != NULL, "DESCRIPTION_A hr=%#lx desc=%p", (unsigned long)hr, (void *)da.Description);
    if (hr == S_OK && da.Description) {
        T_DSWAVEMAP_A ma;
        memset(&ma, 0, sizeof(ma));
        ma.DeviceName = da.Description;
        ma.DataFlow = da.DataFlow;
        hr = ps->lpVtbl->Get(ps, &T_DSPROPSETID_DirectSoundDevice, 1 /* WAVEDEVICEMAPPING_A */, NULL, 0, &ma, sizeof(ma), &ret);
        CHECK(hr == S_OK && IsEqualGUID(&ma.DeviceId, &da.DeviceId),
              "SIB-H16F-3 WAVEDEVICEMAPPING_A(da.Description=%p) hr=%#lx", (void *)da.Description, (unsigned long)hr);
    }

    /* DESCRIPTION_W -> WAVEDEVICEMAPPING_W using PrivateProps' own host-heap Description pointer */
    T_DSDESC_W dw;
    memset(&dw, 0, sizeof(dw));
    hr = ps->lpVtbl->Get(ps, &T_DSPROPSETID_DirectSoundDevice, 6 /* DESCRIPTION_W */, NULL, 0, &dw, sizeof(dw), &ret);
    CHECK(hr == S_OK && dw.Description != NULL, "DESCRIPTION_W hr=%#lx desc=%p", (unsigned long)hr, (void *)dw.Description);
    if (hr == S_OK && dw.Description) {
        T_DSWAVEMAP_W mw;
        memset(&mw, 0, sizeof(mw));
        mw.DeviceName = dw.Description;
        mw.DataFlow = dw.DataFlow;
        hr = ps->lpVtbl->Get(ps, &T_DSPROPSETID_DirectSoundDevice, 4 /* WAVEDEVICEMAPPING_W */, NULL, 0, &mw, sizeof(mw), &ret);
        CHECK(hr == S_OK && IsEqualGUID(&mw.DeviceId, &dw.DeviceId),
              "SIB-H16F-3 WAVEDEVICEMAPPING_W(dw.Description=%p) hr=%#lx", (void *)dw.Description, (unsigned long)hr);
    }

    ps->lpVtbl->Release(ps);
    FreeLibrary(mod);
}

int main(int argc, char **argv)
{
    const char *only = (argc > 1) ? argv[1] : NULL;
    g_redir_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_redir_done = CreateEventW(NULL, TRUE, FALSE, NULL);

    if (!only || strcmp(only, "http") == 0)     test_httpapi_waiter();
    if (!only || strcmp(only, "console") == 0)  test_console_waiter();
    if (!only || strcmp(only, "mailslot") == 0) test_mailslot_waiter();
    if (!only || strcmp(only, "xusb") == 0)     test_xusb();
    if (!only || strcmp(only, "txf") == 0)      test_txf_stack_frame();
    if (!only || strcmp(only, "sa") == 0)       test_sa_toctou();
    if (!only || strcmp(only, "dsound") == 0)   test_dsound_wavemap();

    CloseHandle(g_redir_entered);
    CloseHandle(g_redir_done);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H16_SIB_CORE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16_SIB_CORE_1440 OK\n");
    return 0;
}
