/*
 * Run 15 real-game fixes (Topic 507):
 *   A (x64): 32-bit compatibility mode (CS=0x23, Heaven's Gate) exception dispatch & iretq restore
 *            - Fault in CS=0x23 enters 64-bit VEH with ctx->SegCs == 0x23; VEH recovers to 64-bit (SegCs=0x33)
 *            - Fault in CS=0x23 enters 64-bit VEH with ctx->SegCs == 0x23; VEH advances Rip keeping SegCs=0x23,
 *              iretq resumes in CS=0x23, runs 32-bit code, and far-jumps back to 64-bit mode cleanly.
 *   B (x64 & i386): Cross-process xembed click-through for WS_DISABLED & WS_EX_TRANSPARENT
 *            - Embedded child created with WS_DISABLED | WS_EX_LAYERED | WS_EX_TRANSPARENT does not steal clicks
 *            - Dynamic EnableWindow / SetWindowLongW(GWL_EXSTYLE) toggles click-through cleanly.
 *   C (x64 & i386): Custom-chrome WM_NCCALCSIZE (wParam=TRUE) + Wayland SSD/CSD sync
 *            - SetWindowPos sends WM_NCCALCSIZE(TRUE, NCCALCSIZE_PARAMS*) with valid lppos to toplevels
 *            - Unmodified rgrc[0] gives full GetClientRect (not clamped by default frame_insets) and CSD (!decorated)
 *            - Standard WS_CAPTION toplevel keeps SSD (decorated) and standard insets; toggling back restores SSD.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static void pump_for(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    do {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        Sleep(5);
    } while ((int)(end - GetTickCount()) > 0);
}

static int wait_event_pumping(HANDLE ev, DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        if (WaitForSingleObject(ev, 0) == WAIT_OBJECT_0) return 1;
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        if ((int)(end - GetTickCount()) <= 0) return 0;
        Sleep(5);
    }
}

/* ================================================================== Part A: Heaven's Gate (CS=0x23) SEH */
#ifdef _WIN64
static volatile int g_a_mode;
static volatile WORD g_a_seen_cs;
static volatile WORD g_a_veh_cs;
static volatile DWORD g_a_seen_code;
static volatile DWORD64 g_a_seen_rip;
static volatile DWORD64 g_a_recover_rip;
static volatile DWORD64 g_a_recover_rsp;
static volatile DWORD64 g_a2_fault_rip;
static volatile DWORD64 g_a2_next_rip;

static WORD current_cs(void)
{
    WORD cs = 0;
    __asm__ volatile("mov %%cs, %0" : "=r"(cs));
    return cs;
}

static LONG CALLBACK compat_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_a_mode) return EXCEPTION_CONTINUE_SEARCH;
    g_a_veh_cs = current_cs();
    g_a_seen_cs = ep->ContextRecord->SegCs;
    g_a_seen_code = ep->ExceptionRecord->ExceptionCode;
    g_a_seen_rip = ep->ContextRecord->Rip;
    if (g_a_mode == 1) {
        ep->ContextRecord->SegCs = 0x33;
        ep->ContextRecord->Rip = g_a_recover_rip;
        ep->ContextRecord->Rsp = g_a_recover_rsp;
        ep->ContextRecord->Rax = 0x11223344ULL;
        g_a_mode = 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (g_a_mode == 2 && ep->ContextRecord->Rip == g_a2_fault_rip) {
        /* Keep SegCs == 0x23 and advance Rip to the next 32-bit compat instruction */
        ep->ContextRecord->Rip = g_a2_next_rip;
        g_a_mode = 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static __attribute__((noinline)) uint64_t run_compat_a1(uint32_t stub32, uint32_t stack32)
{
    uint64_t res = 0;
    __asm__ volatile(
        "pushq %%rbx\n\t"
        "pushq %%rbp\n\t"
        "pushq %%rdi\n\t"
        "pushq %%rsi\n\t"
        "pushq %%r12\n\t"
        "pushq %%r13\n\t"
        "pushq %%r14\n\t"
        "pushq %%r15\n\t"
        "leaq 1f(%%rip), %%rax\n\t"
        "movq %%rax, %[rec_rip]\n\t"
        "movq %%rsp, %[rec_rsp]\n\t"
        "movl %[st32], %%esp\n\t"
        "pushq $0x23\n\t"
        "movl %[fn32], %%eax\n\t"
        "pushq %%rax\n\t"
        "lretq\n\t"
        "1:\n\t"
        "popq %%r15\n\t"
        "popq %%r14\n\t"
        "popq %%r13\n\t"
        "popq %%r12\n\t"
        "popq %%rsi\n\t"
        "popq %%rdi\n\t"
        "popq %%rbp\n\t"
        "popq %%rbx\n\t"
        : "=&a"(res), [rec_rip] "=m"(g_a_recover_rip), [rec_rsp] "=m"(g_a_recover_rsp)
        : [fn32] "c"(stub32), [st32] "d"(stack32)
        : "r8", "r9", "r10", "r11", "memory", "cc"
    );
    return res;
}

static __attribute__((noinline)) uint64_t run_compat_a2(uint32_t stub32, uint32_t stack32, uint32_t *cs_out)
{
    uint64_t res_eax = 0, res_edx = 0;
    __asm__ volatile(
        "pushq %%rbx\n\t"
        "pushq %%rbp\n\t"
        "pushq %%rdi\n\t"
        "pushq %%rsi\n\t"
        "pushq %%r12\n\t"
        "pushq %%r13\n\t"
        "pushq %%r14\n\t"
        "pushq %%r15\n\t"
        "movq %%rsp, %%r8\n\t"
        "leaq 1f(%%rip), %%r9\n\t"
        "movl %[st32], %%esp\n\t"
        "pushq $0x23\n\t"
        "movl %[fn32], %%eax\n\t"
        "pushq %%rax\n\t"
        "lretq\n\t"
        "1:\n\t"
        "popq %%r15\n\t"
        "popq %%r14\n\t"
        "popq %%r13\n\t"
        "popq %%r12\n\t"
        "popq %%rsi\n\t"
        "popq %%rdi\n\t"
        "popq %%rbp\n\t"
        "popq %%rbx\n\t"
        : "=&a"(res_eax), "=&d"(res_edx)
        : [fn32] "c"(stub32), [st32] "r"(stack32)
        : "r8", "r9", "r10", "r11", "memory", "cc"
    );
    *cs_out = (uint32_t)res_edx;
    return res_eax;
}

static void test_part_a_heavens_gate(void)
{
    static const uintptr_t hints[] = { 0x20000000, 0x30000000, 0x40000000, 0x50000000, 0x10000000, 0x60000000, 0x70000000 };
    uint8_t *base = NULL;
    for (size_t i = 0; i < sizeof hints / sizeof hints[0]; i++) {
        uint8_t *p = (uint8_t *)VirtualAlloc((void *)hints[i], 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        if (p && (uintptr_t)p < 0x100000000ULL) { base = p; break; }
        if (p) VirtualFree(p, 0, MEM_RELEASE);
    }
    CHECK(base != NULL);
    if (!base) return;

    uint32_t stack32 = (uint32_t)((uintptr_t)base + 0xF000);
    PVOID vh = AddVectoredExceptionHandler(1, compat_veh);
    CHECK(vh != NULL);

    /* (a) CS=0x23 calls pc=0 (exact AION 2 bb64.dll pattern): xor eax,eax; call eax */
    uint8_t *stub1 = base + 0x000;
    stub1[0] = 0x31; stub1[1] = 0xC0;   /* xor eax, eax */
    stub1[2] = 0xFF; stub1[3] = 0xD0;   /* call eax -> PF_INSTR at pc=0 in CS=0x23 */

    g_a_seen_cs = 0; g_a_veh_cs = 0; g_a_seen_code = 0; g_a_seen_rip = 0xdead;
    g_a_mode = 1;
    uint64_t r1 = run_compat_a1((uint32_t)(uintptr_t)stub1, stack32);
    CHECK(r1 == 0x11223344ULL);
    CHECK(g_a_seen_cs == 0x23);
    CHECK(g_a_veh_cs == 0x33);
    CHECK(g_a_seen_code == STATUS_ACCESS_VIOLATION);
    CHECK(g_a_seen_rip == 0);
    CHECK(current_cs() == 0x33);

    /* (b) CS=0x23 faults on mov eax, [eax]; VEH advances Rip keeping SegCs=0x23 -> iretq resumes in CS=0x23,
     *     executes 32-bit code, records CS in edx, and far-jumps to 64-bit trampoline back to C! */
    uint8_t *stub2 = base + 0x100;
    uint8_t *tramp64 = base + 0x200;
    /* 64-bit trampoline (CS=0x33): mov rsp, r8; jmp r9 */
    tramp64[0] = 0x4C; tramp64[1] = 0x89; tramp64[2] = 0xC4;   /* mov rsp, r8 */
    tramp64[3] = 0x41; tramp64[4] = 0xFF; tramp64[5] = 0xE1;   /* jmp r9 */

    uint32_t t64 = (uint32_t)(uintptr_t)tramp64;
    int k = 0;
    stub2[k++] = 0x31; stub2[k++] = 0xC0;                         /* +0: xor eax, eax */
    g_a2_fault_rip = (DWORD64)(uintptr_t)(stub2 + k);
    stub2[k++] = 0x8B; stub2[k++] = 0x00;                         /* +2: mov eax, [eax] (faults!) */
    g_a2_next_rip = (DWORD64)(uintptr_t)(stub2 + k);
    stub2[k++] = 0xB8; stub2[k++] = 0x78; stub2[k++] = 0x56; stub2[k++] = 0x34; stub2[k++] = 0x12; /* mov eax, 0x12345678 */
    stub2[k++] = 0x83; stub2[k++] = 0xC0; stub2[k++] = 0x01;      /* add eax, 1 -> 0x12345679 */
    stub2[k++] = 0x31; stub2[k++] = 0xD2;                         /* xor edx, edx */
    stub2[k++] = 0x8C; stub2[k++] = 0xCA;                         /* mov dx, cs (must be 0x23!) */
    stub2[k++] = 0xEA;                                            /* ljmp 0x0033:tramp64 */
    memcpy(stub2 + k, &t64, 4); k += 4;
    stub2[k++] = 0x33; stub2[k++] = 0x00;

    g_a_seen_cs = 0; g_a_veh_cs = 0; g_a_seen_code = 0; g_a_seen_rip = 0;
    g_a_mode = 2;
    uint32_t resumed_cs = 0;
    uint64_t r2 = run_compat_a2((uint32_t)(uintptr_t)stub2, stack32, &resumed_cs);
    CHECK((uint32_t)r2 == 0x12345679u);
    CHECK(resumed_cs == 0x23u);
    CHECK(g_a_seen_cs == 0x23);
    CHECK(g_a_veh_cs == 0x33);
    CHECK(g_a_seen_code == STATUS_ACCESS_VIOLATION);
    CHECK(g_a_seen_rip == g_a2_fault_rip);
    CHECK(current_cs() == 0x33);

    RemoveVectoredExceptionHandler(vh);
    VirtualFree(base, 0, MEM_RELEASE);
}
#endif

/* ================================================================== Part B: xembed click-through */
typedef int64_t (WINAPI *xembed_test_t)(HWND, int, int, uint64_t *);

static volatile LONG g_under_clicks;
static volatile LONG g_kid_clicks;

static LRESULT CALLBACK under_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_LBUTTONDOWN) { InterlockedIncrement(&g_under_clicks); return 0; }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK kid_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_LBUTTONDOWN) { InterlockedIncrement(&g_kid_clicks); return 0; }
    if (m == WM_APP + 1) return g_kid_clicks;
    return DefWindowProcW(h, m, wp, lp);
}

static int run_embed_kid(HWND parent)
{
    HANDLE ev_ready = OpenEventA(EVENT_ALL_ACCESS, FALSE, "tt507-ready");
    HANDLE ev_step = OpenEventA(EVENT_ALL_ACCESS, FALSE, "tt507-step");
    if (!ev_ready || !ev_step) return 2;

    WNDCLASSW wc = { 0, kid_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"TT507EmbedKid" };
    RegisterClassW(&wc);

    /* Exact Battle.net CEF Intermediate D3D Window styles: WS_CHILD|WS_VISIBLE|WS_DISABLED +
     * WS_EX_NOREDIRECTIONBITMAP|WS_EX_LAYERED|WS_EX_TRANSPARENT|WS_EX_NOPARENTNOTIFY */
    DWORD ex0 = 0x00200000u | WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOPARENTNOTIFY;
    HWND e = CreateWindowExW(ex0, L"TT507EmbedKid", L"overlay", WS_CHILD | WS_VISIBLE | WS_DISABLED,
                             10, 10, 200, 150, parent, NULL, NULL, NULL);
    if (!e) return 3;
    if (IsWindowEnabled(e)) return 4;
    if ((GetWindowLongW(e, GWL_STYLE) & WS_DISABLED) == 0) return 5;

    /* Step 1: WS_DISABLED + WS_EX_TRANSPARENT -> click-through */
    SetEvent(ev_ready);
    if (!wait_event_pumping(ev_step, 15000)) return 6;
    ResetEvent(ev_step);

    /* Step 2: EnableWindow(TRUE), still WS_EX_LAYERED | WS_EX_TRANSPARENT -> still click-through */
    EnableWindow(e, TRUE);
    if (!IsWindowEnabled(e) || (GetWindowLongW(e, GWL_STYLE) & WS_DISABLED) != 0) return 7;
    SetEvent(ev_ready);
    if (!wait_event_pumping(ev_step, 15000)) return 8;
    ResetEvent(ev_step);

    /* Step 3: Remove WS_EX_TRANSPARENT/WS_EX_LAYERED -> now accepts clicks
     * (0 fails: it would also remove WS_EX_NOREDIRECTIONBITMAP, and takes only WS_EX_LAYERED away. Win11 26100, sweep136
     * exstyle.aware.child.visible.NRB_LAYERED_TRANSPARENT.set_0, then .NRB_TRANSPARENT.set_NRB; hidden the same) */
    SetLastError(0xdead);
    if (SetWindowLongW(e, GWL_EXSTYLE, 0) != 0 || GetLastError() != ERROR_INVALID_PARAMETER ||
        (GetWindowLongW(e, GWL_EXSTYLE) & 0x00280020) != 0x00200020) return 13;
    SetWindowLongW(e, GWL_EXSTYLE, 0x00200000);
    SetEvent(ev_ready);
    if (!wait_event_pumping(ev_step, 15000)) return 9;
    ResetEvent(ev_step);

    /* Step 4: Disable dynamically via EnableWindow(FALSE) -> click-through again */
    EnableWindow(e, FALSE);
    if (IsWindowEnabled(e) || (GetWindowLongW(e, GWL_STYLE) & WS_DISABLED) == 0) return 10;
    SetEvent(ev_ready);
    if (!wait_event_pumping(ev_step, 15000)) return 11;
    ResetEvent(ev_step);

    DestroyWindow(e);
    CloseHandle(ev_ready);
    CloseHandle(ev_step);
    return 0;
}

static void click_screen(int sx, int sy)
{
    SetCursorPos(sx, sy);
    INPUT in[2];
    memset(in, 0, sizeof in);
    in[0].type = INPUT_MOUSE; in[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN;
    in[1].type = INPUT_MOUSE; in[1].mi.dwFlags = MOUSEEVENTF_LEFTUP;
    CHECK(SendInput(2, in, sizeof in[0]) == 2);
}

static void test_part_b_xembed_clickthrough(void)
{
    xembed_test_t xt = (xembed_test_t)(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaXembedTest");
    CHECK(xt != NULL);
    if (!xt) return;

    WNDCLASSW wc = { 0, under_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"TT507Under" };
    RegisterClassW(&wc);

    HWND host = CreateWindowExW(0, L"STATIC", L"host", WS_POPUP | WS_VISIBLE, 100, 100, 320, 240, NULL, NULL, NULL, NULL);
    HWND under = CreateWindowExW(0, L"TT507Under", L"under", WS_CHILD | WS_VISIBLE, 0, 0, 320, 240, host, NULL, NULL, NULL);
    CHECK(host && under);
    pump_for(100);

    POINT o = { 0, 0 };
    ClientToScreen(host, &o);

    HANDLE ev_ready = CreateEventA(NULL, FALSE, FALSE, "tt507-ready");
    HANDLE ev_step = CreateEventA(NULL, TRUE, FALSE, "tt507-step");
    CHECK(ev_ready && ev_step);

    char cmd[1024];
    GetModuleFileNameA(NULL, cmd, MAX_PATH);
    sprintf(cmd + strlen(cmd), " embedkid %llx", (unsigned long long)(ULONG_PTR)host);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = {};
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    if (!pi.hProcess) return;

    /* Wait for step 1: embedded child created with WS_DISABLED | WS_EX_LAYERED | WS_EX_TRANSPARENT */
    CHECK(wait_event_pumping(ev_ready, 15000));
    uint64_t out[4] = { 0 };
    for (int i = 0; i < 200; i++) {
        xt(host, 50, 50, out);
        if (out[0] == 1) break;
        pump_for(10);
    }
    CHECK(out[0] == 1);
    HWND ekid = FindWindowExW(host, NULL, L"TT507EmbedKid", NULL);
    CHECK(ekid != NULL);

    /* Step 1 click: must pass through to `under` (NOT stolen by disabled+transparent overlay) */
    g_under_clicks = 0;
    click_screen(o.x + 60, o.y + 60);
    for (int i = 0; i < 100 && g_under_clicks < 1; i++) pump_for(10);
    CHECK(g_under_clicks == 1);
    CHECK(SendMessageW(ekid, WM_APP + 1, 0, 0) == 0);

    /* Step 2: enabled, still WS_EX_TRANSPARENT -> must still pass through */
    SetEvent(ev_step);
    CHECK(wait_event_pumping(ev_ready, 15000));
    pump_for(50);
    click_screen(o.x + 60, o.y + 60);
    for (int i = 0; i < 100 && g_under_clicks < 2; i++) pump_for(10);
    CHECK(g_under_clicks == 2);
    CHECK(SendMessageW(ekid, WM_APP + 1, 0, 0) == 0);

    /* Step 3: enabled + exstyle=0 -> must route click to embedded child */
    SetEvent(ev_step);
    CHECK(wait_event_pumping(ev_ready, 15000));
    for (int i = 0; i < 500 && xt(host, -6, 0, NULL) != 1; i++) pump_for(10);   /* until this process routes input to it */
    click_screen(o.x + 60, o.y + 60);
    LRESULT kc = 0;
    for (int i = 0; i < 150; i++) {
        pump_for(10);
        kc = SendMessageW(ekid, WM_APP + 1, 0, 0);
        if (kc >= 1) break;
    }
    CHECK(kc == 1);
    CHECK(g_under_clicks == 2);

    /* Step 4: disabled dynamically via EnableWindow(FALSE) -> must pass through again (no stale hover/grab) */
    SetEvent(ev_step);
    CHECK(wait_event_pumping(ev_ready, 15000));
    for (int i = 0; i < 500 && xt(host, -6, 0, NULL) != 0; i++) pump_for(10);
    click_screen(o.x + 60, o.y + 60);
    for (int i = 0; i < 100 && g_under_clicks < 3; i++) pump_for(10);
    CHECK(g_under_clicks == 3);
    CHECK(SendMessageW(ekid, WM_APP + 1, 0, 0) == 1);

    /* Finish child */
    SetEvent(ev_step);
    CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0);
    DWORD code = 99;
    GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == 0);

    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(ev_ready);
    CloseHandle(ev_step);
    DestroyWindow(host);
}

/* ================================================================== Part C: Custom-chrome WM_NCCALCSIZE */
typedef int (WINAPI *wl_frames_t)(HWND, int, int, DWORD *, RECT *, int);

static int g_cc_active;
static int g_cc_seen_false;
static int g_cc_seen_true;
static int g_cc_lppos_valid;
static int g_cc_last_cx, g_cc_last_cy;

static LRESULT CALLBACK custom_chrome_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCCALCSIZE) {
        if (wp) {
            NCCALCSIZE_PARAMS *ncp = (NCCALCSIZE_PARAMS *)lp;
            g_cc_seen_true++;
            if (ncp && ncp->lppos) {
                g_cc_lppos_valid++;
                g_cc_last_cx = ncp->lppos->cx;
                g_cc_last_cy = ncp->lppos->cy;
            }
            if (g_cc_active) return 0;   /* Qt5/Chromium/Electron: leave rgrc[0] unmodified -> full client area */
        } else {
            g_cc_seen_false++;
        }
    }
    if (m == WM_NCHITTEST && g_cc_active) {
        RECT wr;
        GetWindowRect(h, &wr);
        int x = (short)LOWORD(lp) - wr.left;
        int y = (short)HIWORD(lp) - wr.top;
        if (y >= 0 && y < 24 && x >= 0 && x < (wr.right - wr.left) - 72) return HTCAPTION;
        return HTCLIENT;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK empty_early_nccalc_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCCALCSIZE && lp) {
        RECT *r = (RECT *)lp;
        if (IsRectEmpty(r)) return 0;   /* common Win32 guard: return early on empty 0x0 rect */
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_part_c_custom_chrome(void)
{
    wl_frames_t wlframes = (wl_frames_t)(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestFrames");
    CHECK(wlframes != NULL);
    if (!wlframes) return;

    WNDCLASSW wc = { 0, custom_chrome_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"TT507Chrome" };
    RegisterClassW(&wc);

    /* Standard WS_CAPTION window (uses DefWindowProcW): keeps SSD (decorated == 1) and standard insets */
    DWORD bnet_style = WS_POPUP | WS_CLIPSIBLINGS | WS_CLIPCHILDREN | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    HWND std_win = CreateWindowExW(0, L"STATIC", L"standard", bnet_style | WS_VISIBLE,
                                   50, 50, 400, 300, NULL, NULL, NULL, NULL);
    CHECK(std_win != NULL);
    RECT cr = {};
    CHECK(GetClientRect(std_win, &cr));
    CHECK(cr.right == 400 - 6 && cr.bottom == 300 - 29);
    CHECK(wlframes(std_win, 0, 0, NULL, NULL, -2) == 1);

    /* Custom-chrome Battle.net-style window: keeps WS_CAPTION, strips frame in WM_NCCALCSIZE(wParam==TRUE) */
    g_cc_active = 1;
    g_cc_seen_false = 0; g_cc_seen_true = 0; g_cc_lppos_valid = 0; g_cc_last_cx = 0; g_cc_last_cy = 0;
    HWND cc = CreateWindowExW(0, L"TT507Chrome", L"Battle.net", bnet_style,
                              100, 100, 728, 1172, NULL, NULL, NULL, NULL);
    CHECK(cc != NULL);
    CHECK(g_cc_seen_false >= 1);

    /* SWP_FRAMECHANGED must send WM_NCCALCSIZE(TRUE, NCCALCSIZE_PARAMS*) with valid lppos -> full client rect + CSD */
    CHECK(SetWindowPos(cc, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED));
    CHECK(g_cc_seen_true >= 1);
    CHECK(g_cc_lppos_valid >= 1);
    CHECK(g_cc_last_cx == 728 && g_cc_last_cy == 1172);
    CHECK(GetClientRect(cc, &cr));
    CHECK(cr.left == 0 && cr.top == 0 && cr.right == 728 && cr.bottom == 1172);
    CHECK(wlframes(cc, 0, 0, NULL, NULL, -2) == 0);   /* CSD: no KWin double title bar! */

    /* Show and resize: keeps full client rect and CSD */
    ShowWindow(cc, SW_SHOWNORMAL);
    CHECK(SetWindowPos(cc, NULL, 0, 0, 800, 600, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(g_cc_last_cx == 800 && g_cc_last_cy == 600);
    CHECK(GetClientRect(cc, &cr));
    CHECK(cr.right == 800 && cr.bottom == 600);
    CHECK(wlframes(cc, 0, 0, NULL, NULL, -2) == 0);

    /* Verify custom title bar hit-test works (HTCAPTION on drag strip, HTCLIENT on close/min buttons) */
    RECT wr = {};
    CHECK(GetWindowRect(cc, &wr));
    CHECK(SendMessageW(cc, WM_NCHITTEST, 0, MAKELPARAM(wr.left + 100, wr.top + 10)) == HTCAPTION);
    CHECK(SendMessageW(cc, WM_NCHITTEST, 0, MAKELPARAM(wr.right - 20, wr.top + 10)) == HTCLIENT);

    /* Revert to DefWindowProc frame handling -> standard insets + SSD restored */
    g_cc_active = 0;
    CHECK(SetWindowPos(cc, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED));
    CHECK(GetClientRect(cc, &cr));
    CHECK(cr.right == 800 - 6 && cr.bottom == 600 - 29);
    CHECK(wlframes(cc, 0, 0, NULL, NULL, -2) == 1);   /* SSD restored! */

    /* M1 regression: 0x0 normal WS_CAPTION window returning early on empty rect stays SSD (not false CSD),
     * and custom-chrome window shrunk temporarily to 0x0 preserves CSD without flickering to SSD. */
    WNDCLASSW wc0 = { 0, empty_early_nccalc_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"TT507EmptyNc" };
    RegisterClassW(&wc0);
    HWND zwin = CreateWindowExW(0, L"TT507EmptyNc", L"zero", bnet_style, 50, 50, 0, 0, NULL, NULL, NULL, NULL);
    CHECK(zwin != NULL);
    CHECK(wlframes(zwin, 0, 0, NULL, NULL, -2) == 1);
    CHECK(SetWindowPos(zwin, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED));
    CHECK(wlframes(zwin, 0, 0, NULL, NULL, -2) == 1);
    DestroyWindow(zwin);

    g_cc_active = 1;
    CHECK(SetWindowPos(cc, NULL, 0, 0, 800, 600, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED));
    CHECK(wlframes(cc, 0, 0, NULL, NULL, -2) == 0);
    CHECK(SetWindowPos(cc, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(wlframes(cc, 0, 0, NULL, NULL, -2) == 0);

    DestroyWindow(cc);
    DestroyWindow(std_win);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "embedkid") == 0) {
        HWND p = (HWND)(ULONG_PTR)strtoull(argv[2], NULL, 16);
        return run_embed_kid(p);
    }

#ifdef _WIN64
    test_part_a_heavens_gate();
#endif
    test_part_b_xembed_clickthrough();
    test_part_c_custom_chrome();

    if (fails) {
        printf("REALGAME_RUN15_507 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("REALGAME_RUN15_507 OK\n");
    return 0;
}
