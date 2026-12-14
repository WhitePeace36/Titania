/* Wave 966: Path / UI Message-Loop / DirectInput / VirtualQuery / Winsock-Reactor hot-path regressions & stress */
#define DIRECTINPUT_VERSION 0x0800
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <dinput.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT h_ = (e); if (h_ != (HRESULT)(want)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)h_, (unsigned long)(want)); fails++; } } while (0)

static double qpc_ms(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq)
{
    return (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
}

/* ---- 1. Path normalization (normalize_win_path + tt_win_to_unix) ---- */
static void test_paths(LARGE_INTEGER freq)
{
    char tmp[MAX_PATH];
    DWORD n = GetTempPathA(sizeof tmp, tmp);
    CHECK(n > 0 && n < sizeof tmp);
    char base[MAX_PATH];
    snprintf(base, sizeof base, "%swave966_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(base, NULL);

    char sub[MAX_PATH], fpath[MAX_PATH];
    snprintf(sub, sizeof sub, "%s\\sub", base);
    CreateDirectoryA(sub, NULL);
    snprintf(fpath, sizeof fpath, "%s\\hello.txt", sub);
    HANDLE hf = CreateFileA(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "ok", 2, &wr, NULL);
        CloseHandle(hf);
    }

    char q[4096];
    /* Fast-skip clean path */
    CHECK(GetFileAttributesA(fpath) != INVALID_FILE_ATTRIBUTES);

    /* Case-insensitive resolution */
    snprintf(q, sizeof q, "%s\\SUB\\HELLO.TXT", base);
    CHECK(GetFileAttributesA(q) != INVALID_FILE_ATTRIBUTES);

    /* Trailing dots and spaces stripped on final component */
    snprintf(q, sizeof q, "%s\\sub\\hello.txt...   ", base);
    CHECK(GetFileAttributesA(q) != INVALID_FILE_ATTRIBUTES);

    /* Inner component trailing single dot stripped ("sub.\hello.txt" -> "sub\hello.txt") */
    snprintf(q, sizeof q, "%s\\sub.\\hello.txt", base);
    CHECK(GetFileAttributesA(q) != INVALID_FILE_ATTRIBUTES);

    /* Consecutive slashes + "." + ".." lexical collapse */
    snprintf(q, sizeof q, "%s///sub//./nonexistent/../hello.txt", base);
    CHECK(GetFileAttributesA(q) != INVALID_FILE_ATTRIBUTES);

    /* ".." clamped at drive root */
    char drive[4] = { base[0], ':', '\\', 0 };
    snprintf(q, sizeof q, "%s..\\..\\..\\..\\%s\\sub\\hello.txt", drive, base + 3);
    CHECK(GetFileAttributesA(q) != INVALID_FILE_ATTRIBUTES);

    /* Relative path with leading ".." and inner ".." */
    char orig_cwd[MAX_PATH];
    CHECK(GetCurrentDirectoryA(sizeof orig_cwd, orig_cwd) > 0);
    CHECK(SetCurrentDirectoryA(sub));
    CHECK(GetFileAttributesA(".\\hello.txt") != INVALID_FILE_ATTRIBUTES);
    CHECK(GetFileAttributesA("..\\sub\\hello.txt.") != INVALID_FILE_ATTRIBUTES);
    CHECK(GetFileAttributesA("..\\sub\\bogus\\..\\hello.txt  ") != INVALID_FILE_ATTRIBUTES);
    CHECK(GetFileAttributesA("sub2\\..") != INVALID_FILE_ATTRIBUTES);   /* resolves to "." (sub) */
    CHECK(SetCurrentDirectoryA(orig_cwd));

    /* Deep > 128 component path (exercises heap_off fallback in normalize_win_path) */
    snprintf(q, sizeof q, "%s\\sub", base);
    for (int i = 0; i < 140; i++) strcat(q, "\\d");
    for (int i = 0; i < 140; i++) strcat(q, "\\..");
    strcat(q, "\\hello.txt");
    CHECK(GetFileAttributesA(q) != INVALID_FILE_ATTRIBUTES);

    /* \\?\ verbatim prefix: exact path succeeds, trailing dot is NOT stripped */
    snprintf(q, sizeof q, "\\\\?\\%s", fpath);
    CHECK(GetFileAttributesA(q) != INVALID_FILE_ATTRIBUTES);
    snprintf(q, sizeof q, "\\\\?\\%s.", fpath);
    CHECK(GetFileAttributesA(q) == INVALID_FILE_ATTRIBUTES);

    /* UNC path fails cleanly without crashing */
    CHECK(GetFileAttributesA("\\\\wave966-nonexistent-host\\share\\file.txt") == INVALID_FILE_ATTRIBUTES);

    /* Microbenchmark: 20,000 GetFileAttributesA on existing clean path */
    LARGE_INTEGER t0, t1;
    QueryPerformanceCounter(&t0);
    int hits = 0;
    for (int i = 0; i < 20000; i++) {
        if (GetFileAttributesA(fpath) != INVALID_FILE_ATTRIBUTES) hits++;
    }
    QueryPerformanceCounter(&t1);
    CHECK(hits == 20000);
    printf("bench path GetFileAttributesA x20000: %.2f ms (%.0f ns/op)\n",
           qpc_ms(t0, t1, freq), qpc_ms(t0, t1, freq) * 1e6 / 20000.0);

    DeleteFileA(fpath);
    RemoveDirectoryA(sub);
    RemoveDirectoryA(base);
}

/* ---- 2. TranslateMessage / PostMessageW / DispatchMessageW ---- */
static int g_wm_user_cnt, g_wm_char_val, g_wm_syschar_val, g_timer_cnt;

static LRESULT CALLBACK w966_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER + 42) { g_wm_user_cnt++; return (LRESULT)(w + 1); }
    if (m == WM_CHAR) { g_wm_char_val = (int)w; return 0; }
    if (m == WM_SYSCHAR) { g_wm_syschar_val = (int)w; return 0; }
    return DefWindowProcW(h, m, w, l);
}

static void CALLBACK w966_timerproc(HWND h, UINT m, UINT_PTR id, DWORD t)
{
    (void)h; (void)m; (void)id; (void)t;
    g_timer_cnt++;
}

static void test_messages(LARGE_INTEGER freq)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = w966_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave966MsgCls";
    CHECK(RegisterClassW(&wc) != 0);

    HWND hw = CreateWindowExW(0, L"Wave966MsgCls", L"w966", 0, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL);

    /* TranslateMessage NULL & non-key fast paths */
    CHECK(TranslateMessage(NULL) == FALSE);
    MSG m;
    memset(&m, 0, sizeof m);
    m.hwnd = hw;
    m.message = WM_MOUSEMOVE;
    CHECK(TranslateMessage(&m) == FALSE);
    m.message = WM_USER + 1;
    CHECK(TranslateMessage(&m) == FALSE);

    /* WM_KEYUP / WM_SYSKEYUP return TRUE without posting WM_CHAR */
    m.message = WM_KEYUP; m.wParam = 'A';
    CHECK(TranslateMessage(&m) == TRUE);
    m.message = WM_SYSKEYUP; m.wParam = 'A';
    CHECK(TranslateMessage(&m) == TRUE);
    MSG peek;
    CHECK(!PeekMessageW(&peek, hw, WM_CHAR, WM_CHAR, PM_REMOVE));

    /* WM_KEYDOWN -> posts WM_CHAR via cold outlined translate_keydown_slow */
    g_wm_char_val = 0;
    m.message = WM_KEYDOWN; m.wParam = 'A'; m.lParam = (0x1Eu << 16) | 1;
    CHECK(TranslateMessage(&m) == TRUE);
    CHECK(PeekMessageW(&peek, hw, WM_CHAR, WM_CHAR, PM_REMOVE));
    DispatchMessageW(&peek);
    CHECK(g_wm_char_val == 'a' || g_wm_char_val == 'A');

    /* WM_KEYDOWN VK_PACKET -> posts exact UTF-16 char in high word */
    g_wm_char_val = 0;
    m.message = WM_KEYDOWN; m.wParam = ((WPARAM)'Z' << 16) | 0xE7; m.lParam = 1;
    CHECK(TranslateMessage(&m) == TRUE);
    CHECK(PeekMessageW(&peek, hw, WM_CHAR, WM_CHAR, PM_REMOVE));
    DispatchMessageW(&peek);
    CHECK(g_wm_char_val == 'Z');

    /* WM_SYSKEYDOWN -> posts WM_SYSCHAR */
    g_wm_syschar_val = 0;
    m.message = WM_SYSKEYDOWN; m.wParam = 'B'; m.lParam = (0x30u << 16) | (1u << 29) | 1;
    CHECK(TranslateMessage(&m) == TRUE);
    CHECK(PeekMessageW(&peek, hw, WM_SYSCHAR, WM_SYSCHAR, PM_REMOVE));
    DispatchMessageW(&peek);
    CHECK(g_wm_syschar_val == 'b' || g_wm_syschar_val == 'B');

    /* PostMessageW + DispatchMessageW + SendMessageW */
    g_wm_user_cnt = 0;
    CHECK(PostMessageW(hw, WM_USER + 42, 77, 0));
    CHECK(PeekMessageW(&peek, hw, WM_USER + 42, WM_USER + 42, PM_REMOVE));
    CHECK(DispatchMessageW(&peek) == 78);
    CHECK(g_wm_user_cnt == 1);
    CHECK(SendMessageW(hw, WM_USER + 42, 99, 0) == 100);
    CHECK(g_wm_user_cnt == 2);

    /* PostMessageW invalid HWND slow path */
    SetLastError(0);
    CHECK(!PostMessageW((HWND)(ULONG_PTR)0xDEAD1234u, WM_USER + 1, 0, 0));
    CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE);

    /* WM_TIMER callback via outlined dispatch_timer_slow */
    g_timer_cnt = 0;
    UINT_PTR tid = SetTimer(hw, 1, 1, w966_timerproc);
    CHECK(tid != 0);
    m.hwnd = hw; m.message = WM_TIMER; m.wParam = tid; m.lParam = (LPARAM)w966_timerproc;
    DispatchMessageW(&m);
    CHECK(g_timer_cnt == 1);
    KillTimer(hw, tid);

    /* Microbenchmark: 200,000 non-key TranslateMessage calls */
    m.hwnd = hw; m.message = WM_MOUSEMOVE; m.wParam = 0; m.lParam = 0;
    LARGE_INTEGER t0, t1;
    QueryPerformanceCounter(&t0);
    int tr = 0;
    for (int i = 0; i < 200000; i++) {
        if (TranslateMessage(&m)) tr++;
    }
    QueryPerformanceCounter(&t1);
    CHECK(tr == 0);
    printf("bench TranslateMessage(non-key) x200000: %.2f ms (%.1f ns/op)\n",
           qpc_ms(t0, t1, freq), qpc_ms(t0, t1, freq) * 1e6 / 200000.0);

    DestroyWindow(hw);
}

/* ---- 3. DirectInput per-Device lock + seqlock GetDeviceState + lock-free Poll ---- */
struct di_stress_ctx {
    IDirectInputDevice8A *kbd;
    IDirectInputDevice8A *mouse;
    volatile LONG stop;
    volatile LONG bad_hr;
};

static DWORD WINAPI di_reader_thr(void *arg)
{
    struct di_stress_ctx *c = (struct di_stress_ctx *)arg;
    BYTE keys[256];
    DIMOUSESTATE ms;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HRESULT hr = IDirectInputDevice8_Poll(c->kbd);
        if (hr != DI_OK && hr != DI_NOEFFECT && hr != DIERR_NOTACQUIRED && hr != DIERR_INPUTLOST)
            InterlockedIncrement(&c->bad_hr);
        hr = IDirectInputDevice8_GetDeviceState(c->kbd, sizeof keys, keys);
        if (hr != DI_OK && hr != DIERR_NOTACQUIRED && hr != DIERR_INPUTLOST)
            InterlockedIncrement(&c->bad_hr);
        hr = IDirectInputDevice8_Poll(c->mouse);
        if (hr != DI_OK && hr != DI_NOEFFECT && hr != DIERR_NOTACQUIRED && hr != DIERR_INPUTLOST)
            InterlockedIncrement(&c->bad_hr);
        hr = IDirectInputDevice8_GetDeviceState(c->mouse, sizeof ms, &ms);
        if (hr != DI_OK && hr != DIERR_NOTACQUIRED && hr != DIERR_INPUTLOST)
            InterlockedIncrement(&c->bad_hr);
    }
    return 0;
}

static DWORD WINAPI di_input_thr(void *arg)
{
    struct di_stress_ctx *c = (struct di_stress_ctx *)arg;
    for (int i = 0; i < 800 && !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
        INPUT in[2];
        memset(in, 0, sizeof in);
        in[0].type = INPUT_KEYBOARD; in[0].ki.wVk = 'W'; in[0].ki.wScan = 0x11;
        in[1].type = INPUT_MOUSE; in[1].mi.dx = 1; in[1].mi.dy = -1; in[1].mi.dwFlags = MOUSEEVENTF_MOVE;
        SendInput(2, in, sizeof in[0]);
        in[0].ki.dwFlags = KEYEVENTF_KEYUP;
        SendInput(1, &in[0], sizeof in[0]);
    }
    return 0;
}

static void test_dinput(LARGE_INTEGER freq)
{
    HINSTANCE inst = GetModuleHandleA(NULL);
    IDirectInput8A *di = NULL;
    CHECK_HR(DirectInput8Create(inst, DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, NULL), DI_OK);
    if (!di) return;

    IDirectInputDevice8A *kbd = NULL, *mouse = NULL;
    CHECK_HR(IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &kbd, NULL), DI_OK);
    CHECK_HR(IDirectInput8_CreateDevice(di, &GUID_SysMouse, &mouse, NULL), DI_OK);
    if (!kbd || !mouse) { IDirectInput8_Release(di); return; }

    CHECK_HR(IDirectInputDevice8_SetDataFormat(kbd, &c_dfDIKeyboard), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(kbd, NULL, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetDataFormat(mouse, &c_dfDIMouse), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(mouse, NULL, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND), DI_OK);

    /* Unacquired error precedence: DIERR_NOTACQUIRED even with NULL data */
    BYTE keys[256];
    CHECK_HR(IDirectInputDevice8_Poll(kbd), DIERR_NOTACQUIRED);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kbd, sizeof keys, NULL), DIERR_NOTACQUIRED);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kbd, sizeof keys, keys), DIERR_NOTACQUIRED);

    /* Acquire both */
    CHECK_HR(IDirectInputDevice8_Acquire(kbd), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(mouse), DI_OK);
    CHECK_HR(IDirectInputDevice8_Poll(kbd), DI_NOEFFECT);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kbd, sizeof keys, NULL), E_POINTER);
    memset(keys, 0x5A, sizeof keys);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kbd, 128, keys), DIERR_INVALIDPARAM);
    CHECK(keys[0] == 0x5A);   /* wrong size does not touch caller buffer */

    /* Verify SendInput updates seqlock snapshot for keyboard */
    INPUT in;
    memset(&in, 0, sizeof in);
    in.type = INPUT_KEYBOARD; in.ki.wVk = 'W'; in.ki.wScan = 0x11;
    CHECK(SendInput(1, &in, sizeof in) == 1);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kbd, sizeof keys, keys), DI_OK);
    CHECK((keys[DIK_W] & 0x80) != 0);
    in.ki.dwFlags = KEYEVENTF_KEYUP;
    CHECK(SendInput(1, &in, sizeof in) == 1);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kbd, sizeof keys, keys), DI_OK);
    CHECK((keys[DIK_W] & 0x80) == 0);

    /* Microbenchmark: 200,000 Poll + GetDeviceState on acquired keyboard (seqlock + atomic Poll) */
    LARGE_INTEGER t0, t1;
    QueryPerformanceCounter(&t0);
    int ok = 0;
    for (int i = 0; i < 200000; i++) {
        if (IDirectInputDevice8_Poll(kbd) == DI_NOEFFECT &&
            IDirectInputDevice8_GetDeviceState(kbd, sizeof keys, keys) == DI_OK)
            ok++;
    }
    QueryPerformanceCounter(&t1);
    CHECK(ok == 200000);
    printf("bench DirectInput Poll+GetDeviceState x200000: %.2f ms (%.1f ns/pair)\n",
           qpc_ms(t0, t1, freq), qpc_ms(t0, t1, freq) * 1e6 / 200000.0);

    /* Concurrent stress: readers + SendInput + Acquire/Unacquire toggling */
    struct di_stress_ctx ctx = { kbd, mouse, 0, 0 };
    HANDLE th[3];
    th[0] = CreateThread(NULL, 0, di_reader_thr, &ctx, 0, NULL);
    th[1] = CreateThread(NULL, 0, di_reader_thr, &ctx, 0, NULL);
    th[2] = CreateThread(NULL, 0, di_input_thr, &ctx, 0, NULL);
    for (int i = 0; i < 300; i++) {
        IDirectInputDevice8_Unacquire(kbd);
        IDirectInputDevice8_Acquire(kbd);
        if ((i & 3) == 0) {
            IDirectInputDevice8_Unacquire(mouse);
            IDirectInputDevice8_Acquire(mouse);
        }
    }
    InterlockedExchange(&ctx.stop, 1);
    WaitForMultipleObjects(3, th, TRUE, 10000);
    for (int i = 0; i < 3; i++) CloseHandle(th[i]);
    CHECK(ctx.bad_hr == 0);

    IDirectInputDevice8_Unacquire(kbd);
    IDirectInputDevice8_Unacquire(mouse);
    IDirectInputDevice8_Release(kbd);
    IDirectInputDevice8_Release(mouse);
    IDirectInput8_Release(di);
}

/* ---- 4. VirtualQuery rapid walk (hidden_ranges O(1) bounds + elf_spans seqlock) ---- */
struct vm_stress_ctx {
    volatile LONG stop;
    volatile LONG errs;
};

static DWORD WINAPI vm_mutator_thr(void *arg)
{
    struct vm_stress_ctx *c = (struct vm_stress_ctx *)arg;
    for (int i = 0; i < 500 && !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
        void *p = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (p) {
            DWORD old = 0;
            VirtualProtect(p, 4096, PAGE_READONLY, &old);
            VirtualFree(p, 0, MEM_RELEASE);
        }
    }
    return 0;
}

static void test_virtual_query(LARGE_INTEGER freq)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);

    void *blk = VirtualAlloc(NULL, 128 * 1024, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(blk != NULL);
    MEMORY_BASIC_INFORMATION mbi;
    CHECK(VirtualQuery(blk, &mbi, sizeof mbi) == sizeof mbi);
    CHECK(mbi.State == MEM_COMMIT && mbi.RegionSize >= 128 * 1024);

    /* Walk address space rapidly and verify monotonic forward progress + no host ELF leak */
    int stack_var = 42;
    CHECK(VirtualQuery(&stack_var, &mbi, sizeof mbi) == sizeof mbi);
    CHECK(mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE);

    struct vm_stress_ctx vctx = { 0, 0 };
    HANDLE vt = CreateThread(NULL, 0, vm_mutator_thr, &vctx, 0, NULL);
    int walks = 0, regions = 0;
    for (int pass = 0; pass < 4; pass++) {
        ULONG_PTR addr = 0;
        ULONG_PTR max_addr = (ULONG_PTR)si.lpMaximumApplicationAddress;
        while (addr < max_addr) {
            SIZE_T r = VirtualQuery((const void *)addr, &mbi, sizeof mbi);
            if (!r) break;
            if (mbi.RegionSize == 0 || (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize <= addr) {
                vctx.errs++;
                break;
            }
            regions++;
            addr = (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
        }
        walks++;
    }
    InterlockedExchange(&vctx.stop, 1);
    WaitForSingleObject(vt, 10000);
    CloseHandle(vt);
    CHECK(walks == 4 && regions > 10 && vctx.errs == 0);

    /* Microbenchmark: 50,000 VirtualQuery calls on host stack (hits query_maps -> hidden_range_at + elf_span_at + clip) */
    LARGE_INTEGER t0, t1;
    QueryPerformanceCounter(&t0);
    int vq_ok = 0;
    for (int i = 0; i < 50000; i++) {
        if (VirtualQuery(&stack_var, &mbi, sizeof mbi) == sizeof mbi) vq_ok++;
    }
    QueryPerformanceCounter(&t1);
    CHECK(vq_ok == 50000);
    printf("bench VirtualQuery(stack) x50000: %.2f ms (%.0f ns/op)\n",
           qpc_ms(t0, t1, freq), qpc_ms(t0, t1, freq) * 1e6 / 50000.0);

    VirtualFree(blk, 0, MEM_RELEASE);
}

/* ---- 5. Winsock reactor defer_release + rel_pending stress ---- */
static void test_winsock_reactor(LARGE_INTEGER freq)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);

    SOCKET ls = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(ls != INVALID_SOCKET);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0);
    int slen = sizeof sa;
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &slen) == 0);
    CHECK(listen(ls, 64) == 0);

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL);

    LARGE_INTEGER t0, t1;
    QueryPerformanceCounter(&t0);
    int ok_pairs = 0;
    for (int i = 0; i < 150; i++) {
        SOCKET c = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        if (c == INVALID_SOCKET) break;
        if (connect(c, (struct sockaddr *)&sa, sizeof sa) != 0) { closesocket(c); break; }
        SOCKET s = accept(ls, NULL, NULL);
        if (s == INVALID_SOCKET) { closesocket(c); break; }

        /* Arm async WSARecv on server so socket registers with reactor */
        char rbuf[16];
        WSABUF wb = { sizeof rbuf, rbuf };
        DWORD flags = 0, got = 0;
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ResetEvent(ev);
        ov.hEvent = ev;
        int rc = WSARecv(s, &wb, 1, &got, &flags, &ov, NULL);
        if (rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING) {
            if (i & 1) {
                /* Half the iterations: send data, complete on reactor, then close (triggers defer_release) */
                const char msg[4] = "hey";
                send(c, msg, 4, 0);
                if (WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0 &&
                    WSAGetOverlappedResult(s, &ov, &got, FALSE, &flags) && got == 4)
                    ok_pairs++;
            } else {
                /* Half the iterations: close while armed & pending (stresses cancel + defer_release wake) */
                closesocket(s);
                s = INVALID_SOCKET;
                ok_pairs++;
            }
        } else if (rc == 0) {
            ok_pairs++;
        }
        if (s != INVALID_SOCKET) closesocket(s);
        closesocket(c);
    }
    QueryPerformanceCounter(&t1);
    CHECK(ok_pairs == 150);
    printf("bench Winsock reactor async+close x150: %.2f ms\n", qpc_ms(t0, t1, freq));

    CloseHandle(ev);
    closesocket(ls);
    WSACleanup();
}

int main(void)
{
    LARGE_INTEGER freq;
    QueryPerformanceFrequency(&freq);
    test_paths(freq);
    test_messages(freq);
    test_dinput(freq);
    test_virtual_query(freq);
    test_winsock_reactor(freq);
    if (fails) {
        printf("WAVE_966 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_966 OK\n");
    return 0;
}
