/* Regression test for Bug Hunt 46 P2 oversubscribed spin, pipe cache-line & SD/file cap fixes:
 *  - H46-SPN-05 (src/user32_msg.cpp, src/user32_xlate.cpp): once-per-wait spun guard +
 *    gradual miss decay in get_message_w_wait (GetMessageW) and send_message_cross (SendMessage*).
 *  - H46-SPN-06 (src/rtl_sync.cpp): cap EnterSynchronizationBarrier / RtlBarrier spin against
 *    calibrated adaptive budget / 1-CPU check and break on PHASE_SLEEPER (never spin INT_MAX!).
 *  - H46-SPN-07 (src/gdi.cpp, src/gdi_region.cpp): trimmed GDI striped RW-lock / surface draw
 *    spin budgets with gradual decay / wait_spin scaling & sleeper awareness.
 *  - H46-SPN-08 (src/kernel32_vm.cpp): mem_lock_give_turn bounded pause + sched_yield/futex
 *    instead of 100 us clock_gettime busy-spin under VirtualAlloc/MEM_RESET contention.
 *  - H46-RMW-12 + H46-SEC-08 (src/pipe.cpp, src/file_path.cpp, src/mssign32.cpp):
 *    concurrent named pipe read/write/peek contention + >64 KiB file SD roundtrip and
 *    High-IL mandatory label enforcement on DeleteFile (file_mic_blocks_delete TT_SD_MAX).
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <sddl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---------------- 1. H46-SPN-06: EnterSynchronizationBarrier with INT_MAX spin ---------------- */

struct bar_ctx {
    SYNCHRONIZATION_BARRIER b;
    LONG rounds;
    LONG true_count;
    LONG done_count;
    int slow_idx;
};

struct bar_arg {
    struct bar_ctx *c;
    int idx;
};

static DWORD WINAPI barrier_worker(LPVOID p)
{
    struct bar_arg *a = (struct bar_arg *)p;
    struct bar_ctx *c = a->c;
    for (LONG r = 0; r < c->rounds; r++) {
        if (a->idx == c->slow_idx && (r & 1)) Sleep(8);
        DWORD fl = (r == c->rounds - 1) ? SYNCHRONIZATION_BARRIER_FLAGS_BLOCK_ONLY : 0;
        BOOL last = EnterSynchronizationBarrier(&c->b, fl);
        if (last) InterlockedIncrement(&c->true_count);
    }
    InterlockedIncrement(&c->done_count);
    return 0;
}

static void test_barrier_huge_spin(void)
{
    struct bar_ctx c;
    memset(&c, 0, sizeof c);
    c.rounds = 12;
    c.slow_idx = 3;

    /* INT_MAX spin must be capped against calibrated budget and sleep on PHASE_SLEEPER,
     * never burning tens of seconds busy-spinning. */
    CHECK(InitializeSynchronizationBarrier(&c.b, 4, INT_MAX), "InitializeSynchronizationBarrier(INT_MAX)");

    struct bar_arg args[4];
    HANDLE th[3];
    DWORD t0 = GetTickCount();
    for (int i = 0; i < 3; i++) {
        args[i].c = &c;
        args[i].idx = i;
        th[i] = CreateThread(NULL, 0, barrier_worker, &args[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread barrier[%d]", i);
    }
    args[3].c = &c;
    args[3].idx = 3;
    barrier_worker(&args[3]);
    for (int i = 0; i < 3; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 5000) == WAIT_OBJECT_0, "join barrier[%d]", i);
            CloseHandle(th[i]);
        }
    }
    DWORD dt = GetTickCount() - t0;
    CHECK(c.done_count == 4, "barrier done_count=%ld want 4", (long)c.done_count);
    CHECK(c.true_count == c.rounds, "barrier true_count=%ld want %ld", (long)c.true_count, (long)c.rounds);
    CHECK(dt < 4000, "barrier(INT_MAX) took %lu ms (possible uncapped spin)", (unsigned long)dt);
    CHECK(DeleteSynchronizationBarrier(&c.b), "DeleteSynchronizationBarrier");

    /* Also exercise spin == 0 + NO_DELETE single-thread fast path */
    SYNCHRONIZATION_BARRIER b1;
    CHECK(InitializeSynchronizationBarrier(&b1, 1, 0), "InitializeSynchronizationBarrier(1, 0)");
    CHECK(EnterSynchronizationBarrier(&b1, SYNCHRONIZATION_BARRIER_FLAGS_NO_DELETE) == TRUE, "1-thread barrier");
    CHECK(DeleteSynchronizationBarrier(&b1), "DeleteSynchronizationBarrier(1)");
}

/* ---------------- 2. H46-SPN-05: Concurrent SendMessage / GetMessage ---------------- */

#define MSG_FAST (WM_APP + 1)
#define MSG_SLOW (WM_APP + 2)
#define MSG_QUIT (WM_APP + 3)

struct msg_ctx {
    HWND hwnd;
    HANDLE ready;
    LONG fast_handled;
    LONG slow_handled;
    LONG bad_reply;
};

static LRESULT CALLBACK msg_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    struct msg_ctx *c = (struct msg_ctx *)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (m == MSG_FAST) {
        if (c) InterlockedIncrement(&c->fast_handled);
        return (LRESULT)(w * 3 + (WPARAM)l + 7);
    }
    if (m == MSG_SLOW) {
        Sleep(2); /* drives send_spin_misses into adaptive backoff */
        if (c) InterlockedIncrement(&c->slow_handled);
        return (LRESULT)(w ^ 0x5A5Au);
    }
    if (m == MSG_QUIT) {
        PostQuitMessage(0);
        return 1;
    }
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI msg_pump_thread(LPVOID p)
{
    struct msg_ctx *c = (struct msg_ctx *)p;
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = msg_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H46Spn05MsgCls";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0,
                             HWND_MESSAGE, NULL, wc.hInstance, NULL);
    c->hwnd = h;
    if (h) SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)c);
    SetEvent(c->ready);
    if (!h) return 1;

    SetTimer(h, 1, 5, NULL);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    KillTimer(h, 1);
    DestroyWindow(h);
    return 0;
}

struct sender_arg {
    struct msg_ctx *c;
    int id;
};

static DWORD WINAPI msg_sender_thread(LPVOID p)
{
    struct sender_arg *a = (struct sender_arg *)p;
    struct msg_ctx *c = a->c;
    for (int i = 0; i < 40; i++) {
        if ((i % 10) == 0) {
            WPARAM w = (WPARAM)(a->id * 100 + i);
            LRESULT r = SendMessageW(c->hwnd, MSG_SLOW, w, 0);
            if (r != (LRESULT)(w ^ 0x5A5Au)) InterlockedIncrement(&c->bad_reply);
        } else {
            WPARAM w = (WPARAM)(a->id * 100 + i);
            LPARAM l = (LPARAM)(i + 1);
            LRESULT r = SendMessageW(c->hwnd, MSG_FAST, w, l);
            if (r != (LRESULT)(w * 3 + (WPARAM)l + 7)) InterlockedIncrement(&c->bad_reply);
        }
        /* Post non-quit noise to trigger GetMessage wakes between sends */
        if ((i & 3) == 0) PostMessageW(c->hwnd, WM_APP + 50, (WPARAM)i, 0);
    }
    return 0;
}

static void test_send_get_message(void)
{
    struct msg_ctx c;
    memset(&c, 0, sizeof c);
    c.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(c.ready != NULL, "CreateEvent msg ready");

    HANDLE pump = CreateThread(NULL, 0, msg_pump_thread, &c, 0, NULL);
    CHECK(pump != NULL, "CreateThread msg_pump");
    CHECK(WaitForSingleObject(c.ready, 5000) == WAIT_OBJECT_0, "wait msg ready");
    CHECK(c.hwnd != NULL, "CreateWindowExW(HWND_MESSAGE)");

    if (c.hwnd) {
        struct sender_arg sa[4];
        HANDLE st[4];
        for (int i = 0; i < 4; i++) {
            sa[i].c = &c;
            sa[i].id = i + 1;
            st[i] = CreateThread(NULL, 0, msg_sender_thread, &sa[i], 0, NULL);
            CHECK(st[i] != NULL, "CreateThread sender[%d]", i);
        }
        for (int i = 0; i < 4; i++) {
            if (st[i]) {
                CHECK(WaitForSingleObject(st[i], 10000) == WAIT_OBJECT_0, "join sender[%d]", i);
                CloseHandle(st[i]);
            }
        }
        CHECK(SendMessageW(c.hwnd, MSG_QUIT, 0, 0) == 1, "SendMessageW(MSG_QUIT)");
    }
    if (pump) {
        CHECK(WaitForSingleObject(pump, 5000) == WAIT_OBJECT_0, "join msg_pump");
        CloseHandle(pump);
    }
    CloseHandle(c.ready);
    CHECK(c.bad_reply == 0, "SendMessage bad_reply=%ld", (long)c.bad_reply);
    CHECK(c.fast_handled == 4 * 36, "fast_handled=%ld want %d", (long)c.fast_handled, 4 * 36);
    CHECK(c.slow_handled == 4 * 4, "slow_handled=%ld want %d", (long)c.slow_handled, 4 * 4);
}

/* ---------------- 3. H46-SPN-07: Contended GDI striped RW-lock / regions ---------------- */

struct gdi_ctx {
    volatile LONG stop;
    LONG err;
};

static DWORD WINAPI gdi_reader_worker(LPVOID p)
{
    struct gdi_ctx *c = (struct gdi_ctx *)p;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(dc, 32, 32);
    HGDIOBJ old = SelectObject(dc, bmp);
    SetPixel(dc, 5, 5, RGB(0x12, 0x34, 0x56));
    for (int i = 0; i < 400 && !c->stop; i++) {
        SIZE sz;
        if (!GetTextExtentPoint32W(dc, L"TitaniaGdiSpin", 14, &sz) || sz.cx <= 0)
            InterlockedIncrement(&c->err);
        RECT rc;
        if (GetClipBox(dc, &rc) == ERROR)
            InterlockedIncrement(&c->err);
        if (GetObjectType(bmp) != OBJ_BITMAP)
            InterlockedIncrement(&c->err);
    }
    SelectObject(dc, old);
    DeleteObject(bmp);
    DeleteDC(dc);
    return 0;
}

static DWORD WINAPI gdi_writer_worker(LPVOID p)
{
    struct gdi_ctx *c = (struct gdi_ctx *)p;
    HDC dc1 = CreateCompatibleDC(NULL);
    HDC dc2 = CreateCompatibleDC(NULL);
    HBITMAP b1 = CreateCompatibleBitmap(dc1, 64, 64);
    HBITMAP b2 = CreateCompatibleBitmap(dc2, 64, 64);
    HGDIOBJ o1 = SelectObject(dc1, b1);
    HGDIOBJ o2 = SelectObject(dc2, b2);
    for (int i = 0; i < 150; i++) {
        HRGN r1 = CreateRectRgn(0, 0, 32, 32);
        HRGN r2 = CreateRectRgn(16, 16, 48, 48);
        if (!r1 || !r2 || CombineRgn(r1, r1, r2, RGN_OR) == ERROR)
            InterlockedIncrement(&c->err);
        if (!BitBlt(dc1, 0, 0, 64, 64, dc2, 0, 0, SRCCOPY))
            InterlockedIncrement(&c->err);
        if (r1) DeleteObject(r1);
        if (r2) DeleteObject(r2);
    }
    SelectObject(dc1, o1);
    SelectObject(dc2, o2);
    DeleteObject(b1);
    DeleteObject(b2);
    DeleteDC(dc1);
    DeleteDC(dc2);
    return 0;
}

static void test_gdi_contention(void)
{
    struct gdi_ctx c = { 0, 0 };
    HANDLE th[6];
    for (int i = 0; i < 4; i++)
        th[i] = CreateThread(NULL, 0, gdi_reader_worker, &c, 0, NULL);
    for (int i = 4; i < 6; i++)
        th[i] = CreateThread(NULL, 0, gdi_writer_worker, &c, 0, NULL);
    for (int i = 0; i < 6; i++) {
        CHECK(th[i] != NULL, "CreateThread gdi[%d]", i);
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 10000) == WAIT_OBJECT_0, "join gdi[%d]", i);
            CloseHandle(th[i]);
        }
    }
    CHECK(c.err == 0, "gdi contention err=%ld", (long)c.err);
}

/* ---------------- 4. H46-SPN-08: VirtualAlloc / MEM_RESET mem_lock_give_turn contention ---------------- */

struct vm_ctx {
    void *reset_buf;
    SIZE_T reset_sz;
    volatile LONG stop;
    LONG err;
    LONG ops;
};

static DWORD WINAPI vm_reset_worker(LPVOID p)
{
    struct vm_ctx *c = (struct vm_ctx *)p;
    for (int i = 0; i < 30; i++) {
        if (!VirtualAlloc(c->reset_buf, c->reset_sz, MEM_RESET, PAGE_READWRITE)) {
            InterlockedIncrement(&c->err);
            break;
        }
        /* MEM_RESET_UNDO walks 64-page chunks calling mem_lock_give_turn() */
        VirtualAlloc(c->reset_buf, c->reset_sz, MEM_RESET_UNDO, PAGE_READWRITE);
        /* Re-touch pages so subsequent rounds have nonzero data */
        unsigned char *b = (unsigned char *)c->reset_buf;
        for (SIZE_T off = 0; off < c->reset_sz; off += 4096) b[off] = (unsigned char)(i + 1);
    }
    InterlockedExchange(&c->stop, 1);
    return 0;
}

static DWORD WINAPI vm_alloc_worker(LPVOID p)
{
    struct vm_ctx *c = (struct vm_ctx *)p;
    for (int i = 0; i < 400 && !c->stop; i++) {
        void *q = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!q) { InterlockedIncrement(&c->err); break; }
        *(volatile DWORD *)q = (DWORD)i;
        DWORD oldp = 0;
        if (!VirtualProtect(q, 4096, PAGE_READONLY, &oldp)) InterlockedIncrement(&c->err);
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery(q, &mbi, sizeof mbi) != sizeof mbi) InterlockedIncrement(&c->err);
        if (!VirtualFree(q, 0, MEM_RELEASE)) InterlockedIncrement(&c->err);
        InterlockedIncrement(&c->ops);
    }
    return 0;
}

static void test_vm_contention(void)
{
    struct vm_ctx c;
    memset(&c, 0, sizeof c);
    c.reset_sz = 8u * 1024u * 1024u; /* 8 MiB = 2048 pages = 32 chunks -> 31 give_turn() per call */
    c.reset_buf = VirtualAlloc(NULL, c.reset_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(c.reset_buf != NULL, "VirtualAlloc 8 MiB");
    if (!c.reset_buf) return;
    unsigned char *b = (unsigned char *)c.reset_buf;
    for (SIZE_T off = 0; off < c.reset_sz; off += 4096) b[off] = 0xAB;

    HANDLE th[5];
    th[0] = CreateThread(NULL, 0, vm_reset_worker, &c, 0, NULL);
    for (int i = 1; i < 5; i++)
        th[i] = CreateThread(NULL, 0, vm_alloc_worker, &c, 0, NULL);
    for (int i = 0; i < 5; i++) {
        CHECK(th[i] != NULL, "CreateThread vm[%d]", i);
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 10000) == WAIT_OBJECT_0, "join vm[%d]", i);
            CloseHandle(th[i]);
        }
    }
    CHECK(c.err == 0, "vm contention err=%ld", (long)c.err);
    CHECK(c.ops > 0, "vm alloc workers made progress (%ld)", (long)c.ops);
    CHECK(VirtualFree(c.reset_buf, 0, MEM_RELEASE), "VirtualFree 8 MiB");
}

/* ---------------- 5. H46-RMW-12: Concurrent named pipe read/write/peek ---------------- */

struct pipe_ctx {
    HANDLE hp;
    LONG err;
    LONG msgs;
};

static DWORD WINAPI pipe_reader_thread(LPVOID p)
{
    struct pipe_ctx *c = (struct pipe_ctx *)p;
    DWORD buf[16];
    for (int i = 0; i < 500; i++) {
        DWORD avail = 0;
        if (!PeekNamedPipe(c->hp, NULL, 0, NULL, &avail, NULL)) {
            InterlockedIncrement(&c->err);
            break;
        }
        DWORD got = 0;
        if (!ReadFile(c->hp, buf, sizeof buf, &got, NULL) || got != sizeof buf || buf[0] != (DWORD)i || buf[15] != (DWORD)(i ^ 0xA5A5u)) {
            InterlockedIncrement(&c->err);
            break;
        }
        InterlockedIncrement(&c->msgs);
    }
    return 0;
}

static DWORD WINAPI pipe_peeker_thread(LPVOID p)
{
    struct pipe_ctx *c = (struct pipe_ctx *)p;
    for (int i = 0; i < 1000 && c->msgs < 500 && !c->err; i++) {
        DWORD avail = 0;
        if (!PeekNamedPipe(c->hp, NULL, 0, NULL, &avail, NULL)) break;
    }
    return 0;
}

static void test_pipe_concurrent_rw(void)
{
    char name[128];
    snprintf(name, sizeof name, "\\\\.\\pipe\\h46_rmw12_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                  1, 65536, 65536, 5000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA");
    if (srv == INVALID_HANDLE_VALUE) return;

    HANDLE cli = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileA(pipe)");
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return; }

    DWORD mode = PIPE_READMODE_MESSAGE;
    CHECK(SetNamedPipeHandleState(cli, &mode, NULL, NULL), "SetNamedPipeHandleState");

    struct pipe_ctx rc = { srv, 0, 0 };
    HANDLE rth = CreateThread(NULL, 0, pipe_reader_thread, &rc, 0, NULL);
    HANDLE pth = CreateThread(NULL, 0, pipe_peeker_thread, &rc, 0, NULL);
    CHECK(rth != NULL && pth != NULL, "CreateThread pipe reader/peeker");

    DWORD buf[16];
    for (int i = 0; i < 500; i++) {
        for (int j = 0; j < 16; j++) buf[j] = (DWORD)(i + j);
        buf[0] = (DWORD)i;
        buf[15] = (DWORD)(i ^ 0xA5A5u);
        DWORD wr = 0;
        if (!WriteFile(cli, buf, sizeof buf, &wr, NULL) || wr != sizeof buf) {
            CHECK(0, "WriteFile pipe iter %d", i);
            break;
        }
    }
    if (rth) { CHECK(WaitForSingleObject(rth, 10000) == WAIT_OBJECT_0, "join pipe reader"); CloseHandle(rth); }
    if (pth) { CHECK(WaitForSingleObject(pth, 10000) == WAIT_OBJECT_0, "join pipe peeker"); CloseHandle(pth); }
    CHECK(rc.err == 0, "pipe reader err=%ld", (long)rc.err);
    CHECK(rc.msgs == 500, "pipe msgs=%ld want 500", (long)rc.msgs);
    CloseHandle(cli);
    CloseHandle(srv);
}

/* ---------------- 6. H46-SEC-08: >64 KiB file SD roundtrip + High-IL MIC delete check ---------------- */

static void test_big_file_sd_mic(void)
{
    char dir[MAX_PATH];
    DWORD dl = GetTempPathA(sizeof dir, dir);
    CHECK(dl > 0 && dl < sizeof dir, "GetTempPathA");
    char sub[MAX_PATH], path[MAX_PATH];
    snprintf(sub, sizeof sub, "%sh46_bigsd_dir_%lu", dir, (unsigned long)GetCurrentProcessId());
    snprintf(path, sizeof path, "%s\\file.tmp", sub);

    CHECK(CreateDirectoryA(sub, NULL), "CreateDirectoryA bigsd");
    HANDLE f = CreateFileA(path, GENERIC_WRITE | WRITE_DAC | WRITE_OWNER | DELETE,
                           0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileA bigsd");
    if (f == INVALID_HANDLE_VALUE) { RemoveDirectoryA(sub); return; }
    CloseHandle(f);

    /* Build a valid DACL just under 64 KiB (~65,476 bytes: Everyone FILE_ALL_ACCESS +
     * 1818 distinct 28-byte SID ACEs) plus a High-IL (S-1-16-12288) NO_WRITE_UP mandatory
     * label SACL so the serialized file SD (user.wine.sd / LONG_SD) exceeds 65,536 bytes. */
    const DWORD n_extra = 1818;
    const DWORD dacl_sz = sizeof(ACL) + (8 + 12) + n_extra * (8 + 28);
    PACL dacl = (PACL)malloc(dacl_sz);
    CHECK(dacl != NULL && InitializeAcl(dacl, dacl_sz, ACL_REVISION), "InitializeAcl dacl");

    PSID wd_sid = NULL;
    CHECK(ConvertStringSidToSidA("S-1-1-0", &wd_sid), "ConvertStringSidToSidA(WD)");
    if (dacl && wd_sid) {
        CHECK(AddAccessAllowedAce(dacl, ACL_REVISION, FILE_ALL_ACCESS, wd_sid), "AddAccessAllowedAce(WD)");
        for (DWORD i = 0; i < n_extra; i++) {
            char sb[64];
            PSID ps = NULL;
            snprintf(sb, sizeof sb, "S-1-5-21-1-2-3-%lu", (unsigned long)(1000 + i));
            if (!ConvertStringSidToSidA(sb, &ps) || !AddAccessAllowedAce(dacl, ACL_REVISION, FILE_GENERIC_READ, ps)) {
                if (ps) LocalFree(ps);
                CHECK(0, "AddAccessAllowedAce[%lu]", (unsigned long)i);
                break;
            }
            LocalFree(ps);
        }
    }
    if (wd_sid) LocalFree(wd_sid);

    PSECURITY_DESCRIPTOR lbl_sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("S:(ML;;NW;;;HI)", SDDL_REVISION_1, &lbl_sd, NULL),
          "ConvertStringSecurityDescriptorToSecurityDescriptorA(HI)");
    PACL sacl = NULL;
    BOOL sacl_present = FALSE, sacl_def = FALSE;
    if (lbl_sd) CHECK(GetSecurityDescriptorSacl(lbl_sd, &sacl_present, &sacl, &sacl_def) && sacl_present && sacl, "GetSecurityDescriptorSacl");

    SECURITY_DESCRIPTOR abs;
    CHECK(InitializeSecurityDescriptor(&abs, SECURITY_DESCRIPTOR_REVISION), "InitializeSecurityDescriptor");
    CHECK(SetSecurityDescriptorDacl(&abs, TRUE, dacl, FALSE), "SetSecurityDescriptorDacl");
    CHECK(SetSecurityDescriptorSacl(&abs, TRUE, sacl, FALSE), "SetSecurityDescriptorSacl");

    /* Apply the >64 KiB High-IL SD to both parent dir and child file so parent FILE_DELETE_CHILD
     * also requires High-IL MIC (exercising file_mic_blocks_delete on >64 KiB LONG_SD for both!). */
    BOOL set_dir_ok = SetFileSecurityA(sub, DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION, &abs);
    CHECK(set_dir_ok, "SetFileSecurityA dir(>64KiB DACL+HI label)");
    BOOL set_ok = SetFileSecurityA(path, DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION, &abs);
    CHECK(set_ok, "SetFileSecurityA file(>64KiB DACL+HI label)");

    if (set_ok && set_dir_ok) {
        const DWORD cap = 0x20100;
        BYTE *rbuf = (BYTE *)malloc(cap);
        DWORD need = 0;
        BOOL got_ok = GetFileSecurityA(path,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
            DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
            rbuf, cap, &need);
        CHECK(got_ok, "GetFileSecurityA(>64KiB SD)");
        CHECK(need > 65536, "roundtripped file SD size=%lu must exceed 65536", (unsigned long)need);

        PACL rdacl = NULL, rsacl = NULL;
        BOOL dp = FALSE, dd = FALSE, sp = FALSE, sd_def = FALSE;
        CHECK(GetSecurityDescriptorDacl(rbuf, &dp, &rdacl, &dd) && dp && rdacl && rdacl->AceCount == n_extra + 1,
              "roundtripped DACL AceCount=%u want %lu", rdacl ? (unsigned)rdacl->AceCount : 0u, (unsigned long)(n_extra + 1));
        CHECK(GetSecurityDescriptorSacl(rbuf, &sp, &rsacl, &sd_def) && sp && rsacl && rsacl->AceCount >= 1,
              "roundtripped LABEL SACL present");
        free(rbuf);

        /* Impersonate a Medium-IL (S-1-16-8192) token and verify DeleteFileA is BLOCKED by
         * the High-IL label inside the >64 KiB LONG_SD (bug: file_path.cpp capped at 65536,
         * fell back to default Medium IL, and allowed Medium-IL DeleteFileA!). */
        HANDLE ptok = NULL, med_tok = NULL;
        PSID med_sid = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &ptok), "OpenProcessToken");
        if (ptok) {
            CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &med_tok),
                  "DuplicateTokenEx(Impersonation)");
            CloseHandle(ptok);
        }
        CHECK(ConvertStringSidToSidA("S-1-16-8192", &med_sid), "ConvertStringSidToSidA(ME)");
        if (med_tok && med_sid) {
            TOKEN_MANDATORY_LABEL tml;
            tml.Label.Sid = med_sid;
            tml.Label.Attributes = SE_GROUP_INTEGRITY;
            CHECK(SetTokenInformation(med_tok, TokenIntegrityLevel, &tml, sizeof tml + GetLengthSid(med_sid)),
                  "SetTokenInformation(ME)");
            CHECK(SetThreadToken(NULL, med_tok), "SetThreadToken(ME)");

            SetLastError(0);
            BOOL del_med = DeleteFileA(path);
            DWORD gle = GetLastError();
            CHECK(!del_med && gle == ERROR_ACCESS_DENIED,
                  "Medium-IL DeleteFileA on >64KiB High-IL SD: ret=%d gle=%lu (want FALSE, ERROR_ACCESS_DENIED)",
                  (int)del_med, (unsigned long)gle);

            CHECK(SetThreadToken(NULL, NULL), "Revert SetThreadToken(NULL)");
        }
        if (med_sid) LocalFree(med_sid);
        if (med_tok) CloseHandle(med_tok);
    }

    if (lbl_sd) LocalFree(lbl_sd);
    free(dacl);
    CHECK(DeleteFileA(path), "High-IL DeleteFileA cleanup");
    CHECK(RemoveDirectoryA(sub), "High-IL RemoveDirectoryA cleanup");
}

int main(void)
{
    test_barrier_huge_spin();
    test_send_get_message();
    test_gdi_contention();
    test_vm_contention();
    test_pipe_concurrent_rw();
    test_big_file_sd_mic();

    if (g_fail) {
        fprintf(stderr, "TEST_H46_P2_SPN05_08_RMW_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H46_P2_SPN05_08_RMW_1440 OK\n");
    return 0;
}
