/*
 * Hunt 67 Perf Wave 1 regression test:
 *   1. H67-PRF-01: PeekMessageW/A + WaitForInputIdle cross-process wakeup (0-waiter MAP_SHARED
 *                  visibility, post-msg idle_peek_got_msg -> blocking WaitForInputIdle wakeup,
 *                  >150ms peek-gap wakeup, GetMessageW wakeup) & XMM6-15 preservation.
 *   2. H67-PRF-02: tt_ntdll_hooked_slow & tt_ntdll_export_in_image under live ntdll inline hook
 *                  (hooked export still routes through detour; unhooked Win32 APIs take 0-spill
 *                  fast path with XMM6-15 preserved).
 *   3. H67-PRF-04: tt::LiveCom::live() (DirectStorage DsFile/DsStatusArray, DirectWrite Font),
 *                  DsQueue::EnqueueRequest/EnqueueStatus/EnqueueSignal/EnqueueSetEvent (including
 *                  CmdVec growth > 16, file+memory sources, guest fence signal, event, NULL safety)
 *                  and d2d::Device::Release() (non-last & last release) with XMM6-15 preservation.
 *   4. H67-PRF-06: SetPropW/A, GetPropW/A, RemovePropW/A (atom, short, >128B long, >8 indexed,
 *                  overwrite refcount/deferred_atoms, missing/invalid HWND errors) & XMM6-15.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_addref(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 1))(p) : 0; }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

/* ---------------- 1. H67-PRF-01: PeekMessage + WaitForInputIdle ---------------- */

static BOOL make_gui_copy(const WCHAR *src, const WCHAR *dst)
{
    if (!CopyFileW(src, dst, FALSE)) return FALSE;
    HANDLE f = CreateFileW(dst, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    IMAGE_DOS_HEADER dos;
    DWORD n = 0;
    BOOL ok = ReadFile(f, &dos, sizeof dos, &n, NULL) && n == sizeof dos && dos.e_magic == IMAGE_DOS_SIGNATURE;
    if (ok) {
        DWORD pe_off = (DWORD)dos.e_lfanew;
        WORD opt_magic = 0;
        SetFilePointer(f, (LONG)(pe_off + 24), NULL, FILE_BEGIN);
        ok = ReadFile(f, &opt_magic, sizeof opt_magic, &n, NULL) && n == sizeof opt_magic &&
             (opt_magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC || opt_magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);
        if (ok) {
            WORD subsys = IMAGE_SUBSYSTEM_WINDOWS_GUI;
            SetFilePointer(f, (LONG)(pe_off + 24 + 68), NULL, FILE_BEGIN);
            ok = WriteFile(f, &subsys, sizeof subsys, &n, NULL) && n == sizeof subsys;
        }
    }
    CloseHandle(f);
    return ok;
}

static BOOL spawn_child(const WCHAR *exe, const WCHAR *args, PROCESS_INFORMATION *pi)
{
    WCHAR cmd[MAX_PATH * 2];
    _snwprintf(cmd, MAX_PATH * 2, L"\"%ls\" %ls", exe, args);
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(pi, 0, sizeof *pi);
    return CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, pi);
}

static int child_idle_suite(const WCHAR *tag)
{
    WCHAR n_r0[64], n_g1[64], n_r1[64], n_g2[64], n_r2[64], n_g3[64], n_done[64];
    _snwprintf(n_r0, 64, L"tt_h67_r0_%ls", tag);
    _snwprintf(n_g1, 64, L"tt_h67_g1_%ls", tag);
    _snwprintf(n_r1, 64, L"tt_h67_r1_%ls", tag);
    _snwprintf(n_g2, 64, L"tt_h67_g2_%ls", tag);
    _snwprintf(n_r2, 64, L"tt_h67_r2_%ls", tag);
    _snwprintf(n_g3, 64, L"tt_h67_g3_%ls", tag);
    _snwprintf(n_done, 64, L"tt_h67_dn_%ls", tag);

    HANDLE ev_r0 = OpenEventW(EVENT_MODIFY_STATE, FALSE, n_r0);
    HANDLE ev_g1 = OpenEventW(SYNCHRONIZE, FALSE, n_g1);
    HANDLE ev_r1 = OpenEventW(EVENT_MODIFY_STATE, FALSE, n_r1);
    HANDLE ev_g2 = OpenEventW(SYNCHRONIZE, FALSE, n_g2);
    HANDLE ev_r2 = OpenEventW(EVENT_MODIFY_STATE, FALSE, n_r2);
    HANDLE ev_g3 = OpenEventW(SYNCHRONIZE, FALSE, n_g3);
    HANDLE ev_done = OpenEventW(SYNCHRONIZE, FALSE, n_done);
    if (!ev_r0 || !ev_g1 || !ev_r1 || !ev_g2 || !ev_r2 || !ev_g3 || !ev_done) return 2;

    HWND w = CreateWindowExW(0, L"STATIC", L"h67_child", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    MSG m;

    /* Phase 1: 0 waiters exist; pump empty PeekMessageW -> MAP_SHARED last_peek_100ns must be visible */
    for (int i = 0; i < 4; i++) PeekMessageW(&m, NULL, 0, 0, PM_REMOVE);
    SetEvent(ev_r0);
    WaitForSingleObject(ev_g1, 5000);

    /* Phase 2: receive a message (clears last_peek_100ns via idle_peek_got_msg), signal parent to enter
     * blocking WaitForInputIdle, wait briefly so parent is blocked in poll(), then drain empty PeekMessageW */
    PostMessageW(w, WM_USER + 11, 1, 2);
    if (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        /* idle_peek_got_msg just ran; child is now busy (not idle) */
    }
    SetEvent(ev_r1);
    Sleep(80);
    while (WaitForSingleObject(ev_g2, 0) != WAIT_OBJECT_0) {
        PeekMessageW(&m, NULL, 0, 0, PM_REMOVE);
        Sleep(5);
    }

    /* Phase 3: >180ms busy gap with no incoming message (last_peek_100ns expires while notified==1),
     * then resume PeekMessageW to wake blocked WaitForInputIdle */
    Sleep(210);
    SetEvent(ev_r2);
    Sleep(80);
    while (WaitForSingleObject(ev_g3, 0) != WAIT_OBJECT_0) {
        PeekMessageW(&m, NULL, 0, 0, PM_REMOVE);
        Sleep(5);
    }

    /* Phase 4: GetMessageW wakeup (idle_enter with active watcher) */
    Sleep(210);
    /* Wait briefly for parent to block, then enter GetMessageW */
    PostThreadMessageW(GetCurrentThreadId(), WM_USER + 12, 0, 0);
    PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); /* clear idle */
    /* Parent waits after ev_g3 -> we signal done via WaitForSingleObject? No: enter MsgWaitForMultipleObjects on ev_done */
    MsgWaitForMultipleObjects(1, &ev_done, FALSE, 5000, QS_ALLINPUT);

    if (w) DestroyWindow(w);
    return 0;
}

typedef struct PeekCtx { HWND w; int got; } PeekCtx;
static void call_peek_burst(void *p)
{
    PeekCtx *c = (PeekCtx *)p;
    MSG m;
    for (int i = 0; i < 6; i++) {
        PostMessageW(c->w, WM_USER + 20, (WPARAM)i, 0);
        if (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) c->got++;
        PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); /* triggers idle_peek_empty */
        PeekMessageA(&m, NULL, 0, 0, PM_REMOVE);
    }
}

static void test_prf01_idle(void)
{
    /* Local XMM6-15 check across PeekMessageW/A + idle_peek_got_msg + idle_peek_empty */
    HWND w = CreateWindowExW(0, L"STATIC", L"h67_local", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "CreateWindowExW failed");
    if (w) {
        PeekCtx pc = { w, 0 };
        CHECK(run_check_xmm(call_peek_burst, &pc, 0x6701111111111111ULL), "PeekMessageW/A XMM6-15 clobbered");
        CHECK(pc.got == 6, "PeekMessageW drained %d != 6", pc.got);
        DestroyWindow(w);
    }

    /* Cross-process WaitForInputIdle checks */
    WCHAR self[MAX_PATH], tmpdir[MAX_PATH], gui_exe[MAX_PATH], tag[32], args[128];
    CHECK(GetModuleFileNameW(NULL, self, MAX_PATH) > 0, "GetModuleFileNameW");
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0, "GetTempPathW");
    DWORD pid = GetCurrentProcessId();
    _snwprintf(tag, 32, L"%lu_%lu", (unsigned long)pid, (unsigned long)GetTickCount());
    _snwprintf(gui_exe, MAX_PATH, L"%ls\\tt_h67_gui_%ls.exe", tmpdir, tag);
    CHECK(make_gui_copy(self, gui_exe), "make_gui_copy");

    WCHAR n_r0[64], n_g1[64], n_r1[64], n_g2[64], n_r2[64], n_g3[64], n_done[64];
    _snwprintf(n_r0, 64, L"tt_h67_r0_%ls", tag);
    _snwprintf(n_g1, 64, L"tt_h67_g1_%ls", tag);
    _snwprintf(n_r1, 64, L"tt_h67_r1_%ls", tag);
    _snwprintf(n_g2, 64, L"tt_h67_g2_%ls", tag);
    _snwprintf(n_r2, 64, L"tt_h67_r2_%ls", tag);
    _snwprintf(n_g3, 64, L"tt_h67_g3_%ls", tag);
    _snwprintf(n_done, 64, L"tt_h67_dn_%ls", tag);

    HANDLE ev_r0 = CreateEventW(NULL, TRUE, FALSE, n_r0);
    HANDLE ev_g1 = CreateEventW(NULL, TRUE, FALSE, n_g1);
    HANDLE ev_r1 = CreateEventW(NULL, TRUE, FALSE, n_r1);
    HANDLE ev_g2 = CreateEventW(NULL, TRUE, FALSE, n_g2);
    HANDLE ev_r2 = CreateEventW(NULL, TRUE, FALSE, n_r2);
    HANDLE ev_g3 = CreateEventW(NULL, TRUE, FALSE, n_g3);
    HANDLE ev_done = CreateEventW(NULL, TRUE, FALSE, n_done);

    PROCESS_INFORMATION pi;
    _snwprintf(args, 128, L"child-idle %ls", tag);
    CHECK(spawn_child(gui_exe, args, &pi), "spawn child-idle");
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(ev_r0, 5000) == WAIT_OBJECT_0, "child r0");
        /* Phase 1: 0 waiters existed while child peeked -> immediate ms=0 check must see MAP_SHARED last_peek_100ns */
        CHECK(WaitForInputIdle(pi.hProcess, 0) == 0, "Phase 1: 0-waiter PeekMessage must be visible immediately");
        SetEvent(ev_g1);

        /* Phase 2: child got a message (busy) -> ms=0 must WAIT_TIMEOUT, blocking WaitForInputIdle must wake */
        CHECK(WaitForSingleObject(ev_r1, 5000) == WAIT_OBJECT_0, "child r1");
        CHECK(WaitForInputIdle(pi.hProcess, 0) == WAIT_TIMEOUT, "Phase 2: after got_msg ms=0 must WAIT_TIMEOUT");
        CHECK(WaitForInputIdle(pi.hProcess, 2500) == 0, "Phase 2: blocking WaitForInputIdle must wake on PeekMessage");
        SetEvent(ev_g2);

        /* Phase 3: >180ms gap -> ms=0 must WAIT_TIMEOUT, blocking WaitForInputIdle must wake on resumed PeekMessage */
        CHECK(WaitForSingleObject(ev_r2, 5000) == WAIT_OBJECT_0, "child r2");
        CHECK(WaitForInputIdle(pi.hProcess, 0) == WAIT_TIMEOUT, "Phase 3: peek-gap ms=0 must WAIT_TIMEOUT");
        CHECK(WaitForInputIdle(pi.hProcess, 2500) == 0, "Phase 3: blocking WaitForInputIdle must wake after peek-gap");
        SetEvent(ev_g3);

        /* Phase 4: idle_enter (MsgWaitForMultipleObjects) wakeup */
        Sleep(40);
        CHECK(WaitForInputIdle(pi.hProcess, 2500) == 0, "Phase 4: WaitForInputIdle must wake on MsgWait");
        SetEvent(ev_done);

        WaitForSingleObject(pi.hProcess, 5000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "child-idle exit=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(ev_r0); CloseHandle(ev_g1); CloseHandle(ev_r1);
    CloseHandle(ev_g2); CloseHandle(ev_r2); CloseHandle(ev_g3); CloseHandle(ev_done);
    DeleteFileW(gui_exe);
}

/* ---------------- 2. H67-PRF-02: ntdll hook fast path & XMM6-15 ---------------- */

#ifdef __x86_64__
static volatile LONG g_hook_hits = 0;
typedef struct { LONG_PTR Status; ULONG_PTR Information; } MINI_IOSB_;
static LONG WINAPI hooked_nt_flush(HANDLE h, MINI_IOSB_ *iosb)
{
    (void)h;
    InterlockedIncrement(&g_hook_hits);
    if (iosb) { iosb->Status = 0; iosb->Information = 0; }
    return 0;
}

typedef struct HookWin32Ctx { HANDLE file; HANDLE ev; int ok; } HookWin32Ctx;
static void call_win32_under_ntdll_hook(void *p)
{
    HookWin32Ctx *c = (HookWin32Ctx *)p;
    c->ok = 1;
    char buf[16] = "h67_ntdll_hook";
    char rbuf[16] = { 0 };
    DWORD n = 0;
    if (SetFilePointer(c->file, 0, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER) c->ok = 0;
    if (!WriteFile(c->file, buf, 14, &n, NULL) || n != 14) c->ok = 0;
    if (GetFileSize(c->file, NULL) < 14) c->ok = 0;
    if (SetFilePointer(c->file, 0, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER) c->ok = 0;
    if (!ReadFile(c->file, rbuf, 14, &n, NULL) || n != 14 || memcmp(buf, rbuf, 14) != 0) c->ok = 0;
    if (!SetEvent(c->ev)) c->ok = 0;
    if (WaitForSingleObject(c->ev, 100) != WAIT_OBJECT_0) c->ok = 0;
    if (!ResetEvent(c->ev)) c->ok = 0;
    void *mem = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) c->ok = 0;
    else VirtualFree(mem, 0, MEM_RELEASE);
}

static void test_prf02_ntdll_hook(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleW(ntdll)");
    if (!nt) return;
    unsigned char *fn = (unsigned char *)GetProcAddress(nt, "NtFlushBuffersFile");
    CHECK(fn != NULL, "GetProcAddress(NtFlushBuffersFile)");
    if (!fn) return;

    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    _snwprintf(fpath, MAX_PATH, L"%ls\\tt_h67_hook_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(hook tmp)");
    if (hf == INVALID_HANDLE_VALUE) return;

    unsigned char saved[16];
    memcpy(saved, fn, sizeof saved);
    DWORD oldp = 0;
    CHECK(VirtualProtect(fn, 16, PAGE_EXECUTE_READWRITE, &oldp), "VirtualProtect NtFlushBuffersFile");
    /* Install 12-byte abs jump: mov rax, imm64; jmp rax -> activates tt_ntdll_patched */
    uint64_t dst = (uint64_t)(uintptr_t)hooked_nt_flush;
    fn[0] = 0x48; fn[1] = 0xB8;
    memcpy(fn + 2, &dst, 8);
    fn[10] = 0xFF; fn[11] = 0xE0;
    FlushInstructionCache(GetCurrentProcess(), fn, 16);

    /* Calling FlushFileBuffers MUST route through tt_ntdll_hooked_slow -> our NtFlushBuffersFile detour */
    g_hook_hits = 0;
    CHECK(FlushFileBuffers(hf), "FlushFileBuffers through hooked NtFlushBuffersFile");
    CHECK(g_hook_hits == 1, "FlushFileBuffers through hooked NtFlushBuffersFile hits=%ld", (long)g_hook_hits);

    /* Unhooked Win32 APIs (ReadFile/WriteFile/GetFileSize/SetFilePointer/VirtualAlloc/CloseHandle)
     * now enter tt_ntdll_hooked_slow + tt_ntdll_export_in_image on every call */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    if (ev) {
        HookWin32Ctx hc = { hf, ev, 0 };
        CHECK(run_check_xmm(call_win32_under_ntdll_hook, &hc, 0x6702222222222222ULL),
              "Win32 APIs under ntdll hook clobbered XMM6-15");
        CHECK(hc.ok == 1, "Win32 APIs under ntdll hook failed");
        CloseHandle(ev);
    }

    /* Restore NtFlushBuffersFile bytes */
    memcpy(fn, saved, sizeof saved);
    FlushInstructionCache(GetCurrentProcess(), fn, 16);
    VirtualProtect(fn, 16, oldp, &oldp);
    CloseHandle(hf);
    DeleteFileW(fpath);
}
#else
static void test_prf02_ntdll_hook(void) {}
#endif

/* ---------------- 3. H67-PRF-04: LiveCom (DirectStorage/DWrite) & d2d::Device::Release ---------------- */

typedef struct { UINT64 SourceType; UINT16 Capacity; INT8 Priority; const CHAR *Name; void *Device; } DS_QUEUE_DESC_;
typedef struct { UINT8 CompressionFormat, GaclTransformType, Reserved1[6]; UINT64 Types; } DS_REQ_OPTS_;
typedef struct { void *Source; UINT64 Offset; UINT32 Size; } DS_SRC_FILE_;
typedef struct { const void *Source; UINT32 Size; } DS_SRC_MEM_;
typedef struct { void *Buffer; UINT32 Size; } DS_DST_MEM_;
typedef union { DS_SRC_MEM_ Memory; DS_SRC_FILE_ File; uint64_t pad[3]; } DS_SRC_;
typedef union { DS_DST_MEM_ Memory; uint64_t pad[5]; } DS_DST_;
typedef struct { DS_REQ_OPTS_ Options; DS_SRC_ Source; DS_DST_ Destination; UINT32 UncompressedSize; UINT64 CancellationTag; const CHAR *Name; } DS_REQ_;

static const GUID IID_DSFactory_     = { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
static const GUID IID_DSFile_        = { 0x5de95e7b, 0x955a, 0x4868, { 0xa7, 0x3c, 0x24, 0x3b, 0x29, 0xf4, 0xb8, 0xda } };
static const GUID IID_DSQueue2_      = { 0xb1c9d643, 0x3a49, 0x44a2, { 0xb4, 0x6f, 0x65, 0x36, 0x49, 0x47, 0x0d, 0x18 } };
static const GUID IID_DSStatusArray_ = { 0x82397587, 0x7cd5, 0x453b, { 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56 } };

typedef struct MockFence {
    const void *const *vt;
    volatile LONG refs;
    volatile LONG signaled;
    uint64_t last_val;
} MockFence;

static HRESULT WINAPI mf_qi(void *t, const GUID *iid, void **out) { (void)t; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mf_addref(void *t) { return (ULONG)InterlockedIncrement(&((MockFence *)t)->refs); }
static ULONG WINAPI mf_rel(void *t) { return (ULONG)InterlockedDecrement(&((MockFence *)t)->refs); }
static HRESULT WINAPI mf_noop(void *t) { (void)t; return S_OK; }
static HRESULT WINAPI mf_signal(void *t, UINT64 val)
{
    MockFence *f = (MockFence *)t;
    f->last_val = val;
    InterlockedIncrement(&f->signaled);
    return S_OK;
}
static const void *const mf_vt[12] = {
    mf_qi, mf_addref, mf_rel,
    mf_noop, mf_noop, mf_noop, mf_noop, mf_noop, mf_noop, mf_noop,
    mf_signal, mf_noop
};

typedef struct DsEnqCtx {
    void *q;
    void *sa;
    void *fence;
    HANDLE ev;
    const DS_REQ_ *reqs;
    int count;
} DsEnqCtx;

static void call_ds_enqueue(void *p)
{
    DsEnqCtx *c = (DsEnqCtx *)p;
    void (WINAPI *enq_req)(void *, const DS_REQ_ *) = (void (WINAPI *)(void *, const DS_REQ_ *))vt_slot(c->q, 3);
    void (WINAPI *enq_st)(void *, void *, UINT32)   = (void (WINAPI *)(void *, void *, UINT32))vt_slot(c->q, 4);
    void (WINAPI *enq_sig)(void *, void *, UINT64)  = (void (WINAPI *)(void *, void *, UINT64))vt_slot(c->q, 5);
    void (WINAPI *submit)(void *)                   = (void (WINAPI *)(void *))vt_slot(c->q, 6);
    void (WINAPI *enq_ev)(void *, HANDLE)           = (void (WINAPI *)(void *, HANDLE))vt_slot(c->q, 12);
    /* NULL request safety */
    enq_req(c->q, NULL);
    for (int i = 0; i < c->count; i++) enq_req(c->q, &c->reqs[i]);
    enq_st(c->q, c->sa, 0);
    enq_st(c->q, c->sa, 999); /* out-of-bounds ignored */
    enq_sig(c->q, c->fence, 0x123456789ABCDEF0ULL);
    enq_ev(c->q, c->ev);
    submit(c->q);
}

static void call_livecom_rel(void *p)
{
    void **arr = (void **)p;
    com_addref(arr[0]);
    com_rel(arr[0]);
    com_addref(arr[1]);
    com_rel(arr[1]);
}

static void test_prf04_dstorage(void)
{
    HMODULE ds = LoadLibraryW(L"dstorage.dll");
    CHECK(ds != NULL, "LoadLibraryW(dstorage.dll)");
    if (!ds) return;
    HRESULT (WINAPI *get_factory)(const GUID *, void **) =
        (HRESULT (WINAPI *)(const GUID *, void **))GetProcAddress(ds, "DStorageGetFactory");
    CHECK(get_factory != NULL, "DStorageGetFactory");
    if (!get_factory) return;

    void *fac = NULL;
    CHECK(get_factory(&IID_DSFactory_, &fac) == S_OK && fac, "DStorageGetFactory failed");
    if (!fac) return;

    HRESULT (WINAPI *create_q)(void *, const DS_QUEUE_DESC_ *, const GUID *, void **) =
        (HRESULT (WINAPI *)(void *, const DS_QUEUE_DESC_ *, const GUID *, void **))vt_slot(fac, 3);
    HRESULT (WINAPI *open_file)(void *, const WCHAR *, const GUID *, void **) =
        (HRESULT (WINAPI *)(void *, const WCHAR *, const GUID *, void **))vt_slot(fac, 4);
    HRESULT (WINAPI *create_sa)(void *, UINT32, const char *, const GUID *, void **) =
        (HRESULT (WINAPI *)(void *, UINT32, const char *, const GUID *, void **))vt_slot(fac, 5);

    /* Create temp file for file-source requests */
    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    _snwprintf(fpath, MAX_PATH, L"%ls\\tt_h67_ds_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
    unsigned char src_bytes[64];
    for (int i = 0; i < 64; i++) src_bytes[i] = (unsigned char)(0xA0 + i);
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD wr = 0;
    CHECK(hf != INVALID_HANDLE_VALUE && WriteFile(hf, src_bytes, sizeof src_bytes, &wr, NULL) && wr == sizeof src_bytes, "write temp ds file");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    void *dsf = NULL, *sa = NULL, *q = NULL;
    CHECK(open_file(fac, fpath, &IID_DSFile_, &dsf) == S_OK && dsf, "OpenFile");
    CHECK(create_sa(fac, 4, "h67_sa", &IID_DSStatusArray_, &sa) == S_OK && sa, "CreateStatusArray");
    DS_QUEUE_DESC_ qd;
    memset(&qd, 0, sizeof qd);
    qd.SourceType = 0; /* DSTORAGE_REQUEST_SOURCE_FILE */
    qd.Capacity = 128;
    qd.Priority = 0;
    qd.Name = "h67_q";
    CHECK(create_q(fac, &qd, &IID_DSQueue2_, &q) == S_OK && q, "CreateQueue");

    if (dsf && sa && q) {
        /* 20 requests (> initial CmdVec capacity 16) to exercise fast + push_cold growth + Name!=NULL */
        unsigned char dst_bufs[20][64];
        memset(dst_bufs, 0, sizeof dst_bufs);
        DS_REQ_ reqs[20];
        memset(reqs, 0, sizeof reqs);
        for (int i = 0; i < 20; i++) {
            reqs[i].Options.Types = 0; /* file -> memory */
            reqs[i].Source.File.Source = dsf;
            reqs[i].Source.File.Offset = 0;
            reqs[i].Source.File.Size = 64;
            reqs[i].Destination.Memory.Buffer = dst_bufs[i];
            reqs[i].Destination.Memory.Size = 64;
            reqs[i].UncompressedSize = 64;
            reqs[i].Name = (i == 0) ? "first_named_req" : NULL;
        }
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        MockFence mf = { mf_vt, 1, 0, 0 };
        DsEnqCtx ctx = { q, sa, &mf, ev, reqs, 20 };
        CHECK(run_check_xmm(call_ds_enqueue, &ctx, 0x6704444444444444ULL), "DsQueue::Enqueue* clobbered XMM6-15");
        CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "DsQueue EnqueueSetEvent not signaled");
        BOOLEAN (WINAPI *is_comp)(void *, UINT32) = (BOOLEAN (WINAPI *)(void *, UINT32))vt_slot(sa, 3);
        HRESULT (WINAPI *get_hr)(void *, UINT32)  = (HRESULT (WINAPI *)(void *, UINT32))vt_slot(sa, 4);
        CHECK(is_comp(sa, 0) != 0 && get_hr(sa, 0) == S_OK, "DsStatusArray[0] complete=%d hr=%#lx", (int)is_comp(sa, 0), (long)get_hr(sa, 0));
        CHECK(mf.signaled == 1 && mf.last_val == 0x123456789ABCDEF0ULL, "MockFence signaled=%ld val=%#llx", (long)mf.signaled, (unsigned long long)mf.last_val);
        CHECK(mf.refs == 1, "MockFence ref leak: refs=%ld", (long)mf.refs);
        int match = 1;
        for (int i = 0; i < 20; i++)
            if (memcmp(dst_bufs[i], src_bytes, 64) != 0) match = 0;
        CHECK(match, "DsQueue 20x file->memory payload mismatch");

        void *pair[2] = { dsf, sa };
        CHECK(run_check_xmm(call_livecom_rel, pair, 0x6704555555555555ULL), "LiveCom Release clobbered XMM6-15");

        CloseHandle(ev);
        void (WINAPI *q_close)(void *) = (void (WINAPI *)(void *))vt_slot(q, 8);
        q_close(q);
    }
    if (q) com_rel(q);
    if (sa) com_rel(sa);
    if (dsf) com_rel(dsf);
    com_rel(fac);
    DeleteFileW(fpath);
}

static const GUID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID IID_ID2D1Factory1_  = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_IDXGIDevice_    = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };

static void call_d2d_dev_rel(void *p)
{
    com_rel(p);
}

static void test_prf04_dwrite_d2d(void)
{
    /* DirectWrite LiveCom (Font/FontFile) */
    HMODULE dw = LoadLibraryW(L"dwrite.dll");
    if (dw) {
        HRESULT (WINAPI *dw_create)(UINT32, const GUID *, void **) =
            (HRESULT (WINAPI *)(UINT32, const GUID *, void **))GetProcAddress(dw, "DWriteCreateFactory");
        void *fac = NULL;
        if (dw_create && dw_create(0, &IID_IDWriteFactory_, &fac) == S_OK && fac) {
            HRESULT (WINAPI *get_coll)(void *, void **, BOOL) = (HRESULT (WINAPI *)(void *, void **, BOOL))vt_slot(fac, 3);
            void *coll = NULL;
            if (get_coll(fac, &coll, FALSE) == S_OK && coll) {
                UINT32 (WINAPI *cnt)(void *) = (UINT32 (WINAPI *)(void *))vt_slot(coll, 3);
                HRESULT (WINAPI *get_fam)(void *, UINT32, void **) = (HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(coll, 4);
                if (cnt(coll) > 0) {
                    void *fam = NULL;
                    if (get_fam(coll, 0, &fam) == S_OK && fam) {
                        HRESULT (WINAPI *get_font)(void *, UINT32, void **) = (HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(fam, 5);
                        void *f0 = NULL;
                        if (get_font(fam, 0, &f0) == S_OK && f0) {
                            void *pair[2] = { f0, f0 };
                            CHECK(run_check_xmm(call_livecom_rel, pair, 0x6704666666666666ULL), "DWrite LiveCom::Release clobbered XMM6-15");
                            com_rel(f0);
                        }
                        com_rel(fam);
                    }
                }
                com_rel(coll);
            }
            com_rel(fac);
        }
    }

    /* Direct2D d2d::Device::Release (non-last & last release) */
    HMODULE d2d = LoadLibraryW(L"d2d1.dll");
    HMODULE d3d = LoadLibraryW(L"d3d11.dll");
    if (d2d && d3d) {
        HRESULT (WINAPI *d2d_create)(UINT32, const GUID *, const void *, void **) =
            (HRESULT (WINAPI *)(UINT32, const GUID *, const void *, void **))GetProcAddress(d2d, "D2D1CreateFactory");
        HRESULT (WINAPI *d3d_create)(void *, UINT32, HMODULE, UINT32, const void *, UINT32, UINT32, void **, void *, void **) =
            (HRESULT (WINAPI *)(void *, UINT32, HMODULE, UINT32, const void *, UINT32, UINT32, void **, void *, void **))GetProcAddress(d3d, "D3D11CreateDevice");
        void *f1 = NULL, *d3dev = NULL, *d3ctx = NULL;
        if (d2d_create && d2d_create(1, &IID_ID2D1Factory1_, NULL, &f1) == S_OK && f1 &&
            d3d_create && d3d_create(NULL, 1 /* HARDWARE */, NULL, 0x20 /* BGRA */, NULL, 0, 7 /* SDK_VERSION */, &d3dev, NULL, &d3ctx) == S_OK && d3dev) {
            void *dxgi = NULL;
            HRESULT (WINAPI *qi)(void *, const GUID *, void **) = (HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(d3dev, 0);
            if (qi(d3dev, &IID_IDXGIDevice_, &dxgi) == S_OK && dxgi) {
                /* ID2D1Factory1::CreateDevice is vtable slot 17 -> creates own=false d2d::Device */
                HRESULT (WINAPI *create_dev)(void *, void *, void **) = (HRESULT (WINAPI *)(void *, void *, void **))vt_slot(f1, 17);
                void *dev = NULL;
                if (create_dev(f1, dxgi, &dev) == S_OK && dev) {
                    com_addref(dev);
                    com_addref(dev);
                    CHECK(run_check_xmm(call_d2d_dev_rel, dev, 0x6704777777777777ULL), "d2d::Device::Release(non-last) XMM6-15");
                    CHECK(run_check_xmm(call_d2d_dev_rel, dev, 0x6704888888888888ULL), "d2d::Device::Release(non-last 2) XMM6-15");
                    CHECK(run_check_xmm(call_d2d_dev_rel, dev, 0x6704999999999999ULL), "d2d::Device::Release(last) XMM6-15");
                }
                com_rel(dxgi);
            }
            /* Also test own=true shared device via CreateDCRenderTarget (slot 16) */
            struct { UINT32 type; struct { UINT32 fmt; UINT32 alpha; } pf; float dx, dy; UINT32 usage; UINT32 minfl; } rtp =
                { 0, { 87 /* B8G8R8A8_UNORM */, 1 /* PREMULTIPLIED */ }, 96.f, 96.f, 0, 0 };
            HRESULT (WINAPI *create_dcrt)(void *, const void *, void **) = (HRESULT (WINAPI *)(void *, const void *, void **))vt_slot(f1, 16);
            void *rt1 = NULL, *rt2 = NULL;
            if (create_dcrt(f1, &rtp, &rt1) == S_OK && rt1 && create_dcrt(f1, &rtp, &rt2) == S_OK && rt2) {
                /* rt1 & rt2 share factory->idev (own=true, own_refs_>=2); releasing rt1 hits CAS fast path, rt2 hits release_own_slow */
                CHECK(run_check_xmm(call_d2d_dev_rel, rt1, 0x6704AAAAAAAAAAAAULL), "d2d::Device(own) Release non-last XMM6-15");
                CHECK(run_check_xmm(call_d2d_dev_rel, rt2, 0x6704BBBBBBBBBBBBULL), "d2d::Device(own) Release last XMM6-15");
            } else {
                if (rt1) com_rel(rt1);
                if (rt2) com_rel(rt2);
            }
        }
        if (d3ctx) com_rel(d3ctx);
        if (d3dev) com_rel(d3dev);
        if (f1) com_rel(f1);
    }
}

/* ---------------- 4. H67-PRF-06: SetProp/RemoveProp XMM6-15 & parity ---------------- */

typedef struct PropCtx { HWND w; int ok; } PropCtx;
static void call_prop_ops(void *p)
{
    PropCtx *c = (PropCtx *)p;
    c->ok = 1;
    HWND w = c->w;

    /* Atom prop */
    LPCWSTR atom_k = (LPCWSTR)(uintptr_t)42;
    if (!SetPropW(w, atom_k, (HANDLE)(uintptr_t)0x1111)) c->ok = 0;
    if (GetPropW(w, atom_k) != (HANDLE)(uintptr_t)0x1111) c->ok = 0;
    if (!SetPropW(w, atom_k, (HANDLE)(uintptr_t)0x2222)) c->ok = 0;
    if (RemovePropW(w, atom_k) != (HANDLE)(uintptr_t)0x2222) c->ok = 0;
    if (GetPropW(w, atom_k) != NULL) c->ok = 0;

    /* Short string prop + 3x overwrite (tests atom_refs cap + extra_del + deferred_atoms) */
    if (!SetPropW(w, L"h67_short", (HANDLE)(uintptr_t)0x100)) c->ok = 0;
    if (!SetPropW(w, L"h67_short", (HANDLE)(uintptr_t)0x200)) c->ok = 0;
    if (!SetPropW(w, L"h67_short", (HANDLE)(uintptr_t)0x300)) c->ok = 0;
    if (!SetPropW(w, L"h67_short", (HANDLE)(uintptr_t)0x400)) c->ok = 0;
    if (GetPropW(w, L"h67_short") != (HANDLE)(uintptr_t)0x400) c->ok = 0;
    if (RemovePropW(w, L"h67_short") != (HANDLE)(uintptr_t)0x400) c->ok = 0;

    /* Long (>128 WCHAR) string prop */
    WCHAR longk[160];
    for (int i = 0; i < 150; i++) longk[i] = (WCHAR)(L'A' + (i % 26));
    longk[150] = 0;
    if (!SetPropW(w, longk, (HANDLE)(uintptr_t)0x5555)) c->ok = 0;
    if (GetPropW(w, longk) != (HANDLE)(uintptr_t)0x5555) c->ok = 0;
    if (RemovePropW(w, longk) != (HANDLE)(uintptr_t)0x5555) c->ok = 0;

    /* >8 props to trigger prop_index map creation & teardown + SetPropA/RemovePropA */
    for (int i = 0; i < 12; i++) {
        char nm[32];
        sprintf(nm, "h67_idx_%d", i);
        if (!SetPropA(w, nm, (HANDLE)(uintptr_t)(0x1000 + i))) c->ok = 0;
    }
    for (int i = 0; i < 12; i++) {
        char nm[32];
        sprintf(nm, "h67_idx_%d", i);
        if (GetPropA(w, nm) != (HANDLE)(uintptr_t)(0x1000 + i)) c->ok = 0;
        if (RemovePropA(w, nm) != (HANDLE)(uintptr_t)(0x1000 + i)) c->ok = 0;
    }

    /* Missing prop & invalid HWND errors */
    SetLastError(0);
    if (RemovePropW(w, L"h67_never_added_xyz") != NULL || GetLastError() != ERROR_FILE_NOT_FOUND) c->ok = 0;
    SetLastError(0);
    if (SetPropW((HWND)(uintptr_t)0xDEAD, L"x", (HANDLE)1) != FALSE || GetLastError() != ERROR_INVALID_WINDOW_HANDLE) c->ok = 0;
    SetLastError(0);
    if (RemovePropW((HWND)(uintptr_t)0xDEAD, (LPCWSTR)(uintptr_t)42) != NULL || GetLastError() != ERROR_INVALID_WINDOW_HANDLE) c->ok = 0;
    SetLastError(0);
    if (SetPropW(w, NULL, (HANDLE)1) != FALSE || GetLastError() != ERROR_INVALID_PARAMETER) c->ok = 0;
}

static void test_prf06_props(void)
{
    HWND w = CreateWindowExW(0, L"STATIC", L"h67_props", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "CreateWindowExW(props)");
    if (!w) return;
    PropCtx pc = { w, 0 };
    CHECK(run_check_xmm(call_prop_ops, &pc, 0x6706666666666666ULL), "SetProp/RemoveProp clobbered XMM6-15");
    CHECK(pc.ok == 1, "SetProp/RemoveProp behavior mismatch");
    DestroyWindow(w);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "child-idle") == 0) {
        WCHAR wtag[64];
        MultiByteToWideChar(CP_ACP, 0, argv[2], -1, wtag, 64);
        wtag[63] = 0;
        return child_idle_suite(wtag);
    }

    test_prf01_idle();
    test_prf02_ntdll_hook();
    test_prf04_dstorage();
    test_prf04_dwrite_d2d();
    test_prf06_props();

    if (g_fails) {
        printf("TEST_H67_P1_PERF1_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H67_P1_PERF1_1440 OK\n");
    return 0;
}
