/*
 * wave_1119_win11_wineisms_wave3: Win11 26100 Wineism burn-down Wave 3 + tracked sibling fixes
 * - EnableScrollBar(non_sb, SB_CTL) returns FALSE leaving LastError untouched (user32:scroll:121)
 * - SetScrollInfo(SB_CTL, SIF_DISABLENOSCROLL) updates arrows without toggling WS_DISABLED (user32:scroll:658/680/684)
 * - SCROLLBAR WM_NCCREATE rejects cbWndExtra < sizeof(void*) and initializes state before WM_CREATE (user32:scroll:780/792)
 * - SHWriteDataBlockList returns E_FAIL on short IStream::Write (shlwapi:clist:374)
 * - SHLockShared refuses cross-process pid != GetCurrentProcessId() leaving LastError untouched (shlwapi:ordinal:528)
 * - NtReadFileScatter / NtWriteFileGather roundtrip + error paths (src/ntdll_syscalls_ext.cpp)
 * - RtlDoesFileExists_U / RtlSetCurrentDirectory_U concurrent thread-safe static init (src/rtl_path.cpp)
 * - Connected TCP NtReadFile aborted by closesocket completes with STATUS_CONNECTION_ABORTED 0xC0000241 (tests/afd.c:231)
 */
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <shlwapi.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); fails++; } \
} while (0)

/* ---- 1-3: Scrollbar tests ---- */

static WNDPROC g_sb_orig_proc;
static int g_saw_enable_arrows;

static LRESULT CALLBACK sb_sub_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CREATE && ((CREATESTRUCTA *)lp)->lpCreateParams)
        return DefWindowProcA(h, m, wp, lp);
    if (m == SBM_ENABLE_ARROWS)
        g_saw_enable_arrows++;
    return CallWindowProcA(g_sb_orig_proc, h, m, wp, lp);
}

static void test_scrollbar_win11(void)
{
    HINSTANCE inst = GetModuleHandleA(NULL);
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = inst;
    wc.lpszClassName = "W1119ScrollHost";
    CHECK(RegisterClassA(&wc) != 0, "RegisterClassA host");

    HWND host = CreateWindowExA(0, "W1119ScrollHost", "host", WS_OVERLAPPEDWINDOW,
                                0, 0, 200, 200, NULL, NULL, inst, NULL);
    CHECK(host != NULL, "CreateWindowExA host");
    HWND sb = CreateWindowExA(0, "SCROLLBAR", "", WS_CHILD | WS_VISIBLE | SBS_VERT,
                              0, 0, 20, 120, host, NULL, inst, NULL);
    CHECK(sb != NULL, "CreateWindowExA scrollbar");

    /* EnableScrollBar(non_sb, SB_CTL): returns FALSE, LastError untouched (Win11 26100) */
    SetLastError(0xdeadbeef);
    CHECK(!EnableScrollBar(host, SB_CTL, ESB_ENABLE_BOTH), "EnableScrollBar(host, SB_CTL, ENABLE) should fail");
    CHECK(GetLastError() == 0xdeadbeef, "EnableScrollBar(host, SB_CTL) gle=0x%lx", (unsigned long)GetLastError());

    SetLastError(0xdeadbeef);
    CHECK(!EnableScrollBar(host, SB_CTL, ESB_DISABLE_BOTH), "EnableScrollBar(host, SB_CTL, DISABLE) should fail");
    CHECK(GetLastError() == 0xdeadbeef, "EnableScrollBar(host, SB_CTL, DISABLE) gle=0x%lx", (unsigned long)GetLastError());

    /* Invalid HWND / invalid bar still set documented errors */
    SetLastError(0xdeadbeef);
    CHECK(!EnableScrollBar((HWND)(uintptr_t)0x7654, SB_CTL, ESB_ENABLE_BOTH) &&
          GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "invalid hwnd gle=%lu", (unsigned long)GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(!EnableScrollBar(host, 4, ESB_ENABLE_BOTH) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "invalid bar gle=%lu", (unsigned long)GetLastError());

    /* Hidden parent: SIF_DISABLENOSCROLL must not alter arrow flags or WS_DISABLED */
    CHECK(EnableScrollBar(sb, SB_CTL, ESB_DISABLE_BOTH) && !IsWindowEnabled(sb), "disable hidden sb");
    CHECK(EnableScrollBar(sb, SB_CTL, ESB_ENABLE_BOTH) && IsWindowEnabled(sb), "enable hidden sb");
    SCROLLINFO si = { sizeof si, SIF_POS | SIF_RANGE | SIF_PAGE | SIF_DISABLENOSCROLL, 100, 10, 100, 0, 0 };
    SetScrollInfo(sb, SB_CTL, &si, TRUE);
    CHECK(IsWindowEnabled(sb), "hidden sb stayed enabled after SIF_DISABLENOSCROLL");

    /* Visible parent: SetScrollInfo(SIF_DISABLENOSCROLL) changes arrows, never WS_DISABLED */
    ShowWindow(host, SW_SHOW);
    CHECK(IsWindowVisible(sb), "sb visible after ShowWindow(host)");

    CHECK(EnableScrollBar(sb, SB_CTL, ESB_DISABLE_BOTH) && !IsWindowEnabled(sb), "disable visible sb");

    si.nMin = 10; si.nMax = 100; si.nPage = 50; si.nPos = 0;
    SetScrollInfo(sb, SB_CTL, &si, FALSE);
    CHECK(!IsWindowEnabled(sb), "redraw=FALSE stays disabled");
    SetScrollInfo(sb, SB_CTL, &si, TRUE);
    CHECK(!IsWindowEnabled(sb), "Win11 26100: SetScrollInfo(SIF_DISABLENOSCROLL, TRUE) does not enable window");

    si.nPage = 100;
    SetScrollInfo(sb, SB_CTL, &si, TRUE);
    CHECK(!IsWindowEnabled(sb), "still disabled");

    CHECK(EnableScrollBar(sb, SB_CTL, ESB_ENABLE_BOTH) && IsWindowEnabled(sb), "EnableScrollBar enables window");

    SetScrollInfo(sb, SB_CTL, &si, TRUE);
    CHECK(IsWindowEnabled(sb), "Win11 26100: SetScrollInfo(SIF_DISABLENOSCROLL, TRUE) does not disable window");

    /* Arrows are already ESB_DISABLE_BOTH from SetScrollInfo above, so EnableScrollBar sees no change */
    CHECK(!EnableScrollBar(sb, SB_CTL, ESB_DISABLE_BOTH) && IsWindowEnabled(sb),
          "Win11 26100: EnableScrollBar(DISABLE_BOTH) after SIF_DISABLENOSCROLL is no-op");

    /* Subclass cbWndExtra & WM_NCCREATE */
    WNDCLASSEXA ci = { sizeof ci };
    CHECK(GetClassInfoExA(inst, "SCROLLBAR", &ci) && ci.lpfnWndProc != NULL, "GetClassInfoExA SCROLLBAR");
    g_sb_orig_proc = ci.lpfnWndProc;

    WNDCLASSA sub = { 0 };
    sub.hInstance = inst;
    sub.lpfnWndProc = sb_sub_proc;
    sub.cbWndExtra = ci.cbWndExtra + 3;
    sub.lpszClassName = "W1119ScrollSubOk";
    CHECK(RegisterClassA(&sub) != 0, "RegisterClassA W1119ScrollSubOk");

    HWND sub1 = CreateWindowExA(0, "W1119ScrollSubOk", "s1", WS_OVERLAPPEDWINDOW,
                                0, 0, 100, 100, NULL, NULL, inst, NULL);
    CHECK(sub1 != NULL, "subclass normal create");
    SCROLLBARINFO sbi = { sizeof sbi };
    CHECK(SendMessageA(sub1, SBM_GETSCROLLBARINFO, 0, (LPARAM)&sbi) == 1, "subclass SBM_GETSCROLLBARINFO");
    g_saw_enable_arrows = 0;
    CHECK(EnableScrollBar(sub1, SB_CTL, ESB_DISABLE_LTUP) && g_saw_enable_arrows == 1,
          "EnableScrollBar(SB_CTL) dispatches SBM_ENABLE_ARROWS");
    DestroyWindow(sub1);

    /* Skipping WM_CREATE still has scrollbar state because WM_NCCREATE initializes it (Win11 26100) */
    HWND sub_skip = CreateWindowExA(0, "W1119ScrollSubOk", "s2", WS_OVERLAPPEDWINDOW,
                                    0, 0, 100, 100, NULL, NULL, inst, (void *)1);
    CHECK(sub_skip != NULL, "subclass skip WM_CREATE create");
    memset(&sbi, 0, sizeof sbi); sbi.cbSize = sizeof sbi;
    CHECK(SendMessageA(sub_skip, SBM_GETSCROLLBARINFO, 0, (LPARAM)&sbi) == 1,
          "Win11 26100: scrollbar state initialized in WM_NCCREATE");
    DestroyWindow(sub_skip);

    /* Insufficient cbWndExtra aborts creation in WM_NCCREATE (Win11 26100, scroll.c:792) */
    sub.cbWndExtra = ci.cbWndExtra - 1;
    sub.lpszClassName = "W1119ScrollSubShort";
    CHECK(RegisterClassA(&sub) != 0, "RegisterClassA W1119ScrollSubShort");
    HWND sub_short = CreateWindowExA(0, "W1119ScrollSubShort", "s3", WS_OVERLAPPEDWINDOW,
                                     0, 0, 100, 100, NULL, NULL, inst, NULL);
    CHECK(sub_short == NULL, "Win11 26100: cbWndExtra < sizeof(void*) fails CreateWindowEx");
    if (sub_short) DestroyWindow(sub_short);

    DestroyWindow(sb);
    DestroyWindow(host);
}

/* ---- 4: SHWriteDataBlockList short write -> E_FAIL ---- */

typedef struct {
    IStream iface;
    int write_calls;
    BOOL short_write;
    BOOL fail_write;
} ShortWriteStream;

static HRESULT STDMETHODCALLTYPE sws_qi(IStream *s, REFIID riid, void **ppv) {
    (void)riid; *ppv = s; return S_OK;
}
static ULONG STDMETHODCALLTYPE sws_addref(IStream *s) { (void)s; return 2; }
static ULONG STDMETHODCALLTYPE sws_release(IStream *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE sws_read(IStream *s, void *pv, ULONG cb, ULONG *pcb) {
    (void)s; (void)pv; (void)cb; if (pcb) *pcb = 0; return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE sws_write(IStream *s, const void *pv, ULONG cb, ULONG *pcb) {
    ShortWriteStream *self = (ShortWriteStream *)s;
    (void)pv;
    self->write_calls++;
    if (self->fail_write) return STG_E_ACCESSDENIED;
    if (pcb) *pcb = self->short_write ? 0 : cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sws_seek(IStream *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *np) {
    (void)s; (void)m; (void)o; (void)np; return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE sws_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE sws_copyto(IStream *s, IStream *t, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) {
    (void)s; (void)t; (void)cb; (void)r; (void)w; return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE sws_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE sws_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE sws_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) {
    (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE sws_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) {
    (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE sws_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE sws_clone(IStream *s, IStream **p) { (void)s; (void)p; return E_NOTIMPL; }

static IStreamVtbl g_sws_vtbl = {
    sws_qi, sws_addref, sws_release, sws_read, sws_write, sws_seek,
    sws_setsize, sws_copyto, sws_commit, sws_revert, sws_lock, sws_unlock, sws_stat, sws_clone
};

typedef struct { DWORD cbSize; DWORD dwSignature; DWORD data; } MyDataBlock;

static void test_shlwapi_win11(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "LoadLibraryA shlwapi");
    if (!shl) return;

    typedef BOOL (WINAPI *add_db_t)(void **, const void *);
    typedef void (WINAPI *free_db_t)(void *);
    typedef HRESULT (WINAPI *write_db_t)(IStream *, void *);
    typedef HANDLE (WINAPI *alloc_sh_t)(const void *, DWORD, DWORD);
    typedef void *(WINAPI *lock_sh_t)(HANDLE, DWORD);
    typedef BOOL (WINAPI *unlock_sh_t)(void *);
    typedef BOOL (WINAPI *free_sh_t)(HANDLE, DWORD);

    add_db_t pAdd = (add_db_t)GetProcAddress(shl, (LPCSTR)20);
    free_db_t pFreeDb = (free_db_t)GetProcAddress(shl, (LPCSTR)19);
    write_db_t pWriteDb = (write_db_t)GetProcAddress(shl, (LPCSTR)17);
    alloc_sh_t pAlloc = (alloc_sh_t)GetProcAddress(shl, "SHAllocShared");
    lock_sh_t pLock = (lock_sh_t)GetProcAddress(shl, "SHLockShared");
    unlock_sh_t pUnlock = (unlock_sh_t)GetProcAddress(shl, "SHUnlockShared");
    free_sh_t pFree = (free_sh_t)GetProcAddress(shl, "SHFreeShared");
    CHECK(pAdd && pFreeDb && pWriteDb && pAlloc && pLock && pUnlock && pFree, "shlwapi exports");
    if (!pAdd || !pFreeDb || !pWriteDb || !pAlloc || !pLock || !pUnlock || !pFree) return;

    void *list = NULL;
    MyDataBlock blk = { sizeof blk, 0x1234, 0x5678 };
    CHECK(pAdd(&list, &blk) && list != NULL, "SHAddDataBlock");

    ShortWriteStream stm = { { &g_sws_vtbl }, 0, TRUE, FALSE };
    HRESULT hr = pWriteDb(&stm.iface, list);
    CHECK(hr == E_FAIL && stm.write_calls == 1,
          "SHWriteDataBlockList short write hr=0x%08lx calls=%d (expected E_FAIL, 1)", (unsigned long)hr, stm.write_calls);

    stm.write_calls = 0; stm.short_write = TRUE; stm.fail_write = FALSE;
    hr = pWriteDb(&stm.iface, NULL);
    CHECK(hr == E_FAIL && stm.write_calls == 1,
          "SHWriteDataBlockList(NULL) short terminator hr=0x%08lx", (unsigned long)hr);

    stm.write_calls = 0; stm.short_write = FALSE; stm.fail_write = FALSE;
    hr = pWriteDb(&stm.iface, list);
    CHECK(hr == S_OK && stm.write_calls == 2, "SHWriteDataBlockList normal hr=0x%08lx calls=%d", (unsigned long)hr, stm.write_calls);

    CHECK(pWriteDb(NULL, list) == E_INVALIDARG, "SHWriteDataBlockList(NULL stream)");
    pFreeDb(list);

    /* SHLockShared: own PID succeeds, cross-process PID refused with LastError untouched */
    DWORD pid = GetCurrentProcessId();
    DWORD remote_pid = (pid == 4) ? 8 : 4;
    DWORD payload = 0xCAFEBABEu;
    HANDLE hm = pAlloc(&payload, sizeof payload, pid);
    CHECK(hm != NULL, "SHAllocShared");
    if (hm) {
        DWORD *p = (DWORD *)pLock(hm, pid);
        CHECK(p != NULL && *p == 0xCAFEBABEu, "SHLockShared own pid");
        if (p) CHECK(pUnlock(p), "SHUnlockShared");

        SetLastError(0xdeadbeef);
        void *rp = pLock(hm, remote_pid);
        CHECK(rp == NULL && GetLastError() == 0xdeadbeef,
              "SHLockShared cross-process refused: ptr=%p gle=0x%lx", rp, (unsigned long)GetLastError());

        SetLastError(0xdeadbeef);
        CHECK(pLock(NULL, pid) == NULL && GetLastError() == 0xdeadbeef, "SHLockShared(NULL) keeps gle");
        CHECK(pFree(hm, pid), "SHFreeShared");
    }
}

/* ---- 5a: NtReadFileScatter / NtWriteFileGather ---- */

typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } MY_IOSB;
typedef union { void *Buffer; ULONGLONG Alignment; } MY_FILE_SEG;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } MY_USTR;

static void test_scatter_gather(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (NTAPI *sg_t)(HANDLE, HANDLE, void *, void *, MY_IOSB *, MY_FILE_SEG *, ULONG, const LARGE_INTEGER *, const ULONG *);
    sg_t pGather = (sg_t)GetProcAddress(nt, "NtWriteFileGather");
    sg_t pScatter = (sg_t)GetProcAddress(nt, "NtReadFileScatter");
    CHECK(pGather && pScatter, "NtWriteFileGather/NtReadFileScatter");
    if (!pGather || !pScatter) return;

    char dir[MAX_PATH], path[MAX_PATH + 64];
    GetTempPathA(MAX_PATH, dir);
    snprintf(path, sizeof path, "%sw1119_sg_%lu.bin", dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA sg");
    if (hf == INVALID_HANDLE_VALUE) return;

    BYTE *wbuf = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *rbuf = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(wbuf && rbuf, "VirtualAlloc sg");
    if (wbuf && rbuf) {
        memset(wbuf, 0x5A, 4096);
        memset(wbuf + 4096, 0xA5, 4096);
        MY_FILE_SEG wseg[3] = { 0 };
        wseg[0].Alignment = (ULONGLONG)(uintptr_t)(wbuf + 4096);
        wseg[1].Alignment = (ULONGLONG)(uintptr_t)wbuf;
        LARGE_INTEGER off = { { 0, 0 } };
        MY_IOSB io = { { -1 }, 0 };
        LONG st = pGather(hf, NULL, NULL, NULL, &io, wseg, 8192, &off, NULL);
        CHECK(st == 0 && io.Information == 8192, "NtWriteFileGather st=0x%lx info=%lu", (unsigned long)st, (unsigned long)io.Information);

        MY_FILE_SEG rseg[3] = { 0 };
        rseg[0].Alignment = (ULONGLONG)(uintptr_t)rbuf;
        rseg[1].Alignment = (ULONGLONG)(uintptr_t)(rbuf + 4096);
        io.Status = -1; io.Information = 0;
        st = pScatter(hf, NULL, NULL, NULL, &io, rseg, 8192, &off, NULL);
        CHECK(st == 0 && io.Information == 8192, "NtReadFileScatter st=0x%lx info=%lu", (unsigned long)st, (unsigned long)io.Information);
        CHECK(rbuf[0] == 0xA5 && rbuf[4095] == 0xA5 && rbuf[4096] == 0x5A && rbuf[8191] == 0x5A, "scatter/gather data");

        /* Misaligned buffer rejected */
        rseg[0].Alignment = (ULONGLONG)(uintptr_t)(rbuf + 1);
        st = pScatter(hf, NULL, NULL, NULL, &io, rseg, 4096, &off, NULL);
        CHECK(st == (LONG)0xC000000Du /* STATUS_INVALID_PARAMETER */, "misaligned st=0x%lx", (unsigned long)st);
    }
    if (wbuf) VirtualFree(wbuf, 0, MEM_RELEASE);
    if (rbuf) VirtualFree(rbuf, 0, MEM_RELEASE);
    CloseHandle(hf);
    DeleteFileA(path);
}

/* ---- 5b: RtlDoesFileExists_U / RtlSetCurrentDirectory_U ---- */

typedef BOOLEAN (NTAPI *rtl_exists_t)(const WCHAR *);
typedef LONG (NTAPI *rtl_setcwd_t)(const MY_USTR *);
static rtl_exists_t g_pExists;
static WCHAR g_existing_path[MAX_PATH];

static DWORD WINAPI rtl_exists_worker(void *arg)
{
    (void)arg;
    for (int i = 0; i < 32; i++) {
        if (!g_pExists(g_existing_path)) return 1;
        if (g_pExists(L"C:\\nonexistent_w1119_path_xyz")) return 2;
    }
    return 0;
}

static void test_rtl_path(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    g_pExists = (rtl_exists_t)GetProcAddress(nt, "RtlDoesFileExists_U");
    rtl_setcwd_t pSetCwd = (rtl_setcwd_t)GetProcAddress(nt, "RtlSetCurrentDirectory_U");
    CHECK(g_pExists && pSetCwd, "RtlDoesFileExists_U/RtlSetCurrentDirectory_U");
    if (!g_pExists || !pSetCwd) return;

    WCHAR orig[MAX_PATH], tmp[MAX_PATH];
    DWORD orig_n = GetCurrentDirectoryW(MAX_PATH, orig);
    DWORD tmp_n = GetTempPathW(MAX_PATH, tmp);
    CHECK(orig_n > 0 && tmp_n > 0, "GetCurrentDirectoryW/GetTempPathW");
    lstrcpynW(g_existing_path, tmp, MAX_PATH);

    HANDLE th[2] = {
        CreateThread(NULL, 0, rtl_exists_worker, NULL, 0, NULL),
        CreateThread(NULL, 0, rtl_exists_worker, NULL, 0, NULL)
    };
    for (int i = 0; i < 2; i++) {
        CHECK(th[i] != NULL, "CreateThread rtl");
        if (th[i]) {
            DWORD ec = 99;
            WaitForSingleObject(th[i], 5000);
            GetExitCodeThread(th[i], &ec);
            CHECK(ec == 0, "rtl_exists_worker %d ec=%lu", i, (unsigned long)ec);
            CloseHandle(th[i]);
        }
    }
    CHECK(!g_pExists(NULL) && !g_pExists(L""), "RtlDoesFileExists_U NULL/empty");

    MY_USTR u_tmp = { (USHORT)(lstrlenW(tmp) * 2), (USHORT)((lstrlenW(tmp) + 1) * 2), tmp };
    MY_USTR u_orig = { (USHORT)(orig_n * 2), (USHORT)((orig_n + 1) * 2), orig };
    WCHAR bad_dir[] = L"C:\\nonexistent_w1119_dir_xyz";
    MY_USTR u_bad = { (USHORT)(lstrlenW(bad_dir) * 2), (USHORT)((lstrlenW(bad_dir) + 1) * 2), bad_dir };
    CHECK(pSetCwd(&u_bad) == (LONG)0xC000003Au /* STATUS_OBJECT_PATH_NOT_FOUND */, "RtlSetCurrentDirectory_U bad");
    CHECK(pSetCwd(&u_tmp) == 0, "RtlSetCurrentDirectory_U tmp");
    CHECK(pSetCwd(&u_orig) == 0, "RtlSetCurrentDirectory_U restore");
}

/* ---- 5c: Connected TCP NtReadFile aborted by closesocket -> STATUS_CONNECTION_ABORTED ---- */

static void test_tcp_close_aborted(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (NTAPI *nt_read_t)(HANDLE, HANDLE, void *, void *, MY_IOSB *, void *, ULONG, const LARGE_INTEGER *, const ULONG *);
    nt_read_t pRead = (nt_read_t)GetProcAddress(nt, "NtReadFile");
    CHECK(pRead != NULL, "NtReadFile");
    if (!pRead) return;

    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { 0 };
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int sl = sizeof sa;
    CHECK(l != INVALID_SOCKET && bind(l, (struct sockaddr *)&sa, sizeof sa) == 0 &&
          listen(l, 2) == 0 && getsockname(l, (struct sockaddr *)&sa, &sl) == 0, "listen");

    SOCKET c = WSASocketA(AF_INET, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(c != INVALID_SOCKET && connect(c, (struct sockaddr *)&sa, sizeof sa) == 0, "connect");
    SOCKET s = accept(l, NULL, NULL);
    CHECK(s != INVALID_SOCKET, "accept");
    closesocket(l);

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    MY_IOSB io = { { 0 }, 0 };
    char buf[16];
    /* without an offset: refused at once, the event stays as it is (Windows 11 26100: own-tests, x64 and x86) */
    LONG st = pRead((HANDLE)c, ev, NULL, NULL, &io, buf, sizeof buf, NULL, NULL);
    CHECK(st == (LONG)0xC000000D && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "NtReadFile without an offset st=0x%lx", (unsigned long)st);
    const LARGE_INTEGER zero = { 0 };   /* as ReadFile with an OVERLAPPED */
    st = pRead((HANDLE)c, ev, NULL, NULL, &io, buf, sizeof buf, &zero, NULL);
    CHECK(st == 0x103 /* STATUS_PENDING */, "NtReadFile pending st=0x%lx", (unsigned long)st);
    closesocket(c);
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 &&
          io.Status == (LONG)0xC0000241 /* STATUS_CONNECTION_ABORTED */,
          "closesocket tcp NtReadFile status=0x%lx", (unsigned long)io.Status);
    CloseHandle(ev);
    closesocket(s);
    WSACleanup();
}

int main(void)
{
    test_scrollbar_win11();
    test_shlwapi_win11();
    test_scatter_gather();
    test_rtl_path();
    test_tcp_close_aborted();
    if (fails) return 1;
    puts("WAVE_1119 OK");
    return 0;
}
