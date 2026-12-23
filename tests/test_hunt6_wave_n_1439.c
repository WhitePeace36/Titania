/*
 * test_hunt6_wave_n_1439.c — Hunt-6 Wave N regression tests:
 *  1. PEB StdHandles: direct guest write to PEB->ProcessParameters->StandardError/StandardOutput
 *     (and fresh ProcessParameters swap) preserved by GetStdHandle().
 *  2. CopyFileExW progress callback ABA: closing hSourceFile/hDestinationFile inside LPPROGRESS_ROUTINE
 *     and reusing the handle value for a new Event must not close the unrelated Event handle.
 *  3. TreeView large-tree (1000+ items) expand/collapse/scroll/sort/delete visible-order parity & fast query.
 *  4. ORPC cross-apartment call, STA teardown while call is pending, and TerminateThread on a blocked
 *     cross-apartment caller without stack Job UAF or a->users deadlock on STA CoUninitialize().
 *  5. ole32 StgOpenAsyncDocfileOnIFillLockBytes rejecting a forged guest IFillLockBytes cleanly
 *     (no private-IID downcast); there is no real one, as on Windows.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define CINTERFACE
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <initguid.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_failures = 0;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_failures++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. PEB StdHandles */

static void *read_peb(void)
{
    void *peb = NULL;
#if defined(__x86_64__)
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
#elif defined(__i386__)
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
#endif
    return peb;
}

static void test_peb_std_handles(void)
{
    uint8_t *peb = (uint8_t *)read_peb();
    CHECK(peb != NULL, "PEB non-null");
    if (!peb) return;

#if defined(__x86_64__)
    const size_t off_pp = 0x20;
    const size_t off_stderr = 0x30;
    const size_t off_stdout = 0x28;
#else
    const size_t off_pp = 0x10;
    const size_t off_stderr = 0x20;
    const size_t off_stdout = 0x1C;
#endif

    uint8_t *pp = *(uint8_t **)(peb + off_pp);
    CHECK(pp != NULL, "PEB->ProcessParameters non-null");
    if (!pp) return;

    HANDLE *slot_err = (HANDLE *)(pp + off_stderr);
    HANDLE *slot_out = (HANDLE *)(pp + off_stdout);
    HANDLE orig_err = *slot_err;
    HANDLE orig_out = *slot_out;

    /* Direct guest write to PEB->ProcessParameters->StandardError must be observed by GetStdHandle */
    HANDLE sentinel1 = (HANDLE)(ULONG_PTR)0x13579BD0u;
    *slot_err = sentinel1;
    HANDLE got_err = GetStdHandle(STD_ERROR_HANDLE);
    CHECK(got_err == sentinel1, "GetStdHandle(STD_ERROR_HANDLE) after direct PEB write: got=%p want=%p", got_err, sentinel1);
    CHECK(*slot_err == sentinel1, "PEB StandardError not clobbered: %p", *slot_err);

    /* Direct guest write to StandardOutput */
    HANDLE sentinel2 = (HANDLE)(ULONG_PTR)0x2468ACE0u;
    *slot_out = sentinel2;
    HANDLE got_out = GetStdHandle(STD_OUTPUT_HANDLE);
    CHECK(got_out == sentinel2, "GetStdHandle(STD_OUTPUT_HANDLE) after direct PEB write: got=%p want=%p", got_out, sentinel2);

    /* Restore original PEB slots */
    *slot_err = orig_err;
    *slot_out = orig_out;
    CHECK(GetStdHandle(STD_ERROR_HANDLE) == orig_err, "GetStdHandle restored orig_err");
    CHECK(GetStdHandle(STD_OUTPUT_HANDLE) == orig_out, "GetStdHandle restored orig_out");
}

/* ------------------------------------------------------------------ 2. CopyFileExW ABA */

typedef struct {
    int calls;
    int closed_dst;
    int reused_slot;
    HANDLE events[64];
    int n_events;
} CopyAbaCtx;

static DWORD WINAPI copy_aba_progress(
    LARGE_INTEGER total_size, LARGE_INTEGER total_xferred,
    LARGE_INTEGER stream_size, LARGE_INTEGER stream_xferred,
    DWORD stream_num, DWORD reason,
    HANDLE src_file, HANDLE dst_file, LPVOID data)
{
    (void)total_size; (void)total_xferred; (void)stream_size; (void)stream_xferred; (void)stream_num;
    CopyAbaCtx *ctx = (CopyAbaCtx *)data;
    ctx->calls++;
    if (reason == CALLBACK_STREAM_SWITCH && !ctx->closed_dst) {
        ctx->closed_dst = 1;
        /* Close both source & destination handles from inside the progress callback,
         * then allocate new Event handles to reuse the freed handle table slot(s). */
        HANDLE h1 = src_file, h2 = dst_file;
        CloseHandle(h1);
        CloseHandle(h2);
        for (int i = 0; i < 64; i++) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            if (!ev) break;
            ctx->events[ctx->n_events++] = ev;
            if (ev == h1 || ev == h2) ctx->reused_slot = 1;
        }
    }
    return PROGRESS_CONTINUE;
}

static void test_copyfileex_aba(void)
{
    WCHAR tmp_dir[MAX_PATH] = { 0 };
    WCHAR src[MAX_PATH] = { 0 }, dst[MAX_PATH] = { 0 };
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    if (!n) return;

    DWORD pid = GetCurrentProcessId();
    wsprintfW(src, L"%stt_waven_src_%lu.bin", tmp_dir, (unsigned long)pid);
    wsprintfW(dst, L"%stt_waven_dst_%lu.bin", tmp_dir, (unsigned long)pid);

    BYTE payload[4096];
    for (int i = 0; i < (int)sizeof(payload); i++) payload[i] = (BYTE)((i * 37 + 13) & 0xFF);

    HANDLE hf = CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create src file");
    DWORD written = 0;
    CHECK(WriteFile(hf, payload, sizeof(payload), &written, NULL) && written == sizeof(payload), "write src payload");
    CloseHandle(hf);

    CopyAbaCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    BOOL ok = CopyFileExW(src, dst, copy_aba_progress, &ctx, NULL, 0);
    CHECK(ok == TRUE, "CopyFileExW succeeded (err=%lu)", (unsigned long)GetLastError());
    CHECK(ctx.calls >= 1 && ctx.closed_dst == 1, "progress callback ran (calls=%d)", ctx.calls);
    CHECK(ctx.n_events == 64, "allocated 64 sentinel events (got %d)", ctx.n_events);

    /* Every single sentinel Event handle (including any that reused h1/h2) must still be valid! */
    int alive = 0;
    for (int i = 0; i < ctx.n_events; i++) {
        if (SetEvent(ctx.events[i]) && WaitForSingleObject(ctx.events[i], 0) == WAIT_OBJECT_0 && CloseHandle(ctx.events[i]))
            alive++;
    }
    CHECK(alive == ctx.n_events, "all %d sentinel events survived CopyFileExW cleanup without ABA close (alive=%d, reused=%d)",
          ctx.n_events, alive, ctx.reused_slot);

    /* Verify copied file contents match payload */
    BYTE check_buf[4096];
    memset(check_buf, 0, sizeof(check_buf));
    HANDLE hd = CreateFileW(dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "open copied dst");
    if (hd != INVALID_HANDLE_VALUE) {
        DWORD got = 0;
        CHECK(ReadFile(hd, check_buf, sizeof(check_buf), &got, NULL) && got == sizeof(payload), "read dst payload");
        CHECK(memcmp(check_buf, payload, sizeof(payload)) == 0, "copied payload exact match");
        CloseHandle(hd);
    }

    DeleteFileW(src);
    DeleteFileW(dst);
}

/* 2b. CopyFileW with non-TT_OBJ_FILE console devices (CONOUT$/CONIN$) must not leak handles */
static void test_copyfile_console_device_no_leak(void)
{
    WCHAR tmp_dir[MAX_PATH] = { 0 }, src[MAX_PATH] = { 0 }, dst[MAX_PATH] = { 0 };
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    if (!n || n >= MAX_PATH - 40) return;
    DWORD pid = GetCurrentProcessId();
    wsprintfW(src, L"%stt_waven_con_src_%lu.bin", tmp_dir, (unsigned long)pid);
    wsprintfW(dst, L"%stt_waven_con_dst_%lu.bin", tmp_dir, (unsigned long)pid);

    HANDLE hf = CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create console-copy src");
    DWORD w = 0;
    WriteFile(hf, "hello", 5, &w, NULL);
    CloseHandle(hf);

    /* Ensure CONOUT$ opens a TT_OBJ_CUSTOM console screen buffer on both tty and headless runners */
    HANDLE csb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                           NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(csb != INVALID_HANDLE_VALUE, "CreateConsoleScreenBuffer");
    if (csb != INVALID_HANDLE_VALUE) SetConsoleActiveScreenBuffer(csb);

    /* Warm up once so any lazy init handles are already allocated */
    CopyFileW(L"CONOUT$", dst, FALSE);
    CopyFileW(src, L"CONOUT$", FALSE);

    DWORD h_before = 0, h_after = 0;
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &h_before), "GetProcessHandleCount before");
    int fail_src = 0, fail_dst = 0;
    for (int i = 0; i < 32; i++) {
        if (!CopyFileW(L"CONOUT$", dst, FALSE) && GetLastError() == ERROR_ACCESS_DENIED) fail_src++;
        if (!CopyFileW(src, L"CONOUT$", FALSE) && GetLastError() == ERROR_ACCESS_DENIED) fail_dst++;
    }
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &h_after), "GetProcessHandleCount after");
    CHECK(fail_src == 32 && fail_dst == 32, "CONOUT$ CopyFileW src/dst failed with ERROR_ACCESS_DENIED (%d, %d)", fail_src, fail_dst);
    CHECK(h_after == h_before, "no handle leak on CONOUT$ CopyFileW (before=%lu after=%lu)",
          (unsigned long)h_before, (unsigned long)h_after);

    if (csb != INVALID_HANDLE_VALUE) CloseHandle(csb);
    DeleteFileW(src);
    DeleteFileW(dst);
}

/* ------------------------------------------------------------------ 3. TreeView visibility cache */

static void test_treeview_large_cache(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TREEVIEW_CLASSES };
    InitCommonControlsEx(&icc);

    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_POPUP | TVS_HASLINES | TVS_HASBUTTONS | TVS_LINESATROOT,
                              0, 0, 300, 400, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(tv != NULL, "CreateWindowExW SysTreeView32");
    if (!tv) return;

    enum { N_PARENTS = 20, N_KIDS = 50 };
    HTREEITEM parents[N_PARENTS];
    HTREEITEM kids[N_PARENTS][N_KIDS];

    SendMessageW(tv, WM_SETREDRAW, FALSE, 0);
    for (int p = 0; p < N_PARENTS; p++) {
        WCHAR buf[32];
        wsprintfW(buf, L"P%02d", p);
        TVINSERTSTRUCTW tvis;
        memset(&tvis, 0, sizeof(tvis));
        tvis.hParent = TVI_ROOT;
        tvis.hInsertAfter = TVI_LAST;
        tvis.item.mask = TVIF_TEXT;
        tvis.item.pszText = buf;
        parents[p] = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&tvis);
        for (int k = 0; k < N_KIDS; k++) {
            wsprintfW(buf, L"K%02d_%02d", p, N_KIDS - 1 - k);
            tvis.hParent = parents[p];
            tvis.hInsertAfter = TVI_LAST;
            tvis.item.pszText = buf;
            kids[p][k] = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&tvis);
        }
    }
    SendMessageW(tv, WM_SETREDRAW, TRUE, 0);
    CHECK((int)SendMessageW(tv, TVM_GETCOUNT, 0, 0) == N_PARENTS * (1 + N_KIDS), "1020 items inserted");

    /* Initially all parents collapsed: only 20 visible items */
    RECT rc;
    *(HTREEITEM *)&rc = kids[0][0];
    CHECK(SendMessageW(tv, TVM_GETITEMRECT, FALSE, (LPARAM)&rc) == FALSE, "collapsed child not visible");

    /* Expand all 20 parents -> 1020 visible items */
    for (int p = 0; p < N_PARENTS; p++)
        SendMessageW(tv, TVM_EXPAND, TVE_EXPAND, (LPARAM)parents[p]);

    /* Verify visible order and monotonic row Y coordinates across all 1020 items, and fast query time */
    DWORD t0 = GetTickCount();
    int ih = (int)SendMessageW(tv, TVM_GETITEMHEIGHT, 0, 0);
    CHECK(ih > 0, "item height > 0 (%d)", ih);

    HTREEITEM cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_FIRSTVISIBLE, 0);
    CHECK(cur == parents[0], "first visible is parents[0]");

    int vis_idx = 0;
    int rect_ok = 1;
    for (int p = 0; p < N_PARENTS; p++) {
        if (cur != parents[p]) rect_ok = 0;
        *(HTREEITEM *)&rc = parents[p];
        if (!SendMessageW(tv, TVM_GETITEMRECT, FALSE, (LPARAM)&rc) || rc.top != vis_idx * ih) rect_ok = 0;
        vis_idx++;
        cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_NEXTVISIBLE, (LPARAM)cur);
        for (int k = 0; k < N_KIDS; k++) {
            if (cur != kids[p][k]) rect_ok = 0;
            *(HTREEITEM *)&rc = kids[p][k];
            if (!SendMessageW(tv, TVM_GETITEMRECT, FALSE, (LPARAM)&rc) || rc.top != vis_idx * ih) rect_ok = 0;
            vis_idx++;
            cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_NEXTVISIBLE, (LPARAM)cur);
        }
    }
    DWORD elapsed = GetTickCount() - t0;
    CHECK(rect_ok && cur == NULL && vis_idx == 1020, "1020 visible items order + rects exact (vis_idx=%d)", vis_idx);
    CHECK(elapsed < 2000, "1020 cached TVM_GETITEMRECT queries fast (%lu ms)", (unsigned long)elapsed);

    /* Scroll to middle item via TVGN_FIRSTVISIBLE and verify TVGN_FIRSTVISIBLE returns it */
    CHECK(SendMessageW(tv, TVM_SELECTITEM, TVGN_FIRSTVISIBLE, (LPARAM)parents[10]) == TRUE, "scroll to parents[10]");
    HTREEITEM fv = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_FIRSTVISIBLE, 0);
    CHECK(fv == parents[10], "TVGN_FIRSTVISIBLE == parents[10]");

    /* Collapse parents[10]: its children vanish, parents[11] moves right after parents[10] */
    SendMessageW(tv, TVM_EXPAND, TVE_COLLAPSE, (LPARAM)parents[10]);
    *(HTREEITEM *)&rc = kids[10][0];
    CHECK(SendMessageW(tv, TVM_GETITEMRECT, FALSE, (LPARAM)&rc) == FALSE, "collapsed kids[10][0] hidden");
    RECT rc10, rc11;
    *(HTREEITEM *)&rc10 = parents[10];
    *(HTREEITEM *)&rc11 = parents[11];
    CHECK(SendMessageW(tv, TVM_GETITEMRECT, FALSE, (LPARAM)&rc10) &&
          SendMessageW(tv, TVM_GETITEMRECT, FALSE, (LPARAM)&rc11) &&
          rc11.top == rc10.top + ih,
          "parents[11] immediately follows collapsed parents[10] (rc10=%ld rc11=%ld ih=%d)", rc10.top, rc11.top, ih);

    /* Sort children of parents[0] (inserted in reverse K00_49..K00_00) and verify cache invalidated */
    SendMessageW(tv, TVM_SELECTITEM, TVGN_FIRSTVISIBLE, (LPARAM)parents[0]);
    CHECK(SendMessageW(tv, TVM_SORTCHILDREN, FALSE, (LPARAM)parents[0]) == TRUE, "TVM_SORTCHILDREN");
    RECT r_first, r_last;
    *(HTREEITEM *)&r_first = kids[0][N_KIDS - 1]; /* K00_00 */
    *(HTREEITEM *)&r_last = kids[0][0];           /* K00_49 */
    CHECK(SendMessageW(tv, TVM_GETITEMRECT, FALSE, (LPARAM)&r_first) &&
          SendMessageW(tv, TVM_GETITEMRECT, FALSE, (LPARAM)&r_last) &&
          r_first.top == ih && r_last.top == N_KIDS * ih,
          "sorted children visible cache updated (first=%ld last=%ld ih=%d)", r_first.top, r_last.top, ih);

    /* Delete parents[0] and verify parents[1] moves to row 0 */
    CHECK(SendMessageW(tv, TVM_DELETEITEM, 0, (LPARAM)parents[0]) == TRUE, "TVM_DELETEITEM parents[0]");
    RECT r1;
    *(HTREEITEM *)&r1 = parents[1];
    CHECK(SendMessageW(tv, TVM_GETITEMRECT, FALSE, (LPARAM)&r1) && r1.top == 0,
          "after delete parents[0], parents[1] is at top=0 (got %ld)", r1.top);

    DestroyWindow(tv);
}

/* 3b. TreeView reentrant mutation/destruction inside SetScrollInfo_ (WM_NCCALCSIZE) */
typedef struct {
    WNDPROC orig_proc;
    HTREEITEM items[64];
    int n_items;
    int armed;
    int fired;
    int destroy_mode;
} TvScrollReentry;

static LRESULT CALLBACK tv_scroll_reentry_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    TvScrollReentry *st = (TvScrollReentry *)(LONG_PTR)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    WNDPROC orig = st ? st->orig_proc : DefWindowProcW;
    if (st && st->armed && (msg == WM_NCCALCSIZE || msg == WM_NCPAINT)) {
        st->armed = 0;
        st->fired = 1;
        if (st->destroy_mode) {
            DestroyWindow(hwnd);
            return 0;
        }
        /* Delete 50 items mid-SetScrollInfo_ so previous vis_cache & lim become stale */
        for (int i = 10; i < st->n_items; i++) {
            SendMessageW(hwnd, TVM_DELETEITEM, 0, (LPARAM)st->items[i]);
            st->items[i] = NULL;
        }
    }
    return CallWindowProcW(orig, hwnd, msg, wp, lp);
}

static void test_treeview_scroll_reentrancy(void)
{
    for (int mode = 0; mode < 2; mode++) {
        HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_POPUP | WS_VISIBLE | TVS_HASBUTTONS | TVS_LINESATROOT,
                                  0, 0, 200, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(tv != NULL, "create reentrant treeview mode=%d", mode);
        if (!tv) continue;

        TvScrollReentry st;
        memset(&st, 0, sizeof(st));
        st.destroy_mode = mode;
        SetWindowLongPtrW(tv, GWLP_USERDATA, (LONG_PTR)&st);
        st.orig_proc = (WNDPROC)(LONG_PTR)SetWindowLongPtrW(tv, GWLP_WNDPROC, (LONG_PTR)tv_scroll_reentry_proc);

        /* Insert 1 parent with 60 children (collapsed -> fits without scrollbar) */
        TVINSERTSTRUCTW tvis;
        memset(&tvis, 0, sizeof(tvis));
        tvis.hParent = TVI_ROOT;
        tvis.hInsertAfter = TVI_LAST;
        tvis.item.mask = TVIF_TEXT;
        tvis.item.pszText = (LPWSTR)L"Root";
        HTREEITEM root = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&tvis);
        for (int i = 0; i < 60; i++) {
            WCHAR buf[32];
            wsprintfW(buf, L"Child_%02d", i);
            tvis.hParent = root;
            tvis.item.pszText = buf;
            st.items[st.n_items++] = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&tvis);
        }

        /* Arm subclass hook and expand root -> SetScrollInfo_ adds WS_VSCROLL -> synchronous WM_NCCALCSIZE */
        st.armed = 1;
        SendMessageW(tv, TVM_EXPAND, TVE_EXPAND, (LPARAM)root);
        CHECK(st.fired == 1, "SetScrollInfo_ reentrancy hook fired (mode=%d)", mode);

        if (mode == 0) {
            CHECK((int)SendMessageW(tv, TVM_GETCOUNT, 0, 0) == 11, "11 items remain after reentrant delete (got %d)",
                  (int)SendMessageW(tv, TVM_GETCOUNT, 0, 0));
            RECT rc;
            *(HTREEITEM *)&rc = st.items[9];
            CHECK(SendMessageW(tv, TVM_GETITEMRECT, FALSE, (LPARAM)&rc) == TRUE, "remaining item rect valid after reentrant delete");
            SetWindowLongPtrW(tv, GWLP_WNDPROC, (LONG_PTR)st.orig_proc);
            DestroyWindow(tv);
        } else {
            CHECK(!IsWindow(tv), "treeview destroyed cleanly mid-SetScrollInfo_");
        }
    }
}

/* ------------------------------------------------------------------ 4. ORPC cross-apt + STA teardown + TerminateThread */

typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    volatile DWORD last_call_tid;
    volatile LONG call_count;
} StaTestStream;

static HRESULT STDMETHODCALLTYPE sts_qi(IStream *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *out = iface;
        IStream_AddRef(iface);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE sts_addref(IStream *iface)
{
    StaTestStream *s = (StaTestStream *)iface;
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG STDMETHODCALLTYPE sts_release(IStream *iface)
{
    StaTestStream *s = (StaTestStream *)iface;
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (!r) free(s);
    return r;
}
static HRESULT STDMETHODCALLTYPE sts_read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    StaTestStream *s = (StaTestStream *)iface;
    s->last_call_tid = GetCurrentThreadId();
    InterlockedIncrement(&s->call_count);
    if (pv && cb) memset(pv, 0x5A, cb);
    if (pcbRead) *pcbRead = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sts_write(IStream *iface, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)iface; (void)pv;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sts_seek(IStream *iface, LARGE_INTEGER dlibMove, DWORD dwOrigin, ULARGE_INTEGER *plibNewPosition)
{
    (void)iface; (void)dlibMove; (void)dwOrigin;
    if (plibNewPosition) plibNewPosition->QuadPart = 0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sts_setsize(IStream *iface, ULARGE_INTEGER libNewSize) { (void)iface; (void)libNewSize; return S_OK; }
static HRESULT STDMETHODCALLTYPE sts_copyto(IStream *iface, IStream *pstm, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)iface; (void)pstm; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE sts_commit(IStream *iface, DWORD grfCommitFlags) { (void)iface; (void)grfCommitFlags; return S_OK; }
static HRESULT STDMETHODCALLTYPE sts_revert(IStream *iface) { (void)iface; return S_OK; }
static HRESULT STDMETHODCALLTYPE sts_lock(IStream *iface, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)iface; (void)o; (void)cb; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE sts_unlock(IStream *iface, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)iface; (void)o; (void)cb; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE sts_stat(IStream *iface, STATSTG *pstatstg, DWORD grfStatFlag)
{
    (void)iface; (void)grfStatFlag;
    if (!pstatstg) return E_POINTER;
    memset(pstatstg, 0, sizeof(*pstatstg));
    pstatstg->type = STGTY_STREAM;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sts_clone(IStream *iface, IStream **ppstm) { (void)iface; if (ppstm) *ppstm = NULL; return E_NOTIMPL; }

static IStreamVtbl g_sts_vtbl = {
    sts_qi, sts_addref, sts_release,
    sts_read, sts_write, sts_seek, sts_setsize,
    sts_copyto, sts_commit, sts_revert, sts_lock, sts_unlock, sts_stat, sts_clone
};

typedef struct {
    HANDLE ev_ready;
    HANDLE ev_stop_pump;
    HANDLE ev_uninit;
    HANDLE ev_done;
    IStream *marshal_stm;
    IStream *marshal_stm2;
    StaTestStream *obj;
    DWORD sta_tid;
    HRESULT marshal_hr;
} OrpcStaCtx;

static DWORD WINAPI orpc_sta_thread(void *param)
{
    OrpcStaCtx *c = (OrpcStaCtx *)param;
    c->sta_tid = GetCurrentThreadId();
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(hr)) { c->marshal_hr = hr; SetEvent(c->ev_ready); return 1; }

    StaTestStream *obj = (StaTestStream *)calloc(1, sizeof(StaTestStream));
    obj->lpVtbl = &g_sts_vtbl;
    obj->refs = 1;
    c->obj = obj;

    hr = CreateStreamOnHGlobal(NULL, TRUE, &c->marshal_stm);
    if (SUCCEEDED(hr))
        hr = CoMarshalInterface(c->marshal_stm, &IID_IStream, (IUnknown *)obj, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
    if (SUCCEEDED(hr)) {
        LARGE_INTEGER zero = { { 0, 0 } };
        IStream_Seek(c->marshal_stm, zero, STREAM_SEEK_SET, NULL);
        hr = CreateStreamOnHGlobal(NULL, TRUE, &c->marshal_stm2);
    }
    if (SUCCEEDED(hr)) {
        hr = CoMarshalInterface(c->marshal_stm2, &IID_IStream, (IUnknown *)obj, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
        if (SUCCEEDED(hr)) {
            LARGE_INTEGER zero = { { 0, 0 } };
            IStream_Seek(c->marshal_stm2, zero, STREAM_SEEK_SET, NULL);
        }
    }
    c->marshal_hr = hr;
    SetEvent(c->ev_ready);

    /* Phase 1: pump messages until main asks us to stop pumping */
    for (;;) {
        DWORD w = MsgWaitForMultipleObjects(1, &c->ev_stop_pump, FALSE, 5000, QS_ALLINPUT);
        if (w == WAIT_OBJECT_0) break;
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (w == WAIT_TIMEOUT) break;
    }

    /* Phase 2: stop pumping (so cross-apt call blocks in run_in), wait for uninit signal */
    WaitForSingleObject(c->ev_uninit, 5000);
    IStream_Release((IStream *)obj);
    CoUninitialize();
    SetEvent(c->ev_done);
    return 0;
}

typedef struct {
    IStream *marshal_stm;
    HANDLE ev_calling;
} VictimCtx;

static DWORD WINAPI orpc_victim_caller(void *param)
{
    VictimCtx *v = (VictimCtx *)param;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IStream *proxy = NULL;
    HRESULT hr = CoGetInterfaceAndReleaseStream(v->marshal_stm, &IID_IStream, (void **)&proxy);
    SetEvent(v->ev_calling);
    if (SUCCEEDED(hr) && proxy) {
        BYTE buf[16];
        ULONG got = 0;
        /* Blocks in ORPC run_in() because the STA stopped pumping */
        IStream_Read(proxy, buf, sizeof(buf), &got);
        IStream_Release(proxy);
    }
    CoUninitialize();
    return 0;
}

static void test_orpc_cross_apt_and_teardown(void)
{
    HRESULT hr_main = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr_main), "main CoInitializeEx(MTA): %#lx", (unsigned long)hr_main);

    OrpcStaCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.ev_stop_pump = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.ev_uninit = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);

    HANDLE h_sta = CreateThread(NULL, 0, orpc_sta_thread, &ctx, 0, NULL);
    CHECK(h_sta != NULL, "spawn STA thread");
    CHECK(WaitForSingleObject(ctx.ev_ready, 5000) == WAIT_OBJECT_0, "STA ready");
    CHECK(SUCCEEDED(ctx.marshal_hr) && ctx.marshal_stm && ctx.marshal_stm2, "marshal succeeded (%#lx)", (unsigned long)ctx.marshal_hr);

    if (SUCCEEDED(ctx.marshal_hr) && ctx.marshal_stm && ctx.marshal_stm2) {
        IStream *proxy = NULL;
        HRESULT hr = CoGetInterfaceAndReleaseStream(ctx.marshal_stm, &IID_IStream, (void **)&proxy);
        CHECK(SUCCEEDED(hr) && proxy != NULL, "unmarshal proxy in MTA (%#lx)", (unsigned long)hr);
        if (proxy) {
            BYTE buf[16];
            ULONG got = 0;
            hr = IStream_Read(proxy, buf, sizeof(buf), &got);
            CHECK(hr == S_OK && got == 16 && buf[0] == 0x5A, "cross-apt IStream::Read succeeded (%#lx)", (unsigned long)hr);
            CHECK(ctx.obj->last_call_tid == ctx.sta_tid && ctx.obj->call_count == 1,
                  "call executed on STA thread (got=%lu want=%lu)", (unsigned long)ctx.obj->last_call_tid, (unsigned long)ctx.sta_tid);

            /* Stop STA pumping so next cross-apt call blocks in run_in() */
            SetEvent(ctx.ev_stop_pump);
            Sleep(50);

            /* Spawn a victim caller that enters run_in() against the unpumped STA, then TerminateThread it */
            VictimCtx vctx = { ctx.marshal_stm2, CreateEventW(NULL, TRUE, FALSE, NULL) };
            HANDLE h_vic = CreateThread(NULL, 0, orpc_victim_caller, &vctx, 0, NULL);
            CHECK(h_vic != NULL, "spawn victim caller");
            WaitForSingleObject(vctx.ev_calling, 5000);
            Sleep(80); /* let victim enter blocked run_in() */
            CHECK(TerminateThread(h_vic, 0xDEAD) == TRUE, "TerminateThread victim blocked in ORPC call");
            WaitForSingleObject(h_vic, 3000);
            CloseHandle(h_vic);
            CloseHandle(vctx.ev_calling);

            /* Now ask STA to CoUninitialize() — must NOT deadlock on a->users or UAF victim's stack Job! */
            SetEvent(ctx.ev_uninit);
            DWORD dw = WaitForSingleObject(ctx.ev_done, 5000);
            CHECK(dw == WAIT_OBJECT_0, "STA CoUninitialize completed without a->users deadlock or UAF (dw=%lu)", (unsigned long)dw);

            /* Post-teardown call on proxy must fail with RPC_E_DISCONNECTED (or RPC error) cleanly */
            hr = IStream_Read(proxy, buf, sizeof(buf), &got);
            CHECK(FAILED(hr), "post-teardown call failed cleanly (%#lx)", (unsigned long)hr);
            IStream_Release(proxy);
        }
    } else {
        SetEvent(ctx.ev_stop_pump);
        SetEvent(ctx.ev_uninit);
    }

    if (h_sta) {
        WaitForSingleObject(h_sta, 5000);
        CloseHandle(h_sta);
    }
    CloseHandle(ctx.ev_ready);
    CloseHandle(ctx.ev_stop_pump);
    CloseHandle(ctx.ev_uninit);
    CloseHandle(ctx.ev_done);
    if (SUCCEEDED(hr_main)) CoUninitialize();
}

/* ------------------------------------------------------------------ 5. ole32_ole1 forged IFillLockBytes */

typedef struct {
    ILockBytesVtbl *lpVtbl;
    LONG refs;
    LONG qi_calls;
    LONG release_calls;
} ForgedLockBytes;

static HRESULT STDMETHODCALLTYPE flb_qi(ILockBytes *iface, REFIID riid, void **out)
{
    ForgedLockBytes *f = (ForgedLockBytes *)iface;
    if (!out) return E_POINTER;
    InterlockedIncrement(&f->qi_calls);
    /* Maliciously answer S_OK for ANY IID (including any hypothetical private IID) to prove
     * StgOpenAsyncDocfileOnIFillLockBytes does not ask for one. */
    (void)riid;
    *out = iface;
    InterlockedIncrement(&f->refs);
    return S_OK;
}
static ULONG STDMETHODCALLTYPE flb_addref(ILockBytes *iface)
{
    ForgedLockBytes *f = (ForgedLockBytes *)iface;
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG STDMETHODCALLTYPE flb_release(ILockBytes *iface)
{
    ForgedLockBytes *f = (ForgedLockBytes *)iface;
    InterlockedIncrement(&f->release_calls);
    return (ULONG)InterlockedDecrement(&f->refs);
}
static HRESULT STDMETHODCALLTYPE flb_readat(ILockBytes *iface, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcbRead)
{
    (void)iface; (void)off; (void)pv; (void)cb;
    if (pcbRead) *pcbRead = 0;
    return S_OK; /* 0-byte short header */
}
static HRESULT STDMETHODCALLTYPE flb_writeat(ILockBytes *iface, ULARGE_INTEGER off, const void *pv, ULONG cb, ULONG *pcbWritten)
{ (void)iface; (void)off; (void)pv; if (pcbWritten) *pcbWritten = cb; return S_OK; }
static HRESULT STDMETHODCALLTYPE flb_flush(ILockBytes *iface) { (void)iface; return S_OK; }
static HRESULT STDMETHODCALLTYPE flb_setsize(ILockBytes *iface, ULARGE_INTEGER cb) { (void)iface; (void)cb; return S_OK; }
static HRESULT STDMETHODCALLTYPE flb_lock(ILockBytes *iface, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)iface; (void)o; (void)cb; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE flb_unlock(ILockBytes *iface, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)iface; (void)o; (void)cb; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE flb_stat(ILockBytes *iface, STATSTG *ps, DWORD fl)
{
    (void)iface; (void)fl;
    if (!ps) return E_POINTER;
    memset(ps, 0, sizeof(*ps));
    ps->type = STGTY_LOCKBYTES;
    ps->cbSize.QuadPart = 0;
    return S_OK;
}

static ILockBytesVtbl g_forged_lb_vtbl = {
    flb_qi, flb_addref, flb_release,
    flb_readat, flb_writeat, flb_flush, flb_setsize, flb_lock, flb_unlock, flb_stat
};

static void test_ole32_forged_filllockbytes(void)
{
    HMODULE ole32 = GetModuleHandleW(L"ole32.dll");
    if (!ole32) ole32 = LoadLibraryW(L"ole32.dll");
    CHECK(ole32 != NULL, "ole32 loaded");
    if (!ole32) return;

    typedef HRESULT (WINAPI *open_async_t)(IUnknown *, DWORD, DWORD, IStorage **);
    typedef HRESULT (WINAPI *get_flb_t)(ILockBytes *, IUnknown **);
    open_async_t pOpenAsync = (open_async_t)(void *)GetProcAddress(ole32, "StgOpenAsyncDocfileOnIFillLockBytes");
    get_flb_t pGetFlb = (get_flb_t)(void *)GetProcAddress(ole32, "StgGetIFillLockBytesOnILockBytes");
    CHECK(pOpenAsync != NULL && pGetFlb != NULL, "resolved StgOpenAsyncDocfileOnIFillLockBytes & StgGetIFillLockBytesOnILockBytes");
    if (!pOpenAsync || !pGetFlb) return;

    /* 1) Forged guest IFillLockBytes must NOT be downcast or treated as Titania's FillLockBytes (no E_PENDING!) */
    ForgedLockBytes forged = { &g_forged_lb_vtbl, 1, 0, 0 };
    IStorage *stg = (IStorage *)(ULONG_PTR)0xDEADBEEF;
    HRESULT hr = pOpenAsync((IUnknown *)&forged, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == (HRESULT)0x800300FEu && stg == (IStorage *)(ULONG_PTR)0xDEADBEEF && forged.qi_calls == 0,   /* Windows 11, this line and sweep206 fill.*.object_says_S_OK_to_everything */
          "forged IFillLockBytes rejected cleanly without E_PENDING/downcast (hr=%#lx stg=%p)", (unsigned long)hr, (void *)stg);
    CHECK(forged.refs == 1, "forged IFillLockBytes refcount balanced (%ld)", forged.refs);

    /* 2) There is no real one: neither on an array nor on a file */
    IUnknown *real_flb = NULL;
    hr = pGetFlb((ILockBytes *)&forged, &real_flb);
    CHECK(hr == (HRESULT)0x800300FEu && real_flb == NULL, "StgGetIFillLockBytesOnILockBytes is not implemented (%#lx)", (unsigned long)hr);   /* Windows 11, test_hunt6_wave_n:733 */
    CHECK(forged.refs == 1 && forged.qi_calls == 0, "and keeps no reference (%ld)", forged.refs);   /* sweep206 fill.*.new_array */
    hr = pOpenAsync(real_flb, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == (HRESULT)0x800300FEu && stg == (IStorage *)(ULONG_PTR)0xDEADBEEF, "what it left opens nothing (hr=%#lx)", (unsigned long)hr);   /* fill.*.NULL_object */
    typedef HRESULT (WINAPI *on_file_t)(const WCHAR *, IUnknown **);
    on_file_t pOnFile = (on_file_t)(void *)GetProcAddress(ole32, "StgGetIFillLockBytesOnFile");
    WCHAR fill[MAX_PATH];
    GetTempPathW(MAX_PATH - 40, fill);
    lstrcatW(fill, L"hunt6_n_fill.bin");
    DeleteFileW(fill);
    hr = pOnFile ? pOnFile(fill, &real_flb) : E_FAIL;
    CHECK(hr == (HRESULT)0x800300FEu && real_flb == NULL, "StgGetIFillLockBytesOnFile is not implemented (%#lx)", (unsigned long)hr);   /* Windows 11, sweep166 new_file */
    CHECK(GetFileAttributesW(fill) == INVALID_FILE_ATTRIBUTES, "and makes no file");
}

int main(void)
{
    test_peb_std_handles();
    test_copyfileex_aba();
    test_copyfile_console_device_no_leak();
    test_treeview_large_cache();
    test_treeview_scroll_reentrancy();
    test_orpc_cross_apt_and_teardown();
    test_ole32_forged_filllockbytes();

    printf("test_hunt6_wave_n_1439: %d checks, %d failures\n", g_checks, g_failures);
    if (g_failures == 0) {
        printf("TEST_HUNT6_WAVE_N_1439 OK\n");
        return 0;
    }
    return 1;
}
