/*
 * Regression tests for Bug Hunt 83 Domain 1 Part A (w1440-h83-p0-dlk1):
 *   - H83-DLK-01 (P0): oledrag.cpp OfferData::GetData snapshots/pins StoredMed under lock_ and runs dup_medium_dnd off-lock
 *   - H83-DLK-02 (P0): mmio.cpp send_locked unlocks m->mu before snap_undo; flush_buf/fill_buf use hoisted off-lock io_undo
 *   - H83-DLK-04 (P0): opengl.cpp tt_gl_window_destroyed hoists dw_undo before gl_lock
 *   - H83-DLK-06 (P1): winmm_mci.cpp hoists MciSlots off UnwindLock(cmd_lock) across all MCI operations
 *   - H83-DLK-07 (P1): msvfw32.cpp DrawDibDraw hoists in_hdr_box/out_hdr_box/draw_refs off UnwindLock(op_mtx)
 *   - H83-DLK-08 (P1) + H83-WSI-06 #2 (P1): d2d1_target.cpp & d2d1_effect_render.cpp off-FLock UnwindUndo/Release + fault-safe rt_probe_opt/rt_get_factory/rt_create_bitmap_pub
 *   - H83-DLK-09 (P1): quartz.cpp SetDefaultSyncSource / SetSyncSource hoist snap off UnwindLock(lock_)
 *   - H83-DLK-10 (P1): dshow_base.cpp Run/Pause & dshow_classes.cpp PullSplitterFilter::open_reader off-lock CallRefs & IAsyncReader::Release
 *   - H83-DLK-11 (P1): audio.cpp tt_audio_ensure_mmdevices_registry -> sync_endpoint_registry reuses hoisted busy_u off UnwindLock(mu)
 *   - H83-DLK-12 (P1): kernel32_p3_ext.cpp mailslot & pipe.cpp tt_pipe_enum use tt::mmap_unflocked (immediate OFD lock drop on SIGKILL)
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define CINTERFACE
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <mmsystem.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1_1.h>
typedef struct ID2D1Image ID2D1Image;
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static void *g_jb[5];
static volatile int g_jump_armed = 0;

static __attribute__((noinline)) int run_with_bare_jump(void (*fn)(void *), void *arg)
{
    if (!__builtin_setjmp(g_jb)) {
        fn(arg);
        g_jump_armed = 0;
        return 0;
    }
    g_jump_armed = 0;
    return 1;
}

static BOOL CALLBACK enum_jump_cb(HWND hwnd, LPARAM lp)
{
    (void)hwnd; (void)lp;
    if (g_jump_armed) {
        g_jump_armed = 0;
        __builtin_longjmp(g_jb, 1);
    }
    return FALSE;
}

static void call_enum_windows(void *arg)
{
    (void)arg;
    EnumWindows(enum_jump_cb, 0);
}

static void leave_stale_undo(void)
{
    HWND hw = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 4, 4, NULL, NULL, NULL, NULL);
    g_jump_armed = 1;
    (void)run_with_bare_jump(call_enum_windows, NULL);
    if (hw) DestroyWindow(hw);
}

/* =========================================================================
 * 1. H83-DLK-01: oledrag OfferData::GetData off-lock dup_medium_dnd + concurrent SetData
 * ========================================================================= */
typedef int (WINAPI *PFN_InjectDrag)(int op, HWND hw, int x, int y, const char *items, DWORD allowed, char *mime_out);

typedef struct {
    IDropTarget iface;
    LONG refs;
    IDataObject *captured;
} Dlk01Target;

static HRESULT WINAPI dlk01_qi(IDropTarget *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDropTarget)) {
        *out = This;
        InterlockedIncrement(&((Dlk01Target *)This)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dlk01_addref(IDropTarget *This) { return (ULONG)InterlockedIncrement(&((Dlk01Target *)This)->refs); }
static ULONG WINAPI dlk01_release(IDropTarget *This) { return (ULONG)InterlockedDecrement(&((Dlk01Target *)This)->refs); }
static HRESULT WINAPI dlk01_enter(IDropTarget *This, IDataObject *d, DWORD keys, POINTL pt, DWORD *eff)
{
    (void)keys; (void)pt;
    Dlk01Target *t = (Dlk01Target *)This;
    if (!t->captured && d) {
        IDataObject_AddRef(d);
        t->captured = d;
    }
    if (eff) *eff = DROPEFFECT_COPY;
    return S_OK;
}
static HRESULT WINAPI dlk01_over(IDropTarget *This, DWORD keys, POINTL pt, DWORD *eff)
{
    (void)This; (void)keys; (void)pt;
    if (eff) *eff = DROPEFFECT_COPY;
    return S_OK;
}
static HRESULT WINAPI dlk01_leave(IDropTarget *This) { (void)This; return S_OK; }
static HRESULT WINAPI dlk01_drop(IDropTarget *This, IDataObject *d, DWORD keys, POINTL pt, DWORD *eff)
{
    (void)This; (void)d; (void)keys; (void)pt;
    if (eff) *eff = DROPEFFECT_COPY;
    return S_OK;
}
static IDropTargetVtbl g_dlk01_vtbl = {
    dlk01_qi, dlk01_addref, dlk01_release, dlk01_enter, dlk01_over, dlk01_leave, dlk01_drop
};

static volatile LONG g_dlk01_stop = 0;
static IDataObject *g_dlk01_obj = NULL;

static DWORD WINAPI dlk01_setter_thread(LPVOID arg)
{
    (void)arg;
    FORMATETC fe = { CF_ENHMETAFILE, NULL, DVASPECT_CONTENT, -1, TYMED_ENHMF };
    while (!InterlockedCompareExchange(&g_dlk01_stop, 0, 0)) {
        HDC emfdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        if (!emfdc) break;
        Rectangle(emfdc, 0, 0, 8, 8);
        HENHMETAFILE hemf = CloseEnhMetaFile(emfdc);
        if (!hemf) break;
        STGMEDIUM sm;
        memset(&sm, 0, sizeof(sm));
        sm.tymed = TYMED_ENHMF;
        sm.hEnhMetaFile = hemf;
        HRESULT hr = IDataObject_SetData(g_dlk01_obj, &fe, &sm, TRUE);
        if (FAILED(hr)) DeleteEnhMetaFile(hemf);
    }
    return 0;
}

static void test_h83_dlk_01_oledrag(void)
{
    PFN_InjectDrag inject = (PFN_InjectDrag)(void *)GetProcAddress(GetModuleHandleW(L"ole32.dll"), "TitaniaInjectDrag");
    if (!inject) return;
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.lpszClassName = L"H83Dlk01Drag";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"H83Dlk01Drag", L"d", WS_POPUP | WS_VISIBLE, 10, 10, 80, 80, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "H83-DLK-01 CreateWindow failed");
    if (!hw) return;

    Dlk01Target tgt;
    memset(&tgt, 0, sizeof(tgt));
    tgt.iface.lpVtbl = &g_dlk01_vtbl;
    tgt.refs = 1;
    CHECK(RegisterDragDrop(hw, &tgt.iface) == S_OK, "H83-DLK-01 RegisterDragDrop failed");

    if (inject(4, hw, 0, 0, NULL, 0, NULL) != -2) {
        static const char items[] = "text/plain;charset=utf-8\0hello\0\0";
        inject(0, hw, 20, 20, items, DROPEFFECT_COPY, NULL);
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        inject(2, hw, 0, 0, NULL, 0, NULL);
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }

        CHECK(tgt.captured != NULL, "H83-DLK-01 OfferData not captured");
        if (tgt.captured) {
            FORMATETC fe = { CF_ENHMETAFILE, NULL, DVASPECT_CONTENT, -1, TYMED_ENHMF };
            HDC emfdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
            Rectangle(emfdc, 0, 0, 16, 16);
            HENHMETAFILE hemf = CloseEnhMetaFile(emfdc);
            STGMEDIUM sm;
            memset(&sm, 0, sizeof(sm));
            sm.tymed = TYMED_ENHMF;
            sm.hEnhMetaFile = hemf;
            HRESULT hr = IDataObject_SetData(tgt.captured, &fe, &sm, TRUE);
            CHECK(hr == S_OK, "H83-DLK-01 SetData(TYMED_ENHMF) hr=0x%lx", (unsigned long)hr);

            /* Race GetData (with stale undo) against concurrent SetData replacing StoredMed */
            g_dlk01_obj = tgt.captured;
            g_dlk01_stop = 0;
            HANDLE th = CreateThread(NULL, 0, dlk01_setter_thread, NULL, 0, NULL);
            for (int i = 0; i < 40; i++) {
                if ((i & 7) == 0) leave_stale_undo();
                STGMEDIUM out;
                memset(&out, 0, sizeof(out));
                hr = IDataObject_GetData(tgt.captured, &fe, &out);
                CHECK(hr == S_OK && out.tymed == TYMED_ENHMF && out.hEnhMetaFile != NULL,
                      "H83-DLK-01 GetData(TYMED_ENHMF) iter=%d hr=0x%lx", i, (unsigned long)hr);
                if (hr == S_OK) ReleaseStgMedium(&out);
            }
            InterlockedExchange(&g_dlk01_stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            IDataObject_Release(tgt.captured);
        }
    }
    RevokeDragDrop(hw);
    DestroyWindow(hw);
}

/* =========================================================================
 * 2. H83-DLK-02: mmio send_locked / flush_buf / fill_buf off-lock UnwindUndo
 * ========================================================================= */
static BYTE g_mmio_store[256];
static LONG g_mmio_pos = 0;
static LONG g_mmio_len = 64;
static volatile int g_mmio_reenter_ok = 0;
static volatile int g_mmio_do_jump = 0;
static HMMIO g_mmio_active_h = NULL;

static LRESULT CALLBACK dlk02_ioproc(LPSTR lpmmioinfo, UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    LPMMIOINFO mi = (LPMMIOINFO)lpmmioinfo;
    switch (uMsg) {
    case MMIOM_OPEN:
        g_mmio_pos = 0;
        mi->lDiskOffset = 0;
        return 0;
    case MMIOM_CLOSE:
        return 0;
    case MMIOM_SEEK: {
        LONG off = (LONG)lParam1;
        int org = (int)lParam2;
        LONG np = (org == SEEK_SET) ? off : (org == SEEK_CUR) ? (g_mmio_pos + off) : (g_mmio_len + off);
        if (np < 0) np = 0;
        if (np > (LONG)sizeof(g_mmio_store)) np = (LONG)sizeof(g_mmio_store);
        g_mmio_pos = np;
        mi->lDiskOffset = np;
        return np;
    }
    case MMIOM_READ: {
        LONG n = (LONG)lParam2;
        if (g_mmio_do_jump && g_jump_armed) {
            g_jump_armed = 0;
            __builtin_longjmp(g_jb, 1);
        }
        if (g_mmio_active_h) {
            MMIOINFO info;
            memset(&info, 0, sizeof(info));
            if (mmioGetInfo(g_mmio_active_h, &info, 0) == 0) g_mmio_reenter_ok = 1;
        }
        if (n < 0) return -1;
        LONG avail = g_mmio_len - g_mmio_pos;
        if (avail < 0) avail = 0;
        if (n > avail) n = avail;
        if (n > 0) memcpy((void *)lParam1, g_mmio_store + g_mmio_pos, (size_t)n);
        g_mmio_pos += n;
        mi->lDiskOffset = g_mmio_pos;
        return n;
    }
    case MMIOM_WRITE:
    case MMIOM_WRITEFLUSH: {
        LONG n = (LONG)lParam2;
        if (g_mmio_do_jump && g_jump_armed) {
            g_jump_armed = 0;
            __builtin_longjmp(g_jb, 1);
        }
        if (n < 0 || g_mmio_pos + n > (LONG)sizeof(g_mmio_store)) return -1;
        if (n > 0) memcpy(g_mmio_store + g_mmio_pos, (const void *)lParam1, (size_t)n);
        g_mmio_pos += n;
        if (g_mmio_pos > g_mmio_len) g_mmio_len = g_mmio_pos;
        mi->lDiskOffset = g_mmio_pos;
        return n;
    }
    case MMIOM_USER + 7:
        if (g_mmio_do_jump && g_jump_armed) {
            g_jump_armed = 0;
            __builtin_longjmp(g_jb, 1);
        }
        return lParam1 + lParam2;
    default:
        return 0;
    }
}

static void call_mmio_flush_jump(void *arg)
{
    mmioFlush((HMMIO)arg, 0);
}
static void call_mmio_send_jump(void *arg)
{
    mmioSendMessage((HMMIO)arg, MMIOM_USER + 7, 1, 2);
}

static void test_h83_dlk_02_mmio(void)
{
    FOURCC fcc = mmioFOURCC('H', '8', '3', 'M');
    LPMMIOPROC prev = mmioInstallIOProcW(fcc, dlk02_ioproc, MMIO_INSTALLPROC);
    CHECK(prev != NULL, "H83-DLK-02 mmioInstallIOProcW failed");

    memset(g_mmio_store, 0x5A, sizeof(g_mmio_store));
    g_mmio_pos = 0;
    g_mmio_len = 64;
    g_mmio_reenter_ok = 0;
    g_mmio_do_jump = 0;

    MMIOINFO mi;
    memset(&mi, 0, sizeof(mi));
    mi.fccIOProc = fcc;
    HMMIO h = mmioOpenW(NULL, &mi, MMIO_READWRITE | MMIO_ALLOCBUF);
    CHECK(h != NULL, "H83-DLK-02 mmioOpenW failed");
    if (!h) { mmioInstallIOProcW(fcc, NULL, MMIO_REMOVEPROC); return; }
    g_mmio_active_h = h;

    /* Set a 32-byte buffer and make it dirty via mmioAdvance/mmioSetInfo */
    CHECK(mmioSetBuffer(h, NULL, 32, 0) == 0, "H83-DLK-02 mmioSetBuffer failed");
    MMIOINFO info;
    memset(&info, 0, sizeof(info));
    CHECK(mmioGetInfo(h, &info, 0) == 0 && info.pchBuffer != NULL, "H83-DLK-02 mmioGetInfo failed");
    memcpy(info.pchNext, "HELLO_H83_DLK_02", 16);
    info.pchNext += 16;
    info.dwFlags |= MMIO_DIRTY;
    CHECK(mmioSetInfo(h, &info, 0) == 0, "H83-DLK-02 mmioSetInfo failed");

    /* Stale undo before flush_buf + send_locked (MMIO_EMPTYBUF empties buffer so mmioRead exercises fill_buf) */
    leave_stale_undo();
    CHECK(mmioFlush(h, MMIO_EMPTYBUF) == 0, "H83-DLK-02 mmioFlush failed");
    CHECK(memcmp(g_mmio_store, "HELLO_H83_DLK_02", 16) == 0, "H83-DLK-02 flushed data mismatch");

    /* Stale undo before fill_buf + re-entrant mmioGetInfo inside MMIOM_READ */
    leave_stale_undo();
    CHECK(mmioSeek(h, 0, SEEK_SET) == 0, "H83-DLK-02 mmioSeek(0) failed");
    char rbuf[24] = { 0 };
    CHECK(mmioRead(h, rbuf, 16) == 16 && memcmp(rbuf, "HELLO_H83_DLK_02", 16) == 0,
          "H83-DLK-02 mmioRead after flush failed");
    CHECK(g_mmio_reenter_ok == 1, "H83-DLK-02 re-entrant mmioGetInfo in MMIOM_READ failed");

    /* Stale undo before mmioSendMessage (send_locked) */
    leave_stale_undo();
    CHECK(mmioSendMessage(h, MMIOM_USER + 7, 19, 23) == 42, "H83-DLK-02 mmioSendMessage failed");

    /* Longjmp out of MMIOM_WRITEFLUSH & MMIOM_USER: m->mu must stay unlocked, subsequent calls must succeed */
    CHECK(mmioGetInfo(h, &info, 0) == 0, "H83-DLK-02 mmioGetInfo(2) failed");
    info.pchNext = info.pchBuffer + 8;
    info.dwFlags |= MMIO_DIRTY;
    CHECK(mmioSetInfo(h, &info, 0) == 0, "H83-DLK-02 mmioSetInfo(2) failed");

    g_mmio_do_jump = 1;
    g_jump_armed = 1;
    CHECK(run_with_bare_jump(call_mmio_flush_jump, h) == 1, "H83-DLK-02 flush longjmp did not trigger");
    g_jump_armed = 1;
    CHECK(run_with_bare_jump(call_mmio_send_jump, h) == 1, "H83-DLK-02 send longjmp did not trigger");
    g_mmio_do_jump = 0;

    /* Must NOT deadlock on m->mu after longjmp */
    CHECK(mmioSendMessage(h, MMIOM_USER + 7, 5, 6) == 11, "H83-DLK-02 post-longjmp mmioSendMessage failed");
    CHECK(mmioFlush(h, 0) == 0, "H83-DLK-02 post-longjmp mmioFlush failed");

    g_mmio_active_h = NULL;
    CHECK(mmioClose(h, 0) == 0, "H83-DLK-02 mmioClose failed");
    mmioInstallIOProcW(fcc, NULL, MMIO_REMOVEPROC);
}

/* =========================================================================
 * 3. H83-DLK-04: opengl tt_gl_window_destroyed off-lock dw_undo
 * ========================================================================= */
static void test_h83_dlk_04_opengl(void)
{
    HWND hw = CreateWindowExW(0, L"STATIC", L"gl", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "H83-DLK-04 CreateWindow failed");
    if (!hw) return;
    leave_stale_undo();
    CHECK(DestroyWindow(hw), "H83-DLK-04 DestroyWindow failed");
}

/* =========================================================================
 * 4. H83-DLK-06: winmm_mci hoisted MciSlots off UnwindLock(cmd_lock)
 * ========================================================================= */
static void test_h83_dlk_06_mci(void)
{
    /* Exercise MCI_OPEN, MCI_SYSINFO, MCI_INFO, MCI_ALL_DEVICE_ID, MCI_CLOSE, mciGetDeviceIDW after stale undo */
    leave_stale_undo();
    MCI_OPEN_PARMSW op;
    memset(&op, 0, sizeof(op));
    op.lpstrDeviceType = L"waveaudio";
    op.lpstrElementName = L"";
    op.lpstrAlias = L"h83_mci_dev";
    MCIERROR err = mciSendCommandW(0, MCI_OPEN, MCI_OPEN_TYPE | MCI_OPEN_ELEMENT | MCI_OPEN_ALIAS, (DWORD_PTR)&op);
    CHECK(err == 0 && op.wDeviceID != 0, "H83-DLK-06 MCI_OPEN err=%u", (unsigned)err);
    if (err == 0) {
        leave_stale_undo();
        CHECK(mciGetDeviceIDW(L"h83_mci_dev") == op.wDeviceID, "H83-DLK-06 mciGetDeviceIDW mismatch");

        leave_stale_undo();
        WCHAR sbuf[64] = { 0 };
        MCI_SYSINFO_PARMSW sp;
        memset(&sp, 0, sizeof(sp));
        sp.lpstrReturn = sbuf;
        sp.dwRetSize = 64;
        sp.dwNumber = 1;
        err = mciSendCommandW(MCI_ALL_DEVICE_ID, MCI_SYSINFO, MCI_SYSINFO_NAME | MCI_SYSINFO_OPEN, (DWORD_PTR)&sp);
        CHECK(err == 0 && sbuf[0] != 0, "H83-DLK-06 MCI_SYSINFO err=%u", (unsigned)err);

        leave_stale_undo();
        WCHAR ibuf[64] = { 0 };
        MCI_INFO_PARMSW ip;
        memset(&ip, 0, sizeof(ip));
        ip.lpstrReturn = ibuf;
        ip.dwRetSize = 64;
        err = mciSendCommandW(op.wDeviceID, MCI_INFO, MCI_INFO_PRODUCT, (DWORD_PTR)&ip);
        CHECK(err == 0 && ibuf[0] != 0, "H83-DLK-06 MCI_INFO err=%u", (unsigned)err);

        leave_stale_undo();
        err = mciSendCommandW(MCI_ALL_DEVICE_ID, MCI_STOP, 0, 0);
        CHECK(err == 0, "H83-DLK-06 MCI_STOP all err=%u", (unsigned)err);

        leave_stale_undo();
        err = mciSendCommandW(MCI_ALL_DEVICE_ID, MCI_CLOSE, 0, 0);
        CHECK(err == 0, "H83-DLK-06 MCI_CLOSE all err=%u", (unsigned)err);
    }

    /* mciSendStringW path (open / info / close all) */
    leave_stale_undo();
    WCHAR ret[128] = { 0 };
    err = mciSendStringW(L"open new type waveaudio alias h83_str_dev", ret, 128, NULL);
    CHECK(err == 0, "H83-DLK-06 mciSendStringW(open) err=%u", (unsigned)err);
    if (err == 0) {
        leave_stale_undo();
        err = mciSendStringW(L"info h83_str_dev product", ret, 128, NULL);
        CHECK(err == 0 && ret[0] != 0, "H83-DLK-06 mciSendStringW(info) err=%u", (unsigned)err);
        leave_stale_undo();
        err = mciSendStringW(L"close all", NULL, 0, NULL);
        CHECK(err == 0, "H83-DLK-06 mciSendStringW(close all) err=%u", (unsigned)err);
    }
}

/* =========================================================================
 * 5. H83-DLK-07: msvfw32 DrawDibDraw hoisted BoxVec/CallRefs
 * ========================================================================= */
static void test_h83_dlk_07_msvfw32(void)
{
    HMODULE hm = LoadLibraryW(L"msvfw32.dll");
    CHECK(hm != NULL, "H83-DLK-07 LoadLibrary(msvfw32.dll) failed");
    if (!hm) return;
    typedef HANDLE (WINAPI *PFN_DrawDibOpen)(void);
    typedef BOOL (WINAPI *PFN_DrawDibClose)(HANDLE);
    typedef BOOL (WINAPI *PFN_DrawDibDraw)(HANDLE, HDC, int, int, int, int, LPBITMAPINFOHEADER, LPVOID, int, int, int, int, UINT);
    PFN_DrawDibOpen pOpen = (PFN_DrawDibOpen)(void *)GetProcAddress(hm, "DrawDibOpen");
    PFN_DrawDibClose pClose = (PFN_DrawDibClose)(void *)GetProcAddress(hm, "DrawDibClose");
    PFN_DrawDibDraw pDraw = (PFN_DrawDibDraw)(void *)GetProcAddress(hm, "DrawDibDraw");
    CHECK(pOpen && pClose && pDraw, "H83-DLK-07 missing DrawDib exports");
    if (!pOpen || !pClose || !pDraw) return;

    HANDLE hdd = pOpen();
    CHECK(hdd != NULL, "H83-DLK-07 DrawDibOpen failed");
    if (!hdd) return;

    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP hbm = CreateCompatibleBitmap(hdc, 16, 16);
    HGDIOBJ old = SelectObject(hdc, hbm);

    BITMAPINFOHEADER bi;
    memset(&bi, 0, sizeof(bi));
    bi.biSize = sizeof(bi);
    bi.biWidth = 16;
    bi.biHeight = 16;
    bi.biPlanes = 1;
    bi.biBitCount = 32;
    bi.biCompression = BI_RGB;
    bi.biSizeImage = 16 * 16 * 4;
    DWORD px[16 * 16];
    for (int i = 0; i < 256; i++) px[i] = 0xFF336699u;

    leave_stale_undo();
    BOOL ok = pDraw(hdd, hdc, 0, 0, 16, 16, &bi, px, 0, 0, 16, 16, 0);
    CHECK(ok, "H83-DLK-07 DrawDibDraw failed");

    leave_stale_undo();
    ok = pDraw(hdd, hdc, 0, 0, 16, 16, NULL, NULL, 0, 0, 16, 16, 0x0002 /* DDF_UPDATE */);
    CHECK(ok, "H83-DLK-07 DrawDibDraw(DDF_UPDATE) failed");

    /* Faulting lpBits must return FALSE cleanly without host crash or op_mtx leak */
    ok = pDraw(hdd, hdc, 0, 0, 16, 16, &bi, (LPVOID)(uintptr_t)0x1000, 0, 0, 16, 16, 0);
    CHECK(!ok, "H83-DLK-07 DrawDibDraw(bad lpBits) unexpectedly succeeded");

    SelectObject(hdc, old);
    DeleteObject(hbm);
    DeleteDC(hdc);
    pClose(hdd);
}

/* =========================================================================
 * 6. H83-DLK-08 + H83-WSI-06 #2: D2D1 MT factory FLock + fault-safe probes
 * ========================================================================= */
static void test_h83_dlk_08_d2d1(void)
{
    HMODULE hd2d = LoadLibraryW(L"d2d1.dll");
    CHECK(hd2d != NULL, "H83-DLK-08 LoadLibrary(d2d1.dll) failed");
    if (!hd2d) return;
    typedef HRESULT (WINAPI *PFN_D2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    PFN_D2D1CreateFactory pCreate = (PFN_D2D1CreateFactory)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "H83-DLK-08 missing D2D1CreateFactory");
    if (!pCreate) return;

    static const GUID kIID_ID2D1Factory1 = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa,0x1d,0x14,0xba,0x40,0x1c,0xfa,0x1f } };
    ID2D1Factory1 *fac = NULL;
    HRESULT hr = pCreate(D2D1_FACTORY_TYPE_MULTI_THREADED, &kIID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "H83-DLK-08 D2D1CreateFactory(MT) hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    /* Reserve a NOACCESS page to test H83-WSI-06 #2 fault-safe peeks/pokes */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "H83-WSI-06 VirtualAlloc(PAGE_NOACCESS) failed");

    D2D1_RENDER_TARGET_PROPERTIES props;
    memset(&props, 0, sizeof(props));
    props.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
    props.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    props.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    ID2D1DCRenderTarget *dcrt = NULL;
    hr = ID2D1Factory_CreateDCRenderTarget((ID2D1Factory *)fac, &props, &dcrt);
    if (SUCCEEDED(hr) && dcrt) {
        /* H83-WSI-06 #2: rt_get_factory, rt_create_bitmap_pub, rt_probe_opt with PAGE_NOACCESS */
        if (noacc) {
            ID2D1DCRenderTarget_GetFactory(dcrt, (ID2D1Factory **)noacc);
            ID2D1Factory *got_fac = NULL;
            ID2D1DCRenderTarget_GetFactory(dcrt, &got_fac);
            CHECK(got_fac != NULL, "H83-WSI-06 GetFactory valid out failed");
            if (got_fac) IUnknown_Release((IUnknown *)got_fac);

            D2D1_SIZE_U bsz = { 4, 4 };
            ID2D1Bitmap *bmp = (ID2D1Bitmap *)(uintptr_t)0xdead;
            D2D1_BITMAP_PROPERTIES bprops;
            memset(&bprops, 0, sizeof(bprops));
            bprops.pixelFormat = props.pixelFormat;
            bprops.dpiX = 96.f; bprops.dpiY = 96.f;
            hr = ID2D1DCRenderTarget_CreateBitmap(dcrt, bsz, NULL, 0, &bprops, (ID2D1Bitmap **)noacc);
            CHECK(hr == E_POINTER, "H83-WSI-06 CreateBitmap(noacc out) hr=0x%lx", (unsigned long)hr);
            hr = ID2D1DCRenderTarget_CreateBitmap(dcrt, bsz, NULL, 0, (const D2D1_BITMAP_PROPERTIES *)noacc, &bmp);
            CHECK(hr == E_INVALIDARG && bmp == NULL, "H83-WSI-06 CreateBitmap(noacc props) hr=0x%lx bmp=%p", (unsigned long)hr, (void *)bmp);
        }

        HDC hdc = CreateCompatibleDC(NULL);
        HBITMAP hbm = CreateCompatibleBitmap(hdc, 32, 32);
        HGDIOBJ old = SelectObject(hdc, hbm);
        RECT rc = { 0, 0, 32, 32 };
        if (SUCCEEDED(ID2D1DCRenderTarget_BindDC(dcrt, hdc, &rc))) {
            ID2D1SolidColorBrush *br = NULL;
            D2D1_COLOR_F col = { 0.25f, 0.5f, 0.75f, 1.f };
            if (SUCCEEDED(ID2D1DCRenderTarget_CreateSolidColorBrush(dcrt, &col, NULL, &br)) && br) {
                /* H83-DLK-08: begin_draw_dc_wic, PushLayer/PopLayer (unwind_layer), end_draw_active + readback */
                leave_stale_undo();
                ID2D1DCRenderTarget_BeginDraw(dcrt);
                if (noacc) {
                    /* rt_probe_opt with PAGE_NOACCESS must not crash host */
                    ID2D1DCRenderTarget_FillRectangle(dcrt, (const D2D1_RECT_F *)noacc, (ID2D1Brush *)br);
                }
                ID2D1Layer *layer = NULL;
                if (SUCCEEDED(ID2D1DCRenderTarget_CreateLayer(dcrt, NULL, &layer)) && layer) {
                    D2D1_LAYER_PARAMETERS lp;
                    memset(&lp, 0, sizeof(lp));
                    lp.contentBounds = (D2D1_RECT_F){ 0.f, 0.f, 32.f, 32.f };
                    lp.maskAntialiasMode = D2D1_ANTIALIAS_MODE_PER_PRIMITIVE;
                    lp.maskTransform = (D2D1_MATRIX_3X2_F){ 1.f, 0.f, 0.f, 1.f, 0.f, 0.f };
                    lp.opacity = 0.5f;
                    leave_stale_undo();
                    ID2D1DCRenderTarget_PushLayer(dcrt, &lp, layer);
                    D2D1_RECT_F r = { 2.f, 2.f, 30.f, 30.f };
                    ID2D1DCRenderTarget_FillRectangle(dcrt, &r, (ID2D1Brush *)br);
                    leave_stale_undo();
                    ID2D1DCRenderTarget_PopLayer(dcrt);
                    IUnknown_Release((IUnknown *)layer);
                }
                leave_stale_undo();
                D2D1_TAG t1 = 0, t2 = 0;
                (void)ID2D1DCRenderTarget_EndDraw(dcrt, &t1, &t2);
                /* Second clean draw pass must succeed after error reset in BeginDraw */
                leave_stale_undo();
                ID2D1DCRenderTarget_BeginDraw(dcrt);
                D2D1_RECT_F r = { 1.f, 1.f, 16.f, 16.f };
                ID2D1DCRenderTarget_FillRectangle(dcrt, &r, (ID2D1Brush *)br);
                HRESULT ehr = ID2D1DCRenderTarget_EndDraw(dcrt, &t1, &t2);
                CHECK(SUCCEEDED(ehr), "H83-DLK-08 DCRenderTarget EndDraw(2) hr=0x%lx", (unsigned long)ehr);
                IUnknown_Release((IUnknown *)br);
            }
        }
        SelectObject(hdc, old);
        DeleteObject(hbm);
        DeleteDC(hdc);
        IUnknown_Release((IUnknown *)dcrt);
    }

    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);

    /* H83-DLK-08: effect_render under MT FLock after leave_stale_undo() (dynamic d3d11.dll for nogpu sandboxes) */
    {
        HMODULE hd3d11 = LoadLibraryW(L"d3d11.dll");
        typedef HRESULT (WINAPI *PFN_D3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                                        const D3D_FEATURE_LEVEL *, UINT, UINT,
                                                        ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
        PFN_D3D11CreateDevice pD3D11Create = hd3d11 ? (PFN_D3D11CreateDevice)(void *)GetProcAddress(hd3d11, "D3D11CreateDevice") : NULL;
        ID3D11Device *d3d_dev = NULL;
        ID3D11DeviceContext *d3d_ctx = NULL;
        D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
        HRESULT dhr = pD3D11Create
            ? pD3D11Create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                           &fl, 1, D3D11_SDK_VERSION, &d3d_dev, NULL, &d3d_ctx)
            : E_FAIL;
        if (SUCCEEDED(dhr) && d3d_dev) {
            static const GUID kIID_IDXGIDevice = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c,0x32,0x88,0xfd,0x5f,0x44,0xc8,0x4c } };
            static const GUID kCLSID_Flood     = { 0x61c23c20, 0xae69, 0x4d8e, { 0x94,0xcf,0x50,0x07,0x8d,0xf6,0x38,0xf2 } };
            IDXGIDevice *dxgi = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)d3d_dev, &kIID_IDXGIDevice, (void **)&dxgi)) && dxgi) {
                ID2D1Device *d2d_dev = NULL;
                if (SUCCEEDED(ID2D1Factory1_CreateDevice(fac, dxgi, &d2d_dev)) && d2d_dev) {
                    ID2D1DeviceContext *dc = NULL;
                    if (SUCCEEDED(ID2D1Device_CreateDeviceContext(d2d_dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc)) && dc) {
                        D2D1_BITMAP_PROPERTIES1 bp;
                        memset(&bp, 0, sizeof(bp));
                        bp.pixelFormat = props.pixelFormat;
                        bp.dpiX = 96.f; bp.dpiY = 96.f;
                        bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
                        D2D1_SIZE_U tsz = { 16, 16 };
                        ID2D1Bitmap1 *tgt = NULL;
                        if (SUCCEEDED(dc->lpVtbl->CreateBitmap(dc, tsz, NULL, 0, &bp, &tgt)) && tgt) {
                            dc->lpVtbl->SetTarget(dc, (ID2D1Image *)tgt);
                            ID2D1Effect *fx = NULL;
                            HRESULT fxhr = dc->lpVtbl->CreateEffect(dc, &kCLSID_Flood, &fx);
                            CHECK(SUCCEEDED(fxhr) && fx != NULL, "H83-DLK-08 CreateEffect(Flood) hr=0x%lx", (unsigned long)fxhr);
                            if (SUCCEEDED(fxhr) && fx) {
                                void **fx_vt = *(void ***)fx;
                                void (WINAPI *get_out)(ID2D1Effect *, ID2D1Image **) = (void (WINAPI *)(ID2D1Effect *, ID2D1Image **))fx_vt[18];
                                ID2D1Image *fx_out = NULL;
                                get_out(fx, &fx_out);
                                if (fx_out) {
                                    leave_stale_undo();
                                    ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                                    D2D1_POINT_2F org = { 0.f, 0.f };
                                    D2D1_RECT_F rc = { 0.f, 0.f, 16.f, 16.f };
                                    leave_stale_undo();
                                    dc->lpVtbl->DrawImage(dc, fx_out, &org, &rc,
                                                          D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                                    HRESULT ehr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                                    CHECK(SUCCEEDED(ehr), "H83-DLK-08 DeviceContext DrawImage(Flood) EndDraw hr=0x%lx", (unsigned long)ehr);
                                    IUnknown_Release((IUnknown *)fx_out);
                                }
                                IUnknown_Release((IUnknown *)fx);
                            }
                            dc->lpVtbl->SetTarget(dc, NULL);
                            IUnknown_Release((IUnknown *)tgt);
                        }
                        IUnknown_Release((IUnknown *)dc);
                    }
                    IUnknown_Release((IUnknown *)d2d_dev);
                }
                IUnknown_Release((IUnknown *)dxgi);
            }
            if (d3d_ctx) IUnknown_Release((IUnknown *)d3d_ctx);
            IUnknown_Release((IUnknown *)d3d_dev);
        }
    }

    IUnknown_Release((IUnknown *)fac);
}

/* =========================================================================
 * 7. H83-DLK-09: quartz SetDefaultSyncSource / SetSyncSource off-lock BoxVec
 * ========================================================================= */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddFilter)(void *, void *, LPCWSTR);
    HRESULT (WINAPI *RemoveFilter)(void *, void *);
    HRESULT (WINAPI *EnumFilters)(void *, void **);
    HRESULT (WINAPI *FindFilterByName)(void *, LPCWSTR, void **);
    HRESULT (WINAPI *ConnectDirect)(void *, void *, void *, const void *);
    HRESULT (WINAPI *Reconnect)(void *, void *);
    HRESULT (WINAPI *Disconnect)(void *, void *);
    HRESULT (WINAPI *SetDefaultSyncSource)(void *);
} IFG_Vtbl;
typedef struct { const IFG_Vtbl *lpVtbl; } IFG_Obj;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Run)(void *, LONGLONG);
    HRESULT (WINAPI *GetState)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(void *, void *);
    HRESULT (WINAPI *GetSyncSource)(void *, void **);
    HRESULT (WINAPI *EnumPins)(void *, void **);
    HRESULT (WINAPI *FindPin)(void *, LPCWSTR, void **);
} IBF_Vtbl;
typedef struct { const IBF_Vtbl *lpVtbl; } IBF_Obj;

static void test_h83_dlk_09_quartz(void)
{
    static const GUID kCLSID_FilterGraph = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
    static const GUID kIID_IFilterGraph  = { 0x56a8689f, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
    static const GUID kIID_IMediaFilter  = { 0x56a86899, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };

    IFG_Obj *fg = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph, (void **)&fg);
    CHECK(hr == S_OK && fg != NULL, "H83-DLK-09 CoCreateInstance(FilterGraph) hr=0x%lx", (unsigned long)hr);
    if (!fg) return;

    leave_stale_undo();
    hr = fg->lpVtbl->SetDefaultSyncSource(fg);
    CHECK(hr == S_OK, "H83-DLK-09 SetDefaultSyncSource hr=0x%lx", (unsigned long)hr);

    IBF_Obj *mf = NULL;
    hr = fg->lpVtbl->QueryInterface(fg, &kIID_IMediaFilter, (void **)&mf);
    CHECK(hr == S_OK && mf != NULL, "H83-DLK-09 QI(IMediaFilter) hr=0x%lx", (unsigned long)hr);
    if (mf) {
        void *clk = NULL;
        hr = mf->lpVtbl->GetSyncSource(mf, &clk);
        CHECK(hr == S_OK && clk != NULL, "H83-DLK-09 GetSyncSource hr=0x%lx", (unsigned long)hr);
        leave_stale_undo();
        hr = mf->lpVtbl->SetSyncSource(mf, NULL);
        CHECK(hr == S_OK, "H83-DLK-09 SetSyncSource(NULL) hr=0x%lx", (unsigned long)hr);
        if (clk) {
            leave_stale_undo();
            hr = mf->lpVtbl->SetSyncSource(mf, clk);
            CHECK(hr == S_OK, "H83-DLK-09 SetSyncSource(clk) hr=0x%lx", (unsigned long)hr);
            IUnknown_Release((IUnknown *)clk);
        }
        mf->lpVtbl->Release(mf);
    }
    fg->lpVtbl->Release(fg);
}

/* =========================================================================
 * 8. H83-DLK-10: dshow BaseFilter::Run -> pause_locked + PullSplitterFilter::open_reader off-lock
 * ========================================================================= */
typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MT_T;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Connect)(void *, void *, const AM_MT_T *);
    HRESULT (WINAPI *ReceiveConnection)(void *, void *, const AM_MT_T *);
    HRESULT (WINAPI *Disconnect)(void *);
    HRESULT (WINAPI *ConnectedTo)(void *, void **);
    HRESULT (WINAPI *ConnectionMediaType)(void *, AM_MT_T *);
    HRESULT (WINAPI *QueryPinInfo)(void *, void *);
    HRESULT (WINAPI *QueryDirection)(void *, int *);
    HRESULT (WINAPI *QueryId)(void *, LPWSTR *);
    HRESULT (WINAPI *QueryAccept)(void *, const AM_MT_T *);
    HRESULT (WINAPI *EnumMediaTypes)(void *, void **);
    HRESULT (WINAPI *QueryInternalConnections)(void *, void **, ULONG *);
    HRESULT (WINAPI *EndOfStream)(void *);
    HRESULT (WINAPI *BeginFlush)(void *);
    HRESULT (WINAPI *EndFlush)(void *);
    HRESULT (WINAPI *NewSegment)(void *, LONGLONG, LONGLONG, double);
} IPIN_Vtbl;
typedef struct { const IPIN_Vtbl *lpVtbl; } IPIN_Obj;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *RequestAllocator)(void *, void *, void *, void **);
    HRESULT (WINAPI *Request)(void *, void *, DWORD_PTR);
    HRESULT (WINAPI *WaitForNext)(void *, DWORD, void **, DWORD_PTR *);
    HRESULT (WINAPI *SyncReadAligned)(void *, void *);
    HRESULT (WINAPI *SyncRead)(void *, LONGLONG, LONG, BYTE *);
    HRESULT (WINAPI *Length)(void *, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *BeginFlush)(void *);
    HRESULT (WINAPI *EndFlush)(void *);
} IAR_Vtbl;

typedef struct {
    const IPIN_Vtbl *pin_vtbl;
    const IAR_Vtbl *ar_vtbl;
    LONG refs;
    IBF_Obj *splitter;
    IPIN_Obj *in_pin;
    int disconnect_in_length;
    int release_saw_unlock;
    int refs_during_length;
    BYTE wav[52];
} FakePullPin;

static const GUID kIID_IAsyncReader = { 0x56a868aa, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IPin_T       = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };

static HRESULT WINAPI fp_qi(void *This, REFIID iid, void **out)
{
    FakePullPin *p = (FakePullPin *)This;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_IPin_T)) {
        *out = &p->pin_vtbl;
        InterlockedIncrement(&p->refs);
        return S_OK;
    }
    if (IsEqualIID(iid, &kIID_IAsyncReader)) {
        *out = &p->ar_vtbl;
        InterlockedIncrement(&p->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fp_addref(void *This) { return (ULONG)InterlockedIncrement(&((FakePullPin *)This)->refs); }
static ULONG WINAPI fp_release(void *This) { return (ULONG)InterlockedDecrement(&((FakePullPin *)This)->refs); }
static HRESULT WINAPI fp_dir(void *This, int *d) { (void)This; *d = 1 /* PINDIR_OUTPUT */; return S_OK; }
static HRESULT WINAPI fp_stub_hr(void *This) { (void)This; return E_NOTIMPL; }
static HRESULT WINAPI fp_stub1(void *This, void *a) { (void)This; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI fp_stub2(void *This, void *a, const AM_MT_T *b) { (void)This; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI fp_stub_ic(void *This, void **a, ULONG *b) { (void)This; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI fp_stub_ns(void *This, LONGLONG a, LONGLONG b, double c) { (void)This; (void)a; (void)b; (void)c; return S_OK; }

static FakePullPin *ar_to_pin(void *ar)
{
    return (FakePullPin *)((char *)ar - offsetof(FakePullPin, ar_vtbl));
}
static HRESULT WINAPI far_qi(void *This, REFIID iid, void **out) { return fp_qi(ar_to_pin(This), iid, out); }
static ULONG WINAPI far_addref(void *This) { return fp_addref(ar_to_pin(This)); }
static ULONG WINAPI far_release(void *This)
{
    FakePullPin *p = ar_to_pin(This);
    /* Verify splitter lock_ is NOT held when IAsyncReader::Release runs */
    if (p->splitter) {
        DWORD st = 99;
        if (SUCCEEDED(p->splitter->lpVtbl->GetState(p->splitter, 0, &st)))
            p->release_saw_unlock = 1;
    }
    return fp_release(p);
}
static HRESULT WINAPI far_length(void *This, LONGLONG *total, LONGLONG *avail)
{
    FakePullPin *p = ar_to_pin(This);
    if (p->disconnect_in_length && p->in_pin) {
        /* Concurrent Disconnect while open_reader dropped lock_: keep_box must keep FakePullPin alive */
        p->in_pin->lpVtbl->Disconnect(p->in_pin);
        p->refs_during_length = (int)InterlockedCompareExchange(&p->refs, 0, 0);
    }
    *total = (LONGLONG)sizeof(p->wav);
    *avail = (LONGLONG)sizeof(p->wav);
    return S_OK;
}
static HRESULT WINAPI far_syncread(void *This, LONGLONG pos, LONG len, BYTE *buf)
{
    FakePullPin *p = ar_to_pin(This);
    if (pos < 0 || len < 0 || pos + len > (LONGLONG)sizeof(p->wav)) return E_FAIL;
    memcpy(buf, p->wav + pos, (size_t)len);
    return S_OK;
}
static HRESULT WINAPI far_s3(void *This, void *a, void *b, void **c) { (void)This; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI far_s2(void *This, void *a, DWORD_PTR b) { (void)This; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI far_s3b(void *This, DWORD a, void **b, DWORD_PTR *c) { (void)This; (void)a; (void)b; (void)c; return E_NOTIMPL; }

static const IPIN_Vtbl g_fp_vtbl = {
    fp_qi, fp_addref, fp_release,
    fp_stub2, fp_stub2, fp_stub_hr,
    (HRESULT (WINAPI *)(void *, void **))fp_stub1,
    (HRESULT (WINAPI *)(void *, AM_MT_T *))fp_stub1,
    fp_stub1, fp_dir,
    (HRESULT (WINAPI *)(void *, LPWSTR *))fp_stub1,
    (HRESULT (WINAPI *)(void *, const AM_MT_T *))fp_stub1,
    (HRESULT (WINAPI *)(void *, void **))fp_stub1,
    fp_stub_ic, fp_stub_hr, fp_stub_hr, fp_stub_hr, fp_stub_ns
};
static const IAR_Vtbl g_far_vtbl = {
    far_qi, far_addref, far_release,
    far_s3, far_s2, far_s3b, fp_stub1, far_syncread, far_length, fp_stub_hr, fp_stub_hr
};

static DWORD WINAPI dlk10_probe_lock_thread(LPVOID arg)
{
    IBF_Obj *wp = (IBF_Obj *)arg;
    DWORD st = 99;
    return SUCCEEDED(wp->lpVtbl->GetState(wp, 0, &st)) ? 1 : 0;
}

static void test_h83_dlk_10_dshow(void)
{
    static const GUID kCLSID_WaveParser = { 0xd51bd5a1, 0x7548, 0x11cf, { 0xa5,0x20,0x00,0x80,0xc7,0x7e,0xf5,0x8a } };
    static const GUID kIID_IBaseFilter  = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
    static const GUID kMEDIATYPE_Stream = { 0xe436eb83, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
    static const GUID kMEDIASUBTYPE_WAVE= { 0xe436eb8b, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };

    IBF_Obj *wp = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WaveParser, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&wp);
    CHECK(hr == S_OK && wp != NULL, "H83-DLK-10 CoCreateInstance(WaveParser) hr=0x%lx", (unsigned long)hr);
    if (!wp) return;

    /* 8a: PullSplitterFilter::open_reader via ReceiveConnection with stale undo */
    IPIN_Obj *in_pin = NULL;
    hr = wp->lpVtbl->FindPin(wp, L"input pin", (void **)&in_pin);
    CHECK(hr == S_OK && in_pin != NULL, "H83-DLK-10 FindPin(input pin) hr=0x%lx", (unsigned long)hr);
    if (in_pin) {
        FakePullPin src;
        memset(&src, 0, sizeof(src));
        src.pin_vtbl = &g_fp_vtbl;
        src.ar_vtbl = &g_far_vtbl;
        src.refs = 1;
        src.splitter = wp;
        /* Minimal valid 52-byte PCM WAV (44-byte header + 8 bytes of silence) */
        static const BYTE kWav[52] = {
            'R','I','F','F', 44,0,0,0, 'W','A','V','E',
            'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x44,0xAC,0,0, 0x88,0x58,0x01,0, 2,0, 16,0,
            'd','a','t','a', 8,0,0,0, 0,0,0,0, 0,0,0,0
        };
        memcpy(src.wav, kWav, sizeof(kWav));

        AM_MT_T mt;
        memset(&mt, 0, sizeof(mt));
        mt.majortype = kMEDIATYPE_Stream;
        mt.subtype = kMEDIASUBTYPE_WAVE;
        mt.bFixedSizeSamples = TRUE;
        mt.lSampleSize = 1;

        leave_stale_undo();
        hr = in_pin->lpVtbl->ReceiveConnection(in_pin, &src.pin_vtbl, &mt);
        CHECK(hr == S_OK, "H83-DLK-10 ReceiveConnection(WaveParser) hr=0x%lx", (unsigned long)hr);
        CHECK(src.release_saw_unlock == 1, "H83-DLK-10 IAsyncReader::Release did not observe unlocked splitter");

        /* Verify filter_->lock_ is cleanly unlocked (no depth underflow) from a second thread */
        HANDLE pt = CreateThread(NULL, 0, dlk10_probe_lock_thread, wp, 0, NULL);
        CHECK(pt != NULL, "H83-DLK-10 CreateThread failed");
        if (pt) {
            DWORD wr = WaitForSingleObject(pt, 5000);
            DWORD ec = 0;
            GetExitCodeThread(pt, &ec);
            CHECK(wr == WAIT_OBJECT_0 && ec == 1, "H83-DLK-10 lock_ corrupted/deadlocked after ReceiveConnection wr=%lu ec=%lu",
                  (unsigned long)wr, (unsigned long)ec);
            CloseHandle(pt);
        }

        /* 8b: BaseFilter::Run directly from State_Stopped -> base_filter_pause_locked */
        leave_stale_undo();
        hr = wp->lpVtbl->Run(wp, 0);
        CHECK(SUCCEEDED(hr), "H83-DLK-10 WaveParser::Run from Stopped hr=0x%lx", (unsigned long)hr);
        hr = wp->lpVtbl->Stop(wp);
        CHECK(SUCCEEDED(hr), "H83-DLK-10 WaveParser::Stop hr=0x%lx", (unsigned long)hr);

        in_pin->lpVtbl->Disconnect(in_pin);

        /* 8c: Disconnect() during open_reader unlocked window: keep_box pins peer and ReceiveConnection fails cleanly */
        src.in_pin = in_pin;
        src.disconnect_in_length = 1;
        src.refs_during_length = 0;
        src.refs = 1;
        hr = in_pin->lpVtbl->ReceiveConnection(in_pin, &src.pin_vtbl, &mt);
        CHECK(FAILED(hr), "H83-DLK-10 ReceiveConnection(disconnected mid-open) unexpectedly succeeded");
        CHECK(src.refs_during_length >= 2, "H83-DLK-10 peer ref dropped during Disconnect mid-open_reader (refs=%d)", src.refs_during_length);
        CHECK(src.refs == 1, "H83-DLK-10 peer ref leaked after disconnected ReceiveConnection (refs=%ld)", (long)src.refs);

        in_pin->lpVtbl->Release(in_pin);
    }
    wp->lpVtbl->Release(wp);
}

/* =========================================================================
 * 9. H83-DLK-11: audio tt_audio_ensure_mmdevices_registry off-lock busy_u
 * ========================================================================= */
static void test_h83_dlk_11_audio(void)
{
    leave_stale_undo();
    HKEY hk = NULL;
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                           L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Render",
                           0, KEY_READ, &hk);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "H83-DLK-11 RegOpenKeyExW(MMDevices\\Render) r=%ld", r);
    if (hk) RegCloseKey(hk);
}

/* =========================================================================
 * 10. H83-DLK-12: mailslot & pipe_enum OFD mmap_unflocked dead-owner recovery
 * ========================================================================= */
static int run_ofd_child(const char *ready_a, const char *ms_a, const char *pipe_a)
{
    WCHAR ready_w[128], ms_w[160], pipe_w[160];
    MultiByteToWideChar(CP_UTF8, 0, ready_a, -1, ready_w, 128);
    MultiByteToWideChar(CP_UTF8, 0, ms_a, -1, ms_w, 160);
    MultiByteToWideChar(CP_UTF8, 0, pipe_a, -1, pipe_w, 160);

    HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, ready_w);
    if (!ready) return 20;

    HANDLE hms = CreateMailslotW(ms_w, 256, 0, NULL);
    if (hms == INVALID_HANDLE_VALUE) return 21;
    HANDLE hmc = CreateFileW(ms_w, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hmc == INVALID_HANDLE_VALUE) return 22;
    DWORD w = 0;
    WriteFile(hmc, "ping", 4, &w, NULL);

    HANDLE hp = CreateNamedPipeW(pipe_w, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 50, NULL);
    if (hp == INVALID_HANDLE_VALUE) return 23;

    /* Trigger tt_pipe_enum (mmap_unflocked on OFD-locked .ns fd) inside child */
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
    if (hf != INVALID_HANDLE_VALUE) FindClose(hf);

    SetEvent(ready);
    /* Stay alive with hms/hmc/hp open until parent TerminateProcess()s us (SIGKILL) */
    Sleep(30000);
    return 0;
}

static void test_h83_dlk_12_ofd_mmap(void)
{
    WCHAR exe[MAX_PATH];
    DWORD elen = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(elen > 0 && elen < MAX_PATH, "H83-DLK-12 GetModuleFileNameW failed");
    if (!elen) return;

    DWORD pid = GetCurrentProcessId();
    for (int iter = 0; iter < 6; iter++) {
        WCHAR ready_w[128], ms_w[160], pipe_w[160], cmd[1024];
        swprintf(ready_w, 128, L"TitaniaH83OfdReady_%lu_%d", (unsigned long)pid, iter);
        swprintf(ms_w,    160, L"\\\\.\\mailslot\\titania_h83_dlk12_%lu_%d", (unsigned long)pid, iter);
        swprintf(pipe_w,  160, L"\\\\.\\pipe\\titania_h83_dlk12_%lu_%d", (unsigned long)pid, iter);

        HANDLE ready = CreateEventW(NULL, TRUE, FALSE, ready_w);
        CHECK(ready != NULL, "H83-DLK-12 iter=%d CreateEvent failed", iter);
        if (!ready) break;

        swprintf(cmd, 1024, L"\"%ls\" --ofd-child %ls %ls %ls", exe, ready_w, ms_w, pipe_w);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "H83-DLK-12 iter=%d CreateProcessW failed err=%lu", iter, (unsigned long)GetLastError());
        if (ok) {
            CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0, "H83-DLK-12 iter=%d child ready timeout", iter);
            TerminateProcess(pi.hProcess, 9);
            CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "H83-DLK-12 iter=%d child exit timeout", iter);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);

            /* Immediately re-create mailslot + named pipe + enumerate pipes: dead-owner OFD lock must be gone */
            HANDLE hms = CreateMailslotW(ms_w, 256, 0, NULL);
            CHECK(hms != INVALID_HANDLE_VALUE, "H83-DLK-12 iter=%d re-CreateMailslotW failed err=%lu",
                  iter, (unsigned long)GetLastError());
            if (hms != INVALID_HANDLE_VALUE) CloseHandle(hms);

            HANDLE hp = CreateNamedPipeW(pipe_w, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 50, NULL);
            CHECK(hp != INVALID_HANDLE_VALUE, "H83-DLK-12 iter=%d re-CreateNamedPipeW failed err=%lu",
                  iter, (unsigned long)GetLastError());
            if (hp != INVALID_HANDLE_VALUE) {
                WIN32_FIND_DATAW fd;
                HANDLE hf = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
                CHECK(hf != INVALID_HANDLE_VALUE, "H83-DLK-12 iter=%d FindFirstFileW(pipe) failed", iter);
                if (hf != INVALID_HANDLE_VALUE) FindClose(hf);
                CloseHandle(hp);
            }
        }
        CloseHandle(ready);
    }
}

int main(int argc, char **argv)
{
    if (argc == 5 && !strcmp(argv[1], "--ofd-child"))
        return run_ofd_child(argv[2], argv[3], argv[4]);

    CHECK(OleInitialize(NULL) == S_OK, "OleInitialize failed");

    test_h83_dlk_01_oledrag();
    test_h83_dlk_02_mmio();
    test_h83_dlk_04_opengl();
    test_h83_dlk_06_mci();
    test_h83_dlk_07_msvfw32();
    test_h83_dlk_08_d2d1();
    test_h83_dlk_09_quartz();
    test_h83_dlk_10_dshow();
    test_h83_dlk_11_audio();
    test_h83_dlk_12_ofd_mmap();

    OleUninitialize();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H83_P0_DLK1_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H83_P0_DLK1_1440 OK\n");
    return 0;
}
