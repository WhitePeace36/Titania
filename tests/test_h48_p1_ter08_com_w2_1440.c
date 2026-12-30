/*
 * Regression test for H48-TER-08 Wave 2 (COM / UI / Audio at_end=true pre-arm/post-disarm leaks):
 *   - #54 imm.cpp: imc_unwind_guard, ImmDestroyContext, ImmEnumInputContext, ime_mod_guard
 *   - #55 comctl32.cpp: subclass_chain (SetWindowSubclass/DefSubclassProc/RemoveWindowSubclass)
 *   - #56 & #80 marshal.cpp: StubMgr (sm_u, disc_u, pin_u, IExternalConnection, FTM)
 *   - #65 mmdevapi.cpp: midMessage/modMessage
 *   - #66 mmio.cpp: MmioUse, mmioOpenW, mmioRenameW, mmioInstallIOProcW
 *   - #69 winmm_driver.cpp: OpenDriver/SendDriverMessage/CloseDriver teardown handoff
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ================================================================== 1. comctl32 subclassing */

typedef LRESULT (CALLBACK *SUBCLASSPROC_T)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);
typedef BOOL (WINAPI *PFN_SetWindowSubclass)(HWND, SUBCLASSPROC_T, UINT_PTR, DWORD_PTR);
typedef BOOL (WINAPI *PFN_GetWindowSubclass)(HWND, SUBCLASSPROC_T, UINT_PTR, DWORD_PTR *);
typedef BOOL (WINAPI *PFN_RemoveWindowSubclass)(HWND, SUBCLASSPROC_T, UINT_PTR);
typedef LRESULT (WINAPI *PFN_DefSubclassProc)(HWND, UINT, WPARAM, LPARAM);

static PFN_SetWindowSubclass pSetWindowSubclass;
static PFN_GetWindowSubclass pGetWindowSubclass;
static PFN_RemoveWindowSubclass pRemoveWindowSubclass;
static PFN_DefSubclassProc pDefSubclassProc;

static HANDLE g_sub_entered;
static HANDLE g_sub_release;
static jmp_buf g_sub_jmp;
static volatile LONG g_sub_calls = 0;

static LRESULT CALLBACK blocking_sub_proc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    if (m == WM_APP + 1) {
        InterlockedIncrement(&g_sub_calls);
        SetEvent(g_sub_entered);
        WaitForSingleObject(g_sub_release, 30000);
        return 42;
    }
    if (m == WM_APP + 2) {
        longjmp(g_sub_jmp, 1);
    }
    return pDefSubclassProc(h, m, w, l);
}

static LRESULT CALLBACK outer_sub_proc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    return pDefSubclassProc(h, m, w, l);
}

static LRESULT CALLBACK test_wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 3) return 77;
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI sub_worker_send(void *p)
{
    HWND h = (HWND)p;
    /* Call subclass chain directly via SendMessageW on the worker's own window or cross-call */
    SendMessageW(h, WM_APP + 1, 0, 0);
    return 0;
}

typedef struct {
    HWND h;
    HANDLE ready;
} sub_owner_ctx;

static DWORD WINAPI sub_owner_worker(void *p)
{
    sub_owner_ctx *ctx = (sub_owner_ctx *)p;
    HWND h = CreateWindowExW(0, L"H48SubCls", L"", WS_OVERLAPPED, 0, 0, 16, 16, NULL, NULL, GetModuleHandleW(NULL), NULL);
    ctx->h = h;
    SetEvent(ctx->ready);
    if (!h) return 1;
    /* Wait for main thread to install subclass, then invoke it directly so TerminateThread kills inside subclass_wndproc/DefSubclassProc */
    WaitForSingleObject(g_sub_release, 5000);
    SendMessageW(h, WM_APP + 1, 0, 0);
    return 0;
}

static volatile LONG g_sub_churn_stop = 0;
static DWORD WINAPI sub_churn_worker(void *p)
{
    HWND h = (HWND)p;
    UINT_PTR id = (UINT_PTR)GetCurrentThreadId();
    while (!InterlockedCompareExchange(&g_sub_churn_stop, 0, 0)) {
        pSetWindowSubclass(h, outer_sub_proc, id, 123);
        DWORD_PTR ref = 0;
        pGetWindowSubclass(h, outer_sub_proc, id, &ref);
        pRemoveWindowSubclass(h, outer_sub_proc, id);
    }
    return 0;
}

static void test_comctl32_subclass(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary comctl32 failed");
    if (!cc) return;
    pSetWindowSubclass = (PFN_SetWindowSubclass)GetProcAddress(cc, "SetWindowSubclass");
    if (!pSetWindowSubclass) pSetWindowSubclass = (PFN_SetWindowSubclass)GetProcAddress(cc, MAKEINTRESOURCEA(410));
    pGetWindowSubclass = (PFN_GetWindowSubclass)GetProcAddress(cc, "GetWindowSubclass");
    if (!pGetWindowSubclass) pGetWindowSubclass = (PFN_GetWindowSubclass)GetProcAddress(cc, MAKEINTRESOURCEA(411));
    pRemoveWindowSubclass = (PFN_RemoveWindowSubclass)GetProcAddress(cc, "RemoveWindowSubclass");
    if (!pRemoveWindowSubclass) pRemoveWindowSubclass = (PFN_RemoveWindowSubclass)GetProcAddress(cc, MAKEINTRESOURCEA(412));
    pDefSubclassProc = (PFN_DefSubclassProc)GetProcAddress(cc, "DefSubclassProc");
    if (!pDefSubclassProc) pDefSubclassProc = (PFN_DefSubclassProc)GetProcAddress(cc, MAKEINTRESOURCEA(413));
    CHECK(pSetWindowSubclass && pGetWindowSubclass && pRemoveWindowSubclass && pDefSubclassProc, "comctl32 exports missing");
    if (!pSetWindowSubclass || !pGetWindowSubclass || !pRemoveWindowSubclass || !pDefSubclassProc) return;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = test_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H48SubCls";
    RegisterClassW(&wc);

    /* A. TerminateThread mid-subclass_wndproc + DefSubclassProc */
    g_sub_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_sub_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    sub_owner_ctx ctx = { NULL, CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE th = CreateThread(NULL, 0, sub_owner_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread sub_owner_worker failed");
    CHECK(WaitForSingleObject(ctx.ready, 5000) == WAIT_OBJECT_0 && ctx.h != NULL, "sub_owner window failed");
    if (ctx.h) {
        WNDPROC orig = (WNDPROC)GetWindowLongPtrW(ctx.h, GWLP_WNDPROC);
        CHECK(pSetWindowSubclass(ctx.h, blocking_sub_proc, 1, 100), "SetWindowSubclass inner failed");
        CHECK(pSetWindowSubclass(ctx.h, outer_sub_proc, 2, 200), "SetWindowSubclass outer failed");
        SetEvent(g_sub_release);
        /* Wait until worker enters blocking_sub_proc (via outer_sub_proc -> DefSubclassProc) */
        ResetEvent(g_sub_release);
        CHECK(WaitForSingleObject(g_sub_entered, 5000) == WAIT_OBJECT_0, "worker did not enter blocking_sub_proc");
        CHECK(TerminateThread(th, 0x1111), "TerminateThread sub_owner_worker failed");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "sub_owner_worker did not exit");
        /* Remove both subclasses: must NOT stay stuck with active_calls > 0 and must restore GWLP_WNDPROC */
        CHECK(pRemoveWindowSubclass(ctx.h, outer_sub_proc, 2), "RemoveWindowSubclass outer failed after TerminateThread");
        CHECK(pRemoveWindowSubclass(ctx.h, blocking_sub_proc, 1), "RemoveWindowSubclass inner failed after TerminateThread");
        DWORD_PTR ref = 0;
        CHECK(!pGetWindowSubclass(ctx.h, blocking_sub_proc, 1, &ref), "subclass still present after removal");
        WNDPROC after = (WNDPROC)GetWindowLongPtrW(ctx.h, GWLP_WNDPROC);
        CHECK(after == orig, "GWLP_WNDPROC not restored after TerminateThread mid-subclass (%p vs %p)", after, orig);
        /* Re-install & remove on same window to ensure zero deadlocked chain state */
        CHECK(pSetWindowSubclass(ctx.h, outer_sub_proc, 3, 300), "re-install SetWindowSubclass failed");
        CHECK(pRemoveWindowSubclass(ctx.h, outer_sub_proc, 3), "re-remove RemoveWindowSubclass failed");
    }
    CloseHandle(th);
    CloseHandle(ctx.ready);

    /* B. longjmp unwind out of subclass_wndproc + rapid TerminateThread churn */
    HWND h = CreateWindowExW(0, L"H48SubCls", L"", WS_OVERLAPPED, 0, 0, 16, 16, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h != NULL, "CreateWindowW failed");
    if (h) {
        WNDPROC orig = (WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC);
        CHECK(pSetWindowSubclass(h, blocking_sub_proc, 10, 0), "SetWindowSubclass longjmp failed");
        if (setjmp(g_sub_jmp) == 0) {
            SendMessageW(h, WM_APP + 2, 0, 0);
        }
        CHECK(pRemoveWindowSubclass(h, blocking_sub_proc, 10), "RemoveWindowSubclass after longjmp failed");
        CHECK((WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC) == orig, "GWLP_WNDPROC not restored after longjmp");

        /* Rapid churn + TerminateThread */
        g_sub_churn_stop = 0;
        for (int i = 0; i < 8; i++) {
            HANDLE w = CreateThread(NULL, 0, sub_churn_worker, h, 0, NULL);
            Sleep(5);
            TerminateThread(w, 0);
            CHECK(WaitForSingleObject(w, 5000) == WAIT_OBJECT_0, "sub_churn_worker %d did not exit", i);
            CloseHandle(w);
        }
        CHECK(SendMessageW(h, WM_APP + 3, 0, 0) == 77, "window unresponsive after churn TerminateThread");
        DestroyWindow(h);
    }
    CloseHandle(g_sub_entered);
    CloseHandle(g_sub_release);
}

/* ================================================================== 2. imm32 IMC */

typedef HANDLE (WINAPI *PFN_ImmCreateContext)(void);
typedef BOOL (WINAPI *PFN_ImmDestroyContext)(HANDLE);
typedef HANDLE (WINAPI *PFN_ImmGetContext)(HWND);
typedef BOOL (WINAPI *PFN_ImmReleaseContext)(HWND, HANDLE);
typedef BOOL (WINAPI *PFN_ImmSetOpenStatus)(HANDLE, BOOL);
typedef BOOL (WINAPI *PFN_ImmGetOpenStatus)(HANDLE);
typedef BOOL (CALLBACK *IMCENUMPROC_T)(HANDLE, LPARAM);
typedef BOOL (WINAPI *PFN_ImmEnumInputContext)(DWORD, IMCENUMPROC_T, LPARAM);

static PFN_ImmCreateContext pImmCreateContext;
static PFN_ImmDestroyContext pImmDestroyContext;
static PFN_ImmGetContext pImmGetContext;
static PFN_ImmReleaseContext pImmReleaseContext;
static PFN_ImmSetOpenStatus pImmSetOpenStatus;
static PFN_ImmGetOpenStatus pImmGetOpenStatus;
static PFN_ImmEnumInputContext pImmEnumInputContext;

static HANDLE g_imm_entered;
static HANDLE g_imm_release;
static jmp_buf g_imm_jmp;

static BOOL CALLBACK imm_blocking_enum(HANDLE himc, LPARAM lp)
{
    (void)himc;
    if (lp == 1) {
        SetEvent(g_imm_entered);
        WaitForSingleObject(g_imm_release, 30000);
    } else if (lp == 2) {
        longjmp(g_imm_jmp, 1);
    }
    return TRUE;
}

static DWORD WINAPI imm_enum_worker(void *p)
{
    (void)p;
    HANDLE c = pImmCreateContext();
    if (c) pImmSetOpenStatus(c, TRUE);
    pImmEnumInputContext(0, imm_blocking_enum, 1);
    if (c) pImmDestroyContext(c);
    return 0;
}

static DWORD WINAPI imm_churn_worker(void *p)
{
    (void)p;
    for (;;) {
        HANDLE c = pImmCreateContext();
        if (c) {
            pImmSetOpenStatus(c, TRUE);
            pImmGetOpenStatus(c);
            pImmEnumInputContext(0, imm_blocking_enum, 0);
            pImmDestroyContext(c);
        }
    }
    return 0;
}

static void test_imm32_terminate(void)
{
    HMODULE imm = LoadLibraryA("imm32.dll");
    CHECK(imm != NULL, "LoadLibrary imm32 failed");
    if (!imm) return;
    pImmCreateContext = (PFN_ImmCreateContext)GetProcAddress(imm, "ImmCreateContext");
    pImmDestroyContext = (PFN_ImmDestroyContext)GetProcAddress(imm, "ImmDestroyContext");
    pImmGetContext = (PFN_ImmGetContext)GetProcAddress(imm, "ImmGetContext");
    pImmReleaseContext = (PFN_ImmReleaseContext)GetProcAddress(imm, "ImmReleaseContext");
    pImmSetOpenStatus = (PFN_ImmSetOpenStatus)GetProcAddress(imm, "ImmSetOpenStatus");
    pImmGetOpenStatus = (PFN_ImmGetOpenStatus)GetProcAddress(imm, "ImmGetOpenStatus");
    pImmEnumInputContext = (PFN_ImmEnumInputContext)GetProcAddress(imm, "ImmEnumInputContext");
    CHECK(pImmCreateContext && pImmDestroyContext && pImmEnumInputContext && pImmSetOpenStatus, "imm32 exports missing");
    if (!pImmCreateContext || !pImmDestroyContext || !pImmEnumInputContext || !pImmSetOpenStatus) return;

    /* A. TerminateThread mid-ImmEnumInputContext */
    g_imm_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_imm_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 4; i++) {
        ResetEvent(g_imm_entered);
        HANDLE th = CreateThread(NULL, 0, imm_enum_worker, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread imm_enum_worker %d failed", i);
        CHECK(WaitForSingleObject(g_imm_entered, 5000) == WAIT_OBJECT_0, "imm_enum_worker %d did not enter cb", i);
        CHECK(TerminateThread(th, 0x2222), "TerminateThread imm_enum_worker %d failed", i);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "imm_enum_worker %d did not exit", i);
        CloseHandle(th);
    }

    /* B. longjmp out of ImmEnumInputContext */
    HANDLE mc = pImmCreateContext();
    CHECK(mc != NULL, "ImmCreateContext failed");
    if (setjmp(g_imm_jmp) == 0) {
        pImmEnumInputContext(0, imm_blocking_enum, 2);
    }
    CHECK(pImmDestroyContext(mc), "ImmDestroyContext after longjmp failed");

    /* C. Rapid IMC create/set/enum/destroy churn + TerminateThread */
    for (int i = 0; i < 8; i++) {
        HANDLE th = CreateThread(NULL, 0, imm_churn_worker, NULL, 0, NULL);
        Sleep(5);
        TerminateThread(th, 0);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "imm_churn_worker %d did not exit", i);
        CloseHandle(th);
    }
    /* Verify imm_lock and IMC tables remain completely healthy */
    HANDLE mc2 = pImmCreateContext();
    CHECK(mc2 != NULL, "ImmCreateContext after churn failed");
    CHECK(pImmSetOpenStatus(mc2, TRUE) && pImmGetOpenStatus(mc2), "ImmSet/GetOpenStatus after churn failed");
    CHECK(pImmEnumInputContext(0, imm_blocking_enum, 0), "ImmEnumInputContext after churn failed");
    CHECK(pImmDestroyContext(mc2), "ImmDestroyContext after churn failed");

    CloseHandle(g_imm_entered);
    CloseHandle(g_imm_release);
}

/* ================================================================== 3. mmio custom IOProc */

#define MMIO_INSTALLPROC_ 0x00010000u
#define MMIO_REMOVEPROC_  0x00020000u
#define MMIOM_OPEN_       3u
#define MMIOM_CLOSE_      4u
#define MMIOM_RENAME_     6u
#define MMIOM_USER_       0x8000u

typedef DWORD FOURCC_;
typedef LRESULT (CALLBACK *LPMMIOPROC_T)(LPSTR, UINT, LPARAM, LPARAM);
typedef struct {
    DWORD dwFlags;
    FOURCC_ fccIOProc;
    LPMMIOPROC_T pIOProc;
    UINT wErrorRet;
    HANDLE htask;
    LONG cchBuffer;
    char *pchBuffer;
    char *pchNext;
    char *pchEndRead;
    char *pchEndWrite;
    LONG lBufOffset;
    LONG lDiskOffset;
    DWORD adwInfo[3];
    DWORD dwReserved1;
    DWORD dwReserved2;
    HANDLE hmmio;
} MMIOINFO_T;

typedef LPMMIOPROC_T (WINAPI *PFN_mmioInstallIOProcW)(FOURCC_, LPMMIOPROC_T, DWORD);
typedef HANDLE (WINAPI *PFN_mmioOpenW)(LPWSTR, MMIOINFO_T *, DWORD);
typedef UINT (WINAPI *PFN_mmioClose)(HANDLE, UINT);
typedef LRESULT (WINAPI *PFN_mmioSendMessage)(HANDLE, UINT, LPARAM, LPARAM);
typedef UINT (WINAPI *PFN_mmioRenameW)(LPCWSTR, LPCWSTR, const MMIOINFO_T *, DWORD);

static PFN_mmioInstallIOProcW pmmioInstallIOProcW;
static PFN_mmioOpenW pmmioOpenW;
static PFN_mmioClose pmmioClose;
static PFN_mmioSendMessage pmmioSendMessage;
static PFN_mmioRenameW pmmioRenameW;

static HANDLE g_mmio_entered;
static HANDLE g_mmio_release;
static volatile LONG g_mmio_block_msg = 0;

static LRESULT CALLBACK test_mmio_proc(LPSTR info, UINT msg, LPARAM a, LPARAM b)
{
    (void)info; (void)a; (void)b;
    if ((LONG)msg == InterlockedCompareExchange(&g_mmio_block_msg, 0, 0)) {
        SetEvent(g_mmio_entered);
        WaitForSingleObject(g_mmio_release, 30000);
    }
    if (msg == MMIOM_OPEN_ || msg == MMIOM_CLOSE_ || msg == MMIOM_RENAME_) return 0;
    if (msg == MMIOM_USER_ + 1) return 1234;
    return 0;
}

static const FOURCC_ kTestFcc = ('T') | ('E' << 8) | ('R' << 16) | ('8' << 24);

static DWORD WINAPI mmio_open_worker(void *p)
{
    (void)p;
    MMIOINFO_T mi;
    memset(&mi, 0, sizeof mi);
    mi.fccIOProc = kTestFcc;
    HANDLE h = pmmioOpenW((LPWSTR)L"dummy", &mi, 0);
    if (h) pmmioClose(h, 0);
    return 0;
}

static DWORD WINAPI mmio_rename_worker(void *p)
{
    (void)p;
    MMIOINFO_T mi;
    memset(&mi, 0, sizeof mi);
    mi.fccIOProc = kTestFcc;
    pmmioRenameW(L"a", L"b", &mi, 0);
    return 0;
}

static DWORD WINAPI mmio_send_worker(void *p)
{
    HANDLE h = (HANDLE)p;
    pmmioSendMessage(h, MMIOM_USER_ + 1, 0, 0);
    return 0;
}

static void test_mmio_terminate(void)
{
    HMODULE wm = LoadLibraryA("winmm.dll");
    CHECK(wm != NULL, "LoadLibrary winmm failed");
    if (!wm) return;
    pmmioInstallIOProcW = (PFN_mmioInstallIOProcW)GetProcAddress(wm, "mmioInstallIOProcW");
    pmmioOpenW = (PFN_mmioOpenW)GetProcAddress(wm, "mmioOpenW");
    pmmioClose = (PFN_mmioClose)GetProcAddress(wm, "mmioClose");
    pmmioSendMessage = (PFN_mmioSendMessage)GetProcAddress(wm, "mmioSendMessage");
    pmmioRenameW = (PFN_mmioRenameW)GetProcAddress(wm, "mmioRenameW");
    CHECK(pmmioInstallIOProcW && pmmioOpenW && pmmioClose && pmmioSendMessage && pmmioRenameW, "mmio exports missing");
    if (!pmmioInstallIOProcW || !pmmioOpenW || !pmmioClose || !pmmioSendMessage || !pmmioRenameW) return;

    g_mmio_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_mmio_release = CreateEventW(NULL, TRUE, FALSE, NULL);

    CHECK(pmmioInstallIOProcW(kTestFcc, test_mmio_proc, MMIO_INSTALLPROC_) == test_mmio_proc, "mmioInstallIOProcW failed");

    /* A. TerminateThread mid-MMIOM_OPEN */
    ResetEvent(g_mmio_entered);
    InterlockedExchange(&g_mmio_block_msg, (LONG)MMIOM_OPEN_);
    HANDLE th = CreateThread(NULL, 0, mmio_open_worker, NULL, 0, NULL);
    CHECK(WaitForSingleObject(g_mmio_entered, 5000) == WAIT_OBJECT_0, "mmio_open_worker did not enter MMIOM_OPEN");
    CHECK(TerminateThread(th, 0x3331), "TerminateThread mmio_open_worker failed");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "mmio_open_worker did not exit");
    CloseHandle(th);

    /* B. TerminateThread mid-MMIOM_RENAME */
    ResetEvent(g_mmio_entered);
    InterlockedExchange(&g_mmio_block_msg, (LONG)MMIOM_RENAME_);
    th = CreateThread(NULL, 0, mmio_rename_worker, NULL, 0, NULL);
    CHECK(WaitForSingleObject(g_mmio_entered, 5000) == WAIT_OBJECT_0, "mmio_rename_worker did not enter MMIOM_RENAME");
    CHECK(TerminateThread(th, 0x3332), "TerminateThread mmio_rename_worker failed");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "mmio_rename_worker did not exit");
    CloseHandle(th);

    /* C. TerminateThread mid-mmioSendMessage (MmioUse) */
    InterlockedExchange(&g_mmio_block_msg, 0);
    MMIOINFO_T mi;
    memset(&mi, 0, sizeof mi);
    mi.fccIOProc = kTestFcc;
    HANDLE h = pmmioOpenW((LPWSTR)L"ok", &mi, 0);
    CHECK(h != NULL, "mmioOpenW normal failed");
    if (h) {
        ResetEvent(g_mmio_entered);
        InterlockedExchange(&g_mmio_block_msg, (LONG)(MMIOM_USER_ + 1));
        th = CreateThread(NULL, 0, mmio_send_worker, h, 0, NULL);
        CHECK(WaitForSingleObject(g_mmio_entered, 5000) == WAIT_OBJECT_0, "mmio_send_worker did not enter MMIOM_USER+1");
        CHECK(TerminateThread(th, 0x3333), "TerminateThread mmio_send_worker failed");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "mmio_send_worker did not exit");
        CloseHandle(th);
        InterlockedExchange(&g_mmio_block_msg, 0);
        CHECK(pmmioSendMessage(h, MMIOM_USER_ + 1, 0, 0) == 1234, "mmioSendMessage after TerminateThread failed");
        CHECK(pmmioClose(h, 0) == 0, "mmioClose after TerminateThread failed");
    }

    /* Verify ent->users dropped cleanly back to 0 so MMIO_REMOVEPROC succeeds */
    CHECK(pmmioInstallIOProcW(kTestFcc, NULL, MMIO_REMOVEPROC_) == test_mmio_proc, "MMIO_REMOVEPROC failed (leaked ent->users)");

    CloseHandle(g_mmio_entered);
    CloseHandle(g_mmio_release);
}

/* ================================================================== 4. winmm installable driver + mmdevapi MIDI */

typedef HANDLE (WINAPI *PFN_OpenDriver)(LPCWSTR, LPCWSTR, LPARAM);
typedef LRESULT (WINAPI *PFN_SendDriverMessage)(HANDLE, UINT, LPARAM, LPARAM);
typedef LRESULT (WINAPI *PFN_CloseDriver)(HANDLE, LPARAM, LPARAM);
typedef DWORD (WINAPI *PFN_modMessage)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);

static PFN_OpenDriver pOpenDriver;
static PFN_SendDriverMessage pSendDriverMessage;
static PFN_CloseDriver pCloseDriver;

static DWORD WINAPI drv_churn_worker(void *p)
{
    (void)p;
    for (;;) {
        HANDLE d = pOpenDriver(L"mmdevapi.dll", NULL, 0);
        if (d) {
            pSendDriverMessage(d, 0x400 /* WM_USER */, 0, 0);
            pCloseDriver(d, 0, 0);
        }
    }
    return 0;
}

static void test_winmm_driver_and_mmdevapi(void)
{
    HMODULE wm = LoadLibraryA("winmm.dll");
    CHECK(wm != NULL, "LoadLibrary winmm failed");
    if (!wm) return;
    pOpenDriver = (PFN_OpenDriver)GetProcAddress(wm, "OpenDriver");
    pSendDriverMessage = (PFN_SendDriverMessage)GetProcAddress(wm, "SendDriverMessage");
    pCloseDriver = (PFN_CloseDriver)GetProcAddress(wm, "CloseDriver");
    CHECK(pOpenDriver && pSendDriverMessage && pCloseDriver, "winmm driver exports missing");
    if (pOpenDriver && pSendDriverMessage && pCloseDriver) {
        for (int i = 0; i < 8; i++) {
            HANDLE th = CreateThread(NULL, 0, drv_churn_worker, NULL, 0, NULL);
            Sleep(5);
            TerminateThread(th, 0);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "drv_churn_worker %d did not exit", i);
            CloseHandle(th);
        }
        /* Verify OpenDriver/SendDriverMessage/CloseDriver still work cleanly */
        HANDLE d = pOpenDriver(L"mmdevapi.dll", NULL, 0);
        CHECK(d != NULL, "OpenDriver(mmdevapi.dll) after churn failed");
        if (d) {
            pSendDriverMessage(d, 0x400, 0, 0);
            CHECK(pCloseDriver(d, 0, 0) != 0, "CloseDriver after churn failed");
        }
    }

    HMODULE md = LoadLibraryA("mmdevapi.dll");
    CHECK(md != NULL, "LoadLibrary mmdevapi failed");
    if (md) {
        PFN_modMessage pmodMessage = (PFN_modMessage)GetProcAddress(md, "modMessage");
        PFN_modMessage pmidMessage = (PFN_modMessage)GetProcAddress(md, "midMessage");
        CHECK(pmodMessage && pmidMessage, "mmdevapi MIDI exports missing");
        if (pmodMessage && pmidMessage) {
            CHECK(pmodMessage(0, 100 /* DRVM_INIT */, 0, 0, 0) == 0, "modMessage DRVM_INIT failed");
            CHECK(pmidMessage(0, 100 /* DRVM_INIT */, 0, 0, 0) == 0, "midMessage DRVM_INIT failed");
            /* Invalid user handle returns MMSYSERR_INVALHANDLE (5) */
            CHECK(pmodMessage(0, 4 /* MODM_CLOSE */, 0x1234, 0, 0) == 5, "modMessage invalid close expected 5");
            CHECK(pmidMessage(0, 56 /* MIDM_CLOSE */, 0x1234, 0, 0) == 5, "midMessage invalid close expected 5");
        }
    }
}

/* ================================================================== 5. ole32 StubMgr + IExternalConnection + FTM */

static const IID kIID_IExternalConnection = { 0x00000019, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const IID kIID_TestCustom          = { 0x48484801, 0x1440, 0x1440, { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x01 } };

typedef struct EcObj EcObj;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IUnknown *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IUnknown *);
    ULONG   (STDMETHODCALLTYPE *Release)(IUnknown *);
    DWORD   (STDMETHODCALLTYPE *AddConnection)(IUnknown *, DWORD, DWORD);
    DWORD   (STDMETHODCALLTYPE *ReleaseConnection)(IUnknown *, DWORD, DWORD, BOOL);
} EcVtbl;

struct EcObj {
    const EcVtbl *vtbl;
    volatile LONG refs;
    volatile LONG ext_conns;
    volatile LONG block_in_addconn;
    volatile LONG block_in_qi;
    HANDLE entered;
    HANDLE release;
};

static HRESULT STDMETHODCALLTYPE ec_qi(IUnknown *self, REFIID riid, void **ppv)
{
    EcObj *o = (EcObj *)self;
    if (InterlockedCompareExchange(&o->block_in_qi, 0, 0) && IsEqualIID(riid, &kIID_TestCustom)) {
        SetEvent(o->entered);
        WaitForSingleObject(o->release, 30000);
    }
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IExternalConnection) || IsEqualIID(riid, &kIID_TestCustom)) {
        InterlockedIncrement(&o->refs);
        *ppv = o;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE ec_addref(IUnknown *self)
{
    EcObj *o = (EcObj *)self;
    return (ULONG)InterlockedIncrement(&o->refs);
}

static ULONG STDMETHODCALLTYPE ec_release(IUnknown *self)
{
    EcObj *o = (EcObj *)self;
    return (ULONG)InterlockedDecrement(&o->refs);
}

static DWORD STDMETHODCALLTYPE ec_addconn(IUnknown *self, DWORD extconn, DWORD reserved)
{
    (void)extconn; (void)reserved;
    EcObj *o = (EcObj *)self;
    DWORD r = (DWORD)InterlockedIncrement(&o->ext_conns);
    if (InterlockedCompareExchange(&o->block_in_addconn, 0, 0)) {
        SetEvent(o->entered);
        WaitForSingleObject(o->release, 30000);
    }
    return r;
}

static DWORD STDMETHODCALLTYPE ec_relconn(IUnknown *self, DWORD extconn, DWORD reserved, BOOL last_closes)
{
    (void)extconn; (void)reserved; (void)last_closes;
    EcObj *o = (EcObj *)self;
    return (DWORD)InterlockedDecrement(&o->ext_conns);
}

static const EcVtbl g_ec_vtbl = { ec_qi, ec_addref, ec_release, ec_addconn, ec_relconn };

typedef struct {
    EcObj *obj;
    IStream *stm;
    DWORD flags;
} marshal_work;

static DWORD WINAPI marshal_worker_fn(void *p)
{
    marshal_work *w = (marshal_work *)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CoMarshalInterface(w->stm, &IID_IUnknown, (IUnknown *)w->obj, MSHCTX_INPROC, NULL, w->flags);
    CoUninitialize();
    return 0;
}

static DWORD WINAPI unmarshal_worker_fn(void *p)
{
    marshal_work *w = (marshal_work *)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    void *out = NULL;
    CoUnmarshalInterface(w->stm, &kIID_TestCustom, &out);
    if (out) ((IUnknown *)out)->lpVtbl->Release((IUnknown *)out);
    CoUninitialize();
    return 0;
}

static DWORD WINAPI disconnect_worker_fn(void *p)
{
    EcObj *o = (EcObj *)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CoDisconnectObject((IUnknown *)o, 0);
    CoUninitialize();
    return 0;
}

/* FTM test object (aggregates CoCreateFreeThreadedMarshaler) */
typedef struct FtmObj FtmObj;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IUnknown *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IUnknown *);
    ULONG   (STDMETHODCALLTYPE *Release)(IUnknown *);
} FtmVtbl;

struct FtmObj {
    const FtmVtbl *vtbl;
    volatile LONG refs;
    IUnknown *ftm;
    volatile LONG block_qi;
    HANDLE entered;
    HANDLE release;
};

static HRESULT STDMETHODCALLTYPE ftm_qi(IUnknown *self, REFIID riid, void **ppv)
{
    FtmObj *o = (FtmObj *)self;
    if (InterlockedCompareExchange(&o->block_qi, 0, 0) && IsEqualIID(riid, &kIID_TestCustom)) {
        SetEvent(o->entered);
        WaitForSingleObject(o->release, 30000);
    }
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_TestCustom)) {
        InterlockedIncrement(&o->refs);
        *ppv = o;
        return S_OK;
    }
    if (o->ftm) return o->ftm->lpVtbl->QueryInterface(o->ftm, riid, ppv);
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE ftm_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((FtmObj *)self)->refs); }
static ULONG STDMETHODCALLTYPE ftm_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((FtmObj *)self)->refs); }
static const FtmVtbl g_ftm_vtbl = { ftm_qi, ftm_addref, ftm_release };

static DWORD WINAPI ftm_unmarshal_worker(void *p)
{
    IStream *stm = (IStream *)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    void *out = NULL;
    CoUnmarshalInterface(stm, &kIID_TestCustom, &out);
    if (out) ((IUnknown *)out)->lpVtbl->Release((IUnknown *)out);
    CoUninitialize();
    return 0;
}

static void test_marshal_terminate(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx MTA failed");

    EcObj obj;
    memset(&obj, 0, sizeof obj);
    obj.vtbl = &g_ec_vtbl;
    obj.refs = 1;
    obj.entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    obj.release = CreateEventW(NULL, TRUE, FALSE, NULL);

    /* A. TerminateThread mid-IExternalConnection::AddConnection during CoMarshalInterface (pin_u) */
    IStream *stm = NULL;
    CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm != NULL, "CreateStreamOnHGlobal A failed");
    if (stm) {
        ResetEvent(obj.entered);
        InterlockedExchange(&obj.block_in_addconn, 1);
        marshal_work mw = { &obj, stm, MSHLFLAGS_TABLESTRONG };
        HANDLE th = CreateThread(NULL, 0, marshal_worker_fn, &mw, 0, NULL);
        CHECK(WaitForSingleObject(obj.entered, 5000) == WAIT_OBJECT_0, "marshal_worker did not enter AddConnection");
        CHECK(TerminateThread(th, 0x4441), "TerminateThread marshal_worker failed");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "marshal_worker did not exit");
        CloseHandle(th);
        InterlockedExchange(&obj.block_in_addconn, 0);

        /* CoDisconnectObject must NOT hang on the terminated pinner and must drop the stub's identity ref */
        LONG refs_before = obj.refs;
        CHECK(SUCCEEDED(CoDisconnectObject((IUnknown *)&obj, 0)), "CoDisconnectObject after terminated AddConnection failed");
        CHECK(obj.refs == refs_before - 1, "CoDisconnectObject A did not release stub identity ref (before=%ld after=%ld)", refs_before, obj.refs);
        stm->lpVtbl->Release(stm);
    }

    /* B. TerminateThread mid-QueryInterface during TABLEWEAK CoUnmarshalInterface + blocked CoDisconnectObject (disc_u) */
    EcObj obj2;
    memset(&obj2, 0, sizeof obj2);
    obj2.vtbl = &g_ec_vtbl;
    obj2.refs = 1;
    obj2.entered = obj.entered;
    obj2.release = obj.release;
    IStream *stm_weak = NULL;
    CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm_weak)) && stm_weak != NULL, "CreateStreamOnHGlobal B failed");
    if (stm_weak) {
        HRESULT hr = CoMarshalInterface(stm_weak, &IID_IUnknown, (IUnknown *)&obj2, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLEWEAK);
        CHECK(SUCCEEDED(hr), "CoMarshalInterface TABLEWEAK failed: 0x%08lx", (unsigned long)hr);
        LARGE_INTEGER zero = { { 0, 0 } };
        stm_weak->lpVtbl->Seek(stm_weak, zero, STREAM_SEEK_SET, NULL);

        ResetEvent(obj2.entered);
        ResetEvent(obj2.release);
        InterlockedExchange(&obj2.block_in_qi, 1);
        marshal_work uw = { &obj2, stm_weak, MSHLFLAGS_TABLEWEAK };
        HANDLE th_u = CreateThread(NULL, 0, unmarshal_worker_fn, &uw, 0, NULL);
        CHECK(WaitForSingleObject(obj2.entered, 5000) == WAIT_OBJECT_0, "unmarshal_worker did not enter QI");

        /* Start a second worker calling CoDisconnectObject (blocks in tt_cond_wait_look on disc_u), then terminate it */
        HANDLE th_d = CreateThread(NULL, 0, disconnect_worker_fn, &obj2, 0, NULL);
        Sleep(25);
        CHECK(TerminateThread(th_d, 0x4442), "TerminateThread disconnect_worker failed");
        CHECK(WaitForSingleObject(th_d, 5000) == WAIT_OBJECT_0, "disconnect_worker did not exit");
        CloseHandle(th_d);

        /* Now terminate the pinned unmarshal worker too */
        CHECK(TerminateThread(th_u, 0x4443), "TerminateThread unmarshal_worker failed");
        CHECK(WaitForSingleObject(th_u, 5000) == WAIT_OBJECT_0, "unmarshal_worker did not exit");
        CloseHandle(th_u);
        InterlockedExchange(&obj2.block_in_qi, 0);

        /* CoDisconnectObject must succeed cleanly and release stub's identity ref (refs back to 1) */
        CHECK(SUCCEEDED(CoDisconnectObject((IUnknown *)&obj2, 0)), "CoDisconnectObject B failed");
        CHECK(obj2.refs == 1, "EcObj2 refs leaked after disconnect B: got %ld", obj2.refs);
        stm_weak->lpVtbl->Seek(stm_weak, zero, STREAM_SEEK_SET, NULL);
        CoReleaseMarshalData(stm_weak);
        stm_weak->lpVtbl->Release(stm_weak);
    }

    /* C. FTM (#80): TerminateThread mid-QueryInterface during TABLESTRONG ftm_unmarshal_interface */
    FtmObj fobj;
    memset(&fobj, 0, sizeof fobj);
    fobj.vtbl = &g_ftm_vtbl;
    fobj.refs = 1;
    fobj.entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    fobj.release = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(SUCCEEDED(CoCreateFreeThreadedMarshaler((IUnknown *)&fobj, &fobj.ftm)) && fobj.ftm != NULL, "CoCreateFreeThreadedMarshaler failed");
    if (fobj.ftm) {
        IStream *fstm = NULL;
        CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &fstm)) && fstm != NULL, "CreateStreamOnHGlobal FTM failed");
        if (fstm) {
            HRESULT hr = CoMarshalInterface(fstm, &IID_IUnknown, (IUnknown *)&fobj, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG);
            CHECK(SUCCEEDED(hr), "FTM CoMarshalInterface TABLESTRONG failed: 0x%08lx", (unsigned long)hr);
            LARGE_INTEGER zero = { { 0, 0 } };
            fstm->lpVtbl->Seek(fstm, zero, STREAM_SEEK_SET, NULL);

            ResetEvent(fobj.entered);
            InterlockedExchange(&fobj.block_qi, 1);
            HANDLE th_f = CreateThread(NULL, 0, ftm_unmarshal_worker, fstm, 0, NULL);
            CHECK(WaitForSingleObject(fobj.entered, 5000) == WAIT_OBJECT_0, "ftm_unmarshal_worker did not enter QI");
            CHECK(TerminateThread(th_f, 0x4444), "TerminateThread ftm_unmarshal_worker failed");
            CHECK(WaitForSingleObject(th_f, 5000) == WAIT_OBJECT_0, "ftm_unmarshal_worker did not exit");
            CloseHandle(th_f);
            InterlockedExchange(&fobj.block_qi, 0);

            /* CoReleaseMarshalData must release the TABLESTRONG ref cleanly (not stuck behind leaked in_use) */
            fstm->lpVtbl->Seek(fstm, zero, STREAM_SEEK_SET, NULL);
            hr = CoReleaseMarshalData(fstm);
            CHECK(SUCCEEDED(hr), "FTM CoReleaseMarshalData failed: 0x%08lx", (unsigned long)hr);
            CHECK(fobj.refs == 1, "FtmObj refs leaked after FTM TerminateThread + release: got %ld", fobj.refs);
            fstm->lpVtbl->Release(fstm);
        }
        fobj.ftm->lpVtbl->Release(fobj.ftm);
    }

    CloseHandle(fobj.entered);
    CloseHandle(fobj.release);
    CloseHandle(obj.entered);
    CloseHandle(obj.release);
    CoUninitialize();
}

int main(void)
{
    test_comctl32_subclass();
    test_imm32_terminate();
    test_mmio_terminate();
    test_winmm_driver_and_mmdevapi();
    test_marshal_terminate();
    printf("h48_p1_ter08_com_w2: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H48_P1_TER08_COM_W2_1440 OK\n");
    return g_fail ? 1 : 0;
}
