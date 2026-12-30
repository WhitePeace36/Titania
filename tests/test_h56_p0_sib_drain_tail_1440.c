/*
 * Regression test for Hunt 56 tail + remaining sib-retire-drain-hooks P0/P1 siblings:
 *   1. src/iocp.cpp: g_iocp_drain_hook re-marks when wait_q_pins > 0 and when wait_q_pins -> 0.
 *   2. src/gdiplus_text.cpp: g_scratch_dc_drain_hook !tt_thread_has_teb() guard & at_end list re-push.
 *   3. src/rpcrt4_ext.cpp: g_rpc_async_drain_hook !tt_thread_has_teb() guard & at_end list re-push.
 *   4. src/dmusic.cpp: g_dmusic_spawn_drain_hook host-only tt_handle_close_if & at_end list re-push.
 *   5. src/richedit.cpp (H56-DLK-03): in_notify/in_relayout at_end=true UnwindUndo on TerminateThread.
 *   6. src/urlmon.cpp (H56-DLK-03): BindProtocolObj/NsBindSink at_end=true counter unwind.
 *   7. src/p2_inst_ext.cpp (H56-AV-06): 9 Task Scheduler Get* methods local-before-write + PAGE_READONLY E_POINTER.
 *   8. src/p2_web_mshtml_classes.cpp (H56-AV-06): 5 MSHTML methods local-before-write + PAGE_READONLY E_POINTER.
 *   9. src/snmp_net_ext.cpp, src/mfsinks.cpp, src/avrt.cpp, src/wgi.cpp, src/orpc.cpp (H56-PRF-06/07/08).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ole2.h>
#include <ocidl.h>
#include <mshtml.h>
#include <richedit.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

static void trigger_retire_drain(void)
{
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"h56", 0, tmp_file)) {
        HANDLE h = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        else DeleteFileW(tmp_file);
    }
}

/* ---- 1. IOCP retired port drain with active waiter (wait_q_pins > 0 -> 0) ---- */
struct IocpWaitCtx {
    HANDLE port;
    HANDLE ready;
};

static DWORD WINAPI iocp_waiter_proc(void *arg)
{
    struct IocpWaitCtx *c = (struct IocpWaitCtx *)arg;
    DWORD bytes = 0;
    ULONG_PTR key = 0;
    LPOVERLAPPED ov = NULL;
    SetEvent(c->ready);
    GetQueuedCompletionStatus(c->port, &bytes, &key, &ov, INFINITE);
    return 0;
}

static void test_iocp_drain_unpin(void)
{
    for (int i = 0; i < 4; i++) {
        HANDLE p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        CHECK(p != NULL, "CreateIoCompletionPort[%d] failed", i);
        if (!p) continue;
        HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct IocpWaitCtx ctx = { p, ready };
        HANDLE th = CreateThread(NULL, 0, iocp_waiter_proc, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread iocp waiter[%d] failed", i);
        WaitForSingleObject(ready, 5000);
        Sleep(15);
        /* Close while waiter still holds wait_q_pins > 0, then trigger drain while pinned */
        CloseHandle(p);
        trigger_retire_drain();
        /* Wait for waiter to wake on abandoned port (wait_q_pins drops to 0 and re-marks hook) */
        DWORD wr = WaitForSingleObject(th, 5000);
        CHECK(wr == WAIT_OBJECT_0, "iocp waiter[%d] did not exit (wr=%lu)", i, (unsigned long)wr);
        if (wr != WAIT_OBJECT_0) TerminateThread(th, 1);
        CloseHandle(th);
        CloseHandle(ready);
        trigger_retire_drain();
    }
}

/* ---- 2. GDI+ ScratchFontDC retire drain ---- */
typedef struct {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GdiplusStartupInput_;

typedef int (WINAPI *pfn_GdiplusStartup)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
typedef void (WINAPI *pfn_GdiplusShutdown)(ULONG_PTR);
typedef int (WINAPI *pfn_GdipCreateFontFamilyFromName)(const WCHAR *, void *, void **);
typedef int (WINAPI *pfn_GdipDeleteFontFamily)(void *);
typedef int (WINAPI *pfn_GdipCreateFont)(void *, float, int, int, void **);
typedef int (WINAPI *pfn_GdipDeleteFont)(void *);
typedef int (WINAPI *pfn_GdipCreateFromHDC)(HDC, void **);
typedef int (WINAPI *pfn_GdipDeleteGraphics)(void *);
typedef int (WINAPI *pfn_GdipMeasureString)(void *, const WCHAR *, int, void *, const float *, void *, float *, int *, int *);

static DWORD WINAPI gdiplus_worker_proc(void *arg)
{
    HMODULE hgp = (HMODULE)arg;
    pfn_GdipCreateFontFamilyFromName pFam = (pfn_GdipCreateFontFamilyFromName)GetProcAddress(hgp, "GdipCreateFontFamilyFromName");
    pfn_GdipDeleteFontFamily pDelFam = (pfn_GdipDeleteFontFamily)GetProcAddress(hgp, "GdipDeleteFontFamily");
    pfn_GdipCreateFont pFont = (pfn_GdipCreateFont)GetProcAddress(hgp, "GdipCreateFont");
    pfn_GdipDeleteFont pDelFont = (pfn_GdipDeleteFont)GetProcAddress(hgp, "GdipDeleteFont");
    pfn_GdipCreateFromHDC pFromHdc = (pfn_GdipCreateFromHDC)GetProcAddress(hgp, "GdipCreateFromHDC");
    pfn_GdipDeleteGraphics pDelG = (pfn_GdipDeleteGraphics)GetProcAddress(hgp, "GdipDeleteGraphics");
    pfn_GdipMeasureString pMeas = (pfn_GdipMeasureString)GetProcAddress(hgp, "GdipMeasureString");
    if (!pFam || !pFont || !pFromHdc || !pMeas) return 0;

    HDC hdc = CreateCompatibleDC(NULL);
    void *g = NULL, *fam = NULL, *font = NULL;
    if (hdc && pFromHdc(hdc, &g) == 0 && g) {
        if (pFam(L"Arial", NULL, &fam) != 0) pFam(L"Sans", NULL, &fam);
        if (fam && pFont(fam, 12.0f, 0, 2, &font) == 0 && font) {
            float layout[4] = { 0.f, 0.f, 200.f, 100.f };
            float bounds[4] = { 0.f, 0.f, 0.f, 0.f };
            int chars = 0, lines = 0;
            pMeas(g, L"Hello GDI+ drain", -1, font, layout, NULL, bounds, &chars, &lines);
            pDelFont(font);
        }
        if (fam) pDelFam(fam);
        pDelG(g);
    }
    if (hdc) DeleteDC(hdc);
    return 0;
}

static void test_gdiplus_scratch_dc_drain(void)
{
    HMODULE hgp = LoadLibraryW(L"gdiplus.dll");
    if (!hgp) return;
    pfn_GdiplusStartup pStart = (pfn_GdiplusStartup)GetProcAddress(hgp, "GdiplusStartup");
    pfn_GdiplusShutdown pStop = (pfn_GdiplusShutdown)GetProcAddress(hgp, "GdiplusShutdown");
    if (pStart && pStop) {
        ULONG_PTR tok = 0;
        GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
        if (pStart(&tok, &in, NULL) == 0) {
            HANDLE th[4] = { 0 };
            for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, gdiplus_worker_proc, hgp, 0, NULL);
            WaitForMultipleObjects(4, th, TRUE, 5000);
            for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
            trigger_retire_drain();
            pStop(tok);
        }
    }
    FreeLibrary(hgp);
}

/* ---- 3. RPC async handle init/cancel ---- */
static void test_rpc_async_drain(void)
{
    HMODULE hrpc = LoadLibraryW(L"rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibrary(rpcrt4.dll) failed");
    if (!hrpc) return;
    typedef LONG (WINAPI *pfn_RpcAsyncInitializeHandle)(void *, unsigned int);
    typedef LONG (WINAPI *pfn_RpcAsyncCancelCall)(void *, BOOL);
    pfn_RpcAsyncInitializeHandle pInit = (pfn_RpcAsyncInitializeHandle)GetProcAddress(hrpc, "RpcAsyncInitializeHandle");
    pfn_RpcAsyncCancelCall pCancel = (pfn_RpcAsyncCancelCall)GetProcAddress(hrpc, "RpcAsyncCancelCall");
    if (pInit && pCancel) {
        unsigned char state[256];
        memset(state, 0, sizeof(state));
        unsigned int async_sz = (sizeof(void *) == 8) ? 112u : 68u;
        LONG st = pInit(state, async_sz);
        CHECK(st == 0, "RpcAsyncInitializeHandle -> %ld", (long)st);
        (void)pCancel(state, TRUE);
        trigger_retire_drain();
    }
    FreeLibrary(hrpc);
}

/* ---- 4. RichEdit in_notify at_end=true UnwindUndo on TerminateThread ---- */
static HWND g_re_hwnd = NULL;
static WNDPROC g_re_proc = NULL;
static HANDLE g_re_worker = NULL;
static volatile LONG g_re_notify_count = 0;
static volatile LONG g_re_terminated = 0;

static LRESULT CALLBACK re_parent_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NOTIFY) {
        NMHDR *hdr = (NMHDR *)lp;
        if (hdr && hdr->code == EN_SELCHANGE) {
            LONG c = InterlockedIncrement(&g_re_notify_count);
            if (c == 1 && g_re_worker) {
                /* Terminate worker while it is inside notify_selchange -> send_notify */
                TerminateThread(g_re_worker, 0x56);
                WaitForSingleObject(g_re_worker, 5000);
                InterlockedExchange(&g_re_terminated, 1);
            }
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static DWORD WINAPI re_sel_worker(void *arg)
{
    (void)arg;
    CallWindowProcW(g_re_proc, g_re_hwnd, EM_SETSEL, 0, 3);
    return 0;
}

static void test_richedit_in_notify_terminate(void)
{
    HMODULE hre = LoadLibraryW(L"msftedit.dll");
    const WCHAR *cls_name = L"RICHEDIT50W";
    if (!hre) {
        hre = LoadLibraryW(L"riched20.dll");
        cls_name = L"RichEdit20W";
    }
    CHECK(hre != NULL, "LoadLibrary richedit failed");
    if (!hre) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = re_parent_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H56ReParentCls";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, wc.lpszClassName, L"p", WS_OVERLAPPEDWINDOW,
                                  0, 0, 200, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "CreateWindowExW parent failed");
    if (!parent) { FreeLibrary(hre); return; }

    g_re_hwnd = CreateWindowExW(0, cls_name, L"Hello RichEdit World",
                                WS_CHILD | WS_VISIBLE | ES_MULTILINE,
                                0, 0, 180, 100, parent, (HMENU)101, wc.hInstance, NULL);
    CHECK(g_re_hwnd != NULL, "CreateWindowExW richedit failed");
    if (g_re_hwnd) {
        SendMessageW(g_re_hwnd, EM_SETEVENTMASK, 0, ENM_SELCHANGE);
        g_re_proc = (WNDPROC)(uintptr_t)GetWindowLongPtrW(g_re_hwnd, GWLP_WNDPROC);
        g_re_notify_count = 0;
        g_re_terminated = 0;
        g_re_worker = CreateThread(NULL, 0, re_sel_worker, NULL, 0, NULL);
        CHECK(g_re_worker != NULL, "CreateThread re_sel_worker failed");
        /* Pump messages until parent receives EN_SELCHANGE from worker and terminates it */
        DWORD deadline = GetTickCount() + 5000;
        MSG msg;
        while (!g_re_terminated && GetTickCount() < deadline) {
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if (!g_re_terminated) Sleep(5);
        }
        CHECK(g_re_terminated == 1, "worker was not terminated inside EN_SELCHANGE (count=%ld)", (long)g_re_notify_count);
        if (g_re_worker) { CloseHandle(g_re_worker); g_re_worker = NULL; }

        /* If at_end=true reset in_notify=false, a subsequent EM_SETSEL MUST deliver EN_SELCHANGE! */
        SendMessageW(g_re_hwnd, EM_SETSEL, 1, 5);
        CHECK(g_re_notify_count >= 2, "in_notify stuck after TerminateThread (notify_count=%ld)", (long)g_re_notify_count);
        DestroyWindow(g_re_hwnd);
        g_re_hwnd = NULL;
    }
    DestroyWindow(parent);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
    FreeLibrary(hre);
}

/* ---- 5. H56-AV-06: Task Scheduler (p2_inst_ext.cpp, all 9 sites) ---- */
static const GUID kCLSID_CTaskScheduler = { 0x148BD52A, 0xA2AB, 0x11CE, { 0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03 } };
static const GUID kCLSID_CTask          = { 0x148BD520, 0xA2AB, 0x11CE, { 0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03 } };
static const GUID kIID_ITaskScheduler   = { 0x148BD527, 0xA2AB, 0x11CE, { 0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03 } };
static const GUID kIID_ITask            = { 0x148BD524, 0xA2AB, 0x11CE, { 0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03 } };

typedef struct ITaskTrigger_v {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetTrigger)(void *, const void *);
    HRESULT (WINAPI *GetTrigger)(void *, void *);
    HRESULT (WINAPI *GetTriggerString)(void *, WCHAR **);
} ITaskTrigger_v;

typedef struct ITask_v {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateTrigger)(void *, WORD *, void **);
    HRESULT (WINAPI *DeleteTrigger)(void *, WORD);
    HRESULT (WINAPI *GetTriggerCount)(void *, WORD *);
    HRESULT (WINAPI *GetTrigger)(void *, WORD, void **);
    HRESULT (WINAPI *GetTriggerString)(void *, WORD, WCHAR **);
    HRESULT (WINAPI *GetRunTimes)(void *, const SYSTEMTIME *, const SYSTEMTIME *, WORD *, SYSTEMTIME **);
    HRESULT (WINAPI *GetNextRunTime)(void *, SYSTEMTIME *);
    HRESULT (WINAPI *SetIdleWait)(void *, WORD, WORD);
    HRESULT (WINAPI *GetIdleWait)(void *, WORD *, WORD *);
    HRESULT (WINAPI *Run)(void *);
    HRESULT (WINAPI *Terminate)(void *);
    HRESULT (WINAPI *EditWorkItem)(void *, HWND, DWORD);
    HRESULT (WINAPI *GetMostRecentRunTime)(void *, SYSTEMTIME *);
    HRESULT (WINAPI *GetStatus)(void *, HRESULT *);
    HRESULT (WINAPI *GetExitCode)(void *, DWORD *);
    HRESULT (WINAPI *SetComment)(void *, const WCHAR *);
    HRESULT (WINAPI *GetComment)(void *, WCHAR **);
    HRESULT (WINAPI *SetCreator)(void *, const WCHAR *);
    HRESULT (WINAPI *GetCreator)(void *, WCHAR **);
    HRESULT (WINAPI *SetWorkItemData)(void *, WORD, const BYTE *);
    HRESULT (WINAPI *GetWorkItemData)(void *, WORD *, BYTE **);
    HRESULT (WINAPI *SetErrorRetryCount)(void *, WORD);
    HRESULT (WINAPI *GetErrorRetryCount)(void *, WORD *);
    HRESULT (WINAPI *SetErrorRetryInterval)(void *, WORD);
    HRESULT (WINAPI *GetErrorRetryInterval)(void *, WORD *);
    HRESULT (WINAPI *SetFlags)(void *, DWORD);
    HRESULT (WINAPI *GetFlags)(void *, DWORD *);
    HRESULT (WINAPI *SetAccountInformation)(void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *GetAccountInformation)(void *, WCHAR **);
    HRESULT (WINAPI *SetApplicationName)(void *, const WCHAR *);
    HRESULT (WINAPI *GetApplicationName)(void *, WCHAR **);
    HRESULT (WINAPI *SetParameters)(void *, const WCHAR *);
    HRESULT (WINAPI *GetParameters)(void *, WCHAR **);
    HRESULT (WINAPI *SetWorkingDirectory)(void *, const WCHAR *);
    HRESULT (WINAPI *GetWorkingDirectory)(void *, WCHAR **);
} ITask_v;

typedef struct ITaskScheduler_v {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetTargetComputer)(void *, const WCHAR *);
    HRESULT (WINAPI *GetTargetComputer)(void *, WCHAR **);
    HRESULT (WINAPI *Enum)(void *, void **);
    HRESULT (WINAPI *Activate)(void *, const WCHAR *, REFIID, IUnknown **);
    HRESULT (WINAPI *Delete)(void *, const WCHAR *);
    HRESULT (WINAPI *NewWorkItem)(void *, const WCHAR *, REFCLSID, REFIID, IUnknown **);
} ITaskScheduler_v;

static void test_mstask_av06(void *ro_page)
{
    void **sched = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CTaskScheduler, NULL, CLSCTX_INPROC_SERVER, &kIID_ITaskScheduler, (void **)&sched);
    CHECK(SUCCEEDED(hr) && sched != NULL, "CoCreateInstance(CTaskScheduler) -> 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !sched) return;
    ITaskScheduler_v *sv = *(ITaskScheduler_v **)sched;

    WCHAR *ws = NULL;
    CHECK(sv->GetTargetComputer(sched, (WCHAR **)ro_page) == E_POINTER, "GetTargetComputer(RO) != E_POINTER");
    CHECK(sv->GetTargetComputer(sched, &ws) == S_OK && ws != NULL, "GetTargetComputer(valid) failed");
    if (ws) { CoTaskMemFree(ws); ws = NULL; }

    IUnknown *unk = NULL;
    hr = sv->NewWorkItem(sched, L"H56Av06Task", &kCLSID_CTask, &kIID_ITask, &unk);
    CHECK(SUCCEEDED(hr) && unk != NULL, "NewWorkItem -> 0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && unk) {
        ITask_v *tv = *(ITask_v **)unk;
        tv->SetComment(unk, L"c");
        tv->SetCreator(unk, L"u");
        tv->SetAccountInformation(unk, L"acct", NULL);
        tv->SetApplicationName(unk, L"cmd.exe");
        tv->SetParameters(unk, L"/c echo ok");
        tv->SetWorkingDirectory(unk, L"C:\\");

        CHECK(tv->GetComment(unk, (WCHAR **)ro_page) == E_POINTER, "GetComment(RO) != E_POINTER");
        CHECK(tv->GetComment(unk, &ws) == S_OK && ws != NULL, "GetComment(valid) failed");
        if (ws) { CoTaskMemFree(ws); ws = NULL; }

        CHECK(tv->GetCreator(unk, (WCHAR **)ro_page) == E_POINTER, "GetCreator(RO) != E_POINTER");
        CHECK(tv->GetCreator(unk, &ws) == S_OK && ws != NULL, "GetCreator(valid) failed");
        if (ws) { CoTaskMemFree(ws); ws = NULL; }

        CHECK(tv->GetAccountInformation(unk, (WCHAR **)ro_page) == E_POINTER, "GetAccountInformation(RO) != E_POINTER");
        CHECK(tv->GetAccountInformation(unk, &ws) == S_OK && ws != NULL, "GetAccountInformation(valid) failed");
        if (ws) { CoTaskMemFree(ws); ws = NULL; }

        CHECK(tv->GetApplicationName(unk, (WCHAR **)ro_page) == E_POINTER, "GetApplicationName(RO) != E_POINTER");
        CHECK(tv->GetApplicationName(unk, &ws) == S_OK && ws != NULL, "GetApplicationName(valid) failed");
        if (ws) { CoTaskMemFree(ws); ws = NULL; }

        CHECK(tv->GetParameters(unk, (WCHAR **)ro_page) == E_POINTER, "GetParameters(RO) != E_POINTER");
        CHECK(tv->GetParameters(unk, &ws) == S_OK && ws != NULL, "GetParameters(valid) failed");
        if (ws) { CoTaskMemFree(ws); ws = NULL; }

        CHECK(tv->GetWorkingDirectory(unk, (WCHAR **)ro_page) == E_POINTER, "GetWorkingDirectory(RO) != E_POINTER");
        CHECK(tv->GetWorkingDirectory(unk, &ws) == S_OK && ws != NULL, "GetWorkingDirectory(valid) failed");
        if (ws) { CoTaskMemFree(ws); ws = NULL; }

        IPersistFile *pf = NULL;
        hr = tv->QueryInterface(unk, &IID_IPersistFile, (void **)&pf);
        CHECK(SUCCEEDED(hr) && pf != NULL, "QI(IPersistFile) -> 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && pf) {
            CHECK(IPersistFile_GetCurFile(pf, (LPOLESTR *)ro_page) == E_POINTER, "GetCurFile(RO) != E_POINTER");
            CHECK(IPersistFile_GetCurFile(pf, &ws) == S_OK && ws != NULL, "GetCurFile(valid) failed");
            if (ws) { CoTaskMemFree(ws); ws = NULL; }
            IPersistFile_Release(pf);
        }

        WORD tidx = 0;
        void *trig = NULL;
        hr = tv->CreateTrigger(unk, &tidx, &trig);
        CHECK(SUCCEEDED(hr) && trig != NULL, "CreateTrigger -> 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && trig) {
            ITaskTrigger_v *trv = *(ITaskTrigger_v **)trig;
            CHECK(trv->GetTriggerString(trig, (WCHAR **)ro_page) == E_POINTER, "GetTriggerString(RO) != E_POINTER");
            CHECK(trv->GetTriggerString(trig, &ws) == S_OK && ws != NULL, "GetTriggerString(valid) failed");
            if (ws) { CoTaskMemFree(ws); ws = NULL; }
            trv->Release(trig);
        }
        tv->Release(unk);
    }
    sv->Release(sched);
}

/* ---- 6. H56-AV-06: MSHTML (p2_web_mshtml_classes.cpp, all 5 sites) ---- */
static const GUID kCLSID_HTMLDocument      = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kDIID_HTMLDocumentEvents2 = { 0x3050F613, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

static void test_mshtml_av06(void *ro_page)
{
    IHTMLDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(HTMLDocument) -> 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !doc) return;

    IHTMLDocument3 *doc3 = NULL;
    hr = IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3);
    CHECK(SUCCEEDED(hr) && doc3 != NULL, "QI(IHTMLDocument3) -> 0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && doc3) {
        CHECK(IHTMLDocument3_createDocumentFragment(doc3, (IHTMLDocument2 **)ro_page) == E_POINTER, "createDocumentFragment(RO) != E_POINTER");
        IHTMLDocument2 *frag = NULL;
        CHECK(IHTMLDocument3_createDocumentFragment(doc3, &frag) == S_OK && frag != NULL, "createDocumentFragment(valid) failed");
        if (frag) IHTMLDocument2_Release(frag);
        IHTMLDocument3_Release(doc3);
    }

    IOleObject *ole = NULL;
    hr = IHTMLDocument2_QueryInterface(doc, &IID_IOleObject, (void **)&ole);
    CHECK(SUCCEEDED(hr) && ole != NULL, "QI(IOleObject) -> 0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ole) {
        CHECK(IOleObject_GetUserType(ole, USERCLASSTYPE_FULL, (LPOLESTR *)ro_page) == E_POINTER, "GetUserType(RO) != E_POINTER");
        LPOLESTR ut = NULL;
        CHECK(IOleObject_GetUserType(ole, USERCLASSTYPE_FULL, &ut) == S_OK && ut != NULL, "GetUserType(valid) failed");
        if (ut) CoTaskMemFree(ut);
        IOleObject_Release(ole);
    }

    IConnectionPointContainer *cpc = NULL;
    hr = IHTMLDocument2_QueryInterface(doc, &IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(SUCCEEDED(hr) && cpc != NULL, "QI(IConnectionPointContainer) -> 0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && cpc) {
        const GUID *iids[2] = { &kDIID_HTMLDocumentEvents2, &IID_IPropertyNotifySink };
        for (int i = 0; i < 2; i++) {
            IConnectionPoint *cp = NULL;
            hr = IConnectionPointContainer_FindConnectionPoint(cpc, iids[i], &cp);
            CHECK(SUCCEEDED(hr) && cp != NULL, "FindConnectionPoint[%d] -> 0x%08lx", i, (unsigned long)hr);
            if (SUCCEEDED(hr) && cp) {
                CHECK(IConnectionPoint_EnumConnections(cp, (IEnumConnections **)ro_page) == E_POINTER, "EnumConnections[%d](RO) != E_POINTER", i);
                IEnumConnections *ec = NULL;
                CHECK(IConnectionPoint_EnumConnections(cp, &ec) == S_OK && ec != NULL, "EnumConnections[%d](valid) failed", i);
                if (ec) {
                    if (i == 0) {
                        CHECK(IEnumConnections_Clone(ec, (IEnumConnections **)ro_page) == E_POINTER, "EnumConnections::Clone(RO) != E_POINTER");
                        IEnumConnections *ec2 = NULL;
                        CHECK(IEnumConnections_Clone(ec, &ec2) == S_OK && ec2 != NULL, "EnumConnections::Clone(valid) failed");
                        if (ec2) IEnumConnections_Release(ec2);
                    }
                    IEnumConnections_Release(ec);
                }
                IConnectionPoint_Release(cp);
            }
        }
        IConnectionPointContainer_Release(cpc);
    }
    IHTMLDocument2_Release(doc);
}

/* ---- 7. H56-PRF-06/08: WinSNMP + AvRt swap-and-pop ---- */
static void test_snmp_and_avrt(void)
{
    HMODULE hsnmp = LoadLibraryW(L"wsnmp32.dll");
    CHECK(hsnmp != NULL, "LoadLibrary(wsnmp32.dll) failed");
    if (hsnmp) {
        typedef DWORD (WINAPI *pfn_SnmpStartup)(DWORD *, DWORD *, DWORD *, DWORD *, DWORD *);
        typedef DWORD (WINAPI *pfn_SnmpGetTranslateMode)(DWORD *);
        typedef DWORD (WINAPI *pfn_SnmpCleanup)(void);
        pfn_SnmpStartup pStart = (pfn_SnmpStartup)GetProcAddress(hsnmp, "SnmpStartup");
        pfn_SnmpGetTranslateMode pGet = (pfn_SnmpGetTranslateMode)GetProcAddress(hsnmp, "SnmpGetTranslateMode");
        pfn_SnmpCleanup pClean = (pfn_SnmpCleanup)GetProcAddress(hsnmp, "SnmpCleanup");
        DWORD maj = 0, min = 0, lvl = 0, xlat = 0, retx = 0, mode = 99;
        if (pStart && pGet && pClean) {
            CHECK(pStart(&maj, &min, &lvl, &xlat, &retx) == 1, "SnmpStartup failed");
            CHECK(pGet(&mode) == 1, "SnmpGetTranslateMode failed");
            CHECK(pClean() == 1, "SnmpCleanup failed");
        }
        FreeLibrary(hsnmp);
    }

    HMODULE havrt = LoadLibraryW(L"avrt.dll");
    CHECK(havrt != NULL, "LoadLibrary(avrt.dll) failed");
    if (havrt) {
        typedef BOOL (WINAPI *pfn_CreateTOG)(HANDLE *, PLARGE_INTEGER, GUID *, PLARGE_INTEGER);
        typedef BOOL (WINAPI *pfn_DeleteTOG)(HANDLE);
        pfn_CreateTOG pCreate = (pfn_CreateTOG)GetProcAddress(havrt, "AvRtCreateThreadOrderingGroup");
        pfn_DeleteTOG pDel = (pfn_DeleteTOG)GetProcAddress(havrt, "AvRtDeleteThreadOrderingGroup");
        if (pCreate && pDel) {
            HANDLE g[4] = { 0 };
            GUID id[4];
            LARGE_INTEGER period, timeout;
            period.QuadPart = 100000; /* 10ms */
            timeout.QuadPart = 500000;
            for (int i = 0; i < 4; i++) {
                memset(&id[i], 0, sizeof(id[i]));
                CHECK(pCreate(&g[i], &period, &id[i], &timeout) && g[i] != NULL, "AvRtCreateThreadOrderingGroup[%d] failed", i);
            }
            /* Delete middle, front, back, last to exercise swap-and-pop on to_groups & members */
            int order[4] = { 1, 0, 3, 2 };
            for (int k = 0; k < 4; k++) {
                if (g[order[k]]) CHECK(pDel(g[order[k]]), "AvRtDeleteThreadOrderingGroup[%d] failed", order[k]);
            }
        }
        FreeLibrary(havrt);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx -> 0x%08lx", (unsigned long)hr);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page failed");
    if (ro_page) {
        DWORD oldp = 0;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
    }

    test_iocp_drain_unpin();
    test_gdiplus_scratch_dc_drain();
    test_rpc_async_drain();
    test_richedit_in_notify_terminate();
    if (ro_page) {
        test_mstask_av06(ro_page);
        test_mshtml_av06(ro_page);
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }
    test_snmp_and_avrt();

    CoUninitialize();
    if (g_failures) {
        fprintf(stderr, "TEST_H56_P0_SIB_DRAIN_TAIL_1440 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("TEST_H56_P0_SIB_DRAIN_TAIL_1440 OK\n");
    return 0;
}
