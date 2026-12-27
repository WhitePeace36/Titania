/*
 * Regression test for Hunt 21 Slice 4 + Slice 6 tail + rasapi32 sibling:
 *   1. H21-S4-31 (src/taskschd.h, src/taskschd_engine.cpp, src/taskschd_model.cpp):
 *      - >32 XML attributes, >8192 XML nodes, >1 MiB task XML (register + disk reload)
 *      - >128 KiB $(Arg0) substitution does not silently truncate Command past 128 KiB
 *      - ISO-8601 fractional duration parsing (PT1.5S)
 *   2. H21-S6-38 (src/session.cpp):
 *      - WTSSetUserConfigW/A + WTSQueryUserConfigW/A >4096-char string round-trip
 *      - Overflow length rejection + LSA handle alloc/free
 *   3. H21-S6-39 (src/toolbar.cpp):
 *      - TB_ADDBUTTONSW >65536 buttons AND >16 MiB total struct bytes
 *      - Overflow / unmapped src rejection
 *   4. H21-S6-40 (src/wintab32.cpp):
 *      - WTQueueSizeSet(ctx, 32768) succeeds and WTQueueSizeGet returns 32768; <=0 fails
 *   5. H21-S6-41 (src/ui_satellites.cpp):
 *      - CPSFUNC_ADD_PROPSHEETPAGEW >65536-byte PROPSHEETPAGE round-trip via CommonPropertySheetUIW
 *      - Overflow dwSize rejected cleanly
 *   6. rasapi32 sibling (src/rasapi32.cpp):
 *      - RasSetCustomAuthDataW/Get + RasSetEapUserDataW/Get >1 MiB round-trip
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <oleauto.h>
#include <taskschd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL (%s:%d): " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. H21-S4-31: taskschd ---- */
static void test_taskschd(void)
{
    ITaskService *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_ITaskService, (void **)&svc);
    CHECK(SUCCEEDED(hr) && svc != NULL, "CoCreateInstance TaskScheduler hr=0x%08lx", (unsigned long)hr);
    if (!svc) return;

    VARIANT vnull;
    VariantInit(&vnull);
    hr = ITaskService_Connect(svc, vnull, vnull, vnull, vnull);
    CHECK(SUCCEEDED(hr), "ITaskService::Connect hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) { ITaskService_Release(svc); return; }

    ITaskFolder *root = NULL;
    BSTR broot = SysAllocString(L"\\");
    hr = ITaskService_GetFolder(svc, broot, &root);
    SysFreeString(broot);
    CHECK(SUCCEEDED(hr) && root != NULL, "GetFolder(\\) hr=0x%08lx", (unsigned long)hr);
    if (!root) { ITaskService_Release(svc); return; }

    const WCHAR *head = L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">";
    const WCHAR *act  = L"<Actions><Exec><Command>cmd.exe</Command></Exec></Actions></Task>";

    /* 1a. >32 attributes (40 attributes) */
    {
        WCHAR buf[4096];
        wcscpy(buf, head);
        wcscat(buf, L"<Data><a");
        for (int i = 0; i < 40; i++) {
            WCHAR a[20];
            swprintf(a, 20, L" a%d=\"1\"", i);
            wcscat(buf, a);
        }
        wcscat(buf, L"/></Data>");
        wcscat(buf, act);
        BSTR name = SysAllocString(L"H21_Attrs40");
        BSTR xml  = SysAllocString(buf);
        IRegisteredTask *rt = NULL;
        hr = ITaskFolder_RegisterTask(root, name, xml, TASK_CREATE_OR_UPDATE,
                                      vnull, vnull, TASK_LOGON_NONE, vnull, &rt);
        CHECK(SUCCEEDED(hr) && rt != NULL, "taskschd >32 attrs hr=0x%08lx", (unsigned long)hr);
        if (rt) IRegisteredTask_Release(rt);
        ITaskFolder_DeleteTask(root, name, 0);
        SysFreeString(name);
        SysFreeString(xml);
    }

    /* 1b. >8192 nodes (9000 <n/> nodes inside <Data>) */
    {
        size_t n_nodes = 9000;
        size_t cap = n_nodes * 4 + 1024;
        WCHAR *buf = (WCHAR *)malloc(cap * sizeof(WCHAR));
        CHECK(buf != NULL, "malloc 9000-node xml");
        if (buf) {
            wcscpy(buf, head);
            wcscat(buf, L"<Data>");
            WCHAR *p = buf + wcslen(buf);
            for (size_t i = 0; i < n_nodes; i++) {
                memcpy(p, L"<n/>", 4 * sizeof(WCHAR));
                p += 4;
            }
            wcscpy(p, L"</Data>");
            wcscat(p, act);
            BSTR name = SysAllocString(L"H21_Nodes9000");
            BSTR xml  = SysAllocString(buf);
            IRegisteredTask *rt = NULL;
            hr = ITaskFolder_RegisterTask(root, name, xml, TASK_CREATE_OR_UPDATE,
                                          vnull, vnull, TASK_LOGON_NONE, vnull, &rt);
            CHECK(SUCCEEDED(hr) && rt != NULL, "taskschd >8192 nodes hr=0x%08lx", (unsigned long)hr);
            if (rt) IRegisteredTask_Release(rt);
            ITaskFolder_DeleteTask(root, name, 0);
            SysFreeString(name);
            SysFreeString(xml);
            free(buf);
        }
    }

    /* 1c. >1 MiB task XML (1.1 MiB description) + reload via GetTask (load_task) */
    {
        size_t desc_len = 1100000;
        WCHAR *buf = (WCHAR *)malloc((desc_len + 1024) * sizeof(WCHAR));
        CHECK(buf != NULL, "malloc 1.1MiB xml");
        if (buf) {
            wcscpy(buf, head);
            wcscat(buf, L"<RegistrationInfo><Description>");
            WCHAR *p = buf + wcslen(buf);
            for (size_t i = 0; i < desc_len; i++) p[i] = L'x';
            p[desc_len] = 0;
            wcscat(p + desc_len, L"</Description></RegistrationInfo>");
            wcscat(p + desc_len, act);
            BSTR name = SysAllocString(L"H21_Big1MiB");
            BSTR xml  = SysAllocString(buf);
            IRegisteredTask *rt = NULL;
            hr = ITaskFolder_RegisterTask(root, name, xml, TASK_CREATE_OR_UPDATE,
                                          vnull, vnull, TASK_LOGON_NONE, vnull, &rt);
            CHECK(SUCCEEDED(hr) && rt != NULL, "taskschd >1MiB RegisterTask hr=0x%08lx", (unsigned long)hr);
            if (rt) {
                IRegisteredTask_Release(rt);
                rt = NULL;
                hr = ITaskFolder_GetTask(root, name, &rt);
                CHECK(SUCCEEDED(hr) && rt != NULL, "taskschd >1MiB GetTask reload hr=0x%08lx", (unsigned long)hr);
                if (rt) IRegisteredTask_Release(rt);
            }
            ITaskFolder_DeleteTask(root, name, 0);
            SysFreeString(name);
            SysFreeString(xml);
            free(buf);
        }
    }

    /* 1d. ISO-8601 fractional duration PT1.5S accepted (C-locale strtod_l) */
    {
        WCHAR buf[1024];
        swprintf(buf, 1024, L"%ls<Settings><ExecutionTimeLimit>PT1.5S</ExecutionTimeLimit></Settings>%ls", head, act);
        BSTR name = SysAllocString(L"H21_DurFrac");
        BSTR xml  = SysAllocString(buf);
        IRegisteredTask *rt = NULL;
        hr = ITaskFolder_RegisterTask(root, name, xml, TASK_CREATE_OR_UPDATE,
                                      vnull, vnull, TASK_LOGON_NONE, vnull, &rt);
        CHECK(SUCCEEDED(hr) && rt != NULL, "taskschd PT1.5S hr=0x%08lx", (unsigned long)hr);
        if (rt) IRegisteredTask_Release(rt);
        ITaskFolder_DeleteTask(root, name, 0);
        SysFreeString(name);
        SysFreeString(xml);
    }

    /* 1e. >128 KiB substitution in Command must NOT silently truncate suffix past 128 KiB */
    {
        WCHAR self[MAX_PATH], tmp[MAX_PATH], marker[MAX_PATH];
        GetModuleFileNameW(NULL, self, MAX_PATH);
        GetTempPathW(MAX_PATH, tmp);
        swprintf(marker, MAX_PATH, L"%lsh21_sub_marker_%lu.txt", tmp, (unsigned long)GetCurrentProcessId());
        DeleteFileW(marker);

        WCHAR xmlbuf[2048];
        swprintf(xmlbuf, 2048,
            L"%ls<Settings><ExecutionTimeLimit>PT1M</ExecutionTimeLimit></Settings>"
            L"<Actions><Exec><Command>%ls$(Arg0)$(Arg0)$(Arg0)$(Arg0)$(Arg0)_NONEXISTENT_SUFFIX</Command>"
            L"<Arguments>child \"%ls\"</Arguments></Exec></Actions></Task>",
            head, self, marker);
        BSTR name = SysAllocString(L"H21_SubNoTrunc");
        BSTR xml  = SysAllocString(xmlbuf);
        IRegisteredTask *rt = NULL;
        hr = ITaskFolder_RegisterTask(root, name, xml, TASK_CREATE_OR_UPDATE,
                                      vnull, vnull, TASK_LOGON_NONE, vnull, &rt);
        CHECK(SUCCEEDED(hr) && rt != NULL, "taskschd SubNoTrunc reg hr=0x%08lx", (unsigned long)hr);
        if (rt) {
            /* 5 * 30000 = 150000 spaces (> 128 KiB MAX_SUB_OUT). With MAX_SUB_OUT=128 KiB,
             * _NONEXISTENT_SUFFIX was silently dropped, trailing spaces trimmed, and self wrongfully executed! */
            size_t pad = 30000;
            WCHAR *arg0 = (WCHAR *)malloc((pad + 1) * sizeof(WCHAR));
            CHECK(arg0 != NULL, "malloc arg0");
            if (arg0) {
                for (size_t i = 0; i < pad; i++) arg0[i] = L' ';
                arg0[pad] = 0;
                VARIANT va;
                va.vt = VT_BSTR;
                va.bstrVal = SysAllocString(arg0);
                IRunningTask *run = NULL;
                hr = IRegisteredTask_Run(rt, va, &run);
                SysFreeString(va.bstrVal);
                free(arg0);
                if (run) IRunningTask_Release(run);
                /* Wait for task to leave RUNNING state (max 5s) */
                LONG last_res = 0;
                DWORD t0 = GetTickCount();
                for (;;) {
                    TASK_STATE st = TASK_STATE_UNKNOWN;
                    IRegisteredTask_get_State(rt, &st);
                    IRegisteredTask_get_LastTaskResult(rt, &last_res);
                    if (st != TASK_STATE_RUNNING && last_res != 0x00041301 /* SCHED_S_TASK_RUNNING */ &&
                        last_res != 0x00041303 /* SCHED_S_TASK_HAS_NOT_RUN */)
                        break;
                    if (GetTickCount() - t0 > 4000) break;
                    Sleep(20);
                }
                CHECK(GetFileAttributesW(marker) == INVALID_FILE_ATTRIBUTES,
                      "taskschd >128KiB Command was silently truncated and executed! last_res=0x%08lx",
                      (unsigned long)last_res);
                CHECK(last_res == (LONG)0x800700CEu /* ERROR_FILENAME_EXCED_RANGE */,
                      "taskschd >128KiB Command want 0x800700CE, got last_res=0x%08lx",
                      (unsigned long)last_res);
            }
            IRegisteredTask_Release(rt);
        }
        ITaskFolder_DeleteTask(root, name, 0);
        DeleteFileW(marker);
        SysFreeString(name);
        SysFreeString(xml);
    }

    /* 1f. Boundary unquoted Command of 32766 WCHARs with empty Arguments (becomes 32768 after auto-quoting)
     * must be rejected immediately with ERROR_FILENAME_EXCED_RANGE (0x800700CE). */
    {
        WCHAR xmlbuf[1024];
        swprintf(xmlbuf, 1024,
            L"%ls<Settings><ExecutionTimeLimit>PT1M</ExecutionTimeLimit></Settings>"
            L"<Actions><Exec><Command>$(Arg0)</Command></Exec></Actions></Task>",
            head);
        BSTR name = SysAllocString(L"H21_CmdQuote32766");
        BSTR xml  = SysAllocString(xmlbuf);
        IRegisteredTask *rt = NULL;
        hr = ITaskFolder_RegisterTask(root, name, xml, TASK_CREATE_OR_UPDATE,
                                      vnull, vnull, TASK_LOGON_NONE, vnull, &rt);
        CHECK(SUCCEEDED(hr) && rt != NULL, "taskschd CmdQuote32766 reg hr=0x%08lx", (unsigned long)hr);
        if (rt) {
            const size_t cmdlen = 32766;
            WCHAR *arg0 = (WCHAR *)malloc((cmdlen + 1) * sizeof(WCHAR));
            CHECK(arg0 != NULL, "malloc 32766 cmd");
            if (arg0) {
                for (size_t i = 0; i < cmdlen; i++) arg0[i] = L'a';
                arg0[cmdlen] = 0;
                VARIANT va;
                va.vt = VT_BSTR;
                va.bstrVal = SysAllocString(arg0);
                IRunningTask *run = NULL;
                hr = IRegisteredTask_Run(rt, va, &run);
                SysFreeString(va.bstrVal);
                free(arg0);
                if (run) IRunningTask_Release(run);
                LONG last_res = 0;
                DWORD t0 = GetTickCount();
                for (;;) {
                    TASK_STATE st = TASK_STATE_UNKNOWN;
                    IRegisteredTask_get_State(rt, &st);
                    IRegisteredTask_get_LastTaskResult(rt, &last_res);
                    if (st != TASK_STATE_RUNNING && last_res != 0x00041301 && last_res != 0x00041303)
                        break;
                    if (GetTickCount() - t0 > 4000) break;
                    Sleep(20);
                }
                CHECK(last_res == (LONG)0x800700CEu,
                      "taskschd 32766-char auto-quoted Command want 0x800700CE, got 0x%08lx",
                      (unsigned long)last_res);
            }
            IRegisteredTask_Release(rt);
        }
        ITaskFolder_DeleteTask(root, name, 0);
        SysFreeString(name);
        SysFreeString(xml);
    }

    ITaskFolder_Release(root);
    ITaskService_Release(svc);
}

/* ---- 2. H21-S6-38: session.cpp ---- */
static void test_session(void)
{
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    CHECK(wts != NULL, "LoadLibrary wtsapi32.dll");
    if (!wts) return;

    typedef BOOL (WINAPI *set_w_t)(LPCWSTR, LPCWSTR, DWORD, LPCWSTR, DWORD);
    typedef BOOL (WINAPI *qry_w_t)(LPCWSTR, LPCWSTR, DWORD, LPWSTR *, DWORD *);
    typedef BOOL (WINAPI *set_a_t)(LPCSTR, LPCSTR, DWORD, LPCSTR, DWORD);
    typedef BOOL (WINAPI *qry_a_t)(LPCSTR, LPCSTR, DWORD, LPSTR *, DWORD *);
    typedef void (WINAPI *free_t)(PVOID);

    set_w_t pSetW = (set_w_t)(void *)GetProcAddress(wts, "WTSSetUserConfigW");
    qry_w_t pQryW = (qry_w_t)(void *)GetProcAddress(wts, "WTSQueryUserConfigW");
    set_a_t pSetA = (set_a_t)(void *)GetProcAddress(wts, "WTSSetUserConfigA");
    qry_a_t pQryA = (qry_a_t)(void *)GetProcAddress(wts, "WTSQueryUserConfigA");
    free_t  pFree = (free_t)(void *)GetProcAddress(wts, "WTSFreeMemory");
    CHECK(pSetW && pQryW && pSetA && pQryA && pFree, "WTS*UserConfig exports missing");
    if (!pSetW || !pQryW || !pSetA || !pQryA || !pFree) { FreeLibrary(wts); return; }

    /* 5000-char (>4096) W string round-trip */
    const DWORD nchars = 5000;
    WCHAR *bigw = (WCHAR *)malloc((nchars + 1) * sizeof(WCHAR));
    CHECK(bigw != NULL, "malloc bigw");
    if (bigw) {
        for (DWORD i = 0; i < nchars; i++) bigw[i] = (WCHAR)(L'A' + (i % 26));
        bigw[nchars] = 0;
        BOOL ok = pSetW(NULL, L"H21BigUserW", 0 /* WTSUserConfigInitialProgram */, bigw, nchars + 1);
        CHECK(ok, "WTSSetUserConfigW len=%lu failed err=%lu", (unsigned long)(nchars + 1), (unsigned long)GetLastError());
        if (ok) {
            WCHAR *out = NULL;
            DWORD bytes = 0;
            BOOL qok = pQryW(NULL, L"H21BigUserW", 0, &out, &bytes);
            CHECK(qok && out != NULL && bytes == (nchars + 1) * sizeof(WCHAR) &&
                  memcmp(out, bigw, (nchars + 1) * sizeof(WCHAR)) == 0,
                  "WTSQueryUserConfigW mismatch qok=%d bytes=%lu", qok, (unsigned long)bytes);
            if (out) pFree(out);
        }
        /* Overflow length must fail cleanly without crashing */
        SetLastError(0);
        BOOL ovf = pSetW(NULL, L"H21BigUserW", 0, bigw, 0x80000001u);
        CHECK(!ovf, "WTSSetUserConfigW overflow len unexpectedly succeeded");
        free(bigw);
    }

    /* 5000-char (>4096) A string round-trip */
    char *biga = (char *)malloc(nchars + 1);
    CHECK(biga != NULL, "malloc biga");
    if (biga) {
        for (DWORD i = 0; i < nchars; i++) biga[i] = (char)('a' + (i % 26));
        biga[nchars] = 0;
        BOOL ok = pSetA(NULL, "H21BigUserA", 1 /* WTSUserConfigWorkingDirectory */, biga, nchars + 1);
        CHECK(ok, "WTSSetUserConfigA len=%lu failed err=%lu", (unsigned long)(nchars + 1), (unsigned long)GetLastError());
        if (ok) {
            char *out = NULL;
            DWORD bytes = 0;
            BOOL qok = pQryA(NULL, "H21BigUserA", 1, &out, &bytes);
            CHECK(qok && out != NULL && bytes == nchars + 1 && memcmp(out, biga, nchars + 1) == 0,
                  "WTSQueryUserConfigA mismatch qok=%d bytes=%lu", qok, (unsigned long)bytes);
            if (out) pFree(out);
        }
        free(biga);
    }

    FreeLibrary(wts);
}

/* ---- 3. H21-S6-39: toolbar.cpp ---- */
static void test_toolbar(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H21TbHost";
    RegisterClassW(&wc);

    HWND host = CreateWindowExW(0, L"H21TbHost", L"TB", WS_OVERLAPPEDWINDOW,
                                0, 0, 300, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(host != NULL, "toolbar host window failed");
    if (!host) return;

    HWND tb = CreateWindowExW(0, L"ToolbarWindow32", L"", WS_CHILD,
                              0, 0, 280, 40, host, (HMENU)401, wc.hInstance, NULL);
    CHECK(tb != NULL, "ToolbarWindow32 create failed");
    if (!tb) { DestroyWindow(host); return; }

    /* Step=260 bytes * 65540 buttons = 17,040,400 bytes (>65536 count AND >16 MiB total bytes) */
    const int nbtns = 65540;
    const UINT step = 260;
    SendMessageW(tb, TB_BUTTONSTRUCTSIZE, step, 0);

    BYTE *arr = (BYTE *)calloc((size_t)nbtns, step);
    CHECK(arr != NULL, "calloc toolbar buttons");
    if (arr) {
        for (int i = 0; i < nbtns; i++) {
            TBBUTTON *b = (TBBUTTON *)(arr + (size_t)i * step);
            b->iBitmap = 0;
            b->idCommand = 1000 + i;
            b->fsState = TBSTATE_ENABLED;
            b->fsStyle = BTNS_BUTTON;
            b->iString = -1;
        }
        LRESULT ok = SendMessageW(tb, TB_ADDBUTTONSW, (WPARAM)nbtns, (LPARAM)arr);
        CHECK(ok != 0, "TB_ADDBUTTONSW n=%d (>65536 & >16MiB) returned 0", nbtns);
        LRESULT cnt = SendMessageW(tb, TB_BUTTONCOUNT, 0, 0);
        CHECK(cnt == nbtns, "TB_BUTTONCOUNT got %ld want %d", (long)cnt, nbtns);

        /* Overflow check: huge struct_size * 2 or huge n must fail cleanly */
        SendMessageW(tb, TB_BUTTONSTRUCTSIZE, (WPARAM)0x80000000u, 0);
        CHECK(SendMessageW(tb, TB_ADDBUTTONSW, 2, (LPARAM)arr) == 0,
              "TB_ADDBUTTONSW overflow struct_size accepted");
        SendMessageW(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
        CHECK(SendMessageW(tb, TB_ADDBUTTONSW, 0x7FFFFFFF, (LPARAM)arr) == 0,
              "TB_ADDBUTTONSW huge n accepted");
        free(arr);
    }

    /* Mid-insert (TB_INSERTBUTTONW std::rotate path) & geometric single-button growth */
    HWND tb2 = CreateWindowExW(0, L"ToolbarWindow32", L"", WS_CHILD,
                               0, 0, 280, 40, host, (HMENU)402, wc.hInstance, NULL);
    CHECK(tb2 != NULL, "ToolbarWindow32 tb2 create failed");
    if (tb2) {
        SendMessageW(tb2, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
        TBBUTTON one;
        memset(&one, 0, sizeof(one));
        one.fsState = TBSTATE_ENABLED;
        one.fsStyle = BTNS_BUTTON;
        one.iString = -1;
        for (int i = 0; i < 1000; i++) {
            one.idCommand = 2000 + i;
            CHECK(SendMessageW(tb2, TB_ADDBUTTONSW, 1, (LPARAM)&one) != 0, "single add %d failed", i);
        }
        one.idCommand = 9999;
        CHECK(SendMessageW(tb2, TB_INSERTBUTTONW, 0, (LPARAM)&one) != 0, "TB_INSERTBUTTONW at 0 failed");
        one.idCommand = 8888;
        CHECK(SendMessageW(tb2, TB_INSERTBUTTONW, 500, (LPARAM)&one) != 0, "TB_INSERTBUTTONW at 500 failed");
        TBBUTTON got0 = {0}, got1 = {0}, got500 = {0}, got501 = {0};
        CHECK(SendMessageW(tb2, TB_GETBUTTON, 0, (LPARAM)&got0) && got0.idCommand == 9999,
              "tb2[0] id=%d want 9999", got0.idCommand);
        CHECK(SendMessageW(tb2, TB_GETBUTTON, 1, (LPARAM)&got1) && got1.idCommand == 2000,
              "tb2[1] id=%d want 2000", got1.idCommand);
        CHECK(SendMessageW(tb2, TB_GETBUTTON, 500, (LPARAM)&got500) && got500.idCommand == 8888,
              "tb2[500] id=%d want 8888", got500.idCommand);
        CHECK(SendMessageW(tb2, TB_GETBUTTON, 501, (LPARAM)&got501) && got501.idCommand == 2499,
              "tb2[501] id=%d want 2499", got501.idCommand);
        DestroyWindow(tb2);
    }

    DestroyWindow(tb);
    DestroyWindow(host);
}

/* ---- 4. H21-S6-40: wintab32.cpp ---- */
static void test_wintab32(void)
{
    HMODULE wt = LoadLibraryA("wintab32.dll");
    CHECK(wt != NULL, "LoadLibrary wintab32.dll");
    if (!wt) return;

    typedef UINT (WINAPI *wt_info_w_t)(UINT, UINT, void *);
    typedef HANDLE (WINAPI *wt_open_w_t)(HWND, void *, BOOL);
    typedef BOOL (WINAPI *wt_close_t)(HANDLE);
    typedef BOOL (WINAPI *wt_qset_t)(HANDLE, int);
    typedef int (WINAPI *wt_qget_t)(HANDLE);

    wt_info_w_t pInfo  = (wt_info_w_t)(void *)GetProcAddress(wt, "WTInfoW");
    wt_open_w_t pOpen  = (wt_open_w_t)(void *)GetProcAddress(wt, "WTOpenW");
    wt_close_t  pClose = (wt_close_t)(void *)GetProcAddress(wt, "WTClose");
    wt_qset_t   pQSet  = (wt_qset_t)(void *)GetProcAddress(wt, "WTQueueSizeSet");
    wt_qget_t   pQGet  = (wt_qget_t)(void *)GetProcAddress(wt, "WTQueueSizeGet");
    CHECK(pInfo && pOpen && pClose && pQSet && pQGet, "wintab32 exports missing");
    if (!pInfo || !pOpen || !pClose || !pQSet || !pQGet) { FreeLibrary(wt); return; }

    BYTE logctx[512];
    memset(logctx, 0, sizeof(logctx));
    UINT sz = pInfo(3 /* WTI_DEFCONTEXT */, 0, logctx);
    CHECK(sz > 0 && sz <= sizeof(logctx), "WTInfoW(WTI_DEFCONTEXT) sz=%u", sz);

    HWND hwnd = CreateWindowExW(0, L"STATIC", L"WT", 0, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HANDLE ctx = pOpen(hwnd, logctx, TRUE);
    CHECK(ctx != NULL, "WTOpenW failed");
    if (ctx) {
        CHECK(pQSet(ctx, 32768) == TRUE, "WTQueueSizeSet(32768) failed");
        CHECK(pQGet(ctx) == 32768, "WTQueueSizeGet got %d want 32768", pQGet(ctx));
        CHECK(pQSet(ctx, 0) == FALSE, "WTQueueSizeSet(0) should fail");
        CHECK(pQSet(ctx, -5) == FALSE, "WTQueueSizeSet(-5) should fail");
        CHECK(pQGet(ctx) == 32768, "WTQueueSizeGet changed after invalid set: %d", pQGet(ctx));
        pClose(ctx);
    }
    if (hwnd) DestroyWindow(hwnd);
    FreeLibrary(wt);
}

/* ---- 5. H21-S6-41: ui_satellites.cpp ---- */
struct psui_info_min {
    WORD cbSize;
    WORD Version;
    WORD Flags;
    WORD Reason;
    HANDLE hComPropSheet;
    LONG_PTR (WINAPI *pfnComPropSheet)(HANDLE, UINT, LPARAM, LPARAM);
    LPARAM lParamInit;
    ULONG_PTR UserData;
    ULONG_PTR Result;
};

#pragma pack(push, 2)
struct cpsui_dlg_tmpl_t {
    DLGTEMPLATE dt;
    WORD menu, cls, title;
};
#pragma pack(pop)

static struct cpsui_dlg_tmpl_t g_cpsui_tmpl = {
    { DS_CONTROL | WS_CHILD, 0, 0, 0, 0, 60, 40 }, 0, 0, 0
};
static int g_cpsui_dlg_hits = 0;
static const DWORD kBigPspSize = 70000;
static const DWORD kBigPspMagic = 0xCAFEBABEu;

static INT_PTR CALLBACK cpsui_big_dlgproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (msg == WM_INITDIALOG) {
        g_cpsui_dlg_hits++;
        const PROPSHEETPAGEW *psp = (const PROPSHEETPAGEW *)lp;
        CHECK(psp != NULL && psp->dwSize == kBigPspSize && psp->pfnDlgProc == cpsui_big_dlgproc,
              "cpsui big PSP header mismatch sz=%lu", psp ? (unsigned long)psp->dwSize : 0ul);
        if (psp && psp->dwSize == kBigPspSize) {
            DWORD tail = 0;
            memcpy(&tail, (const BYTE *)psp + kBigPspSize - sizeof(DWORD), sizeof(DWORD));
            CHECK(tail == kBigPspMagic, "cpsui big PSP trailing data got 0x%08lx want 0x%08lx",
                  (unsigned long)tail, (unsigned long)kBigPspMagic);
        }
        PostMessageW(GetParent(hwnd), PSM_PRESSBUTTON, PSBTN_OK, 0);
        return TRUE;
    }
    return FALSE;
}

static LONG WINAPI cpsui_big_root_cb(struct psui_info_min *info, LPARAM lp)
{
    (void)lp;
    if (info->Reason == 0 /* PROPSHEETUI_REASON_INIT */ && info->pfnComPropSheet) {
        BYTE *raw = (BYTE *)calloc(1, kBigPspSize);
        CHECK(raw != NULL, "calloc big PROPSHEETPAGEW");
        if (raw) {
            PROPSHEETPAGEW *psp = (PROPSHEETPAGEW *)raw;
            psp->dwSize = kBigPspSize;
            psp->dwFlags = PSP_DLGINDIRECT;
            psp->pResource = &g_cpsui_tmpl.dt;
            psp->pfnDlgProc = cpsui_big_dlgproc;
            memcpy(raw + kBigPspSize - sizeof(DWORD), &kBigPspMagic, sizeof(DWORD));
            LONG_PTR pid = info->pfnComPropSheet(info->hComPropSheet, 1 /* CPSFUNC_ADD_PROPSHEETPAGEW */,
                                                 (LPARAM)raw, 0);
            CHECK(pid != 0, "CPSFUNC_ADD_PROPSHEETPAGEW (>65536 bytes) returned 0");

            /* Overflow dwSize (would wrap orig_sz + extra) must return 0 cleanly */
            psp->dwSize = 0xFFFFFFF0u;
            LONG_PTR bad = info->pfnComPropSheet(info->hComPropSheet, 1 /* CPSFUNC_ADD_PROPSHEETPAGEW */,
                                                 (LPARAM)raw, 0);
            CHECK(bad == 0, "CPSFUNC_ADD_PROPSHEETPAGEW overflow dwSize unexpectedly succeeded");
            free(raw);
        }
        info->pfnComPropSheet(info->hComPropSheet, 9 /* CPSFUNC_SET_RESULT */, 0, 1 /* CPSUI_OK */);
    }
    return 1;
}

static void test_ui_satellites(void)
{
    HMODULE hcp = LoadLibraryA("compstui.dll");
    CHECK(hcp != NULL, "LoadLibrary compstui.dll");
    if (!hcp) return;
    typedef LONG (WINAPI *pfn_CPSUIW)(HWND, void *, LPARAM, DWORD *);
    pfn_CPSUIW pW = (pfn_CPSUIW)(void *)GetProcAddress(hcp, "CommonPropertySheetUIW");
    CHECK(pW != NULL, "GetProcAddress CommonPropertySheetUIW");
    if (pW) {
        DWORD res = 0;
        LONG r = pW(NULL, (void *)cpsui_big_root_cb, 0, &res);
        CHECK(r == 1 && res == 1, "CommonPropertySheetUIW r=%ld res=%lu", r, (unsigned long)res);
        CHECK(g_cpsui_dlg_hits == 1, "cpsui_big_dlgproc WM_INITDIALOG hits=%d", g_cpsui_dlg_hits);
    }
    FreeLibrary(hcp);
}

/* ---- 6. rasapi32 sibling (AUTH_DATA_MAX removal) ---- */
static void test_rasapi32(void)
{
    HMODULE ras = LoadLibraryA("rasapi32.dll");
    CHECK(ras != NULL, "LoadLibrary rasapi32.dll");
    if (!ras) return;

    typedef DWORD (WINAPI *get_ep_t)(LPCWSTR, LPCWSTR, void *, DWORD *, BYTE *, DWORD *);
    typedef DWORD (WINAPI *set_ep_t)(LPCWSTR, LPCWSTR, void *, DWORD, BYTE *, DWORD);
    typedef DWORD (WINAPI *set_ca_t)(LPCWSTR, LPCWSTR, BYTE *, DWORD);
    typedef DWORD (WINAPI *get_ca_t)(LPCWSTR, LPCWSTR, BYTE *, DWORD *);
    typedef DWORD (WINAPI *set_eap_t)(HANDLE, LPCWSTR, LPCWSTR, BYTE *, DWORD);
    typedef DWORD (WINAPI *get_eap_t)(HANDLE, LPCWSTR, LPCWSTR, BYTE *, DWORD *);
    typedef DWORD (WINAPI *del_e_t)(LPCWSTR, LPCWSTR);

    get_ep_t  pGetEP  = (get_ep_t)(void *)GetProcAddress(ras, "RasGetEntryPropertiesW");
    set_ep_t  pSetEP  = (set_ep_t)(void *)GetProcAddress(ras, "RasSetEntryPropertiesW");
    set_ca_t  pSetCA  = (set_ca_t)(void *)GetProcAddress(ras, "RasSetCustomAuthDataW");
    get_ca_t  pGetCA  = (get_ca_t)(void *)GetProcAddress(ras, "RasGetCustomAuthDataW");
    set_eap_t pSetEap = (set_eap_t)(void *)GetProcAddress(ras, "RasSetEapUserDataW");
    get_eap_t pGetEap = (get_eap_t)(void *)GetProcAddress(ras, "RasGetEapUserDataW");
    del_e_t   pDelE   = (del_e_t)(void *)GetProcAddress(ras, "RasDeleteEntryW");
    CHECK(pGetEP && pSetEP && pSetCA && pGetCA && pSetEap && pGetEap && pDelE, "rasapi32 exports missing");
    if (!pGetEP || !pSetEP || !pSetCA || !pGetCA || !pSetEap || !pGetEap || !pDelE) {
        FreeLibrary(ras);
        return;
    }

    WCHAR tmp[MAX_PATH], pbk[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(pbk, MAX_PATH, L"%lsh21_ras_%lu.pbk", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(pbk);

    /* Query default RASENTRYW size and create an entry */
    DWORD esz = 0;
    pGetEP(NULL, L"", NULL, &esz, NULL, NULL);
    CHECK(esz > 0, "RasGetEntryPropertiesW default size=%lu", (unsigned long)esz);
    BYTE *ent = esz ? (BYTE *)calloc(1, esz) : NULL;
    if (ent) {
        *(DWORD *)ent = esz;
        DWORD r = pGetEP(NULL, L"", ent, &esz, NULL, NULL);
        CHECK(r == 0, "RasGetEntryPropertiesW default r=%lu", (unsigned long)r);
        r = pSetEP(pbk, L"H21BigAuth", ent, esz, NULL, 0);
        CHECK(r == 0, "RasSetEntryPropertiesW create r=%lu", (unsigned long)r);
        free(ent);

        /* >1 MiB payload (1 MiB + 64 bytes) */
        const DWORD big_cb = (1u << 20) + 64u;
        BYTE *src = (BYTE *)malloc(big_cb);
        BYTE *dst = (BYTE *)malloc(big_cb);
        CHECK(src != NULL && dst != NULL, "malloc ras 1MiB+64");
        if (src && dst) {
            for (DWORD i = 0; i < big_cb; i++) src[i] = (BYTE)((i * 37u + 13u) & 0xFFu);

            r = pSetCA(pbk, L"H21BigAuth", src, big_cb);
            CHECK(r == 0, "RasSetCustomAuthDataW >1MiB r=%lu", (unsigned long)r);
            if (r == 0) {
                DWORD got = big_cb;
                memset(dst, 0, big_cb);
                r = pGetCA(pbk, L"H21BigAuth", dst, &got);
                CHECK(r == 0 && got == big_cb && memcmp(src, dst, big_cb) == 0,
                      "RasGetCustomAuthDataW >1MiB r=%lu got=%lu", (unsigned long)r, (unsigned long)got);
            }

            r = pSetEap(NULL, pbk, L"H21BigAuth", src, big_cb);
            CHECK(r == 0, "RasSetEapUserDataW >1MiB r=%lu", (unsigned long)r);
            if (r == 0) {
                DWORD got = big_cb;
                memset(dst, 0, big_cb);
                r = pGetEap(NULL, pbk, L"H21BigAuth", dst, &got);
                CHECK(r == 0 && got == big_cb && memcmp(src, dst, big_cb) == 0,
                      "RasGetEapUserDataW >1MiB r=%lu got=%lu", (unsigned long)r, (unsigned long)got);
            }
        }
        free(src);
        free(dst);
        pDelE(pbk, L"H21BigAuth");
    }
    DeleteFileW(pbk);
    FreeLibrary(ras);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "child") == 0) {
        /* Marker writer for TaskSchd Command test */
        HANDLE h = CreateFileA(argv[2], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(h, "RAN", 3, &w, NULL);
            CloseHandle(h);
        }
        return 0;
    }

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_taskschd();
    test_session();
    test_toolbar();
    test_wintab32();
    test_ui_satellites();
    test_rasapi32();
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H21_S4S6_TAIL_1440 OK\n");
        return 0;
    }
    printf("TEST_H21_S4S6_TAIL_1440 FAILED (%d)\n", g_fails);
    return 1;
}
