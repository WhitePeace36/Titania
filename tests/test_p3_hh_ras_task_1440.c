/*
 * Regression test for H13Z-69 (src/hhctrl.cpp OOM-safe allocations & lifecycle)
 * and H13Z-70 (src/rasapi32_pbk.cpp & src/taskschd_model.cpp EINTR-safe I/O).
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <oleauto.h>
#include <taskschd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        g_fails++; \
    } \
} while (0)

/* ---- H13Z-69: hhctrl.ocx ---- */

typedef HANDLE (WINAPI *pfn_HtmlHelpA)(HWND, LPCSTR, UINT, DWORD_PTR);
typedef HANDLE (WINAPI *pfn_HtmlHelpW)(HWND, LPCWSTR, UINT, DWORD_PTR);
typedef int    (WINAPI *pfn_doWinMain)(HINSTANCE, LPSTR);

typedef struct {
    int cbStruct;
    BOOL fUniCodeStrings;
    const WCHAR *pszType;
    DWORD fsValidMembers;
    DWORD fsWinProperties;
    const WCHAR *pszCaption;
    DWORD dwStyles;
    DWORD dwExStyles;
    RECT rcWindowPos;
    int nShowState;
    HWND hwndHelp;
    HWND hwndCaller;
    DWORD *paInfoTypes;
    HWND hwndToolBar;
    HWND hwndNavigation;
    HWND hwndHTML;
    int iNavWidth;
    RECT rcHTML;
    const WCHAR *pszToc;
    const WCHAR *pszIndex;
    const WCHAR *pszFile;
    const WCHAR *pszHome;
    DWORD fsToolBarFlags;
    BOOL fNotExpanded;
    int curNavType;
    int tabpos;
    int idNotify;
    BYTE tabOrder[20];
    int cHistory;
    const WCHAR *pszJump1;
    const WCHAR *pszJump2;
    const WCHAR *pszUrlJump1;
    const WCHAR *pszUrlJump2;
    RECT rcMinSize;
    int cbInfoTypes;
    const WCHAR *pszCustomTabs;
} HH_WINTYPEW_;

typedef struct {
    int cbStruct;
    BOOL fUniCodeStrings;
    const char *pszType;
    DWORD fsValidMembers;
    DWORD fsWinProperties;
    const char *pszCaption;
    DWORD dwStyles;
    DWORD dwExStyles;
    RECT rcWindowPos;
    int nShowState;
    HWND hwndHelp;
    HWND hwndCaller;
    DWORD *paInfoTypes;
    HWND hwndToolBar;
    HWND hwndNavigation;
    HWND hwndHTML;
    int iNavWidth;
    RECT rcHTML;
    const char *pszToc;
    const char *pszIndex;
    const char *pszFile;
    const char *pszHome;
    DWORD fsToolBarFlags;
    BOOL fNotExpanded;
    int curNavType;
    int tabpos;
    int idNotify;
    BYTE tabOrder[20];
    int cHistory;
    const char *pszJump1;
    const char *pszJump2;
    const char *pszUrlJump1;
    const char *pszUrlJump2;
    RECT rcMinSize;
    int cbInfoTypes;
    const char *pszCustomTabs;
} HH_WINTYPEA_;

typedef struct {
    int cbStruct;
    HRESULT hr;
    BSTR description;
} HH_LAST_ERROR_;

enum {
    HH_DISPLAY_TOPIC_   = 0x0000,
    HH_SET_WIN_TYPE_    = 0x0004,
    HH_GET_WIN_TYPE_    = 0x0005,
    HH_GET_WIN_HANDLE_  = 0x0006,
    HH_CLOSE_ALL_       = 0x0012,
    HH_GET_LAST_ERROR_  = 0x0014,
    HH_INITIALIZE_      = 0x001C,
    HH_UNINITIALIZE_    = 0x001D
};

static void test_hhctrl(void)
{
    HMODULE hh = LoadLibraryA("hhctrl.ocx");
    CHECK(hh != NULL, "LoadLibraryA(hhctrl.ocx) err=%lu", (unsigned long)GetLastError());
    if (!hh) return;

    pfn_HtmlHelpW pW = (pfn_HtmlHelpW)(void *)GetProcAddress(hh, "HtmlHelpW");
    pfn_HtmlHelpA pA = (pfn_HtmlHelpA)(void *)GetProcAddress(hh, "HtmlHelpA");
    pfn_doWinMain pMain = (pfn_doWinMain)(void *)GetProcAddress(hh, "doWinMain");
    CHECK(pW && pA && pMain, "hhctrl exports W=%p A=%p doWinMain=%p", (void *)pW, (void *)pA, (void *)pMain);
    if (!pW || !pA || !pMain) { FreeLibrary(hh); return; }

    /* Invalid HH_INITIALIZE pointer -> E_INVALIDARG + non-empty static description */
    pW(NULL, NULL, HH_INITIALIZE_, 0);
    HH_LAST_ERROR_ le;
    memset(&le, 0, sizeof le);
    le.cbStruct = (int)sizeof le;
    HANDLE ok_err = pW(NULL, NULL, HH_GET_LAST_ERROR_, (DWORD_PTR)&le);
    CHECK(ok_err != NULL && le.hr == E_INVALIDARG && le.description != NULL && le.description[0] != 0,
          "HH_GET_LAST_ERROR after NULL init ok=%p hr=%#lx desc=%p",
          ok_err, (unsigned long)le.hr, (void *)le.description);
    if (le.description) SysFreeString(le.description);

    /* Multiple HH_INITIALIZE cookies */
    DWORD_PTR c1 = 0, c2 = 0;
    pW(NULL, NULL, HH_INITIALIZE_, (DWORD_PTR)&c1);
    pA(NULL, NULL, HH_INITIALIZE_, (DWORD_PTR)&c2);
    CHECK(c1 != 0 && c2 != 0 && c1 != c2, "cookies c1=%p c2=%p", (void *)c1, (void *)c2);

    /* Long (>SSO) strings through HH_SET_WIN_TYPE / HH_GET_WIN_TYPE + view retirement */
    static const WCHAR long_cap1[] =
        L"P3_HH_Caption_Alpha_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789_LongString";
    static const WCHAR long_cap2[] =
        L"P3_HH_Caption_Beta_9876543210_ZYXWVUTSRQPONMLKJIHGFEDCBA_9876543210_Updated";
    static const WCHAR long_toc[] =
        L"sub/dir/with/a/fairly/long/table_of_contents_filename_for_hhctrl_1440.hhc";

    HH_WINTYPEW_ wt;
    memset(&wt, 0, sizeof wt);
    wt.cbStruct = (int)sizeof wt;
    wt.fUniCodeStrings = TRUE;
    wt.pszType = L"P3LongWindowTypeName_ExceedingShortStringOptimization";
    wt.pszCaption = long_cap1;
    wt.pszToc = long_toc;
    wt.pszFile = L"help_root_1440.chm";
    pW(NULL, L"help_root_1440.chm", HH_SET_WIN_TYPE_, (DWORD_PTR)&wt);

    HH_WINTYPEW_ *snap1 = NULL;
    HANDLE r1 = pW(NULL, L"help_root_1440.chm>P3LongWindowTypeName_ExceedingShortStringOptimization",
                   HH_GET_WIN_TYPE_, (DWORD_PTR)&snap1);
    CHECK(r1 != (HANDLE)(intptr_t)-1 && snap1 != NULL &&
          snap1->pszCaption && wcscmp(snap1->pszCaption, long_cap1) == 0 &&
          snap1->pszToc && wcscmp(snap1->pszToc, long_toc) == 0,
          "HH_GET_WIN_TYPE snap1");

    /* Update caption -> retires snap1 onto intrusive retired_views list; snap1 stays valid */
    wt.pszCaption = long_cap2;
    pW(NULL, L"help_root_1440.chm", HH_SET_WIN_TYPE_, (DWORD_PTR)&wt);

    HH_WINTYPEW_ *snap2 = NULL;
    HANDLE r2 = pW(NULL, L"help_root_1440.chm>P3LongWindowTypeName_ExceedingShortStringOptimization",
                   HH_GET_WIN_TYPE_, (DWORD_PTR)&snap2);
    CHECK(r2 != (HANDLE)(intptr_t)-1 && snap2 != NULL && snap2 != snap1 &&
          snap2->pszCaption && wcscmp(snap2->pszCaption, long_cap2) == 0 &&
          snap1 && snap1->pszCaption && wcscmp(snap1->pszCaption, long_cap1) == 0,
          "retired snap1 preserved alongside snap2");

    /* ANSI HH_SET_WIN_TYPE / HH_GET_WIN_TYPE round-trip */
    HH_WINTYPEA_ wta;
    memset(&wta, 0, sizeof wta);
    wta.cbStruct = (int)sizeof wta;
    wta.fUniCodeStrings = FALSE;
    wta.pszType = "P3AnsiWinType_LongEnoughToHeapAllocate";
    wta.pszCaption = "ANSI Caption Long Enough To Bypass Short String Optimization 1440";
    pA(NULL, "ansi_1440.chm", HH_SET_WIN_TYPE_, (DWORD_PTR)&wta);
    HH_WINTYPEA_ *snapA = NULL;
    HANDLE rA = pA(NULL, "ansi_1440.chm>P3AnsiWinType_LongEnoughToHeapAllocate",
                   HH_GET_WIN_TYPE_, (DWORD_PTR)&snapA);
    CHECK(rA != (HANDLE)(intptr_t)-1 && snapA != NULL && snapA->pszCaption &&
          strcmp(snapA->pszCaption, wta.pszCaption) == 0,
          "ANSI HH_GET_WIN_TYPE round-trip");

    /* Open > 32 help windows (40) to exercise heap-grown close path, then HH_CLOSE_ALL */
    HWND hwnds[40];
    for (int i = 0; i < 40; i++) {
        WCHAR spec[128];
        swprintf(spec, 128, L"batch_1440.chm::/topic%d.htm>P3BatchWin_%02d_LongKeyName", i, i);
        hwnds[i] = (HWND)pW(NULL, spec, HH_DISPLAY_TOPIC_, 0);
        CHECK(hwnds[i] != NULL && IsWindow(hwnds[i]), "HH_DISPLAY_TOPIC[%d] hwnd=%p", i, (void *)hwnds[i]);
    }
    HWND looked = (HWND)pW(NULL, L"batch_1440.chm>P3BatchWin_17_LongKeyName", HH_GET_WIN_HANDLE_, 0);
    CHECK(looked == hwnds[17], "HH_GET_WIN_HANDLE got=%p want=%p", (void *)looked, (void *)hwnds[17]);

    pW(NULL, NULL, HH_CLOSE_ALL_, 0);
    for (int i = 0; i < 40; i++) {
        CHECK(!IsWindow(hwnds[i]), "window %d closed after HH_CLOSE_ALL", i);
    }

    /* Open 2 windows (<= 32 stack-buffer path): first HH_UNINITIALIZE keeps them open, last closes them */
    HWND h1 = (HWND)pW(NULL, L"keep_1440.chm>KeepWin1", HH_DISPLAY_TOPIC_, 0);
    HWND h2 = (HWND)pA(NULL, "keep_1440.chm>KeepWin2", HH_DISPLAY_TOPIC_, 0);
    CHECK(h1 && IsWindow(h1) && h2 && IsWindow(h2), "KeepWin1/2 created");

    pW(NULL, NULL, HH_UNINITIALIZE_, c1);
    CHECK(IsWindow(h1) && IsWindow(h2), "windows survive while second cookie active");

    pW(NULL, NULL, HH_UNINITIALIZE_, c2);
    CHECK(!IsWindow(h1) && !IsWindow(h2), "windows closed when final cookie uninitialized");

    /* doWinMain with quoted path and empty path */
    char cmd[] = "\"test_1440.chm\"";
    CHECK(pMain(NULL, cmd) == 0, "doWinMain quoted");
    CHECK(pMain(NULL, "") == 0, "doWinMain empty");

    FreeLibrary(hh);
}

/* ---- Shared SuspendThread/ResumeThread (SIGUSR1) EINTR storm helper ---- */

static volatile LONG g_storm_stop;

static DWORD WINAPI eintr_storm_thread(void *arg)
{
    HANDLE target = (HANDLE)arg;
    while (!InterlockedCompareExchange(&g_storm_stop, 0, 0)) {
        if (SuspendThread(target) != (DWORD)-1)
            ResumeThread(target);
        Sleep(1);
    }
    return 0;
}

static HANDLE start_storm(HANDLE *out_dup)
{
    *out_dup = NULL;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                         GetCurrentProcess(), out_dup,
                         THREAD_SUSPEND_RESUME, FALSE, 0))
        return NULL;
    InterlockedExchange(&g_storm_stop, 0);
    return CreateThread(NULL, 0, eintr_storm_thread, *out_dup, 0, NULL);
}

static void stop_storm(HANDLE thr, HANDLE dup)
{
    InterlockedExchange(&g_storm_stop, 1);
    if (thr) { WaitForSingleObject(thr, 3000); CloseHandle(thr); }
    if (dup) CloseHandle(dup);
}

/* ---- H13Z-70a: rasapi32 phonebook save/load under EINTR storm ---- */

typedef DWORD (WINAPI *pfn_RasSetEntryPropertiesW)(LPCWSTR, LPCWSTR, void *, DWORD, BYTE *, DWORD);
typedef DWORD (WINAPI *pfn_RasGetEntryPropertiesW)(LPCWSTR, LPCWSTR, void *, DWORD *, BYTE *, DWORD *);
typedef DWORD (WINAPI *pfn_RasDeleteEntryW)(LPCWSTR, LPCWSTR);
typedef DWORD (WINAPI *pfn_RasValidateEntryNameW)(LPCWSTR, LPCWSTR);

static void test_rasapi_pbk(void)
{
    HMODULE hr = LoadLibraryA("rasapi32.dll");
    CHECK(hr != NULL, "LoadLibraryA(rasapi32.dll) err=%lu", (unsigned long)GetLastError());
    if (!hr) return;

    pfn_RasSetEntryPropertiesW pSet = (pfn_RasSetEntryPropertiesW)(void *)GetProcAddress(hr, "RasSetEntryPropertiesW");
    pfn_RasGetEntryPropertiesW pGet = (pfn_RasGetEntryPropertiesW)(void *)GetProcAddress(hr, "RasGetEntryPropertiesW");
    pfn_RasDeleteEntryW pDel = (pfn_RasDeleteEntryW)(void *)GetProcAddress(hr, "RasDeleteEntryW");
    pfn_RasValidateEntryNameW pVal = (pfn_RasValidateEntryNameW)(void *)GetProcAddress(hr, "RasValidateEntryNameW");
    CHECK(pSet && pGet && pDel && pVal, "rasapi32 exports");
    if (!pSet || !pGet || !pDel || !pVal) { FreeLibrary(hr); return; }

    WCHAR tmpdir[MAX_PATH], pbk[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(pbk, MAX_PATH, L"%lsp3_hh_ras_task_1440_%lu.pbk", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(pbk);

    DWORD sz = 0;
    (void)pGet(NULL, L"", NULL, &sz, NULL, NULL);
    CHECK(sz >= 2048, "default RASENTRYW size=%lu", (unsigned long)sz);
    BYTE *entry = sz ? (BYTE *)calloc(1, sz) : NULL;
    BYTE *readback = sz ? (BYTE *)calloc(1, sz) : NULL;
    CHECK(entry != NULL && readback != NULL, "calloc RASENTRYW");
    if (entry && readback) {
        *(DWORD *)entry = sz;
        DWORD dsz = sz;
        CHECK(pGet(NULL, L"", entry, &dsz, NULL, NULL) == 0, "default entry");

        HANDLE dup = NULL;
        HANDLE thr = start_storm(&dup);

        for (int i = 0; i < 16; i++) {
            WCHAR name[64];
            swprintf(name, 64, L"P3VpnEntry_%d", i);
            CHECK(pVal(pbk, name) == 0, "validate %d", i);
            DWORD rc1 = pSet(pbk, name, entry, sz, NULL, 0);
            memset(readback, 0, sz);
            *(DWORD *)readback = sz;
            DWORD gsz = sz;
            DWORD rc2 = pGet(pbk, name, readback, &gsz, NULL, NULL);
            DWORD rc3 = pDel(pbk, name);
            CHECK(rc1 == 0 && rc2 == 0 && rc3 == 0 && gsz == sz,
                  "pbk iter %d set=%lu get=%lu del=%lu gsz=%lu",
                  i, (unsigned long)rc1, (unsigned long)rc2, (unsigned long)rc3, (unsigned long)gsz);
        }

        stop_storm(thr, dup);
    }
    free(entry);
    free(readback);
    DeleteFileW(pbk);
    FreeLibrary(hr);
}

/* ---- H13Z-70b: taskschd registration, state load, query under EINTR storm ---- */

static void test_taskschd(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    ITaskService *svc = NULL;
    hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&svc);
    CHECK(SUCCEEDED(hr) && svc != NULL, "CoCreateInstance(TaskScheduler) hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !svc) { CoUninitialize(); return; }

    VARIANT vempty;
    VariantInit(&vempty);
    hr = ITaskService_Connect(svc, vempty, vempty, vempty, vempty);
    CHECK(hr == S_OK, "ITaskService::Connect hr=%#lx", (unsigned long)hr);

    BSTR b_root = SysAllocString(L"\\");
    ITaskFolder *root = NULL;
    hr = ITaskService_GetFolder(svc, b_root, &root);
    SysFreeString(b_root);
    CHECK(hr == S_OK && root != NULL, "GetFolder(\\) hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !root) {
        ITaskService_Release(svc);
        CoUninitialize();
        return;
    }

    WCHAR folder_name[64];
    swprintf(folder_name, 64, L"P3Task1440_%lu", (unsigned long)GetCurrentProcessId());
    BSTR b_folder = SysAllocString(folder_name);
    ITaskFolder *sub = NULL;
    hr = ITaskFolder_CreateFolder(root, b_folder, vempty, &sub);
    if (hr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS))
        hr = ITaskFolder_GetFolder(root, b_folder, &sub);
    CHECK(hr == S_OK && sub != NULL, "CreateFolder hr=%#lx", (unsigned long)hr);

    if (sub) {
        static const WCHAR xml_tmpl[] =
            L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
            L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
            L"  <RegistrationInfo><Author>p3tester</Author><Description>H13Z-70 EINTR test %d</Description></RegistrationInfo>\r\n"
            L"  <Triggers><TimeTrigger><StartBoundary>2099-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>\r\n"
            L"  <Settings><Enabled>true</Enabled><AllowStartOnDemand>true</AllowStartOnDemand><ExecutionTimeLimit>PT1H</ExecutionTimeLimit></Settings>\r\n"
            L"  <Actions Context=\"Author\"><Exec><Command>C:\\windows\\system32\\cmd.exe</Command><Arguments>/c exit 0</Arguments></Exec></Actions>\r\n"
            L"</Task>\r\n";

        HANDLE dup = NULL;
        HANDLE thr = start_storm(&dup);

        for (int i = 0; i < 8; i++) {
            WCHAR tname[64], xml[1024];
            swprintf(tname, 64, L"Task_%d", i);
            swprintf(xml, 1024, xml_tmpl, i);
            BSTR b_name = SysAllocString(tname);
            BSTR b_xml = SysAllocString(xml);
            IRegisteredTask *reg = NULL;
            hr = ITaskFolder_RegisterTask(sub, b_name, b_xml, TASK_CREATE_OR_UPDATE,
                                          vempty, vempty, TASK_LOGON_INTERACTIVE_TOKEN, vempty, &reg);
            CHECK(hr == S_OK && reg != NULL, "RegisterTask[%d] hr=%#lx", i, (unsigned long)hr);
            if (reg) IRegisteredTask_Release(reg);

            IRegisteredTask *got = NULL;
            hr = ITaskFolder_GetTask(sub, b_name, &got);
            CHECK(hr == S_OK && got != NULL, "GetTask[%d] hr=%#lx", i, (unsigned long)hr);
            if (got) {
                BSTR out_xml = NULL;
                TASK_STATE st = TASK_STATE_UNKNOWN;
                LONG last_res = -1;
                CHECK(IRegisteredTask_get_Xml(got, &out_xml) == S_OK && out_xml != NULL &&
                      wcsstr(out_xml, L"H13Z-70 EINTR test") != NULL, "get_Xml[%d]", i);
                CHECK(IRegisteredTask_get_State(got, &st) == S_OK && st == TASK_STATE_READY,
                      "get_State[%d] st=%d", i, (int)st);
                CHECK(IRegisteredTask_get_LastTaskResult(got, &last_res) == S_OK, "get_LastTaskResult[%d]", i);
                if (out_xml) SysFreeString(out_xml);
                IRegisteredTask_Release(got);
            }

            hr = ITaskFolder_DeleteTask(sub, b_name, 0);
            CHECK(hr == S_OK, "DeleteTask[%d] hr=%#lx", i, (unsigned long)hr);
            SysFreeString(b_name);
            SysFreeString(b_xml);
        }

        stop_storm(thr, dup);
        ITaskFolder_Release(sub);
        (void)ITaskFolder_DeleteFolder(root, b_folder, 0);
    }

    SysFreeString(b_folder);
    ITaskFolder_Release(root);
    ITaskService_Release(svc);
    CoUninitialize();
}

int main(void)
{
    test_hhctrl();
    test_rasapi_pbk();
    test_taskschd();
    if (g_fails) {
        printf("TEST_P3_HH_RAS_TASK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P3_HH_RAS_TASK_1440 OK\n");
    return 0;
}
