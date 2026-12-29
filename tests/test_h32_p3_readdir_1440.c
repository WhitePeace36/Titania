/*
 * Regression test for Hunt-32 P3 H32-UNIFY-13 (#7):
 *   - taskschd.cpp case-insensitive folder & leaf lookup via shared EINTR-safe
 *     tt_find_ci_entry_fd() in src/util/readdir.h.
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <taskschd.h>
#include <stdio.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

#define W32(e) HRESULT_FROM_WIN32(e)

static BSTR mk_bstr(const WCHAR *s) { return SysAllocString(s); }

static int bstr_eq_free(BSTR b, const WCHAR *want)
{
    int ok = b && !wcscmp(b, want);
    if (!ok) printf("  got='%ls' want='%ls'\n", b ? b : L"<null>", want);
    SysFreeString(b);
    return ok;
}

static const WCHAR *xml_v1 =
    L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
    L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
    L"  <RegistrationInfo><Description>H32_V1_DESC</Description></RegistrationInfo>\r\n"
    L"  <Settings><Enabled>true</Enabled></Settings>\r\n"
    L"  <Actions Context=\"Author\"><Exec><Command>cmd.exe</Command></Exec></Actions>\r\n"
    L"</Task>\r\n";

static const WCHAR *xml_v2 =
    L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
    L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
    L"  <RegistrationInfo><Description>H32_V2_UPDATED</Description></RegistrationInfo>\r\n"
    L"  <Settings><Enabled>true</Enabled></Settings>\r\n"
    L"  <Actions Context=\"Author\"><Exec><Command>cmd.exe</Command></Exec></Actions>\r\n"
    L"</Task>\r\n";

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);
    if (FAILED(hr)) return 1;

    ITaskService *svc = NULL;
    hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&svc);
    CHECK(SUCCEEDED(hr) && svc != NULL, "CoCreateInstance(TaskScheduler) hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !svc) { CoUninitialize(); return 1; }

    VARIANT vnull;
    VariantInit(&vnull);
    hr = ITaskService_Connect(svc, vnull, vnull, vnull, vnull);
    CHECK(hr == S_OK, "ITaskService::Connect hr=%#lx", (unsigned long)hr);

    ITaskFolder *root = NULL;
    BSTR bs_root = mk_bstr(L"\\");
    hr = ITaskService_GetFolder(svc, bs_root, &root);
    SysFreeString(bs_root);
    CHECK(hr == S_OK && root != NULL, "GetFolder(\\) hr=%#lx", (unsigned long)hr);
    if (!root) goto done_svc;

    /* 1. Create nested mixed-case folder tree */
    ITaskFolder *sub = NULL;
    BSTR b_path = mk_bstr(L"H32Readdir\\MixedCase\\SubDir");
    hr = ITaskFolder_CreateFolder(root, b_path, vnull, &sub);
    SysFreeString(b_path);
    CHECK(hr == S_OK && sub != NULL, "CreateFolder nested mixed-case hr=%#lx", (unsigned long)hr);
    if (sub) {
        BSTR got = NULL;
        hr = ITaskFolder_get_Path(sub, &got);
        CHECK(hr == S_OK && bstr_eq_free(got, L"\\H32Readdir\\MixedCase\\SubDir"), "canonical nested path");
        ITaskFolder_Release(sub);
        sub = NULL;
    }

    /* 2. Case-variant CreateFolder must detect existing entry via tt_find_ci_entry_fd */
    BSTR b_ci = mk_bstr(L"\\h32readdir\\MIXEDCASE\\subdir");
    hr = ITaskFolder_CreateFolder(root, b_ci, vnull, &sub);
    CHECK(hr == W32(ERROR_ALREADY_EXISTS) && sub == NULL,
          "CreateFolder CI collision expected ALREADY_EXISTS got %#lx", (unsigned long)hr);
    if (sub) { ITaskFolder_Release(sub); sub = NULL; }

    /* 3. GetFolder with different casing resolves canonical casing */
    BSTR b_ci2 = mk_bstr(L"\\H32READDIR\\mixedcase\\SUBDIR");
    hr = ITaskService_GetFolder(svc, b_ci2, &sub);
    SysFreeString(b_ci2);
    CHECK(hr == S_OK && sub != NULL, "GetFolder CI hr=%#lx", (unsigned long)hr);
    if (sub) {
        BSTR got = NULL;
        hr = ITaskFolder_get_Path(sub, &got);
        CHECK(hr == S_OK && bstr_eq_free(got, L"\\H32Readdir\\MixedCase\\SubDir"), "GetFolder CI preserves original case");
    }

    /* 4. RegisterTask through case-variant intermediate dirs -> canonical folder path */
    IRegisteredTask *t = NULL;
    BSTR b_task1 = mk_bstr(L"\\h32readdir\\MIXEDCASE\\subdir\\MyLeafTask");
    BSTR b_x1 = mk_bstr(xml_v1);
    hr = ITaskFolder_RegisterTask(root, b_task1, b_x1, TASK_CREATE_OR_UPDATE,
                                  vnull, vnull, TASK_LOGON_INTERACTIVE_TOKEN, vnull, &t);
    SysFreeString(b_task1);
    CHECK(hr == S_OK && t != NULL, "RegisterTask CI parent dir hr=%#lx", (unsigned long)hr);
    if (t) {
        BSTR got = NULL;
        hr = IRegisteredTask_get_Path(t, &got);
        CHECK(hr == S_OK && bstr_eq_free(got, L"\\H32Readdir\\MixedCase\\SubDir\\MyLeafTask"),
              "RegisterTask canonical folder + leaf path");
        IRegisteredTask_Release(t);
        t = NULL;
    }

    /* 5. TASK_CREATE with case-variant leaf must collide with existing MyLeafTask */
    BSTR b_task_lo = mk_bstr(L"\\H32READDIR\\mixedcase\\SUBDIR\\myleaftask");
    hr = ITaskFolder_RegisterTask(root, b_task_lo, b_x1, TASK_CREATE,
                                  vnull, vnull, TASK_LOGON_INTERACTIVE_TOKEN, vnull, &t);
    SysFreeString(b_task_lo);
    SysFreeString(b_x1);
    CHECK(hr == W32(ERROR_ALREADY_EXISTS) && t == NULL,
          "RegisterTask(TASK_CREATE) CI leaf collision expected ALREADY_EXISTS got %#lx", (unsigned long)hr);
    if (t) { IRegisteredTask_Release(t); t = NULL; }

    /* 6. TASK_UPDATE with case-variant dir + leaf updates existing entry in place via tt_find_ci_entry_fd */
    BSTR b_task_up = mk_bstr(L"\\h32readdir\\mixedcase\\subdir\\MYLEAFTASK");
    BSTR b_x2 = mk_bstr(xml_v2);
    hr = ITaskFolder_RegisterTask(root, b_task_up, b_x2, TASK_UPDATE,
                                  vnull, vnull, TASK_LOGON_INTERACTIVE_TOKEN, vnull, &t);
    SysFreeString(b_task_up);
    SysFreeString(b_x2);
    CHECK(hr == S_OK && t != NULL, "RegisterTask(TASK_UPDATE) CI leaf hr=%#lx", (unsigned long)hr);
    if (t) {
        BSTR got = NULL;
        hr = IRegisteredTask_get_Path(t, &got);
        CHECK(hr == S_OK && bstr_eq_free(got, L"\\H32Readdir\\MixedCase\\SubDir\\MyLeafTask"),
              "TASK_UPDATE preserves canonical leaf casing");
        BSTR xml = NULL;
        hr = IRegisteredTask_get_Xml(t, &xml);
        CHECK(hr == S_OK && xml != NULL && wcsstr(xml, L"H32_V2_UPDATED") != NULL,
              "TASK_UPDATE wrote updated XML content");
        SysFreeString(xml);
        IRegisteredTask_Release(t);
        t = NULL;
    }

    /* 7. Confirm exactly 1 task exists in SubDir (no duplicate case-variant file created) */
    if (sub) {
        IRegisteredTaskCollection *col = NULL;
        hr = ITaskFolder_GetTasks(sub, 0, &col);
        CHECK(hr == S_OK && col != NULL, "GetTasks hr=%#lx", (unsigned long)hr);
        if (col) {
            LONG cnt = -1;
            hr = IRegisteredTaskCollection_get_Count(col, &cnt);
            CHECK(hr == S_OK && cnt == 1, "GetTasks count=%ld (want 1)", (long)cnt);
            IRegisteredTaskCollection_Release(col);
        }
        /* Delete via case-variant name */
        BSTR b_del = mk_bstr(L"myleaftask");
        hr = ITaskFolder_DeleteTask(sub, b_del, 0);
        SysFreeString(b_del);
        CHECK(hr == S_OK, "DeleteTask CI hr=%#lx", (unsigned long)hr);
        ITaskFolder_Release(sub);
        sub = NULL;
    }

    /* 8. Clean up folders bottom-up using mixed casing */
    BSTR f3 = mk_bstr(L"\\h32readdir\\mixedcase\\subdir");
    BSTR f2 = mk_bstr(L"\\H32READDIR\\MIXEDCASE");
    BSTR f1 = mk_bstr(L"\\h32readdir");
    CHECK(ITaskFolder_DeleteFolder(root, f3, 0) == S_OK, "DeleteFolder subdir");
    CHECK(ITaskFolder_DeleteFolder(root, f2, 0) == S_OK, "DeleteFolder MixedCase");
    CHECK(ITaskFolder_DeleteFolder(root, f1, 0) == S_OK, "DeleteFolder H32Readdir");
    hr = ITaskService_GetFolder(svc, f1, &sub);
    CHECK(hr == W32(ERROR_FILE_NOT_FOUND) && sub == NULL, "deleted folder gone hr=%#lx", (unsigned long)hr);
    SysFreeString(f3); SysFreeString(f2); SysFreeString(f1);
    SysFreeString(b_ci);

    ITaskFolder_Release(root);
done_svc:
    ITaskService_Release(svc);
    CoUninitialize();

    printf("test_h32_p3_readdir_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H32_P3_READDIR_1440 OK\n");
    return g_fail ? 1 : 0;
}
