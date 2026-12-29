/* Task Scheduler 2.0 (src/taskschd.cpp, src/taskschd_model.cpp) and the Schedule service / schtasks.exe
 * (src/taskschd_engine.cpp): folders, registration through XML and the object model, the XML round trip
 * and the files in system32\Tasks, enumeration, error codes, Run with the result recorded, a time trigger
 * and a registration trigger fired by the service, Stop and the execution time limit, deletion.
 * Run in a prefix of its own (the service starts there and ends with the last process).
 * "tasksched.exe child <marker> <code> [args]" is the program the tasks run: it writes its arguments to
 * <marker> and exits with <code>. */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <taskschd.h>
#include <stdio.h>
#include <wchar.h>
#include <shellapi.h>
#include <tlhelp32.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define HR(call, want) do { HRESULT h_ = (call); if (h_ != (HRESULT)(want)) { printf("FAIL line %d: %s: %#lx (want %#lx)\n", __LINE__, #call, (unsigned long)h_, (unsigned long)(want)); fails++; } } while (0)

#ifndef SCHED_E_MALFORMEDXML
#define SCHED_E_UNEXPECTEDNODE 0x80041316
#define SCHED_E_NAMESPACE 0x80041317
#define SCHED_E_INVALIDVALUE 0x80041318
#define SCHED_E_MISSINGNODE 0x80041319
#define SCHED_E_MALFORMEDXML 0x8004131A
#endif
#define SCHED_E_TASK_DISABLED_ 0x80041326
#define SCHED_E_INVALID_TASK_HASH_ 0x80041321
#define SCHED_E_START_ON_DEMAND_ 0x80041328
#define SCHED_E_ALREADY_RUNNING_ 0x8004131F
#define W32(e) HRESULT_FROM_WIN32(e)

static WCHAR self[MAX_PATH], tmp[MAX_PATH];
static VARIANT vnull;

static BSTR B(const WCHAR *s) { return SysAllocString(s); }
static int bstr_eq(BSTR b, const WCHAR *s) { int r = b && !wcscmp(b, s); SysFreeString(b); return r; }

static void marker(const WCHAR *name, WCHAR *out) { swprintf(out, MAX_PATH, L"%ls%ls", tmp, name); }
/* wait for a marker file (the task ran), up to ms */
static int wait_file(const WCHAR *path, int ms, char *content, int size)
{
    for (int t = 0; t < ms; t += 50) {
        HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD n = 0;
            ReadFile(f, content, size - 1, &n, NULL);
            content[n] = 0;
            CloseHandle(f);
            if (n) return 1;
        }
        Sleep(50);
    }
    return 0;
}
static LONG wait_result(IRegisteredTask *t, LONG not_this, int ms)
{
    LONG r = not_this;
    for (int i = 0; i < ms && r == not_this; i += 50) { Sleep(50); IRegisteredTask_get_LastTaskResult(t, &r); }
    return r;
}

/* XML of a task running "self child <marker> <code> <args>" */
static WCHAR *task_xml(const WCHAR *triggers, const WCHAR *settings, const WCHAR *mark, int code, const WCHAR *args)
{
    static WCHAR x[8192];
    swprintf(x, 8192,
        L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
        L"  <RegistrationInfo><Description>Titania &amp; test</Description><Author>tester</Author></RegistrationInfo>\r\n"
        L"  <Triggers>%ls</Triggers>\r\n"
        L"  <Settings>%ls<ExecutionTimeLimit>PT1H</ExecutionTimeLimit></Settings>\r\n"
        L"  <Actions Context=\"Author\"><Exec><Command>%ls</Command><Arguments>child \"%ls\" %d %ls</Arguments><WorkingDirectory>%ls</WorkingDirectory></Exec></Actions>\r\n"
        L"  <Data><![CDATA[keep <me>]]></Data>\r\n"
        L"</Task>\r\n", triggers, settings, self, mark, code, args, tmp);
    return x;
}

/* the store as a 32-bit program reaches it (system32 is SysWOW64 for it) */
#ifdef _WIN64
#define TASKS_DIR L"\\system32\\Tasks"
#else
#define TASKS_DIR L"\\Sysnative\\Tasks"
#endif
static ITaskFolder *root;
static DWORD run_io(const WCHAR *cmdline, const char *input, char *out, int size);
static void del(const WCHAR *path);
static IRegisteredTask *reg(const WCHAR *path, const WCHAR *xml, LONG flags, HRESULT want)
{
    IRegisteredTask *t = NULL;
    BSTR p = B(path), x = B(xml);
    HR(ITaskFolder_RegisterTask(root, p, x, flags, vnull, vnull, TASK_LOGON_INTERACTIVE_TOKEN, vnull, &t), want);
    SysFreeString(p); SysFreeString(x);
    return t;
}

static void test_connect(ITaskService *s)
{
    ITaskFolder *f = (ITaskFolder *)0xdead;
    VARIANT_BOOL b = 7;
    BSTR str;
    HR(ITaskService_GetFolder(s, NULL, &f), W32(ERROR_ONLY_IF_CONNECTED));
    CHECK(f == NULL);
    HR(ITaskService_get_Connected(s, NULL), E_POINTER);
    HR(ITaskService_get_Connected(s, &b), S_OK); CHECK(b == VARIANT_FALSE);
    HR(ITaskService_get_TargetServer(s, &str), W32(ERROR_ONLY_IF_CONNECTED));
    /* only the local machine */
    VARIANT remote; remote.vt = VT_BSTR; remote.bstrVal = B(L"0.0.0.0");
    HR(ITaskService_Connect(s, remote, vnull, vnull, vnull), W32(RPC_S_INVALID_NET_ADDR));
    HR(ITaskService_get_Connected(s, &b), S_OK); CHECK(b == VARIANT_FALSE);
    SysFreeString(remote.bstrVal);
    WCHAR comp[64]; DWORD n = 64; GetComputerNameW(comp, &n);
    remote.bstrVal = B(comp);
    HR(ITaskService_Connect(s, remote, vnull, vnull, vnull), S_OK);
    SysFreeString(remote.bstrVal);
    HR(ITaskService_Connect(s, vnull, vnull, vnull, vnull), S_OK);
    HR(ITaskService_get_Connected(s, &b), S_OK); CHECK(b == VARIANT_TRUE);
    HR(ITaskService_get_TargetServer(s, &str), S_OK); CHECK(bstr_eq(str, comp));
    WCHAR user[64]; n = 64; GetUserNameW(user, &n);
    HR(ITaskService_get_ConnectedUser(s, &str), S_OK); CHECK(bstr_eq(str, user));
    DWORD v = 0;
    HR(ITaskService_get_HighestVersion(s, &v), S_OK); CHECK(v >= 0x10002);
}

static void test_folders(ITaskService *s)
{
    ITaskFolder *f = NULL, *sub = NULL;
    BSTR str;
    BSTR bs = B(L"\\"), empty = B(L""), dotted = B(L"Titania\\A\\"), nested = B(L"Titania\\A\\B"), titania = B(L"Titania"), missing = B(L"\\Nope\\Deeper"), missing1 = B(L"\\Nope");
    HR(ITaskService_GetFolder(s, bs, NULL), E_POINTER);
    HR(ITaskService_GetFolder(s, empty, &f), S_OK); ITaskFolder_Release(f);
    HR(ITaskService_GetFolder(s, bs, &root), S_OK);
    HR(ITaskFolder_get_Name(root, NULL), E_POINTER);
    HR(ITaskFolder_get_Name(root, &str), S_OK); CHECK(bstr_eq(str, L"\\"));
    HR(ITaskFolder_get_Path(root, &str), S_OK); CHECK(bstr_eq(str, L"\\"));

    /* CreateFolder */
    HR(ITaskFolder_CreateFolder(root, NULL, vnull, &sub), E_INVALIDARG);
    HR(ITaskFolder_CreateFolder(root, bs, vnull, &sub), E_INVALIDARG);
    HR(ITaskFolder_CreateFolder(root, dotted, vnull, &sub), W32(ERROR_INVALID_NAME));
    HR(ITaskService_GetFolder(s, missing, &f), W32(ERROR_PATH_NOT_FOUND));
    HR(ITaskService_GetFolder(s, missing1, &f), W32(ERROR_FILE_NOT_FOUND));
    HR(ITaskFolder_CreateFolder(root, nested, vnull, &sub), S_OK);   /* the folders on the way too */
    HR(ITaskFolder_get_Path(sub, &str), S_OK); CHECK(bstr_eq(str, L"\\Titania\\A\\B"));
    HR(ITaskFolder_get_Name(sub, &str), S_OK); CHECK(bstr_eq(str, L"B"));
    ITaskFolder_Release(sub);
    HR(ITaskFolder_CreateFolder(root, titania, vnull, NULL), W32(ERROR_ALREADY_EXISTS));
    BSTR upper = B(L"\\TITANIA\\a");   /* names are case-insensitive */
    HR(ITaskFolder_CreateFolder(root, upper, vnull, &sub), W32(ERROR_ALREADY_EXISTS));
    HR(ITaskService_GetFolder(s, upper, &f), S_OK);
    HR(ITaskFolder_get_Path(f, &str), S_OK); CHECK(bstr_eq(str, L"\\Titania\\A"));   /* the case it was made with */
    /* relative names below a folder; the security descriptor given is kept */
    VARIANT sd; sd.vt = VT_BSTR; sd.bstrVal = B(L"D:(A;;FA;;;BA)");
    BSTR c = B(L"C");
    HR(ITaskFolder_CreateFolder(f, c, sd, &sub), S_OK);
    HR(ITaskFolder_get_Path(sub, &str), S_OK); CHECK(bstr_eq(str, L"\\Titania\\A\\C"));
    HR(ITaskFolder_GetSecurityDescriptor(sub, 4, &str), S_OK); CHECK(bstr_eq(str, L"D:(A;;FA;;;BA)"));
    ITaskFolder_Release(sub);
    SysFreeString(sd.bstrVal);

    /* GetFolders */
    ITaskFolderCollection *fc;
    LONG n = 0;
    HR(ITaskFolder_GetFolders(f, 1, &fc), E_INVALIDARG);
    HR(ITaskFolder_GetFolders(f, 0, &fc), S_OK);
    HR(ITaskFolderCollection_get_Count(fc, &n), S_OK); CHECK(n == 2);
    VARIANT idx; idx.vt = VT_I4; idx.lVal = 2;
    HR(ITaskFolderCollection_get_Item(fc, idx, &sub), S_OK);
    HR(ITaskFolder_get_Name(sub, &str), S_OK); CHECK(bstr_eq(str, L"C"));
    ITaskFolder_Release(sub);
    idx.lVal = 0; HR(ITaskFolderCollection_get_Item(fc, idx, &sub), E_INVALIDARG);
    idx.lVal = 3; HR(ITaskFolderCollection_get_Item(fc, idx, &sub), E_INVALIDARG);
    idx.vt = VT_BSTR; idx.bstrVal = B(L"b");
    HR(ITaskFolderCollection_get_Item(fc, idx, &sub), S_OK); ITaskFolder_Release(sub);
    SysFreeString(idx.bstrVal);
    IUnknown *u; IEnumVARIANT *ev; VARIANT items[3]; ULONG got = 0;
    HR(ITaskFolderCollection_get__NewEnum(fc, &u), S_OK);
    HR(IUnknown_QueryInterface(u, &IID_IEnumVARIANT, (void **)&ev), S_OK);
    HR(IEnumVARIANT_Next(ev, 3, items, &got), S_FALSE); CHECK(got == 2 && items[0].vt == VT_DISPATCH);
    for (ULONG i = 0; i < got; i++) VariantClear(&items[i]);
    HR(IEnumVARIANT_Reset(ev), S_OK);
    HR(IEnumVARIANT_Skip(ev, 3), S_FALSE);
    IEnumVARIANT_Release(ev); IUnknown_Release(u);
    ITaskFolderCollection_Release(fc);

    /* DeleteFolder */
    HR(ITaskFolder_DeleteFolder(root, titania, 0), W32(ERROR_DIR_NOT_EMPTY));
    HR(ITaskFolder_DeleteFolder(root, bs, 0), E_ACCESSDENIED);
    HR(ITaskFolder_DeleteFolder(root, missing1, 0), W32(ERROR_FILE_NOT_FOUND));
    HR(ITaskFolder_DeleteFolder(f, c, 0), S_OK);
    HR(ITaskFolder_DeleteFolder(root, nested, 0), S_OK);
    HR(ITaskFolder_GetFolders(f, 0, &fc), S_OK);
    HR(ITaskFolderCollection_get_Count(fc, &n), S_OK); CHECK(n == 0);
    ITaskFolderCollection_Release(fc);
    ITaskFolder_Release(f);
    SysFreeString(bs); SysFreeString(empty); SysFreeString(dotted); SysFreeString(nested); SysFreeString(titania);
    SysFreeString(missing); SysFreeString(missing1); SysFreeString(upper); SysFreeString(c);
}

static void test_bad_xml(ITaskService *s)
{
    static const WCHAR *const bad[][2] = {
        { L"", (const WCHAR *)SCHED_E_MALFORMEDXML },
        { L"<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Actions><Exec><Command>a</Command></Exec></Actions>", (const WCHAR *)SCHED_E_MALFORMEDXML },
        { L"<Task><Actions><Exec><Command>a</Command></Exec></Actions></Task>", (const WCHAR *)SCHED_E_NAMESPACE },
        { L"<TASK><Actions><Exec><Command>a</Command></Exec></Actions></TASK>", (const WCHAR *)SCHED_E_UNEXPECTEDNODE },
        { L"<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Actions/></Task>", (const WCHAR *)SCHED_E_MISSINGNODE },
        { L"<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Settings/></Task>", (const WCHAR *)SCHED_E_MISSINGNODE },
        { L"<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Settings><Enabled>FALSE</Enabled></Settings>"
          L"<Actions><Exec><Command>a</Command></Exec></Actions></Task>", (const WCHAR *)SCHED_E_INVALIDVALUE },
        { L"<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Settings><Priority>11</Priority></Settings>"
          L"<Actions><Exec><Command>a</Command></Exec></Actions></Task>", (const WCHAR *)SCHED_E_INVALIDVALUE },
        { L"<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Bogus/><Actions><Exec><Command>a</Command></Exec></Actions></Task>",
          (const WCHAR *)SCHED_E_UNEXPECTEDNODE },
        { L"<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Triggers><TimeTrigger><StartBoundary>tomorrow</StartBoundary>"
          L"</TimeTrigger></Triggers><Actions><Exec><Command>a</Command></Exec></Actions></Task>", (const WCHAR *)SCHED_E_INVALIDVALUE },
    };
    ITaskDefinition *d;
    HR(ITaskService_NewTask(s, 1, &d), E_INVALIDARG);
    HR(ITaskService_NewTask(s, 0, &d), S_OK);
    HR(ITaskDefinition_put_XmlText(d, NULL), E_INVALIDARG);
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        BSTR x = B(bad[i][0]);
        HRESULT want = (HRESULT)(ULONG_PTR)bad[i][1];
        HRESULT hr = ITaskDefinition_put_XmlText(d, x);
        if (hr != want) { printf("FAIL bad xml %u: put_XmlText %#lx (want %#lx)\n", (unsigned)i, (unsigned long)hr, (unsigned long)want); fails++; }
        reg(L"\\Titania\\Bad", bad[i][0], TASK_CREATE, want);
        SysFreeString(x);
    }
    /* RegisterTask: no XML; nothing was stored by the failures (the folder is there: a missing task) */
    BSTR p = B(L"\\Titania\\Bad");
    IRegisteredTask *t;
    HR(ITaskFolder_RegisterTask(root, p, NULL, TASK_CREATE, vnull, vnull, TASK_LOGON_NONE, vnull, &t), W32(RPC_X_NULL_REF_POINTER));
    HR(ITaskFolder_GetTask(root, p, &t), W32(ERROR_FILE_NOT_FOUND));
    BSTR p2 = B(L"\\NoFolder\\Bad");
    HR(ITaskFolder_GetTask(root, p2, &t), W32(ERROR_PATH_NOT_FOUND));
    SysFreeString(p2);
    SysFreeString(p);
    ITaskDefinition_Release(d);
}

static void test_register_xml(void)
{
    WCHAR m[MAX_PATH]; marker(L"never.txt", m);
    const WCHAR *xml = task_xml(L"", L"", m, 0, L"");
    IRegisteredTask *t, *t2;
    BSTR str;

    reg(L"\\Titania\\Xml", xml, TASK_UPDATE, W32(ERROR_FILE_NOT_FOUND));
    t = reg(L"\\Titania\\Xml", xml, TASK_VALIDATE_ONLY, S_OK);
    CHECK(t == NULL);
    t = reg(L"\\Titania\\Xml", xml, TASK_CREATE, S_OK);
    CHECK(t != NULL);
    reg(L"\\Titania\\Xml", xml, TASK_CREATE, W32(ERROR_ALREADY_EXISTS));
    reg(L"\\Titania\\Xml", xml, 0, W32(ERROR_ALREADY_EXISTS));
    reg(L"\\titania\\XML", xml, TASK_CREATE, W32(ERROR_ALREADY_EXISTS));   /* case-insensitive */
    reg(L"\\Titania", xml, TASK_CREATE_OR_UPDATE, W32(ERROR_ACCESS_DENIED));   /* a folder */
    reg(L"\\Titania\\Xml\\", xml, TASK_CREATE, W32(ERROR_INVALID_NAME));
    t2 = reg(L"\\Titania\\Xml", xml, TASK_CREATE_OR_UPDATE, S_OK);
    if (t2) IRegisteredTask_Release(t2);

    HR(IRegisteredTask_get_Name(t, NULL), E_POINTER);
    HR(IRegisteredTask_get_Name(t, &str), S_OK); CHECK(bstr_eq(str, L"Xml"));
    HR(IRegisteredTask_get_Path(t, &str), S_OK); CHECK(bstr_eq(str, L"\\Titania\\Xml"));
    TASK_STATE st; VARIANT_BOOL en; DATE date = 1; LONG res = 0;
    HR(IRegisteredTask_get_State(t, NULL), E_POINTER);
    HR(IRegisteredTask_get_State(t, &st), S_OK); CHECK(st == TASK_STATE_READY);
    HR(IRegisteredTask_get_Enabled(t, &en), S_OK); CHECK(en == VARIANT_TRUE);
    HR(IRegisteredTask_get_LastRunTime(t, &date), SCHED_S_TASK_HAS_NOT_RUN); CHECK(date == 0);
    HR(IRegisteredTask_get_LastTaskResult(t, &res), S_OK); CHECK(res == SCHED_S_TASK_HAS_NOT_RUN);
    HR(IRegisteredTask_get_NextRunTime(t, &date), SCHED_S_TASK_NOT_SCHEDULED); CHECK(date == 0);   /* no trigger: Windows 26100, sweep169 runs.NextRunTime.no_trigger */

    /* the file in system32\Tasks: UTF-16 with a BOM, as on Windows */
    WCHAR file[MAX_PATH];
    GetSystemDirectoryW(file, MAX_PATH);
    wcscat(file, L"\\Tasks\\Titania\\Xml");
    HANDLE h = CreateFileW(file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (GetLastError() == ERROR_FILE_NOT_FOUND || h == INVALID_HANDLE_VALUE) {   /* 32-bit: system32 is SysWOW64; the service's 64-bit path */
        GetWindowsDirectoryW(file, MAX_PATH);
        wcscat(file, L"\\Sysnative\\Tasks\\Titania\\Xml");
        h = CreateFileW(file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    }
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        static BYTE buf[16384]; DWORD n = 0;
        ReadFile(h, buf, sizeof buf - 2, &n, NULL);
        CloseHandle(h);
        buf[n] = buf[n + 1] = 0;
        CHECK(n > 2 && buf[0] == 0xFF && buf[1] == 0xFE);
        CHECK(wcsstr((WCHAR *)(buf + 2), L"<URI>\\Titania\\Xml</URI>") != NULL);
        CHECK(wcsstr((WCHAR *)(buf + 2), L"Titania &amp; test") != NULL);
    }

    /* the XML round trip: what the service stored goes into a new definition and comes back the same */
    BSTR x1, x2;
    HR(IRegisteredTask_get_Xml(t, NULL), E_POINTER);
    HR(IRegisteredTask_get_Xml(t, &x1), S_OK);
    CHECK(x1 && wcsstr(x1, L"<![CDATA[") == NULL && wcsstr(x1, L"keep &lt;me&gt;") != NULL);   /* CDATA content kept as text */
    ITaskDefinition *d;
    HR(IRegisteredTask_get_Definition(t, &d), S_OK);
    HR(ITaskDefinition_get_XmlText(d, &x2), S_OK);
    CHECK(x1 && x2 && !wcscmp(x1, x2));
    SysFreeString(x2);
    IRegistrationInfo *ri;
    HR(ITaskDefinition_get_RegistrationInfo(d, &ri), S_OK);
    HR(IRegistrationInfo_get_Description(ri, &str), S_OK); CHECK(bstr_eq(str, L"Titania & test"));
    HR(IRegistrationInfo_get_Author(ri, &str), S_OK); CHECK(bstr_eq(str, L"tester"));
    HR(IRegistrationInfo_get_Version(ri, &str), S_OK); CHECK(str == NULL);
    IRegistrationInfo_Release(ri);
    HR(ITaskDefinition_get_Data(d, &str), S_OK); CHECK(bstr_eq(str, L"keep <me>"));
    t2 = NULL;
    BSTR p2 = B(L"\\Titania\\Copy");
    HR(ITaskFolder_RegisterTaskDefinition(root, p2, d, TASK_CREATE, vnull, vnull, TASK_LOGON_NONE, vnull, &t2), S_OK);
    HR(IRegisteredTask_get_Xml(t2, &x2), S_OK);
    /* the same but for the URI */
    CHECK(x2 && wcsstr(x2, L"<URI>\\Titania\\Copy</URI>") && wcslen(x1) + 1 == wcslen(x2));
    SysFreeString(x2); SysFreeString(p2);
    IRegisteredTask_Release(t2);
    ITaskDefinition_Release(d);
    SysFreeString(x1);

    /* put_Enabled is stored */
    HR(IRegisteredTask_put_Enabled(t, VARIANT_FALSE), S_OK);
    HR(ITaskFolder_GetTask(root, (str = B(L"Titania\\Xml")), &t2), S_OK); SysFreeString(str);
    HR(IRegisteredTask_get_Enabled(t2, &en), S_OK); CHECK(en == VARIANT_FALSE);
    HR(IRegisteredTask_get_State(t2, &st), S_OK); CHECK(st == TASK_STATE_DISABLED);
    HR(IRegisteredTask_Run(t2, vnull, NULL), SCHED_E_TASK_DISABLED_);
    IRegisteredTask_Release(t2);
    IRegisteredTask_Release(t);
}

static void test_definition(ITaskService *s)
{
    ITaskDefinition *d;
    ITriggerCollection *tc; ITrigger *tr; IDailyTrigger *dt; IWeeklyTrigger *wt;
    IActionCollection *ac; IAction *a; IExecAction *ea;
    ITaskSettings *set; IPrincipal *pr;
    BSTR str; LONG n; short sh; VARIANT_BOOL vb; int iv;
    TASK_TRIGGER_TYPE2 type;

    HR(ITaskService_NewTask(s, 0, &d), S_OK);
    /* settings: the schema's defaults */
    HR(ITaskDefinition_get_Settings(d, &set), S_OK);
    HR(ITaskSettings_get_AllowDemandStart(set, &vb), S_OK); CHECK(vb == VARIANT_TRUE);
    HR(ITaskSettings_get_ExecutionTimeLimit(set, &str), S_OK); CHECK(bstr_eq(str, L"PT72H"));
    TASK_INSTANCES_POLICY mi;
    HR(ITaskSettings_get_MultipleInstances(set, &mi), S_OK); CHECK(mi == TASK_INSTANCES_IGNORE_NEW);
    HR(ITaskSettings_get_Priority(set, &iv), S_OK); CHECK(iv == 7);
    HR(ITaskSettings_put_Priority(set, 11), E_INVALIDARG);
    TASK_COMPATIBILITY comp;
    HR(ITaskSettings_get_Compatibility(set, &comp), S_OK); CHECK(comp == TASK_COMPATIBILITY_V2);
    HR(ITaskSettings_put_MultipleInstances(set, TASK_INSTANCES_PARALLEL), S_OK);
    HR(ITaskSettings_put_MultipleInstances(set, (TASK_INSTANCES_POLICY)9), E_INVALIDARG);
    HR(ITaskSettings_put_Hidden(set, VARIANT_TRUE), S_OK);
    ITaskSettings_Release(set);
    /* principal */
    HR(ITaskDefinition_get_Principal(d, &pr), S_OK);
    HR(IPrincipal_put_RunLevel(pr, TASK_RUNLEVEL_HIGHEST), S_OK);
    TASK_RUNLEVEL_TYPE rl;
    HR(IPrincipal_get_RunLevel(pr, &rl), S_OK); CHECK(rl == TASK_RUNLEVEL_HIGHEST);
    HR(IPrincipal_put_LogonType(pr, TASK_LOGON_S4U), S_OK);
    TASK_LOGON_TYPE lt;
    HR(IPrincipal_get_LogonType(pr, &lt), S_OK); CHECK(lt == TASK_LOGON_S4U);
    IPrincipal_Release(pr);
    /* triggers */
    HR(ITaskDefinition_get_Triggers(d, &tc), S_OK);
    HR(ITriggerCollection_Create(tc, (TASK_TRIGGER_TYPE2)99, &tr), E_INVALIDARG);
    HR(ITriggerCollection_Create(tc, TASK_TRIGGER_DAILY, &tr), S_OK);
    HR(ITrigger_get_Type(tr, &type), S_OK); CHECK(type == TASK_TRIGGER_DAILY);
    HR(ITrigger_QueryInterface(tr, &IID_IDailyTrigger, (void **)&dt), S_OK);
    HR(IDailyTrigger_get_DaysInterval(dt, &sh), S_OK); CHECK(sh == 1);
    HR(IDailyTrigger_put_DaysInterval(dt, 0), E_INVALIDARG);
    HR(IDailyTrigger_put_DaysInterval(dt, 3), S_OK);
    HR(IDailyTrigger_put_StartBoundary(dt, (str = B(L"2030-01-02T03:04:05"))), S_OK); SysFreeString(str);
    HR(ITrigger_QueryInterface(tr, &IID_IWeeklyTrigger, (void **)&wt), E_NOINTERFACE);
    IDailyTrigger_Release(dt); ITrigger_Release(tr);
    HR(ITriggerCollection_Create(tc, TASK_TRIGGER_WEEKLY, &tr), S_OK);
    HR(ITrigger_QueryInterface(tr, &IID_IWeeklyTrigger, (void **)&wt), S_OK);
    HR(IWeeklyTrigger_put_DaysOfWeek(wt, 2 | 32), S_OK);   /* Monday, Friday */
    HR(IWeeklyTrigger_get_DaysOfWeek(wt, &sh), S_OK); CHECK(sh == (2 | 32));
    HR(IWeeklyTrigger_put_StartBoundary(wt, (str = B(L"2030-01-01T10:00:00"))), S_OK); SysFreeString(str);
    IWeeklyTrigger_Release(wt); ITrigger_Release(tr);
    HR(ITriggerCollection_Create(tc, TASK_TRIGGER_LOGON, &tr), S_OK);
    HR(ITrigger_put_Id(tr, (str = B(L"logon1"))), S_OK); SysFreeString(str);
    ITrigger_Release(tr);
    HR(ITriggerCollection_get_Count(tc, &n), S_OK); CHECK(n == 3);
    HR(ITriggerCollection_get_Item(tc, 0, &tr), E_INVALIDARG);
    HR(ITriggerCollection_get_Item(tc, 4, &tr), E_FAIL);
    VARIANT idx; idx.vt = VT_BSTR; idx.bstrVal = B(L"logon1");
    HR(ITriggerCollection_Remove(tc, idx), S_OK);
    HR(ITriggerCollection_Remove(tc, idx), E_INVALIDARG);
    SysFreeString(idx.bstrVal);
    HR(ITriggerCollection_get_Count(tc, &n), S_OK); CHECK(n == 2);
    ITriggerCollection_Release(tc);
    /* actions */
    HR(ITaskDefinition_get_Actions(d, &ac), S_OK);
    HR(IActionCollection_Create(ac, (TASK_ACTION_TYPE)3, &a), E_INVALIDARG);
    HR(IActionCollection_Create(ac, TASK_ACTION_EXEC, &a), S_OK);
    HR(IAction_QueryInterface(a, &IID_IExecAction, (void **)&ea), S_OK);
    HR(IExecAction_put_Path(ea, (str = B(L"C:\\x.exe"))), S_OK); SysFreeString(str);
    HR(IExecAction_get_Path(ea, &str), S_OK); CHECK(bstr_eq(str, L"C:\\x.exe"));
    HR(IExecAction_get_Arguments(ea, &str), S_OK); CHECK(str == NULL);
    IExecAction_Release(ea); IAction_Release(a);
    HR(IActionCollection_get_Count(ac, &n), S_OK); CHECK(n == 1);
    HR(IActionCollection_get_Item(ac, 0, &a), E_INVALIDARG);
    HR(IActionCollection_get_Item(ac, 2, &a), E_FAIL);
    HR(IActionCollection_get_Item(ac, 1, &a), S_OK);
    IAction_Release(a);
    HR(IActionCollection_get_Context(ac, &str), S_OK); CHECK(bstr_eq(str, L"Author"));
    HR(IActionCollection_get_XmlText(ac, &str), S_OK);
    CHECK(str && !wcsncmp(str, L"<Actions Context=\"Author\">", 26) && wcsstr(str, L"<Command>C:\\x.exe</Command>"));
    SysFreeString(str);
    IActionCollection_Release(ac);
    /* a part's XML: its element, replaced by put_XmlText (bug: the element was looked for below itself) */
    IRegistrationInfo *ri;
    HR(ITaskDefinition_get_RegistrationInfo(d, &ri), S_OK);
    HR(IRegistrationInfo_put_XmlText(ri, (str = B(L"<RegistrationInfo><Author>me</Author></RegistrationInfo>"))), S_OK); SysFreeString(str);
    HR(IRegistrationInfo_get_Author(ri, &str), S_OK); CHECK(bstr_eq(str, L"me"));
    HR(IRegistrationInfo_get_XmlText(ri, &str), S_OK); CHECK(str && !wcsncmp(str, L"<RegistrationInfo>", 18) && !wcsstr(str + 1, L"<RegistrationInfo"));
    SysFreeString(str);
    HR(IRegistrationInfo_put_XmlText(ri, (str = B(L"<Settings/>"))), SCHED_E_UNEXPECTEDNODE); SysFreeString(str);
    HR(IRegistrationInfo_put_XmlText(ri, (str = B(L"<RegistrationInfo>"))), SCHED_E_MALFORMEDXML); SysFreeString(str);
    IRegistrationInfo_Release(ri);
    /* registered, then read back through the stored XML */
    IRegisteredTask *t = NULL;
    BSTR p = B(L"\\Titania\\Def");
    HR(ITaskFolder_RegisterTaskDefinition(root, p, NULL, TASK_CREATE, vnull, vnull, TASK_LOGON_NONE, vnull, &t), E_INVALIDARG);
    HR(ITaskFolder_RegisterTaskDefinition(root, p, d, TASK_CREATE | TASK_DISABLE, vnull, vnull, TASK_LOGON_NONE, vnull, &t), S_OK);
    ITaskDefinition_Release(d);
    HR(IRegisteredTask_get_Definition(t, &d), S_OK);
    HR(ITaskDefinition_get_Triggers(d, &tc), S_OK);
    HR(ITriggerCollection_get_Item(tc, 1, &tr), S_OK);
    HR(ITrigger_QueryInterface(tr, &IID_IDailyTrigger, (void **)&dt), S_OK);
    HR(IDailyTrigger_get_DaysInterval(dt, &sh), S_OK); CHECK(sh == 3);
    HR(IDailyTrigger_get_StartBoundary(dt, &str), S_OK); CHECK(bstr_eq(str, L"2030-01-02T03:04:05"));
    IDailyTrigger_Release(dt); ITrigger_Release(tr);
    ITriggerCollection_Release(tc);
    HR(ITaskDefinition_get_Settings(d, &set), S_OK);
    HR(ITaskSettings_get_Enabled(set, &vb), S_OK); CHECK(vb == VARIANT_FALSE);   /* TASK_DISABLE */
    HR(ITaskSettings_get_MultipleInstances(set, &mi), S_OK); CHECK(mi == TASK_INSTANCES_PARALLEL);
    ITaskSettings_Release(set);
    HR(ITaskDefinition_get_Principal(d, &pr), S_OK);
    HR(IPrincipal_get_RunLevel(pr, &rl), S_OK); CHECK(rl == TASK_RUNLEVEL_HIGHEST);
    IPrincipal_Release(pr);
    ITaskDefinition_Release(d);
    /* run times: the daily trigger (every 3 days from 2030-01-02 03:04:05) and Monday/Friday 10:00 */
    SYSTEMTIME from = { 2030, 1, 0, 1, 0, 0, 0, 0 }, to = { 2030, 1, 0, 8, 0, 0, 0, 0 }, *times = NULL;
    DWORD count = 0;
    HR(IRegisteredTask_GetRunTimes(t, &from, &to, &count, &times), S_OK);
    CHECK(count == 4);   /* Jan 2 03:04, Jan 4 10:00 (Fri), Jan 5 03:04, Jan 7 10:00 (Mon); Jan 8 03:04 is after `to` */
    if (count == 4) CHECK(times[0].wDay == 2 && times[0].wHour == 3 && times[1].wDay == 4 && times[1].wHour == 10 && times[2].wDay == 5 && times[3].wDay == 7);
    CoTaskMemFree(times);
    /* hidden: GetTasks shows it only with TASK_ENUM_HIDDEN */
    ITaskFolder *f; IRegisteredTaskCollection *rc;
    HR(ITaskFolder_GetFolder(root, (str = B(L"Titania")), &f), S_OK); SysFreeString(str);
    LONG all = 0, shown = 0;
    HR(ITaskFolder_GetTasks(f, TASK_ENUM_HIDDEN, &rc), S_OK);
    HR(IRegisteredTaskCollection_get_Count(rc, &all), S_OK);
    idx.vt = VT_BSTR; idx.bstrVal = B(L"def");
    IRegisteredTask *t2;
    HR(IRegisteredTaskCollection_get_Item(rc, idx, &t2), S_OK); IRegisteredTask_Release(t2);
    SysFreeString(idx.bstrVal);
    IRegisteredTaskCollection_Release(rc);
    HR(ITaskFolder_GetTasks(f, 0, &rc), S_OK);
    HR(IRegisteredTaskCollection_get_Count(rc, &shown), S_OK);
    CHECK(all == 3 && shown == 2);   /* Xml, Copy, Def (hidden) */
    IRegisteredTaskCollection_Release(rc);
    ITaskFolder_Release(f);
    IRegisteredTask_Release(t);
    SysFreeString(p);
}

/* ---- IDispatch by name, as a script host drives the objects (CreateObject("Schedule.Service")) ---- */
static SCODE d_scode;
static const GUID null_iid;
static VARIANT vs(const WCHAR *s) { VARIANT v; v.vt = VT_BSTR; v.bstrVal = SysAllocString(s); return v; }
static VARIANT vi(LONG n) { VARIANT v; v.vt = VT_I4; v.lVal = n; return v; }
static VARIANT vmiss(void) { VARIANT v; v.vt = VT_ERROR; v.scode = DISP_E_PARAMNOTFOUND; return v; }
static VARIANT vd(IDispatch *d) { VARIANT v; v.vt = VT_DISPATCH; v.pdispVal = d; IDispatch_AddRef(d); return v; }
/* name(args...) with args in source order; the arguments are cleared */
static HRESULT dcall(IDispatch *d, const WCHAR *name, WORD flags, VARIANT *res, int n, VARIANT *args)
{
    DISPID id, put = DISPID_PROPERTYPUT;
    LPOLESTR nm = (LPOLESTR)name;
    VARIANT rv[8];
    HRESULT hr = IDispatch_GetIDsOfNames(d, &null_iid, &nm, 1, LOCALE_USER_DEFAULT, &id);
    if (res) VariantInit(res);
    if (SUCCEEDED(hr)) {
        for (int i = 0; i < n; i++) rv[n - 1 - i] = args[i];
        DISPPARAMS dp = { rv, NULL, (UINT)n, 0 };
        if (flags & DISPATCH_PROPERTYPUT) { dp.rgdispidNamedArgs = &put; dp.cNamedArgs = 1; }
        EXCEPINFO ei; memset(&ei, 0, sizeof ei);
        hr = IDispatch_Invoke(d, id, &null_iid, LOCALE_USER_DEFAULT, flags, &dp, res, &ei, NULL);
        d_scode = ei.scode;
        SysFreeString(ei.bstrSource); SysFreeString(ei.bstrDescription); SysFreeString(ei.bstrHelpFile);
    }
    for (int i = 0; i < n; i++) VariantClear(&args[i]);
    return hr;
}
static IDispatch *dget(IDispatch *d, const WCHAR *name, int n, VARIANT *args)
{
    VARIANT r;
    HRESULT hr = dcall(d, name, DISPATCH_METHOD | DISPATCH_PROPERTYGET, &r, n, args);
    if (hr != S_OK || r.vt != VT_DISPATCH || !r.pdispVal) {
        printf("FAIL: %ls: %#lx vt %d\n", name, (unsigned long)hr, r.vt); fails++;
        VariantClear(&r);
        return NULL;
    }
    return r.pdispVal;
}
static HRESULT dput(IDispatch *d, const WCHAR *name, VARIANT v) { return dcall(d, name, DISPATCH_PROPERTYPUT, NULL, 1, &v); }
static int dstr_eq(IDispatch *d, const WCHAR *name, const WCHAR *want)
{
    VARIANT r;
    HRESULT hr = dcall(d, name, DISPATCH_PROPERTYGET, &r, 0, NULL);
    int ok = hr == S_OK && r.vt == VT_BSTR && r.bstrVal && !wcscmp(r.bstrVal, want);
    VariantClear(&r);
    return ok;
}

/* LastTaskResult by name, until the run is over: its exit code 9 */
static int wait_result_disp(IDispatch *task)
{
    for (int i = 0; i < 10000; i += 50) {
        VARIANT r;
        if (dcall(task, L"LastTaskResult", DISPATCH_PROPERTYGET, &r, 0, NULL) == S_OK && r.vt == VT_I4 && r.lVal == 9) return 1;
        Sleep(50);
    }
    return 0;
}

static void test_dispatch(void)
{
    CLSID clsid;
    IDispatch *svc = NULL;
    HR(CLSIDFromProgID(L"Schedule.Service", &clsid), S_OK);
    CHECK(IsEqualCLSID(&clsid, &CLSID_TaskScheduler));
    HR(CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&svc), S_OK);
    if (!svc) return;

    /* the type information: the taskschd type library, registered, in the TYPELIB resource of taskschd.dll */
    UINT cnt = 7;
    HR(IDispatch_GetTypeInfoCount(svc, NULL), E_INVALIDARG);
    HR(IDispatch_GetTypeInfoCount(svc, &cnt), S_OK); CHECK(cnt == 1);
    ITypeInfo *ti = (ITypeInfo *)0xdead;
    HR(IDispatch_GetTypeInfo(svc, 1, 0, &ti), DISP_E_BADINDEX); CHECK(ti == NULL);
    HR(IDispatch_GetTypeInfo(svc, 0, 0, NULL), E_INVALIDARG);
    HR(IDispatch_GetTypeInfo(svc, 0, 0, &ti), S_OK);
    if (ti) {
        TYPEATTR *ta;
        HR(ITypeInfo_GetTypeAttr(ti, &ta), S_OK);
        CHECK(IsEqualGUID(&ta->guid, &IID_ITaskService));
        CHECK(ta->typekind == TKIND_DISPATCH && (ta->wTypeFlags & TYPEFLAG_FDUAL));
        ITypeInfo_ReleaseTypeAttr(ti, ta);
        ITypeLib *tl = NULL; UINT idx;
        HR(ITypeInfo_GetContainingTypeLib(ti, &tl, &idx), S_OK);
        if (tl) {
            TLIBATTR *la;
            HR(ITypeLib_GetLibAttr(tl, &la), S_OK);
            CHECK(IsEqualGUID(&la->guid, &LIBID_TaskScheduler) && la->wMajorVerNum == 1 && la->wMinorVerNum == 0);
            ITypeLib_ReleaseTLibAttr(tl, la);
            ITypeLib_Release(tl);
        }
        ITypeInfo_Release(ti);
    }
    ITypeLib *tl = NULL;
    HR(LoadRegTypeLib(&LIBID_TaskScheduler, 1, 0, 0, &tl), S_OK);
    if (tl) {
        ITypeInfo *t2 = NULL;
        HR(ITypeLib_GetTypeInfoOfGuid(tl, &IID_IExecAction, &t2), S_OK);
        if (t2) ITypeInfo_Release(t2);
        HR(ITypeLib_GetTypeInfoOfGuid(tl, &CLSID_TaskScheduler, &t2), S_OK);
        if (t2) ITypeInfo_Release(t2);
        ITypeLib_Release(tl);
    }
    BSTR path = NULL;
    HR(QueryPathOfRegTypeLib(&LIBID_TaskScheduler, 1, 0, 0, &path), S_OK);
    CHECK(path && wcslen(path) > 12 && !_wcsicmp(path + wcslen(path) - 12, L"taskschd.dll"));
    SysFreeString(path);
    tl = NULL;
    HR(LoadTypeLibEx(L"taskschd.dll", REGKIND_NONE, &tl), S_OK);
    if (tl) ITypeLib_Release(tl);
    HR(LoadTypeLibEx(L"taskschd.dll\\2", REGKIND_NONE, &tl), TYPE_E_CANTLOADLIBRARY);   /* only resource 1 */
    /* the stub file with its type library is still recognised as Titania's: the builtin is served, never the stub
     * (which exports nothing) */
    HMODULE tsm = LoadLibraryW(L"taskschd.dll");
    CHECK(tsm && GetProcAddress(tsm, "DllGetClassObject"));
    if (tsm) FreeLibrary(tsm);

    /* names */
    DISPID id = 5;
    LPOLESTR nm = (LPOLESTR)L"NoSuchMember";
    HR(IDispatch_GetIDsOfNames(svc, &null_iid, &nm, 1, 0, &id), DISP_E_UNKNOWNNAME);
    nm = (LPOLESTR)L"connect";   /* case-insensitive, as script engines rely on */
    HR(IDispatch_GetIDsOfNames(svc, &null_iid, &nm, 1, 0, &id), S_OK);
    HR(IDispatch_GetIDsOfNames(svc, &IID_ITaskService, &nm, 1, 0, &id), DISP_E_UNKNOWNINTERFACE);
    DISPPARAMS none = { NULL, NULL, 0, 0 };
    HR(IDispatch_Invoke(svc, id, &IID_ITaskService, 0, DISPATCH_METHOD, &none, NULL, NULL, NULL), DISP_E_UNKNOWNINTERFACE);
    HR(IDispatch_Invoke(svc, 0x7ffffff0, &null_iid, 0, DISPATCH_METHOD, &none, NULL, NULL, NULL), DISP_E_MEMBERNOTFOUND);
    /* Windows' DISPIDs: ITaskService 0..8, the default (DISPID_VALUE) members. Bug (review 180 F1): widl's defaults,
     * so `WScript.Echo folder` and callers with Windows' ids failed with DISP_E_MEMBERNOTFOUND. */
    static const WCHAR *const svc_ids[] = { L"TargetServer", L"GetFolder", L"GetRunningTasks", L"NewTask", L"Connect",
                                            L"Connected", L"ConnectedUser", L"ConnectedDomain", L"HighestVersion" };
    for (int i = 0; i < 9; i++) {
        nm = (LPOLESTR)svc_ids[i]; id = -7;
        HR(IDispatch_GetIDsOfNames(svc, &null_iid, &nm, 1, 0, &id), S_OK); CHECK(id == i);
    }
    tl = NULL;
    HR(LoadRegTypeLib(&LIBID_TaskScheduler, 1, 0, 0, &tl), S_OK);
    if (tl) {
        static const struct { const GUID *iid; const WCHAR *name; } defs[] = {
            { &IID_IRegisteredTask, L"Path" }, { &IID_ITaskFolder, L"Path" }, { &IID_IRunningTask, L"InstanceGuid" },
            { &IID_ITaskNamedValuePair, L"Name" },
        };
        for (int i = 0; i < 4; i++) {
            ITypeInfo *t2 = NULL;
            HR(ITypeLib_GetTypeInfoOfGuid(tl, defs[i].iid, &t2), S_OK);
            nm = (LPOLESTR)defs[i].name; id = -7;
            if (t2) { HR(ITypeInfo_GetIDsOfNames(t2, &nm, 1, &id), S_OK); ITypeInfo_Release(t2); }
            CHECK(id == DISPID_VALUE);
        }
        ITypeLib_Release(tl);
    }

    /* ITaskService: Connect() with every argument left out, read-only properties */
    VARIANT r, a[8];
    HR(dcall(svc, L"Connected", DISPATCH_PROPERTYGET, &r, 0, NULL), S_OK);
    CHECK(r.vt == VT_BOOL && r.boolVal == VARIANT_FALSE);
    a[0] = vs(L"x"); a[1] = vs(L"x"); a[2] = vs(L"x"); a[3] = vs(L"x"); a[4] = vs(L"x");
    HR(dcall(svc, L"Connect", DISPATCH_METHOD, NULL, 5, a), DISP_E_BADPARAMCOUNT);
    a[0] = vs(L"0.0.0.0");   /* the method's own failure: DISP_E_EXCEPTION with its HRESULT */
    HR(dcall(svc, L"Connect", DISPATCH_METHOD, NULL, 1, a), DISP_E_EXCEPTION); CHECK(d_scode == (SCODE)W32(RPC_S_INVALID_NET_ADDR));
    HR(dcall(svc, L"Connect", DISPATCH_METHOD, NULL, 0, NULL), S_OK);
    HR(dcall(svc, L"Connected", DISPATCH_PROPERTYGET, &r, 0, NULL), S_OK);
    CHECK(r.vt == VT_BOOL && r.boolVal == VARIANT_TRUE);
    a[0] = vi(0);
    HR(dcall(svc, L"Connected", DISPATCH_PROPERTYPUT, NULL, 1, a), DISP_E_BADPARAMCOUNT);
    HR(dcall(svc, L"GetFolder", DISPATCH_METHOD, &r, 0, NULL), DISP_E_BADPARAMCOUNT);
    a[0] = vs(L"\\");
    IDispatch *folder = dget(svc, L"GetFolder", 1, a);
    if (!folder) { IDispatch_Release(svc); return; }
    CHECK(dstr_eq(folder, L"Path", L"\\"));
    HR(IDispatch_Invoke(folder, DISPID_VALUE, &null_iid, 0, DISPATCH_PROPERTYGET, &none, &r, NULL, NULL), S_OK);
    CHECK(r.vt == VT_BSTR && !wcscmp(r.bstrVal, L"\\")); VariantClear(&r);
    a[0] = vs(L"Titania\\NoSuchTask");
    HR(dcall(folder, L"GetTask", DISPATCH_METHOD, &r, 1, a), DISP_E_EXCEPTION); CHECK(d_scode == (SCODE)W32(ERROR_FILE_NOT_FOUND));

    /* a definition built by name: NewTask(0), RegistrationInfo.Description, Actions.Create(0) as IExecAction */
    a[0] = vi(0);
    IDispatch *def = dget(svc, L"NewTask", 1, a), *ri = NULL, *acts = NULL, *ea = NULL, *task = NULL;
    if (def) ri = dget(def, L"RegistrationInfo", 0, NULL);
    if (ri) { HR(dput(ri, L"Description", vs(L"by name")), S_OK); CHECK(dstr_eq(ri, L"Description", L"by name")); }
    if (def) acts = dget(def, L"Actions", 0, NULL);
    a[0] = vi(0 /* TASK_ACTION_EXEC */);
    if (acts) ea = dget(acts, L"Create", 1, a);
    WCHAR m[MAX_PATH], argline[MAX_PATH + 32]; char got[512];
    marker(L"disp.txt", m);
    DeleteFileW(m);
    swprintf(argline, MAX_PATH + 32, L"child \"%ls\" 9 bydisp", m);
    if (ea) {
        HR(dput(ea, L"Path", vs(self)), S_OK);
        HR(dput(ea, L"Arguments", vs(argline)), S_OK);
        HR(dput(ea, L"WorkingDirectory", vs(tmp)), S_OK);
        CHECK(dstr_eq(ea, L"Arguments", argline));
        VARIANT ty;
        HR(dcall(ea, L"Type", DISPATCH_PROPERTYGET, &ty, 0, NULL), S_OK); CHECK(ty.vt == VT_I4 && ty.lVal == TASK_ACTION_EXEC);
    }
    /* IComHandlerAction in the type library. Bug (review 180 F2): it was missing, every call on such an action failed. */
    a[0] = vi(TASK_ACTION_COM_HANDLER);
    IDispatch *ch = acts ? dget(acts, L"Create", 1, a) : NULL;
    CHECK(ch != NULL);
    if (ch) {
        VARIANT ty;
        HR(dcall(ch, L"Type", DISPATCH_PROPERTYGET, &ty, 0, NULL), S_OK); CHECK(ty.vt == VT_I4 && ty.lVal == TASK_ACTION_COM_HANDLER);
        HR(dput(ch, L"ClassId", vs(L"{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}")), S_OK);
        CHECK(dstr_eq(ch, L"ClassId", L"{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}"));
        HR(dput(ch, L"Data", vs(L"payload")), S_OK);
        CHECK(dstr_eq(ch, L"Data", L"payload"));
        IDispatch_Release(ch);
        a[0] = vi(2);
        HR(dcall(acts, L"Remove", DISPATCH_METHOD, NULL, 1, a), S_OK);
    }
    /* RegisterTaskDefinition("...", def, 6, , , 3): user and password skipped (VT_ERROR DISP_E_PARAMNOTFOUND), sddl
     * left out. Bug: the skipped arguments were refused with E_INVALIDARG (only VT_EMPTY/VT_NULL counted as none). */
    if (def) {
        a[0] = vs(L"Titania\\Disp"); a[1] = vd(def); a[2] = vi(TASK_CREATE_OR_UPDATE); a[3] = vmiss(); a[4] = vmiss();
        a[5] = vi(TASK_LOGON_INTERACTIVE_TOKEN);
        task = dget(folder, L"RegisterTaskDefinition", 6, a);
    }
    if (task) {
        CHECK(dstr_eq(task, L"Name", L"Disp"));
        VariantInit(&r);   /* the value of a registered task is its Path */
        HR(IDispatch_Invoke(task, DISPID_VALUE, &null_iid, 0, DISPATCH_PROPERTYGET, &none, &r, NULL, NULL), S_OK);
        CHECK(r.vt == VT_BSTR && !wcscmp(r.bstrVal, L"\\Titania\\Disp")); VariantClear(&r);
        IDispatch *d2 = dget(task, L"Definition", 0, NULL), *ri2 = d2 ? dget(d2, L"RegistrationInfo", 0, NULL) : NULL;
        if (ri2) { CHECK(dstr_eq(ri2, L"Description", L"by name")); IDispatch_Release(ri2); }
        if (d2) IDispatch_Release(d2);
        VARIANT e; VariantInit(&e);
        a[0] = e;
        IDispatch *rt = dget(task, L"Run", 1, a);
        if (rt) IDispatch_Release(rt);
        CHECK(wait_file(m, 10000, got, sizeof got) && strstr(got, "bydisp"));
        /* collections: Count, Item (DISPID_VALUE), For Each (_NewEnum) */
        a[0] = vi(0);
        IDispatch *coll = dget(folder, L"GetTasks", 1, a);
        if (coll) {
            HR(dcall(coll, L"Count", DISPATCH_PROPERTYGET, &r, 0, NULL), S_OK);
            CHECK(r.vt == VT_I4 && r.lVal >= 0);
            /* (the root folder may hold no task: Titania's live in \Titania) */
            IDispatch_Release(coll);
        }
        a[0] = vs(L"Titania");
        IDispatch *tf = dget(folder, L"GetFolder", 1, a), *tc = NULL;
        a[0] = vi(0);
        if (tf) tc = dget(tf, L"GetTasks", 1, a);
        if (tc) {
            LONG n = 0;
            HR(dcall(tc, L"Count", DISPATCH_PROPERTYGET, &r, 0, NULL), S_OK);
            CHECK(r.vt == VT_I4 && r.lVal >= 1); n = r.lVal;
            VARIANT idx; idx.vt = VT_I4; idx.lVal = 1;
            DISPPARAMS dp = { &idx, NULL, 1, 0 };
            HR(IDispatch_Invoke(tc, DISPID_VALUE, &null_iid, 0, DISPATCH_PROPERTYGET | DISPATCH_METHOD, &dp, &r, NULL, NULL), S_OK);
            CHECK(r.vt == VT_DISPATCH && r.pdispVal); VariantClear(&r);
            HR(IDispatch_Invoke(tc, DISPID_NEWENUM, &null_iid, 0, DISPATCH_PROPERTYGET | DISPATCH_METHOD, &none, &r, NULL, NULL), S_OK);
            CHECK(r.vt == VT_UNKNOWN || r.vt == VT_DISPATCH);
            IEnumVARIANT *ev = NULL;
            if ((r.vt == VT_UNKNOWN || r.vt == VT_DISPATCH) && r.punkVal) IUnknown_QueryInterface(r.punkVal, &IID_IEnumVARIANT, (void **)&ev);
            VariantClear(&r);
            CHECK(ev != NULL);
            LONG seen = 0, disp = 0;
            VARIANT it; ULONG got1;
            while (ev && IEnumVARIANT_Next(ev, 1, &it, &got1) == S_OK && got1 == 1) {
                if (it.vt == VT_DISPATCH && dstr_eq(it.pdispVal, L"Path", L"\\Titania\\Disp")) disp++;
                seen++; VariantClear(&it);
            }
            CHECK(seen == n && disp == 1);
            if (ev) IEnumVARIANT_Release(ev);
            IDispatch_Release(tc);
        }
        if (tf) IDispatch_Release(tf);
        CHECK(wait_result_disp(task));
        a[0] = vs(L"Titania\\Disp"); a[1] = vi(0);
        HR(dcall(folder, L"DeleteTask", DISPATCH_METHOD, NULL, 2, a), S_OK);
        IDispatch_Release(task);
    }
    if (ea) IDispatch_Release(ea);
    if (acts) IDispatch_Release(acts);
    if (ri) IDispatch_Release(ri);
    if (def) IDispatch_Release(def);
    IDispatch_Release(folder);
    IDispatch_Release(svc);
}

/* an ITaskService of an STA, used from this (MTA) thread through the type library marshaler. Bug (review 180 F3): no
 * Interface\\{iid} keys, so marshaling failed ("no marshaller"), as for a .NET wrapper used from the thread pool. */
static IStream *sta_stream;
static HANDLE sta_ready, sta_quit;
static DWORD WINAPI sta_thread(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    ITaskService *s = NULL;
    HR(CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&s), S_OK);
    if (s) { HR(CoMarshalInterThreadInterfaceInStream(&IID_ITaskService, (IUnknown *)s, &sta_stream), S_OK); }
    SetEvent(sta_ready);
    while (MsgWaitForMultipleObjects(1, &sta_quit, FALSE, 30000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    }
    if (s) ITaskService_Release(s);
    CoUninitialize();
    return 0;
}
static void test_marshal(void)
{
    sta_ready = CreateEventW(NULL, TRUE, FALSE, NULL); sta_quit = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, sta_thread, NULL, 0, NULL);
    WaitForSingleObject(sta_ready, 20000);
    ITaskService *p = NULL;
    CHECK(sta_stream != NULL);
    if (sta_stream) HR(CoGetInterfaceAndReleaseStream(sta_stream, &IID_ITaskService, (void **)&p), S_OK);
    if (p) {
        VARIANT_BOOL on = 7;
        HR(ITaskService_Connect(p, vnull, vnull, vnull, vnull), S_OK);
        HR(ITaskService_get_Connected(p, &on), S_OK); CHECK(on == VARIANT_TRUE);
        ITaskFolder *f = NULL; BSTR b = B(L"\\Titania"), path = NULL;
        HR(ITaskService_GetFolder(p, b, &f), S_OK);   /* an interface out: marshaled through the type library too */
        SysFreeString(b);
        if (f) {
            HR(ITaskFolder_get_Path(f, &path), S_OK); CHECK(bstr_eq(path, L"\\Titania"));
            ITaskFolder_Release(f);
        }
        IDispatch *d = NULL;   /* IDispatch of the proxy: names reach the object */
        HR(ITaskService_QueryInterface(p, &IID_IDispatch, (void **)&d), S_OK);
        if (d) {
            VARIANT r;
            HR(dcall(d, L"Connected", DISPATCH_PROPERTYGET, &r, 0, NULL), S_OK); CHECK(r.vt == VT_BOOL && r.boolVal == VARIANT_TRUE);
            IDispatch_Release(d);
        }
        ITaskService_Release(p);
    }
    SetEvent(sta_quit);
    WaitForSingleObject(th, 20000);
    CloseHandle(th); CloseHandle(sta_ready); CloseHandle(sta_quit);
}

static void test_run(void)
{
    WCHAR m[MAX_PATH]; char got[512];
    marker(L"run.txt", m);
    DeleteFileW(m);
    IRegisteredTask *t = reg(L"\\Titania\\Run", task_xml(L"", L"", m, 42, L"$(Arg0)"), TASK_CREATE, S_OK);
    if (!t) return;
    IRunningTask *rt = NULL;
    VARIANT arg; arg.vt = VT_BSTR; arg.bstrVal = B(L"hello");
    HR(IRegisteredTask_Run(t, arg, &rt), S_OK);
    SysFreeString(arg.bstrVal);
    CHECK(rt != NULL);
    CHECK(wait_file(m, 10000, got, sizeof got));
    CHECK(strstr(got, "hello") != NULL);
    LONG r = wait_result(t, SCHED_S_TASK_RUNNING, 10000);
    CHECK(r == 42);
    DATE date = 0;
    HR(IRegisteredTask_get_LastRunTime(t, &date), S_OK);
    SYSTEMTIME now; double dnow; GetLocalTime(&now); SystemTimeToVariantTime(&now, &dnow);
    CHECK(date > 0 && dnow - date < 60.0 / 86400 && dnow - date > -2.0 / 86400);
    if (rt) {
        TASK_STATE st;
        HR(IRunningTask_get_State(rt, &st), S_OK); CHECK(st == TASK_STATE_READY);   /* it is over */
        HR(IRunningTask_Stop(rt), SCHED_E_TASK_NOT_RUNNING);
        IRunningTask_Release(rt);
    }
    IRegisteredTask_Release(t);

    /* environment variables in Arguments are expanded at run time, as in Command and WorkingDirectory; an unknown one
     * stays. Bug (review 155): Arguments went to the program unexpanded. */
    marker(L"expand.txt", m);
    DeleteFileW(m);
    t = reg(L"\\Titania\\Expand", task_xml(L"", L"", m, 0, L"%SystemRoot% %TT_NO_SUCH_VAR_180%"), TASK_CREATE, S_OK);
    if (t) {
        char want[MAX_PATH];
        ExpandEnvironmentStringsA("%SystemRoot% %TT_NO_SUCH_VAR_180%", want, sizeof want);
        CHECK(strchr(want, ':') != NULL);
        HR(IRegisteredTask_Run(t, vnull, NULL), S_OK);
        CHECK(wait_file(m, 10000, got, sizeof got));
        CHECK(strstr(got, want) != NULL);
        CHECK(wait_result(t, SCHED_S_TASK_RUNNING, 10000) == 0);
        IRegisteredTask_Release(t);
    }

    /* a long run: GetInstances, IgnoreNew, the time limit ends it */
    marker(L"long.txt", m);
    DeleteFileW(m);
    t = reg(L"\\Titania\\Long", task_xml(L"", L"", m, 7, L"sleep"), TASK_CREATE, S_OK);
    if (!t) return;
    HR(IRegisteredTask_Run(t, vnull, &rt), S_OK);
    CHECK(wait_file(m, 10000, got, sizeof got));
    IRunningTaskCollection *rc;
    LONG n = 0;
    HR(IRegisteredTask_GetInstances(t, 0, &rc), S_OK);
    HR(IRunningTaskCollection_get_Count(rc, &n), S_OK); CHECK(n == 1);
    IRunningTaskCollection_Release(rc);
    TASK_STATE st;
    HR(IRegisteredTask_get_State(t, &st), S_OK); CHECK(st == TASK_STATE_RUNNING);
    HR(IRegisteredTask_Run(t, vnull, NULL), SCHED_E_ALREADY_RUNNING_);   /* MultipleInstancesPolicy IgnoreNew */
    if (rt) {
        DWORD pid = 0;
        HR(IRunningTask_get_EnginePID(rt, &pid), S_OK); CHECK(pid != 0 && pid != GetCurrentProcessId());
        HR(IRunningTask_Stop(rt), S_OK);
        IRunningTask_Release(rt);
    }
    r = wait_result(t, SCHED_S_TASK_RUNNING, 10000);
    CHECK(r == SCHED_S_TASK_TERMINATED);
    IRegisteredTask_Release(t);

    marker(L"limit.txt", m);
    DeleteFileW(m);
    WCHAR *x = task_xml(L"", L"", m, 7, L"sleep");
    WCHAR *lim = wcsstr(x, L"PT1H");
    if (lim) memcpy(lim, L"PT2S", 4 * sizeof(WCHAR));
    t = reg(L"\\Titania\\Limit", x, TASK_CREATE, S_OK);
    if (!t) return;
    HR(IRegisteredTask_Run(t, vnull, NULL), S_OK);
    r = wait_result(t, SCHED_S_TASK_RUNNING, 15000);
    CHECK(r == SCHED_S_TASK_TERMINATED);
    IRegisteredTask_Release(t);

    /* AllowStartOnDemand false; a command that does not exist records its error */
    t = reg(L"\\Titania\\NoDemand", task_xml(L"", L"<AllowStartOnDemand>false</AllowStartOnDemand>", m, 0, L""), TASK_CREATE, S_OK);
    if (t) { HR(IRegisteredTask_Run(t, vnull, NULL), SCHED_E_START_ON_DEMAND_); IRegisteredTask_Release(t); }
    WCHAR bad[8192]; wcscpy(bad, task_xml(L"", L"", m, 0, L""));
    WCHAR *cmd = wcsstr(bad, L"<Command>");
    if (cmd) { WCHAR *e = wcsstr(cmd, L"</Command>"); WCHAR rest[8192]; wcscpy(rest, e); wcscpy(cmd + 9, L"C:\\no\\such.exe"); wcscat(bad, rest); }
    t = reg(L"\\Titania\\Missing", bad, TASK_CREATE, S_OK);
    if (t) {
        HR(IRegisteredTask_Run(t, vnull, NULL), S_OK);
        r = wait_result(t, SCHED_S_TASK_RUNNING, 10000);
        CHECK(r == (LONG)W32(ERROR_FILE_NOT_FOUND) || r == (LONG)W32(ERROR_PATH_NOT_FOUND));
        IRegisteredTask_Release(t);
    }
}

static void test_triggers(void)
{
    WCHAR m[MAX_PATH], trig[512]; char got[512];
    /* a time trigger a few seconds from now (local time, as StartBoundary without a zone is) */
    SYSTEMTIME at; FILETIME ft; ULARGE_INTEGER u;
    GetLocalTime(&at); SystemTimeToFileTime(&at, &ft);
    u.LowPart = ft.dwLowDateTime; u.HighPart = ft.dwHighDateTime; u.QuadPart += 3 * 10000000ull;
    ft.dwLowDateTime = u.LowPart; ft.dwHighDateTime = u.HighPart; FileTimeToSystemTime(&ft, &at);
    swprintf(trig, 512, L"<TimeTrigger><StartBoundary>%04d-%02d-%02dT%02d:%02d:%02d</StartBoundary><Enabled>true</Enabled></TimeTrigger>",
             at.wYear, at.wMonth, at.wDay, at.wHour, at.wMinute, at.wSecond);
    marker(L"time.txt", m);
    DeleteFileW(m);
    IRegisteredTask *t = reg(L"\\Titania\\Time", task_xml(trig, L"", m, 3, L"fromtime"), TASK_CREATE, S_OK);
    if (t) {
        DATE next = 0;
        HR(IRegisteredTask_get_NextRunTime(t, &next), S_OK); CHECK(next > 0);
        DWORD t0 = GetTickCount();
        CHECK(wait_file(m, 15000, got, sizeof got));
        CHECK(GetTickCount() - t0 >= 1000);   /* not at registration */
        CHECK(strstr(got, "fromtime") != NULL);
        CHECK(wait_result(t, SCHED_S_TASK_RUNNING, 10000) == 3);
        HR(IRegisteredTask_get_NextRunTime(t, &next), SCHED_S_TASK_NO_MORE_RUNS);
        IRegisteredTask_Release(t);
    }
    /* a disabled trigger starts nothing, although GetRunTimes and NextRunTime count it (sweep169): not one at the second of an
     * enabled one (its RandomDelay would start the task a second time), not one alone, not a registration trigger */
    WCHAR off[MAX_PATH];
    GetLocalTime(&at); SystemTimeToFileTime(&at, &ft);
    u.LowPart = ft.dwLowDateTime; u.HighPart = ft.dwHighDateTime; u.QuadPart += 4 * 10000000ull;
    ft.dwLowDateTime = u.LowPart; ft.dwHighDateTime = u.HighPart; FileTimeToSystemTime(&ft, &at);
    marker(L"offalone.txt", off);
    DeleteFileW(off);
    swprintf(trig, 512, L"<TimeTrigger><StartBoundary>%04d-%02d-%02dT%02d:%02d:%02d</StartBoundary><Enabled>false</Enabled></TimeTrigger>"
             L"<RegistrationTrigger><Enabled>false</Enabled></RegistrationTrigger>", at.wYear, at.wMonth, at.wDay, at.wHour, at.wMinute, at.wSecond);
    IRegisteredTask *alone = reg(L"\\Titania\\OffAlone", task_xml(trig, L"", off, 0, L"off"), TASK_CREATE, S_OK);
    marker(L"offboth.txt", m);
    DeleteFileW(m);
    swprintf(trig, 512, L"<TimeTrigger><StartBoundary>%04d-%02d-%02dT%02d:%02d:%02d</StartBoundary><Enabled>true</Enabled></TimeTrigger>"
             L"<TimeTrigger><StartBoundary>%04d-%02d-%02dT%02d:%02d:%02d</StartBoundary><Enabled>false</Enabled><RandomDelay>PT2S</RandomDelay></TimeTrigger>",
             at.wYear, at.wMonth, at.wDay, at.wHour, at.wMinute, at.wSecond, at.wYear, at.wMonth, at.wDay, at.wHour, at.wMinute, at.wSecond);
    t = reg(L"\\Titania\\OffBoth", task_xml(trig, L"", m, 7, L"both"), TASK_CREATE, S_OK);
    if (t) {
        CHECK(wait_file(m, 15000, got, sizeof got));
        CHECK(wait_result(t, SCHED_S_TASK_RUNNING, 10000) == 7);
        DeleteFileW(m);
        CHECK(!wait_file(m, 3500, got, sizeof got));
        IRegisteredTask_Release(t);
    }
    if (alone) {
        LONG res = 0;
        CHECK(GetFileAttributesW(off) == INVALID_FILE_ATTRIBUTES);
        HR(IRegisteredTask_get_LastTaskResult(alone, &res), S_OK); CHECK(res == SCHED_S_TASK_HAS_NOT_RUN);
        IRegisteredTask_Release(alone);
    }
    del(L"\\Titania\\OffBoth");
    del(L"\\Titania\\OffAlone");
    /* RandomDelay: each firing starts up to that much later; the test hooks (TITANIA_TEST_HOOKS=1, set by the runner)
     * pick the whole delay. Bug (review 155): RandomDelay was ignored, every hourly updater fired in the same second. */
    GetLocalTime(&at); SystemTimeToFileTime(&at, &ft);
    u.LowPart = ft.dwLowDateTime; u.HighPart = ft.dwHighDateTime; u.QuadPart += 2 * 10000000ull;
    ft.dwLowDateTime = u.LowPart; ft.dwHighDateTime = u.HighPart; FileTimeToSystemTime(&ft, &at);
    swprintf(trig, 512, L"<TimeTrigger><StartBoundary>%04d-%02d-%02dT%02d:%02d:%02d</StartBoundary><RandomDelay>PT4S</RandomDelay></TimeTrigger>",
             at.wYear, at.wMonth, at.wDay, at.wHour, at.wMinute, at.wSecond);
    marker(L"random.txt", m);
    DeleteFileW(m);
    DWORD t0 = GetTickCount();
    t = reg(L"\\Titania\\Random", task_xml(trig, L"", m, 4, L"random"), TASK_CREATE, S_OK);
    if (t) {
        CHECK(wait_file(m, 20000, got, sizeof got));
        DWORD took = GetTickCount() - t0;
        CHECK(took >= 4500);   /* the boundary (~2 s) plus the delay (4 s), less the boundary's sub-second rounding */
        CHECK(took < 12000);
        CHECK(strstr(got, "random") != NULL);
        CHECK(wait_result(t, SCHED_S_TASK_RUNNING, 10000) == 4);
        IRegisteredTask_Release(t);
    }
    /* a delayed firing of a task re-registered with another schedule within the delay does not run. Bug (review 180
     * L2): it survived the reload and ran once. */
    GetLocalTime(&at); SystemTimeToFileTime(&at, &ft);
    u.LowPart = ft.dwLowDateTime; u.HighPart = ft.dwHighDateTime; u.QuadPart += 1 * 10000000ull;
    ft.dwLowDateTime = u.LowPart; ft.dwHighDateTime = u.HighPart; FileTimeToSystemTime(&ft, &at);
    swprintf(trig, 512, L"<TimeTrigger><StartBoundary>%04d-%02d-%02dT%02d:%02d:%02d</StartBoundary><RandomDelay>PT5S</RandomDelay></TimeTrigger>",
             at.wYear, at.wMonth, at.wDay, at.wHour, at.wMinute, at.wSecond);
    marker(L"redelay.txt", m);
    DeleteFileW(m);
    t = reg(L"\\Titania\\Redelay", task_xml(trig, L"", m, 6, L"redelay"), TASK_CREATE, S_OK);
    if (t) IRegisteredTask_Release(t);
    Sleep(3000);   /* the boundary has passed: the firing waits for its delay */
    t = reg(L"\\Titania\\Redelay", task_xml(L"<TimeTrigger><StartBoundary>2099-01-01T00:00:00</StartBoundary></TimeTrigger>", L"", m, 6,
                                         L"redelay"), TASK_CREATE_OR_UPDATE, S_OK);
    if (t) IRegisteredTask_Release(t);
    CHECK(!wait_file(m, 6000, got, sizeof got));
    del(L"\\Titania\\Redelay");
    /* a registration trigger fires when the task is registered; TASK_IGNORE_REGISTRATION_TRIGGERS keeps it from firing */
    marker(L"regt.txt", m);
    DeleteFileW(m);
    t = reg(L"\\Titania\\Quiet", task_xml(L"<RegistrationTrigger/>", L"", m, 0, L"quiet"), TASK_CREATE | TASK_IGNORE_REGISTRATION_TRIGGERS, S_OK);
    if (t) IRegisteredTask_Release(t);
    t = reg(L"\\Titania\\Registration", task_xml(L"<RegistrationTrigger><Delay>PT1S</Delay></RegistrationTrigger>", L"", m, 5, L"registered"), TASK_CREATE, S_OK);
    if (t) {
        CHECK(wait_file(m, 15000, got, sizeof got));
        CHECK(strstr(got, "registered") != NULL);
        CHECK(wait_result(t, SCHED_S_TASK_HAS_NOT_RUN, 10000) != SCHED_S_TASK_HAS_NOT_RUN);
        IRegisteredTask_Release(t);
    }
}

static DWORD run_wait(const WCHAR *cmdline)
{
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    WCHAR cl[1024]; wcscpy(cl, cmdline);
    if (!CreateProcessW(NULL, cl, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0xFFFF;
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD code = 0xFFFE; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}

static void test_schtasks(void)
{
    WCHAR cl[1024], m[MAX_PATH]; char got[512];
    marker(L"sch.txt", m);
    DeleteFileW(m);
    swprintf(cl, 1024, L"schtasks.exe /Create /TN Titania\\Sch /TR \"\\\"%ls\\\" child \\\"%ls\\\" 9 viaschtasks\" /SC ONCE /ST 23:59 /RL HIGHEST /F", self, m);
    CHECK(run_wait(cl) == 0);
    CHECK(run_wait(L"schtasks /Query /TN \\Titania\\Sch") == 0);
    CHECK(run_wait(L"schtasks /Query /TN \\Titania\\Nope") == 1);
    CHECK(run_wait(L"schtasks /Create /TN Titania\\Sch2 /TR x.exe /SC SOMETIMES") == 1);
    CHECK(run_wait(L"schtasks /Run /TN Titania\\Sch") == 0);
    CHECK(wait_file(m, 10000, got, sizeof got) && strstr(got, "viaschtasks"));
    CHECK(run_wait(L"schtasks /Change /TN Titania\\Sch /DISABLE") == 0);
    CHECK(run_wait(L"schtasks /Run /TN Titania\\Sch") == 1);
    /* /Create /XML: an exported task comes back */
    WCHAR xf[MAX_PATH]; marker(L"task.xml", xf);
    HANDLE h = CreateFileW(xf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    const WCHAR *x = task_xml(L"", L"", m, 0, L"");
    DWORD n; WORD bom = 0xFEFF;
    WriteFile(h, &bom, 2, &n, NULL); WriteFile(h, x, (DWORD)(wcslen(x) * 2), &n, NULL); CloseHandle(h);
    swprintf(cl, 1024, L"schtasks /Create /TN \\Titania\\FromXml /XML \"%ls\"", xf);
    CHECK(run_wait(cl) == 0);
    { char o[512]; CHECK(run_io(cl, NULL, o, sizeof o) == 1); }   /* exists, no /F, no answer to the question */
    IRegisteredTask *t;
    BSTR p = B(L"\\Titania\\FromXml");
    HR(ITaskFolder_GetTask(root, p, &t), S_OK);
    if (t == NULL) t = NULL; else IRegisteredTask_Release(t);
    SysFreeString(p);
    CHECK(run_wait(L"schtasks /Delete /TN \\Titania\\FromXml /F") == 0);
    CHECK(run_wait(L"schtasks /Delete /TN Titania\\Sch /F") == 0);
    CHECK(run_wait(L"schtasks /Delete /TN Titania\\Sch /F") == 1);
}

static void test_delete(void)
{
    static const WCHAR *const names[] = { L"Xml", L"Copy", L"Def", L"Run", L"Long", L"Limit", L"NoDemand", L"Missing", L"Expand", L"Time", L"Random", L"Quiet", L"Registration" };
    ITaskFolder *f;
    BSTR str;
    HR(ITaskFolder_GetFolder(root, (str = B(L"\\Titania")), &f), S_OK); SysFreeString(str);
    HR(ITaskFolder_DeleteTask(f, NULL, 0), W32(ERROR_DIR_NOT_EMPTY));
    HR(ITaskFolder_DeleteTask(f, (str = B(L"NoSuchTask")), 0), W32(ERROR_FILE_NOT_FOUND)); SysFreeString(str);
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        BSTR n = B(names[i]);
        HRESULT hr = ITaskFolder_DeleteTask(f, n, 0);
        if (hr) { printf("FAIL DeleteTask %ls: %#lx\n", names[i], (unsigned long)hr); fails++; }
        IRegisteredTask *t = (IRegisteredTask *)0xdead;
        HR(ITaskFolder_GetTask(f, n, &t), W32(ERROR_FILE_NOT_FOUND));
        CHECK(t == NULL);
        SysFreeString(n);
    }
    IRegisteredTaskCollection *rc; LONG c = -1;
    HR(ITaskFolder_GetTasks(f, TASK_ENUM_HIDDEN, &rc), S_OK);
    HR(IRegisteredTaskCollection_get_Count(rc, &c), S_OK); CHECK(c == 0);
    IRegisteredTaskCollection_Release(rc);
    ITaskFolder_Release(f);
    HR(ITaskFolder_DeleteFolder(root, (str = B(L"Titania\\A")), 0), S_OK); SysFreeString(str);
    HR(ITaskFolder_DeleteFolder(root, (str = B(L"Titania")), 0), S_OK); SysFreeString(str);
}

/* ---- review 155 fixes ---- */

/* a task running "self <args>" with the principal given (XML inside <Principals>) and the triggers */
static WCHAR *ptask(const WCHAR *principal, const WCHAR *triggers, const WCHAR *args)
{
    static WCHAR x[8192];
    swprintf(x, 8192,
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
        L"<Triggers>%ls</Triggers><Principals>%ls</Principals><Settings><ExecutionTimeLimit>PT1H</ExecutionTimeLimit></Settings>"
        L"<Actions><Exec><Command>%ls</Command><Arguments>%ls</Arguments></Exec></Actions></Task>", triggers, principal, self, args);
    return x;
}
/* a command line with stdin `input` (NULL: at its end at once); its exit code, stdout+stderr in out */
static DWORD run_io(const WCHAR *cmdline, const char *input, char *out, int size)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE ir, iw, orr, ow;
    CreatePipe(&ir, &iw, &sa, 0); CreatePipe(&orr, &ow, &sa, 0);
    SetHandleInformation(iw, HANDLE_FLAG_INHERIT, 0); SetHandleInformation(orr, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = ir; si.hStdOutput = ow; si.hStdError = ow;
    WCHAR cl[1024]; wcscpy(cl, cmdline);
    DWORD code = 0xFFFF, n;
    if (CreateProcessW(NULL, cl, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        CloseHandle(ir); CloseHandle(ow);
        if (input) WriteFile(iw, input, (DWORD)strlen(input), &n, NULL);
        CloseHandle(iw);
        int got = 0;
        while (got < size - 1 && ReadFile(orr, out + got, (DWORD)(size - 1 - got), &n, NULL) && n) got += (int)n;
        out[got] = 0;
        WaitForSingleObject(pi.hProcess, 30000);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    } else { CloseHandle(ir); CloseHandle(iw); CloseHandle(ow); out[0] = 0; }
    CloseHandle(orr);
    return code;
}
static int task_exists(const WCHAR *path)
{
    IRegisteredTask *t = NULL; BSTR p = B(path);
    HRESULT hr = ITaskFolder_GetTask(root, p, &t);
    SysFreeString(p);
    if (t) IRegisteredTask_Release(t);
    return hr == S_OK;
}
static void del(const WCHAR *path) { BSTR p = B(path); ITaskFolder_DeleteTask(root, p, 0); SysFreeString(p); }

/* Low: StartService("Schedule") starts the scheduler (it only marked it as started); M2: the scheduler does not take
 * the environment of the process that started it (a task's program saw the variables of whatever game started it) */
static void test_start_service(void)
{
    SetEnvironmentVariableW(L"TT_SCHED_LEAK", L"leaked");
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE h = m ? OpenServiceW(m, L"Schedule", SERVICE_START | SERVICE_QUERY_STATUS) : NULL;
    CHECK(h != NULL);
    if (!h) return;
    /* started from a directory of ours: the service runs in system32 and does not keep it */
    WCHAR cur[MAX_PATH], from[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, cur);
    marker(L"tt_sched_from", from); CreateDirectoryW(from, NULL);
    CHECK(SetCurrentDirectoryW(from));
    SetLastError(0xdeadbeef);
    BOOL ok = StartServiceW(h, 0, NULL);
    CHECK(SetCurrentDirectoryW(cur));
    if (!ok) printf("FAIL StartService(Schedule): %lu\n", GetLastError()), fails++;
    SERVICE_STATUS_PROCESS st = {}; DWORD n;
    CHECK(QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (BYTE *)&st, sizeof st, &n) && st.dwCurrentState == SERVICE_RUNNING);
    /* a process that runs the service, not the made-up PID of a standard service that is only marked as started (a PID
     * says nothing by its size: in a new PID namespace the real ones are small) */
    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, st.dwProcessId);
    WCHAR img[MAX_PATH] = L""; DWORD il = MAX_PATH;
    CHECK(p && WaitForSingleObject(p, 0) == WAIT_TIMEOUT && st.dwProcessId != GetCurrentProcessId());
    CHECK(p && QueryFullProcessImageNameW(p, 0, img, &il) && wcslen(img) > 12 && !_wcsicmp(img + wcslen(img) - 12, L"\\svchost.exe"));
    if (p) CloseHandle(p);
    CHECK(RemoveDirectoryW(from));
    SetLastError(0xdeadbeef);
    CHECK(!StartServiceW(h, 0, NULL) && GetLastError() == ERROR_SERVICE_ALREADY_RUNNING);
    CloseServiceHandle(h); CloseServiceHandle(m);
    WCHAR mk[MAX_PATH]; char got[512];
    marker(L"env.txt", mk); DeleteFileW(mk);
    IRegisteredTask *t = reg(L"\\Titania\\Env", task_xml(L"", L"", mk, 0, L"env"), TASK_CREATE, S_OK);
    IRunningTask *rt = NULL;
    if (t) { HR(IRegisteredTask_Run(t, vnull, &rt), S_OK); if (rt) IRunningTask_Release(rt); IRegisteredTask_Release(t); }
    CHECK(wait_file(mk, 10000, got, sizeof got) && strstr(got, "env TT_SCHED_LEAK=-"));
    if (!strstr(got, "TT_SCHED_LEAK=-")) printf("      env task wrote: %s", got);
    SetEnvironmentVariableW(L"TT_SCHED_LEAK", NULL);
    del(L"\\Titania\\Env");
    /* Schedule.Service: the ProgID of scripts and installers */
    CLSID c = {};
    HR(CLSIDFromProgID(L"Schedule.Service", &c), S_OK);
    CHECK(IsEqualCLSID(&c, &CLSID_TaskScheduler));
}

/* H4/M6: hostile and out-of-range XML is refused */
static void test_hostile_values(void)
{
    static WCHAR x[8192], deep[4096];
    const WCHAR *head = L"<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">";
    const WCHAR *act = L"<Actions><Exec><Command>a</Command></Exec></Actions></Task>";
    /* H4: nesting deeper than any task (it overflowed the parser's stack in a file of the store) */
    deep[0] = 0;
    for (int i = 0; i < 40; i++) wcscat(deep, L"<a>");
    for (int i = 0; i < 40; i++) wcscat(deep, L"</a>");
    swprintf(x, 8192, L"%ls<Data>%ls</Data>%ls", head, deep, act);
    reg(L"\\Titania\\Bad", x, TASK_CREATE, SCHED_E_MALFORMEDXML);
    /* H21-S4-31: >32 attributes are accepted (no artificial MAX_ATTRS cap); surrogate & DTD internal subset stay refused */
    wcscpy(x, head); wcscat(x, L"<Data><a");
    for (int i = 0; i < 40; i++) { WCHAR b[16]; swprintf(b, 16, L" a%d=\"1\"", i); wcscat(x, b); }
    wcscat(x, L"/></Data>"); wcscat(x, act);
    { IRegisteredTask *t = reg(L"\\Titania\\GoodAttrs", x, TASK_CREATE, S_OK); if (t) IRegisteredTask_Release(t); del(L"\\Titania\\GoodAttrs"); }
    swprintf(x, 8192, L"%ls<RegistrationInfo><Description>&#xD800;</Description></RegistrationInfo>%ls", head, act);
    reg(L"\\Titania\\Bad", x, TASK_CREATE, SCHED_E_MALFORMEDXML);
    swprintf(x, 8192, L"<!DOCTYPE Task [<!ENTITY e \"x\">]>%ls%ls", head, act);
    reg(L"\\Titania\\Bad", x, TASK_CREATE, SCHED_E_MALFORMEDXML);
    /* H21-S4-31: >1 MiB task XML is accepted (no artificial MAX_TASK_FILE cap) */
    size_t big = 1100000;
    WCHAR *h = (WCHAR *)malloc((big + 4096) * sizeof(WCHAR));
    swprintf(h, 4096, L"%ls<RegistrationInfo><Description>", head);
    size_t at = wcslen(h);
    for (size_t i = 0; i < big; i++) h[at + i] = L'x';
    h[at + big] = 0;
    wcscat(h, L"</Description></RegistrationInfo>"); wcscat(h, act);
    { IRegisteredTask *t = reg(L"\\Titania\\GoodBig", h, TASK_CREATE, S_OK); if (t) IRegisteredTask_Release(t); del(L"\\Titania\\GoodBig"); }
    free(h);
    /* M6: values */
    static const WCHAR *const bad[] = {
        L"<Settings><ExecutionTimeLimit>P999999999999Y</ExecutionTimeLimit></Settings>",            /* int64 overflow */
        L"<Settings><ExecutionTimeLimit>P1.2.3D</ExecutionTimeLimit></Settings>",                   /* was 1.2 days */
        L"<Settings><ExecutionTimeLimit>PT1.5M</ExecutionTimeLimit></Settings>",                    /* a fraction only in seconds */
        L"<Settings><ExecutionTimeLimit>PT</ExecutionTimeLimit></Settings>",
        L"<Triggers><TimeTrigger><StartBoundary>2026-02-31T00:00:00</StartBoundary></TimeTrigger></Triggers>",   /* was March 3 */
        L"<Triggers><TimeTrigger><StartBoundary>2027-02-29T00:00:00</StartBoundary></TimeTrigger></Triggers>",
        L"<Triggers><TimeTrigger><StartBoundary>+026-01-01T00:00:00</StartBoundary></TimeTrigger></Triggers>",   /* %4d took a sign */
        L"<Triggers><TimeTrigger><StartBoundary>2026-01-01T 1:00:00</StartBoundary></TimeTrigger></Triggers>",
        L"<Triggers><TimeTrigger><StartBoundary>2026-01-01T01:00:00+25:00</StartBoundary></TimeTrigger></Triggers>",
        L"<Triggers><TimeTrigger><StartBoundary>2026-01-01T01:00:00+01:75</StartBoundary></TimeTrigger></Triggers>",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        swprintf(x, 8192, L"%ls%ls%ls", head, bad[i], act);
        IRegisteredTask *t = reg(L"\\Titania\\Bad", x, TASK_CREATE, SCHED_E_INVALIDVALUE);
        if (t) { printf("      (value %u)\n", (unsigned)i); IRegisteredTask_Release(t); del(L"\\Titania\\Bad"); }
    }
    static const WCHAR *const good[] = {
        L"<Settings><ExecutionTimeLimit>PT1.5S</ExecutionTimeLimit></Settings>",
        L"<Triggers><TimeTrigger><StartBoundary>2028-02-29T00:00:00-14:00</StartBoundary></TimeTrigger></Triggers>",
    };
    for (size_t i = 0; i < sizeof good / sizeof good[0]; i++) {
        swprintf(x, 8192, L"%ls%ls%ls", head, good[i], act);
        IRegisteredTask *t = reg(L"\\Titania\\Good", x, TASK_CREATE, S_OK);
        if (t) IRegisteredTask_Release(t);
        del(L"\\Titania\\Good");
    }
}

/* M7: schtasks.exe as Windows: /TR split for /CHANGE, unknown options, /HRESULT, /ST and /SD values, /MO ranges,
 * MONTHLY (M5), the Y/N questions of /CREATE and /DELETE without /F */
static void test_schtasks2(void)
{
    WCHAR cl[1024], m[MAX_PATH]; char got[2048];
    marker(L"sch2.txt", m); DeleteFileW(m);
    swprintf(cl, 1024, L"schtasks /Create /TN Titania\\Sch2 /TR \"\\\"%ls\\\" child \\\"%ls\\\" 0 first\" /SC ONCE /ST 23:59 /F", self, m);
    CHECK(run_io(cl, NULL, got, sizeof got) == 0);
    swprintf(cl, 1024, L"schtasks /Change /TN Titania\\Sch2 /TR \"\\\"%ls\\\" child \\\"%ls\\\" 0 changed\"", self, m);
    CHECK(run_io(cl, NULL, got, sizeof got) == 0);
    CHECK(run_io(L"schtasks /Run /TN Titania\\Sch2", NULL, got, sizeof got) == 0);
    CHECK(wait_file(m, 10000, got, sizeof got) && strstr(got, "changed"));   /* (the whole /TR was the program) */
    CHECK(run_io(L"schtasks /Create /TN Titania\\Sch3 /TR x.exe /SC ONCE /ST 10:00 /BOGUS 1", NULL, got, sizeof got) == 1);
    CHECK(strstr(got, "Invalid argument/option - '/BOGUS'") != NULL);
    CHECK(run_io(L"schtasks /Query /TN \\Titania\\Nope /HRESULT", NULL, got, sizeof got) == 0x80070002);
    CHECK(run_io(L"schtasks /Create /TN Titania\\Sch3 /TR x.exe /SC ONCE /ST 25:99", NULL, got, sizeof got) == 1);
    CHECK(strstr(got, "Invalid starttime value.") != NULL);
    CHECK(run_io(L"schtasks /Create /TN Titania\\Sch3 /TR x.exe /SC ONCE /ST 10:00 /SD 02/31/2027", NULL, got, sizeof got) == 1);
    CHECK(strstr(got, "Invalid Start Date") != NULL);
    static const WCHAR *const badmo[] = { L"/SC MINUTE /MO 1440", L"/SC HOURLY /MO 24", L"/SC DAILY /MO 366", L"/SC WEEKLY /MO 53", L"/SC DAILY /MO 0",
                                          L"/SC MONTHLY /MO 13", L"/SC MONTHLY /D 32", L"/SC MONTHLY /MO FIRST", L"/SC MONTHLY /MO LAST /D XYZ",
                                          L"/SC MONTHLY /M JANUARY", L"/SC ONCE /MO 2" };
    for (size_t i = 0; i < sizeof badmo / sizeof badmo[0]; i++) {
        swprintf(cl, 1024, L"schtasks /Create /TN Titania\\Sch3 /TR x.exe %ls /ST 10:00 /F", badmo[i]);
        DWORD r = run_io(cl, NULL, got, sizeof got);
        if (r != 1) printf("FAIL schtasks %ls: %lu\n", badmo[i], r), fails++;
    }
    CHECK(run_io(L"schtasks /Create /TN Titania\\Sch3 /TR x.exe /SC MINUTE /MO 1439 /ST 10:00 /F", NULL, got, sizeof got) == 0);
    /* MONTHLY: /MO 2 /D 15 from January: 15 January, March, May */
    CHECK(run_io(L"schtasks /Create /TN Titania\\Mon /TR x.exe /SC MONTHLY /MO 2 /D 15 /ST 10:00 /SD 01/01/2027 /F", NULL, got, sizeof got) == 0);
    BSTR p = B(L"\\Titania\\Mon"); IRegisteredTask *t = NULL;
    HR(ITaskFolder_GetTask(root, p, &t), S_OK); SysFreeString(p);
    SYSTEMTIME from = { 2027, 1, 0, 1, 0, 0, 0, 0 }, to = { 2027, 6, 0, 30, 0, 0, 0, 0 }, *times = NULL;
    DWORD count = 0;
    if (t) {
        HR(IRegisteredTask_GetRunTimes(t, &from, &to, &count, &times), S_OK);
        CHECK(count == 3 && times[0].wMonth == 1 && times[1].wMonth == 3 && times[2].wMonth == 5 && times[2].wDay == 15 && times[2].wHour == 10);
        CoTaskMemFree(times); IRegisteredTask_Release(t);
    }
    CHECK(run_io(L"schtasks /Create /TN Titania\\Mon /TR x.exe /SC MONTHLY /MO LAST /D FRI /ST 10:00 /SD 01/01/2027 /F", NULL, got, sizeof got) == 0);
    p = B(L"\\Titania\\Mon"); t = NULL;
    HR(ITaskFolder_GetTask(root, p, &t), S_OK); SysFreeString(p);
    if (t) {
        count = 0;
        HR(IRegisteredTask_GetRunTimes(t, &from, &to, &count, &times), S_OK);   /* the last Fridays: 29 Jan, 26 Feb, ... */
        CHECK(count == 6 && times[0].wDay == 29 && times[1].wDay == 26 && times[0].wDayOfWeek == 5);
        CoTaskMemFree(times); IRegisteredTask_Release(t);
    }
    CHECK(run_io(L"schtasks /Create /TN Titania\\Mon /TR x.exe /SC MONTHLY /MO LASTDAY /M FEB,APR /ST 10:00 /SD 01/01/2027 /F", NULL, got, sizeof got) == 0);
    p = B(L"\\Titania\\Mon"); t = NULL;
    HR(ITaskFolder_GetTask(root, p, &t), S_OK); SysFreeString(p);
    if (t) {
        count = 0;
        HR(IRegisteredTask_GetRunTimes(t, &from, &to, &count, &times), S_OK);
        CHECK(count == 2 && times[0].wMonth == 2 && times[0].wDay == 28 && times[1].wMonth == 4 && times[1].wDay == 30);
        CoTaskMemFree(times); IRegisteredTask_Release(t);
    }
    /* the questions: /CREATE of an existing task and /DELETE without /F */
    CHECK(run_io(L"schtasks /Create /TN Titania\\Sch3 /TR y.exe /SC ONCE /ST 10:00", NULL, got, sizeof got) == 1);   /* no answer */
    CHECK(strstr(got, "already exists") != NULL);
    CHECK(run_io(L"schtasks /Create /TN Titania\\Sch3 /TR y.exe /SC ONCE /ST 10:00", "y\r\n", got, sizeof got) == 0);
    CHECK(strstr(got, "(Y/N)") != NULL && strstr(got, "SUCCESS") != NULL);
    CHECK(run_io(L"schtasks /Delete /TN Titania\\Sch3", "n\r\n", got, sizeof got) == 1);
    CHECK(task_exists(L"\\Titania\\Sch3"));   /* (it was deleted without asking) */
    CHECK(run_io(L"schtasks /Delete /TN Titania\\Sch3", NULL, got, sizeof got) == 1);
    CHECK(task_exists(L"\\Titania\\Sch3"));
    CHECK(run_io(L"schtasks /Delete /TN Titania\\Sch3", "y\r\n", got, sizeof got) == 0);
    CHECK(!task_exists(L"\\Titania\\Sch3"));
    del(L"\\Titania\\Sch2"); del(L"\\Titania\\Mon");
}

/* deterministic trigger math through GetRunTimes (run with TZ=Europe/Berlin): DST, weekly masks and intervals, month
 * ends, monthly (M5), a repetition across midnight, EndBoundary */
static int runtimes(const WCHAR *name, const WCHAR *trigger, SYSTEMTIME from, SYSTEMTIME to, SYSTEMTIME *out, int max)
{
    WCHAR path[64]; swprintf(path, 64, L"\\Titania\\RT%ls", name);
    IRegisteredTask *t = reg(path, ptask(L"", trigger, L"x"), TASK_CREATE_OR_UPDATE, S_OK);
    if (!t) return -1;
    DWORD count = 0; SYSTEMTIME *times = NULL;
    HRESULT hr = IRegisteredTask_GetRunTimes(t, &from, &to, &count, &times);
    int n = hr == S_OK || hr == S_FALSE ? (int)count : -1;
    for (int i = 0; i < n && i < max; i++) out[i] = times[i];
    CoTaskMemFree(times);
    IRegisteredTask_Release(t);
    del(path);
    return n;
}
static void test_runtimes(void)
{
    SYSTEMTIME r[32];
    int n;
    /* daily 10:00 across the change to summer time (Berlin, 28 March 2027): 10:00 local every day, 23 hours apart once */
    n = runtimes(L"Dst", L"<CalendarTrigger><StartBoundary>2027-03-26T10:00:00</StartBoundary><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>",
                 (SYSTEMTIME){ 2027, 3, 0, 26, 0, 0, 0, 0 }, (SYSTEMTIME){ 2027, 3, 0, 30, 0, 0, 0, 0 }, r, 32);
    CHECK(n == 4);
    for (int i = 0; i < n && i < 4; i++) if (r[i].wHour != 10 || r[i].wDay != 26 + i) printf("FAIL dst run %d: %d %02d:%02d\n", i, r[i].wDay, r[i].wHour, r[i].wMinute), fails++;
    /* and back (31 October 2027) */
    n = runtimes(L"Dst2", L"<CalendarTrigger><StartBoundary>2027-10-30T02:30:00</StartBoundary><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>",
                 (SYSTEMTIME){ 2027, 10, 0, 30, 0, 0, 0, 0 }, (SYSTEMTIME){ 2027, 11, 0, 2, 0, 0, 0, 0 }, r, 32);
    CHECK(n == 3 && r[1].wDay == 31 && r[1].wHour == 2 && r[1].wMinute == 30);   /* once, not twice */
    /* weekly Monday + Friday every 2nd week from Monday 4 January 2027 */
    n = runtimes(L"Week", L"<CalendarTrigger><StartBoundary>2027-01-04T09:00:00</StartBoundary><ScheduleByWeek><DaysOfWeek><Monday/><Friday/></DaysOfWeek>"
                 L"<WeeksInterval>2</WeeksInterval></ScheduleByWeek></CalendarTrigger>",
                 (SYSTEMTIME){ 2027, 1, 0, 1, 0, 0, 0, 0 }, (SYSTEMTIME){ 2027, 1, 0, 31, 23, 0, 0, 0 }, r, 32);
    CHECK(n == 4 && r[0].wDay == 4 && r[1].wDay == 8 && r[2].wDay == 18 && r[3].wDay == 22);
    /* monthly: day 31 skips the shorter months; Last is every month's last day; 29 February comes in leap years only */
    n = runtimes(L"M31", L"<CalendarTrigger><StartBoundary>2027-01-01T08:00:00</StartBoundary><ScheduleByMonth><DaysOfMonth><Day>31</Day></DaysOfMonth></ScheduleByMonth></CalendarTrigger>",
                 (SYSTEMTIME){ 2027, 1, 0, 1, 0, 0, 0, 0 }, (SYSTEMTIME){ 2027, 6, 0, 30, 23, 0, 0, 0 }, r, 32);
    CHECK(n == 3 && r[0].wMonth == 1 && r[1].wMonth == 3 && r[2].wMonth == 5 && r[2].wHour == 8);
    n = runtimes(L"MLast", L"<CalendarTrigger><StartBoundary>2027-01-01T08:00:00</StartBoundary><ScheduleByMonth><DaysOfMonth><Day>Last</Day></DaysOfMonth></ScheduleByMonth></CalendarTrigger>",
                 (SYSTEMTIME){ 2027, 1, 0, 1, 0, 0, 0, 0 }, (SYSTEMTIME){ 2027, 6, 0, 30, 23, 0, 0, 0 }, r, 32);
    CHECK(n == 6 && r[1].wDay == 28 && r[3].wDay == 30 && r[5].wDay == 30);
    n = runtimes(L"M29", L"<CalendarTrigger><StartBoundary>2027-01-01T08:00:00</StartBoundary><ScheduleByMonth><DaysOfMonth><Day>29</Day></DaysOfMonth>"
                 L"<Months><February/></Months></ScheduleByMonth></CalendarTrigger>",
                 (SYSTEMTIME){ 2027, 1, 0, 1, 0, 0, 0, 0 }, (SYSTEMTIME){ 2033, 1, 0, 1, 0, 0, 0, 0 }, r, 32);
    CHECK(n == 2 && r[0].wYear == 2028 && r[1].wYear == 2032 && r[0].wDay == 29);
    /* monthly by weekday: the second Monday and the last Friday of January to March */
    n = runtimes(L"Dow", L"<CalendarTrigger><StartBoundary>2027-01-01T07:00:00</StartBoundary><ScheduleByMonthDayOfWeek><Weeks><Week>2</Week><Week>Last</Week></Weeks>"
                 L"<DaysOfWeek><Monday/><Friday/></DaysOfWeek><Months><January/><February/><March/></Months></ScheduleByMonthDayOfWeek></CalendarTrigger>",
                 (SYSTEMTIME){ 2027, 1, 0, 1, 0, 0, 0, 0 }, (SYSTEMTIME){ 2027, 12, 0, 31, 0, 0, 0, 0 }, r, 32);
    /* Jan: Fri 8, Mon 11, Mon 25, Fri 29; Feb: Mon 8, Fri 12, Fri 26, Mon 22; Mar: Mon 8, Fri 12, Fri 26, Mon 29 */
    CHECK(n == 12 && r[0].wDay == 8 && r[1].wDay == 11 && r[2].wDay == 25 && r[3].wDay == 29 && r[11].wMonth == 3 && r[11].wDay == 29);
    /* a repetition across midnight: 23:00 every 30 minutes for 2 hours */
    n = runtimes(L"Rep", L"<CalendarTrigger><Repetition><Interval>PT30M</Interval><Duration>PT2H</Duration></Repetition><StartBoundary>2027-01-01T23:00:00</StartBoundary>"
                 L"<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>",
                 (SYSTEMTIME){ 2027, 1, 0, 1, 0, 0, 0, 0 }, (SYSTEMTIME){ 2027, 1, 0, 2, 23, 0, 0, 0 }, r, 32);
    CHECK(n == 5 && r[2].wDay == 2 && r[2].wHour == 0 && r[2].wMinute == 0 && r[3].wMinute == 30 && r[4].wHour == 23);
    /* EndBoundary */
    n = runtimes(L"End", L"<CalendarTrigger><StartBoundary>2027-01-01T08:00:00</StartBoundary><EndBoundary>2027-01-03T12:00:00</EndBoundary>"
                 L"<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>",
                 (SYSTEMTIME){ 2027, 1, 0, 1, 0, 0, 0, 0 }, (SYSTEMTIME){ 2027, 2, 0, 1, 0, 0, 0, 0 }, r, 32);
    CHECK(n == 3);
}

/* H2/H3 under TITANIA_UAC=1 (this process has the filtered token): what an unelevated caller may not register, what
 * an administrator's tasks run with ("probe" writes its elevation) */
static void probe_check(const WCHAR *path, const WCHAR *mark, const char *want)
{
    char got[256];
    DeleteFileW(mark);
    BSTR p = B(path); IRegisteredTask *t = NULL; IRunningTask *rt = NULL;
    HR(ITaskFolder_GetTask(root, p, &t), S_OK); SysFreeString(p);
    if (!t) return;
    HR(IRegisteredTask_Run(t, vnull, &rt), S_OK);
    if (rt) IRunningTask_Release(rt);
    IRegisteredTask_Release(t);
    if (!wait_file(mark, 10000, got, sizeof got) || !strstr(got, want)) printf("FAIL %ls ran with %s (want %s)\n", path, got, want), fails++;
}
static int uac_admin(void)
{
    WCHAR a[512], m[MAX_PATH];
    marker(L"sys.txt", m); swprintf(a, 512, L"probe \"%ls\"", m);
    IRegisteredTask *t = reg(L"\\Titania\\Sys", ptask(L"<Principal id=\"Author\"><UserId>S-1-5-18</UserId><LogonType>ServiceAccount</LogonType></Principal>", L"", a),
                             TASK_CREATE_OR_UPDATE, S_OK);
    if (t) IRegisteredTask_Release(t);
    marker(L"high.txt", m); swprintf(a, 512, L"probe \"%ls\"", m);
    t = reg(L"\\Titania\\High", ptask(L"<Principal id=\"Author\"><RunLevel>HighestAvailable</RunLevel></Principal>", L"", a), TASK_CREATE_OR_UPDATE, S_OK);
    if (t) IRegisteredTask_Release(t);
    marker(L"low.txt", m); swprintf(a, 512, L"probe \"%ls\"", m);
    t = reg(L"\\Titania\\Low", ptask(L"<Principal id=\"Author\"><RunLevel>LeastPrivilege</RunLevel></Principal>", L"", a), TASK_CREATE_OR_UPDATE, S_OK);
    if (t) IRegisteredTask_Release(t);
    /* what they run with (only an administrator may run them: R1) */
    marker(L"sys.txt", m); probe_check(L"\\Titania\\Sys", m, "elevated=1");     /* H3: was the filtered token */
    marker(L"high.txt", m); probe_check(L"\\Titania\\High", m, "elevated=1");
    marker(L"low.txt", m); probe_check(L"\\Titania\\Low", m, "elevated=0");
    return fails;
}
static void test_uac(void)
{
    WCHAR m[MAX_PATH], a[512];
    marker(L"uac.txt", m); swprintf(a, 512, L"probe \"%ls\"", m);
    static const WCHAR *const refused[] = {
        L"<Principal id=\"Author\"><RunLevel>HighestAvailable</RunLevel></Principal>",
        L"<Principal id=\"Author\"><UserId>S-1-5-18</UserId></Principal>",
        L"<Principal id=\"Author\"><UserId>NT AUTHORITY\\LOCAL SERVICE</UserId></Principal>",
        L"<Principal id=\"Author\"><UserId>S-1-5-20</UserId></Principal>",
        L"<Principal id=\"Author\"><UserId>someoneelse</UserId></Principal>",
        L"<Principal id=\"Author\"><LogonType>ServiceAccount</LogonType></Principal>",
        L"<Principal id=\"Author\"><LogonType>Password</LogonType></Principal>",
    };
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        BSTR rp = B(L"\\Titania\\Refused"), rx = B(ptask(refused[i], L"", a));
        IRegisteredTask *t = NULL;
        HRESULT hr = ITaskFolder_RegisterTask(root, rp, rx, TASK_CREATE, vnull, vnull, TASK_LOGON_NONE, vnull, &t);
        if (hr != E_ACCESSDENIED) printf("FAIL principal %u: %#lx\n", (unsigned)i, (unsigned long)hr), fails++;
        if (t) IRegisteredTask_Release(t);
        SysFreeString(rp); SysFreeString(rx);
    }
    /* the user given to RegisterTask */
    BSTR p = B(L"\\Titania\\Refused"), x = B(ptask(L"", L"", a));
    VARIANT u; u.vt = VT_BSTR; u.bstrVal = B(L"SYSTEM");
    IRegisteredTask *t = NULL;
    HR(ITaskFolder_RegisterTask(root, p, x, TASK_CREATE, u, vnull, TASK_LOGON_SERVICE_ACCOUNT, vnull, &t), E_ACCESSDENIED);
    if (t) IRegisteredTask_Release(t);
    SysFreeString(u.bstrVal); SysFreeString(x); SysFreeString(p);
    WCHAR cl[1024]; char got[1024];
    swprintf(cl, 1024, L"schtasks /Create /TN Titania\\Refused /TR \"%ls\" /SC ONCE /ST 10:00 /RL HIGHEST /F", self);
    CHECK(run_io(cl, NULL, got, sizeof got) == 1 && strstr(got, "Access is denied."));
    swprintf(cl, 1024, L"schtasks /Create /TN Titania\\Refused /TR \"%ls\" /SC ONCE /ST 10:00 /RU SYSTEM /F", self);
    CHECK(run_io(cl, NULL, got, sizeof got) == 1 && strstr(got, "Access is denied."));
    CHECK(!task_exists(L"\\Titania\\Refused"));
    /* what a standard user may: its own task, least privilege (it runs with the filtered token) */
    t = reg(L"\\Titania\\Mine", ptask(L"<Principal id=\"Author\"><RunLevel>LeastPrivilege</RunLevel></Principal>", L"", a), TASK_CREATE, S_OK);
    if (t) IRegisteredTask_Release(t);
    probe_check(L"\\Titania\\Mine", m, "elevated=0");
    /* an administrator registers a SYSTEM, a HighestAvailable and a LeastPrivilege task */
    SHELLEXECUTEINFOW se = { sizeof se };
    se.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI; se.lpVerb = L"runas"; se.lpFile = self; se.lpParameters = L"uac-admin"; se.nShow = SW_HIDE;
    DWORD code = 0xFFFF;
    if (ShellExecuteExW(&se) && se.hProcess) { WaitForSingleObject(se.hProcess, 30000); GetExitCodeProcess(se.hProcess, &code); CloseHandle(se.hProcess); }
    CHECK(code == 0);
    WCHAR m2[MAX_PATH];
    /* R1: a standard user may not run or stop an administrator's tasks (with chosen $(ArgN): an elevated child) */
    static const WCHAR *const admin_only[] = { L"\\Titania\\Sys", L"\\Titania\\High", L"\\Titania\\Low" };
    for (size_t i = 0; i < 3; i++) {
        p = B(admin_only[i]); t = NULL;
        HR(ITaskFolder_GetTask(root, p, &t), S_OK);
        if (t) {
            IRunningTask *rt = NULL;
            VARIANT args; args.vt = VT_BSTR; args.bstrVal = B(L"x");
            HR(IRegisteredTask_Run(t, args, &rt), E_ACCESSDENIED);
            HR(IRegisteredTask_RunEx(t, vnull, 0, 0, NULL, &rt), E_ACCESSDENIED);
            CHECK(!rt);
            HR(IRegisteredTask_Stop(t, 0), E_ACCESSDENIED);
            SysFreeString(args.bstrVal); IRegisteredTask_Release(t);
        }
        SysFreeString(p);
    }
    CHECK(run_io(L"schtasks /Run /TN Titania\\High", NULL, got, sizeof got) == 1 && strstr(got, "Access is denied."));
    CHECK(run_io(L"schtasks /End /TN Titania\\Sys", NULL, got, sizeof got) == 1 && strstr(got, "Access is denied."));
    /* its own task: it still runs and stops */
    marker(L"uac.txt", m); probe_check(L"\\Titania\\Mine", m, "elevated=0");
    /* H1 regression: valid >8188-byte SDDL containing "elevated=1" must NOT split in load_state() and elevate the task */
    {
        WCHAR *long_sd = (WCHAR *)malloc(9000 * sizeof(WCHAR));
        CHECK(long_sd != NULL);
        if (long_sd) {
            wcscpy(long_sd, L"D:");
            for (int i = 0; i < 8162; i++) long_sd[2 + i] = L' ';
            wcscpy(long_sd + 2 + 8162, L"(XA;;FA;;;WD;(@User.a==\"elevated=1\"))");
            BSTR np = B(L"\\Titania\\LongSdUac"), nx = B(ptask(L"<Principal id=\"Author\"><RunLevel>LeastPrivilege</RunLevel></Principal>", L"", a));
            VARIANT vsd; vsd.vt = VT_BSTR; vsd.bstrVal = B(long_sd);
            IRegisteredTask *lt = NULL;
            HR(ITaskFolder_RegisterTask(root, np, nx, TASK_CREATE, vnull, vnull, TASK_LOGON_INTERACTIVE_TOKEN, vsd, &lt), S_OK);
            if (lt) {
                BSTR got_sd = NULL;
                HR(IRegisteredTask_GetSecurityDescriptor(lt, 4, &got_sd), S_OK);
                CHECK(got_sd && !wcscmp(got_sd, long_sd));
                if (got_sd) SysFreeString(got_sd);
                IRegisteredTask_Release(lt);
                /* if load_state() split the line onto elevated=1, an unelevated caller would get E_ACCESSDENIED running/deleting it */
                probe_check(L"\\Titania\\LongSdUac", m, "elevated=0");
                HR(ITaskFolder_DeleteTask(root, np, 0), S_OK);
            }
            SysFreeString(vsd.bstrVal); SysFreeString(np); SysFreeString(nx);
            free(long_sd);
        }
    }
    p = B(L"\\Titania\\Mine"); t = NULL;
    HR(ITaskFolder_GetTask(root, p, &t), S_OK);
    if (t) { HR(IRegisteredTask_Stop(t, 0), S_OK); IRegisteredTask_Release(t); }
    SysFreeString(p);
    /* the administrator's tasks: a standard user may not change or delete them */
    p = B(L"\\Titania\\High"); t = NULL;
    HR(ITaskFolder_GetTask(root, p, &t), S_OK);
    if (t) { HR(IRegisteredTask_put_Enabled(t, VARIANT_FALSE), E_ACCESSDENIED); IRegisteredTask_Release(t); }
    HR(ITaskFolder_DeleteTask(root, p, 0), E_ACCESSDENIED);
    SysFreeString(p);
    CHECK(run_io(L"schtasks /Change /TN Titania\\High /DISABLE", NULL, got, sizeof got) == 1);
    CHECK(run_io(L"schtasks /Change /TN Titania\\Mine /RL HIGHEST", NULL, got, sizeof got) == 1);
    /* H2: a HighestAvailable task dropped into the store by hand (no registration) runs with the filtered token */
    WCHAR f[MAX_PATH]; GetWindowsDirectoryW(f, MAX_PATH); wcscat(f, TASKS_DIR L"\\Titania\\Dropped");
    marker(L"drop.txt", m2); swprintf(a, 512, L"probe \"%ls\"", m2);
    const WCHAR *dx = ptask(L"<Principal id=\"Author\"><RunLevel>HighestAvailable</RunLevel></Principal>", L"", a);
    HANDLE h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n; WORD bom = 0xFEFF;
    CHECK(h != INVALID_HANDLE_VALUE);
    WriteFile(h, &bom, 2, &n, NULL); WriteFile(h, dx, (DWORD)(wcslen(dx) * 2), &n, NULL); CloseHandle(h);
    probe_check(L"\\Titania\\Dropped", m2, "elevated=0");
}

/* H4/H5: hostile files in the store (the runner made Tasks\Evil with a symlink to the host's / ("Root"), one to its
 * own folder ("Loop") and one to a valid task outside the store ("Linked")): nothing of them is a task or a folder,
 * a nesting bomb and a file over 1 MiB are skipped, and the scheduler (which reads the store at its start) still runs
 * a task */
static void write_file(const WCHAR *path, const char *a, size_t n)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w;
    CHECK(h != INVALID_HANDLE_VALUE);
    WriteFile(h, a, (DWORD)n, &w, NULL);
    CloseHandle(h);
}
static void test_hostile_store(void)
{
    WCHAR dir[MAX_PATH], f[MAX_PATH], m[MAX_PATH]; char got[4096];
    GetWindowsDirectoryW(dir, MAX_PATH); wcscat(dir, TASKS_DIR L"\\Evil");
    /* a nesting bomb (it overflowed the stack of every process that listed the store) and a file over 1 MiB */
    size_t n = 120000;
    char *b = (char *)malloc(n * 3 + 2048);
    for (size_t i = 0; i < n; i++) memcpy(b + i * 3, "<a>", 3);
    swprintf(f, MAX_PATH, L"%ls\\Bomb", dir); write_file(f, b, n * 3);
    size_t big = 1200000;
    int h = sprintf(b, "<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><RegistrationInfo><Description>");
    b = (char *)realloc(b, big + 1024);
    memset(b + h, 'x', big); h += (int)big;
    h += sprintf(b + h, "</Description></RegistrationInfo><Actions><Exec><Command>a</Command></Exec></Actions></Task>");
    swprintf(f, MAX_PATH, L"%ls\\Huge", dir); write_file(f, b, (size_t)h);
    /* a file without the task namespace: never a task */
    const char *nons = "<Task><Actions><Exec><Command>a</Command></Exec></Actions></Task>";
    swprintf(f, MAX_PATH, L"%ls\\NoNs", dir); write_file(f, nons, strlen(nons));
    free(b);
    ITaskFolder *ev = NULL; BSTR p = B(L"\\Evil");
    HR(ITaskFolder_GetFolder(root, p, &ev), S_OK); SysFreeString(p);
    if (ev) {
        ITaskFolderCollection *fc = NULL; IRegisteredTaskCollection *tc = NULL; LONG c = -1;
        HR(ITaskFolder_GetFolders(ev, 0, &fc), S_OK);
        if (fc) { HR(ITaskFolderCollection_get_Count(fc, &c), S_OK); CHECK(c == 0); ITaskFolderCollection_Release(fc); }
        c = -1;
        HR(ITaskFolder_GetTasks(ev, TASK_ENUM_HIDDEN, &tc), S_OK);
        if (tc) { HR(IRegisteredTaskCollection_get_Count(tc, &c), S_OK); CHECK(c == 1); IRegisteredTaskCollection_Release(tc); }
        ITaskFolder_Release(ev);
    }
    CHECK(task_exists(L"\\Evil\\Huge"));
    static const WCHAR *const none[] = { L"\\Evil\\Linked", L"\\Evil\\Root", L"\\Evil\\Loop\\Linked", L"\\Evil\\Bomb", L"\\Evil\\NoNs" };
    for (size_t i = 0; i < sizeof none / sizeof none[0]; i++) if (task_exists(none[i])) printf("FAIL %ls is a task\n", none[i]), fails++;
    CHECK(run_io(L"schtasks /Query", NULL, got, sizeof got) == 0);
    CHECK(!strstr(got, "Linked"));
    /* the scheduler reads the whole store when it starts: it runs, and runs this task */
    marker(L"hostile.txt", m); DeleteFileW(m);
    IRegisteredTask *t = reg(L"\\Fine", task_xml(L"", L"", m, 0, L"fine"), TASK_CREATE_OR_UPDATE, S_OK);
    IRunningTask *rt = NULL;
    if (t) { HR(IRegisteredTask_Run(t, vnull, &rt), S_OK); if (rt) IRunningTask_Release(rt); IRegisteredTask_Release(t); }
    CHECK(wait_file(m, 10000, got, sizeof got) && strstr(got, "fine"));
    del(L"\\Fine");
    /* 155 follow-up: a task file changed outside the scheduler (its hash is not the one recorded when it was
     * registered) is SCHED_E_INVALID_TASK_HASH, as on Windows, and does not run; registering it again repairs it */
    marker(L"tampered.txt", m); DeleteFileW(m);
    t = reg(L"\\Tampered", task_xml(L"", L"", m, 0, L"tampered"), TASK_CREATE_OR_UPDATE, S_OK);
    if (t) IRegisteredTask_Release(t);
    GetWindowsDirectoryW(f, MAX_PATH); wcscat(f, TASKS_DIR L"\\Tampered");
    HANDLE th = CreateFileW(f, FILE_APPEND_DATA, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD wr; CHECK(th != INVALID_HANDLE_VALUE && WriteFile(th, " \0", 2, &wr, NULL)); CloseHandle(th);
    IRegisteredTask *tt = NULL; p = B(L"\\Tampered");
    HR(ITaskFolder_GetTask(root, p, &tt), SCHED_E_INVALID_TASK_HASH_); SysFreeString(p);
    if (tt) IRegisteredTask_Release(tt);
    CHECK(run_io(L"schtasks /Run /TN Tampered", NULL, got, sizeof got) != 0);
    Sleep(500);
    CHECK(GetFileAttributesW(m) == INVALID_FILE_ATTRIBUTES);
    t = reg(L"\\Tampered", task_xml(L"", L"", m, 0, L"tampered"), TASK_CREATE_OR_UPDATE, S_OK);
    if (t) IRegisteredTask_Release(t);
    p = B(L"\\Tampered"); tt = NULL;
    HR(ITaskFolder_GetTask(root, p, &tt), S_OK); SysFreeString(p);
    if (tt) IRegisteredTask_Release(tt);
    del(L"\\Tampered");
}

/* M1: the process-start hook starts the scheduler without a thread in the program (Toolhelp sees one thread here) */
static int windows_threads(void)
{
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    THREADENTRY32 te = { sizeof te };
    int n = 0;
    if (s == INVALID_HANDLE_VALUE) return -1;
    for (BOOL ok = Thread32First(s, &te); ok; ok = Thread32Next(s, &te)) if (te.th32OwnerProcessID == GetCurrentProcessId()) n++;
    CloseHandle(s);
    return n;
}

/* audit H6: SDDL newline injection rejected, Run("$(Arg0)") / "$(Arg0)$(Arg0)" single-pass,
 * and long task path (> NAME_MAX encoded) state persistence */
static void test_audit_fixes(void)
{
    WCHAR m[MAX_PATH]; char got[512];
    marker(L"audit_sub.txt", m);
    DeleteFileW(m);
    const WCHAR *xml = task_xml(L"", L"", m, 7, L"$(Arg0)");

    /* 1. SDDL newline injection & invalid SDDL rejected in RegisterTask, CreateFolder, SetSecurityDescriptor */
    {
        static const WCHAR *const bad_sddls[] = {
            L"D:\nelevated=1\nhashprev=0000000000000000-0",
            L"D:(A;;FA;;;BA)\r\nelevated=1",
            L"not-a-valid-sddl",
            L"   ",
        };
        for (size_t i = 0; i < sizeof bad_sddls / sizeof bad_sddls[0]; i++) {
            BSTR nm = B(L"\\Titania\\BadSd"), bx = B(xml);
            VARIANT sd; sd.vt = VT_BSTR; sd.bstrVal = B(bad_sddls[i]);
            IRegisteredTask *out = NULL;
            HR(ITaskFolder_RegisterTask(root, nm, bx, TASK_CREATE, vnull, vnull, TASK_LOGON_INTERACTIVE_TOKEN, sd, &out), E_INVALIDARG);
            CHECK(out == NULL && !task_exists(L"\\Titania\\BadSd"));
            SysFreeString(sd.bstrVal); SysFreeString(nm); SysFreeString(bx);
        }
        BSTR fnm = B(L"\\Titania\\BadSdDir");
        VARIANT sd; sd.vt = VT_BSTR; sd.bstrVal = B(L"D:\nelevated=1");
        ITaskFolder *f = NULL;
        HR(ITaskFolder_CreateFolder(root, fnm, sd, &f), E_INVALIDARG);
        CHECK(f == NULL);
        SysFreeString(sd.bstrVal); SysFreeString(fnm);

        IRegisteredTask *t = reg(L"\\Titania\\SdCheck", xml, TASK_CREATE, S_OK);
        if (t) {
            BSTR bad = B(L"D:\nelevated=1"), good = B(L"D:(A;;FA;;;BA)"), cur = NULL;
            HR(IRegisteredTask_SetSecurityDescriptor(t, bad, 0), E_INVALIDARG);
            HR(IRegisteredTask_SetSecurityDescriptor(t, good, 0), S_OK);
            HR(IRegisteredTask_GetSecurityDescriptor(t, 4, &cur), S_OK);
            CHECK(bstr_eq(cur, L"D:(A;;FA;;;BA)"));
            /* H1 / H28-NCMS-09: >8188-byte and >65536-byte valid SDDL strings round-trip intact (no artificial
             * SDDL string cap since aa70ea97e); an SDDL whose binary ACL exceeds Win11's 0xFFFF AclSize is rejected */
            WCHAR *long_sd = (WCHAR *)malloc(9000 * sizeof(WCHAR));
            WCHAR *huge_sd = (WCHAR *)malloc(66000 * sizeof(WCHAR));
            CHECK(long_sd != NULL && huge_sd != NULL);
            if (long_sd && huge_sd) {
                wcscpy(long_sd, L"D:");
                for (int i = 0; i < 8162; i++) long_sd[2 + i] = L' ';
                wcscpy(long_sd + 2 + 8162, L"(XA;;FA;;;WD;(@User.a==\"elevated=1\"))");
                BSTR blong = B(long_sd), got_sd = NULL;
                HR(IRegisteredTask_SetSecurityDescriptor(t, blong, 0), S_OK);
                HR(IRegisteredTask_GetSecurityDescriptor(t, 4, &got_sd), S_OK);
                CHECK(got_sd && !wcscmp(got_sd, long_sd));
                if (got_sd) SysFreeString(got_sd);
                SysFreeString(blong);

                wcscpy(huge_sd, L"D:");
                for (int i = 0; i < 65540; i++) huge_sd[2 + i] = L' ';
                wcscpy(huge_sd + 2 + 65540, L"(A;;FA;;;BA)");
                BSTR bhuge = B(huge_sd);
                got_sd = NULL;
                HR(IRegisteredTask_SetSecurityDescriptor(t, bhuge, 0), S_OK);
                HR(IRegisteredTask_GetSecurityDescriptor(t, 4, &got_sd), S_OK);
                CHECK(got_sd && !wcscmp(got_sd, huge_sd));
                if (got_sd) SysFreeString(got_sd);
                SysFreeString(bhuge);

                /* Win11 binary ACL.AclSize wire-format limit (0xFFFF): 3400 BA ACEs = 8 + 3400*24 = 81608 > 65535 */
                WCHAR *over_acl = (WCHAR *)malloc((2 + 3400 * 12 + 1) * sizeof(WCHAR));
                CHECK(over_acl != NULL);
                if (over_acl) {
                    wcscpy(over_acl, L"D:");
                    WCHAR *op = over_acl + 2;
                    for (int i = 0; i < 3400; i++, op += 12) memcpy(op, L"(A;;FA;;;BA)", 12 * sizeof(WCHAR));
                    *op = 0;
                    BSTR bover = B(over_acl);
                    HR(IRegisteredTask_SetSecurityDescriptor(t, bover, 0), E_INVALIDARG);
                    SysFreeString(bover);
                    free(over_acl);
                }
            }
            free(long_sd); free(huge_sd);
            SysFreeString(bad); SysFreeString(good);
            IRegisteredTask_Release(t);
            del(L"\\Titania\\SdCheck");
        }
    }

    /* 2. substitute() single-pass + output cap: Run("$(Arg0)"), Run("$(Arg0)$(Arg0)"), and large amplification must not hang or OOM */
    {
        IRegisteredTask *t = reg(L"\\Titania\\SubDos", xml, TASK_CREATE, S_OK);
        if (t) {
            static const WCHAR *const payloads[] = { L"$(Arg0)", L"$(Arg0)$(Arg0)" };
            static const char *const wants[] = { "$(Arg0)", "$(Arg0)$(Arg0)" };
            for (int i = 0; i < 2; i++) {
                DeleteFileW(m);
                VARIANT arg; arg.vt = VT_BSTR; arg.bstrVal = B(payloads[i]);
                IRunningTask *rt = NULL;
                HR(IRegisteredTask_Run(t, arg, &rt), S_OK);
                SysFreeString(arg.bstrVal);
                CHECK(wait_file(m, 10000, got, sizeof got) && strstr(got, wants[i]) != NULL);
                CHECK(wait_result(t, SCHED_S_TASK_RUNNING, 10000) == 7);
                if (rt) IRunningTask_Release(rt);
            }
            IRegisteredTask_Release(t);
            del(L"\\Titania\\SubDos");
        }
        /* H2: 15,000x "$(Arg0)" * 40,000-byte Arg0 (~600 MiB / ~1.2 GiB UTF-16 uncapped) stays bounded and keeps daemon alive */
        {
            const size_t reps = 15000, arglen = 40000;
            WCHAR *big_xml = (WCHAR *)malloc((reps * 7 + 2048) * sizeof(WCHAR));
            WCHAR *big_arg = (WCHAR *)malloc((arglen + 1) * sizeof(WCHAR));
            CHECK(big_xml != NULL && big_arg != NULL);
            if (big_xml && big_arg) {
                int off = swprintf(big_xml, 2048,
                    L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
                    L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
                    L"  <Settings><ExecutionTimeLimit>PT1H</ExecutionTimeLimit></Settings>\r\n"
                    L"  <Actions Context=\"Author\"><Exec><Command>%ls</Command><Arguments>child \"%ls\" 7 ",
                    self, m);
                WCHAR *p = big_xml + off;
                for (size_t i = 0; i < reps; i++) { memcpy(p, L"$(Arg0)", 7 * sizeof(WCHAR)); p += 7; }
                wcscpy(p, L"</Arguments></Exec></Actions>\r\n</Task>\r\n");
                for (size_t i = 0; i < arglen; i++) big_arg[i] = L'A';
                big_arg[arglen] = 0;
                IRegisteredTask *at = reg(L"\\Titania\\SubAmp", big_xml, TASK_CREATE, S_OK);
                if (at) {
                    VARIANT arg; arg.vt = VT_BSTR; arg.bstrVal = B(big_arg);
                    IRunningTask *rt = NULL;
                    HR(IRegisteredTask_Run(at, arg, &rt), S_OK);
                    SysFreeString(arg.bstrVal);
                    if (rt) IRunningTask_Release(rt);
                    /* wait briefly for action to settle, then verify scheduler is still responsive via a normal task */
                    wait_result(at, SCHED_S_TASK_RUNNING, 10000);
                    IRegisteredTask_Release(at);
                    del(L"\\Titania\\SubAmp");
                }
                DeleteFileW(m);
                IRegisteredTask *ok_t = reg(L"\\Titania\\SubAfter", xml, TASK_CREATE, S_OK);
                if (ok_t) {
                    VARIANT arg; arg.vt = VT_BSTR; arg.bstrVal = B(L"alive");
                    IRunningTask *rt = NULL;
                    HR(IRegisteredTask_Run(ok_t, arg, &rt), S_OK);
                    SysFreeString(arg.bstrVal);
                    CHECK(wait_file(m, 10000, got, sizeof got) && strstr(got, "alive") != NULL);
                    CHECK(wait_result(ok_t, SCHED_S_TASK_RUNNING, 10000) == 7);
                    if (rt) IRunningTask_Release(rt);
                    IRegisteredTask_Release(ok_t);
                    del(L"\\Titania\\SubAfter");
                }
            }
            free(big_xml); free(big_arg);
        }
        DeleteFileW(m);
    }

    /* 3. Long task path (> NAME_MAX when percent-encoded) persists task state and custom SDDL cleanly */
    {
        const WCHAR *f1 = L"\\Titania\\LongFolderA_0123456789012345678901234567890123456789";
        const WCHAR *f2 = L"\\Titania\\LongFolderA_0123456789012345678901234567890123456789\\LongFolderB_0123456789012345678901234567890123456789";
        const WCHAR *f3 = L"\\Titania\\LongFolderA_0123456789012345678901234567890123456789\\LongFolderB_0123456789012345678901234567890123456789\\LongFolderC_0123456789012345678901234567890123456789";
        const WCHAR *tp = L"\\Titania\\LongFolderA_0123456789012345678901234567890123456789\\LongFolderB_0123456789012345678901234567890123456789\\LongFolderC_0123456789012345678901234567890123456789\\LongTask_0123456789012345678901234567890123456789";
        BSTR nm = B(tp), bx = B(xml);
        VARIANT sd; sd.vt = VT_BSTR; sd.bstrVal = B(L"D:(A;;FA;;;BA)(A;;FR;;;WD)");
        IRegisteredTask *t = NULL;
        HR(ITaskFolder_RegisterTask(root, nm, bx, TASK_CREATE_OR_UPDATE, vnull, vnull, TASK_LOGON_INTERACTIVE_TOKEN, sd, &t), S_OK);
        SysFreeString(sd.bstrVal); SysFreeString(nm); SysFreeString(bx);
        if (t) {
            BSTR got_sd = NULL;
            HR(IRegisteredTask_GetSecurityDescriptor(t, 4, &got_sd), S_OK);
            CHECK(bstr_eq(got_sd, L"D:(A;;FA;;;BA)(A;;FR;;;WD)"));
            IRegisteredTask_Release(t);
            /* reload from disk via GetTask: hash verification must pass (state persisted) */
            BSTR gp = B(tp);
            IRegisteredTask *t2 = NULL;
            HR(ITaskFolder_GetTask(root, gp, &t2), S_OK);
            SysFreeString(gp);
            if (t2) IRegisteredTask_Release(t2);
            del(tp);
        }
        BSTR b3 = B(f3), b2 = B(f2), b1 = B(f1);
        ITaskFolder_DeleteFolder(root, b3, 0);
        ITaskFolder_DeleteFolder(root, b2, 0);
        ITaskFolder_DeleteFolder(root, b1, 0);
        SysFreeString(b3); SysFreeString(b2); SysFreeString(b1);
    }
}

int main(void)
{
    int argc;
    WCHAR **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argc >= 4 && !wcscmp(argv[1], L"child")) {
        HANDLE h = CreateFileW(argv[2], GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
        char line[512] = "";
        for (int i = 4; i < argc; i++) { char a[128]; WideCharToMultiByte(CP_UTF8, 0, argv[i], -1, a, sizeof a, NULL, NULL); strcat(line, a); strcat(line, " "); }
        if (argc >= 5 && !wcscmp(argv[4], L"env")) {   /* the task's environment (M2) */
            char v[64] = "-";
            if (!GetEnvironmentVariableA("TT_SCHED_LEAK", v, sizeof v)) strcpy(v, "-");
            strcat(line, "TT_SCHED_LEAK="); strcat(line, v);
        }
        strcat(line, "\n");
        DWORD n; WriteFile(h, line, (DWORD)strlen(line), &n, NULL); CloseHandle(h);
        if (argc >= 5 && !wcscmp(argv[4], L"sleep")) Sleep(60000);
        return _wtoi(argv[3]);
    }
    int threads_at_start = windows_threads();
    if (argc >= 3 && !wcscmp(argv[1], L"probe")) {   /* a task's program: its token's elevation */
        HANDLE tok; TOKEN_ELEVATION el = { 0 }; DWORD l;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) { GetTokenInformation(tok, TokenElevation, &el, sizeof el, &l); CloseHandle(tok); }
        HANDLE h = CreateFileW(argv[2], GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
        char line[64]; DWORD n;
        snprintf(line, sizeof line, "elevated=%lu\n", (unsigned long)el.TokenIsElevated);
        WriteFile(h, line, (DWORD)strlen(line), &n, NULL); CloseHandle(h);
        return 0;
    }
    if (argc >= 2 && !wcscmp(argv[1], L"linger")) { Sleep(5000); return 0; }   /* keeps the prefix's session (h1) */
    GetModuleFileNameW(NULL, self, MAX_PATH);
    GetTempPathW(MAX_PATH, tmp);
    vnull.vt = VT_NULL;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    ITaskService *s = NULL;
    HR(CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&s), S_OK);
    if (!s) { printf("FAIL: no CLSID_TaskScheduler\n"); return 1; }
    BSTR bs = B(L"\\");
    if (argc >= 2) HR(ITaskService_Connect(s, vnull, vnull, vnull, vnull), S_OK);
    if (argc >= 2 && !wcscmp(argv[1], L"logon-setup")) {
        /* a logon and a boot trigger: they fire when a later process starts the prefix's next session */
        WCHAR m1[MAX_PATH], m2[MAX_PATH], x[16384];
        HR(ITaskService_GetFolder(s, bs, &root), S_OK);
        marker(L"logon.txt", m1); marker(L"boot.txt", m2);
        DeleteFileW(m1); DeleteFileW(m2);
        /* a new host login and boot for this prefix (the processes of the tests before may have been its logon session):
         * the prefix's instance id and boot record go */
        char pfx[1024];
        if (GetEnvironmentVariableA("TITANIA_PREFIX", pfx, sizeof pfx)) {
            for (char *c = pfx; *c; c++) if (*c == '/') *c = '\\';
            char f[1100];
            snprintf(f, sizeof f, "Z:%s\\tasksched\\instance", pfx); DeleteFileA(f);
            snprintf(f, sizeof f, "Z:%s\\tasksched\\booted", pfx); DeleteFileA(f);
        }
        IRegisteredTask *t = reg(L"\\Titania\\Logon", task_xml(L"<LogonTrigger/>", L"", m1, 0, L"logon"), TASK_CREATE, S_OK);
        if (t) IRegisteredTask_Release(t);
        wcscpy(x, task_xml(L"<BootTrigger><Delay>PT1S</Delay></BootTrigger>", L"", m2, 0, L"boot"));
        t = reg(L"\\Titania\\Boot", x, TASK_CREATE, S_OK);
        if (t) IRegisteredTask_Release(t);
        Sleep(1500);
        CHECK(GetFileAttributesW(m1) == INVALID_FILE_ATTRIBUTES && GetFileAttributesW(m2) == INVALID_FILE_ATTRIBUTES);   /* not at registration */
        if (!fails) printf("LOGON SETUP OK\n");
        return fails;
    }
    if (argc >= 2 && !wcscmp(argv[1], L"logon-check")) {
        WCHAR m[MAX_PATH]; char got[512];
        HR(ITaskService_GetFolder(s, bs, &root), S_OK);
        marker(L"logon.txt", m);
        CHECK(wait_file(m, 15000, got, sizeof got) && strstr(got, "logon"));
        marker(L"boot.txt", m);
        CHECK(wait_file(m, 15000, got, sizeof got) && strstr(got, "boot"));
        /* M1: the hook that started the scheduler made no thread in this program (it was a Windows thread) */
        if (threads_at_start != 1) printf("FAIL: %d threads at the entry point\n", threads_at_start), fails++;
        marker(L"logon.txt", m); DeleteFileW(m);
        marker(L"boot.txt", m); DeleteFileW(m);
        if (!fails) printf("LOGON OK\n");
        return fails;
    }
    if (argc >= 2 && !wcscmp(argv[1], L"logon-again")) {
        /* M4: the next session of the same host login is no logon (and no boot): the triggers do not fire again */
        WCHAR m1[MAX_PATH], m2[MAX_PATH]; char got[512];
        HR(ITaskService_GetFolder(s, bs, &root), S_OK);
        marker(L"logon.txt", m1); marker(L"boot.txt", m2);
        CHECK(!wait_file(m1, 4000, got, sizeof got));
        CHECK(GetFileAttributesW(m2) == INVALID_FILE_ATTRIBUTES);
        BSTR n1 = B(L"\\Titania\\Logon"), n2 = B(L"\\Titania\\Boot"), f = B(L"\\Titania");
        HR(ITaskFolder_DeleteTask(root, n1, 0), S_OK); HR(ITaskFolder_DeleteTask(root, n2, 0), S_OK);
        HR(ITaskFolder_DeleteFolder(root, f, 0), S_OK);
        if (!fails) printf("LOGON AGAIN OK\n");
        return fails;
    }
    if (argc >= 2 && !wcscmp(argv[1], L"uac")) {   /* TITANIA_UAC=1, own prefix */
        HR(ITaskService_GetFolder(s, bs, &root), S_OK);
        test_uac();
        if (!fails) printf("TASKSCHED UAC OK\n");
        return fails;
    }
    if (argc >= 2 && !wcscmp(argv[1], L"uac-admin")) {
        HR(ITaskService_GetFolder(s, bs, &root), S_OK);
        return uac_admin();
    }
    if (argc >= 2 && !wcscmp(argv[1], L"runtimes")) {   /* TZ=Europe/Berlin */
        HR(ITaskService_GetFolder(s, bs, &root), S_OK);
        test_runtimes();
        if (!fails) printf("TASKSCHED RUNTIMES OK\n");
        return fails;
    }
    if (argc >= 2 && !wcscmp(argv[1], L"hostile")) {   /* own prefix; the runner put symlinks into Tasks\\Evil */
        HR(ITaskService_GetFolder(s, bs, &root), S_OK);
        test_hostile_store();
        if (!fails) printf("TASKSCHED HOSTILE OK\n");
        return fails;
    }
    if (argc >= 2 && !wcscmp(argv[1], L"h1-setup")) {
        /* a task the scheduler watches (so it runs), and a process that keeps the session for a few seconds */
        WCHAR m[MAX_PATH], cl[MAX_PATH + 16];
        HR(ITaskService_GetFolder(s, bs, &root), S_OK);
        marker(L"h1.txt", m); DeleteFileW(m);
        IRegisteredTask *t = reg(L"\\Titania\\H1", task_xml(L"<TimeTrigger><StartBoundary>2099-01-01T00:00:00</StartBoundary></TimeTrigger>", L"", m, 0, L"h1"),
                                 TASK_CREATE_OR_UPDATE, S_OK);
        if (t) IRegisteredTask_Release(t);
        STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
        swprintf(cl, MAX_PATH + 16, L"\"%ls\" linger", self);
        if (CreateProcessW(NULL, cl, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
        CHECK(run_wait(L"schtasks /Query /TN \\Titania\\H1") == 0);
        if (!fails) printf("H1 SETUP OK\n");
        return fails;
    }
    if (argc >= 2 && !wcscmp(argv[1], L"h1-check")) {
        /* the request of a program that is not Titania did not run the task; one of Titania does */
        WCHAR m[MAX_PATH]; char got[512];
        HR(ITaskService_GetFolder(s, bs, &root), S_OK);
        marker(L"h1.txt", m);
        CHECK(GetFileAttributesW(m) == INVALID_FILE_ATTRIBUTES);
        CHECK(run_wait(L"schtasks /Run /TN \\Titania\\H1") == 0);
        CHECK(wait_file(m, 10000, got, sizeof got) && strstr(got, "h1"));
        del(L"\\Titania\\H1");
        if (!fails) printf("H1 OK\n");
        return fails;
    }
    test_connect(s);
    test_folders(s);
    test_start_service();
    test_bad_xml(s);
    test_hostile_values();
    test_register_xml();
    test_definition(s);
    test_run();
    test_dispatch();
    test_marshal();
    test_triggers();
    test_schtasks();
    test_schtasks2();
    test_audit_fixes();
    test_delete();
    ITaskFolder_Release(root);
    ITaskService_Release(s);
    CoUninitialize();
    if (!fails) printf("TASKSCHED OK\n");
    return fails;
}
