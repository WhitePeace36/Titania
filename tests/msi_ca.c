/* tests/msi.c (msi.exe caserver): custom action DLL, built for x86 (msi_ca32.dll) and x64
 * (msi_ca64.dll). Each architecture's installer runs the other one's DLL in a custom action
 * server: every MSI call here then goes to the installer. The results go into properties. */
#include <windows.h>
#include <objbase.h>
#include <shellapi.h>
#include <msi.h>
#include <msiquery.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>

#define BITS (sizeof(void *) * 8)

static char failures[512];
static void fail(const char *what)
{
    if (strlen(failures) + strlen(what) + 2 < sizeof failures) { strcat(failures, what); strcat(failures, ";"); }
}
#define CHECK(c) do { if (!(c)) fail(#c); } while (0)

static void result(MSIHANDLE h, const char *name)
{
    char prop[64];
    snprintf(prop, sizeof prop, "%s%u", name, (unsigned)BITS);
    MsiSetPropertyA(h, prop, failures[0] ? failures : "ok");
}

/* the session API */
UINT __stdcall CaProbe(MSIHANDLE h)
{
    failures[0] = 0;
    char buf[256];
    WCHAR wbuf[256];
    DWORD n;

    /* COM: a custom action is in the MTA without CoInitialize; its own CoInitialize is the first one */
    APTTYPE at;
    APTTYPEQUALIFIER aq;
    CHECK(CoGetApartmentType(&at, &aq) == S_OK && at == APTTYPE_MTA && aq == APTTYPEQUALIFIER_IMPLICIT_MTA);
    CHECK(CoInitialize(NULL) == S_OK);
    CoUninitialize();
    /* MsiGetProperty: A and W, the buffer-size protocol, a missing property */
    n = sizeof buf;
    CHECK(MsiGetPropertyA(h, "CAINPUT", buf, &n) == ERROR_SUCCESS && n == 5 && !strcmp(buf, "hello"));
    n = 3;
    CHECK(MsiGetPropertyA(h, "CAINPUT", buf, &n) == ERROR_MORE_DATA && n == 10);
    n = 0;
    CHECK(MsiGetPropertyW(h, L"CAINPUT", NULL, &n) == ERROR_SUCCESS && n == 5);
    n = 256;
    CHECK(MsiGetPropertyW(h, L"CAINPUT", wbuf, &n) == ERROR_SUCCESS && n == 5 && !wcscmp(wbuf, L"hello"));
    n = 256;
    CHECK(MsiGetPropertyA(h, "NO_SUCH_PROPERTY", buf, &n) == ERROR_SUCCESS && n == 0 && !buf[0]);
    /* a long value: more than one buffer of the server's first try */
    n = sizeof buf;
    CHECK(MsiGetPropertyA(h, "CALONG", buf, &n) == ERROR_MORE_DATA && n == 600);
    /* MsiSetProperty: set, read back, empty name */
    CHECK(MsiSetPropertyA(h, "CASET", "set-by-ca") == ERROR_SUCCESS);
    n = sizeof buf;
    CHECK(MsiGetPropertyA(h, "CASET", buf, &n) == ERROR_SUCCESS && !strcmp(buf, "set-by-ca"));
    CHECK(MsiSetPropertyA(h, "", "x") == ERROR_FUNCTION_FAILED);
    /* conditions, modes, the language */
    CHECK(MsiEvaluateConditionA(h, "CAINPUT = \"hello\"") == MSICONDITION_TRUE);
    CHECK(MsiEvaluateConditionA(h, "CAINPUT = \"bye\"") == MSICONDITION_FALSE);
    CHECK(MsiEvaluateConditionA(h, "") == MSICONDITION_NONE);
    CHECK(MsiGetMode(h, MSIRUNMODE_SCHEDULED) == FALSE);
    CHECK(MsiGetLanguage(h) == 1033);
    /* MsiFormatRecord with the session's properties */
    MSIHANDLE rec = MsiCreateRecord(1);
    CHECK(MsiRecordSetStringA(rec, 0, "x-[CAINPUT]-[1]") == ERROR_SUCCESS);
    CHECK(MsiRecordSetInteger(rec, 1, 42) == ERROR_SUCCESS);
    n = sizeof buf;
    CHECK(MsiFormatRecordA(h, rec, buf, &n) == ERROR_SUCCESS && !strcmp(buf, "x-hello-42") && n == 10);
    n = 4;
    CHECK(MsiFormatRecordA(h, rec, buf, &n) == ERROR_MORE_DATA && n == 20);
    /* MsiProcessMessage: an INFO message reaches the installer's log */
    CHECK(MsiRecordSetStringA(rec, 0, "custom action server says [1]") == ERROR_SUCCESS);
    CHECK(MsiProcessMessage(h, INSTALLMESSAGE_INFO, rec) >= 0);
    MsiCloseHandle(rec);
    /* directories and states */
    n = sizeof buf;
    CHECK(MsiGetTargetPathA(h, "TARGETDIR", buf, &n) == ERROR_SUCCESS && n > 2 && buf[n - 1] == '\\');
    n = sizeof buf;
    CHECK(MsiGetTargetPathA(h, "NoSuchDir", buf, &n) == ERROR_DIRECTORY);
    INSTALLSTATE inst = 99, act = 99;
    CHECK(MsiGetFeatureStateA(h, "Main", &inst, &act) == ERROR_SUCCESS && inst != 99 && act != 99);
    CHECK(MsiGetFeatureStateA(h, "NoSuchFeature", &inst, &act) == ERROR_UNKNOWN_FEATURE);

    /* the database: a view, fetched records, a temporary row through MsiViewModify */
    MSIHANDLE db = MsiGetActiveDatabase(h);
    CHECK(db != 0);
    CHECK(MsiGetDatabaseState(db) == MSIDBSTATE_ERROR);
    MSIHANDLE view = 0;
    CHECK(MsiDatabaseOpenViewA(db, "SELECT `Property`, `Value` FROM `Property` WHERE `Property` = ?", &view) == ERROR_SUCCESS);
    MSIHANDLE bad = 0x1234;
    CHECK(MsiDatabaseOpenViewA(db, "SELECT FROM WHERE", &bad) == ERROR_BAD_QUERY_SYNTAX && bad == 0);
    rec = MsiCreateRecord(1);
    MsiRecordSetStringA(rec, 1, "CAINPUT");
    CHECK(MsiViewExecute(view, rec) == ERROR_SUCCESS);
    MsiCloseHandle(rec);
    MSIHANDLE row = 0;
    CHECK(MsiViewFetch(view, &row) == ERROR_SUCCESS && row);
    n = sizeof buf;
    CHECK(MsiRecordGetStringA(row, 2, buf, &n) == ERROR_SUCCESS && !strcmp(buf, "hello"));
    CHECK(MsiRecordGetFieldCount(row) == 2);
    MSIHANDLE row2 = 0;
    CHECK(MsiViewFetch(view, &row2) == ERROR_NO_MORE_ITEMS && !row2);
    MSIHANDLE cols = 0;
    CHECK(MsiViewGetColumnInfo(view, MSICOLINFO_NAMES, &cols) == ERROR_SUCCESS);
    n = sizeof buf;
    CHECK(MsiRecordGetStringA(cols, 1, buf, &n) == ERROR_SUCCESS && !strcmp(buf, "Property"));
    MsiCloseHandle(cols);
    CHECK(MsiViewClose(view) == ERROR_SUCCESS);
    MsiCloseHandle(row);
    CHECK(MsiCloseHandle(view) == ERROR_SUCCESS);
    CHECK(MsiCloseHandle(view) == ERROR_INVALID_HANDLE);   /* closed */
    /* a temporary row: inserted here, seen by a new query */
    CHECK(MsiDatabaseOpenViewA(db, "SELECT `Property`, `Value` FROM `Property`", &view) == ERROR_SUCCESS);
    CHECK(MsiViewExecute(view, 0) == ERROR_SUCCESS);
    rec = MsiCreateRecord(2);
    char key[32];
    snprintf(key, sizeof key, "CATEMP%u", (unsigned)BITS);
    MsiRecordSetStringA(rec, 1, key);
    MsiRecordSetStringA(rec, 2, "temporary");
    CHECK(MsiViewModify(view, MSIMODIFY_INSERT_TEMPORARY, rec) == ERROR_SUCCESS);
    CHECK(MsiViewModify(view, 99, rec) == ERROR_INVALID_DATA);
    MsiCloseHandle(rec);
    MsiCloseHandle(view);
    MSIHANDLE keys = 0;
    CHECK(MsiDatabaseGetPrimaryKeysA(db, "Property", &keys) == ERROR_SUCCESS && MsiRecordGetFieldCount(keys) == 1);
    MsiCloseHandle(keys);
    CHECK(MsiDatabaseGetPrimaryKeysA(db, "NoSuchTable", &keys) == ERROR_INVALID_TABLE);
    CHECK(MsiDatabaseIsTablePersistentA(db, "Property") == MSICONDITION_TRUE);
    CHECK(MsiDatabaseIsTablePersistentA(db, "NoSuchTable") == MSICONDITION_NONE);
    MSIHANDLE si = 0;
    CHECK(MsiGetSummaryInformationA(db, NULL, 0, &si) == ERROR_SUCCESS && si);
    UINT type = 0; INT iv = 0; FILETIME ft;
    n = sizeof buf;
    CHECK(MsiSummaryInfoGetPropertyA(si, 9 /* PID_REVNUMBER */, &type, &iv, &ft, buf, &n) == ERROR_SUCCESS && type == VT_LPSTR && buf[0] == '{');
    MsiCloseHandle(si);
    MsiCloseHandle(db);

    /* wrong handles: a record or a closed handle as the session */
    rec = MsiCreateRecord(1);
    n = sizeof buf;
    CHECK(MsiGetPropertyA(rec, "CAINPUT", buf, &n) == ERROR_INVALID_HANDLE);
    MsiCloseHandle(rec);
    n = sizeof buf;
    CHECK(MsiGetPropertyA(0x7777, "CAINPUT", buf, &n) == ERROR_INVALID_HANDLE);

    /* in the custom action server: msiexec.exe with a Windows-shaped command line, no Titania name in it
       (audit 7.2: it was "msiexec.exe /titania-ca-server RD WR") */
    char self[MAX_PATH];
    DWORD sl = GetModuleFileNameA(NULL, self, MAX_PATH);
    if (sl > 12 && !_stricmp(self + sl - 12, "\\msiexec.exe")) {
        const char *cl = GetCommandLineA();
        char low[1024]; size_t i = 0;
        for (; cl[i] && i < sizeof low - 1; i++) low[i] = (char)tolower((unsigned char)cl[i]);
        low[i] = 0;
        CHECK(!strstr(low, "titania"));
        const char *e = strstr(cl, " -Embedding ");
        CHECK(e && strlen(e + 12) == 34 && !strcmp(e + 12 + 32, " E"));
    }

    /* which architecture ran: the pointer size in this process */
    snprintf(buf, sizeof buf, "%u", (unsigned)BITS);
    MsiSetPropertyA(h, "CABITS", buf);
    result(h, "CARESULT");
    return ERROR_SUCCESS;
}

/* a deferred action: CustomActionData names a file to write; properties cannot be set */
UINT __stdcall CaDeferred(MSIHANDLE h)
{
    char path[MAX_PATH], line[64];
    DWORD n = sizeof path;
    if (MsiGetPropertyA(h, "CustomActionData", path, &n) || !n) return ERROR_INSTALL_FAILURE;
    snprintf(line, sizeof line, "deferred%u %s %d", (unsigned)BITS, MsiGetMode(h, MSIRUNMODE_SCHEDULED) ? "scheduled" : "not-scheduled",
             MsiSetPropertyA(h, "CASET", "x") == ERROR_FUNCTION_FAILED);
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return ERROR_INSTALL_FAILURE;
    DWORD w;
    WriteFile(f, line, (DWORD)strlen(line), &w, NULL);
    CloseHandle(f);
    return ERROR_SUCCESS;
}

/* never closes the handle of the package's database (test_held_files_1440.c) */
UINT __stdcall CaLeakDatabase(MSIHANDLE h) { return MsiGetActiveDatabase(h) ? ERROR_SUCCESS : ERROR_INSTALL_FAILURE; }

/* failure: the action's error fails the install */
UINT __stdcall CaFail(MSIHANDLE h) { (void)h; return ERROR_INSTALL_FAILURE; }
/* suspend: the installation stops as far as it got, nothing is rolled back (tests/msi.c test_suspend) */
UINT __stdcall CaSuspend(MSIHANDLE h) { (void)h; return ERROR_INSTALL_SUSPEND; }
/* sandbox: the installer ends here and says whether code of a package may write HKLM (tests/msi.c test_sandbox) */
UINT __stdcall CaKey(MSIHANDLE h)
{
    HKEY k; (void)h;
    ExitProcess(0x144000 + RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiSandbox", 0, NULL, REG_OPTION_VOLATILE, KEY_WRITE, NULL, &k, NULL));
}
/* "skip": ERROR_NO_MORE_ITEMS passes through to MsiDoAction */
UINT __stdcall CaSkip(MSIHANDLE h) { (void)h; return ERROR_NO_MORE_ITEMS; }
/* a crash in the server fails the action, not the installer */
UINT __stdcall CaCrash(MSIHANDLE h) { (void)h; *(volatile int *)0 = 1; return ERROR_SUCCESS; }
/* review 75 F5: the action starts a long-lived child that inherits handles, then crashes. The child must not keep
 * the server's pipe open: the installer sees the server end at once (the child's id goes into CACHILDPID) */
UINT __stdcall CaSpawnCrash(MSIHANDLE h)
{
    char cmd[MAX_PATH + 32];
    DWORD n = MAX_PATH;
    if (MsiGetPropertyA(h, "CASLEEPER", cmd, &n) || !n) return ERROR_INSTALL_FAILURE;
    strcat(cmd, " casleep");
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) return ERROR_INSTALL_FAILURE;
    char pid[16];
    snprintf(pid, sizeof pid, "%lu", (unsigned long)pi.dwProcessId);
    MsiSetPropertyA(h, "CACHILDPID", pid);
    *(volatile int *)0 = 1;
    return ERROR_SUCCESS;
}
/* a nested action from inside the server: the other architecture's probe runs in its own process or here */
UINT __stdcall CaNested(MSIHANDLE h)
{
    UINT r = MsiDoActionA(h, "SetNested");
    char buf[64];
    snprintf(buf, sizeof buf, "%u", r);
    MsiSetPropertyA(h, "CANESTEDRESULT", buf);
    return ERROR_SUCCESS;
}
/* tests/test_jobs_1440.c: starts the program JOBSEXE as WixShellExec does, and does not wait */
UINT __stdcall CaShell(MSIHANDLE h)
{
    char exe[MAX_PATH];
    DWORD n = MAX_PATH;
    if (MsiGetPropertyA(h, "JOBSEXE", exe, &n) || !n) return ERROR_INSTALL_FAILURE;
    SHELLEXECUTEINFOA se = { sizeof se };
    se.fMask = SEE_MASK_FLAG_NO_UI; se.lpVerb = "open"; se.lpFile = exe; se.lpParameters = "outsider 7"; se.nShow = SW_HIDE;
    return ShellExecuteExA(&se) ? ERROR_SUCCESS : ERROR_INSTALL_FAILURE;
}

BOOL WINAPI DllMain(HINSTANCE i, DWORD r, void *p) { (void)i; (void)r; (void)p; return TRUE; }
