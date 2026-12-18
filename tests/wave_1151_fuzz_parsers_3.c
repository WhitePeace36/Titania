/* Wave 1151 (libFuzzer Wave 3 parser coverage sweep): regression tests for:
 * 1. pdh.cpp wild_match_ci exponential O(2^N) backtracking hang on pathological multi-'*'
 *    patterns (PdhExpandWildCardPathA/W + PdhExpandCounterPathA/W), plus normal '*'/'?'
 *    case-insensitive matching parity.
 * 2. taskschd_model.cpp next_fire unbounded day-loop DoS on monthly/daily/weekly triggers
 *    with early StartBoundary + huge Repetition/Duration (P999999999D), plus huge
 *    Repetition/Interval signed-overflow safety (TimeTrigger / CalendarTrigger GetRunTimes). */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <pdh.h>
#include <pdhmsg.h>
#include <taskschd.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static void test_pdh_wild_match(void)
{
    /* Pathological multi-'*' patterns that hung recursive wild_match_ci exponentially */
    static const char *const kBadPats[] = {
        "\\Process(*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b)\\% Processor Time",
        "\\Process(*e*e*e*e*e*e*e*e*e*e*e*e*e*e*e*e*e*e*e*e*z)\\% Processor Time",
        "\\Process(*?*?*?*?*?*?*?*?*?*?*?*?*?*?*?*?*?*?*?*?*!)\\% Processor Time",
    };
    ULONGLONG t0 = GetTickCount64();
    for (size_t i = 0; i < sizeof(kBadPats) / sizeof(kBadPats[0]); i++) {
        char buf[512];
        DWORD cch = (DWORD)sizeof(buf);
        DWORD st = (DWORD)PdhExpandWildCardPathA(NULL, kBadPats[i], buf, &cch, 0);
        CHECK(st == (DWORD)PDH_CSTATUS_VALID_DATA || st == (DWORD)PDH_MORE_DATA ||
              st == (DWORD)PDH_CSTATUS_NO_INSTANCE || st == (DWORD)PDH_CSTATUS_NO_COUNTER ||
              st == (DWORD)PDH_CSTATUS_NO_OBJECT || st == (DWORD)PDH_INVALID_PATH);
    }
    ULONGLONG elapsed = GetTickCount64() - t0;
    CHECK(elapsed < 2000);

    /* Wide variant with catastrophic backtracking pattern */
    ULONGLONG tw0 = GetTickCount64();
    WCHAR wbuf[512];
    DWORD wcch = 512;
    DWORD wst = (DWORD)PdhExpandWildCardPathW(
        NULL,
        L"\\Process(*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b)\\% Processor Time",
        wbuf, &wcch, 0);
    CHECK(wst == (DWORD)PDH_CSTATUS_VALID_DATA || wst == (DWORD)PDH_MORE_DATA ||
          wst == (DWORD)PDH_CSTATUS_NO_INSTANCE || wst == (DWORD)PDH_CSTATUS_NO_COUNTER ||
          wst == (DWORD)PDH_CSTATUS_NO_OBJECT || wst == (DWORD)PDH_INVALID_PATH);
    CHECK(GetTickCount64() - tw0 < 2000);

    /* Normal wildcard expansion must still match real instances */
    DWORD need = 0;
    DWORD st_norm = (DWORD)PdhExpandWildCardPathA(NULL, "\\Process(*)\\% Processor Time", NULL, &need, 0);
    CHECK(st_norm == (DWORD)PDH_MORE_DATA && need > 2);
    if (st_norm == (DWORD)PDH_MORE_DATA && need > 2) {
        char *list = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, need + 2);
        CHECK(list != NULL);
        if (list) {
            DWORD cap = need;
            DWORD st2 = (DWORD)PdhExpandWildCardPathA(NULL, "\\Process(*)\\% Processor Time", list, &cap, 0);
            CHECK(st2 == (DWORD)PDH_CSTATUS_VALID_DATA && list[0] == '\\');
            HeapFree(GetProcessHeap(), 0, list);
        }
    }
}

static void test_taskschd_next_fire(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE);

    ITaskService *svc = NULL;
    hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&svc);
    CHECK(hr == S_OK && svc != NULL);
    if (hr != S_OK || !svc) {
        CoUninitialize();
        return;
    }

    VARIANT vnull;
    VariantInit(&vnull);
    hr = ITaskService_Connect(svc, vnull, vnull, vnull, vnull);
    CHECK(hr == S_OK);

    ITaskFolder *root = NULL;
    BSTR bslash = SysAllocString(L"\\");
    hr = ITaskService_GetFolder(svc, bslash, &root);
    SysFreeString(bslash);
    CHECK(hr == S_OK && root != NULL);

    if (root) {
        /* 1. Monthly trigger: StartBoundary=0001-01-01 + Duration=P999999999D + all 31 days
         * Previously ran 740,000+ gmtime_r/mktime iterations (>3.2s per call). */
        static const WCHAR kMonthlyXml[] =
            L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
            L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
            L"  <Triggers>\r\n"
            L"    <CalendarTrigger>\r\n"
            L"      <Repetition><Interval>PT1M</Interval><Duration>P999999999D</Duration></Repetition>\r\n"
            L"      <StartBoundary>0001-01-01T00:00:00Z</StartBoundary>\r\n"
            L"      <ScheduleByMonth><DaysOfMonth>"
            L"<Day>1</Day><Day>2</Day><Day>3</Day><Day>4</Day><Day>5</Day>"
            L"<Day>6</Day><Day>7</Day><Day>8</Day><Day>9</Day><Day>10</Day>"
            L"<Day>11</Day><Day>12</Day><Day>13</Day><Day>14</Day><Day>15</Day>"
            L"<Day>16</Day><Day>17</Day><Day>18</Day><Day>19</Day><Day>20</Day>"
            L"<Day>21</Day><Day>22</Day><Day>23</Day><Day>24</Day><Day>25</Day>"
            L"<Day>26</Day><Day>27</Day><Day>28</Day><Day>29</Day><Day>30</Day><Day>31</Day>"
            L"</DaysOfMonth></ScheduleByMonth>\r\n"
            L"    </CalendarTrigger>\r\n"
            L"  </Triggers>\r\n"
            L"  <Actions><Exec><Command>cmd.exe</Command></Exec></Actions>\r\n"
            L"</Task>\r\n";

        BSTR tname = SysAllocString(L"\\Wave1151MonthlySlow");
        BSTR txml = SysAllocString(kMonthlyXml);
        IRegisteredTask *rt = NULL;
        hr = ITaskFolder_RegisterTask(root, tname, txml, TASK_CREATE_OR_UPDATE,
                                      vnull, vnull, TASK_LOGON_INTERACTIVE_TOKEN, vnull, &rt);
        CHECK(hr == S_OK && rt != NULL);
        if (rt) {
            SYSTEMTIME from = { 2027, 1, 0, 1, 0, 0, 0, 0 };
            SYSTEMTIME to   = { 2027, 1, 0, 1, 0, 5, 0, 0 };
            DWORD count = 0;
            SYSTEMTIME *times = NULL;
            ULONGLONG t0 = GetTickCount64();
            hr = IRegisteredTask_GetRunTimes(rt, &from, &to, &count, &times);
            ULONGLONG dt = GetTickCount64() - t0;
            CHECK(SUCCEEDED(hr) && count >= 1);
            CHECK(dt < 1000);
            CoTaskMemFree(times);
            IRegisteredTask_Release(rt);
        }
        ITaskFolder_DeleteTask(root, tname, 0);
        SysFreeString(tname);
        SysFreeString(txml);

        /* 2. TimeTrigger with extreme Repetition Interval/Duration (checked overflow safety) */
        static const WCHAR kHugeRepXml[] =
            L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
            L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
            L"  <Triggers>\r\n"
            L"    <TimeTrigger>\r\n"
            L"      <Repetition><Interval>PT999999999999999S</Interval><Duration>PT999999999999999S</Duration></Repetition>\r\n"
            L"      <StartBoundary>0001-01-01T00:00:00Z</StartBoundary>\r\n"
            L"    </TimeTrigger>\r\n"
            L"  </Triggers>\r\n"
            L"  <Actions><Exec><Command>cmd.exe</Command></Exec></Actions>\r\n"
            L"</Task>\r\n";

        tname = SysAllocString(L"\\Wave1151HugeRep");
        txml = SysAllocString(kHugeRepXml);
        rt = NULL;
        hr = ITaskFolder_RegisterTask(root, tname, txml, TASK_CREATE_OR_UPDATE,
                                      vnull, vnull, TASK_LOGON_INTERACTIVE_TOKEN, vnull, &rt);
        CHECK(hr == S_OK && rt != NULL);
        if (rt) {
            SYSTEMTIME from = { 2027, 1, 0, 1, 0, 0, 0, 0 };
            SYSTEMTIME to   = { 2027, 1, 0, 2, 0, 0, 0, 0 };
            DWORD count = 0;
            SYSTEMTIME *times = NULL;
            hr = IRegisteredTask_GetRunTimes(rt, &from, &to, &count, &times);
            CHECK(SUCCEEDED(hr));
            CoTaskMemFree(times);
            IRegisteredTask_Release(rt);
        }
        ITaskFolder_DeleteTask(root, tname, 0);
        SysFreeString(tname);
        SysFreeString(txml);

        ITaskFolder_Release(root);
    }
    ITaskService_Release(svc);
    CoUninitialize();
}

int main(void)
{
    test_pdh_wild_match();
    test_taskschd_next_fire();
    if (fails) {
        printf("WAVE_1151 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1151 OK\n");
    return 0;
}
