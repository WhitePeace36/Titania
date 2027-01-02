/*
 * Task Scheduler 2.0 (taskschd.dll): CLSID_TaskScheduler and the object model around it.
 *
 * A task definition is its XML element tree (src/taskschd_model.cpp): every object that shows a part
 * of it (registration info, settings, principal, a trigger, an action, the collections) holds the tree
 * node it reads and writes, so the XML a program gets (get_XmlText, IRegisteredTask::get_Xml) is
 * always the definition, unknown elements survive a round trip, and the defaults of absent elements
 * are the schema's. Registered tasks are the XML files in the prefix's system32\Tasks; IRegisteredTask
 * reads them on every call (another process may change them). Run, Stop and the triggers are the
 * scheduler service's (src/taskschd_engine.cpp), which is started on demand.
 *
 * IDispatch goes through the taskschd type library (src/typelib/taskschd.idl; the Disp base), so scripts
 * (CreateObject("Schedule.Service")) drive the same objects by name.
 */
#include "taskschd.h"
#include "fingerprint.h"
#include "com.h"
#include "oleauto.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include "util/readdir.h"
#include "util/str_conv.h"
#include "util/time64.h"
#include "util/unwind_undo.h"
#include "util/win_id.h"
#include "util/wipe.h"
#include "util/com_cold.h"
#include "util/sysv_lock.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <new>
#include <unordered_map>

using namespace ts;

/* the part of oleaut32's ITypeLib taskschd calls; outside the anonymous namespace (CLAUDE.md: interfaces Titania calls
 * on objects implemented elsewhere must not have internal linkage) */
struct TsTypeLib : tt::IUnknown {
    virtual UINT WINAPI GetTypeInfoCount() = 0;
    virtual HRESULT WINAPI GetTypeInfo(UINT, tt::IUnknown **) = 0;
    virtual HRESULT WINAPI GetTypeInfoType(UINT, int *) = 0;
    virtual HRESULT WINAPI GetTypeInfoOfGuid(const GUID &, tt::IUnknown **) = 0;
};

namespace tt_taskschd_com {

struct SYSTEMTIME_ { WORD y, m, dow, d, h, mi, s, ms; };

struct IEnumVARIANT_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, VARIANT *v, ULONG *got) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumVARIANT_ **out) = 0;
};

struct IRegistrationInfo_ : IDispatch {
    virtual HRESULT WINAPI get_Description(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Description(BSTR v) = 0;
    virtual HRESULT WINAPI get_Author(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Author(BSTR v) = 0;
    virtual HRESULT WINAPI get_Version(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Version(BSTR v) = 0;
    virtual HRESULT WINAPI get_Date(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Date(BSTR v) = 0;
    virtual HRESULT WINAPI get_Documentation(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Documentation(BSTR v) = 0;
    virtual HRESULT WINAPI get_XmlText(BSTR *v) = 0;
    virtual HRESULT WINAPI put_XmlText(BSTR v) = 0;
    virtual HRESULT WINAPI get_URI(BSTR *v) = 0;
    virtual HRESULT WINAPI put_URI(BSTR v) = 0;
    virtual HRESULT WINAPI get_SecurityDescriptor(VARIANT *v) = 0;
    virtual HRESULT WINAPI put_SecurityDescriptor(VARIANT v) = 0;
    virtual HRESULT WINAPI get_Source(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Source(BSTR v) = 0;
};

struct IIdleSettings_ : IDispatch {
    virtual HRESULT WINAPI get_IdleDuration(BSTR *v) = 0;
    virtual HRESULT WINAPI put_IdleDuration(BSTR v) = 0;
    virtual HRESULT WINAPI get_WaitTimeout(BSTR *v) = 0;
    virtual HRESULT WINAPI put_WaitTimeout(BSTR v) = 0;
    virtual HRESULT WINAPI get_StopOnIdleEnd(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_StopOnIdleEnd(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_RestartOnIdle(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_RestartOnIdle(VARIANT_BOOL v) = 0;
};

struct INetworkSettings_ : IDispatch {
    virtual HRESULT WINAPI get_Name(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Name(BSTR v) = 0;
    virtual HRESULT WINAPI get_Id(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Id(BSTR v) = 0;
};

struct ITaskSettings_ : IDispatch {
    virtual HRESULT WINAPI get_AllowDemandStart(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_AllowDemandStart(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_RestartInterval(BSTR *v) = 0;
    virtual HRESULT WINAPI put_RestartInterval(BSTR v) = 0;
    virtual HRESULT WINAPI get_RestartCount(INT *v) = 0;
    virtual HRESULT WINAPI put_RestartCount(INT v) = 0;
    virtual HRESULT WINAPI get_MultipleInstances(int *v) = 0;
    virtual HRESULT WINAPI put_MultipleInstances(int v) = 0;
    virtual HRESULT WINAPI get_StopIfGoingOnBatteries(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_StopIfGoingOnBatteries(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_DisallowStartIfOnBatteries(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_DisallowStartIfOnBatteries(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_AllowHardTerminate(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_AllowHardTerminate(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_StartWhenAvailable(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_StartWhenAvailable(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_XmlText(BSTR *v) = 0;
    virtual HRESULT WINAPI put_XmlText(BSTR v) = 0;
    virtual HRESULT WINAPI get_RunOnlyIfNetworkAvailable(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_RunOnlyIfNetworkAvailable(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_ExecutionTimeLimit(BSTR *v) = 0;
    virtual HRESULT WINAPI put_ExecutionTimeLimit(BSTR v) = 0;
    virtual HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_Enabled(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_DeleteExpiredTaskAfter(BSTR *v) = 0;
    virtual HRESULT WINAPI put_DeleteExpiredTaskAfter(BSTR v) = 0;
    virtual HRESULT WINAPI get_Priority(INT *v) = 0;
    virtual HRESULT WINAPI put_Priority(INT v) = 0;
    virtual HRESULT WINAPI get_Compatibility(int *v) = 0;
    virtual HRESULT WINAPI put_Compatibility(int v) = 0;
    virtual HRESULT WINAPI get_Hidden(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_Hidden(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_IdleSettings(IIdleSettings_ **out) = 0;
    virtual HRESULT WINAPI put_IdleSettings(IIdleSettings_ *s) = 0;
    virtual HRESULT WINAPI get_RunOnlyIfIdle(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_RunOnlyIfIdle(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_WakeToRun(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_WakeToRun(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_NetworkSettings(INetworkSettings_ **out) = 0;
    virtual HRESULT WINAPI put_NetworkSettings(INetworkSettings_ *s) = 0;
};

struct IPrincipal_ : IDispatch {
    virtual HRESULT WINAPI get_Id(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Id(BSTR v) = 0;
    virtual HRESULT WINAPI get_DisplayName(BSTR *v) = 0;
    virtual HRESULT WINAPI put_DisplayName(BSTR v) = 0;
    virtual HRESULT WINAPI get_UserId(BSTR *v) = 0;
    virtual HRESULT WINAPI put_UserId(BSTR v) = 0;
    virtual HRESULT WINAPI get_LogonType(int *v) = 0;
    virtual HRESULT WINAPI put_LogonType(int v) = 0;
    virtual HRESULT WINAPI get_GroupId(BSTR *v) = 0;
    virtual HRESULT WINAPI put_GroupId(BSTR v) = 0;
    virtual HRESULT WINAPI get_RunLevel(int *v) = 0;
    virtual HRESULT WINAPI put_RunLevel(int v) = 0;
};

struct IRepetitionPattern_ : IDispatch {
    virtual HRESULT WINAPI get_Interval(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Interval(BSTR v) = 0;
    virtual HRESULT WINAPI get_Duration(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Duration(BSTR v) = 0;
    virtual HRESULT WINAPI get_StopAtDurationEnd(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_StopAtDurationEnd(VARIANT_BOOL v) = 0;
};

struct ITrigger_ : IDispatch {
    virtual HRESULT WINAPI get_Type(int *v) = 0;
    virtual HRESULT WINAPI get_Id(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Id(BSTR v) = 0;
    virtual HRESULT WINAPI get_Repetition(IRepetitionPattern_ **out) = 0;
    virtual HRESULT WINAPI put_Repetition(IRepetitionPattern_ *r) = 0;
    virtual HRESULT WINAPI get_ExecutionTimeLimit(BSTR *v) = 0;
    virtual HRESULT WINAPI put_ExecutionTimeLimit(BSTR v) = 0;
    virtual HRESULT WINAPI get_StartBoundary(BSTR *v) = 0;
    virtual HRESULT WINAPI put_StartBoundary(BSTR v) = 0;
    virtual HRESULT WINAPI get_EndBoundary(BSTR *v) = 0;
    virtual HRESULT WINAPI put_EndBoundary(BSTR v) = 0;
    virtual HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_Enabled(VARIANT_BOOL v) = 0;
};

struct IIdleTrigger_ : ITrigger_ {};

struct ILogonTrigger_ : ITrigger_ {
    virtual HRESULT WINAPI get_Delay(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Delay(BSTR v) = 0;
    virtual HRESULT WINAPI get_UserId(BSTR *v) = 0;
    virtual HRESULT WINAPI put_UserId(BSTR v) = 0;
};

struct ISessionStateChangeTrigger_ : ITrigger_ {
    virtual HRESULT WINAPI get_Delay(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Delay(BSTR v) = 0;
    virtual HRESULT WINAPI get_UserId(BSTR *v) = 0;
    virtual HRESULT WINAPI put_UserId(BSTR v) = 0;
    virtual HRESULT WINAPI get_StateChange(int *v) = 0;
    virtual HRESULT WINAPI put_StateChange(int v) = 0;
};

struct ITaskNamedValuePair_ : IDispatch {
    virtual HRESULT WINAPI get_Name(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Name(BSTR v) = 0;
    virtual HRESULT WINAPI get_Value(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Value(BSTR v) = 0;
};

struct ITaskNamedValueCollection_ : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *v) = 0;
    virtual HRESULT WINAPI get_Item(VARIANT index, ITaskNamedValuePair_ **out) = 0;
    virtual HRESULT WINAPI get__NewEnum(tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI Create(BSTR name, BSTR value, ITaskNamedValuePair_ **out) = 0;
    virtual HRESULT WINAPI Remove(LONG index) = 0;
    virtual HRESULT WINAPI Clear() = 0;
};

struct IEventTrigger_ : ITrigger_ {
    virtual HRESULT WINAPI get_Subscription(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Subscription(BSTR v) = 0;
    virtual HRESULT WINAPI get_Delay(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Delay(BSTR v) = 0;
    virtual HRESULT WINAPI get_ValueQueries(ITaskNamedValueCollection_ **out) = 0;
    virtual HRESULT WINAPI put_ValueQueries(ITaskNamedValueCollection_ *v) = 0;
};

struct ITimeTrigger_ : ITrigger_ {
    virtual HRESULT WINAPI get_RandomDelay(BSTR *v) = 0;
    virtual HRESULT WINAPI put_RandomDelay(BSTR v) = 0;
};

struct IDailyTrigger_ : ITrigger_ {
    virtual HRESULT WINAPI get_DaysInterval(short *v) = 0;
    virtual HRESULT WINAPI put_DaysInterval(short v) = 0;
    virtual HRESULT WINAPI get_RandomDelay(BSTR *v) = 0;
    virtual HRESULT WINAPI put_RandomDelay(BSTR v) = 0;
};

struct IWeeklyTrigger_ : ITrigger_ {
    virtual HRESULT WINAPI get_DaysOfWeek(short *v) = 0;
    virtual HRESULT WINAPI put_DaysOfWeek(short v) = 0;
    virtual HRESULT WINAPI get_WeeksInterval(short *v) = 0;
    virtual HRESULT WINAPI put_WeeksInterval(short v) = 0;
    virtual HRESULT WINAPI get_RandomDelay(BSTR *v) = 0;
    virtual HRESULT WINAPI put_RandomDelay(BSTR v) = 0;
};

struct IMonthlyTrigger_ : ITrigger_ {
    virtual HRESULT WINAPI get_DaysOfMonth(LONG *v) = 0;
    virtual HRESULT WINAPI put_DaysOfMonth(LONG v) = 0;
    virtual HRESULT WINAPI get_MonthsOfYear(short *v) = 0;
    virtual HRESULT WINAPI put_MonthsOfYear(short v) = 0;
    virtual HRESULT WINAPI get_RunOnLastDayOfMonth(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_RunOnLastDayOfMonth(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_RandomDelay(BSTR *v) = 0;
    virtual HRESULT WINAPI put_RandomDelay(BSTR v) = 0;
};

struct IMonthlyDOWTrigger_ : ITrigger_ {
    virtual HRESULT WINAPI get_DaysOfWeek(short *v) = 0;
    virtual HRESULT WINAPI put_DaysOfWeek(short v) = 0;
    virtual HRESULT WINAPI get_WeeksOfMonth(short *v) = 0;
    virtual HRESULT WINAPI put_WeeksOfMonth(short v) = 0;
    virtual HRESULT WINAPI get_MonthsOfYear(short *v) = 0;
    virtual HRESULT WINAPI put_MonthsOfYear(short v) = 0;
    virtual HRESULT WINAPI get_RunOnLastWeekOfMonth(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_RunOnLastWeekOfMonth(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI get_RandomDelay(BSTR *v) = 0;
    virtual HRESULT WINAPI put_RandomDelay(BSTR v) = 0;
};

struct IBootTrigger_ : ITrigger_ {
    virtual HRESULT WINAPI get_Delay(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Delay(BSTR v) = 0;
};

struct IRegistrationTrigger_ : ITrigger_ {
    virtual HRESULT WINAPI get_Delay(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Delay(BSTR v) = 0;
};

struct ITriggerCollection_ : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *v) = 0;
    virtual HRESULT WINAPI get_Item(LONG i, IDispatch **out) = 0;
    virtual HRESULT WINAPI get__NewEnum(tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI Create(int type, IDispatch **out) = 0;
    virtual HRESULT WINAPI Remove(VARIANT index) = 0;
    virtual HRESULT WINAPI Clear() = 0;
};

struct IAction_ : IDispatch {
    virtual HRESULT WINAPI get_Id(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Id(BSTR v) = 0;
    virtual HRESULT WINAPI get_Type(int *v) = 0;
};

struct IExecAction_ : IAction_ {
    virtual HRESULT WINAPI get_Path(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Path(BSTR v) = 0;
    virtual HRESULT WINAPI get_Arguments(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Arguments(BSTR v) = 0;
    virtual HRESULT WINAPI get_WorkingDirectory(BSTR *v) = 0;
    virtual HRESULT WINAPI put_WorkingDirectory(BSTR v) = 0;
};

struct IComHandlerAction_ : IAction_ {
    virtual HRESULT WINAPI get_ClassId(BSTR *v) = 0;
    virtual HRESULT WINAPI put_ClassId(BSTR v) = 0;
    virtual HRESULT WINAPI get_Data(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Data(BSTR v) = 0;
};

struct IActionCollection_ : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *v) = 0;
    virtual HRESULT WINAPI get_Item(LONG i, IDispatch **out) = 0;
    virtual HRESULT WINAPI get__NewEnum(tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI get_XmlText(BSTR *v) = 0;
    virtual HRESULT WINAPI put_XmlText(BSTR v) = 0;
    virtual HRESULT WINAPI Create(int type, IDispatch **out) = 0;
    virtual HRESULT WINAPI Remove(VARIANT index) = 0;
    virtual HRESULT WINAPI Clear() = 0;
    virtual HRESULT WINAPI get_Context(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Context(BSTR v) = 0;
};

struct ITaskDefinition_ : IDispatch {
    virtual HRESULT WINAPI get_RegistrationInfo(IRegistrationInfo_ **out) = 0;
    virtual HRESULT WINAPI put_RegistrationInfo(IRegistrationInfo_ *v) = 0;
    virtual HRESULT WINAPI get_Triggers(ITriggerCollection_ **out) = 0;
    virtual HRESULT WINAPI put_Triggers(ITriggerCollection_ *v) = 0;
    virtual HRESULT WINAPI get_Settings(ITaskSettings_ **out) = 0;
    virtual HRESULT WINAPI put_Settings(ITaskSettings_ *v) = 0;
    virtual HRESULT WINAPI get_Data(BSTR *v) = 0;
    virtual HRESULT WINAPI put_Data(BSTR v) = 0;
    virtual HRESULT WINAPI get_Principal(IPrincipal_ **out) = 0;
    virtual HRESULT WINAPI put_Principal(IPrincipal_ *v) = 0;
    virtual HRESULT WINAPI get_Actions(IActionCollection_ **out) = 0;
    virtual HRESULT WINAPI put_Actions(IActionCollection_ *v) = 0;
    virtual HRESULT WINAPI get_XmlText(BSTR *v) = 0;
    virtual HRESULT WINAPI put_XmlText(BSTR xml) = 0;
};

struct IRunningTask_ : IDispatch {
    virtual HRESULT WINAPI get_Name(BSTR *v) = 0;
    virtual HRESULT WINAPI get_InstanceGuid(BSTR *v) = 0;
    virtual HRESULT WINAPI get_Path(BSTR *v) = 0;
    virtual HRESULT WINAPI get_State(int *v) = 0;
    virtual HRESULT WINAPI get_CurrentAction(BSTR *v) = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Refresh() = 0;
    virtual HRESULT WINAPI get_EnginePID(DWORD *v) = 0;
};

struct IRunningTaskCollection_ : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *v) = 0;
    virtual HRESULT WINAPI get_Item(VARIANT index, IRunningTask_ **out) = 0;
    virtual HRESULT WINAPI get__NewEnum(tt::IUnknown **out) = 0;
};

struct IRegisteredTask_ : IDispatch {
    virtual HRESULT WINAPI get_Name(BSTR *v) = 0;
    virtual HRESULT WINAPI get_Path(BSTR *v) = 0;
    virtual HRESULT WINAPI get_State(int *v) = 0;
    virtual HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI put_Enabled(VARIANT_BOOL v) = 0;
    virtual HRESULT WINAPI Run(VARIANT params, IRunningTask_ **out) = 0;
    virtual HRESULT WINAPI RunEx(VARIANT params, LONG flags, LONG session, BSTR user, IRunningTask_ **out) = 0;
    virtual HRESULT WINAPI GetInstances(LONG flags, IRunningTaskCollection_ **out) = 0;
    virtual HRESULT WINAPI get_LastRunTime(DATE *v) = 0;
    virtual HRESULT WINAPI get_LastTaskResult(LONG *v) = 0;
    virtual HRESULT WINAPI get_NumberOfMissedRuns(LONG *v) = 0;
    virtual HRESULT WINAPI get_NextRunTime(DATE *v) = 0;
    virtual HRESULT WINAPI get_Definition(ITaskDefinition_ **out) = 0;
    virtual HRESULT WINAPI get_Xml(BSTR *v) = 0;
    virtual HRESULT WINAPI GetSecurityDescriptor(LONG info, BSTR *v) = 0;
    virtual HRESULT WINAPI SetSecurityDescriptor(BSTR sddl, LONG flags) = 0;
    virtual HRESULT WINAPI Stop(LONG flags) = 0;
    virtual HRESULT WINAPI GetRunTimes(const SYSTEMTIME_ *start, const SYSTEMTIME_ *end, DWORD *count, SYSTEMTIME_ **times) = 0;
};

struct IRegisteredTaskCollection_ : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *v) = 0;
    virtual HRESULT WINAPI get_Item(VARIANT index, IRegisteredTask_ **out) = 0;
    virtual HRESULT WINAPI get__NewEnum(tt::IUnknown **out) = 0;
};

struct ITaskFolderCollection_;
struct ITaskFolder_ : IDispatch {
    virtual HRESULT WINAPI get_Name(BSTR *v) = 0;
    virtual HRESULT WINAPI get_Path(BSTR *v) = 0;
    virtual HRESULT WINAPI GetFolder(BSTR name, ITaskFolder_ **out) = 0;
    virtual HRESULT WINAPI GetFolders(LONG flags, ITaskFolderCollection_ **out) = 0;
    virtual HRESULT WINAPI CreateFolder(BSTR name, VARIANT sddl, ITaskFolder_ **out) = 0;
    virtual HRESULT WINAPI DeleteFolder(BSTR name, LONG flags) = 0;
    virtual HRESULT WINAPI GetTask(BSTR name, IRegisteredTask_ **out) = 0;
    virtual HRESULT WINAPI GetTasks(LONG flags, IRegisteredTaskCollection_ **out) = 0;
    virtual HRESULT WINAPI DeleteTask(BSTR name, LONG flags) = 0;
    virtual HRESULT WINAPI RegisterTask(BSTR name, BSTR xml, LONG flags, VARIANT user, VARIANT password, int logon, VARIANT sddl, IRegisteredTask_ **out) = 0;
    virtual HRESULT WINAPI RegisterTaskDefinition(BSTR name, ITaskDefinition_ *def, LONG flags, VARIANT user, VARIANT password, int logon, VARIANT sddl, IRegisteredTask_ **out) = 0;
    virtual HRESULT WINAPI GetSecurityDescriptor(LONG info, BSTR *v) = 0;
    virtual HRESULT WINAPI SetSecurityDescriptor(BSTR sddl, LONG flags) = 0;
};

struct ITaskFolderCollection_ : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *v) = 0;
    virtual HRESULT WINAPI get_Item(VARIANT index, ITaskFolder_ **out) = 0;
    virtual HRESULT WINAPI get__NewEnum(tt::IUnknown **out) = 0;
};

struct ITaskService_ : IDispatch {
    virtual HRESULT WINAPI GetFolder(BSTR path, ITaskFolder_ **out) = 0;
    virtual HRESULT WINAPI GetRunningTasks(LONG flags, IRunningTaskCollection_ **out) = 0;
    virtual HRESULT WINAPI NewTask(DWORD flags, ITaskDefinition_ **out) = 0;
    virtual HRESULT WINAPI Connect(VARIANT srv, VARIANT usr, VARIANT dom, VARIANT pw) = 0;
    virtual HRESULT WINAPI get_Connected(VARIANT_BOOL *v) = 0;
    virtual HRESULT WINAPI get_TargetServer(BSTR *v) = 0;
    virtual HRESULT WINAPI get_ConnectedUser(BSTR *v) = 0;
    virtual HRESULT WINAPI get_ConnectedDomain(BSTR *v) = 0;
    virtual HRESULT WINAPI get_HighestVersion(DWORD *v) = 0;
};

} // namespace tt_taskschd_com

namespace {
using namespace tt_taskschd_com;

TT_GUID(LIBID_TaskScheduler_, 0xe34cb9f1, 0xc7f7, 0x424c, 0xbe, 0x29, 0x02, 0x7d, 0xcc, 0x09, 0x36, 0x3a);
TT_GUID(CLSID_TaskScheduler_, 0x0f87369f, 0xa4e5, 0x4cfc, 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd);
TT_GUID(IID_IDispatch_, 0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumVARIANT_, 0x00020404, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITaskService_, 0x2faba4c7, 0x4da9, 0x4013, 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85);
TT_GUID(IID_IRegisteredTask_, 0x9c86f320, 0xdee3, 0x4dd1, 0xb9, 0x72, 0xa3, 0x03, 0xf2, 0x6b, 0x06, 0x1e);
TT_GUID(IID_IRegisteredTaskCollection_, 0x86627eb4, 0x42a7, 0x41e4, 0xa4, 0xd9, 0xac, 0x33, 0xa7, 0x2f, 0x2d, 0x52);
TT_GUID(IID_IRegistrationInfo_, 0x416d8b73, 0xcb41, 0x4ea1, 0x80, 0x5c, 0x9b, 0xe9, 0xa5, 0xac, 0x4a, 0x74);
TT_GUID(IID_ITaskFolder_, 0x8cfac062, 0xa080, 0x4c15, 0x9a, 0x88, 0xaa, 0x7c, 0x2a, 0xf8, 0x0d, 0xfc);
TT_GUID(IID_ITaskFolderCollection_, 0x79184a66, 0x8664, 0x423f, 0x97, 0xf1, 0x63, 0x73, 0x56, 0xa5, 0xd8, 0x12);
TT_GUID(IID_ITaskDefinition_, 0xf5bc8fc5, 0x536d, 0x4f77, 0xb8, 0x52, 0xfb, 0xc1, 0x35, 0x6f, 0xde, 0xb6);
TT_GUID(IID_ITaskSettings_, 0x8fd4711d, 0x2d02, 0x4c8c, 0x87, 0xe3, 0xef, 0xf6, 0x99, 0xde, 0x12, 0x7e);
TT_GUID(IID_IIdleSettings_, 0x84594461, 0x0053, 0x4342, 0xa8, 0xfd, 0x08, 0x8f, 0xab, 0xf1, 0x1f, 0x32);
TT_GUID(IID_IRunningTask_, 0x653758fb, 0x7b9a, 0x4f1e, 0xa4, 0x71, 0xbe, 0xeb, 0x8e, 0x9b, 0x83, 0x4e);
TT_GUID(IID_IRunningTaskCollection_, 0x6a67614b, 0x6828, 0x4fec, 0xaa, 0x54, 0x6d, 0x52, 0xe8, 0xf1, 0xf2, 0xdb);
TT_GUID(IID_ITrigger_, 0x09941815, 0xea89, 0x4b5b, 0x89, 0xe0, 0x2a, 0x77, 0x38, 0x01, 0xfa, 0xc3);
TT_GUID(IID_IIdleTrigger_, 0xd537d2b0, 0x9fb3, 0x4d34, 0x97, 0x39, 0x1f, 0xf5, 0xce, 0x7b, 0x1e, 0xf3);
TT_GUID(IID_ILogonTrigger_, 0x72dade38, 0xfae4, 0x4b3e, 0xba, 0xf4, 0x5d, 0x00, 0x9a, 0xf0, 0x2b, 0x1c);
TT_GUID(IID_ISessionStateChangeTrigger_, 0x754da71b, 0x4385, 0x4475, 0x9d, 0xd9, 0x59, 0x82, 0x94, 0xfa, 0x36, 0x41);
TT_GUID(IID_ITaskNamedValuePair_, 0x39038068, 0x2b46, 0x4afd, 0x86, 0x62, 0x7b, 0xb6, 0xf8, 0x68, 0xd2, 0x21);
TT_GUID(IID_ITaskNamedValueCollection_, 0xb4ef826b, 0x63c3, 0x46e4, 0xa5, 0x04, 0xef, 0x69, 0xe4, 0xf7, 0xea, 0x4d);
TT_GUID(IID_IEventTrigger_, 0xd45b0167, 0x9653, 0x4eef, 0xb9, 0x4f, 0x07, 0x32, 0xca, 0x7a, 0xf2, 0x51);
TT_GUID(IID_ITimeTrigger_, 0xb45747e0, 0xeba7, 0x4276, 0x9f, 0x29, 0x85, 0xc5, 0xbb, 0x30, 0x00, 0x06);
TT_GUID(IID_IDailyTrigger_, 0x126c5cd8, 0xb288, 0x41d5, 0x8d, 0xbf, 0xe4, 0x91, 0x44, 0x6a, 0xdc, 0x5c);
TT_GUID(IID_IWeeklyTrigger_, 0x5038fc98, 0x82ff, 0x436d, 0x87, 0x28, 0xa5, 0x12, 0xa5, 0x7c, 0x9d, 0xc1);
TT_GUID(IID_IMonthlyTrigger_, 0x97c45ef1, 0x6b02, 0x4a1a, 0x9c, 0x0e, 0x1e, 0xbf, 0xba, 0x15, 0x00, 0xac);
TT_GUID(IID_IMonthlyDOWTrigger_, 0x77d025a3, 0x90fa, 0x43aa, 0xb5, 0x2e, 0xcd, 0xa5, 0x49, 0x9b, 0x94, 0x6a);
TT_GUID(IID_IBootTrigger_, 0x2a9c35da, 0xd357, 0x41f4, 0xbb, 0xc1, 0x20, 0x7a, 0xc1, 0xb1, 0xf3, 0xcb);
TT_GUID(IID_IRegistrationTrigger_, 0x4c8fec3a, 0xc218, 0x4e0c, 0xb2, 0x3d, 0x62, 0x90, 0x24, 0xdb, 0x91, 0xa2);
TT_GUID(IID_ITriggerCollection_, 0x85df5081, 0x1b24, 0x4f32, 0x87, 0x8a, 0xd9, 0xd1, 0x4d, 0xf4, 0xcb, 0x77);
TT_GUID(IID_IRepetitionPattern_, 0x7fb9acf1, 0x26be, 0x400e, 0x85, 0xb5, 0x29, 0x4b, 0x9c, 0x75, 0xdf, 0xd6);
TT_GUID(IID_IAction_, 0xbae54997, 0x48b1, 0x4cbe, 0x99, 0x65, 0xd6, 0xbe, 0x26, 0x3e, 0xbe, 0xa4);
TT_GUID(IID_IActionCollection_, 0x02820e19, 0x7b98, 0x4ed2, 0xb2, 0xe8, 0xfd, 0xcc, 0xce, 0xff, 0x61, 0x9b);
TT_GUID(IID_IExecAction_, 0x4c3d624d, 0xfd6b, 0x49a3, 0xb9, 0xb7, 0x09, 0xcb, 0x3c, 0xd3, 0xf0, 0x47);
TT_GUID(IID_IComHandlerAction_, 0x6d2fd252, 0x75c5, 0x4f66, 0x90, 0xba, 0x2a, 0x7d, 0x8c, 0xc3, 0x03, 0x9f);
TT_GUID(IID_INetworkSettings_, 0x9f7dea84, 0xc30b, 0x4245, 0x80, 0xb6, 0x00, 0xe9, 0xf6, 0x46, 0xf1, 0xb4);
TT_GUID(IID_IPrincipal_, 0xd98d51e5, 0xc9b4, 0x496a, 0xa9, 0xc1, 0x18, 0x98, 0x02, 0x61, 0xcf, 0x0f);

#define E_ACCESSDENIED_ ((HRESULT)0x80070005)
#ifndef DISP_E_UNKNOWNINTERFACE
#define DISP_E_UNKNOWNINTERFACE ((HRESULT)0x80020001)
#endif
#define ERR_FILE_NOT_FOUND TS_HR_WIN32(2)
#define ERR_PATH_NOT_FOUND TS_HR_WIN32(3)
#define ERR_ALREADY_EXISTS TS_HR_WIN32(183)
#define ERR_DIR_NOT_EMPTY TS_HR_WIN32(145)
#define ERR_ONLY_IF_CONNECTED TS_HR_WIN32(1251)
enum { TASK_STATE_UNKNOWN, TASK_STATE_DISABLED, TASK_STATE_QUEUED, TASK_STATE_READY, TASK_STATE_RUNNING };
const char *const DEFAULT_SDDL = "D:(A;;FA;;;BA)(A;;FA;;;SY)(A;;FRFX;;;AU)";

#define TS_FN(dll, name, ...) \
    ({ static void *tt_cached_slot_; (__VA_ARGS__)tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); })
std::string u8(const WCHAR *w) { if (!w) return ""; char *s = tt_w2u(w, -1); std::string r = s ? s : ""; free(s); return r; }
BSTR bstr(const std::string &s) { tt::U16 w(s.c_str()); return tt_SysAllocString(w.c_str()); }
template <class T> bool out_ok(T *p) { return p && tt_mem_writable(p, sizeof(*p)); }
[[gnu::noinline, gnu::noipa, gnu::used, gnu::section(".text"), gnu::no_stack_protector]]
static WINAPI bool ts_poke_u16_ms(uint16_t *dst, uint16_t val)
{
    return dst && tt_poke_copy(dst, &val, sizeof(val));
}
HRESULT out_str(const std::string &s, BSTR *out)
{
    if (!out_ok(out)) return E_POINTER;
    BSTR b = bstr(s);
    if (!b) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), b)) { tt_SysFreeString(b); return E_POINTER; }
    return S_OK;
}
bool read_bstr_u8(BSTR b, std::string *out, bool wipe = false)
{
    out->clear();
    if (!b) return true;
    if (!wipe) {
        std::u16string tmp;
        if (!tt_peek_guest_wstr(b, tmp)) return false;
        return tmp.empty() || tt_u16_to_utf8(tmp, *out);
    }
    uintptr_t a = (uintptr_t)b;
    alignas(2) WCHAR wbuf[128];
    WCHAR *buf = nullptr;
    size_t len = 0, cap = 0;
    bool ok = false;
    for (;;) {
        if (a > UINTPTR_MAX - (sizeof(WCHAR) - 1)) break;
        size_t chunk = 1;
        if ((a & 4095u) <= 4094u) {
            chunk = (4096u - (size_t)(a & 4095u)) / sizeof(WCHAR);
            if (chunk > 128u) chunk = 128u;
        }
        if (!tt_probe_peek_copy(wbuf, (const void *)a, chunk * sizeof(WCHAR))) break;
        size_t take = chunk;
        bool found_nul = false;
        for (size_t i = 0; i < chunk; i++) {
            if (wbuf[i] == 0) { take = i; found_nul = true; break; }
        }
        if (take) {
            size_t need = 0;
            if (__builtin_add_overflow(len, take, &need)) break;
            if (need > cap) {
                size_t new_cap = cap ? cap : 128u;
                while (new_cap < need) {
                    if (__builtin_mul_overflow(new_cap, (size_t)2, &new_cap)) { new_cap = need; break; }
                }
                size_t nb_bytes = 0;
                if (__builtin_mul_overflow(new_cap, sizeof(WCHAR), &nb_bytes)) break;
                WCHAR *nb = (WCHAR *)malloc(nb_bytes);
                if (!nb) break;
                if (len) {
                    memcpy(nb, buf, len * sizeof(WCHAR));
                    explicit_bzero(buf, len * sizeof(WCHAR));
                }
                free(buf);
                buf = nb;
                cap = new_cap;
            }
            memcpy(buf + len, wbuf, take * sizeof(WCHAR));
            len += take;
        }
        if (found_nul) { ok = true; break; }
        size_t adv = chunk * sizeof(WCHAR);
        if (adv > UINTPTR_MAX - a) break;
        a += adv;
    }
    explicit_bzero(wbuf, sizeof(wbuf));
    if (ok && len) ok = tt_u16_to_utf8(buf, len, *out);
    if (buf) {
        if (len) explicit_bzero(buf, len * sizeof(WCHAR));
        free(buf);
    }
    if (!ok) {
        if (out->capacity()) explicit_bzero(out->data(), out->capacity());
        out->clear();
    }
    return ok;
}
/* a VARIANT that names a string (VT_BSTR, by reference too); empty for VT_EMPTY / VT_NULL */
bool var_str(const VARIANT &in, std::string *s, bool wipe = false, bool *has_bstr = nullptr)
{
    s->clear();
    if (has_bstr) *has_bstr = false;
    VARIANT v = in;
    if (v.vt == (VT_VARIANT | VT_BYREF)) {
        if (!v.pvarVal) return true;   /* null byref VARIANT treated as omitted/empty */
        if (!tt_peek_copy(&v, v.pvarVal, sizeof(v))) return false;
        if (v.vt == (VT_VARIANT | VT_BYREF)) return false;
    }
    if (v.vt == VT_BSTR) {
        if (!v.bstrVal) return true;
        if (!read_bstr_u8(v.bstrVal, s, wipe)) return false;
        if (has_bstr) *has_bstr = true;
        return true;
    }
    if (v.vt == (VT_BSTR | VT_BYREF)) {
        if (!v.pbstrVal) return false;
        BSTR b = nullptr;
        if (!tt_peek_copy(&b, v.pbstrVal, sizeof(b))) return false;
        if (!b) return true;
        if (!read_bstr_u8(b, s, wipe)) return false;
        if (has_bstr) *has_bstr = true;
        return true;
    }
    /* a parameter a script left out (VBScript's RegisterTaskDefinition(path, def, 6, , , 3)) is VT_ERROR
     * DISP_E_PARAMNOTFOUND, as ITypeInfo::Invoke fills an optional or skipped argument: empty, as on Windows */
    if (v.vt == VT_ERROR && v.scode == (SCODE)0x80020004) return true;
    return v.vt == VT_EMPTY || v.vt == VT_NULL;
}
bool valid_sddl(const std::string &sd)
{
    if (sd.empty()) return true;
    for (unsigned char c : sd) if (c == '\r' || c == '\n' || c == '\0') return false;
    if (sd.find(':') == std::string::npos) return false;
    typedef BOOL (WINAPI *cvt_t)(const char *, DWORD, void **, ULONG *);
    cvt_t cvt = TS_FN("advapi32", "ConvertStringSecurityDescriptorToSecurityDescriptorA", cvt_t);
    if (!cvt) return false;
    void *raw = nullptr; ULONG len = 0;
    if (!cvt(sd.c_str(), 1 /* SDDL_REVISION_1 */, &raw, &len)) return false;
    if (raw) tt_LocalFree(raw);
    return true;
}
std::string new_guid(void)
{
    GUID g;
    TS_FN("ole32", "CoCreateGuid", HRESULT (WINAPI *)(GUID *))(&g);
    char b[48];
    snprintf(b, sizeof b, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g.d1, g.d2, g.d3, g.d4[0], g.d4[1], g.d4[2], g.d4[3], g.d4[4],
             g.d4[5], g.d4[6], g.d4[7]);
    return b;
}
std::string computer_name(void)
{
    WCHAR b[64]; DWORD n = 64;
    if (!TS_FN("kernel32", "GetComputerNameW", BOOL (WINAPI *)(WCHAR *, DWORD *))(b, &n)) return tt_fp::computer_name();
    return u8(b);
}

/* IDispatch of every object: the taskschd type library (TYPELIB 1 of taskschd.dll, src/typelib/taskschd.idl, registered
 * by src/registry.cpp), loaded once per process and kept; the type info of the object's interface (a dual: its dispatch
 * view) maps names to DISPIDs and Invoke to the vtable call (ITypeInfo::Invoke, what CreateStdDispatch does) */
TsTypeLib *type_lib;
HRESULT disp_typeinfo(const GUID &iid, tt::IUnknown **cache, tt::IUnknown **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    tt::IUnknown *ti = __atomic_load_n(cache, __ATOMIC_ACQUIRE);
    if (!ti) {
        TsTypeLib *tl = __atomic_load_n(&type_lib, __ATOMIC_ACQUIRE);
        if (!tl) {
            HRESULT hr = TS_FN("oleaut32", "LoadRegTypeLib", HRESULT (WINAPI *)(const GUID *, WORD, WORD, LCID, TsTypeLib **))(&LIBID_TaskScheduler_, 1, 0, 0, &tl);
            if (hr < 0) {   /* not registered (a key someone deleted): the library of the stub DLL on the search path */
                static const WCHAR dll[] = { 't', 'a', 's', 'k', 's', 'c', 'h', 'd', '.', 'd', 'l', 'l', 0 };
                hr = TS_FN("oleaut32", "LoadTypeLibEx", HRESULT (WINAPI *)(const WCHAR *, DWORD, TsTypeLib **))(dll, 2 /* REGKIND_NONE */, &tl);
            }
            if (hr < 0) return hr;
            TsTypeLib *prev = nullptr;
            if (!__atomic_compare_exchange_n(&type_lib, &prev, tl, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { { tt::AppCall app; tl->Release(); } tl = prev; }
        }
        HRESULT hr;
        { tt::AppCall app; hr = tl->GetTypeInfoOfGuid(iid, &ti); }
        if (hr < 0) return hr;
        tt::IUnknown *prev = nullptr;
        if (!__atomic_compare_exchange_n(cache, &prev, ti, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { { tt::AppCall app; ti->Release(); } ti = prev; }
    }
    { tt::AppCall app; ti->AddRef(); }
    return tt::com_publish_guest_owned(out, ti);
}
[[gnu::noinline]] HRESULT WINAPI disp_typeinfo_ms(const GUID &iid, tt::IUnknown **cache, tt::IUnknown **out)
{
    tt::IUnknown *ti = __atomic_load_n(cache, __ATOMIC_ACQUIRE);
    if (__builtin_expect(ti != nullptr, 1)) {
        { tt::AppCall app; ti->AddRef(); }
        return tt::com_publish_guest_owned(out, ti);
    }
    return disp_typeinfo(iid, cache, out);
}
template <class Self, class Base = IDispatch> struct Disp : tt::Com<Self, Base> {
    static inline tt::IUnknown *ti_cache;   /* the type info of Self::iid(), per process */
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n) return E_INVALIDARG;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), 1u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **out) override
    {
        if (!tt::com_clear(out)) return out ? E_POINTER : E_INVALIDARG;
        if (i) return DISP_E_BADINDEX;
        return disp_typeinfo_ms(Self::iid(), &ti_cache, (tt::IUnknown **)out);
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &iid, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        static const GUID null_iid{};
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
        if (!(g == null_iid)) return DISP_E_UNKNOWNINTERFACE;
        if (n && (!ids || (size_t)n > SIZE_MAX / sizeof(DISPID) || !tt_mem_writable(ids, (size_t)n * sizeof(DISPID)) ||
                  !names || (size_t)n > SIZE_MAX / sizeof(WCHAR *) || !tt_mem_readable(names, (size_t)n * sizeof(WCHAR *))))
            return E_POINTER;
        tt::CallRefs refs;
        tt::IUnknown *ti = nullptr;
        HRESULT hr = disp_typeinfo(Self::iid(), &ti_cache, &ti);
        if (hr < 0) return hr;
        refs.hold(ti, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        return TS_FN("oleaut32", "DispGetIDsOfNames", HRESULT (WINAPI *)(tt::IUnknown *, WCHAR **, UINT, DISPID *))(ti, names, n, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &iid, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        static const GUID null_iid{};
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
        if (!(g == null_iid)) return DISP_E_UNKNOWNINTERFACE;
        if ((dp && !tt_mem_readable(dp, sizeof(*dp))) ||
            (res && !tt_mem_writable(res, sizeof(*res))) ||
            (ei && !tt_mem_writable(ei, sizeof(*ei))) ||
            (argerr && !tt_mem_writable(argerr, sizeof(*argerr))))
            return E_POINTER;
        tt::CallRefs refs;
        Base *self = static_cast<Self *>(this);
        self->AddRef();
        refs.hold(self);
        tt::IUnknown *ti = nullptr;
        HRESULT hr = disp_typeinfo(Self::iid(), &ti_cache, &ti);
        if (hr < 0) return hr;
        refs.hold(ti, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        return TS_FN("oleaut32", "DispInvoke", HRESULT (WINAPI *)(void *, tt::IUnknown *, DISPID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *))(
            self, ti, id, flags, dp, res, ei, argerr);
    }
};

/* the tree part an object shows: `root` and the path of its element below it ("Settings/") */
struct PartRef { Node *root; std::string pre; };

struct PartSlot { tt::IUnknown *unk; LONG *refs; PartRef *part; };
pthread_mutex_t part_live_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<const void *, PartSlot> live_parts;

template <class T, class... Args>
T *make_part(Args &&...args)
{
    T *x = new (std::nothrow) T(std::forward<Args>(args)...);
    if (x && !x->publish()) { delete x; return nullptr; }
    return x;
}

/* an object over a part of the tree, with typed accessors for its leaves */
template <class Self, class Base = IDispatch> struct Part : Disp<Self, Base> {
    LONG own_refs_ = 1;
    PartRef p;
    Part(Node *root, const std::string &pre) { p.root = root; p.pre = pre; node_ref(root); }
    bool publish()
    {
        tt::SysvScopedLock l(part_live_lock);
        auto *key = static_cast<tt::IUnknown *>(this);
        if (live_parts.find(key) == live_parts.end() && !tt::try_hash_insert_probe(live_parts))
            return false;
        live_parts[key] = { key, &own_refs_, &p };
        return true;
    }
    void unreg()
    {
        tt::SysvScopedLock l(part_live_lock);
        live_parts.erase(static_cast<tt::IUnknown *>(this));
    }
    ~Part()
    {
        unreg();
        node_unref(p.root);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(unreg(); delete static_cast<Self *>(this));
        return (ULONG)r;
    }
    HRESULT part_qi(const GUID &iid, void **out, std::initializer_list<const GUID *> iids)
    {
        return this->qi(iid, out, iids);
    }
    std::string path(const char *leaf) const { return p.pre + leaf; }
    HRESULT gs(const char *leaf, BSTR *out)
    {
        if (!out_ok(out)) return E_POINTER;
        std::string pth = path(leaf);
        bool has = false;
        std::string text;
        {
            tt::SysvScopedLock l(tree_lock);
            if (Node *n = find(p.root, pth)) {
                if (!tt::try_str_reserve(text, n->text.size())) return E_OUTOFMEMORY;
                has = true;
                text = n->text;
            }
        }
        BSTR b = has ? bstr(text) : nullptr;
        if (has && !b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT ps(const char *leaf, BSTR v)
    {
        std::string s;
        if (v && !read_bstr_u8(v, &s)) return E_INVALIDARG;
        tt::SysvScopedLock l(tree_lock);
        if (!v) remove(p.root, path(leaf));
        else set_text(p.root, path(leaf), s);
        return S_OK;
    }
    HRESULT gb(const char *leaf, bool def, VARIANT_BOOL *out)
    {
        if (!out_ok(out)) return E_POINTER;
        bool v = def;
        {
            tt::SysvScopedLock l(tree_lock);
            if (Node *n = find(p.root, path(leaf))) parse_bool(n->text, &v);
        }
        return ts_poke_u16_ms(reinterpret_cast<uint16_t *>(out), (uint16_t)(v ? VARIANT_TRUE : VARIANT_FALSE)) ? S_OK : E_POINTER;
    }
    HRESULT pb(const char *leaf, VARIANT_BOOL v) { tt::SysvScopedLock l(tree_lock); set_text(p.root, path(leaf), v ? "true" : "false"); return S_OK; }
    template <class T> HRESULT gi(const char *leaf, int def, T *out)
    {
        if (!out_ok(out)) return E_POINTER;
        T val;
        {
            tt::SysvScopedLock l(tree_lock);
            Node *n = find(p.root, path(leaf));
            val = (T)(n ? atoi(n->text.c_str()) : def);
        }
        if constexpr (sizeof(T) == 2)
            return ts_poke_u16_ms(reinterpret_cast<uint16_t *>(out), (uint16_t)val) ? S_OK : E_POINTER;
        else
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), (uint32_t)val) ? S_OK : E_POINTER;
    }
    HRESULT pi(const char *leaf, int v) { tt::SysvScopedLock l(tree_lock); set_text(p.root, path(leaf), std::to_string(v)); return S_OK; }
    /* an enumeration: the value's index in names */
    template <class T> HRESULT ge(const char *leaf, const char *const *names, int n, int def, T *out)
    {
        if (!out_ok(out)) return E_POINTER;
        int v = def;
        {
            tt::SysvScopedLock l(tree_lock);
            if (Node *x = find(p.root, path(leaf)))
                for (int i = 0; i < n; i++) if (names[i] && x->text == names[i]) v = i;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), (uint32_t)(T)v) ? S_OK : E_POINTER;
    }
    HRESULT pe(const char *leaf, const char *const *names, int n, int v)
    {
        if (v < 0 || v >= n || !names[v]) return E_INVALIDARG;
        tt::SysvScopedLock l(tree_lock);
        set_text(p.root, path(leaf), names[v]);
        return S_OK;
    }
    /* id attributes (triggers, actions, the principal) */
    HRESULT gattr(const char *a, BSTR *out)
    {
        if (!out_ok(out)) return E_POINTER;
        bool has = false;
        std::string text;
        {
            tt::SysvScopedLock l(tree_lock);
            Node *n = p.pre.empty() ? p.root : find(p.root, p.pre.substr(0, p.pre.size() - 1));
            const std::string *v = n ? attr(n, a) : nullptr;
            if (v) { has = true; text = *v; }
        }
        BSTR b = has ? bstr(text) : nullptr;
        if (has && !b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT pattr(const char *a, BSTR v)
    {
        std::string s;
        if (v && !read_bstr_u8(v, &s)) return E_INVALIDARG;
        tt::SysvScopedLock l(tree_lock);
        Node *n = p.pre.empty() ? p.root : find(p.root, p.pre.substr(0, p.pre.size() - 1), true);
        if (!v) { for (size_t i = 0; i < n->attrs.size(); i++) if (n->attrs[i].first == a) { n->attrs.erase(n->attrs.begin() + (long)i); break; } }
        else set_attr(n, a, s);
        return S_OK;
    }
    /* a bit mask as child elements (days of the week, months, ...) */
    HRESULT gmask(const char *leaf, const char *const *names, int n, short *out)
    {
        if (!out_ok(out)) return E_POINTER;
        int m = 0;
        {
            tt::SysvScopedLock l(tree_lock);
            if (Node *x = find(p.root, path(leaf)))
                for (Node *k : x->kids)
                    for (int i = 0; i < n; i++) if (k->name == names[i] || (names[i][0] == '#' && k->name == "Day" && k->text == names[i] + 1)) m |= 1 << i;
        }
        return ts_poke_u16_ms(reinterpret_cast<uint16_t *>(out), (uint16_t)(short)m) ? S_OK : E_POINTER;
    }
    HRESULT pmask(const char *leaf, const char *const *names, int n, int m)
    {
        std::string pth = path(leaf);
        size_t cnt = 0;
        for (int i = 0; i < n; i++) if (m & (1 << i)) cnt++;
        tt::SysvScopedLock l(tree_lock);
        remove(p.root, pth);
        Node *x = find(p.root, pth, true);
        if (!x || !tt::try_vec_grow(x->kids, x->kids.size() + cnt)) return E_OUTOFMEMORY;
        for (int i = 0; i < n; i++)
            if (m & (1 << i)) {
                Node *k = node_new(names[i][0] == '#' ? "Day" : names[i]);
                if (!k) return E_OUTOFMEMORY;
                if (names[i][0] == '#') k->text = names[i] + 1;
                x->kids.push_back(k); k->parent = x;
            }
        return S_OK;
    }
    /* the XML of the part's element (a collection: the list element below the task); put_XmlText replaces it */
    std::string epath(const char *elem) const { return p.pre.empty() ? std::string(elem) : p.pre.substr(0, p.pre.size() - 1); }
    HRESULT gxml(const char *elem, BSTR *out)
    {
        if (!out_ok(out)) return E_POINTER;
        std::string xml;
        {
            tt::SysvScopedLock l(tree_lock);
            Node *n = find(p.root, epath(elem));
            xml = n ? write_xml(n, false) : "<" + std::string(elem) + " />";
        }
        BSTR b = bstr(xml);
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT pxml(const char *elem, BSTR xml)
    {
        if (!xml) return E_INVALIDARG;
        std::string xs;
        if (!read_bstr_u8(xml, &xs)) return E_INVALIDARG;
        Node *n;
        if (HRESULT hr = parse_fragment(xs, elem, &n)) return hr;
        tt::SysvScopedLock l(tree_lock);
        std::string ep = epath(elem);
        remove(p.root, ep);
        size_t sl = ep.rfind('/');
        insert(sl == std::string::npos ? p.root : find(p.root, ep.substr(0, sl), true), n);
        return S_OK;
    }
};

/* owning guard for a verified live PartRef (direct live-set lookup + CAS try_addref, never guest QI) */
struct PartGuard {
    tt::IUnknown *unk = nullptr;
    PartRef *part = nullptr;
    PartGuard() = default;
    PartGuard(tt::IUnknown *u, PartRef *p) : unk(u), part(p) {}
    PartGuard(const PartGuard &) = delete;
    PartGuard &operator=(const PartGuard &) = delete;
    PartGuard(PartGuard &&o) noexcept : unk(o.unk), part(o.part) { o.unk = nullptr; o.part = nullptr; }
    ~PartGuard() { if (unk) unk->Release(); }
    explicit operator bool() const { return part != nullptr; }
    PartRef *operator->() const { return part; }
};

PartGuard acquire_part(tt::IUnknown *u)
{
    if (!u) return {};
    tt::SysvScopedLock l(part_live_lock);
    auto it = live_parts.find(u);
    if (it == live_parts.end()) return {};
    LONG *rp = it->second.refs;
    LONG cur = __atomic_load_n(rp, __ATOMIC_ACQUIRE);
    while (cur > 0) {
        if (__atomic_compare_exchange_n(rp, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return PartGuard(it->second.unk, it->second.part);
    }
    return {};
}
/* replace the element `elem` below dst's part by a copy of src's */
WINAPI HRESULT copy_part(tt::IUnknown *src, Node *dst_root, const char *elem)
{
    if (!src) return E_POINTER;
    PartGuard sp = acquire_part(src);
    if (!sp) return E_INVALIDARG;
    {
        tt::SysvScopedLock l(tree_lock);
        std::string spath = sp->pre.empty() ? "" : sp->pre.substr(0, sp->pre.size() - 1);
        Node *from = spath.empty() ? sp->root : find(sp->root, spath);
        if (from == find(dst_root, elem)) return S_OK;   /* already this definition's */
        Node *copy = from ? node_clone(from) : node_new(strrchr(elem, '/') ? strrchr(elem, '/') + 1 : elem);
        if (!copy) return E_OUTOFMEMORY;
        remove(dst_root, elem);
        std::string pp = elem; size_t sl = pp.rfind('/');
        Node *parent = sl == std::string::npos ? dst_root : find(dst_root, pp.substr(0, sl), true);
        if (!parent) { node_unref(copy); return E_OUTOFMEMORY; }
        insert(parent, copy);
    }
    return S_OK;
}

/* ------------------------------------------------------------------ IEnumVARIANT over dispatch objects */
struct EnumVariant final : tt::Com<EnumVariant, IEnumVARIANT_> {
    LONG own_refs_ = 1;
    std::vector<IDispatch *> items;
    ULONG at = 0;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    struct AdoptTag {};
    EnumVariant(AdoptTag, std::vector<IDispatch *> &&v, ULONG start = 0) : items(std::move(v)), at(start) {}
    ~EnumVariant() { pthread_mutex_destroy(&mu_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<EnumVariant *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            while (!self->items.empty()) {
                IDispatch *i = self->items.back();
                self->items.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (i) tt::com_release_safe(i);
            }
            rearm.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    static void release_disp(void *p) { tt::com_release_safe(static_cast<IDispatch *>(p)); }
    static EnumVariant *create(const std::vector<IDispatch *> &v, ULONG start = 0)
    {
        tt::CallRefs refs;
        std::vector<IDispatch *> owned;
        if (!tt::try_vec_grow(owned, v.size())) return nullptr;
        for (auto *i : v) {
            if (!i) continue;
            if (!tt::com_addref_safe(i)) continue;
            refs.hold(i, release_disp);
            owned.push_back(i);
        }
        if (start > owned.size()) start = (ULONG)owned.size();
        auto *e = new (std::nothrow) EnumVariant(AdoptTag{}, std::move(owned), start);
        if (!e) return nullptr;
        for (auto *i : e->items) refs.give(i);
        return e;
    }
    static EnumVariant *adopt(std::vector<IDispatch *> &v)
    {
        auto *e = new (std::nothrow) EnumVariant(AdoptTag{}, std::move(v));
        if (!e) {
            for (auto *i : v) release_disp(i);
            v.clear();
        }
        return e;
    }
    struct StagedVars {
        std::vector<VARIANT> vars;
        static void cleanup(void *p)
        {
            auto *s = static_cast<StagedVars *>(p);
            if (!s) return;
            tt::UnwindUndo retry(s, cleanup);
            while (!s->vars.empty()) {
                VARIANT elem = s->vars.back();
                s->vars.pop_back();
                if (elem.vt == VT_DISPATCH && elem.pdispVal)
                    tt::com_release_safe(elem.pdispVal);
            }
            retry.end();
            delete s;
        }
    };
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumVARIANT_ }); }
    HRESULT WINAPI Next(ULONG n, VARIANT *v, ULONG *got) override
    {
        if (got && !tt_mem_writable(got, sizeof(*got))) return E_POINTER;
        bool at_eof = false, null_v = false;
        ULONG base = 0, todo = 0;
        {
            tt::SysvScopedLock l(mu_);
            if (at >= items.size()) {
                at_eof = true;
            } else if (!v) {
                /* Win11 taskschd:scheduler parity: Next(n, NULL) advances cursor before returning E_POINTER. */
                ULONG adv = n < (ULONG)(items.size() - at) ? n : (ULONG)(items.size() - at);
                at += adv;
                null_v = true;
            } else {
                base = at;
                ULONG avail = (ULONG)(items.size() - base);
                todo = n < avail ? n : avail;
            }
        }
        if (at_eof) {
            ULONG z = 0;
            if (got && !tt_probe_poke_copy(got, &z, sizeof z)) return E_POINTER;
            return n == 0 ? S_OK : S_FALSE;
        }
        if (null_v) {
            ULONG z = 0;
            if (got) (void)tt_probe_poke_copy(got, &z, sizeof z);
            return E_POINTER;
        }
        if (todo == 0) {
            ULONG z = 0;
            if (got && !tt_probe_poke_copy(got, &z, sizeof z)) return E_POINTER;
            return S_OK;
        }
        if (!tt_probe_write_array(v, todo, sizeof(VARIANT))) return E_POINTER;
        ULONG probed = todo;
        {
            tt::SysvScopedLock l(mu_);
            if (at >= items.size()) {
                at_eof = true;
            } else {
                base = at;
                ULONG avail = (ULONG)(items.size() - base);
                todo = n < avail ? n : avail;
                at = base + todo;
            }
        }
        if (at_eof) {
            ULONG z = 0;
            if (got && !tt_probe_poke_copy(got, &z, sizeof z)) return E_POINTER;
            return S_FALSE;
        }
        if (todo > probed && !tt_probe_write_array(v, todo, sizeof(VARIANT))) {
            tt::SysvScopedLock l(mu_);
            if (at == base + todo) at = base;
            return E_POINTER;
        }
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        auto *staged = new (std::nothrow) StagedVars();
        if (!staged || !tt::try_vec_grow(staged->vars, todo)) {
            delete staged;
            tt::SysvScopedLock l(mu_);
            if (at == base + todo) at = base;
            return E_OUTOFMEMORY;
        }
        tt::UnwindUndo staged_u(staged, StagedVars::cleanup);
        for (ULONG i = 0; i < todo; ++i) {
            IDispatch *d = items[base + i];
            if (!tt::com_addref_safe(d)) break;
            VARIANT elem;
            tt_VariantInit(&elem);
            elem.vt = VT_DISPATCH;
            elem.pdispVal = d;
            staged->vars.push_back(elem);
        }
        ULONG k = (ULONG)staged->vars.size();
        if (k < todo) {
            tt::SysvScopedLock l(mu_);
            if (at == base + todo) at = base + k;
        }
        size_t vbytes = (size_t)k * sizeof(VARIANT);
        if ((k && !tt_probe_write_array(v, k, sizeof(VARIANT))) ||
            (got && !tt_mem_writable(got, sizeof(*got)))) {
            { tt::SysvScopedLock l(mu_); if (at == base + k) at = base; }
            staged_u.end();
            StagedVars::cleanup(staged);
            return E_POINTER;
        }
        if (got && !tt_probe_poke_copy(got, &k, sizeof k)) {
            { tt::SysvScopedLock l(mu_); if (at == base + k) at = base; }
            staged_u.end();
            StagedVars::cleanup(staged);
            return E_POINTER;
        }
        if (k && !tt_probe_poke_copy(v, staged->vars.data(), vbytes)) {
            if (got) { ULONG z = 0; (void)tt_probe_poke_copy(got, &z, sizeof z); }
            { tt::SysvScopedLock l(mu_); if (at == base + k) at = base; }
            staged_u.end();
            StagedVars::cleanup(staged);
            return E_POINTER;
        }
        staged_u.end();
        delete staged;
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        tt::ScopedLock l(mu_);
        ULONG left = at < items.size() ? (ULONG)(items.size() - at) : 0;
        if (n > left) { at = (ULONG)items.size(); return S_FALSE; }
        at += n;
        return S_OK;
    }
    HRESULT WINAPI Reset() override
    {
        tt::ScopedLock l(mu_);
        at = 0;
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumVARIANT_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        ULONG cur_at;
        { tt::SysvScopedLock l(mu_); cur_at = at; }
        auto *c = EnumVariant::create(items, cur_at);
        return tt::com_publish_owned(out, c);
    }
};

template <class T> using TsSelfPin = tt::SelfPin<T>;

/* Coerce a non-BSTR collection index to 1-based LONG via VariantChangeType (may invoke guest IDispatch::Invoke). */
HRESULT index_of_i4(const VARIANT &v, LONG *i)
{
    *i = 0;
    VARIANT t; tt_VariantInit(&t);
    if (tt_VariantChangeType(&t, &v, 0, VT_I4) < 0) return E_INVALIDARG;
    *i = t.lVal;
    return S_OK;
}
template <class Item, class I> HRESULT enum_of(const std::vector<Item *> &items, tt::IUnknown **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    std::vector<IDispatch *> d(items.begin(), items.end());
    EnumVariant *e = EnumVariant::create(d);
    return tt::com_publish_owned(out, e);
}

/* ------------------------------------------------------------------ definition parts */
const char *const MI_NAMES[] = { "Parallel", "Queue", "IgnoreNew", "StopExisting" };
const char *const LOGON_NAMES[] = { "None", "Password", "S4U", "InteractiveToken", "Group", "ServiceAccount", "InteractiveTokenOrPassword" };
const char *const RUNLEVEL_NAMES[] = { "LeastPrivilege", "HighestAvailable" };
const char *const DAY_NAMES[] = { "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday" };
const char *const MONTH_NAMES[] = { "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December" };
const char *const DOM_NAMES[] = { "#1", "#2", "#3", "#4", "#5", "#6", "#7", "#8", "#9", "#10", "#11", "#12", "#13", "#14", "#15", "#16",
                                   "#17", "#18", "#19", "#20", "#21", "#22", "#23", "#24", "#25", "#26", "#27", "#28", "#29", "#30", "#31" };
const char *const WEEK_NAMES[] = { "Week1", "Week2", "Week3", "Week4" };   /* <Week>1</Week> in the XML: see MonthlyDOW */

struct RegistrationInfo final : Part<RegistrationInfo, IRegistrationInfo_> {
    static const GUID &iid() { return IID_IRegistrationInfo_; }
    using Part::Part;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return part_qi(iid, out, { &IID_IDispatch_, &IID_IRegistrationInfo_ }); }
    HRESULT WINAPI get_Description(BSTR *v) override { return gs("Description", v); }
    HRESULT WINAPI put_Description(BSTR v) override { return ps("Description", v); }
    HRESULT WINAPI get_Author(BSTR *v) override { return gs("Author", v); }
    HRESULT WINAPI put_Author(BSTR v) override { return ps("Author", v); }
    HRESULT WINAPI get_Version(BSTR *v) override { return gs("Version", v); }
    HRESULT WINAPI put_Version(BSTR v) override { return ps("Version", v); }
    HRESULT WINAPI get_Date(BSTR *v) override { return gs("Date", v); }
    HRESULT WINAPI put_Date(BSTR v) override { return ps("Date", v); }
    HRESULT WINAPI get_Documentation(BSTR *v) override { return gs("Documentation", v); }
    HRESULT WINAPI put_Documentation(BSTR v) override { return ps("Documentation", v); }
    HRESULT WINAPI get_XmlText(BSTR *v) override { return gxml("RegistrationInfo", v); }
    HRESULT WINAPI put_XmlText(BSTR v) override { return pxml("RegistrationInfo", v); }
    HRESULT WINAPI get_URI(BSTR *v) override { return gs("URI", v); }
    HRESULT WINAPI put_URI(BSTR v) override { return ps("URI", v); }
    HRESULT WINAPI get_SecurityDescriptor(VARIANT *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        BSTR s = nullptr;
        HRESULT hr = gs("SecurityDescriptor", &s);
        if (hr < 0) return hr;
        VARIANT tmp; tt_VariantInit(&tmp);
        if (s) { tmp.vt = VT_BSTR; tmp.bstrVal = s; }
        if (!tt_poke_copy(v, &tmp, sizeof tmp)) { tt_SysFreeString(s); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI put_SecurityDescriptor(VARIANT v) override
    {
        std::string s;
        if (!var_str(v, &s)) return E_INVALIDARG;
        tt::SysvScopedLock l(tree_lock);
        if (s.empty()) remove(p.root, path("SecurityDescriptor")); else set_text(p.root, path("SecurityDescriptor"), s);
        return S_OK;
    }
    HRESULT WINAPI get_Source(BSTR *v) override { return gs("Source", v); }
    HRESULT WINAPI put_Source(BSTR v) override { return ps("Source", v); }
};

struct IdleSettings final : Part<IdleSettings, IIdleSettings_> {
    static const GUID &iid() { return IID_IIdleSettings_; }
    using Part::Part;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return part_qi(iid, out, { &IID_IDispatch_, &IID_IIdleSettings_ }); }
    HRESULT gsd(const char *leaf, const char *def, BSTR *out)
    {
        if (!out_ok(out)) return E_POINTER;
        BSTR b = nullptr;
        HRESULT hr = gs(leaf, &b);
        if (!hr && !b) {
            b = bstr(def);
            if (!b) return E_OUTOFMEMORY;
        }
        if (!hr && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), b)) { tt_SysFreeString(b); return E_POINTER; }
        return hr;
    }
    HRESULT WINAPI get_IdleDuration(BSTR *v) override { return gsd("Duration", "PT10M", v); }
    HRESULT WINAPI put_IdleDuration(BSTR v) override { return ps("Duration", v); }
    HRESULT WINAPI get_WaitTimeout(BSTR *v) override { return gsd("WaitTimeout", "PT1H", v); }
    HRESULT WINAPI put_WaitTimeout(BSTR v) override { return ps("WaitTimeout", v); }
    HRESULT WINAPI get_StopOnIdleEnd(VARIANT_BOOL *v) override { return gb("StopOnIdleEnd", true, v); }
    HRESULT WINAPI put_StopOnIdleEnd(VARIANT_BOOL v) override { return pb("StopOnIdleEnd", v); }
    HRESULT WINAPI get_RestartOnIdle(VARIANT_BOOL *v) override { return gb("RestartOnIdle", false, v); }
    HRESULT WINAPI put_RestartOnIdle(VARIANT_BOOL v) override { return pb("RestartOnIdle", v); }
};

struct NetworkSettings final : Part<NetworkSettings, INetworkSettings_> {
    static const GUID &iid() { return IID_INetworkSettings_; }
    using Part::Part;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return part_qi(iid, out, { &IID_IDispatch_, &IID_INetworkSettings_ }); }
    HRESULT WINAPI get_Name(BSTR *v) override { return gs("Name", v); }
    HRESULT WINAPI put_Name(BSTR v) override { return ps("Name", v); }
    HRESULT WINAPI get_Id(BSTR *v) override { return gs("Id", v); }
    HRESULT WINAPI put_Id(BSTR v) override { return ps("Id", v); }
};

struct TaskSettings final : Part<TaskSettings, ITaskSettings_> {
    static const GUID &iid() { return IID_ITaskSettings_; }
    using Part::Part;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return part_qi(iid, out, { &IID_IDispatch_, &IID_ITaskSettings_ }); }
    HRESULT WINAPI get_AllowDemandStart(VARIANT_BOOL *v) override { return gb("AllowStartOnDemand", true, v); }
    HRESULT WINAPI put_AllowDemandStart(VARIANT_BOOL v) override { return pb("AllowStartOnDemand", v); }
    HRESULT WINAPI get_RestartInterval(BSTR *v) override { return gs("RestartOnFailure/Interval", v); }
    HRESULT WINAPI put_RestartInterval(BSTR v) override { return ps("RestartOnFailure/Interval", v); }
    HRESULT WINAPI get_RestartCount(INT *v) override { return gi("RestartOnFailure/Count", 0, v); }
    HRESULT WINAPI put_RestartCount(INT v) override { return pi("RestartOnFailure/Count", v); }
    HRESULT WINAPI get_MultipleInstances(int *v) override { return ge("MultipleInstancesPolicy", MI_NAMES, 4, 2, v); }
    HRESULT WINAPI put_MultipleInstances(int v) override { return pe("MultipleInstancesPolicy", MI_NAMES, 4, v); }
    HRESULT WINAPI get_StopIfGoingOnBatteries(VARIANT_BOOL *v) override { return gb("StopIfGoingOnBatteries", true, v); }
    HRESULT WINAPI put_StopIfGoingOnBatteries(VARIANT_BOOL v) override { return pb("StopIfGoingOnBatteries", v); }
    HRESULT WINAPI get_DisallowStartIfOnBatteries(VARIANT_BOOL *v) override { return gb("DisallowStartIfOnBatteries", true, v); }
    HRESULT WINAPI put_DisallowStartIfOnBatteries(VARIANT_BOOL v) override { return pb("DisallowStartIfOnBatteries", v); }
    HRESULT WINAPI get_AllowHardTerminate(VARIANT_BOOL *v) override { return gb("AllowHardTerminate", true, v); }
    HRESULT WINAPI put_AllowHardTerminate(VARIANT_BOOL v) override { return pb("AllowHardTerminate", v); }
    HRESULT WINAPI get_StartWhenAvailable(VARIANT_BOOL *v) override { return gb("StartWhenAvailable", false, v); }
    HRESULT WINAPI put_StartWhenAvailable(VARIANT_BOOL v) override { return pb("StartWhenAvailable", v); }
    HRESULT WINAPI get_XmlText(BSTR *v) override { return gxml("Settings", v); }
    HRESULT WINAPI put_XmlText(BSTR v) override { return pxml("Settings", v); }
    HRESULT WINAPI get_RunOnlyIfNetworkAvailable(VARIANT_BOOL *v) override { return gb("RunOnlyIfNetworkAvailable", false, v); }
    HRESULT WINAPI put_RunOnlyIfNetworkAvailable(VARIANT_BOOL v) override { return pb("RunOnlyIfNetworkAvailable", v); }
    HRESULT WINAPI get_ExecutionTimeLimit(BSTR *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        BSTR b = nullptr;
        HRESULT hr = gs("ExecutionTimeLimit", &b);
        if (!hr && !b) {
            b = bstr("PT72H");
            if (!b) return E_OUTOFMEMORY;
        }
        if (!hr && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(v), b)) { tt_SysFreeString(b); return E_POINTER; }
        return hr;
    }
    HRESULT WINAPI put_ExecutionTimeLimit(BSTR v) override { return ps("ExecutionTimeLimit", v); }
    HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) override { return gb("Enabled", true, v); }
    HRESULT WINAPI put_Enabled(VARIANT_BOOL v) override { return pb("Enabled", v); }
    HRESULT WINAPI get_DeleteExpiredTaskAfter(BSTR *v) override { return gs("DeleteExpiredTaskAfter", v); }
    HRESULT WINAPI put_DeleteExpiredTaskAfter(BSTR v) override { return ps("DeleteExpiredTaskAfter", v); }
    HRESULT WINAPI get_Priority(INT *v) override { return gi("Priority", 7, v); }
    HRESULT WINAPI put_Priority(INT v) override { if (v < 0 || v > 10) return E_INVALIDARG; return pi("Priority", v); }
    HRESULT WINAPI get_Compatibility(int *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        int val;
        {
            tt::SysvScopedLock l(tree_lock);
            const std::string *ver = attr(p.root, "version");
            val = ver && ver->size() == 3 && (*ver)[0] == '1' ? (*ver)[2] - '0' : 2;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)val) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI put_Compatibility(int v) override
    {
        if (v < 0 || v > 6) return E_INVALIDARG;
        tt::SysvScopedLock l(tree_lock);
        set_attr(p.root, "version", "1." + std::to_string(v));
        return S_OK;
    }
    HRESULT WINAPI get_Hidden(VARIANT_BOOL *v) override { return gb("Hidden", false, v); }
    HRESULT WINAPI put_Hidden(VARIANT_BOOL v) override { return pb("Hidden", v); }
    HRESULT WINAPI get_IdleSettings(IIdleSettings_ **out) override { if (!tt::com_clear(out)) return E_POINTER; return tt::com_publish_owned(out, make_part<IdleSettings>(p.root, "Settings/IdleSettings/")); }
    HRESULT WINAPI put_IdleSettings(IIdleSettings_ *s) override { return copy_part(s, p.root, "Settings/IdleSettings"); }
    HRESULT WINAPI get_RunOnlyIfIdle(VARIANT_BOOL *v) override { return gb("RunOnlyIfIdle", false, v); }
    HRESULT WINAPI put_RunOnlyIfIdle(VARIANT_BOOL v) override { return pb("RunOnlyIfIdle", v); }
    HRESULT WINAPI get_WakeToRun(VARIANT_BOOL *v) override { return gb("WakeToRun", false, v); }
    HRESULT WINAPI put_WakeToRun(VARIANT_BOOL v) override { return pb("WakeToRun", v); }
    HRESULT WINAPI get_NetworkSettings(INetworkSettings_ **out) override { if (!tt::com_clear(out)) return E_POINTER; return tt::com_publish_owned(out, make_part<NetworkSettings>(p.root, "Settings/NetworkSettings/")); }
    HRESULT WINAPI put_NetworkSettings(INetworkSettings_ *s) override { return copy_part(s, p.root, "Settings/NetworkSettings"); }
};

struct Principal final : Part<Principal, IPrincipal_> {
    static const GUID &iid() { return IID_IPrincipal_; }
    using Part::Part;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return part_qi(iid, out, { &IID_IDispatch_, &IID_IPrincipal_ }); }
    HRESULT WINAPI get_Id(BSTR *v) override { return gattr("id", v); }
    HRESULT WINAPI put_Id(BSTR v) override { return pattr("id", v); }
    HRESULT WINAPI get_DisplayName(BSTR *v) override { return gs("DisplayName", v); }
    HRESULT WINAPI put_DisplayName(BSTR v) override { return ps("DisplayName", v); }
    HRESULT WINAPI get_UserId(BSTR *v) override { return gs("UserId", v); }
    HRESULT WINAPI put_UserId(BSTR v) override { return ps("UserId", v); }
    HRESULT WINAPI get_LogonType(int *v) override { return ge("LogonType", LOGON_NAMES, 7, 0, v); }
    HRESULT WINAPI put_LogonType(int v) override { return pe("LogonType", LOGON_NAMES, 7, v); }
    HRESULT WINAPI get_GroupId(BSTR *v) override { return gs("GroupId", v); }
    HRESULT WINAPI put_GroupId(BSTR v) override { return ps("GroupId", v); }
    HRESULT WINAPI get_RunLevel(int *v) override { return ge("RunLevel", RUNLEVEL_NAMES, 2, 0, v); }
    HRESULT WINAPI put_RunLevel(int v) override { return pe("RunLevel", RUNLEVEL_NAMES, 2, v); }
};

struct RepetitionPattern final : Part<RepetitionPattern, IRepetitionPattern_> {
    static const GUID &iid() { return IID_IRepetitionPattern_; }
    using Part::Part;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return part_qi(iid, out, { &IID_IDispatch_, &IID_IRepetitionPattern_ }); }
    HRESULT WINAPI get_Interval(BSTR *v) override { return gs("Interval", v); }
    HRESULT WINAPI put_Interval(BSTR v) override { return ps("Interval", v); }
    HRESULT WINAPI get_Duration(BSTR *v) override { return gs("Duration", v); }
    HRESULT WINAPI put_Duration(BSTR v) override { return ps("Duration", v); }
    HRESULT WINAPI get_StopAtDurationEnd(VARIANT_BOOL *v) override { return gb("StopAtDurationEnd", false, v); }
    HRESULT WINAPI put_StopAtDurationEnd(VARIANT_BOOL v) override { return pb("StopAtDurationEnd", v); }
};

/* ---- triggers: the element is the part's root ---- */
template <class Self, class Base> struct TriggerT : Part<Self, Base> {
    TriggerT(Node *n) : Part<Self, Base>(n, "") {}
    HRESULT tqi(const GUID &iid, void **out, const GUID *own) { return this->part_qi(iid, out, { &IID_IDispatch_, &IID_ITrigger_, own }); }
    HRESULT WINAPI get_Type(int *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        int t;
        {
            tt::SysvScopedLock l(tree_lock);
            t = trigger_type(this->p.root);
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)t) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_Id(BSTR *v) override { return this->gattr("id", v); }
    HRESULT WINAPI put_Id(BSTR v) override { return this->pattr("id", v); }
    HRESULT WINAPI get_Repetition(IRepetitionPattern_ **out) override { if (!out || !tt::com_clear(out)) return E_POINTER; return tt::com_publish_owned(out, make_part<RepetitionPattern>(this->p.root, "Repetition/")); }
    HRESULT WINAPI put_Repetition(IRepetitionPattern_ *r) override { return copy_part(r, this->p.root, "Repetition"); }
    HRESULT WINAPI get_ExecutionTimeLimit(BSTR *v) override { return this->gs("ExecutionTimeLimit", v); }
    HRESULT WINAPI put_ExecutionTimeLimit(BSTR v) override { return this->ps("ExecutionTimeLimit", v); }
    HRESULT WINAPI get_StartBoundary(BSTR *v) override { return this->gs("StartBoundary", v); }
    HRESULT WINAPI put_StartBoundary(BSTR v) override { return this->ps("StartBoundary", v); }
    HRESULT WINAPI get_EndBoundary(BSTR *v) override { return this->gs("EndBoundary", v); }
    HRESULT WINAPI put_EndBoundary(BSTR v) override { return this->ps("EndBoundary", v); }
    HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) override { return this->gb("Enabled", true, v); }
    HRESULT WINAPI put_Enabled(VARIANT_BOOL v) override { return this->pb("Enabled", v); }
};
#define DELAY_PROPS \
    HRESULT WINAPI get_Delay(BSTR *v) override { return gs("Delay", v); } \
    HRESULT WINAPI put_Delay(BSTR v) override { return ps("Delay", v); }
#define RANDOM_PROPS \
    HRESULT WINAPI get_RandomDelay(BSTR *v) override { return gs("RandomDelay", v); } \
    HRESULT WINAPI put_RandomDelay(BSTR v) override { return ps("RandomDelay", v); }
struct IdleTrigger final : TriggerT<IdleTrigger, IIdleTrigger_> {
    static const GUID &iid() { return IID_IIdleTrigger_; }
    using TriggerT::TriggerT;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return tqi(iid, out, &IID_IIdleTrigger_); }
};
struct LogonTrigger final : TriggerT<LogonTrigger, ILogonTrigger_> {
    static const GUID &iid() { return IID_ILogonTrigger_; }
    using TriggerT::TriggerT;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return tqi(iid, out, &IID_ILogonTrigger_); }
    DELAY_PROPS
    HRESULT WINAPI get_UserId(BSTR *v) override { return gs("UserId", v); }
    HRESULT WINAPI put_UserId(BSTR v) override { return ps("UserId", v); }
};
struct SessionTrigger final : TriggerT<SessionTrigger, ISessionStateChangeTrigger_> {
    static const GUID &iid() { return IID_ISessionStateChangeTrigger_; }
    using TriggerT::TriggerT;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return tqi(iid, out, &IID_ISessionStateChangeTrigger_); }
    DELAY_PROPS
    HRESULT WINAPI get_UserId(BSTR *v) override { return gs("UserId", v); }
    HRESULT WINAPI put_UserId(BSTR v) override { return ps("UserId", v); }
    HRESULT WINAPI get_StateChange(int *v) override
    {
        static const char *const n[] = { nullptr, "ConsoleConnect", "ConsoleDisconnect", "RemoteConnect", "RemoteDisconnect", nullptr, nullptr,
                                         "SessionLock", "SessionUnlock" };
        return ge("StateChange", n, 9, 0, v);
    }
    HRESULT WINAPI put_StateChange(int v) override
    {
        static const char *const n[] = { nullptr, "ConsoleConnect", "ConsoleDisconnect", "RemoteConnect", "RemoteDisconnect", nullptr, nullptr,
                                         "SessionLock", "SessionUnlock" };
        return pe("StateChange", n, 9, v);
    }
};
struct TaskNamedValuePair final : Part<TaskNamedValuePair, ITaskNamedValuePair_> {
    static const GUID &iid() { return IID_ITaskNamedValuePair_; }
    TaskNamedValuePair(Node *n) : Part(n, "") {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return part_qi(iid, out, { &IID_IDispatch_, &IID_ITaskNamedValuePair_ }); }
    HRESULT WINAPI get_Name(BSTR *v) override { return gattr("name", v); }
    HRESULT WINAPI put_Name(BSTR v) override { return pattr("name", v); }
    HRESULT WINAPI get_Value(BSTR *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        std::string s;
        { tt::SysvScopedLock l(tree_lock); s = p.root->text; }
        BSTR b = bstr(s);
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(v), b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI put_Value(BSTR v) override
    {
        std::string s;
        if (v && !read_bstr_u8(v, &s)) return E_INVALIDARG;
        tt::SysvScopedLock l(tree_lock);
        p.root->text = std::move(s);
        return S_OK;
    }
};

struct TaskNamedValueCollection final : Part<TaskNamedValueCollection, ITaskNamedValueCollection_> {
    static const GUID &iid() { return IID_ITaskNamedValueCollection_; }
    TaskNamedValueCollection(Node *n) : Part(n, "") {}   /* root: EventTrigger; items under root/ValueQueries */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return part_qi(iid, out, { &IID_IDispatch_, &IID_ITaskNamedValueCollection_ }); }
    HRESULT WINAPI get_Count(LONG *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        LONG cnt = 0;
        {
            tt::SysvScopedLock l(tree_lock);
            Node *q = find(p.root, "ValueQueries");
            cnt = q ? (LONG)q->kids.size() : 0;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_Item(VARIANT index, ITaskNamedValuePair_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        TsSelfPin<TaskNamedValueCollection> self_pin(this);
        LONG i = 0;
        if (index_of_i4(index, &i) || i < 1) return E_INVALIDARG;
        TaskNamedValuePair *item = nullptr;
        {
            tt::SysvScopedLock l(tree_lock);
            Node *q = find(p.root, "ValueQueries");
            if (!q || (size_t)i > q->kids.size()) return E_INVALIDARG;
            item = make_part<TaskNamedValuePair>(q->kids[(size_t)i - 1]);
        }
        return tt::com_publish_owned(out, item);
    }
    HRESULT WINAPI get__NewEnum(tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        std::vector<IDispatch *> v;
        bool oom = false;
        {
            tt::SysvScopedLock l(tree_lock);
            if (Node *q = find(p.root, "ValueQueries")) {
                if (!tt::try_vec_grow(v, q->kids.size())) {
                    oom = true;
                } else {
                    for (Node *k : q->kids) {
                        TaskNamedValuePair *it = make_part<TaskNamedValuePair>(k);
                        if (!it) { oom = true; break; }
                        v.push_back(it);
                    }
                }
            }
        }
        if (oom) {
            for (IDispatch *d : v) d->Release();
            return E_OUTOFMEMORY;
        }
        return tt::com_publish_owned(out, EnumVariant::adopt(v));
    }
    HRESULT WINAPI Create(BSTR name, BSTR value, ITaskNamedValuePair_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        std::string nm, vl;
        if ((name && !read_bstr_u8(name, &nm)) || (value && !read_bstr_u8(value, &vl))) return E_INVALIDARG;
        if (nm.empty()) return E_INVALIDARG;
        TaskNamedValuePair *item = nullptr;
        Node *entry = nullptr;
        {
            tt::SysvScopedLock l(tree_lock);
            Node *q = find(p.root, "ValueQueries", true);
            if (!q) return E_OUTOFMEMORY;
            entry = node_new("Value");
            if (!entry) return E_OUTOFMEMORY;
            set_attr(entry, "name", nm);
            entry->text = vl;
            insert(q, entry);
            item = make_part<TaskNamedValuePair>(entry);
            if (!item) { detach(entry); return E_OUTOFMEMORY; }
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<ITaskNamedValuePair_ *>(item))) {
            { tt::SysvScopedLock l(tree_lock); detach(entry); }
            item->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI Remove(LONG index) override
    {
        if (index < 1) return E_INVALIDARG;
        tt::SysvScopedLock l(tree_lock);
        Node *q = find(p.root, "ValueQueries");
        if (!q || (size_t)index > q->kids.size()) return E_INVALIDARG;
        detach(q->kids[(size_t)index - 1]);
        if (q->kids.empty()) detach(q);
        return S_OK;
    }
    HRESULT WINAPI Clear() override
    {
        tt::SysvScopedLock l(tree_lock);
        if (Node *q = find(p.root, "ValueQueries")) detach(q);
        return S_OK;
    }
};

struct EventTrigger final : TriggerT<EventTrigger, IEventTrigger_> {
    static const GUID &iid() { return IID_IEventTrigger_; }
    using TriggerT::TriggerT;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return tqi(iid, out, &IID_IEventTrigger_); }
    HRESULT WINAPI get_Subscription(BSTR *v) override { return gs("Subscription", v); }
    HRESULT WINAPI put_Subscription(BSTR v) override { return ps("Subscription", v); }
    DELAY_PROPS
    HRESULT WINAPI get_ValueQueries(ITaskNamedValueCollection_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        TaskNamedValueCollection *c = nullptr;
        { tt::SysvScopedLock l(tree_lock); c = make_part<TaskNamedValueCollection>(p.root); }
        return tt::com_publish_owned(out, c);
    }
    HRESULT WINAPI put_ValueQueries(ITaskNamedValueCollection_ *coll) override
    {
        if (!coll) {
            tt::SysvScopedLock l(tree_lock);
            if (Node *q = find(p.root, "ValueQueries")) detach(q);
            return S_OK;
        }
        if (!tt_probe_com_iface(coll, 13, true)) return E_INVALIDARG;
        tt::SelfPin<EventTrigger> self_pin(this);
        tt::BoxVec<std::pair<std::string, std::string>> pairs_b;
        if (!pairs_b.v) return E_OUTOFMEMORY;
        auto &pairs = *pairs_b.v;
        LONG cnt = 0;
        HRESULT hr;
        { tt::AppCall app; hr = coll->get_Count(&cnt); }
        if (hr < 0) return hr;
        for (LONG i = 1; i <= cnt; i++) {
            VARIANT idx{}; idx.vt = VT_I4; idx.lVal = i;
            ITaskNamedValuePair_ *pr = nullptr;
            { tt::AppCall app; hr = coll->get_Item(idx, &pr); }
            if (hr < 0 || !pr) return hr < 0 ? hr : E_FAIL;
            tt::CallRefs refs;
            refs.hold(pr, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
            if (!tt_probe_com_iface(pr, 11, true)) return E_INVALIDARG;
            BSTR bn = nullptr, bv = nullptr;
            { tt::AppCall app; hr = pr->get_Name(&bn); }
            if (bn) refs.hold(bn, [](void *x) { tt_SysFreeString((BSTR)x); });
            if (hr >= 0) { tt::AppCall app; hr = pr->get_Value(&bv); }
            if (bv) refs.hold(bv, [](void *x) { tt_SysFreeString((BSTR)x); });
            std::string sn, sv;
            bool ok = hr >= 0 && (!bn || read_bstr_u8(bn, &sn)) && (!bv || read_bstr_u8(bv, &sv));
            if (!ok) return hr < 0 ? hr : E_INVALIDARG;
            if (!tt::try_vec_grow(pairs, pairs.size() + 1)) return E_OUTOFMEMORY;
            pairs.emplace_back(std::move(sn), std::move(sv));
        }
        {
            tt::SysvScopedLock l(tree_lock);
            if (Node *q = find(p.root, "ValueQueries")) detach(q);
            if (!pairs.empty()) {
                Node *q = find(p.root, "ValueQueries", true);
                if (!q) return E_OUTOFMEMORY;
                for (const auto &kv : pairs) {
                    Node *entry = node_new("Value");
                    if (!entry) return E_OUTOFMEMORY;
                    set_attr(entry, "name", kv.first);
                    entry->text = kv.second;
                    insert(q, entry);
                }
            }
        }
        return S_OK;
    }
};
struct TimeTrigger final : TriggerT<TimeTrigger, ITimeTrigger_> {
    static const GUID &iid() { return IID_ITimeTrigger_; }
    using TriggerT::TriggerT;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return tqi(iid, out, &IID_ITimeTrigger_); }
    RANDOM_PROPS
};
struct DailyTrigger final : TriggerT<DailyTrigger, IDailyTrigger_> {
    static const GUID &iid() { return IID_IDailyTrigger_; }
    using TriggerT::TriggerT;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return tqi(iid, out, &IID_IDailyTrigger_); }
    HRESULT WINAPI get_DaysInterval(short *v) override { return gi("ScheduleByDay/DaysInterval", 1, v); }
    HRESULT WINAPI put_DaysInterval(short v) override { if (v <= 0) return E_INVALIDARG; return pi("ScheduleByDay/DaysInterval", v); }
    RANDOM_PROPS
};
struct WeeklyTrigger final : TriggerT<WeeklyTrigger, IWeeklyTrigger_> {
    static const GUID &iid() { return IID_IWeeklyTrigger_; }
    using TriggerT::TriggerT;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return tqi(iid, out, &IID_IWeeklyTrigger_); }
    HRESULT WINAPI get_DaysOfWeek(short *v) override { return gmask("ScheduleByWeek/DaysOfWeek", DAY_NAMES, 7, v); }
    HRESULT WINAPI put_DaysOfWeek(short v) override { return pmask("ScheduleByWeek/DaysOfWeek", DAY_NAMES, 7, v); }
    HRESULT WINAPI get_WeeksInterval(short *v) override { return gi("ScheduleByWeek/WeeksInterval", 1, v); }
    HRESULT WINAPI put_WeeksInterval(short v) override { if (v <= 0) return E_INVALIDARG; return pi("ScheduleByWeek/WeeksInterval", v); }
    RANDOM_PROPS
};
struct MonthlyTrigger final : TriggerT<MonthlyTrigger, IMonthlyTrigger_> {
    static const GUID &iid() { return IID_IMonthlyTrigger_; }
    using TriggerT::TriggerT;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return tqi(iid, out, &IID_IMonthlyTrigger_); }
    HRESULT WINAPI get_DaysOfMonth(LONG *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        int m = 0;
        {
            tt::SysvScopedLock l(tree_lock);
            if (Node *x = find(p.root, "ScheduleByMonth/DaysOfMonth"))
                for (Node *k : x->kids) { int d = atoi(k->text.c_str()); if (d >= 1 && d <= 31) m |= 1 << (d - 1); }
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)m) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI put_DaysOfMonth(LONG v) override { return pmask("ScheduleByMonth/DaysOfMonth", DOM_NAMES, 31, v); }
    HRESULT WINAPI get_MonthsOfYear(short *v) override { return gmask("ScheduleByMonth/Months", MONTH_NAMES, 12, v); }
    HRESULT WINAPI put_MonthsOfYear(short v) override { return pmask("ScheduleByMonth/Months", MONTH_NAMES, 12, v); }
    HRESULT WINAPI get_RunOnLastDayOfMonth(VARIANT_BOOL *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        bool last = false;
        {
            tt::SysvScopedLock l(tree_lock);
            if (Node *x = find(p.root, "ScheduleByMonth/DaysOfMonth")) for (Node *k : x->kids) if (k->text == "Last") last = true;
        }
        return ts_poke_u16_ms(reinterpret_cast<uint16_t *>(v), (uint16_t)(last ? VARIANT_TRUE : VARIANT_FALSE)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI put_RunOnLastDayOfMonth(VARIANT_BOOL v) override
    {
        tt::SysvScopedLock l(tree_lock);
        Node *x = find(p.root, "ScheduleByMonth/DaysOfMonth", true);
        if (!x) return E_OUTOFMEMORY;
        if (v && !tt::try_vec_grow(x->kids, x->kids.size() + 1)) return E_OUTOFMEMORY;
        for (size_t i = 0; i < x->kids.size(); i++) if (x->kids[i]->text == "Last") { detach(x->kids[i]); break; }
        if (v) { Node *k = node_new("Day"); if (!k) return E_OUTOFMEMORY; k->text = "Last"; x->kids.push_back(k); k->parent = x; }
        return S_OK;
    }
    RANDOM_PROPS
};
struct MonthlyDOWTrigger final : TriggerT<MonthlyDOWTrigger, IMonthlyDOWTrigger_> {
    static const GUID &iid() { return IID_IMonthlyDOWTrigger_; }
    using TriggerT::TriggerT;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return tqi(iid, out, &IID_IMonthlyDOWTrigger_); }
    HRESULT WINAPI get_DaysOfWeek(short *v) override { return gmask("ScheduleByMonthDayOfWeek/DaysOfWeek", DAY_NAMES, 7, v); }
    HRESULT WINAPI put_DaysOfWeek(short v) override { return pmask("ScheduleByMonthDayOfWeek/DaysOfWeek", DAY_NAMES, 7, v); }
    /* <Weeks><Week>1</Week>...</Weeks> */
    HRESULT WINAPI get_WeeksOfMonth(short *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        int m = 0;
        {
            tt::SysvScopedLock l(tree_lock);
            if (Node *x = find(p.root, "ScheduleByMonthDayOfWeek/Weeks")) for (Node *k : x->kids) { int w = atoi(k->text.c_str()); if (w >= 1 && w <= 4) m |= 1 << (w - 1); }
        }
        return ts_poke_u16_ms(reinterpret_cast<uint16_t *>(v), (uint16_t)(short)m) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI put_WeeksOfMonth(short v) override
    {
        tt::SysvScopedLock l(tree_lock);
        Node *x = find(p.root, "ScheduleByMonthDayOfWeek/Weeks", true);
        if (!x) return E_OUTOFMEMORY;
        size_t add_n = 0;
        for (int w = 0; w < 4; w++) if (v & (1 << w)) add_n++;
        if (add_n && !tt::try_vec_grow(x->kids, x->kids.size() + add_n)) return E_OUTOFMEMORY;
        for (size_t i = x->kids.size(); i-- > 0;) if (x->kids[i]->text != "Last") detach(x->kids[i]);
        size_t pos = 0;
        for (int w = 0; w < 4; w++) if (v & (1 << w)) {
            Node *k = node_new("Week");
            if (!k) return E_OUTOFMEMORY;
            char wb[2] = { (char)('1' + w), '\0' };
            k->text = wb;
            x->kids.insert(x->kids.begin() + (ptrdiff_t)pos++, k);
            k->parent = x;
        }
        return S_OK;
    }
    HRESULT WINAPI get_MonthsOfYear(short *v) override { return gmask("ScheduleByMonthDayOfWeek/Months", MONTH_NAMES, 12, v); }
    HRESULT WINAPI put_MonthsOfYear(short v) override { return pmask("ScheduleByMonthDayOfWeek/Months", MONTH_NAMES, 12, v); }
    HRESULT WINAPI get_RunOnLastWeekOfMonth(VARIANT_BOOL *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        bool last = false;
        {
            tt::SysvScopedLock l(tree_lock);
            if (Node *x = find(p.root, "ScheduleByMonthDayOfWeek/Weeks")) for (Node *k : x->kids) if (k->text == "Last") last = true;
        }
        return ts_poke_u16_ms(reinterpret_cast<uint16_t *>(v), (uint16_t)(last ? VARIANT_TRUE : VARIANT_FALSE)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI put_RunOnLastWeekOfMonth(VARIANT_BOOL v) override
    {
        tt::SysvScopedLock l(tree_lock);
        Node *x = find(p.root, "ScheduleByMonthDayOfWeek/Weeks", true);
        if (!x) return E_OUTOFMEMORY;
        if (v && !tt::try_vec_grow(x->kids, x->kids.size() + 1)) return E_OUTOFMEMORY;
        for (size_t i = 0; i < x->kids.size(); i++) if (x->kids[i]->text == "Last") { detach(x->kids[i]); break; }
        if (v) { Node *k = node_new("Week"); if (!k) return E_OUTOFMEMORY; k->text = "Last"; x->kids.push_back(k); k->parent = x; }
        return S_OK;
    }
    RANDOM_PROPS
};
struct BootTrigger final : TriggerT<BootTrigger, IBootTrigger_> {
    static const GUID &iid() { return IID_IBootTrigger_; }
    using TriggerT::TriggerT;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return tqi(iid, out, &IID_IBootTrigger_); }
    DELAY_PROPS
};
struct RegistrationTrigger final : TriggerT<RegistrationTrigger, IRegistrationTrigger_> {
    static const GUID &iid() { return IID_IRegistrationTrigger_; }
    using TriggerT::TriggerT;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return tqi(iid, out, &IID_IRegistrationTrigger_); }
    DELAY_PROPS
};
IDispatch *wrap_trigger(Node *n)
{
    switch (trigger_type(n)) {
    case TT_TIME: return make_part<TimeTrigger>(n);
    case TT_DAILY: return make_part<DailyTrigger>(n);
    case TT_WEEKLY: return make_part<WeeklyTrigger>(n);
    case TT_MONTHLY: return make_part<MonthlyTrigger>(n);
    case TT_MONTHLYDOW: return make_part<MonthlyDOWTrigger>(n);
    case TT_IDLE: return make_part<IdleTrigger>(n);
    case TT_REGISTRATION: return make_part<RegistrationTrigger>(n);
    case TT_BOOT: return make_part<BootTrigger>(n);
    case TT_LOGON: return make_part<LogonTrigger>(n);
    case TT_SESSION: return make_part<SessionTrigger>(n);
    case TT_EVENT: return make_part<EventTrigger>(n);
    default: return make_part<IdleTrigger>(n);   /* an unknown kind: the base interface (custom triggers) */
    }
}

/* the element of a numbered or id-named child of `list` (1-based, as the collections count) */
Node *nth_parsed(Node *list, LONG i, const std::string &name, size_t *pos)
{
    if (!list) return nullptr;
    for (size_t k = 0; k < list->kids.size(); k++) {
        if (name.empty() ? (LONG)k + 1 == i : (attr(list->kids[k], "id") && *attr(list->kids[k], "id") == name)) { if (pos) *pos = k; return list->kids[k]; }
    }
    return nullptr;
}

struct TriggerCollection final : Part<TriggerCollection, ITriggerCollection_> {
    static const GUID &iid() { return IID_ITriggerCollection_; }
    using Part::Part;   /* root: the task; the list is root/Triggers */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return part_qi(iid, out, { &IID_IDispatch_, &IID_ITriggerCollection_ }); }
    HRESULT WINAPI get_Count(LONG *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        LONG cnt = 0;
        {
            tt::SysvScopedLock l(tree_lock);
            Node *t = find(p.root, "Triggers");
            cnt = t ? (LONG)t->kids.size() : 0;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_Item(LONG i, IDispatch **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (i < 1) return E_INVALIDARG;
        IDispatch *item = nullptr;
        {
            tt::SysvScopedLock l(tree_lock);
            Node *t = find(p.root, "Triggers");
            if (!t || (size_t)i > t->kids.size()) return E_FAIL;
            item = wrap_trigger(t->kids[(size_t)i - 1]);
        }
        return tt::com_publish_owned(out, item);
    }
    HRESULT WINAPI get__NewEnum(tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        std::vector<IDispatch *> v;
        bool oom = false;
        {
            tt::SysvScopedLock l(tree_lock);
            if (Node *t = find(p.root, "Triggers")) {
                if (!tt::try_vec_grow(v, t->kids.size())) {
                    oom = true;
                } else {
                    for (Node *k : t->kids) {
                        IDispatch *w = wrap_trigger(k);
                        if (!w) { oom = true; break; }
                        v.push_back(w);
                    }
                }
            }
        }
        if (oom) {
            for (IDispatch *d : v) d->Release();
            return E_OUTOFMEMORY;
        }
        return tt::com_publish_owned(out, EnumVariant::adopt(v));
    }
    HRESULT WINAPI Create(int type, IDispatch **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        const char *name; const char *sched = nullptr;
        switch (type) {
        case TT_EVENT: name = "EventTrigger"; break;
        case TT_TIME: name = "TimeTrigger"; break;
        case TT_DAILY: name = "CalendarTrigger"; sched = "ScheduleByDay"; break;
        case TT_WEEKLY: name = "CalendarTrigger"; sched = "ScheduleByWeek"; break;
        case TT_MONTHLY: name = "CalendarTrigger"; sched = "ScheduleByMonth"; break;
        case TT_MONTHLYDOW: name = "CalendarTrigger"; sched = "ScheduleByMonthDayOfWeek"; break;
        case TT_IDLE: name = "IdleTrigger"; break;
        case TT_REGISTRATION: name = "RegistrationTrigger"; break;
        case TT_BOOT: name = "BootTrigger"; break;
        case TT_LOGON: name = "LogonTrigger"; break;
        case TT_SESSION: name = "SessionStateChangeTrigger"; break;
        default: return E_INVALIDARG;
        }
        IDispatch *item = nullptr;
        Node *n = nullptr;
        {
            tt::SysvScopedLock l(tree_lock);
            n = node_new(name);
            if (!n) return E_OUTOFMEMORY;
            if (sched) {
                Node *s = find(n, sched, true);
                if (!s) { node_unref(n); return E_OUTOFMEMORY; }
                if (type == TT_DAILY) set_text(s, "DaysInterval", "1");
                if (type == TT_WEEKLY) set_text(s, "WeeksInterval", "1");
            }
            Node *trigs = find(p.root, "Triggers", true);
            if (!trigs) { node_unref(n); return E_OUTOFMEMORY; }
            insert(trigs, n);
            item = wrap_trigger(n);
            if (!item) { detach(n); return E_OUTOFMEMORY; }
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), item)) { { tt::SysvScopedLock l(tree_lock); detach(n); } item->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI Remove(VARIANT index) override
    {
        TsSelfPin<TriggerCollection> self_pin(this);
        LONG idx = 0;
        if (index.vt != VT_BSTR && index_of_i4(index, &idx)) return E_INVALIDARG;
        std::string name;
        if (index.vt == VT_BSTR && !read_bstr_u8(index.bstrVal, &name)) return E_INVALIDARG;
        tt::SysvScopedLock l(tree_lock);
        Node *n = nth_parsed(find(p.root, "Triggers"), idx, name, nullptr);
        if (!n) return E_INVALIDARG;
        detach(n);
        return S_OK;
    }
    HRESULT WINAPI Clear() override { tt::SysvScopedLock l(tree_lock); if (Node *t = find(p.root, "Triggers")) while (!t->kids.empty()) detach(t->kids.back()); return S_OK; }
};

/* ---- actions ---- */
enum { ACTION_EXEC = 0, ACTION_COM = 5, ACTION_EMAIL = 6, ACTION_MESSAGE = 7 };
int action_type(const Node *n) { return n->name == "Exec" ? ACTION_EXEC : n->name == "ComHandler" ? ACTION_COM : n->name == "SendEmail" ? ACTION_EMAIL : ACTION_MESSAGE; }
template <class Self, class Base> struct ActionT : Part<Self, Base> {
    ActionT(Node *n) : Part<Self, Base>(n, "") {}
    HRESULT WINAPI get_Id(BSTR *v) override { return this->gattr("id", v); }
    HRESULT WINAPI put_Id(BSTR v) override { return this->pattr("id", v); }
    HRESULT WINAPI get_Type(int *v) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)action_type(this->p.root)) ? S_OK : E_POINTER; }
};
struct ExecAction final : ActionT<ExecAction, IExecAction_> {
    static const GUID &iid() { return IID_IExecAction_; }
    using ActionT::ActionT;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return part_qi(iid, out, { &IID_IDispatch_, &IID_IAction_, &IID_IExecAction_ }); }
    HRESULT WINAPI get_Path(BSTR *v) override { return gs("Command", v); }
    HRESULT WINAPI put_Path(BSTR v) override { return ps("Command", v); }
    HRESULT WINAPI get_Arguments(BSTR *v) override { return gs("Arguments", v); }
    HRESULT WINAPI put_Arguments(BSTR v) override { return ps("Arguments", v); }
    HRESULT WINAPI get_WorkingDirectory(BSTR *v) override { return gs("WorkingDirectory", v); }
    HRESULT WINAPI put_WorkingDirectory(BSTR v) override { return ps("WorkingDirectory", v); }
};
struct ComHandlerAction final : ActionT<ComHandlerAction, IComHandlerAction_> {
    static const GUID &iid() { return IID_IComHandlerAction_; }
    using ActionT::ActionT;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return part_qi(iid, out, { &IID_IDispatch_, &IID_IAction_, &IID_IComHandlerAction_ }); }
    HRESULT WINAPI get_ClassId(BSTR *v) override { return gs("ClassId", v); }
    HRESULT WINAPI put_ClassId(BSTR v) override { return ps("ClassId", v); }
    HRESULT WINAPI get_Data(BSTR *v) override { return gs("Data", v); }
    HRESULT WINAPI put_Data(BSTR v) override { return ps("Data", v); }
};
/* SendEmail / ShowMessage (deprecated since Windows 8): kept in the XML, the base interface only */
struct OtherAction final : ActionT<OtherAction, IAction_> {
    static const GUID &iid() { return IID_IAction_; }
    using ActionT::ActionT;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return part_qi(iid, out, { &IID_IDispatch_, &IID_IAction_ }); }
};
IDispatch *wrap_action(Node *n)
{
    int t = action_type(n);
    if (t == ACTION_EXEC) return make_part<ExecAction>(n);
    if (t == ACTION_COM) return make_part<ComHandlerAction>(n);
    return make_part<OtherAction>(n);
}

struct ActionCollection final : Part<ActionCollection, IActionCollection_> {
    static const GUID &iid() { return IID_IActionCollection_; }
    using Part::Part;   /* root: the task; the list is root/Actions */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return part_qi(iid, out, { &IID_IDispatch_, &IID_IActionCollection_ }); }
    HRESULT WINAPI get_Count(LONG *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        LONG cnt = 0;
        {
            tt::SysvScopedLock l(tree_lock);
            Node *t = find(p.root, "Actions");
            cnt = t ? (LONG)t->kids.size() : 0;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_Item(LONG i, IDispatch **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (i < 1) return E_INVALIDARG;
        IDispatch *item = nullptr;
        {
            tt::SysvScopedLock l(tree_lock);
            Node *t = find(p.root, "Actions");
            if (!t || (size_t)i > t->kids.size()) return E_FAIL;
            item = wrap_action(t->kids[(size_t)i - 1]);
        }
        return tt::com_publish_owned(out, item);
    }
    HRESULT WINAPI get__NewEnum(tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        std::vector<IDispatch *> v;
        bool oom = false;
        {
            tt::SysvScopedLock l(tree_lock);
            if (Node *t = find(p.root, "Actions")) {
                if (!tt::try_vec_grow(v, t->kids.size())) {
                    oom = true;
                } else {
                    for (Node *k : t->kids) {
                        IDispatch *w = wrap_action(k);
                        if (!w) { oom = true; break; }
                        v.push_back(w);
                    }
                }
            }
        }
        if (oom) {
            for (IDispatch *d : v) d->Release();
            return E_OUTOFMEMORY;
        }
        return tt::com_publish_owned(out, EnumVariant::adopt(v));
    }
    HRESULT WINAPI get_XmlText(BSTR *v) override { return gxml("Actions", v); }
    HRESULT WINAPI put_XmlText(BSTR v) override { return pxml("Actions", v); }
    HRESULT WINAPI Create(int type, IDispatch **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        const char *name = type == ACTION_EXEC ? "Exec" : type == ACTION_COM ? "ComHandler" : type == ACTION_EMAIL ? "SendEmail" : type == ACTION_MESSAGE ? "ShowMessage" : nullptr;
        if (!name) return E_INVALIDARG;
        IDispatch *item = nullptr;
        Node *n = nullptr;
        bool too_many = false;
        {
            tt::SysvScopedLock l(tree_lock);
            Node *list = find(p.root, "Actions", true);
            if (!list) return E_OUTOFMEMORY;
            if (list->kids.size() >= 32) {
                too_many = true;
            } else {
                if (!tt::try_vec_grow(list->kids, list->kids.size() + 1)) return E_OUTOFMEMORY;
                n = node_new(name);
                if (!n) return E_OUTOFMEMORY;
                list->kids.push_back(n); n->parent = list;
                item = wrap_action(n);
                if (!item) { detach(n); return E_OUTOFMEMORY; }
            }
        }
        if (too_many) return (HRESULT)0x8004131D;   /* SCHED_E_TOO_MANY_NODES */
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), item)) { { tt::SysvScopedLock l(tree_lock); detach(n); } item->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI Remove(VARIANT index) override
    {
        TsSelfPin<ActionCollection> self_pin(this);
        LONG idx = 0;
        if (index.vt != VT_BSTR && index_of_i4(index, &idx)) return E_INVALIDARG;
        std::string name;
        if (index.vt == VT_BSTR && !read_bstr_u8(index.bstrVal, &name)) return E_INVALIDARG;
        tt::SysvScopedLock l(tree_lock);
        Node *n = nth_parsed(find(p.root, "Actions"), idx, name, nullptr);
        if (!n) return E_INVALIDARG;
        detach(n);
        return S_OK;
    }
    HRESULT WINAPI Clear() override { tt::SysvScopedLock l(tree_lock); if (Node *t = find(p.root, "Actions")) while (!t->kids.empty()) detach(t->kids.back()); return S_OK; }
    /* the Context attribute of <Actions> */
    HRESULT WINAPI get_Context(BSTR *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        bool has = false;
        std::string text;
        {
            tt::SysvScopedLock l(tree_lock);
            Node *a = find(p.root, "Actions");
            const std::string *c = a ? attr(a, "Context") : nullptr;
            if (c) { has = true; text = *c; }
        }
        BSTR b = has ? bstr(text) : nullptr;
        if (has && !b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(v), b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI put_Context(BSTR v) override
    {
        std::string s;
        if (v && !read_bstr_u8(v, &s)) return E_INVALIDARG;
        tt::SysvScopedLock l(tree_lock);
        Node *a = find(p.root, "Actions", true);
        if (!a) return E_OUTOFMEMORY;
        if (!v) { for (size_t i = 0; i < a->attrs.size(); i++) if (a->attrs[i].first == "Context") { a->attrs.erase(a->attrs.begin() + (long)i); break; } }
        else set_attr(a, "Context", s);
        return S_OK;
    }
};

/* ------------------------------------------------------------------ ITaskDefinition */
Node *new_task_tree(void)
{
    Node *t = node_new("Task");
    if (!t) return nullptr;
    set_attr(t, "version", "1.2");
    set_attr(t, "xmlns", TASK_NS);
    find(t, "RegistrationInfo", true);
    find(t, "Triggers", true);
    find(t, "Settings", true);
    set_attr(find(t, "Actions", true), "Context", "Author");
    return t;
}

struct TaskDefinition final : Part<TaskDefinition, ITaskDefinition_> {
    static const GUID &iid() { return IID_ITaskDefinition_; }
    TriggerCollection *triggers_ = nullptr;
    explicit TaskDefinition(Node *task) : Part(task, "") { node_unref(task); }   /* adopts the tree's reference */
    ~TaskDefinition() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<TaskDefinition *>(p);
        if (!self || tt_unwind_ending) return;
        self->unreg();
        {
            tt::UnwindUndo rearm(self, destroy);
            if (TriggerCollection *tc = self->triggers_) {
                self->triggers_ = nullptr;
                tt::com_release_safe(tc);
            }
            rearm.end();
        }
        delete self;
    }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&this->own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return part_qi(iid, out, { &IID_IDispatch_, &IID_ITaskDefinition_ }); }
    HRESULT WINAPI get_RegistrationInfo(IRegistrationInfo_ **out) override { if (!tt::com_clear(out)) return E_POINTER; return tt::com_publish_owned(out, make_part<RegistrationInfo>(p.root, "RegistrationInfo/")); }
    HRESULT WINAPI put_RegistrationInfo(IRegistrationInfo_ *v) override { return copy_part(v, p.root, "RegistrationInfo"); }
    HRESULT WINAPI get_Triggers(ITriggerCollection_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        TriggerCollection *tc = nullptr;
        {
            tt::SysvScopedLock l(tree_lock);
            if (!triggers_) triggers_ = make_part<TriggerCollection>(p.root, "");
            tc = triggers_;
        }
        if (!tc) return E_OUTOFMEMORY;
        return tt::com_publish(out, static_cast<ITriggerCollection_ *>(tc), tc);
    }
    HRESULT WINAPI put_Triggers(ITriggerCollection_ *v) override
    {
        if (!v) return E_POINTER;
        PartGuard sp = acquire_part(v);
        if (!sp) return E_INVALIDARG;
        if (sp->root == p.root) return S_OK;
        {
            tt::SysvScopedLock l(tree_lock);
            Node *from = find(sp->root, "Triggers");
            Node *copy = from ? node_clone(from) : node_new("Triggers");
            if (!copy) return E_OUTOFMEMORY;
            remove(p.root, "Triggers");
            insert(p.root, copy);
        }
        return S_OK;
    }
    HRESULT WINAPI get_Settings(ITaskSettings_ **out) override { if (!tt::com_clear(out)) return E_POINTER; return tt::com_publish_owned(out, make_part<TaskSettings>(p.root, "Settings/")); }
    HRESULT WINAPI put_Settings(ITaskSettings_ *v) override { return copy_part(v, p.root, "Settings"); }
    HRESULT WINAPI get_Data(BSTR *v) override { return gs("Data", v); }
    HRESULT WINAPI put_Data(BSTR v) override { return ps("Data", v); }
    HRESULT WINAPI get_Principal(IPrincipal_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        return tt::com_publish_owned(out, make_part<Principal>(p.root, "Principals/Principal/"));
    }
    HRESULT WINAPI put_Principal(IPrincipal_ *v) override { return copy_part(v, p.root, "Principals/Principal"); }
    HRESULT WINAPI get_Actions(IActionCollection_ **out) override { if (!tt::com_clear(out)) return E_POINTER; return tt::com_publish_owned(out, make_part<ActionCollection>(p.root, "")); }
    HRESULT WINAPI put_Actions(IActionCollection_ *v) override
    {
        if (!v) return E_POINTER;
        PartGuard sp = acquire_part(v);
        if (!sp) return E_INVALIDARG;
        if (sp->root == p.root) return S_OK;
        {
            tt::SysvScopedLock l(tree_lock);
            Node *from = find(sp->root, "Actions");
            Node *copy = from ? node_clone(from) : node_new("Actions");
            if (!copy) return E_OUTOFMEMORY;
            remove(p.root, "Actions");
            insert(p.root, copy);
        }
        return S_OK;
    }
    HRESULT WINAPI get_XmlText(BSTR *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        std::string xml;
        {
            tt::SysvScopedLock l(tree_lock);
            xml = write_xml(p.root);
        }
        BSTR b = bstr(xml);
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(v), b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI put_XmlText(BSTR xml) override
    {
        if (!xml) return E_INVALIDARG;
        std::string xs;
        if (!read_bstr_u8(xml, &xs)) return E_INVALIDARG;
        Node *n;
        if (HRESULT hr = parse_task(xs, &n)) return hr;
        tt::SysvScopedLock l(tree_lock);
        /* the tree's root stays (the parts of this definition hold it); its content is replaced */
        for (Node *k : p.root->kids) { k->parent = nullptr; node_unref(k); }
        p.root->kids.swap(n->kids);
        for (Node *k : p.root->kids) k->parent = p.root;
        p.root->attrs = std::move(n->attrs); p.root->text = std::move(n->text);
        node_unref(n);
        return S_OK;
    }
};

/* ------------------------------------------------------------------ running tasks */
struct RunningTask final : Disp<RunningTask, IRunningTask_> {
    static const GUID &iid() { return IID_IRunningTask_; }
    Instance in;
    explicit RunningTask(const Instance &i) : in(i) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IRunningTask_ }); }
    bool live() { for (auto &i : instances(in.path)) if (i.guid == in.guid) { in = i; return true; } return false; }
    HRESULT WINAPI get_Name(BSTR *v) override { size_t s = in.path.rfind('\\'); return out_str(in.path.substr(s + 1), v); }
    HRESULT WINAPI get_InstanceGuid(BSTR *v) override { return out_str(in.guid, v); }
    HRESULT WINAPI get_Path(BSTR *v) override { return out_str(in.path, v); }
    HRESULT WINAPI get_State(int *v) override { if (!out_ok(v)) return E_POINTER; return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)(live() ? TASK_STATE_RUNNING : TASK_STATE_READY)) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_CurrentAction(BSTR *v) override { return out_str(in.action, v); }
    HRESULT WINAPI Stop() override
    {
        if (!live()) return SCHED_E_TASK_NOT_RUNNING;
        std::string r = request("stopi\t" + in.guid, false);
        return r.empty() ? SCHED_E_SERVICE_NOT_RUNNING : r.compare(0, 2, "ok") ? (HRESULT)strtoul(r.c_str() + 4, nullptr, 16) : S_OK;
    }
    HRESULT WINAPI Refresh() override { return live() ? S_OK : SCHED_E_TASK_NOT_RUNNING; }
    HRESULT WINAPI get_EnginePID(DWORD *v) override { return tt::com_poke_u32_ms(v, tt_win_id(in.pid)) ? S_OK : E_POINTER; }
};
struct RunningTaskCollection final : Disp<RunningTaskCollection, IRunningTaskCollection_> {
    static const GUID &iid() { return IID_IRunningTaskCollection_; }
    LONG own_refs_ = 1;
    std::vector<RunningTask *> items;
    RunningTaskCollection() = default;
    static RunningTaskCollection *create(const std::vector<Instance> &v)
    {
        RunningTaskCollection *c = new (std::nothrow) RunningTaskCollection();
        if (!c) return nullptr;
        for (auto &i : v) {
            RunningTask *rt = new (std::nothrow) RunningTask(i);
            if (!rt) { { tt::AppCall app; c->Release(); } return nullptr; }
            c->items.push_back(rt);
        }
        return c;
    }
    ~RunningTaskCollection() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<RunningTaskCollection *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            while (!self->items.empty()) {
                RunningTask *i = self->items.back();
                self->items.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (i) tt::com_release_safe(i);
            }
            rearm.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IRunningTaskCollection_ }); }
    HRESULT WINAPI get_Count(LONG *v) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)items.size()) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_Item(VARIANT index, IRunningTask_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        TsSelfPin<RunningTaskCollection> self_pin(this);
        LONG i = 0;
        if (index.vt == VT_BSTR || index_of_i4(index, &i) || i < 1 || (size_t)i > items.size()) return E_INVALIDARG;
        IRunningTask_ *it = items[(size_t)i - 1];
        return tt::com_publish(out, it);
    }
    HRESULT WINAPI get__NewEnum(tt::IUnknown **out) override { return enum_of<RunningTask, IDispatch>(items, out); }
};

/* ------------------------------------------------------------------ registered tasks */
struct TaskFolder;
struct RegisteredTask final : Disp<RegisteredTask, IRegisteredTask_> {
    static const GUID &iid() { return IID_IRegisteredTask_; }
    std::vector<std::string> parts;
    explicit RegisteredTask(const std::vector<std::string> &p) : parts(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IRegisteredTask_ }); }
    std::string path() const { return join_path(parts); }
    HRESULT load(Node **out, std::string *host = nullptr)
    {
        std::vector<std::string> pp = parts; bool dir;
        std::string h = host_path(pp, &dir);
        if (h.empty() || dir) return ERR_FILE_NOT_FOUND;
        if (host) *host = h;
        return load_task(h, out);
    }
    bool enabled(Node *t) { bool on = true; if (Node *e = find(t, "Settings/Enabled")) parse_bool(e->text, &on); return on; }
    HRESULT WINAPI get_Name(BSTR *v) override { return out_str(parts.back(), v); }
    HRESULT WINAPI get_Path(BSTR *v) override { return out_str(path(), v); }
    HRESULT WINAPI get_State(int *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        Node *t;
        if (HRESULT hr = load(&t)) { (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)TASK_STATE_UNKNOWN); return hr; }
        int st = !enabled(t) ? TASK_STATE_DISABLED : !instances(path()).empty() ? TASK_STATE_RUNNING : TASK_STATE_READY;
        node_unref(t);
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)st) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        Node *t;
        if (HRESULT hr = load(&t)) return hr;
        VARIANT_BOOL vb = enabled(t) ? VARIANT_TRUE : VARIANT_FALSE;
        node_unref(t);
        return ts_poke_u16_ms(reinterpret_cast<uint16_t *>(v), (uint16_t)vb) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI put_Enabled(VARIANT_BOOL v) override
    {
        Node *t; std::string h;
        if (HRESULT hr = load(&t, &h)) return hr;
        if (HRESULT hr = may_change(path())) { node_unref(t); return hr; }
        set_text(t, "Settings/Enabled", v ? "true" : "false");
        bool ok = save_task(h, t);
        node_unref(t);
        if (!ok) return E_ACCESSDENIED_;
        update_armed();
        request("reload", false);
        return S_OK;
    }
    HRESULT WINAPI Run(VARIANT params, IRunningTask_ **out) override { return RunEx(params, 0, 0, nullptr, out); }
    HRESULT WINAPI RunEx(VARIANT params, LONG flags, LONG session, BSTR user, IRunningTask_ **out) override
    {
        (void)session; (void)user;
        if (out && !tt::com_clear(out)) return E_POINTER;
        /* $(Arg0)...$(Arg31): a string or an array of strings */
        std::vector<std::string> args;
        std::string s;
        if (params.vt == (VT_ARRAY | VT_BSTR) || params.vt == (VT_ARRAY | VT_VARIANT)) {
            if (params.parray) {
                SAFEARRAY sa{};
                if (!tt_peek_copy(&sa, params.parray, sizeof(sa))) return E_INVALIDARG;
                if (sa.cDims == 1) {
                    ULONG n = sa.rgsabound[0].cElements;
                    if (n > 0 && !sa.pvData) return E_INVALIDARG;
                    for (ULONG i = 0; i < n && i < 32; i++) {
                        if (params.vt == (VT_ARRAY | VT_BSTR)) {
                            BSTR b = nullptr;
                            if (!tt_peek_copy(&b, (const BSTR *)sa.pvData + i, sizeof(b))) return E_INVALIDARG;
                            std::string x;
                            if (!read_bstr_u8(b, &x)) return E_INVALIDARG;
                            args.push_back(std::move(x));
                        } else {
                            VARIANT e{};
                            if (!tt_peek_copy(&e, (const VARIANT *)sa.pvData + i, sizeof(e))) return E_INVALIDARG;
                            std::string x;
                            if (!var_str(e, &x)) return E_INVALIDARG;
                            args.push_back(std::move(x));
                        }
                    }
                }
            }
        } else {
            bool has_str = false;
            if (!var_str(params, &s, false, &has_str)) return E_INVALIDARG;
            if (has_str) args.push_back(s);
        }
        Instance in; in.path = path(); in.start = time(nullptr);
        if (HRESULT hr = run_task(path(), flags, args, &in.guid)) return hr;
        in.pid = engine_pid();
        if (out) return tt::com_publish_owned(out, new (std::nothrow) RunningTask(in));
        return S_OK;
    }
    HRESULT WINAPI GetInstances(LONG flags, IRunningTaskCollection_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (flags) return E_INVALIDARG;   /* reserved */
        return tt::com_publish_owned(out, RunningTaskCollection::create(instances(path())));
    }
    HRESULT WINAPI get_LastRunTime(DATE *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        TaskState s = load_state(path());
        if (!s.last_run) { DATE z = 0; return tt_poke_copy(v, &z, sizeof z) ? SCHED_S_TASK_HAS_NOT_RUN : E_POINTER; }
        DATE d = to_date(s.last_run);
        return tt_poke_copy(v, &d, sizeof d) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_LastTaskResult(LONG *v) override { if (!out_ok(v)) return E_POINTER; return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)load_state(path()).result) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_NumberOfMissedRuns(LONG *v) override { if (!out_ok(v)) return E_POINTER; return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)load_state(path()).missed) ? S_OK : E_POINTER; }
    /* its time triggers, each with its next run (INT64_MIN: not looked for yet); disabled ones too: for the run times Windows
     * reports they count (sweep169 runs.*.disabled_daily) */
    static std::vector<std::pair<Node *, int64_t>> timed(Node *t)
    {
        std::vector<std::pair<Node *, int64_t>> r;
        if (Node *tr = find(t, "Triggers")) for (Node *k : tr->kids) if (int y = trigger_type(k); y >= TT_TIME && y <= TT_MONTHLYDOW) r.push_back({ k, INT64_MIN });
        return r;
    }
    HRESULT WINAPI get_NextRunTime(DATE *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        Node *t;
        if (HRESULT hr = load(&t)) return hr;
        const auto each = timed(t);
        int64_t now = time(nullptr), x = TS_NEVER;
        for (auto &[k, at] : each) x = std::min(x, next_fire(k, now, false, true));
        node_unref(t);
        DATE d = x != TS_NEVER ? to_date(x) : 0;
        if (!tt_poke_copy(v, &d, sizeof d)) return E_POINTER;
        return x != TS_NEVER ? S_OK : each.empty() ? SCHED_S_TASK_NOT_SCHEDULED : SCHED_S_TASK_NO_MORE_RUNS;
    }
    HRESULT WINAPI get_Definition(ITaskDefinition_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        Node *t;
        if (HRESULT hr = load(&t)) return hr;
        TaskDefinition *td = make_part<TaskDefinition>(t);
        if (!td) { node_unref(t); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(out, td);
    }
    HRESULT WINAPI get_Xml(BSTR *v) override
    {
        if (!out_ok(v)) return E_POINTER;
        Node *t;
        if (HRESULT hr = load(&t)) return hr;
        BSTR b = bstr(write_xml(t));
        node_unref(t);
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(v), b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetSecurityDescriptor(LONG info, BSTR *v) override
    {
        (void)info;
        if (!out_ok(v)) return E_POINTER;
        std::string sd = load_state(path()).sd;
        return out_str(sd.empty() ? DEFAULT_SDDL : sd, v);
    }
    HRESULT WINAPI SetSecurityDescriptor(BSTR sddl, LONG flags) override
    {
        (void)flags;
        if (!sddl) return E_INVALIDARG;
        std::string sd;
        if (!read_bstr_u8(sddl, &sd)) return E_INVALIDARG;
        if (sd.empty() || !valid_sddl(sd)) return E_INVALIDARG;
        Node *t;
        if (HRESULT hr = load(&t)) return hr;
        node_unref(t);
        if (HRESULT hr = may_change(path())) return hr;
        { StateLock lk; if (lk.fd < 0) return TS_HR_WIN32(5); TaskState s = load_state(path()); s.sd = sd; if (!save_state(path(), s)) return TS_HR_WIN32(5); }
        return S_OK;
    }
    HRESULT WINAPI Stop(LONG flags) override
    {
        (void)flags;
        Node *t;
        if (HRESULT hr = load(&t)) return hr;
        node_unref(t);
        return stop_task(path());
    }
    HRESULT WINAPI GetRunTimes(const SYSTEMTIME_ *start, const SYSTEMTIME_ *end, DWORD *count, SYSTEMTIME_ **times) override
    {
        if (!out_ok(count) || !out_ok(times)) return E_POINTER;
        DWORD req = 0;
        if (!tt_peek_u32(count, &req)) return E_POINTER;
        if (!tt::com_clear(times)) return E_POINTER;
        SYSTEMTIME_ start_snap{}, end_snap{};
        if (start && !tt_peek_copy(&start_snap, start, sizeof start_snap)) { (void)tt::com_poke_u32_ms(count, 0u); return E_POINTER; }
        if (end && !tt_peek_copy(&end_snap, end, sizeof end_snap)) { (void)tt::com_poke_u32_ms(count, 0u); return E_POINTER; }
        const SYSTEMTIME_ *ps = start ? &start_snap : nullptr;
        const SYSTEMTIME_ *pe = end ? &end_snap : nullptr;
        /* (Windows 26100, sweep156 and sweep169 runs.*) the runs after start, up to and with end. A start of the year 0 is none:
         * the runs from the first on; such an end is before them all. count 0: 4062 at most (65,000 bytes). S_FALSE: there are
         * more up to the end. bug: the end was -1 after January 2038 on i386 (no runs), without an end 2038 was one */
        const int64_t first = wall_time(1601, 1, 1, 0, 0, 0) - 1, last = wall_time(30828, 1, 1, 0, 0, 0) - 1;   /* (a SYSTEMTIME's years) */
        int64_t a = first, b = last;
        auto bad = [&](const SYSTEMTIME_ *s, int64_t *at) { if (s && !s->y) *at = first; return s && s->y && !parse_systime(&s->y, at); };
        if (bad(ps, &a) || bad(pe, &b)) { (void)tt::com_poke_u32_ms(count, 0u); return E_INVALIDARG; }
        Node *t;
        if (HRESULT hr = load(&t)) return hr;
        const size_t want = req ? (size_t)req : 65000 / sizeof(SYSTEMTIME_);
        std::vector<int64_t> got;
        auto each = timed(t);   /* a trigger and its next run, which holds until it is over */
        bool oom = false;
        while (got.size() <= want) {   /* (one more than wanted: are there more?) */
            int64_t x = TS_NEVER;
            for (auto &[k, at] : each) {
                if (at <= a) at = next_fire(k, a, false, true);
                if (at > last && at != TS_NEVER && trigger_type(k) == TT_DAILY) at = last;   /* again and again (sweep188 dates.*.daily_from_30827-12-30) */
                x = std::min(x, at);
            }
            if (x > b) break;
            for (auto &[k, at] : each) {
                if (at == x) {
                    if (!tt::try_vec_grow(got, got.size() + 1)) { oom = true; break; }
                    got.push_back(x);   /* (a moment of two triggers: twice) */
                }
            }
            if (oom) break;
            a = x;
        }
        node_unref(t);
        if (oom) { (void)tt::com_poke_u32_ms(count, 0u); return E_OUTOFMEMORY; }
        const bool more = got.size() > want;
        if (more) got.resize(want);
        if (got.empty()) {
            if (!tt::com_poke_u32_ms(count, 0u)) return E_POINTER;
            return each.empty() ? SCHED_S_TASK_NOT_SCHEDULED : SCHED_S_TASK_NO_MORE_RUNS;
        }
        size_t nb = 0;
        if (!tt::checked_mul(got.size(), sizeof(SYSTEMTIME_), &nb)) { (void)tt::com_poke_u32_ms(count, 0u); return E_OUTOFMEMORY; }
        SYSTEMTIME_ *arr = (SYSTEMTIME_ *)tt_CoTaskMemAlloc(nb);
        if (!arr) { (void)tt::com_poke_u32_ms(count, 0u); return E_OUTOFMEMORY; }
        memset(arr, 0, nb);
        for (size_t i = 0; i < got.size(); i++) {
            struct tm tm = {}; tt_localtime64(got[i], &tm);
            arr[i] = SYSTEMTIME_{ (WORD)(tm.tm_year + 1900), (WORD)(tm.tm_mon + 1), (WORD)tm.tm_wday, (WORD)tm.tm_mday, (WORD)tm.tm_hour, (WORD)tm.tm_min, (WORD)tm.tm_sec, 0 };
        }
        if (!tt::com_poke_u32_ms(count, (uint32_t)got.size()) || !tt::com_poke_ptr_ms(reinterpret_cast<void **>(times), arr)) {
            tt_CoTaskMemFree(arr);
            (void)tt::com_poke_u32_ms(count, 0u);
            return E_POINTER;
        }
        return more ? S_FALSE : S_OK;
    }
};

struct RegisteredTaskCollection final : Disp<RegisteredTaskCollection, IRegisteredTaskCollection_> {
    static const GUID &iid() { return IID_IRegisteredTaskCollection_; }
    LONG own_refs_ = 1;
    std::vector<RegisteredTask *> items;
    ~RegisteredTaskCollection() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<RegisteredTaskCollection *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            while (!self->items.empty()) {
                RegisteredTask *i = self->items.back();
                self->items.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (i) tt::com_release_safe(i);
            }
            rearm.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IRegisteredTaskCollection_ }); }
    HRESULT WINAPI get_Count(LONG *v) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)items.size()) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_Item(VARIANT index, IRegisteredTask_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        TsSelfPin<RegisteredTaskCollection> self_pin(this);
        LONG i = 0;
        if (index.vt != VT_BSTR && index_of_i4(index, &i)) return E_INVALIDARG;
        IRegisteredTask_ *it = nullptr;
        bool by_name = false;
        {
            std::string name;
            if (index.vt == VT_BSTR && !read_bstr_u8(index.bstrVal, &name)) return E_INVALIDARG;
            by_name = !name.empty();
            for (size_t k = 0; k < items.size(); k++) {
                if (!by_name ? (LONG)k + 1 == i : !strcasecmp(items[k]->parts.back().c_str(), name.c_str())) {
                    it = items[k];
                    break;
                }
            }
        }
        if (!it) return by_name ? ERR_FILE_NOT_FOUND : E_INVALIDARG;
        return tt::com_publish(out, it);
    }
    HRESULT WINAPI get__NewEnum(tt::IUnknown **out) override { return enum_of<RegisteredTask, IDispatch>(items, out); }
};

/* ------------------------------------------------------------------ folders */
struct TaskDirWalk {
    std::vector<int> fds;
    std::vector<std::pair<int, std::string>> made;
    int leaf_fd = -1;
    std::string leaf_host;
    bool created_any = false;
    ~TaskDirWalk() { close_all(); }
    void rollback()
    {
        for (auto it = made.rbegin(); it != made.rend(); ++it)
            unlinkat(it->first, it->second.c_str(), AT_REMOVEDIR);
        made.clear();
    }
    void close_all()
    {
        for (int fd : fds) close(fd);
        fds.clear();
        leaf_fd = -1;
    }
    /* Walk and create components p[0..count) anchored at tasks_dir() with O_DIRECTORY|O_NOFOLLOW.
     * Existing non-dir regular file returns reg_err; symlinks/errors return TS_HR_WIN32(5). */
    HRESULT walk(const std::string &root, std::vector<std::string> &p, size_t count, HRESULT reg_err)
    {
        int cur;
        do { cur = open(root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (cur < 0 && errno == EINTR);
        if (cur < 0) return TS_HR_WIN32(5);
        fds.push_back(cur);
        std::string cur_path = root;
        for (size_t i = 0; i < count; i++) {
            std::string match = tt_find_ci_entry_fd(cur, p[i]);
            if (!match.empty()) {
                int nxt;
                do { nxt = openat(cur, match.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (nxt < 0 && errno == EINTR);
                if (nxt < 0) {
                    struct stat st = {};
                    bool is_reg = (fstatat(cur, match.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode));
                    rollback();
                    close_all();
                    return is_reg ? reg_err : TS_HR_WIN32(5);
                }
                p[i] = match;
                fds.push_back(nxt);
                cur = nxt;
                cur_path += "/" + match;
            } else {
                if (mkdirat(cur, p[i].c_str(), 0755) != 0) {
                    rollback();
                    close_all();
                    return TS_HR_WIN32(5);
                }
                made.emplace_back(cur, p[i]);
                created_any = true;
                int nxt;
                do { nxt = openat(cur, p[i].c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (nxt < 0 && errno == EINTR);
                if (nxt < 0) {
                    rollback();
                    close_all();
                    return TS_HR_WIN32(5);
                }
                fds.push_back(nxt);
                cur = nxt;
                cur_path += "/" + p[i];
            }
        }
        leaf_fd = cur;
        leaf_host = std::move(cur_path);
        return S_OK;
    }
};

struct FolderCollection;
struct TaskFolder final : Disp<TaskFolder, ITaskFolder_> {
    static const GUID &iid() { return IID_ITaskFolder_; }
    std::vector<std::string> parts;
    bool rooted = true;
    explicit TaskFolder(const std::vector<std::string> &p, bool r = true) : parts(p), rooted(r) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_ITaskFolder_ }); }
    std::string path() const { return join_path(parts); }
    std::string display_path() const
    {
        if (parts.empty()) return "\\";
        std::string p = join_path(parts);
        return rooted ? p : p.substr(1);
    }
    /* this folder still there: its host directory */
    std::string here() { std::vector<std::string> p = parts; bool dir; std::string h = host_path(p, &dir); return dir ? h : ""; }
    HRESULT WINAPI get_Name(BSTR *v) override { return out_str(parts.empty() ? "\\" : parts.back(), v); }
    HRESULT WINAPI get_Path(BSTR *v) override { return out_str(display_path(), v); }
    HRESULT WINAPI GetFolder(BSTR name, ITaskFolder_ **out) override;
    HRESULT WINAPI GetFolders(LONG flags, ITaskFolderCollection_ **out) override;
    HRESULT WINAPI CreateFolder(BSTR name, VARIANT sddl, ITaskFolder_ **out) override
    {
        if (out && !tt::com_clear(out)) return E_POINTER;
        if (!name) return E_INVALIDARG;
        std::string nm;
        if (!read_bstr_u8(name, &nm)) return E_INVALIDARG;
        std::vector<std::string> p;
        if (HRESULT hr = split_path(path(), nm, &p)) return hr;
        if (p.empty()) return E_INVALIDARG;
        std::string sd;
        if (!var_str(sddl, &sd) || !valid_sddl(sd)) return E_INVALIDARG;
        std::string root = tasks_dir();
        if (root.empty()) return TS_HR_WIN32(206);   /* ERROR_FILENAME_EXCED_RANGE: the prefix's path is too long */
        TaskDirWalk walk;
        if (HRESULT hr = walk.walk(root, p, p.size(), ERR_ALREADY_EXISTS)) return hr;
        if (!walk.created_any) return ERR_ALREADY_EXISTS;
        if (!sd.empty() && !set_folder_sd(join_path(p), sd)) { walk.rollback(); return TS_HR_WIN32(5); }
        if (out) {
            TaskFolder *tf = new (std::nothrow) TaskFolder(p, rooted);
            if (!tf) { walk.rollback(); return E_OUTOFMEMORY; }
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<ITaskFolder_ *>(tf))) {
                walk.rollback();
                tf->Release();
                return E_POINTER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI DeleteFolder(BSTR name, LONG flags) override
    {
        (void)flags;
        if (!name) return E_ACCESSDENIED_;
        std::string nm;
        if (!read_bstr_u8(name, &nm)) return E_INVALIDARG;
        std::vector<std::string> p;
        if (HRESULT hr = split_path(path(), nm, &p)) return hr;
        if (p.empty()) return E_ACCESSDENIED_;   /* the root */
        bool dir; std::string h = host_path(p, &dir);
        if (h.empty() || !dir) return ERR_FILE_NOT_FOUND;
        std::vector<std::string> d, f;
        list_dir(h, &d, &f);
        if (!d.empty() || !f.empty()) return ERR_DIR_NOT_EMPTY;
        if (rmdir(h.c_str())) return TS_HR_WIN32(5);
        set_folder_sd(join_path(p), "");
        return S_OK;
    }
    HRESULT WINAPI GetTask(BSTR name, IRegisteredTask_ **out) override
    {
        if (!name) return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_POINTER;
        std::string nm;
        if (!read_bstr_u8(name, &nm)) return E_INVALIDARG;
        std::vector<std::string> p;
        if (HRESULT hr = split_path(path(), nm, &p)) return hr;
        if (p.empty()) return ERR_PATH_NOT_FOUND;
        bool dir; std::string h = host_path(p, &dir);
        if (h.empty()) {
            std::vector<std::string> parent(p.begin(), p.end() - 1);
            std::string ph = host_path(parent, &dir);
            return ph.empty() || !dir ? ERR_PATH_NOT_FOUND : ERR_FILE_NOT_FOUND;
        }
        if (dir) return ERR_PATH_NOT_FOUND;
        Node *t;   /* H5: a file of the store that is no valid task (or a symlink) is none */
        if (HRESULT hr = load_task(h, &t)) return hr == ERR_FILE_NOT_FOUND ? hr : SCHED_E_INVALID_TASK_HASH;   /* changed elsewhere or corrupt (Windows) */
        node_unref(t);
        return tt::com_publish_owned(out, new (std::nothrow) RegisteredTask(p));
    }
    HRESULT WINAPI GetTasks(LONG flags, IRegisteredTaskCollection_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        std::string h = here();
        if (h.empty()) return ERR_FILE_NOT_FOUND;
        std::vector<std::string> files;
        list_dir(h, nullptr, &files);
        RegisteredTaskCollection *c = new (std::nothrow) RegisteredTaskCollection;
        if (!c) return E_OUTOFMEMORY;
        for (auto &f : files) {
            Node *t;
            if (load_task(h + "/" + f, &t)) continue;
            bool hidden = false;
            if (Node *x = find(t, "Settings/Hidden")) parse_bool(x->text, &hidden);
            node_unref(t);
            if (hidden && !(flags & 1 /* TASK_ENUM_HIDDEN */)) continue;
            std::vector<std::string> p = parts; p.push_back(f);
            RegisteredTask *rt = new (std::nothrow) RegisteredTask(p);
            if (!rt) { { tt::AppCall app; c->Release(); } return E_OUTOFMEMORY; }
            c->items.push_back(rt);
        }
        return tt::com_publish_owned(out, c);
    }
    HRESULT WINAPI DeleteTask(BSTR name, LONG flags) override
    {
        (void)flags;
        std::string nm;
        if (name && !read_bstr_u8(name, &nm)) return E_INVALIDARG;
        return delete_task(path(), nm);
    }
    HRESULT register_tree(BSTR name, Node *task, LONG flags, const VARIANT &user, const VARIANT &password, LONG logon, const VARIANT &sddl, IRegisteredTask_ **out);
    HRESULT WINAPI RegisterTask(BSTR name, BSTR xml, LONG flags, VARIANT user, VARIANT password, int logon, VARIANT sddl, IRegisteredTask_ **out) override
    {
        if (out && !tt::com_clear(out)) return E_POINTER;
        if (!xml) return TS_HR_WIN32(1780);   /* RPC_X_NULL_REF_POINTER */
        std::string xs;
        if (!read_bstr_u8(xml, &xs)) return E_INVALIDARG;
        Node *t;
        if (HRESULT hr = parse_task(xs, &t)) return hr;
        HRESULT hr = register_tree(name, t, flags, user, password, logon, sddl, out);
        node_unref(t);
        return hr;
    }
    HRESULT WINAPI RegisterTaskDefinition(BSTR name, ITaskDefinition_ *def, LONG flags, VARIANT user, VARIANT password, int logon, VARIANT sddl,
                                          IRegisteredTask_ **out) override
    {
        if (out && !tt::com_clear(out)) return E_POINTER;
        if (!def) return E_INVALIDARG;
        PartGuard sp = acquire_part(def);
        if (!sp) return E_INVALIDARG;
        Node *t;
        {
            tt::SysvScopedLock l(tree_lock);
            t = node_clone(sp->root);
        }
        if (!t) return E_OUTOFMEMORY;
        HRESULT hr = check_task(t);
        if (!hr) hr = register_tree(name, t, flags, user, password, logon, sddl, out);
        node_unref(t);
        return hr;
    }
    HRESULT WINAPI GetSecurityDescriptor(LONG info, BSTR *v) override
    {
        (void)info;
        if (!out_ok(v)) return E_POINTER;
        if (here().empty()) return ERR_FILE_NOT_FOUND;
        std::string sd = folder_sd(path());
        return out_str(sd.empty() ? DEFAULT_SDDL : sd, v);
    }
    HRESULT WINAPI SetSecurityDescriptor(BSTR sddl, LONG flags) override
    {
        (void)flags;
        if (!sddl) return E_INVALIDARG;
        std::string sd;
        if (!read_bstr_u8(sddl, &sd)) return E_INVALIDARG;
        if (sd.empty() || !valid_sddl(sd)) return E_INVALIDARG;
        if (here().empty()) return ERR_FILE_NOT_FOUND;
        if (!set_folder_sd(path(), sd)) return TS_HR_WIN32(5);
        return S_OK;
    }
};

struct FolderCollection final : Disp<FolderCollection, ITaskFolderCollection_> {
    static const GUID &iid() { return IID_ITaskFolderCollection_; }
    LONG own_refs_ = 1;
    std::vector<TaskFolder *> items;
    ~FolderCollection() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<FolderCollection *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            while (!self->items.empty()) {
                TaskFolder *i = self->items.back();
                self->items.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (i) tt::com_release_safe(i);
            }
            rearm.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_ITaskFolderCollection_ }); }
    HRESULT WINAPI get_Count(LONG *v) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), (uint32_t)items.size()) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_Item(VARIANT index, ITaskFolder_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        TsSelfPin<FolderCollection> self_pin(this);
        LONG i = 0;
        if (index.vt != VT_BSTR && index_of_i4(index, &i)) return E_INVALIDARG;
        ITaskFolder_ *it = nullptr;
        bool by_name = false;
        {
            std::string name;
            if (index.vt == VT_BSTR && !read_bstr_u8(index.bstrVal, &name)) return E_INVALIDARG;
            by_name = !name.empty();
            for (size_t k = 0; k < items.size(); k++) {
                if (!by_name ? (LONG)k + 1 == i : !strcasecmp(items[k]->parts.back().c_str(), name.c_str()) || !strcasecmp(items[k]->path().c_str(), name.c_str())) {
                    it = items[k];
                    break;
                }
            }
        }
        if (!it) return by_name ? ERR_FILE_NOT_FOUND : E_INVALIDARG;
        return tt::com_publish(out, it);
    }
    HRESULT WINAPI get__NewEnum(tt::IUnknown **out) override { return enum_of<TaskFolder, IDispatch>(items, out); }
};

HRESULT WINAPI TaskFolder::GetFolder(BSTR name, ITaskFolder_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!name) return E_INVALIDARG;
    std::string n;
    if (!read_bstr_u8(name, &n)) return E_INVALIDARG;
    if (n.empty()) {
        if (here().empty()) return ERR_FILE_NOT_FOUND;
        return tt::com_publish_owned(out, new (std::nothrow) TaskFolder(parts, rooted));
    }
    if (!parts.empty()) {
        if (n == "\\") return TS_HR_WIN32(123);   /* ERROR_INVALID_NAME */
        if (n[0] == '\\') {
            n.erase(0, 1);
            if (n.empty() || n[0] == '\\') return TS_HR_WIN32(123);
        }
    }
    std::vector<std::string> p;
    if (HRESULT hr = split_path(path(), n, &p)) return hr;
    bool dir; std::string h = host_path(p, &dir);
    if (h.empty()) {
        if (p.size() > 1) { std::vector<std::string> parent(p.begin(), p.end() - 1); if (host_path(parent, &dir).empty()) return ERR_PATH_NOT_FOUND; }
        return ERR_FILE_NOT_FOUND;
    }
    if (!dir) return TS_HR_WIN32(267);   /* ERROR_DIRECTORY: a task */
    return tt::com_publish_owned(out, new (std::nothrow) TaskFolder(p, rooted));
}
HRESULT WINAPI TaskFolder::GetFolders(LONG flags, ITaskFolderCollection_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (flags) return E_INVALIDARG;   /* reserved */
    std::string h = here();
    if (h.empty()) return ERR_FILE_NOT_FOUND;
    std::vector<std::string> dirs;
    list_dir(h, &dirs, nullptr);
    FolderCollection *c = new (std::nothrow) FolderCollection;
    if (!c) return E_OUTOFMEMORY;
    for (auto &d : dirs) {
        std::vector<std::string> p = parts; p.push_back(d);
        TaskFolder *tf = new (std::nothrow) TaskFolder(p);
        if (!tf) { { tt::AppCall app; c->Release(); } return E_OUTOFMEMORY; }
        c->items.push_back(tf);
    }
    return tt::com_publish_owned(out, c);
}

} // namespace

/* H2: who may register and change what. Windows answers E_ACCESSDENIED to a caller that is not a full administrator
 * for a task that would run elevated (RunLevel HighestAvailable), as a service account (SYSTEM, LocalService,
 * NetworkService) or as another user, and to any change of a task an administrator registered; a restricted or
 * low-integrity caller cannot write the task store at all. */
extern int tt_caller_rights(void);       /* security.cpp */
std::string ts::canonical_service_account(const std::string &user, const WCHAR **logon_name)
{
    size_t bs = user.rfind('\\');
    if (bs != std::string::npos) {
        std::string dom = user.substr(0, bs);
        if (!dom.empty() && strcasecmp(dom.c_str(), "NT AUTHORITY") != 0) return "";
    }
    std::string n = bs == std::string::npos ? user : user.substr(bs + 1);
    if (!strcasecmp(n.c_str(), "S-1-5-18") || !strcasecmp(n.c_str(), "SYSTEM") ||
        !strcasecmp(n.c_str(), "LOCAL SYSTEM") || !strcasecmp(n.c_str(), "LOCALSYSTEM")) {
        if (logon_name) *logon_name = (const WCHAR *)u"System";
        return "S-1-5-18";
    }
    if (!strcasecmp(n.c_str(), "S-1-5-19") || !strcasecmp(n.c_str(), "LOCAL SERVICE") || !strcasecmp(n.c_str(), "LOCALSERVICE")) {
        if (logon_name) *logon_name = (const WCHAR *)u"LocalService";
        return "S-1-5-19";
    }
    if (!strcasecmp(n.c_str(), "S-1-5-20") || !strcasecmp(n.c_str(), "NETWORK SERVICE") || !strcasecmp(n.c_str(), "NETWORKSERVICE")) {
        if (logon_name) *logon_name = (const WCHAR *)u"NetworkService";
        return "S-1-5-20";
    }
    return "";
}
bool ts::service_account(const std::string &user) { return !canonical_service_account(user).empty(); }
HRESULT ts::check_logon_creds(const std::string &user, bool has_pw, const std::string &pw)
{
    if (!has_pw || pw.empty() || user.empty()) return TS_HR_WIN32(1326 /* ERROR_LOGON_FAILURE */);
    std::string u = !strcasecmp(user.c_str(), tt_fp::user_sid_string().c_str()) ? std::string(tt_user_name()) : user;
    size_t bs = u.find('\\');
    std::string dom = bs == std::string::npos ? "" : u.substr(0, bs);
    std::string uname = bs == std::string::npos ? u : u.substr(bs + 1);
    std::u16string wp = tt_utf8_to_u16(pw);
    tt_wipe_on_exit<std::u16string> wipe_wp{ wp };
    tt::U16 wu(uname.c_str()), wd(dom.c_str());
    auto lu = TS_FN("advapi32", "LogonUserW", BOOL (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, DWORD, HANDLE *));
    HANDLE tok = nullptr;
    if (!lu || !lu(wu.c_str(), dom.empty() ? nullptr : wd.c_str(), (const WCHAR *)wp.c_str(), 4 /* LOGON32_LOGON_BATCH */, 0, &tok))
        return TS_HR_WIN32(1326 /* ERROR_LOGON_FAILURE */);
    TS_FN("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(tok);
    return S_OK;
}
static bool other_user(const std::string &user)
{
    if (user.empty() || service_account(user)) return false;
    size_t bs = user.rfind('\\');
    std::string n = bs == std::string::npos ? user : user.substr(bs + 1);
    if (!strcasecmp(n.c_str(), tt_user_name())) return false;
    std::string sid = tt_fp::user_sid_string();
    return strcasecmp(user.c_str(), sid.c_str()) != 0;
}
HRESULT ts::may_change(const std::string &task_path)
{
    int r = tt_caller_rights();
    if (!r || (r < 2 && load_state(task_path).elevated)) return E_ACCESSDENIED_;
    return S_OK;
}

/* RegisterTask(Definition) and schtasks /create: base is the folder the name is relative to */
HRESULT ts::register_task(const std::string &base, const std::string &name, Node *task, LONG flags, const std::string &usr, int logon, const std::string &sd,
                          std::string *path_out, bool check_creds, bool has_pw, const std::string &pw)
{
    enum { VALIDATE_ONLY = 1, CREATE = 2, UPDATE = 4, DISABLE = 8, IGNORE_REGISTRATION_TRIGGERS = 0x20 };
    if (flags & ~0x3F) return E_INVALIDARG;
    if (logon < 0 || logon > 6) return E_INVALIDARG;
    if (!valid_sddl(sd)) return E_INVALIDARG;
    std::string n = name;
    if (n.empty()) {
        if (base != "\\") return E_INVALIDARG;
        n = new_guid();   /* no name: Windows names the task after a new GUID (root folder only) */
    }
    std::vector<std::string> p;
    if (HRESULT hr = split_path(base, n, &p)) return hr;
    if (p.empty()) return E_ACCESSDENIED_;
    int rights = tt_caller_rights();
    {
        Node *pr = find(task, "Principals/Principal");
        std::string u = !usr.empty() ? usr : pr ? text(pr, "UserId") : "", lt = logon ? LOGON_NAMES[logon] : pr ? text(pr, "LogonType") : "";
        bool elevating = (pr && text(pr, "RunLevel") == "HighestAvailable") || service_account(u) || other_user(u) || lt == "ServiceAccount" ||
                         lt == "Password";
        if (!rights || (rights < 2 && elevating)) return E_ACCESSDENIED_;
        /* Win11 26100 Q157: Password / InteractiveTokenOrPassword without valid credentials -> 0x8007052E */
        if (check_creds && (lt == "Password" || lt == "InteractiveTokenOrPassword")) {
            if (HRESULT hr = check_logon_creds(u, has_pw, pw)) return hr;
        }
    }
    if (flags & VALIDATE_ONLY) return S_OK;
    bool dir; std::string h = host_path(p, &dir);
    if (!h.empty() && dir) {
        if (rmdir(h.c_str()) == 0) set_folder_sd(join_path(p), "");
        return TS_HR_WIN32(5);   /* a folder of that name (Win10+ removes an empty colliding folder) */
    }
    if (!h.empty() && (flags & UPDATE)) if (HRESULT hr = may_change(join_path(p))) return hr;
    bool exists = !h.empty();
    if (exists && !(flags & UPDATE)) return ERR_ALREADY_EXISTS;
    if (!exists && (flags & UPDATE) && !(flags & CREATE)) return ERR_FILE_NOT_FOUND;
    /* the folders on the way are made via O_DIRECTORY|O_NOFOLLOW with unlinkat rollback on failure */
    std::string at = tasks_dir();
    if (at.empty()) return TS_HR_WIN32(206);   /* ERROR_FILENAME_EXCED_RANGE */
    TaskDirWalk walk;
    if (HRESULT hr = walk.walk(at, p, p.size() - 1, ERR_PATH_NOT_FOUND)) return hr;
    std::string leaf_match = tt_find_ci_entry_fd(walk.leaf_fd, p.back());
    if (!leaf_match.empty()) {
        struct stat st = {};
        if (fstatat(walk.leaf_fd, leaf_match.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode)) {
            walk.rollback();
            return TS_HR_WIN32(5);
        }
        p.back() = leaf_match;
    }
    h = walk.leaf_host + "/" + p.back();
    std::string tp = join_path(p);
    /* what Windows adds: the URI, the author principal, the user and logon type given */
    if (!attr(task, "version")) set_attr(task, "version", "1.2");
    set_text(task, "RegistrationInfo/URI", tp);
    Node *pr = find(task, "Principals/Principal");
    if (!pr) { pr = find(task, "Principals/Principal", true); set_attr(pr, "id", "Author"); if (Node *ac = find(task, "Actions")) set_attr(ac, "Context", "Author"); }
    if (!usr.empty()) set_text(pr, "UserId", usr);
    if (logon) set_text(pr, "LogonType", LOGON_NAMES[logon]);
    else if (text(pr, "LogonType").empty() && text(pr, "GroupId").empty() && !service_account(text(pr, "UserId"))) {
        set_text(pr, "LogonType", "InteractiveToken");
        if (text(pr, "UserId").empty()) set_text(pr, "UserId", tt_user_name());
    }
    if (flags & DISABLE) set_text(task, "Settings/Enabled", "false");
    if (!save_task(h, task)) { walk.rollback(); return TS_HR_WIN32(5); }
    {
        StateLock lk;
        bool saved = false;
        if (lk.fd >= 0) {
            TaskState cur = load_state(tp), st = exists ? cur : TaskState{};
            st.hash = cur.hash; st.hash_prev.clear();   /* (save_task recorded it; a new task's state starts afresh here) */
            if (!sd.empty()) st.sd = sd;
            st.elevated = rights == 2;   /* H2: only a task an administrator registered may run elevated */
            st.registered = time(nullptr);
            saved = save_state(tp, st);
        }
        if (!saved) {
            if (!exists) { unlinkat(walk.leaf_fd, p.back().c_str(), 0); drop_state(tp); }
            walk.rollback();
            return TS_HR_WIN32(5);
        }
    }
    walk.close_all();
    update_armed();
    bool reg = false;
    if (Node *tr = find(task, "Triggers")) for (Node *k : tr->kids) if (trigger_type(k) == TT_REGISTRATION && !(flags & IGNORE_REGISTRATION_TRIGGERS)) {
        bool on = true; if (Node *e = find(k, "Enabled")) parse_bool(e->text, &on); reg |= on;
    }
    bool on = true;
    if (Node *e = find(task, "Settings/Enabled")) parse_bool(e->text, &on);
    reg &= on;
    /* the scheduler: started when it has something to do with this task, else told when it runs */
    request(std::string(reg ? "registered\t" : "reload\t") + tp, reg || watched_trigger(task));
    if (path_out) *path_out = tp;
    return S_OK;
}

namespace {
HRESULT TaskFolder::register_tree(BSTR name, Node *task, LONG flags, const VARIANT &user, const VARIANT &password, LONG logon, const VARIANT &sddl, IRegisteredTask_ **out)
{
    std::string usr, sd, tp, pw;
    tt_wipe_on_exit<std::string> wipe_pw{ pw };
    if (!var_str(user, &usr) || !var_str(sddl, &sd)) return E_INVALIDARG;
    bool has_pw = false;
    if (!var_str(password, &pw, true, &has_pw)) return E_INVALIDARG;
    std::string nm;
    if (name && !read_bstr_u8(name, &nm)) return E_INVALIDARG;
    HRESULT hr = register_task(path(), nm, task, flags, usr, (int)logon, sd, &tp, true, has_pw, pw);
    if (hr || !out || (flags & 1)) return hr;
    std::vector<std::string> p;
    split_path("\\", tp, &p);
    return tt::com_publish_owned(out, new (std::nothrow) RegisteredTask(p));
}



/* ------------------------------------------------------------------ ITaskService */
struct TaskService final : Disp<TaskService, ITaskService_> {
    static const GUID &iid() { return IID_ITaskService_; }
    bool connected = false;
    std::string server, user, domain;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_ITaskService_ }); }
    HRESULT WINAPI GetFolder(BSTR path, ITaskFolder_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (!connected) return ERR_ONLY_IF_CONNECTED;
        WCHAR first = 0;
        if (path && !tt_peek_copy(&first, path, sizeof first)) return E_INVALIDARG;
        if (!path || !first)
            return tt::com_publish_owned(out, new (std::nothrow) TaskFolder({}, true));
        TaskFolder root({}, first == u'\\');
        return root.GetFolder(path, out);
    }
    HRESULT WINAPI GetRunningTasks(LONG flags, IRunningTaskCollection_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (!connected) return ERR_ONLY_IF_CONNECTED;
        std::vector<Instance> all = instances(""), shown;
        for (auto &i : all) {
            bool hidden = false;
            std::vector<std::string> p;
            if (!(flags & 1) && !split_path("\\", i.path, &p)) {
                bool dir; std::string h = host_path(p, &dir); Node *t;
                if (!h.empty() && !load_task(h, &t)) { if (Node *x = find(t, "Settings/Hidden")) parse_bool(x->text, &hidden); node_unref(t); }
            }
            if (!hidden) shown.push_back(i);
        }
        return tt::com_publish_owned(out, RunningTaskCollection::create(shown));
    }
    HRESULT WINAPI NewTask(DWORD flags, ITaskDefinition_ **out) override
    {
        if (!out || !tt::com_clear(out)) return E_POINTER;
        if (flags) return E_INVALIDARG;   /* reserved */
        Node *t = new_task_tree();
        if (!t) return E_OUTOFMEMORY;
        TaskDefinition *td = make_part<TaskDefinition>(t);
        if (!td) { node_unref(t); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(out, td);
    }
    HRESULT WINAPI Connect(VARIANT srv, VARIANT usr, VARIANT dom, VARIANT pw) override
    {
        (void)pw;
        std::string s, u, d;
        if (!var_str(srv, &s) || !var_str(usr, &u) || !var_str(dom, &d)) return E_INVALIDARG;
        while (s.size() > 2 && s[0] == '\\' && s[1] == '\\') s.erase(0, 2);
        std::string me = computer_name();
        /* the local machine only: Titania has no remote scheduler */
        if (!s.empty() && strcasecmp(s.c_str(), me.c_str()) && strcasecmp(s.c_str(), "localhost") && s != "127.0.0.1" && s != "::1" && s != ".")
            return TS_HR_WIN32(1707);   /* RPC_S_INVALID_NET_ADDR */
        connected = true;
        server = me;
        user = u.empty() ? tt_user_name() : u;
        char *env = tt_env_get("USERDOMAIN");
        domain = !d.empty() ? d : env && *env ? env : me;
        free(env);
        return S_OK;
    }
    HRESULT WINAPI get_Connected(VARIANT_BOOL *v) override { return ts_poke_u16_ms(reinterpret_cast<uint16_t *>(v), (uint16_t)(connected ? VARIANT_TRUE : VARIANT_FALSE)) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_TargetServer(BSTR *v) override { if (!out_ok(v)) return E_POINTER; if (!connected) return ERR_ONLY_IF_CONNECTED; return out_str(server, v); }
    HRESULT WINAPI get_ConnectedUser(BSTR *v) override { if (!out_ok(v)) return E_POINTER; if (!connected) return ERR_ONLY_IF_CONNECTED; return out_str(user, v); }
    HRESULT WINAPI get_ConnectedDomain(BSTR *v) override { if (!out_ok(v)) return E_POINTER; if (!connected) return ERR_ONLY_IF_CONNECTED; return out_str(domain, v); }
    HRESULT WINAPI get_HighestVersion(DWORD *v) override { if (!out_ok(v)) return E_POINTER; if (!connected) return ERR_ONLY_IF_CONNECTED; return tt::com_poke_u32_ms(v, 0x00010004u) ? S_OK : E_POINTER; }
};

HRESULT create_service(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    TaskService *s = new (std::nothrow) TaskService;
    if (!s) return E_OUTOFMEMORY;
    HRESULT hr;
    { tt::AppCall app; hr = s->QueryInterface(iid, out); s->Release(); }
    return hr;
}

} // namespace

HRESULT ts::delete_task(const std::string &base, const std::string &name)
{
    std::vector<std::string> p;
    if (HRESULT hr = split_path(name.empty() ? "\\" : base, name.empty() ? base : name, &p)) return hr;
    if (p.empty()) return E_ACCESSDENIED_;
    bool dir; std::string h = host_path(p, &dir);
    if (h.empty()) return ERR_FILE_NOT_FOUND;
    if (dir) {
        std::vector<std::string> d, f;
        list_dir(h, &d, &f);
        return (!d.empty() || !f.empty()) ? ERR_DIR_NOT_EMPTY : E_ACCESSDENIED_;
    }
    if (HRESULT hr = may_change(join_path(p))) return hr;
    if (unlink(h.c_str())) return TS_HR_WIN32(5);
    drop_state(join_path(p));
    update_armed();
    request("reload", false);
    return S_OK;
}

/* a run on demand (IRegisteredTask::RunEx, schtasks /run): the instance's GUID */
HRESULT ts::run_task(const std::string &path, LONG flags, const std::vector<std::string> &args, std::string *guid)
{
    std::vector<std::string> p;
    if (HRESULT hr = split_path("\\", path, &p)) return hr;
    bool dir; std::string h = host_path(p, &dir);
    if (h.empty() || dir) return ERR_FILE_NOT_FOUND;
    Node *t;
    if (HRESULT hr = load_task(h, &t)) return hr;
    if (HRESULT hr = may_change(join_path(p))) { node_unref(t); return hr; }   /* an admin's task: admin-only, as Windows' default SD */
    bool demand = true, on = true;
    if (Node *e = find(t, "Settings/AllowStartOnDemand")) parse_bool(e->text, &demand);
    if (Node *e = find(t, "Settings/Enabled")) parse_bool(e->text, &on);
    node_unref(t);
    if (!demand) return SCHED_E_START_ON_DEMAND;
    if (!on && !(flags & 2 /* TASK_RUN_IGNORE_CONSTRAINTS */)) return SCHED_E_TASK_DISABLED;
    std::string line = "run\t" + join_path(p) + "\t" + std::to_string(flags);
    for (std::string a : args) { for (char &c : a) if (c == '\t' || c == '\n') c = ' '; line += "\t" + a; }
    std::string r = request(line, true);
    if (r.empty()) return SCHED_E_SERVICE_NOT_RUNNING;
    if (!r.compare(0, 4, "err\t")) return (HRESULT)strtoul(r.c_str() + 4, nullptr, 16);
    size_t a = r.find('\t'), b = r.find('\t', a + 1);   /* "ok\t<guid>\t<pid>" */
    if (guid) *guid = a == std::string::npos ? "" : r.substr(a + 1, b == std::string::npos ? std::string::npos : b - a - 1);
    return S_OK;
}
HRESULT ts::stop_task(const std::string &path)
{
    if (HRESULT hr = may_change(path)) return hr;
    if (instances(path).empty()) return S_OK;
    return request("stop\t" + path, false).empty() ? SCHED_E_SERVICE_NOT_RUNNING : S_OK;
}

TT_COM_CLASS(TaskScheduler, CLSID_TaskScheduler_, create_service)
extern void tt_com_register_progid(const char *progid, const GUID *clsid);   /* misc.cpp */
__attribute__((constructor)) static void taskschd_progids(void)
{
    /* CreateObject("Schedule.Service") of scripts and Inno Setup's CreateOleObject (IDispatch: FOLLOWUPS) */
    tt_com_register_progid("Schedule.Service", &CLSID_TaskScheduler_);
    tt_com_register_progid("Schedule.Service.1", &CLSID_TaskScheduler_);
}

WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
static WINAPI __attribute__((no_stack_protector)) HRESULT tt_taskschd_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID c{}, i{};
    if (!tt_probe_read_guid(clsid, &c) || !tt_probe_read_guid(iid, &i)) return E_INVALIDARG;
    if (!(c == CLSID_TaskScheduler_)) return (HRESULT)0x80040111;   /* CLASS_E_CLASSNOTAVAILABLE */
    return tt_com_builtin_class_object(c, i, out);
}
static WINAPI HRESULT tt_taskschd_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_taskschd_DllRegisterServer(void) { return S_OK; }

TT_EXPORTS("taskschd", taskschd,
    { "DllGetClassObject", (void *)tt_taskschd_DllGetClassObject }, { "DllCanUnloadNow", (void *)tt_taskschd_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_taskschd_DllRegisterServer }, { "DllUnregisterServer", (void *)tt_taskschd_DllRegisterServer })
