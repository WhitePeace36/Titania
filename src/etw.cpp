/* etw.cpp: ETW providers (EventRegister, EventWrite, RegisterTraceGuids, the activity ID) and their ntdll Etw* names.
 * Titania keeps no trace sessions (security_access.cpp: the controllers and consumers), so no provider is ever
 * enabled: registration hands out real handles that are checked on every call, writes validate their arguments and
 * record nothing, EventEnabled/EventProviderEnabled answer FALSE and enable callbacks are never called. */
#include "titania.h"
#include "com.h"
#include <pthread.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <vector>

/* ------------------------------------------------------------------ registrations
 * A REGHANDLE is the slot's tag (high 32 bits) and slot index + 1 (low): a handle stays invalid after
 * EventUnregister even when its slot is reused. Lock-free: register claims a free slot with a CAS, unregister
 * clears it with one, and the write paths only load it. */
static const ULONG MAX_PROVIDERS = 2048;   /* Windows' per-process limit of registered providers */
static uint32_t reg_tags[MAX_PROVIDERS];   /* 0: free */
static uint32_t reg_next_tag;

static bool reg_valid(ULONGLONG h)
{
    uint32_t idx = (uint32_t)h - 1, tag = (uint32_t)(h >> 32);
    return idx < MAX_PROVIDERS && tag && __atomic_load_n(&reg_tags[idx], __ATOMIC_ACQUIRE) == tag;
}
static ULONG reg_add(ULONGLONG *h)
{
    uint32_t tag;
    do tag = __atomic_add_fetch(&reg_next_tag, 1, __ATOMIC_RELAXED); while (!tag);
    for (uint32_t i = 0; i < MAX_PROVIDERS; i++) {
        uint32_t free_tag = 0;
        if (__atomic_compare_exchange_n(&reg_tags[i], &free_tag, tag, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            *h = (ULONGLONG)tag << 32 | (i + 1);
            return ERROR_SUCCESS;
        }
    }
    *h = 0;
    return ERROR_NO_SYSTEM_RESOURCES;
}
static bool reg_remove(ULONGLONG h)
{
    uint32_t idx = (uint32_t)h - 1, tag = (uint32_t)(h >> 32);
    return idx < MAX_PROVIDERS && tag && __atomic_compare_exchange_n(&reg_tags[idx], &tag, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
}

/* ------------------------------------------------------------------ manifest and TraceLogging providers */
/* the enable callback would run here if a session had enabled the provider already; none can have */
static WINAPI ULONG tt_EventRegister(const GUID *provider, void *callback, void *ctx, ULONGLONG *h)
{
    (void)callback; (void)ctx;
    if (!provider || !h) return ERROR_INVALID_PARAMETER;
    return reg_add(h);
}
static WINAPI ULONG tt_EventUnregister(ULONGLONG h) { return reg_remove(h) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE; }

static const ULONG MAX_EVENT_DATA_DESCRIPTORS = 128;
static ULONG write_check(ULONGLONG h, const void *desc, ULONG n, const void *data)
{
    if (!reg_valid(h)) return ERROR_INVALID_HANDLE;
    if (!desc || n > MAX_EVENT_DATA_DESCRIPTORS || (n && !data)) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;   /* no session listens: nothing to record */
}
static WINAPI ULONG tt_EventWrite(ULONGLONG h, const void *desc, ULONG n, void *data) { return write_check(h, desc, n, data); }
static WINAPI ULONG tt_EventWriteTransfer(ULONGLONG h, const void *desc, const GUID *activity, const GUID *related, ULONG n, void *data)
{ (void)activity; (void)related; return write_check(h, desc, n, data); }
static WINAPI ULONG tt_EventWriteEx(ULONGLONG h, const void *desc, ULONG64 filter, ULONG flags, const GUID *activity, const GUID *related, ULONG n, void *data)
{ (void)filter; (void)flags; (void)activity; (void)related; return write_check(h, desc, n, data); }
static WINAPI ULONG tt_EventWriteString(ULONGLONG h, UCHAR level, ULONGLONG keyword, const WCHAR *s)
{
    (void)level; (void)keyword;
    if (!reg_valid(h)) return ERROR_INVALID_HANDLE;
    return s ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}
static WINAPI BOOLEAN tt_EventEnabled(ULONGLONG h, const void *desc) { (void)h; (void)desc; return FALSE; }
static WINAPI BOOLEAN tt_EventProviderEnabled(ULONGLONG h, UCHAR level, ULONGLONG keyword) { (void)h; (void)level; (void)keyword; return FALSE; }

/* EVENT_INFO_CLASS: EventProviderBinaryTrackInfo 0, EventProviderSetReserved1 1, EventProviderSetTraits 2,
 * EventProviderUseDescriptorType 3. Traits (TraceLogging's provider name and group) start with their UINT16
 * total size; UseDescriptorType takes a BOOLEAN. */
static WINAPI ULONG tt_EventSetInformation(ULONGLONG h, int cls, void *info, ULONG len)
{
    if (!reg_valid(h)) return ERROR_INVALID_HANDLE;
    switch (cls) {
    case 0: return ERROR_SUCCESS;
    case 2: {
        if (!info || len < sizeof(uint16_t)) return ERROR_INVALID_PARAMETER;
        uint16_t size; memcpy(&size, info, sizeof size);
        return size < sizeof size || size > len ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS;
    }
    case 3: return info && len >= sizeof(BOOLEAN) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
    default: return ERROR_NOT_SUPPORTED;
    }
}

/* ------------------------------------------------------------------ the thread's activity ID (TEB.ActivityId) */
/* unique on the machine: a per-process random half and a counter */
static void new_activity_id(GUID *id)
{
    static const uint64_t salt = [] { uint64_t s = 0; if (syscall(SYS_getrandom, &s, sizeof s, 0) != (long)sizeof s) s = (uint64_t)getpid() << 32 ^ (uintptr_t)&s; return s; }();
    static uint64_t counter;
    uint64_t n = __atomic_add_fetch(&counter, 1, __ATOMIC_RELAXED);
    memcpy(id, &n, 8);
    memcpy((BYTE *)id + 8, &salt, 8);
}
/* EVENT_ACTIVITY_CTRL_GET_ID 1, SET_ID 2, CREATE_ID 3, GET_SET_ID 4, CREATE_SET_ID 5 */
static WINAPI ULONG tt_EventActivityIdControl(ULONG code, GUID *id)
{
    if (!id || code < 1 || code > 5) return ERROR_INVALID_PARAMETER;
    BYTE *cur = tt_teb() + TEB_ActivityId;
    GUID old; memcpy(&old, cur, sizeof old);
    switch (code) {
    case 1: memcpy(id, &old, sizeof old); break;
    case 2: memcpy(cur, id, sizeof *id); break;
    case 3: new_activity_id(id); break;
    case 4: memcpy(cur, id, sizeof *id); memcpy(id, &old, sizeof old); break;
    case 5: { GUID n; new_activity_id(&n); memcpy(cur, &n, sizeof n); memcpy(id, &old, sizeof old); break; }
    }
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ classic (MOF/WPP) providers
 * The registration shares the provider table. A session would pass its logger handle to the control callback
 * (GetTraceLoggerHandle); none does, so every logger handle is invalid. */
struct trace_guid_reg_ { const GUID *guid; HANDLE reg; };   /* TRACE_GUID_REGISTRATION */
static ULONG register_trace_guids(void *cb, const GUID *control, ULONG n, trace_guid_reg_ *regs, ULONG64 *h)
{
    if (!cb || !control || !h || (n && !regs)) return ERROR_INVALID_PARAMETER;
    ULONG e = reg_add(h);
    if (e) return e;
    for (ULONG i = 0; i < n; i++) regs[i].reg = (HANDLE)(uintptr_t)*h;   /* opaque per-class handle */
    return ERROR_SUCCESS;
}
static WINAPI ULONG tt_RegisterTraceGuidsW(void *cb, void *ctx, const GUID *g, ULONG n, trace_guid_reg_ *regs, const WCHAR *mof, const WCHAR *res, ULONG64 *h)
{ (void)ctx; (void)mof; (void)res; return register_trace_guids(cb, g, n, regs, h); }
static WINAPI ULONG tt_RegisterTraceGuidsA(void *cb, void *ctx, const GUID *g, ULONG n, trace_guid_reg_ *regs, const char *mof, const char *res, ULONG64 *h)
{ (void)ctx; (void)mof; (void)res; return register_trace_guids(cb, g, n, regs, h); }
static WINAPI ULONG tt_UnregisterTraceGuids(ULONG64 h)
{
    if (!h) return ERROR_INVALID_PARAMETER;
    return reg_remove(h) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
static WINAPI ULONG tt_TraceEvent(ULONG64 logger, void *hdr) { (void)logger; return hdr ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER; }
static WINAPI ULONG64 tt_GetTraceLoggerHandle(void *buf) { (void)buf; tt_set_last_error(ERROR_INVALID_HANDLE); return (ULONG64)-1; }
static WINAPI ULONG tt_GetTraceEnableFlags(ULONG64 logger) { (void)logger; tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
static WINAPI UCHAR tt_GetTraceEnableLevel(ULONG64 logger) { (void)logger; tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
/* WPP's TraceMessage (varargs: cdecl) and TraceMessageVa (WMIAPI == stdcall: pops 24 bytes on x86;
 * mingw-w64's evntrace.h omits WMIAPI on TraceMessageVa, though libadvapi32.a/libntdll.a and Windows export @24) */
static CDECL ULONG tt_TraceMessage(ULONG64 logger, ULONG flags, const GUID *g, USHORT num) { (void)logger; (void)flags; (void)g; (void)num; return ERROR_INVALID_HANDLE; }
static WINAPI ULONG tt_TraceMessageVa(ULONG64 logger, ULONG flags, const GUID *g, USHORT num, void *args) { (void)logger; (void)flags; (void)g; (void)num; (void)args; return ERROR_INVALID_HANDLE; }

/* ------------------------------------------------------------------ ETW instance IDs & consumer callbacks */

#ifndef ERROR_WMI_GUID_NOT_FOUND
#define ERROR_WMI_GUID_NOT_FOUND 4200
#endif
#ifndef ERROR_WMI_INSTANCE_NOT_FOUND
#define ERROR_WMI_INSTANCE_NOT_FOUND 4201
#endif
#ifndef ERROR_CALL_NOT_IMPLEMENTED
#define ERROR_CALL_NOT_IMPLEMENTED 120
#endif
#ifndef ERROR_INSUFFICIENT_BUFFER
#define ERROR_INSUFFICIENT_BUFFER 122
#endif

struct event_instance_info_ { HANDLE reg; ULONG id; };
static ULONG trace_instance_seq;
static WINAPI ULONG tt_CreateTraceInstanceId(HANDLE reg, event_instance_info_ *info)
{
    if (!reg || !info) return ERROR_INVALID_PARAMETER;
    info->reg = reg;
    info->id = __atomic_add_fetch(&trace_instance_seq, 1, __ATOMIC_RELAXED);
    return ERROR_SUCCESS;
}
static WINAPI ULONG tt_TraceEventInstance(ULONG64 logger, void *hdr, void *inst, void *parent)
{
    (void)logger; (void)parent;
    if (!hdr || !inst) return ERROR_INVALID_PARAMETER;
    return ERROR_INVALID_HANDLE;
}

struct trace_cb_entry_ { GUID guid; void *cb; };
static pthread_mutex_t trace_cb_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<trace_cb_entry_> trace_cbs;
static WINAPI ULONG tt_SetTraceCallback(const GUID *guid, void *cb)
{
    if (!guid || !cb) return ERROR_INVALID_PARAMETER;
    pthread_mutex_lock(&trace_cb_lock);
    for (auto &e : trace_cbs) {
        if (e.guid == *guid) { e.cb = cb; pthread_mutex_unlock(&trace_cb_lock); return ERROR_SUCCESS; }
    }
    trace_cbs.push_back({ *guid, cb });
    pthread_mutex_unlock(&trace_cb_lock);
    return ERROR_SUCCESS;
}
static WINAPI ULONG tt_RemoveTraceCallback(const GUID *guid)
{
    if (!guid) return ERROR_INVALID_PARAMETER;
    pthread_mutex_lock(&trace_cb_lock);
    for (auto it = trace_cbs.begin(); it != trace_cbs.end(); ++it) {
        if (it->guid == *guid) { trace_cbs.erase(it); pthread_mutex_unlock(&trace_cb_lock); return ERROR_SUCCESS; }
    }
    pthread_mutex_unlock(&trace_cb_lock);
    return ERROR_WMI_GUID_NOT_FOUND;
}

/* ------------------------------------------------------------------ legacy WMI data-block APIs (advapi32 + wmi) */

static const ULONG MAX_WMI_BLOCKS = 512;
static uint32_t wmi_block_tags[MAX_WMI_BLOCKS];
static uint32_t wmi_block_seq;

static bool wmi_block_valid(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    if (!v || ((uint64_t)v >> 31) != 0) return false;
    uint32_t idx = (uint32_t)(v & 0xFFFFu);
    uint32_t tag = (uint32_t)(v >> 16);
    return idx < MAX_WMI_BLOCKS && tag && __atomic_load_n(&wmi_block_tags[idx], __ATOMIC_ACQUIRE) == tag;
}
static WINAPI ULONG tt_WmiOpenBlock(GUID *guid, ULONG access, HANDLE *handle)
{
    (void)access;
    if (!guid || !handle) return ERROR_INVALID_PARAMETER;
    uint32_t tag;
    do { tag = __atomic_add_fetch(&wmi_block_seq, 1, __ATOMIC_RELAXED) & 0x7FFF; } while (!tag);
    for (uint32_t i = 0; i < MAX_WMI_BLOCKS; i++) {
        uint32_t zero = 0;
        if (__atomic_compare_exchange_n(&wmi_block_tags[i], &zero, tag, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            *handle = (HANDLE)(uintptr_t)(((uintptr_t)tag << 16) | i);
            return ERROR_SUCCESS;
        }
    }
    *handle = nullptr;
    return ERROR_NO_SYSTEM_RESOURCES;
}
static WINAPI ULONG tt_WmiCloseBlock(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    if (!v || ((uint64_t)v >> 31) != 0) return ERROR_INVALID_HANDLE;
    uint32_t idx = (uint32_t)(v & 0xFFFFu);
    uint32_t tag = (uint32_t)(v >> 16);
    if (idx >= MAX_WMI_BLOCKS || !tag) return ERROR_INVALID_HANDLE;
    return __atomic_compare_exchange_n(&wmi_block_tags[idx], &tag, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)
        ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
static WINAPI void tt_WmiFreeBuffer(void *buf) { if (buf) tt_heap_free(buf); }
static WINAPI ULONG tt_WmiQueryAllDataA(HANDLE h, ULONG *size, void *buf)
{
    (void)buf;
    if (!size) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}
static WINAPI ULONG tt_WmiQueryAllDataW(HANDLE h, ULONG *size, void *buf) { return tt_WmiQueryAllDataA(h, size, buf); }
static WINAPI ULONG tt_WmiQuerySingleInstanceA(HANDLE h, const char *name, ULONG *size, void *buf)
{
    (void)buf;
    if (!name || !size) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}
static WINAPI ULONG tt_WmiQuerySingleInstanceW(HANDLE h, const WCHAR *name, ULONG *size, void *buf)
{
    (void)buf;
    if (!name || !size) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}
struct wmi_guid_info_ { ULONG size; BOOLEAN expensive; BOOLEAN event_only; };
static WINAPI ULONG tt_WmiQueryGuidInformation(HANDLE h, wmi_guid_info_ *info)
{
    if (!info) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    info->size = sizeof *info;
    info->expensive = FALSE;
    info->event_only = FALSE;
    return ERROR_SUCCESS;
}
static WINAPI ULONG tt_WmiNotificationRegistrationA(GUID *guid, BOOLEAN enable, void *info, ULONG_PTR ctx, ULONG flags)
{
    (void)enable; (void)info; (void)ctx; (void)flags;
    if (!guid) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI ULONG tt_WmiNotificationRegistrationW(GUID *guid, BOOLEAN enable, void *info, ULONG_PTR ctx, ULONG flags)
{
    return tt_WmiNotificationRegistrationA(guid, enable, info, ctx, flags);
}
static WINAPI ULONG tt_WmiMofEnumerateResourcesA(HANDLE h, ULONG *count, void **res)
{
    (void)h;
    if (!count || !res) return ERROR_INVALID_PARAMETER;
    *count = 0; *res = nullptr;
    return ERROR_SUCCESS;
}
static WINAPI ULONG tt_WmiMofEnumerateResourcesW(HANDLE h, ULONG *count, void **res) { return tt_WmiMofEnumerateResourcesA(h, count, res); }
static WINAPI ULONG tt_WmiExecuteMethodA(HANDLE h, const char *name, ULONG method, ULONG in_sz, void *in_buf, ULONG *out_sz, void *out_buf)
{
    (void)method; (void)in_sz; (void)in_buf; (void)out_sz; (void)out_buf;
    if (!name) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_CALL_NOT_IMPLEMENTED;
}
static WINAPI ULONG tt_WmiExecuteMethodW(HANDLE h, const WCHAR *name, ULONG method, ULONG in_sz, void *in_buf, ULONG *out_sz, void *out_buf)
{
    (void)method; (void)in_sz; (void)in_buf; (void)out_sz; (void)out_buf;
    if (!name) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_CALL_NOT_IMPLEMENTED;
}
static WINAPI ULONG tt_WmiSetSingleInstanceA(HANDLE h, const char *name, ULONG reserved, ULONG sz, void *buf)
{
    (void)reserved; (void)sz; (void)buf;
    if (!name || (sz && !buf)) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}
static WINAPI ULONG tt_WmiSetSingleInstanceW(HANDLE h, const WCHAR *name, ULONG reserved, ULONG sz, void *buf)
{
    (void)reserved; (void)sz; (void)buf;
    if (!name || (sz && !buf)) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}
static WINAPI ULONG tt_WmiSetSingleItemA(HANDLE h, const char *name, ULONG id, ULONG reserved, ULONG sz, void *buf)
{
    (void)id; (void)reserved; (void)sz; (void)buf;
    if (!name || (sz && !buf)) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}
static WINAPI ULONG tt_WmiSetSingleItemW(HANDLE h, const WCHAR *name, ULONG id, ULONG reserved, ULONG sz, void *buf)
{
    (void)id; (void)reserved; (void)sz; (void)buf;
    if (!name || (sz && !buf)) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}
static WINAPI ULONG tt_WmiDevInstToInstanceNameA(char *out, ULONG out_len, char *devinst, ULONG idx)
{
    if (!devinst) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    char tmp[32]; int n = snprintf(tmp, sizeof tmp, "_%lu", (unsigned long)idx);
    size_t dl = strlen(devinst), need = dl + (size_t)n + 1;
    if (!out || out_len < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return (ULONG)need; }
    memcpy(out, devinst, dl); memcpy(out + dl, tmp, (size_t)n + 1);
    return (ULONG)need;
}
static WINAPI ULONG tt_WmiDevInstToInstanceNameW(WCHAR *out, ULONG out_len, WCHAR *devinst, ULONG idx)
{
    if (!devinst) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    char tmp[32]; int n = snprintf(tmp, sizeof tmp, "_%lu", (unsigned long)idx);
    size_t dl = tt_wcslen(devinst), need = dl + (size_t)n + 1;
    if (!out || out_len < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return (ULONG)need; }
    memcpy(out, devinst, dl * sizeof(WCHAR));
    for (int i = 0; i <= n; i++) out[dl + (size_t)i] = (WCHAR)tmp[i];
    return (ULONG)need;
}
static WINAPI ULONG tt_WmiEnumerateGuids(GUID *guids, ULONG *count)
{
    (void)guids;
    if (!count) return ERROR_INVALID_PARAMETER;
    *count = 0;
    return ERROR_SUCCESS;
}
static WINAPI ULONG tt_WmiFileHandleToInstanceNameA(HANDLE h, HANDLE file, ULONG *len, char *out)
{
    (void)file; (void)out;
    if (!len) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}
static WINAPI ULONG tt_WmiFileHandleToInstanceNameW(HANDLE h, HANDLE file, ULONG *len, WCHAR *out)
{
    (void)file; (void)out;
    if (!len) return ERROR_INVALID_PARAMETER;
    if (!wmi_block_valid(h)) return ERROR_INVALID_HANDLE;
    return ERROR_WMI_INSTANCE_NOT_FOUND;
}

TT_EXPORTS("advapi32", etw_provider, TT_X(EventRegister), TT_X(EventUnregister), TT_X(EventWrite), TT_X(EventWriteTransfer),
    TT_X(EventWriteEx), TT_X(EventWriteString), TT_X(EventEnabled), TT_X(EventProviderEnabled), TT_X(EventSetInformation),
    TT_X(EventActivityIdControl), TT_X(RegisterTraceGuidsW), TT_X(RegisterTraceGuidsA), TT_X(UnregisterTraceGuids), TT_X(TraceEvent),
    TT_X(GetTraceLoggerHandle), TT_X(GetTraceEnableFlags), TT_X(GetTraceEnableLevel), TT_X(TraceMessage), TT_X(TraceMessageVa),
    TT_X(CreateTraceInstanceId), TT_X(TraceEventInstance), TT_X(SetTraceCallback), TT_X(RemoveTraceCallback),
    TT_X(WmiOpenBlock), TT_X(WmiCloseBlock), TT_X(WmiFreeBuffer), TT_X(WmiQueryAllDataA), TT_X(WmiQueryAllDataW),
    TT_X(WmiQuerySingleInstanceA), TT_X(WmiQuerySingleInstanceW), TT_X(WmiQueryGuidInformation),
    TT_X(WmiNotificationRegistrationA), TT_X(WmiNotificationRegistrationW), TT_X(WmiMofEnumerateResourcesA),
    TT_X(WmiMofEnumerateResourcesW), TT_X(WmiExecuteMethodA), TT_X(WmiExecuteMethodW),
    TT_X(WmiSetSingleInstanceA), TT_X(WmiSetSingleInstanceW), TT_X(WmiSetSingleItemA), TT_X(WmiSetSingleItemW),
    TT_X(WmiDevInstToInstanceNameA), TT_X(WmiDevInstToInstanceNameW), TT_X(WmiEnumerateGuids),
    TT_X(WmiFileHandleToInstanceNameA), TT_X(WmiFileHandleToInstanceNameW))
/* wmi.dll forwards all ETW provider & legacy WMI exports to advapi32 on Windows */
TT_EXPORTS("wmi", wmi_etw_provider,
    TT_X(RegisterTraceGuidsW), TT_X(RegisterTraceGuidsA), TT_X(UnregisterTraceGuids), TT_X(TraceEvent),
    TT_X(GetTraceLoggerHandle), TT_X(GetTraceEnableFlags), TT_X(GetTraceEnableLevel),
    TT_X(CreateTraceInstanceId), TT_X(TraceEventInstance), TT_X(SetTraceCallback), TT_X(RemoveTraceCallback),
    TT_X(WmiOpenBlock), TT_X(WmiCloseBlock), TT_X(WmiFreeBuffer), TT_X(WmiQueryAllDataA), TT_X(WmiQueryAllDataW),
    TT_X(WmiQuerySingleInstanceA), TT_X(WmiQuerySingleInstanceW), TT_X(WmiQueryGuidInformation),
    TT_X(WmiNotificationRegistrationA), TT_X(WmiNotificationRegistrationW), TT_X(WmiMofEnumerateResourcesA),
    TT_X(WmiMofEnumerateResourcesW), TT_X(WmiExecuteMethodA), TT_X(WmiExecuteMethodW),
    TT_X(WmiSetSingleInstanceA), TT_X(WmiSetSingleInstanceW), TT_X(WmiSetSingleItemA), TT_X(WmiSetSingleItemW),
    TT_X(WmiDevInstToInstanceNameA), TT_X(WmiDevInstToInstanceNameW), TT_X(WmiEnumerateGuids),
    TT_X(WmiFileHandleToInstanceNameA), TT_X(WmiFileHandleToInstanceNameW))
/* ntdll's names: advapi32 and kernelbase forward these to them on Windows */
#define TT_ETW(n) { "Etw" #n, (void *)tt_##n }
TT_EXPORTS("ntdll", etw_ntdll, TT_ETW(EventRegister), TT_ETW(EventUnregister), TT_ETW(EventWrite), TT_ETW(EventWriteTransfer),
    TT_ETW(EventWriteEx), TT_ETW(EventWriteString), TT_ETW(EventEnabled), TT_ETW(EventProviderEnabled), TT_ETW(EventSetInformation),
    TT_ETW(EventActivityIdControl), TT_ETW(RegisterTraceGuidsW), TT_ETW(RegisterTraceGuidsA), TT_ETW(UnregisterTraceGuids),
    { "EtwLogTraceEvent", (void *)tt_TraceEvent }, TT_ETW(GetTraceLoggerHandle), TT_ETW(GetTraceEnableFlags), TT_ETW(GetTraceEnableLevel),
    TT_ETW(TraceMessage), TT_ETW(TraceMessageVa))
