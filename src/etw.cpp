/* etw.cpp: ETW providers (EventRegister, EventWrite, RegisterTraceGuids, the activity ID) and their ntdll Etw* names.
 * Titania keeps no trace sessions (security_access.cpp: the controllers and consumers), so no provider is ever
 * enabled: registration hands out real handles that are checked on every call, writes validate their arguments and
 * record nothing, EventEnabled/EventProviderEnabled answer FALSE and enable callbacks are never called. */
#include "titania.h"
#include "com.h"
#include <sys/syscall.h>
#include <unistd.h>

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

TT_EXPORTS("advapi32", etw_provider, TT_X(EventRegister), TT_X(EventUnregister), TT_X(EventWrite), TT_X(EventWriteTransfer),
    TT_X(EventWriteEx), TT_X(EventWriteString), TT_X(EventEnabled), TT_X(EventProviderEnabled), TT_X(EventSetInformation),
    TT_X(EventActivityIdControl), TT_X(RegisterTraceGuidsW), TT_X(RegisterTraceGuidsA), TT_X(UnregisterTraceGuids), TT_X(TraceEvent),
    TT_X(GetTraceLoggerHandle), TT_X(GetTraceEnableFlags), TT_X(GetTraceEnableLevel), TT_X(TraceMessage), TT_X(TraceMessageVa))
/* ntdll's names: advapi32 and kernelbase forward these to them on Windows */
#define TT_ETW(n) { "Etw" #n, (void *)tt_##n }
TT_EXPORTS("ntdll", etw_ntdll, TT_ETW(EventRegister), TT_ETW(EventUnregister), TT_ETW(EventWrite), TT_ETW(EventWriteTransfer),
    TT_ETW(EventWriteEx), TT_ETW(EventWriteString), TT_ETW(EventEnabled), TT_ETW(EventProviderEnabled), TT_ETW(EventSetInformation),
    TT_ETW(EventActivityIdControl), TT_ETW(RegisterTraceGuidsW), TT_ETW(RegisterTraceGuidsA), TT_ETW(UnregisterTraceGuids),
    { "EtwLogTraceEvent", (void *)tt_TraceEvent }, TT_ETW(GetTraceLoggerHandle), TT_ETW(GetTraceEnableFlags), TT_ETW(GetTraceEnableLevel),
    TT_ETW(TraceMessage), TT_ETW(TraceMessageVa))
