/*
 * qmgr.dll: Background Intelligent Transfer Service (BITS) svchost service entry point.
 *
 * Exports ServiceMain (plus COM/DLL registration plumbing). When invoked by the SCM under
 * svchost, registers the BITS control handler, reports SERVICE_START_PENDING -> SERVICE_RUNNING,
 * waits for stop/shutdown control signals, and transitions cleanly to SERVICE_STOPPED.
 */
#include "titania.h"
#include "com.h"

namespace tt_qmgr {

static void *g_svc_status = nullptr;
static HANDLE g_stop_event = nullptr;
static DWORD g_svc_state = 1; /* SERVICE_STOPPED */

template <class F>
static inline F api(const char *dll, const char *name)
{
    return (F)tt_builtin_lookup(dll, name);
}

static void report_status(DWORD state, DWORD exit_code, DWORD wait_hint)
{
    auto set_stat = api<BOOL (WINAPI *)(void *, const DWORD *)>("advapi32", "SetServiceStatus");
    void *h = __atomic_load_n(&g_svc_status, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_svc_state, state, __ATOMIC_RELEASE);
    /* SERVICE_STATUS: SERVICE_WIN32_SHARE_PROCESS (0x20) */
    DWORD accepted = (state == 4 /* SERVICE_RUNNING */)
                   ? (1u /* STOP */ | 4u /* SHUTDOWN */)
                   : 0u;
    DWORD st[7] = { 0x20u, state, accepted, exit_code, 0u, 0u, wait_hint };
    if (set_stat && h) set_stat(h, st);
}

static WINAPI DWORD svc_ctrl(DWORD ctrl, DWORD, void *, void *)
{
    if (ctrl == 1 /* SERVICE_CONTROL_STOP */ || ctrl == 5 /* SERVICE_CONTROL_SHUTDOWN */) {
        report_status(3 /* SERVICE_STOP_PENDING */, 0, 0);
        HANDLE ev = __atomic_load_n(&g_stop_event, __ATOMIC_ACQUIRE);
        auto set_ev = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent");
        if (set_ev && ev) set_ev(ev);
        return 0; /* NO_ERROR */
    }
    if (ctrl == 4 /* SERVICE_CONTROL_INTERROGATE */) {
        report_status(__atomic_load_n(&g_svc_state, __ATOMIC_ACQUIRE), 0, 0);
        return 0;
    }
    return 120; /* ERROR_CALL_NOT_IMPLEMENTED */
}

} // namespace tt_qmgr

static WINAPI void tt_qmgr_ServiceMain(DWORD argc, LPWSTR *argv)
{
    const WCHAR *name = (const WCHAR *)u"BITS";
    if (argc) {
        size_t n = 0;
        if (!argv || !tt_mem_readable(argv, sizeof(*argv)) || !argv[0] || !tt_safe_cwcsnlen(argv[0], 256, &n) || !n)
            return;
        name = argv[0];
    }
    auto reg_ctrl = tt_qmgr::api<void *(WINAPI *)(const WCHAR *, DWORD (WINAPI *)(DWORD, DWORD, void *, void *), void *)>(
        "advapi32", "RegisterServiceCtrlHandlerExW");
    void *h = reg_ctrl ? reg_ctrl(name, tt_qmgr::svc_ctrl, nullptr) : nullptr;
    if (!h) return; /* Not started by the SCM */
    __atomic_store_n(&tt_qmgr::g_svc_status, h, __ATOMIC_RELEASE);
    tt_qmgr::report_status(2 /* SERVICE_START_PENDING */, 0, 3000);

    auto create_ev = tt_qmgr::api<HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *)>("kernel32", "CreateEventW");
    auto wait_one = tt_qmgr::api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject");
    auto close_h = tt_qmgr::api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    HANDLE ev = create_ev ? create_ev(nullptr, TRUE, FALSE, nullptr) : nullptr;
    if (!ev) {
        tt_qmgr::report_status(1 /* SERVICE_STOPPED */, tt_get_last_error(), 0);
        return;
    }
    __atomic_store_n(&tt_qmgr::g_stop_event, ev, __ATOMIC_RELEASE);
    tt_qmgr::report_status(4 /* SERVICE_RUNNING */, 0, 0);

    if (wait_one) wait_one(ev, 0xFFFFFFFFu /* INFINITE */);

    __atomic_store_n(&tt_qmgr::g_stop_event, nullptr, __ATOMIC_RELEASE);
    if (close_h) close_h(ev);
    tt_qmgr::report_status(1 /* SERVICE_STOPPED */, 0, 0);
}

static WINAPI HRESULT tt_qmgr_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_qmgr_DllUnregisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_qmgr_DllCanUnloadNow(void) { return S_FALSE; }

static WINAPI HRESULT tt_qmgr_DllGetClassObject(const GUID *clsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!clsid || !riid || !tt_mem_readable(clsid, sizeof(*clsid)) || !tt_mem_readable(riid, sizeof(*riid)))
        return E_INVALIDARG;
    return (HRESULT)0x80040111u /* CLASS_E_CLASSNOTAVAILABLE */;
}

TT_EXPORTS("qmgr", qmgr,
    { "DllCanUnloadNow",     (void *)tt_qmgr_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_qmgr_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_qmgr_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_qmgr_DllUnregisterServer },
    { "ServiceMain",         (void *)tt_qmgr_ServiceMain })
