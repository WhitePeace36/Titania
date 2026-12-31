#pragma once
/* Shared svchost ServiceMain helper for minimal built-in service DLLs
 * (dhcpcsvc, mswsock, qwave): validates argv[0] (rejecting NULL, empty, or
 * >= 256-char names), registers a minimal STOP/INTERROGATE/SHUTDOWN control
 * handler, and steps START_PENDING -> RUNNING -> STOPPED. */
#include "titania.h"
#include <string.h>

#define TT_SVC_MAIN_CACHED_BUILTIN_(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

static WINAPI DWORD tt_svchost_ctrl_handler(DWORD ctrl, DWORD, void *, void *)
{
    return (ctrl == 1 /* SERVICE_CONTROL_STOP */ || ctrl == 4 /* SERVICE_CONTROL_INTERROGATE */ ||
            ctrl == 5 /* SERVICE_CONTROL_SHUTDOWN */) ? 0 : 120 /* ERROR_CALL_NOT_IMPLEMENTED */;
}

static inline void tt_svchost_service_main(const char16_t *def_name, DWORD argc, WCHAR **argv)
{
    const WCHAR *svc_name = reinterpret_cast<const WCHAR *>(def_name);
    if (argc > 0) {
        if (!argv || !tt_mem_readable(argv, sizeof(WCHAR *))) return;
        const WCHAR *a0 = nullptr;
        memcpy(&a0, argv, sizeof a0);
        size_t n = 0;
        if (!a0 || !tt_safe_cwcsnlen(a0, 256, &n) || n == 0) return;
        svc_name = a0;
    }
    using reg_ctrl_t = void *(WINAPI *)(const WCHAR *, DWORD (WINAPI *)(DWORD, DWORD, void *, void *), void *);
    using set_stat_t = BOOL (WINAPI *)(void *, const DWORD *);
    auto reg_ctrl = (reg_ctrl_t)TT_SVC_MAIN_CACHED_BUILTIN_("advapi32", "RegisterServiceCtrlHandlerExW");
    auto set_stat = (set_stat_t)TT_SVC_MAIN_CACHED_BUILTIN_("advapi32", "SetServiceStatus");
    if (!reg_ctrl || !set_stat) return;
    void *h = reg_ctrl(svc_name, tt_svchost_ctrl_handler, nullptr);
    if (!h) return;
    DWORD st[7] = { 0x20 /* SERVICE_WIN32_SHARE_PROCESS */, 2 /* SERVICE_START_PENDING */, 0, 0, 0, 1, 1000 };
    set_stat(h, st);
    st[1] = 4 /* SERVICE_RUNNING */; st[2] = 1 /* SERVICE_ACCEPT_STOP */; st[5] = 0; st[6] = 0;
    set_stat(h, st);
    st[1] = 1 /* SERVICE_STOPPED */; st[2] = 0;
    set_stat(h, st);
}

#undef TT_SVC_MAIN_CACHED_BUILTIN_
