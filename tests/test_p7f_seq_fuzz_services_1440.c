/*
 * Phase 7.2 Stateful Differential Sequence Fuzzer: SCM & Standard Windows 11 Services.
 *
 * Tests all 18 newly added Win11 26100 services, key existing builtins & drivers,
 * mixed-case / nonexistent / invalid names, and ephemeral custom services across:
 *   - Stage 1: Deterministic SCM + HKLM\SYSTEM\CurrentControlSet\Services lockstep
 *              parity, EnumServicesStatusExW presence, and cross-process visibility.
 *   - Stage 2: Seeded stateful randomized sequences (OpenSCManagerW, OpenServiceW,
 *              QueryServiceStatus/Ex, QueryServiceConfig/2W, EnumServicesStatusExW,
 *              StartServiceW, ControlService, ChangeServiceConfigW, Registry lockstep,
 *              NotifyServiceStatusChangeW, CreateServiceW/DeleteService/CloseServiceHandle).
 *   - Stage 3: Adversarial boundary / wrong-handle-type / unmapped-pointer checks.
 *
 * Normalized DIFF\t... traces are 100% deterministic across runs, x64 vs i386, and Win11.
 */
#define SF_DEFAULT_SEEDS 12u
#define SF_DEFAULT_STEPS 32u
#define SF_HEAVY_SEEDS   64u
#include "seq_fuzz_common.h"

#include <ctype.h>
#include <wchar.h>

#ifndef SERVICE_CONFIG_PREFERRED_NODE
#define SERVICE_CONFIG_PREFERRED_NODE 9
#endif
#ifndef SERVICE_CONFIG_RUNLEVEL_INFO
#define SERVICE_CONFIG_RUNLEVEL_INFO 11
#endif
#ifndef SERVICE_CONFIG_LAUNCH_PROTECTED
#define SERVICE_CONFIG_LAUNCH_PROTECTED 12
#endif
#ifndef SERVICE_CONTROL_STATUS_REASON_INFO
#define SERVICE_CONTROL_STATUS_REASON_INFO 1
#endif
#ifndef ERROR_ALREADY_REGISTERED
#define ERROR_ALREADY_REGISTERED 1242L
#endif

static const char *const kPool = "services";

/* ---- Target Service Catalog ---- */

typedef struct svc_target_t {
    const WCHAR *name;
    const char  *tag;
    DWORD        type;          /* configured dwServiceType */
    DWORD        start;         /* configured dwStartType */
    int          init_running;  /* 1 if running on clean boot */
    int          demand_toggle; /* 1 if stopped demand-start builtin toggleable in fuzzer */
    int          no_split;      /* 1 if never svchost-split (stays 0x20 when running) */
    int          is_driver;     /* 1 if kernel/FS driver (no ObjectName, pid always 0) */
    int          has_host;      /* 1 if backed by real demand-started host process (Schedule) */
    int          controls;      /* expected dwControlsAccepted when running */
    int          in_registry;   /* 1 if present in HKLM\SYSTEM\CurrentControlSet\Services */
} svc_target_t;

static const svc_target_t kTargets[] = {
    /* 18 newly added Win11 26100 services */
    { L"msiserver",            "msiserver",            0x10, 3, 0, 1, 0, 0, 0, 5,      1 },
    { L"DcomLaunch",           "DcomLaunch",           0x20, 2, 1, 0, 1, 0, 0, 0,      1 },
    { L"RpcEptMapper",         "RpcEptMapper",         0x20, 2, 1, 0, 1, 0, 0, 0,      1 },
    { L"TrustedInstaller",     "TrustedInstaller",     0x10, 3, 0, 1, 0, 0, 0, 5,      1 },
    { L"AudioEndpointBuilder", "AudioEndpointBuilder", 0x20, 2, 1, 0, 0, 0, 0, 1,      1 },
    { L"BFE",                  "BFE",                  0x20, 2, 1, 0, 0, 0, 0, 1,      1 },
    { L"mpssvc",               "mpssvc",               0x20, 2, 1, 0, 0, 0, 0, 1,      1 },
    { L"NlaSvc",               "NlaSvc",               0x20, 2, 1, 0, 0, 0, 0, 1,      1 },
    { L"netprofm",             "netprofm",             0x20, 3, 1, 0, 0, 0, 0, 1,      1 },
    { L"LanmanServer",         "LanmanServer",         0x20, 2, 1, 0, 0, 0, 0, 1,      1 },
    { L"WinHttpAutoProxySvc",  "WinHttpAutoProxySvc",  0x20, 3, 0, 1, 0, 0, 0, 1,      1 },
    { L"VaultSvc",             "VaultSvc",             0x20, 3, 0, 1, 1, 0, 0, 1,      1 },
    { L"FontCache",            "FontCache",            0x20, 2, 1, 0, 0, 0, 0, 1,      1 },
    { L"SENS",                 "SENS",                 0x20, 2, 1, 0, 0, 0, 0, 1,      1 },
    { L"hidserv",              "hidserv",              0x20, 3, 0, 1, 0, 0, 0, 1,      1 },
    { L"WlanSvc",              "WlanSvc",              0x20, 3, 0, 1, 0, 0, 0, 1,      1 },
    { L"LSM",                  "LSM",                  0x20, 2, 1, 0, 1, 0, 0, 0,      1 },
    { L"SamSs",                "SamSs",                0x20, 2, 1, 0, 1, 0, 0, 0,      1 },
    /* 10 key existing builtins & drivers */
    { L"RpcSs",                "RpcSs",                0x20, 2, 1, 0, 1, 0, 0, 0xC0,   1 },
    { L"EventLog",             "EventLog",             0x20, 2, 1, 0, 0, 0, 0, 5,      1 },
    { L"Spooler",              "Spooler",              0x10, 3, 0, 1, 0, 0, 0, 1,      1 },
    { L"stisvc",               "stisvc",               0x20, 3, 0, 1, 0, 0, 0, 1,      1 },
    { L"wuauserv",             "wuauserv",             0x20, 3, 0, 1, 0, 0, 0, 1,      1 },
    { L"BITS",                 "BITS",                 0x20, 3, 1, 0, 0, 0, 0, 1,      1 },
    { L"Winmgmt",              "Winmgmt",              0x20, 2, 1, 0, 0, 0, 0, 1,      1 },
    { L"Schedule",             "Schedule",             0x20, 2, 1, 0, 0, 0, 1, 0x12C5, 1 },
    { L"Tcpip",                "Tcpip",                0x01, 0, 1, 0, 1, 1, 0, 1,      1 },
    { L"Serial",               "Serial",               0x01, 3, 0, 1, 1, 1, 0, 1,      1 },
};
#define N_TARGETS ((int)(sizeof(kTargets) / sizeof(kTargets[0])))

static const struct { const WCHAR *name; const char *tag; int canonical_idx; } kVariants[] = {
    { L"MSISERVER",       "MSISERVER",       0 },
    { L"bfe",             "bfe",             5 },
    { L"StiSvc",          "StiSvc",          21 },
    { L"dcomlaunch",      "dcomlaunch",      1 },
    { L"Wuauserv",        "Wuauserv",        22 },
    { L"NoSuchSvc1440",   "NoSuchSvc1440",   -1 },
    { L"",                "empty",           -1 },
    { L"Bad/Name1440",    "BadSlash",        -1 },
    { L"Bad\\Name1440",   "BadBackslash",    -1 },
};
#define N_VARIANTS ((int)(sizeof(kVariants) / sizeof(kVariants[0])))

/* Indices of demand-start toggleable Win32 builtins (for quick selection) */
static const int kDemandWin32[] = { 0, 3, 10, 11, 14, 15, 20, 21, 22 };
#define N_DEMAND_WIN32 ((int)(sizeof(kDemandWin32) / sizeof(kDemandWin32[0])))

/* ---- Normalization & Utility Helpers ---- */

static uint32_t hash_wstr_ci(const WCHAR *s) {
    uint64_t h = 0xCBF29CE484222325ULL;
    if (!s) return 0;
    for (; *s; s++) {
        uint16_t c = (uint16_t)*s;
        if (c >= 'A' && c <= 'Z') c = (uint16_t)(c - 'A' + 'a');
        h ^= (uint64_t)(c & 0xFFu);
        h *= 0x100000001B3ULL;
        h ^= (uint64_t)(c >> 8);
        h *= 0x100000001B3ULL;
    }
    return (uint32_t)(h ^ (h >> 32));
}

static DWORD expected_runtime_type(const svc_target_t *t, DWORD state) {
    if (state != SERVICE_STOPPED && t->type == SERVICE_WIN32_SHARE_PROCESS && !t->no_split)
        return SERVICE_WIN32_OWN_PROCESS | SERVICE_WIN32_SHARE_PROCESS;
    return t->type;
}

static void check_status_invariants(sf_config_t *cfg, uint64_t seed, uint32_t step,
                                    const char *op, const svc_target_t *t,
                                    const SERVICE_STATUS_PROCESS *ssp) {
    DWORD want_type = expected_runtime_type(t, ssp->dwCurrentState);
    SF_CHECK_CONT(cfg, kPool, seed, step, op,
                  ssp->dwServiceType == want_type,
                  "%s type=0x%lx want=0x%lx state=%lu",
                  t->tag, (unsigned long)ssp->dwServiceType,
                  (unsigned long)want_type, (unsigned long)ssp->dwCurrentState);
    if (ssp->dwCurrentState == SERVICE_RUNNING) {
        if (t->is_driver) {
            SF_CHECK_CONT(cfg, kPool, seed, step, op,
                          ssp->dwProcessId == 0,
                          "%s driver running must have pid=0, got %lu",
                          t->tag, (unsigned long)ssp->dwProcessId);
        } else {
            SF_CHECK_CONT(cfg, kPool, seed, step, op,
                          ssp->dwProcessId != 0,
                          "%s Win32 running must have pid!=0", t->tag);
        }
        SF_CHECK_CONT(cfg, kPool, seed, step, op,
                      ssp->dwControlsAccepted == (DWORD)t->controls,
                      "%s controls=0x%lx want=0x%lx",
                      t->tag, (unsigned long)ssp->dwControlsAccepted,
                      (unsigned long)t->controls);
    } else if (ssp->dwCurrentState == SERVICE_STOPPED) {
        SF_CHECK_CONT(cfg, kPool, seed, step, op,
                      ssp->dwProcessId == 0 && ssp->dwControlsAccepted == 0,
                      "%s stopped must have pid=0 ctrl=0, got pid=%lu ctrl=0x%lx",
                      t->tag, (unsigned long)ssp->dwProcessId,
                      (unsigned long)ssp->dwControlsAccepted);
    }
}

static int run_child_check(const WCHAR *svc_name, DWORD want_state) {
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 128];
    if (!GetModuleFileNameW(NULL, self, MAX_PATH)) return -1;
    _snwprintf(cmd, MAX_PATH + 128, L"\"%ls\" --child-check %ls %lu",
               self, svc_name, (unsigned long)want_state);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
        return -2;
    DWORD w = WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = 999;
    if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
    else TerminateProcess(pi.hProcess, 998);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (w == WAIT_OBJECT_0) ? (int)ec : -3;
}

static int child_check_main(const char *svc_ascii, DWORD want_state) {
    WCHAR wname[128];
    int n = MultiByteToWideChar(CP_UTF8, 0, svc_ascii, -1, wname, 128);
    if (n <= 0) return 2;
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return 3;
    SC_HANDLE hs = OpenServiceW(scm, wname, SERVICE_QUERY_STATUS);
    if (!hs) { CloseServiceHandle(scm); return 4; }
    SERVICE_STATUS_PROCESS ssp;
    DWORD need = 0;
    memset(&ssp, 0, sizeof(ssp));
    BOOL ok = QueryServiceStatusEx(hs, SC_STATUS_PROCESS_INFO, (BYTE *)&ssp, sizeof(ssp), &need);
    CloseServiceHandle(hs);
    CloseServiceHandle(scm);
    if (!ok) return 5;
    if (ssp.dwCurrentState != want_state) return 6;
    if (want_state == SERVICE_RUNNING && ssp.dwProcessId == 0) return 7;
    if (want_state == SERVICE_STOPPED && ssp.dwProcessId != 0) return 8;
    return 0;
}

/* Verify HKLM\SYSTEM\CurrentControlSet\Services\<name> matches SCM QueryServiceConfigW */
static uint32_t verify_reg_lockstep(sf_config_t *cfg, uint64_t seed, uint32_t step,
                                    const char *op, SC_HANDLE scm,
                                    const svc_target_t *t, DWORD *out_err) {
    *out_err = 0;
    SC_HANDLE hs = OpenServiceW(scm, t->name, SERVICE_QUERY_CONFIG);
    if (!hs) { *out_err = GetLastError(); return 0; }
    BYTE qbuf[4096];
    DWORD need = 0;
    QUERY_SERVICE_CONFIGW *qc = (QUERY_SERVICE_CONFIGW *)qbuf;
    if (!QueryServiceConfigW(hs, qc, sizeof(qbuf), &need)) {
        *out_err = GetLastError();
        CloseServiceHandle(hs);
        return 0;
    }

    WCHAR keypath[256];
    _snwprintf(keypath, 256, L"SYSTEM\\CurrentControlSet\\Services\\%ls", t->name);
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, keypath, 0, KEY_READ, &hk);
    if (rc != ERROR_SUCCESS) {
        *out_err = (DWORD)rc;
        SF_CHECK_CONT(cfg, kPool, seed, step, op, 0,
                      "RegOpenKeyExW(%s) rc=%ld", t->tag, (long)rc);
        CloseServiceHandle(hs);
        return 0;
    }

    DWORD rtype = 0, dw = 0, cb = sizeof(dw);
    rc = RegQueryValueExW(hk, L"Type", NULL, &rtype, (BYTE *)&dw, &cb);
    SF_CHECK_CONT(cfg, kPool, seed, step, op,
                  rc == ERROR_SUCCESS && rtype == REG_DWORD && dw == qc->dwServiceType,
                  "%s reg Type=%lu scm=%lu rc=%ld", t->tag,
                  (unsigned long)dw, (unsigned long)qc->dwServiceType, (long)rc);

    cb = sizeof(dw);
    rc = RegQueryValueExW(hk, L"Start", NULL, &rtype, (BYTE *)&dw, &cb);
    SF_CHECK_CONT(cfg, kPool, seed, step, op,
                  rc == ERROR_SUCCESS && rtype == REG_DWORD && dw == qc->dwStartType,
                  "%s reg Start=%lu scm=%lu rc=%ld", t->tag,
                  (unsigned long)dw, (unsigned long)qc->dwStartType, (long)rc);

    cb = sizeof(dw);
    rc = RegQueryValueExW(hk, L"ErrorControl", NULL, &rtype, (BYTE *)&dw, &cb);
    SF_CHECK_CONT(cfg, kPool, seed, step, op,
                  rc == ERROR_SUCCESS && rtype == REG_DWORD && dw == qc->dwErrorControl,
                  "%s reg ErrorControl=%lu scm=%lu rc=%ld", t->tag,
                  (unsigned long)dw, (unsigned long)qc->dwErrorControl, (long)rc);

    WCHAR disp[256];
    cb = sizeof(disp);
    rc = RegQueryValueExW(hk, L"DisplayName", NULL, &rtype, (BYTE *)disp, &cb);
    SF_CHECK_CONT(cfg, kPool, seed, step, op,
                  rc == ERROR_SUCCESS && rtype == REG_SZ && _wcsicmp(disp, qc->lpDisplayName) == 0,
                  "%s reg DisplayName mismatch rc=%ld", t->tag, (long)rc);

    WCHAR img[512], exp_img[512];
    cb = sizeof(img);
    rc = RegQueryValueExW(hk, L"ImagePath", NULL, &rtype, (BYTE *)img, &cb);
    if (rc == ERROR_SUCCESS && (rtype == REG_EXPAND_SZ || rtype == REG_SZ)) {
        DWORD en = ExpandEnvironmentStringsW(img, exp_img, 512);
        SF_CHECK_CONT(cfg, kPool, seed, step, op,
                      en > 0 && _wcsicmp(exp_img, qc->lpBinaryPathName) == 0,
                      "%s reg ImagePath=%ls vs scm=%ls", t->tag, exp_img, qc->lpBinaryPathName);
    } else {
        SF_CHECK_CONT(cfg, kPool, seed, step, op, 0,
                      "%s reg ImagePath missing rc=%ld rtype=%lu",
                      t->tag, (long)rc, (unsigned long)rtype);
    }

    uint32_t h = hash_wstr_ci(qc->lpBinaryPathName) ^ hash_wstr_ci(qc->lpDisplayName);
    if (!t->is_driver) {
        WCHAR acct[128];
        cb = sizeof(acct);
        rc = RegQueryValueExW(hk, L"ObjectName", NULL, &rtype, (BYTE *)acct, &cb);
        SF_CHECK_CONT(cfg, kPool, seed, step, op,
                      rc == ERROR_SUCCESS && rtype == REG_SZ &&
                      _wcsicmp(acct, qc->lpServiceStartName) == 0,
                      "%s reg ObjectName mismatch rc=%ld", t->tag, (long)rc);
        h ^= hash_wstr_ci(qc->lpServiceStartName);
    }

    RegCloseKey(hk);
    CloseServiceHandle(hs);
    return h;
}

/* ---- Notify Callback State ---- */

static SERVICE_NOTIFYW g_notify_buf;
static volatile LONG   g_notify_fired;
static DWORD           g_notify_trig;
static DWORD           g_notify_state;
static int             g_notify_pid_nz;

static void CALLBACK on_svc_notify(void *param) {
    SERVICE_NOTIFYW *n = (SERVICE_NOTIFYW *)param;
    g_notify_trig   = n->dwNotificationTriggered;
    g_notify_state  = n->ServiceStatus.dwCurrentState;
    g_notify_pid_nz = n->ServiceStatus.dwProcessId != 0 ? 1 : 0;
    if (n->pszServiceNames) LocalFree(n->pszServiceNames);
    InterlockedExchange(&g_notify_fired, 1);
}

static void reset_all_demand_builtins(SC_HANDLE scm) {
    for (int i = 0; i < N_TARGETS; i++) {
        if (!kTargets[i].demand_toggle) continue;
        SC_HANDLE hs = OpenServiceW(scm, kTargets[i].name, SERVICE_QUERY_STATUS | SERVICE_STOP);
        if (!hs) continue;
        SERVICE_STATUS st;
        if (QueryServiceStatus(hs, &st) && st.dwCurrentState != SERVICE_STOPPED)
            ControlService(hs, SERVICE_CONTROL_STOP, &st);
        CloseServiceHandle(hs);
    }
}

/* ---- Stage 1: Deterministic Parity & Cross-Process Baseline ---- */

static void run_stage1(sf_config_t *cfg) {
    uint32_t step = 0;
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    SF_CHECK_CONT(cfg, kPool, 0, step, "s1_open_scm", scm != NULL,
                  "OpenSCManagerW failed gle=%lu", (unsigned long)GetLastError());
    if (!scm) return;
    reset_all_demand_builtins(scm);

    /* 1. All 28 target services: SCM status/config + Registry lockstep */
    for (int i = 0; i < N_TARGETS; i++, step++) {
        const svc_target_t *t = &kTargets[i];
        sf_set_ctx(cfg, kPool, 0, step, "s1_parity");
        SC_HANDLE hs = OpenServiceW(scm, t->name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
        SF_CHECK_CONT(cfg, kPool, 0, step, "s1_parity", hs != NULL,
                      "OpenServiceW(%s) gle=%lu", t->tag, (unsigned long)GetLastError());
        if (!hs) continue;

        SERVICE_STATUS st;
        SERVICE_STATUS_PROCESS ssp;
        DWORD need = 0;
        memset(&st, 0, sizeof(st));
        memset(&ssp, 0, sizeof(ssp));
        BOOL ok1 = QueryServiceStatus(hs, &st);
        BOOL ok2 = QueryServiceStatusEx(hs, SC_STATUS_PROCESS_INFO, (BYTE *)&ssp, sizeof(ssp), &need);
        SF_CHECK_CONT(cfg, kPool, 0, step, "s1_parity",
                      ok1 && ok2 && need == sizeof(SERVICE_STATUS_PROCESS) &&
                      st.dwServiceType == ssp.dwServiceType &&
                      st.dwCurrentState == ssp.dwCurrentState &&
                      st.dwControlsAccepted == ssp.dwControlsAccepted,
                      "%s status mismatch ok1=%d ok2=%d", t->tag, ok1, ok2);
        DWORD want_state = t->init_running ? SERVICE_RUNNING : SERVICE_STOPPED;
        SF_CHECK_CONT(cfg, kPool, 0, step, "s1_parity",
                      ssp.dwCurrentState == want_state,
                      "%s init state=%lu want=%lu", t->tag,
                      (unsigned long)ssp.dwCurrentState, (unsigned long)want_state);
        check_status_invariants(cfg, 0, step, "s1_parity", t, &ssp);

        /* QueryServiceConfigW: zero-size probe then full */
        DWORD qneed = 0;
        sf_gle_arm();
        BOOL q0 = QueryServiceConfigW(hs, NULL, 0, &qneed);
        DWORD q0_gle = sf_gle_read();
        SF_CHECK_CONT(cfg, kPool, 0, step, "s1_parity",
                      !q0 && q0_gle == ERROR_INSUFFICIENT_BUFFER &&
                      qneed >= sizeof(QUERY_SERVICE_CONFIGW),
                      "%s qsc0 ok=%d gle=%lu need=%lu", t->tag, q0,
                      (unsigned long)q0_gle, (unsigned long)qneed);

        BYTE qbuf[4096];
        DWORD qneed2 = 0;
        BOOL q1 = QueryServiceConfigW(hs, (QUERY_SERVICE_CONFIGW *)qbuf, sizeof(qbuf), &qneed2);
        QUERY_SERVICE_CONFIGW *qc = (QUERY_SERVICE_CONFIGW *)qbuf;
        SF_CHECK_CONT(cfg, kPool, 0, step, "s1_parity",
                      q1 && qneed2 == qneed && qc->dwServiceType == t->type &&
                      qc->dwStartType == t->start && qc->dwErrorControl == SERVICE_ERROR_NORMAL,
                      "%s qsc1 ok=%d type=%lu start=%lu", t->tag, q1,
                      (unsigned long)qc->dwServiceType, (unsigned long)qc->dwStartType);

        DWORD rerr = 0;
        uint32_t rhash = verify_reg_lockstep(cfg, 0, step, "s1_parity", scm, t, &rerr);
        CloseServiceHandle(hs);

        sf_log_step(cfg, kPool, 0, step, "s1_parity", 1, rerr,
                    "svc=%s st=%lu ty=0x%lx pid=%d qstr=%lu h=%08x",
                    t->tag, (unsigned long)ssp.dwCurrentState,
                    (unsigned long)ssp.dwServiceType, ssp.dwProcessId ? 1 : 0,
                    (unsigned long)(qneed - sizeof(QUERY_SERVICE_CONFIGW)),
                    (unsigned)rhash);
    }

    /* 2. EnumServicesStatusExW full presence check */
    sf_set_ctx(cfg, kPool, 0, step, "s1_enum");
    BYTE *ebuf = (BYTE *)malloc(131072);
    DWORD eneed = 0, ecount = 0, eres = 0;
    sf_gle_arm();
    BOOL eok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_TYPE_ALL,
                                     SERVICE_STATE_ALL, ebuf, 131072,
                                     &eneed, &ecount, &eres, NULL);
    DWORD egle = eok ? 0 : sf_gle_read();
    uint32_t seen_mask = 0;
    if (eok && ebuf) {
        const ENUM_SERVICE_STATUS_PROCESSW *arr = (const ENUM_SERVICE_STATUS_PROCESSW *)ebuf;
        for (DWORD j = 0; j < ecount; j++) {
            for (int t = 0; t < N_TARGETS; t++) {
                if (_wcsicmp(arr[j].lpServiceName, kTargets[t].name) == 0) {
                    seen_mask |= (1u << t);
                    check_status_invariants(cfg, 0, step, "s1_enum", &kTargets[t],
                                            &arr[j].ServiceStatusProcess);
                }
            }
        }
    }
    uint32_t want_mask = (1u << N_TARGETS) - 1u;
    SF_CHECK_CONT(cfg, kPool, 0, step, "s1_enum",
                  eok && seen_mask == want_mask,
                  "enum ok=%d gle=%lu count=%lu seen=0x%08x want=0x%08x",
                  eok, (unsigned long)egle, (unsigned long)ecount,
                  (unsigned)seen_mask, (unsigned)want_mask);
    sf_log_step(cfg, kPool, 0, step, "s1_enum", eok ? 1 : 0, egle,
                "cnt=%lu mask=%08x", (unsigned long)ecount, (unsigned)seen_mask);
    free(ebuf);
    step++;

    /* 3. Cross-process visibility check on msiserver & wuauserv */
    sf_set_ctx(cfg, kPool, 0, step, "s1_xproc");
    static const WCHAR *const xsvcs[2] = { L"msiserver", L"wuauserv" };
    int xok_all = 1;
    for (int k = 0; k < 2; k++) {
        SC_HANDLE hs = OpenServiceW(scm, xsvcs[k], SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS);
        SF_CHECK_CONT(cfg, kPool, 0, step, "s1_xproc", hs != NULL, "open xproc %d", k);
        if (!hs) { xok_all = 0; continue; }
        BOOL sok = StartServiceW(hs, 0, NULL);
        int c_run = run_child_check(xsvcs[k], SERVICE_RUNNING);
        SERVICE_STATUS st;
        memset(&st, 0, sizeof(st));
        BOOL stop_ok = ControlService(hs, SERVICE_CONTROL_STOP, &st);
        SERVICE_STATUS qst;
        memset(&qst, 0, sizeof(qst));
        BOOL qok = QueryServiceStatus(hs, &qst);
        int c_stop = run_child_check(xsvcs[k], SERVICE_STOPPED);
        SF_CHECK_CONT(cfg, kPool, 0, step, "s1_xproc",
                      sok && c_run == 0 && stop_ok && qok &&
                      st.dwCurrentState == SERVICE_STOPPED &&
                      st.dwServiceType == qst.dwServiceType && c_stop == 0,
                      "xproc %ls sok=%d c_run=%d stop=%d st_ty=0x%lx q_ty=0x%lx c_stop=%d",
                      xsvcs[k], sok, c_run, stop_ok,
                      (unsigned long)st.dwServiceType, (unsigned long)qst.dwServiceType, c_stop);
        if (!(sok && c_run == 0 && stop_ok && qok && c_stop == 0)) xok_all = 0;
        CloseServiceHandle(hs);
    }
    sf_log_step(cfg, kPool, 0, step, "s1_xproc", xok_all, 0, "ok=%d", xok_all);

    CloseServiceHandle(scm);
}

/* ---- Stage 2: Stateful Randomized Sequence Fuzzer ---- */

#define N_SCM_SLOTS    4
#define N_SVC_SLOTS    8
#define N_CUSTOM_SLOTS 3

typedef struct scm_slot_t {
    SC_HANDLE h;
    DWORD     access;
    int       valid;
} scm_slot_t;

typedef struct svc_slot_t {
    SC_HANDLE h;
    int       target_idx;  /* >=0: kTargets index; -1: custom service */
    int       custom_idx;  /* >=0: custom slot index; -1: builtin */
    DWORD     access;
    int       valid;
} svc_slot_t;

typedef struct custom_slot_t {
    WCHAR name[64];
    char  tag[64];
    int   exists;
    int   deleted;
    DWORD start_type;
} custom_slot_t;

typedef struct fuzz_state_t {
    sf_config_t  *cfg;
    sf_rng_t      rng;
    uint64_t      seed;
    SC_HANDLE     admin_scm;
    HANDLE        wrong_evt;
    scm_slot_t    scms[N_SCM_SLOTS];
    svc_slot_t    svcs[N_SVC_SLOTS];
    custom_slot_t customs[N_CUSTOM_SLOTS];
} fuzz_state_t;

static SC_HANDLE pick_scm(fuzz_state_t *st, int allow_bad, int *out_slot) {
    int idx = (int)sf_rng_range(&st->rng, 0, N_SCM_SLOTS - 1);
    *out_slot = idx;
    if (allow_bad && sf_rng_pct(&st->rng, 10)) return (SC_HANDLE)st->wrong_evt;
    if (st->scms[idx].valid) return st->scms[idx].h;
    for (int i = 0; i < N_SCM_SLOTS; i++) {
        if (st->scms[i].valid) { *out_slot = i; return st->scms[i].h; }
    }
    *out_slot = -1;
    return st->admin_scm;
}

static int find_valid_svc_slot(fuzz_state_t *st) {
    int start = (int)sf_rng_range(&st->rng, 0, N_SVC_SLOTS - 1);
    for (int i = 0; i < N_SVC_SLOTS; i++) {
        int idx = (start + i) % N_SVC_SLOTS;
        if (st->svcs[idx].valid) return idx;
    }
    return -1;
}

static void op_open_scm(fuzz_state_t *st, uint32_t step) {
    static const WCHAR *const machines[] = { NULL, L"", L".", L"localhost", L"\\\\NoSuchHost1440" };
    static const WCHAR *const dbs[]      = { NULL, L"ServicesActive", L"ServicesFailed", L"BadDb1440" };
    static const DWORD        accesses[] = {
        SC_MANAGER_ALL_ACCESS, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE,
        SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        GENERIC_READ, 0x00800000u /* undefined right -> ACCESS_DENIED */
    };
    int mi = sf_rng_pct(&st->rng, 75) ? (int)sf_rng_range(&st->rng, 0, 3) : 4;
    int di = sf_rng_pct(&st->rng, 80) ? (int)sf_rng_range(&st->rng, 0, 1) : (int)sf_rng_range(&st->rng, 2, 3);
    int ai = (int)sf_rng_range(&st->rng, 0, (uint32_t)(sizeof(accesses)/sizeof(accesses[0]) - 1));
    int slot = (int)sf_rng_range(&st->rng, 0, N_SCM_SLOTS - 1);

    sf_gle_arm();
    SC_HANDLE h = OpenSCManagerW(machines[mi], dbs[di], accesses[ai]);
    DWORD gle = sf_gle_read();
    if (h) {
        if (st->scms[slot].valid) CloseServiceHandle(st->scms[slot].h);
        st->scms[slot].h = h;
        st->scms[slot].access = accesses[ai];
        st->scms[slot].valid = 1;
    }
    sf_log_step(st->cfg, kPool, st->seed, step, "open_scm", h != NULL, gle,
                "m=%d d=%d a=0x%lx", mi, di, (unsigned long)accesses[ai]);
}

static void op_open_service(fuzz_state_t *st, uint32_t step) {
    static const DWORD accesses[] = {
        SERVICE_ALL_ACCESS, SERVICE_QUERY_STATUS, SERVICE_QUERY_CONFIG,
        SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_INTERROGATE | SERVICE_PAUSE_CONTINUE,
        SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG,
        0x00800000u, /* undefined -> ACCESS_DENIED */
        0u           /* zero -> ACCESS_DENIED */
    };
    int scm_slot = -1;
    SC_HANDLE scm = pick_scm(st, 1, &scm_slot);
    int ai = (int)sf_rng_range(&st->rng, 0, (uint32_t)(sizeof(accesses)/sizeof(accesses[0]) - 1));
    int kind = (int)sf_rng_range(&st->rng, 0, 99);

    const WCHAR *name = NULL;
    const char  *tag  = "?";
    int target_idx = -1, custom_idx = -1;

    if (kind < 65) {
        target_idx = (int)sf_rng_range(&st->rng, 0, N_TARGETS - 1);
        name = kTargets[target_idx].name;
        tag  = kTargets[target_idx].tag;
    } else if (kind < 85) {
        int vi = (int)sf_rng_range(&st->rng, 0, N_VARIANTS - 1);
        name = kVariants[vi].name;
        tag  = kVariants[vi].tag;
        target_idx = kVariants[vi].canonical_idx;
    } else {
        custom_idx = (int)sf_rng_range(&st->rng, 0, N_CUSTOM_SLOTS - 1);
        name = st->customs[custom_idx].name;
        tag  = st->customs[custom_idx].tag;
    }

    int slot = (int)sf_rng_range(&st->rng, 0, N_SVC_SLOTS - 1);
    sf_gle_arm();
    SC_HANDLE hs = OpenServiceW(scm, name, accesses[ai]);
    DWORD gle = sf_gle_read();
    if (hs) {
        if (st->svcs[slot].valid) CloseServiceHandle(st->svcs[slot].h);
        st->svcs[slot].h = hs;
        st->svcs[slot].target_idx = target_idx;
        st->svcs[slot].custom_idx = custom_idx;
        st->svcs[slot].access = accesses[ai];
        st->svcs[slot].valid = 1;
    }
    sf_log_step(st->cfg, kPool, st->seed, step, "open_svc", hs != NULL, gle,
                "n=%s a=0x%lx", tag, (unsigned long)accesses[ai]);
}

static void op_query_status(fuzz_state_t *st, uint32_t step) {
    int slot = find_valid_svc_slot(st);
    int mode = (int)sf_rng_range(&st->rng, 0, 4);
    SC_HANDLE hs = (slot >= 0) ? st->svcs[slot].h : NULL;
    if (mode == 4) hs = st->admin_scm; /* wrong handle type */

    if (mode == 0) {
        SERVICE_STATUS ss;
        memset(&ss, 0, sizeof(ss));
        sf_gle_arm();
        BOOL ok = QueryServiceStatus(hs, &ss);
        DWORD gle = ok ? 0 : sf_gle_read();
        sf_log_step(st->cfg, kPool, st->seed, step, "qstatus", ok, gle,
                    "ty=0x%lx st=%lu ctl=0x%lx",
                    (unsigned long)ss.dwServiceType, (unsigned long)ss.dwCurrentState,
                    (unsigned long)ss.dwControlsAccepted);
    } else {
        SERVICE_STATUS_PROCESS ssp;
        memset(&ssp, 0, sizeof(ssp));
        DWORD need = 0;
        SC_STATUS_TYPE lvl = (mode == 2) ? (SC_STATUS_TYPE)99 : SC_STATUS_PROCESS_INFO;
        DWORD bsz = (mode == 3) ? 16u : (DWORD)sizeof(ssp);
        sf_gle_arm();
        BOOL ok = QueryServiceStatusEx(hs, lvl, (BYTE *)&ssp, bsz, &need);
        DWORD gle = ok ? 0 : sf_gle_read();
        if (ok && slot >= 0 && mode != 4 && st->svcs[slot].target_idx >= 0) {
            check_status_invariants(st->cfg, st->seed, step, "qstatus_ex",
                                    &kTargets[st->svcs[slot].target_idx], &ssp);
        }
        sf_log_step(st->cfg, kPool, st->seed, step, "qstatus_ex", ok, gle,
                    "m=%d ty=0x%lx st=%lu ctl=0x%lx pid=%d nd=%lu",
                    mode, (unsigned long)ssp.dwServiceType, (unsigned long)ssp.dwCurrentState,
                    (unsigned long)ssp.dwControlsAccepted, ssp.dwProcessId ? 1 : 0,
                    (unsigned long)need);
    }
}

static void op_query_config(fuzz_state_t *st, uint32_t step) {
    int slot = find_valid_svc_slot(st);
    if (slot < 0) {
        sf_log_step(st->cfg, kPool, st->seed, step, "qconfig", -1, 0, "noslot");
        return;
    }
    SC_HANDLE hs = st->svcs[slot].h;
    int sub = (int)sf_rng_range(&st->rng, 0, 2);

    if (sub == 0) {
        /* 0-size probe -> ERROR_INSUFFICIENT_BUFFER + normalized string size */
        DWORD need = 0;
        sf_gle_arm();
        BOOL ok = QueryServiceConfigW(hs, NULL, 0, &need);
        DWORD gle = ok ? 0 : sf_gle_read();
        DWORD norm_need = (!ok && gle == ERROR_INSUFFICIENT_BUFFER && need >= sizeof(QUERY_SERVICE_CONFIGW))
                              ? (need - (DWORD)sizeof(QUERY_SERVICE_CONFIGW)) : need;
        sf_log_step(st->cfg, kPool, st->seed, step, "qconfig0", ok, gle,
                    "nstr=%lu", (unsigned long)norm_need);
    } else if (sub == 1) {
        /* Undersized buffer -> ERROR_INSUFFICIENT_BUFFER */
        BYTE small[128];
        DWORD need = 0;
        DWORD cap = (DWORD)sizeof(QUERY_SERVICE_CONFIGW) + 4u;
        sf_gle_arm();
        BOOL ok = QueryServiceConfigW(hs, (QUERY_SERVICE_CONFIGW *)small, cap, &need);
        DWORD gle = ok ? 0 : sf_gle_read();
        DWORD norm_need = (!ok && gle == ERROR_INSUFFICIENT_BUFFER && need >= sizeof(QUERY_SERVICE_CONFIGW))
                              ? (need - (DWORD)sizeof(QUERY_SERVICE_CONFIGW)) : need;
        sf_log_step(st->cfg, kPool, st->seed, step, "qconfig_sm", ok, gle,
                    "nstr=%lu", (unsigned long)norm_need);
    } else {
        /* Full QueryServiceConfigW */
        BYTE buf[4096];
        DWORD need = 0;
        memset(buf, 0, sizeof(buf));
        sf_gle_arm();
        BOOL ok = QueryServiceConfigW(hs, (QUERY_SERVICE_CONFIGW *)buf, sizeof(buf), &need);
        DWORD gle = ok ? 0 : sf_gle_read();
        QUERY_SERVICE_CONFIGW *qc = (QUERY_SERVICE_CONFIGW *)buf;
        uint32_t h = ok ? (hash_wstr_ci(qc->lpBinaryPathName) ^
                           hash_wstr_ci(qc->lpServiceStartName) ^
                           hash_wstr_ci(qc->lpDisplayName)) : 0;
        DWORD norm_need = (ok && need >= sizeof(QUERY_SERVICE_CONFIGW))
                              ? (need - (DWORD)sizeof(QUERY_SERVICE_CONFIGW)) : 0;
        if (ok && st->svcs[slot].target_idx >= 0) {
            const svc_target_t *t = &kTargets[st->svcs[slot].target_idx];
            SF_CHECK_CONT(st->cfg, kPool, st->seed, step, "qconfig_full",
                          qc->dwServiceType == t->type && qc->dwStartType == t->start &&
                          qc->dwErrorControl == SERVICE_ERROR_NORMAL,
                          "%s qsc mismatch ty=%lu st=%lu ec=%lu", t->tag,
                          (unsigned long)qc->dwServiceType, (unsigned long)qc->dwStartType,
                          (unsigned long)qc->dwErrorControl);
        }
        sf_log_step(st->cfg, kPool, st->seed, step, "qconfig_full", ok, gle,
                    "ty=0x%lx st=%lu ec=%lu nstr=%lu h=%08x",
                    (unsigned long)qc->dwServiceType, (unsigned long)qc->dwStartType,
                    (unsigned long)qc->dwErrorControl, (unsigned long)norm_need, (unsigned)h);
    }
}

typedef struct sf_trigger_info_t {
    DWORD cTriggers;
    void *pTriggers;
    BYTE *pReserved;
} sf_trigger_info_t;

static DWORD qsc2_header_size(DWORD lvl) {
    switch (lvl) {
    case SERVICE_CONFIG_DESCRIPTION:              return (DWORD)sizeof(SERVICE_DESCRIPTIONW);
    case SERVICE_CONFIG_FAILURE_ACTIONS:          return (DWORD)sizeof(SERVICE_FAILURE_ACTIONSW);
    case SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO: return (DWORD)sizeof(SERVICE_REQUIRED_PRIVILEGES_INFOW);
    case SERVICE_CONFIG_TRIGGER_INFO:             return (DWORD)sizeof(sf_trigger_info_t);
    default:                                      return 0;
    }
}

static void op_query_config2(fuzz_state_t *st, uint32_t step) {
    static const DWORD levels[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 99 };
    int slot = find_valid_svc_slot(st);
    if (slot < 0) {
        sf_log_step(st->cfg, kPool, st->seed, step, "qconfig2", -1, 0, "noslot");
        return;
    }
    SC_HANDLE hs = st->svcs[slot].h;
    DWORD lvl = levels[sf_rng_range(&st->rng, 0, (uint32_t)(sizeof(levels)/sizeof(levels[0]) - 1))];
    int zero_probe = sf_rng_pct(&st->rng, 35);
    BYTE buf[4096];
    memset(buf, 0, sizeof(buf));
    DWORD need = 0;

    sf_gle_arm();
    BOOL ok = QueryServiceConfig2W(hs, lvl, zero_probe ? NULL : buf, zero_probe ? 0 : sizeof(buf), &need);
    DWORD gle = ok ? 0 : sf_gle_read();
    DWORD hdr = qsc2_header_size(lvl);
    DWORD norm_need = (need >= hdr && (ok || gle == ERROR_INSUFFICIENT_BUFFER)) ? (need - hdr) : need;
    uint32_t val = 0;
    if (ok) {
        if (lvl == 1) {
            SERVICE_DESCRIPTIONW *sd = (SERVICE_DESCRIPTIONW *)buf;
            val = sd->lpDescription ? hash_wstr_ci(sd->lpDescription) : 0;
        } else if (lvl == 3 || lvl == 4 || lvl == 5 || lvl == 7 || lvl == 12) {
            memcpy(&val, buf, 4);
        } else if (lvl == 11) {
            val = buf[0];
        }
    }
    sf_log_step(st->cfg, kPool, st->seed, step, "qconfig2", ok, gle,
                "l=%lu z=%d nd=%lu v=%08x", (unsigned long)lvl, zero_probe,
                (unsigned long)norm_need, (unsigned)val);
}

static void op_enum_services(fuzz_state_t *st, uint32_t step) {
    static const DWORD types[] = {
        SERVICE_WIN32, SERVICE_WIN32_OWN_PROCESS, SERVICE_WIN32_SHARE_PROCESS,
        SERVICE_DRIVER, SERVICE_TYPE_ALL, 0u /* invalid */
    };
    static const DWORD states[] = { SERVICE_ACTIVE, SERVICE_INACTIVE, SERVICE_STATE_ALL, 0u, 4u };
    int scm_slot = -1;
    SC_HANDLE scm = pick_scm(st, 0, &scm_slot);
    DWORD ty = types[sf_rng_range(&st->rng, 0, (uint32_t)(sizeof(types)/sizeof(types[0]) - 1))];
    DWORD ss = states[sf_rng_range(&st->rng, 0, (uint32_t)(sizeof(states)/sizeof(states[0]) - 1))];
    int bmode = (int)sf_rng_range(&st->rng, 0, 2); /* 0=zero, 1=tiny(32B), 2=full */
    DWORD bsz = (bmode == 0) ? 0u : (bmode == 1) ? 32u : 131072u;
    BYTE *buf = bsz ? (BYTE *)malloc(bsz) : NULL;
    DWORD need = 0, cnt = 0, res = 0;

    sf_gle_arm();
    BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, ty, ss, buf, bsz, &need, &cnt, &res, NULL);
    DWORD gle = ok ? 0 : sf_gle_read();

    uint32_t key_mask = 0;
    if (ok && buf) {
        static const WCHAR *const keys[6] = {
            L"msiserver", L"BFE", L"mpssvc", L"DcomLaunch", L"LSM", L"Tcpip"
        };
        const ENUM_SERVICE_STATUS_PROCESSW *arr = (const ENUM_SERVICE_STATUS_PROCESSW *)buf;
        for (DWORD i = 0; i < cnt; i++) {
            for (int k = 0; k < 6; k++) {
                if (_wcsicmp(arr[i].lpServiceName, keys[k]) == 0)
                    key_mask |= (1u << k);
            }
        }
    }
    free(buf);
    sf_log_step(st->cfg, kPool, st->seed, step, "enum", ok, gle,
                "ty=0x%lx ss=%lu bm=%d cnt=%lu nd_nz=%d km=%02x",
                (unsigned long)ty, (unsigned long)ss, bmode,
                (unsigned long)cnt, need != 0 ? 1 : 0, (unsigned)key_mask);
}

static void op_start_service(fuzz_state_t *st, uint32_t step) {
    /* Bias toward demand-start builtins & already-running builtins */
    int pick_mode = (int)sf_rng_range(&st->rng, 0, 99);
    SC_HANDLE hs = NULL;
    int close_after = 0;
    const svc_target_t *t = NULL;
    const char *tag = "?";

    if (pick_mode < 55) {
        int ti = kDemandWin32[sf_rng_range(&st->rng, 0, N_DEMAND_WIN32 - 1)];
        if (sf_rng_pct(&st->rng, 12)) ti = N_TARGETS - 1; /* Serial driver */
        t = &kTargets[ti];
        tag = t->tag;
        hs = OpenServiceW(st->admin_scm, t->name, SERVICE_START | SERVICE_QUERY_STATUS);
        close_after = 1;
    } else if (pick_mode < 85) {
        int ti = (int)sf_rng_range(&st->rng, 0, N_TARGETS - 1);
        /* Skip Schedule (has_host=1, would spawn real svchost if stopped) */
        if (kTargets[ti].has_host) ti = 1;
        t = &kTargets[ti];
        tag = t->tag;
        hs = OpenServiceW(st->admin_scm, t->name, SERVICE_START | SERVICE_QUERY_STATUS);
        close_after = 1;
    } else {
        int slot = find_valid_svc_slot(st);
        if (slot >= 0 && st->svcs[slot].target_idx >= 0 && !kTargets[st->svcs[slot].target_idx].has_host) {
            hs = st->svcs[slot].h;
            t = &kTargets[st->svcs[slot].target_idx];
            tag = t->tag;
        } else {
            hs = st->admin_scm; /* wrong handle type */
            tag = "wrong_scm";
        }
    }

    sf_gle_arm();
    BOOL ok = StartServiceW(hs, 0, NULL);
    DWORD gle = ok ? 0 : sf_gle_read();

    int pid_nz = 0;
    DWORD cur_state = 0;
    if (ok && t) {
        SERVICE_STATUS_PROCESS ssp;
        DWORD nd = 0;
        memset(&ssp, 0, sizeof(ssp));
        if (QueryServiceStatusEx(hs, SC_STATUS_PROCESS_INFO, (BYTE *)&ssp, sizeof(ssp), &nd)) {
            cur_state = ssp.dwCurrentState;
            pid_nz = ssp.dwProcessId != 0 ? 1 : 0;
            SF_CHECK_CONT(st->cfg, kPool, st->seed, step, "start",
                          ssp.dwCurrentState == SERVICE_RUNNING,
                          "%s started but state=%lu", t->tag, (unsigned long)ssp.dwCurrentState);
            check_status_invariants(st->cfg, st->seed, step, "start", t, &ssp);
        }
    }
    if (close_after && hs) CloseServiceHandle(hs);
    sf_log_step(st->cfg, kPool, st->seed, step, "start", ok, gle,
                "n=%s st=%lu pid=%d", tag, (unsigned long)cur_state, pid_nz);
}

static void op_control_service(fuzz_state_t *st, uint32_t step) {
    static const DWORD codes[] = {
        SERVICE_CONTROL_STOP,
        SERVICE_CONTROL_INTERROGATE,
        SERVICE_CONTROL_PAUSE,
        SERVICE_CONTROL_CONTINUE,
        SERVICE_CONTROL_PARAMCHANGE,
        0u,   /* invalid -> ERROR_INVALID_PARAMETER */
        256u  /* invalid -> ERROR_INVALID_PARAMETER */
    };
    DWORD code = codes[sf_rng_range(&st->rng, 0, (uint32_t)(sizeof(codes)/sizeof(codes[0]) - 1))];
    int pick_mode = (int)sf_rng_range(&st->rng, 0, 99);
    SC_HANDLE hs = NULL;
    int close_after = 0;
    const svc_target_t *t = NULL;
    const char *tag = "?";

    if (pick_mode < 60) {
        int ti = kDemandWin32[sf_rng_range(&st->rng, 0, N_DEMAND_WIN32 - 1)];
        if (sf_rng_pct(&st->rng, 12)) ti = N_TARGETS - 1; /* Serial */
        t = &kTargets[ti];
        tag = t->tag;
        hs = OpenServiceW(st->admin_scm, t->name, SERVICE_ALL_ACCESS);
        close_after = 1;
    } else if (pick_mode < 85) {
        int ti = (int)sf_rng_range(&st->rng, 0, N_TARGETS - 1);
        t = &kTargets[ti];
        tag = t->tag;
        hs = OpenServiceW(st->admin_scm, t->name, SERVICE_ALL_ACCESS);
        close_after = 1;
    } else {
        int slot = find_valid_svc_slot(st);
        if (slot >= 0) {
            hs = st->svcs[slot].h;
            if (st->svcs[slot].target_idx >= 0) {
                t = &kTargets[st->svcs[slot].target_idx];
                tag = t->tag;
            } else {
                tag = st->customs[st->svcs[slot].custom_idx].tag;
            }
        } else {
            hs = st->admin_scm;
            tag = "wrong_scm";
        }
    }

    SERVICE_STATUS ss;
    memset(&ss, 0, sizeof(ss));
    sf_gle_arm();
    BOOL ok = ControlService(hs, code, &ss);
    DWORD gle = ok ? 0 : sf_gle_read();

    /* Verify emitted SERVICE_STATUS matches QueryServiceStatus whenever emitted */
    if (ok && t) {
        SERVICE_STATUS qss;
        memset(&qss, 0, sizeof(qss));
        if (QueryServiceStatus(hs, &qss)) {
            SF_CHECK_CONT(st->cfg, kPool, st->seed, step, "control",
                          ss.dwServiceType == qss.dwServiceType &&
                          ss.dwCurrentState == qss.dwCurrentState &&
                          ss.dwControlsAccepted == qss.dwControlsAccepted,
                          "%s ctl=%lu emitted ty=0x%lx/st=%lu/ctl=0x%lx != query ty=0x%lx/st=%lu/ctl=0x%lx",
                          t->tag, (unsigned long)code,
                          (unsigned long)ss.dwServiceType, (unsigned long)ss.dwCurrentState,
                          (unsigned long)ss.dwControlsAccepted,
                          (unsigned long)qss.dwServiceType, (unsigned long)qss.dwCurrentState,
                          (unsigned long)qss.dwControlsAccepted);
        }
    }
    if (close_after && hs) CloseServiceHandle(hs);
    sf_log_step(st->cfg, kPool, st->seed, step, "control", ok, gle,
                "n=%s c=%lu ty=0x%lx st=%lu", tag, (unsigned long)code,
                (unsigned long)ss.dwServiceType, (unsigned long)ss.dwCurrentState);
}

static void op_change_config(fuzz_state_t *st, uint32_t step) {
    int mode = (int)sf_rng_range(&st->rng, 0, 3);
    if (mode < 3) {
        /* Builtin: 0=no-op matching start, 1=invalid start(99)->87, 2=mutation(DISABLED)->5 */
        int ti = (int)sf_rng_range(&st->rng, 0, N_TARGETS - 1);
        const svc_target_t *t = &kTargets[ti];
        SC_HANDLE hs = OpenServiceW(st->admin_scm, t->name, SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG);
        if (!hs) {
            sf_log_step(st->cfg, kPool, st->seed, step, "chgcfg_b", 0, GetLastError(), "n=%s", t->tag);
            return;
        }
        DWORD new_start = (mode == 0) ? t->start : (mode == 1) ? 99u : SERVICE_DISABLED;
        sf_gle_arm();
        BOOL ok = ChangeServiceConfigW(hs, SERVICE_NO_CHANGE, new_start, SERVICE_NO_CHANGE,
                                       NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        DWORD gle = ok ? 0 : sf_gle_read();
        if (mode == 0) {
            SF_CHECK_CONT(st->cfg, kPool, st->seed, step, "chgcfg_b", ok,
                          "%s noop ChangeServiceConfigW failed gle=%lu", t->tag, (unsigned long)gle);
        } else if (mode == 1) {
            SF_CHECK_CONT(st->cfg, kPool, st->seed, step, "chgcfg_b",
                          !ok && gle == ERROR_INVALID_PARAMETER,
                          "%s invalid start ok=%d gle=%lu", t->tag, ok, (unsigned long)gle);
        } else {
            SF_CHECK_CONT(st->cfg, kPool, st->seed, step, "chgcfg_b",
                          !ok && gle == ERROR_ACCESS_DENIED,
                          "%s mutate builtin ok=%d gle=%lu", t->tag, ok, (unsigned long)gle);
        }
        CloseServiceHandle(hs);
        sf_log_step(st->cfg, kPool, st->seed, step, "chgcfg_b", ok, gle,
                    "n=%s m=%d", t->tag, mode);
    } else {
        /* Custom service mutation */
        int ci = (int)sf_rng_range(&st->rng, 0, N_CUSTOM_SLOTS - 1);
        SC_HANDLE hs = OpenServiceW(st->admin_scm, st->customs[ci].name,
                                    SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG);
        if (!hs) {
            sf_log_step(st->cfg, kPool, st->seed, step, "chgcfg_c", 0, GetLastError(), "c=%d", ci);
            return;
        }
        DWORD next_start = (st->customs[ci].start_type == SERVICE_DEMAND_START)
                               ? SERVICE_DISABLED : SERVICE_DEMAND_START;
        sf_gle_arm();
        BOOL ok = ChangeServiceConfigW(hs, SERVICE_NO_CHANGE, next_start, SERVICE_NO_CHANGE,
                                       NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        DWORD gle = ok ? 0 : sf_gle_read();
        if (ok) {
            st->customs[ci].start_type = next_start;
            BYTE qbuf[2048];
            DWORD nd = 0;
            if (QueryServiceConfigW(hs, (QUERY_SERVICE_CONFIGW *)qbuf, sizeof(qbuf), &nd)) {
                SF_CHECK_CONT(st->cfg, kPool, st->seed, step, "chgcfg_c",
                              ((QUERY_SERVICE_CONFIGW *)qbuf)->dwStartType == next_start,
                              "custom %d start mismatch", ci);
            }
        }
        CloseServiceHandle(hs);
        sf_log_step(st->cfg, kPool, st->seed, step, "chgcfg_c", ok, gle,
                    "c=%d st=%lu", ci, (unsigned long)next_start);
    }
}

static void op_registry_lockstep(fuzz_state_t *st, uint32_t step) {
    int ti = (int)sf_rng_range(&st->rng, 0, N_TARGETS - 1);
    const svc_target_t *t = &kTargets[ti];
    DWORD rerr = 0;
    uint32_t h = verify_reg_lockstep(st->cfg, st->seed, step, "reg_sync",
                                     st->admin_scm, t, &rerr);
    sf_log_step(st->cfg, kPool, st->seed, step, "reg_sync", rerr == 0, rerr,
                "n=%s h=%08x", t->tag, (unsigned)h);
}

static void op_notify(fuzz_state_t *st, uint32_t step) {
    int mode = (int)sf_rng_range(&st->rng, 0, 3);
    if (mode == 0) {
        /* Invalid mask / version / NULL callback / NULL struct */
        int sub = (int)sf_rng_range(&st->rng, 0, 3);
        SC_HANDLE hs = OpenServiceW(st->admin_scm, L"msiserver", SERVICE_QUERY_STATUS);
        if (!hs) return;
        SERVICE_NOTIFYW sn;
        memset(&sn, 0, sizeof(sn));
        sn.dwVersion = (sub == 1) ? 99u : SERVICE_NOTIFY_STATUS_CHANGE;
        sn.pfnNotifyCallback = (sub == 2) ? NULL : on_svc_notify;
        DWORD mask = (sub == 0) ? 0u : (sub == 3) ? 0x80000000u : SERVICE_NOTIFY_RUNNING;
        DWORD rc = NotifyServiceStatusChangeW(hs, mask, (sub == 3) ? NULL : &sn);
        SF_CHECK_CONT(st->cfg, kPool, st->seed, step, "notify_inv",
                      rc == ERROR_INVALID_PARAMETER,
                      "notify invalid sub=%d rc=%lu", sub, (unsigned long)rc);
        CloseServiceHandle(hs);
        sf_log_step(st->cfg, kPool, st->seed, step, "notify_inv", rc == 0, rc, "sub=%d", sub);
    } else if (mode == 1) {
        /* State-change notification on a demand-start Win32 builtin */
        int ti = kDemandWin32[sf_rng_range(&st->rng, 0, N_DEMAND_WIN32 - 1)];
        const svc_target_t *t = &kTargets[ti];
        SC_HANDLE hs = OpenServiceW(st->admin_scm, t->name,
                                    SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP);
        if (!hs) return;
        SERVICE_STATUS cur;
        memset(&cur, 0, sizeof(cur));
        QueryServiceStatus(hs, &cur);
        int was_running = (cur.dwCurrentState == SERVICE_RUNNING);
        DWORD want_mask = was_running ? SERVICE_NOTIFY_STOPPED : SERVICE_NOTIFY_RUNNING;

        memset(&g_notify_buf, 0, sizeof(g_notify_buf));
        g_notify_buf.dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
        g_notify_buf.pfnNotifyCallback = on_svc_notify;
        InterlockedExchange(&g_notify_fired, 0);
        g_notify_trig = 0; g_notify_state = 0; g_notify_pid_nz = 0;

        DWORD rc = NotifyServiceStatusChangeW(hs, want_mask, &g_notify_buf);
        DWORD dup_rc = 0;
        if (rc == ERROR_SUCCESS) {
            /* Second watch on same handle while pending -> ERROR_ALREADY_REGISTERED */
            dup_rc = NotifyServiceStatusChangeW(hs, want_mask, &g_notify_buf);
            if (was_running) {
                SERVICE_STATUS sst;
                ControlService(hs, SERVICE_CONTROL_STOP, &sst);
            } else {
                StartServiceW(hs, 0, NULL);
            }
            for (int w = 0; w < 60 && !InterlockedCompareExchange(&g_notify_fired, 0, 0); w++)
                SleepEx(10, TRUE);
        }
        LONG fired = InterlockedCompareExchange(&g_notify_fired, 0, 0);
        DWORD want_st = was_running ? SERVICE_STOPPED : SERVICE_RUNNING;
        SF_CHECK_CONT(st->cfg, kPool, st->seed, step, "notify_chg",
                      rc == ERROR_SUCCESS && dup_rc == ERROR_ALREADY_REGISTERED &&
                      fired == 1 && (g_notify_trig & want_mask) != 0 &&
                      g_notify_state == want_st &&
                      g_notify_pid_nz == (was_running ? 0 : 1),
                      "%s rc=%lu dup=%lu fired=%ld trig=0x%lx st=%lu pid=%d",
                      t->tag, (unsigned long)rc, (unsigned long)dup_rc, (long)fired,
                      (unsigned long)g_notify_trig, (unsigned long)g_notify_state,
                      g_notify_pid_nz);
        CloseServiceHandle(hs);
        sf_log_step(st->cfg, kPool, st->seed, step, "notify_chg", rc == 0, rc,
                    "n=%s dup=%lu f=%ld st=%lu pid=%d", t->tag, (unsigned long)dup_rc,
                    (long)fired, (unsigned long)g_notify_state, g_notify_pid_nz);
    } else if (mode == 2) {
        /* Immediate notification when handle's current state matches mask */
        SC_HANDLE hs = OpenServiceW(st->admin_scm, L"BFE", SERVICE_QUERY_STATUS);
        if (!hs) return;
        memset(&g_notify_buf, 0, sizeof(g_notify_buf));
        g_notify_buf.dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
        g_notify_buf.pfnNotifyCallback = on_svc_notify;
        InterlockedExchange(&g_notify_fired, 0);
        DWORD rc = NotifyServiceStatusChangeW(hs, SERVICE_NOTIFY_RUNNING, &g_notify_buf);
        if (rc == ERROR_SUCCESS) SleepEx(0, TRUE);
        LONG fired = InterlockedCompareExchange(&g_notify_fired, 0, 0);
        SF_CHECK_CONT(st->cfg, kPool, st->seed, step, "notify_imm",
                      rc == ERROR_SUCCESS && fired == 1 && g_notify_state == SERVICE_RUNNING &&
                      g_notify_pid_nz == 1,
                      "BFE notify_imm rc=%lu fired=%ld st=%lu pid=%d",
                      (unsigned long)rc, (long)fired, (unsigned long)g_notify_state,
                      g_notify_pid_nz);
        CloseServiceHandle(hs);
        sf_log_step(st->cfg, kPool, st->seed, step, "notify_imm", rc == 0, rc,
                    "f=%ld st=%lu pid=%d", (long)fired, (unsigned long)g_notify_state,
                    g_notify_pid_nz);
    } else {
        /* SCM handle with invalid mask (missing CREATED/DELETED) -> ERROR_INVALID_PARAMETER */
        SERVICE_NOTIFYW sn;
        memset(&sn, 0, sizeof(sn));
        sn.dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
        sn.pfnNotifyCallback = on_svc_notify;
        DWORD rc = NotifyServiceStatusChangeW(st->admin_scm, SERVICE_NOTIFY_RUNNING, &sn);
        SF_CHECK_CONT(st->cfg, kPool, st->seed, step, "notify_scm",
                      rc == ERROR_INVALID_PARAMETER,
                      "notify_scm rc=%lu", (unsigned long)rc);
        sf_log_step(st->cfg, kPool, st->seed, step, "notify_scm", rc == 0, rc, "ok=0");
    }
}

static void op_create_delete_close(fuzz_state_t *st, uint32_t step) {
    int sub = (int)sf_rng_range(&st->rng, 0, 3);
    if (sub == 0) {
        /* CreateServiceW on ephemeral custom slot (or duplicate builtin) */
        int ci = (int)sf_rng_range(&st->rng, 0, N_CUSTOM_SLOTS - 1);
        int dup_builtin = sf_rng_pct(&st->rng, 20);
        const WCHAR *nm = dup_builtin ? L"msiserver" : st->customs[ci].name;
        sf_gle_arm();
        SC_HANDLE hs = CreateServiceW(st->admin_scm, nm, nm, SERVICE_ALL_ACCESS,
                                      SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                                      SERVICE_ERROR_NORMAL,
                                      L"C:\\windows\\system32\\msiexec.exe /V",
                                      NULL, NULL, NULL, NULL, NULL);
        DWORD gle = sf_gle_read();
        if (hs) {
            st->customs[ci].exists = 1;
            st->customs[ci].deleted = 0;
            st->customs[ci].start_type = SERVICE_DEMAND_START;
            int slot = (int)sf_rng_range(&st->rng, 0, N_SVC_SLOTS - 1);
            if (st->svcs[slot].valid) CloseServiceHandle(st->svcs[slot].h);
            st->svcs[slot].h = hs;
            st->svcs[slot].target_idx = -1;
            st->svcs[slot].custom_idx = ci;
            st->svcs[slot].access = SERVICE_ALL_ACCESS;
            st->svcs[slot].valid = 1;
        }
        sf_log_step(st->cfg, kPool, st->seed, step, "create_svc", hs != NULL, gle,
                    "db=%d c=%d", dup_builtin, ci);
    } else if (sub == 1) {
        /* DeleteService on custom or builtin */
        int try_builtin = sf_rng_pct(&st->rng, 30);
        SC_HANDLE hs = NULL;
        int close_after = 0;
        int ci = -1;
        if (try_builtin) {
            hs = OpenServiceW(st->admin_scm, L"msiserver", DELETE);
            close_after = 1;
        } else {
            ci = (int)sf_rng_range(&st->rng, 0, N_CUSTOM_SLOTS - 1);
            hs = OpenServiceW(st->admin_scm, st->customs[ci].name, DELETE);
            close_after = 1;
        }
        if (!hs) {
            sf_log_step(st->cfg, kPool, st->seed, step, "del_svc", 0, GetLastError(),
                        "b=%d c=%d", try_builtin, ci);
            return;
        }
        sf_gle_arm();
        BOOL ok = DeleteService(hs);
        DWORD gle = ok ? 0 : sf_gle_read();
        if (try_builtin) {
            SF_CHECK_CONT(st->cfg, kPool, st->seed, step, "del_svc",
                          !ok && gle == ERROR_ACCESS_DENIED,
                          "DeleteService(msiserver) ok=%d gle=%lu", ok, (unsigned long)gle);
        } else if (ok) {
            st->customs[ci].deleted = 1;
        }
        if (close_after) CloseServiceHandle(hs);
        sf_log_step(st->cfg, kPool, st->seed, step, "del_svc", ok, gle,
                    "b=%d c=%d", try_builtin, ci);
    } else if (sub == 2) {
        /* CloseServiceHandle valid + immediate double-close -> ERROR_INVALID_HANDLE */
        int slot = find_valid_svc_slot(st);
        if (slot < 0) {
            sf_gle_arm();
            BOOL ok = CloseServiceHandle(NULL);
            DWORD gle = ok ? 0 : sf_gle_read();
            SF_CHECK_CONT(st->cfg, kPool, st->seed, step, "close_null",
                          !ok && gle == ERROR_INVALID_HANDLE,
                          "CloseServiceHandle(NULL) ok=%d gle=%lu", ok, (unsigned long)gle);
            sf_log_step(st->cfg, kPool, st->seed, step, "close_null", ok, gle, "null=1");
            return;
        }
        SC_HANDLE h = st->svcs[slot].h;
        st->svcs[slot].valid = 0;
        st->svcs[slot].h = NULL;
        sf_gle_arm();
        BOOL ok1 = CloseServiceHandle(h);
        DWORD gle1 = ok1 ? 0 : sf_gle_read();
        sf_gle_arm();
        BOOL ok2 = CloseServiceHandle(h);
        DWORD gle2 = ok2 ? 0 : sf_gle_read();
        SF_CHECK_CONT(st->cfg, kPool, st->seed, step, "close_dbl",
                      ok1 && !ok2 && gle2 == ERROR_INVALID_HANDLE,
                      "close_dbl ok1=%d ok2=%d gle2=%lu", ok1, ok2, (unsigned long)gle2);
        sf_log_step(st->cfg, kPool, st->seed, step, "close_dbl", ok1 && !ok2, gle2,
                    "ok1=%d gle1=%lu", ok1, (unsigned long)gle1);
    } else {
        /* CloseServiceHandle on wrong handle type (Event) -> ERROR_INVALID_HANDLE */
        sf_gle_arm();
        BOOL ok = CloseServiceHandle((SC_HANDLE)st->wrong_evt);
        DWORD gle = ok ? 0 : sf_gle_read();
        SF_CHECK_CONT(st->cfg, kPool, st->seed, step, "close_wrong",
                      !ok && gle == ERROR_INVALID_HANDLE,
                      "CloseServiceHandle(event) ok=%d gle=%lu", ok, (unsigned long)gle);
        sf_log_step(st->cfg, kPool, st->seed, step, "close_wrong", ok, gle, "wrong=1");
    }
}

static void run_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    fuzz_state_t st;
    memset(&st, 0, sizeof(st));
    st.cfg  = cfg;
    st.seed = seed;
    sf_rng_seed(&st.rng, seed ^ 0x5E471CE51440ULL);

    st.admin_scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    SF_CHECK_CONT(cfg, kPool, seed, 0, "seed_init", st.admin_scm != NULL,
                  "seed OpenSCManagerW failed gle=%lu", (unsigned long)GetLastError());
    if (!st.admin_scm) return;

    st.wrong_evt = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < N_CUSTOM_SLOTS; i++) {
        _snwprintf(st.customs[i].name, 64, L"P7fSvc_%llu_%d", (unsigned long long)seed, i);
        snprintf(st.customs[i].tag, 64, "P7fSvc_%llu_%d", (unsigned long long)seed, i);
        SC_HANDLE old = OpenServiceW(st.admin_scm, st.customs[i].name, DELETE | SERVICE_STOP);
        if (old) {
            SERVICE_STATUS ss;
            ControlService(old, SERVICE_CONTROL_STOP, &ss);
            DeleteService(old);
            CloseServiceHandle(old);
        }
    }
    reset_all_demand_builtins(st.admin_scm);

    /* Pre-populate 1 SCM slot and 2 service slots so step 0 already has handles */
    st.scms[0].h = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    st.scms[0].access = SC_MANAGER_ALL_ACCESS;
    st.scms[0].valid = (st.scms[0].h != NULL);

    int init_t0 = (int)sf_rng_range(&st.rng, 0, N_TARGETS - 1);
    int init_t1 = kDemandWin32[sf_rng_range(&st.rng, 0, N_DEMAND_WIN32 - 1)];
    st.svcs[0].h = OpenServiceW(st.admin_scm, kTargets[init_t0].name, SERVICE_ALL_ACCESS);
    if (st.svcs[0].h) { st.svcs[0].target_idx = init_t0; st.svcs[0].custom_idx = -1; st.svcs[0].access = SERVICE_ALL_ACCESS; st.svcs[0].valid = 1; }
    st.svcs[1].h = OpenServiceW(st.admin_scm, kTargets[init_t1].name, SERVICE_ALL_ACCESS);
    if (st.svcs[1].h) { st.svcs[1].target_idx = init_t1; st.svcs[1].custom_idx = -1; st.svcs[1].access = SERVICE_ALL_ACCESS; st.svcs[1].valid = 1; }

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&st.rng) % 100u;
        if      (op < 8)  { sf_set_ctx(cfg, kPool, seed, step, "open_scm");     op_open_scm(&st, step); }
        else if (op < 20) { sf_set_ctx(cfg, kPool, seed, step, "open_svc");     op_open_service(&st, step); }
        else if (op < 32) { sf_set_ctx(cfg, kPool, seed, step, "qstatus");      op_query_status(&st, step); }
        else if (op < 42) { sf_set_ctx(cfg, kPool, seed, step, "qconfig");      op_query_config(&st, step); }
        else if (op < 51) { sf_set_ctx(cfg, kPool, seed, step, "qconfig2");     op_query_config2(&st, step); }
        else if (op < 59) { sf_set_ctx(cfg, kPool, seed, step, "enum");         op_enum_services(&st, step); }
        else if (op < 69) { sf_set_ctx(cfg, kPool, seed, step, "start");        op_start_service(&st, step); }
        else if (op < 80) { sf_set_ctx(cfg, kPool, seed, step, "control");      op_control_service(&st, step); }
        else if (op < 87) { sf_set_ctx(cfg, kPool, seed, step, "chgcfg");       op_change_config(&st, step); }
        else if (op < 92) { sf_set_ctx(cfg, kPool, seed, step, "reg_sync");     op_registry_lockstep(&st, step); }
        else if (op < 96) { sf_set_ctx(cfg, kPool, seed, step, "notify");       op_notify(&st, step); }
        else              { sf_set_ctx(cfg, kPool, seed, step, "lifecycle");    op_create_delete_close(&st, step); }
    }

    /* Clean teardown: close all service handles, delete all ephemeral custom services, reset demand builtins */
    for (int i = 0; i < N_SVC_SLOTS; i++) {
        if (st.svcs[i].valid && st.svcs[i].h) {
            CloseServiceHandle(st.svcs[i].h);
            st.svcs[i].valid = 0;
        }
    }
    for (int i = 0; i < N_CUSTOM_SLOTS; i++) {
        SC_HANDLE h = OpenServiceW(st.admin_scm, st.customs[i].name, DELETE | SERVICE_STOP);
        if (h) {
            SERVICE_STATUS ss;
            ControlService(h, SERVICE_CONTROL_STOP, &ss);
            DeleteService(h);
            CloseServiceHandle(h);
        }
    }
    reset_all_demand_builtins(st.admin_scm);
    for (int i = 0; i < N_SCM_SLOTS; i++) {
        if (st.scms[i].valid && st.scms[i].h) CloseServiceHandle(st.scms[i].h);
    }
    if (st.wrong_evt) CloseHandle(st.wrong_evt);
    CloseServiceHandle(st.admin_scm);
    cfg->total_seeds++;
}

/* ---- Stage 3: Adversarial / Boundary / Wrong-Handle / Bad-Pointer Checks ---- */

static void run_stage3(sf_config_t *cfg) {
    uint32_t step = 9999;
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    SC_HANDLE msi = scm ? OpenServiceW(scm, L"msiserver", SERVICE_ALL_ACCESS) : NULL;
    HANDLE evt = CreateEventW(NULL, TRUE, FALSE, NULL);
    void *bad_ptr = (void *)(uintptr_t)0x1000u; /* unmapped low page */
    if (!scm || !msi || !evt) {
        if (msi) CloseServiceHandle(msi);
        if (scm) CloseServiceHandle(scm);
        if (evt) CloseHandle(evt);
        return;
    }

    /* 1. Wrong handle types across SCM APIs */
    {
        SERVICE_STATUS ss;
        DWORD nd = 0, cnt = 0;
        BOOL r1, r2, r3, r4;
        DWORD e1, e2, e3, e4;
        sf_set_ctx(cfg, kPool, 0, step, "s3_wrong_h");
        sf_gle_arm(); r1 = QueryServiceStatus(scm, &ss); e1 = sf_gle_read();
        sf_gle_arm(); r2 = (OpenServiceW(msi, L"BFE", SERVICE_QUERY_STATUS) != NULL); e2 = sf_gle_read();
        sf_gle_arm(); r3 = EnumServicesStatusExW(msi, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &nd, &cnt, NULL, NULL); e3 = sf_gle_read();
        sf_gle_arm(); r4 = CloseServiceHandle((SC_HANDLE)evt); e4 = sf_gle_read();
        SF_CHECK_CONT(cfg, kPool, 0, step, "s3_wrong_h",
                      !r1 && e1 == ERROR_INVALID_HANDLE &&
                      !r2 && e2 == ERROR_INVALID_HANDLE &&
                      !r3 && e3 == ERROR_INVALID_HANDLE &&
                      !r4 && e4 == ERROR_INVALID_HANDLE,
                      "wrong_h e=(%lu,%lu,%lu,%lu)", (unsigned long)e1, (unsigned long)e2,
                      (unsigned long)e3, (unsigned long)e4);
        sf_log_step(cfg, kPool, 0, step, "s3_wrong_h", 1, 0,
                    "e=%lu,%lu,%lu,%lu", (unsigned long)e1, (unsigned long)e2,
                    (unsigned long)e3, (unsigned long)e4);
        step++;
    }

    /* 2. Bad / unmapped pointers guarded by SF_TRY */
    {
        volatile DWORD exc = 0;
        BOOL r1 = 1, r2 = 1, r3 = 1;
        DWORD e1 = 0, e2 = 0, e3 = 0, nrc = 0;
        sf_set_ctx(cfg, kPool, 0, step, "s3_bad_ptr");
        SF_TRY {
            sf_gle_arm(); r1 = QueryServiceStatus(msi, (SERVICE_STATUS *)bad_ptr); e1 = sf_gle_read();
            sf_gle_arm(); r2 = QueryServiceConfigW(msi, (QUERY_SERVICE_CONFIGW *)bad_ptr, 4096, (DWORD *)bad_ptr); e2 = sf_gle_read();
            sf_gle_arm(); r3 = ControlService(msi, SERVICE_CONTROL_INTERROGATE, (SERVICE_STATUS *)bad_ptr); e3 = sf_gle_read();
            nrc = NotifyServiceStatusChangeW(msi, SERVICE_NOTIFY_RUNNING, (SERVICE_NOTIFYW *)bad_ptr);
        } SF_CATCH(exc) {
            SF_CHECK_CONT(cfg, kPool, 0, step, "s3_bad_ptr", 0, "unexpected exception 0x%08lx", (unsigned long)exc);
        } SF_TRY_END;
        SF_CHECK_CONT(cfg, kPool, 0, step, "s3_bad_ptr",
                      !r1 && !r2 && !r3 && nrc == ERROR_INVALID_PARAMETER,
                      "bad_ptr r=(%d,%d,%d) e=(%lu,%lu,%lu) nrc=%lu",
                      r1, r2, r3, (unsigned long)e1, (unsigned long)e2, (unsigned long)e3,
                      (unsigned long)nrc);
        sf_log_step(cfg, kPool, 0, step, "s3_bad_ptr", exc == 0, nrc,
                    "e=%lu,%lu,%lu", (unsigned long)e1, (unsigned long)e2, (unsigned long)e3);
        step++;
    }

    /* 3. ControlService on STOPPED builtin vs RUNNING builtin unsupported control */
    {
        SERVICE_STATUS ss;
        DWORD e_stop_interr = 0, e_stop_pause = 0, e_run_pause = 0, e_dcom_stop = 0;
        BOOL ok1, ok2, ok3, ok4;
        sf_set_ctx(cfg, kPool, 0, step, "s3_ctl_parity");

        /* msiserver is STOPPED */
        sf_gle_arm(); ok1 = ControlService(msi, SERVICE_CONTROL_INTERROGATE, &ss); e_stop_interr = sf_gle_read();
        sf_gle_arm(); ok2 = ControlService(msi, SERVICE_CONTROL_PAUSE, &ss);       e_stop_pause  = sf_gle_read();

        /* BFE is RUNNING (accepts STOP, not PAUSE) */
        SC_HANDLE bfe = OpenServiceW(scm, L"BFE", SERVICE_ALL_ACCESS);
        sf_gle_arm(); ok3 = ControlService(bfe, SERVICE_CONTROL_PAUSE, &ss);       e_run_pause   = sf_gle_read();

        /* DcomLaunch is RUNNING (accepts 0 -> STOP not accepted) */
        SC_HANDLE dcom = OpenServiceW(scm, L"DcomLaunch", SERVICE_ALL_ACCESS);
        sf_gle_arm(); ok4 = ControlService(dcom, SERVICE_CONTROL_STOP, &ss);       e_dcom_stop   = sf_gle_read();

        SF_CHECK_CONT(cfg, kPool, 0, step, "s3_ctl_parity",
                      !ok1 && e_stop_interr == ERROR_SERVICE_NOT_ACTIVE &&
                      !ok2 && e_stop_pause  == ERROR_SERVICE_NOT_ACTIVE &&
                      !ok3 && e_run_pause   == ERROR_INVALID_SERVICE_CONTROL &&
                      !ok4 && e_dcom_stop   == ERROR_INVALID_SERVICE_CONTROL,
                      "ctl_parity ok=(%d,%d,%d,%d) e=(%lu,%lu,%lu,%lu)",
                      ok1, ok2, ok3, ok4,
                      (unsigned long)e_stop_interr, (unsigned long)e_stop_pause,
                      (unsigned long)e_run_pause, (unsigned long)e_dcom_stop);
        sf_log_step(cfg, kPool, 0, step, "s3_ctl_parity", 1, 0,
                    "e=%lu,%lu,%lu,%lu",
                    (unsigned long)e_stop_interr, (unsigned long)e_stop_pause,
                    (unsigned long)e_run_pause, (unsigned long)e_dcom_stop);
        if (bfe)  CloseServiceHandle(bfe);
        if (dcom) CloseServiceHandle(dcom);
        step++;
    }

    /* 4. ControlServiceExW invalid level / unconfigured PREFERRED_NODE */
    {
        SERVICE_CONTROL_STATUS_REASON_PARAMSW p;
        memset(&p, 0, sizeof(p));
        DWORD nd = 0xDEADu;
        BYTE buf[32];
        sf_set_ctx(cfg, kPool, 0, step, "s3_ex_lvl");
        sf_gle_arm();
        BOOL r1 = ControlServiceExW(msi, SERVICE_CONTROL_INTERROGATE, 99, &p);
        DWORD e1 = sf_gle_read();
        sf_gle_arm();
        BOOL r2 = QueryServiceConfig2W(msi, SERVICE_CONFIG_PREFERRED_NODE, buf, sizeof(buf), &nd);
        DWORD e2 = sf_gle_read();
        SF_CHECK_CONT(cfg, kPool, 0, step, "s3_ex_lvl",
                      !r1 && e1 == ERROR_INVALID_LEVEL &&
                      !r2 && e2 == ERROR_INVALID_PARAMETER && nd == 0,
                      "ex_lvl e1=%lu e2=%lu nd=%lu",
                      (unsigned long)e1, (unsigned long)e2, (unsigned long)nd);
        sf_log_step(cfg, kPool, 0, step, "s3_ex_lvl", 1, 0,
                    "e=%lu,%lu nd=%lu", (unsigned long)e1, (unsigned long)e2, (unsigned long)nd);
    }

    CloseServiceHandle(msi);
    CloseServiceHandle(scm);
    CloseHandle(evt);
}

int main(int argc, char **argv) {
    if (argc >= 4 && strcmp(argv[1], "--child-check") == 0)
        return child_check_main(argv[2], (DWORD)strtoul(argv[3], NULL, 0));

    sf_config_t cfg;
    int pr = sf_parse_args(&cfg, argc, argv);
    if (pr != 0) return pr < 0 ? 2 : 0;

    sf_veh_begin();
    HANDLE wd = sf_watchdog_start(&cfg);

    if (sf_pool_enabled(&cfg, kPool)) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1))
            run_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++)
                run_stage2_seed(&cfg, cfg.seed_start + (uint64_t)i);
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3))
            run_stage3(&cfg);
    }

    sf_watchdog_stop(wd);
    sf_veh_end();

    if (cfg.failures != 0) {
        fprintf(stderr, "TEST_P7F_SEQ_FUZZ_SERVICES_1440 FAILED (%u failures, %llu steps)\n",
                (unsigned)cfg.failures, (unsigned long long)cfg.total_steps);
        return 1;
    }
    if (!cfg.diff_log) {
        printf("TEST_P7F_SEQ_FUZZ_SERVICES_1440 OK (seeds=%llu steps=%llu)\n",
               (unsigned long long)cfg.total_seeds, (unsigned long long)cfg.total_steps);
    }
    return 0;
}
