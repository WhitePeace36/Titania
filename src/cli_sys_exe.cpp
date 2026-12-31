/*
 * Builtin system CLI programs: net.exe, sc.exe, tasklist.exe, timeout.exe, conhost.exe.
 * Wired via src/builtin_programs.cpp; run through Windows APIs only (src/cli_internal.h).
 */
#include "cli_internal.h"
#include "util/dos_wild.h"
#include <algorithm>
#include <atomic>
#include <map>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace cli {
namespace {

/* SCM APIs (advapi32) */
CLI_API(advapi32, OpenSCManagerW, HANDLE, (const WCHAR *, const WCHAR *, DWORD))
CLI_API(advapi32, OpenServiceW, HANDLE, (HANDLE, const WCHAR *, DWORD))
CLI_API(advapi32, CreateServiceW, HANDLE, (HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD, DWORD, const WCHAR *, const WCHAR *, DWORD *, const WCHAR *, const WCHAR *, const WCHAR *))
CLI_API(advapi32, DeleteService, BOOL, (HANDLE))
CLI_API(advapi32, CloseServiceHandle, BOOL, (HANDLE))
CLI_API(advapi32, StartServiceW, BOOL, (HANDLE, DWORD, const WCHAR **))
CLI_API(advapi32, ControlService, BOOL, (HANDLE, DWORD, void *))
CLI_API(advapi32, QueryServiceStatusEx, BOOL, (HANDLE, int, BYTE *, DWORD, DWORD *))
CLI_API(advapi32, QueryServiceConfigW, BOOL, (HANDLE, BYTE *, DWORD, DWORD *))
CLI_API(advapi32, QueryServiceConfig2W, BOOL, (HANDLE, DWORD, BYTE *, DWORD, DWORD *))
CLI_API(advapi32, ChangeServiceConfigW, BOOL, (HANDLE, DWORD, DWORD, DWORD, const WCHAR *, const WCHAR *, DWORD *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *))
CLI_API(advapi32, ChangeServiceConfig2W, BOOL, (HANDLE, DWORD, void *))
CLI_API(advapi32, EnumServicesStatusExW, BOOL, (HANDLE, int, DWORD, DWORD, BYTE *, DWORD, DWORD *, DWORD *, DWORD *, const WCHAR *))
CLI_API(advapi32, GetServiceKeyNameW, BOOL, (HANDLE, const WCHAR *, WCHAR *, DWORD *))
CLI_API(advapi32, QueryServiceObjectSecurity, BOOL, (HANDLE, DWORD, void *, DWORD, DWORD *))
CLI_API(advapi32, ConvertSecurityDescriptorToStringSecurityDescriptorW, BOOL, (void *, DWORD, DWORD, WCHAR **, ULONG *))

/* NetApi32 */
CLI_API(netapi32, NetUserEnum, DWORD, (const WCHAR *, DWORD, DWORD, BYTE **, DWORD, DWORD *, DWORD *, DWORD *))
CLI_API(netapi32, NetUserAdd, DWORD, (const WCHAR *, DWORD, BYTE *, DWORD *))
CLI_API(netapi32, NetUserDel, DWORD, (const WCHAR *, const WCHAR *))
CLI_API(netapi32, NetLocalGroupEnum, DWORD, (const WCHAR *, DWORD, BYTE **, DWORD, DWORD *, DWORD *, ULONG_PTR *))
CLI_API(netapi32, NetShareEnum, DWORD, (const WCHAR *, DWORD, BYTE **, DWORD, DWORD *, DWORD *, DWORD *))
CLI_API(netapi32, NetUseEnum, DWORD, (const WCHAR *, DWORD, BYTE **, DWORD, DWORD *, DWORD *, DWORD *))
CLI_API(netapi32, NetApiBufferFree, DWORD, (void *))

/* Process & console APIs */
CLI_API(kernel32, CreateToolhelp32Snapshot, HANDLE, (DWORD, DWORD))
CLI_API(kernel32, Process32FirstW, BOOL, (HANDLE, void *))
CLI_API(kernel32, Process32NextW, BOOL, (HANDLE, void *))
CLI_API(kernel32, Module32FirstW, BOOL, (HANDLE, void *))
CLI_API(kernel32, Module32NextW, BOOL, (HANDLE, void *))
CLI_API(kernel32, OpenProcess, HANDLE, (DWORD, BOOL, DWORD))
CLI_API(kernel32, K32GetProcessMemoryInfo, BOOL, (HANDLE, void *, DWORD))
CLI_API(kernel32, ProcessIdToSessionId, BOOL, (DWORD, DWORD *))
CLI_API(kernel32, Sleep, void, (DWORD))
CLI_API(kernel32, GetTickCount64, uint64_t, (void))
CLI_API(kernel32, GetFileType, DWORD, (HANDLE))
CLI_API(kernel32, SetConsoleCtrlHandler, BOOL, (BOOL (WINAPI *)(DWORD), BOOL))
CLI_API(kernel32, CreateEventW, HANDLE, (void *, BOOL, BOOL, const WCHAR *))
CLI_API(kernel32, SetEvent, BOOL, (HANDLE))
CLI_API(kernel32, WaitForMultipleObjects, DWORD, (DWORD, const HANDLE *, BOOL, DWORD))
CLI_API(kernel32, PeekConsoleInputW, BOOL, (HANDLE, void *, DWORD, DWORD *))
CLI_API(kernel32, ReadConsoleInputW, BOOL, (HANDLE, void *, DWORD, DWORD *))
CLI_API(kernel32, FlushConsoleInputBuffer, BOOL, (HANDLE))
CLI_API(kernel32, SetConsoleScreenBufferSize, BOOL, (HANDLE, DWORD))
CLI_API(kernel32, SetConsoleWindowInfo, BOOL, (HANDLE, BOOL, const void *))
CLI_API(kernel32, ExitProcess, void, (UINT))

static const HANDLE BAD_H = (HANDLE)(LONG_PTR)-1;

static std::vector<ws> get_argv()
{
    int argc = 0;
    WCHAR **argv = CommandLineToArgvW_()(GetCommandLineW_()(), &argc);
    std::vector<ws> r;
    if (!argv) return r;
    for (int i = 1; i < argc; i++) r.emplace_back((const char16_t *)argv[i]);
    LocalFree_()(argv);
    return r;
}

static ws svc_state_name(DWORD st)
{
    switch (st) {
    case 1: return u"STOPPED";
    case 2: return u"START_PENDING";
    case 3: return u"STOP_PENDING";
    case 4: return u"RUNNING";
    case 5: return u"CONTINUE_PENDING";
    case 6: return u"PAUSE_PENDING";
    case 7: return u"PAUSED";
    default: return u"UNKNOWN";
    }
}

static ws svc_type_name(DWORD t)
{
    ws r;
    switch (t & ~0x100u) {
    case 0x01: r = u"KERNEL_DRIVER"; break;
    case 0x02: r = u"FILE_SYSTEM_DRIVER"; break;
    case 0x10: r = u"WIN32_OWN_PROCESS"; break;
    case 0x20: r = u"WIN32_SHARE_PROCESS"; break;
    default:   r = u"WIN32"; break;
    }
    if (t & 0x100u) r += u" (interactive)";
    return r;
}

static ws svc_start_name(DWORD s)
{
    switch (s) {
    case 0: return u"BOOT_START";
    case 1: return u"SYSTEM_START";
    case 2: return u"AUTO_START";
    case 3: return u"DEMAND_START";
    case 4: return u"DISABLED";
    default: return u"UNKNOWN";
    }
}

static ws svc_error_name(DWORD e)
{
    switch (e) {
    case 0: return u"IGNORE";
    case 1: return u"NORMAL";
    case 2: return u"SEVERE";
    case 3: return u"CRITICAL";
    default: return u"UNKNOWN";
    }
}

/* =========================================================================
 * net.exe
 * ========================================================================= */

struct EnumSvcProcW {
    WCHAR *lpServiceName;
    WCHAR *lpDisplayName;
    DWORD dwServiceType, dwCurrentState, dwControlsAccepted, dwWin32ExitCode;
    DWORD dwServiceSpecificExitCode, dwCheckPoint, dwWaitHint, dwProcessId, dwServiceFlags;
};

/* what a call with a size answer gives: call(buffer, size, &need), again with more room as long as it says that it does not fit
 * (bug: one call for the size, one for the data: nothing at all when the data grew in between) */
template <class F> static BOOL read_all(std::vector<BYTE> &buf, F call)
{
    if (!tt::try_vec_grow(buf, 4096u)) return FALSE;
    buf.resize(4096u);
    for (;;) {
        DWORD need = 0;
        if (call(buf.data(), (DWORD)buf.size(), &need)) return TRUE;
        DWORD e = GetLastError_()();
        if (e != 122 /* ERROR_INSUFFICIENT_BUFFER */ && e != 234 /* ERROR_MORE_DATA */) return FALSE;
        size_t next = 0;
        if (!tt::checked_mul(buf.size(), (size_t)2u, &next) || !tt::checked_add(next, (size_t)need, &next) || next > (size_t)UINT32_MAX)
            next = (size_t)UINT32_MAX;
        if (next <= buf.size() || !tt::try_vec_grow(buf, next)) return FALSE;
        buf.resize(next);   /* (need: of all, or of the services that were left out) */
    }
}
/* the services of a type and state; the strings are in buf */
static const EnumSvcProcW *list_services(HANDLE scm, DWORD type, DWORD state, std::vector<BYTE> &buf, DWORD *count)
{
    if (!read_all(buf, [&](BYTE *b, DWORD size, DWORD *need) { return EnumServicesStatusExW_()(scm, 0, type, state, b, size, need, count, nullptr, nullptr); })) *count = 0;
    return (const EnumSvcProcW *)buf.data();
}

static HANDLE net_open_service(HANDLE scm, const ws &name, DWORD access)
{
    HANDLE s = OpenServiceW_()(scm, W(name), access);
    if (s) return s;
    WCHAR key[256] = {};
    DWORD len = 256;
    if (GetServiceKeyNameW_() && GetServiceKeyNameW_()(scm, W(name), key, &len))
        return OpenServiceW_()(scm, key, access);
    return nullptr;
}

static int net_main()
{
    std::vector<ws> a = get_argv();
    if (a.empty() || ieq(a[0], u"help") || a[0] == u"/?" || ieq(a[0], u"/help")) {
        out(u"The syntax of this command is:\n\nNET\n"
            u"    [ START | STOP | PAUSE | CONTINUE | USE | USER | LOCALGROUP | SHARE | VIEW | HELP ]\n");
        return 0;
    }

    ws cmd = upper(a[0]);
    if (cmd == u"START" || cmd == u"STOP" || cmd == u"PAUSE" || cmd == u"CONTINUE") {
        if (cmd == u"START" && a.size() == 1) {
            HANDLE scm = OpenSCManagerW_()(nullptr, nullptr, 0x0004 /* SC_MANAGER_ENUMERATE_SERVICE */);
            if (!scm) { err(u"System error " + num(GetLastError_()()) + u" has occurred.\n"); return 2; }
            std::vector<BYTE> buf; DWORD cnt = 0;
            auto *e = list_services(scm, 0x30 /* SERVICE_WIN32 */, 1 /* SERVICE_ACTIVE */, buf, &cnt);
            out(u"These Windows services are started:\n\n");
            for (DWORD i = 0; i < cnt; i++) {
                const WCHAR *dn = e[i].lpDisplayName ? e[i].lpDisplayName : e[i].lpServiceName;
                if (dn) out(u"   " + ws((const char16_t *)dn) + u"\n");
            }
            CloseServiceHandle_()(scm);
            out(u"\nThe command completed successfully.\n");
            return 0;
        }
        if (a.size() < 2) {
            err(u"The syntax of this command is:\nNET " + cmd + u" service\n");
            return 2;
        }
        HANDLE scm = OpenSCManagerW_()(nullptr, nullptr, 0x0001 /* SC_MANAGER_CONNECT */);
        if (!scm) { err(u"System error " + num(GetLastError_()()) + u" has occurred.\n"); return 2; }
        DWORD access = (cmd == u"START") ? 0x0010u /* SERVICE_START */
                     : (cmd == u"STOP")  ? 0x0020u /* SERVICE_STOP */
                     : 0x0040u /* SERVICE_PAUSE_CONTINUE */;
        HANDLE svc = net_open_service(scm, a[1], access | 0x0004u /* SERVICE_QUERY_STATUS */);
        if (!svc) {
            DWORD e = GetLastError_()();
            CloseServiceHandle_()(scm);
            err(u"The service name is invalid.\n\nMore help is available by typing NET HELPMSG " + num(e) + u".\n");
            return 2;
        }
        BOOL ok = FALSE;
        DWORD st[7] = {};
        if (cmd == u"START") {
            ok = StartServiceW_()(svc, 0, nullptr);
        } else if (cmd == u"STOP") {
            ok = ControlService_()(svc, 1 /* SERVICE_CONTROL_STOP */, st);
        } else if (cmd == u"PAUSE") {
            ok = ControlService_()(svc, 2 /* SERVICE_CONTROL_PAUSE */, st);
        } else {
            ok = ControlService_()(svc, 3 /* SERVICE_CONTROL_CONTINUE */, st);
        }
        DWORD gle = ok ? 0 : GetLastError_()();
        CloseServiceHandle_()(svc);
        CloseServiceHandle_()(scm);
        if (!ok) {
            err(u"System error " + num(gle) + u" has occurred.\n");
            return 2;
        }
        out(u"The " + a[1] + u" service completed successfully.\n");
        return 0;
    }

    if (cmd == u"USER") {
        if (a.size() >= 3) {
            bool do_add = false, do_del = false;
            for (size_t i = 2; i < a.size(); i++) {
                if (ieq(a[i], u"/ADD")) do_add = true;
                else if (ieq(a[i], u"/DELETE") || ieq(a[i], u"/DEL")) do_del = true;
            }
            if (do_del && NetUserDel_()) {
                DWORD r = NetUserDel_()(nullptr, W(a[1]));
                if (r) { err(u"System error " + num(r) + u" has occurred.\n"); return 2; }
                out(u"The command completed successfully.\n");
                return 0;
            }
            if (do_add && NetUserAdd_()) {
                ws pw = (a.size() >= 3 && a[2][0] != u'/') ? a[2] : ws();
                struct UserInfo1 { WCHAR *name, *pass; DWORD pass_age, priv; WCHAR *home, *comment; DWORD flags; WCHAR *script; };
                UserInfo1 ui = {};
                ui.name = (WCHAR *)W(a[1]);
                ui.pass = (WCHAR *)W(pw);
                ui.priv = 1 /* USER_PRIV_USER */;
                ui.flags = 0x0201 /* UF_SCRIPT | UF_NORMAL_ACCOUNT */;
                DWORD pe = 0;
                DWORD r = NetUserAdd_()(nullptr, 1, (BYTE *)&ui, &pe);
                if (r) { err(u"System error " + num(r) + u" has occurred.\n"); return 2; }
                out(u"The command completed successfully.\n");
                return 0;
            }
        }
        out(u"\nUser accounts for \\\\LOCALHOST\n-------------------------------------------------------------------------------\n");
        if (NetUserEnum_() && NetApiBufferFree_()) {
            BYTE *buf = nullptr; DWORD read = 0, tot = 0, rh = 0;
            if (NetUserEnum_()(nullptr, 0, 0, &buf, 0xFFFFFFFFu, &read, &tot, &rh) == 0 && buf) {
                auto *u0 = (WCHAR *const *)buf;
                for (DWORD i = 0; i < read; i++) if (u0[i]) out(ws((const char16_t *)u0[i]) + u"\n");
                NetApiBufferFree_()(buf);
            }
        }
        out(u"The command completed successfully.\n");
        return 0;
    }

    if (cmd == u"LOCALGROUP") {
        out(u"\nAliases for \\\\LOCALHOST\n-------------------------------------------------------------------------------\n");
        if (NetLocalGroupEnum_() && NetApiBufferFree_()) {
            BYTE *buf = nullptr; DWORD read = 0, tot = 0; ULONG_PTR rh = 0;
            if (NetLocalGroupEnum_()(nullptr, 0, &buf, 0xFFFFFFFFu, &read, &tot, &rh) == 0 && buf) {
                auto *g0 = (WCHAR *const *)buf;
                for (DWORD i = 0; i < read; i++) if (g0[i]) out(u"*" + ws((const char16_t *)g0[i]) + u"\n");
                NetApiBufferFree_()(buf);
            }
        }
        out(u"The command completed successfully.\n");
        return 0;
    }

    if (cmd == u"SHARE") {
        out(u"\nShare name   Resource                        Remark\n-------------------------------------------------------------------------------\n");
        if (NetShareEnum_() && NetApiBufferFree_()) {
            struct ShareInfo1 { WCHAR *netname; DWORD type; WCHAR *remark; };
            BYTE *buf = nullptr; DWORD read = 0, tot = 0, rh = 0;
            if (NetShareEnum_()(nullptr, 1, &buf, 0xFFFFFFFFu, &read, &tot, &rh) == 0 && buf) {
                auto *s1 = (const ShareInfo1 *)buf;
                for (DWORD i = 0; i < read; i++) {
                    ws nm = s1[i].netname ? ws((const char16_t *)s1[i].netname) : ws();
                    ws rm = s1[i].remark ? ws((const char16_t *)s1[i].remark) : ws();
                    out(nm + u"   " + rm + u"\n");
                }
                NetApiBufferFree_()(buf);
            }
        }
        out(u"The command completed successfully.\n");
        return 0;
    }

    if (cmd == u"USE") {
        out(u"New connections will be remembered.\n\n");
        bool any = false;
        if (NetUseEnum_() && NetApiBufferFree_()) {
            struct UseInfo1 { WCHAR *local, *remote, *pass; DWORD status, asg_type, refcount, usecount; };
            BYTE *buf = nullptr; DWORD read = 0, tot = 0, rh = 0;
            if (NetUseEnum_()(nullptr, 1, &buf, 0xFFFFFFFFu, &read, &tot, &rh) == 0 && buf) {
                auto *u1 = (const UseInfo1 *)buf;
                for (DWORD i = 0; i < read; i++) {
                    any = true;
                    ws l = u1[i].local ? ws((const char16_t *)u1[i].local) : ws();
                    ws r = u1[i].remote ? ws((const char16_t *)u1[i].remote) : ws();
                    out(l + u"   " + r + u"\n");
                }
                NetApiBufferFree_()(buf);
            }
        }
        if (!any) out(u"There are no entries in the list.\n");
        return 0;
    }

    if (cmd == u"VIEW") {
        out(u"There are no entries in the list.\n");
        return 0;
    }

    err(u"The syntax of this command is:\nNET [ START | STOP | PAUSE | CONTINUE | USE | USER | LOCALGROUP | SHARE | VIEW | HELP ]\n");
    return 1;
}

/* =========================================================================
 * sc.exe
 * ========================================================================= */

static bool sc_parse_kv(const std::vector<ws> &args, size_t &idx, ws &key, ws &val)
{
    if (idx >= args.size()) return false;
    const ws &a = args[idx];
    size_t eq = a.find(u'=');
    if (eq == ws::npos) return false;
    key = upper(a.substr(0, eq));
    if (eq + 1 < a.size()) {
        val = a.substr(eq + 1);
        idx++;
        return true;
    }
    if (idx + 1 >= args.size()) return false;
    val = args[idx + 1];
    idx += 2;
    return true;
}

static bool sc_parse_type(const ws &v, DWORD &bit)
{
    ws u = upper(v);
    if (u == u"OWN")           { bit = 0x10; return true; }
    if (u == u"SHARE")         { bit = 0x20; return true; }
    if (u == u"KERNEL")        { bit = 0x01; return true; }
    if (u == u"FILESYS")       { bit = 0x02; return true; }
    if (u == u"ADAPT")         { bit = 0x04; return true; }
    if (u == u"REC")           { bit = 0x08; return true; }
    if (u == u"INTERACT")      { bit = 0x100; return true; }
    if (u == u"USEROWN")       { bit = 0x50; return true; }
    if (u == u"USERSHARE")     { bit = 0x60; return true; }
    return false;
}

static bool sc_parse_start(const ws &v, DWORD &st, bool &delayed)
{
    ws u = upper(v);
    delayed = false;
    if (u == u"BOOT")          { st = 0; return true; }
    if (u == u"SYSTEM")        { st = 1; return true; }
    if (u == u"AUTO")          { st = 2; return true; }
    if (u == u"DEMAND")        { st = 3; return true; }
    if (u == u"DISABLED")      { st = 4; return true; }
    if (u == u"DELAYED-AUTO")  { st = 2; delayed = true; return true; }
    return false;
}

static bool sc_parse_error(const ws &v, DWORD &ec)
{
    ws u = upper(v);
    if (u == u"IGNORE")   { ec = 0; return true; }
    if (u == u"NORMAL")   { ec = 1; return true; }
    if (u == u"SEVERE")   { ec = 2; return true; }
    if (u == u"CRITICAL") { ec = 3; return true; }
    return false;
}

static ws sc_build_deps(const ws &spec)
{
    ws out_d;
    if (spec.empty()) return out_d;
    size_t p = 0;
    while (p <= spec.size()) {
        size_t sl = spec.find(u'/', p);
        ws part = spec.substr(p, sl == ws::npos ? ws::npos : sl - p);
        if (!part.empty()) { out_d += part; out_d.push_back(u'\0'); }
        if (sl == ws::npos) break;
        p = sl + 1;
    }
    out_d.push_back(u'\0');
    return out_d;
}

static void sc_print_status(const ws &svc_name, const ws &disp_name, const DWORD *st, bool extended)
{
    out(u"\nSERVICE_NAME: " + svc_name + u"\n");
    if (!disp_name.empty()) out(u"DISPLAY_NAME: " + disp_name + u"\n");
    out(u"        TYPE               : " + num(st[0], true) + u"  " + svc_type_name(st[0]) + u"\n");
    out(u"        STATE              : " + num(st[1]) + u"  " + svc_state_name(st[1]) + u"\n");
    out(u"        WIN32_EXIT_CODE    : " + num(st[3]) + u"  (0x" + num(st[3], true) + u")\n");
    out(u"        SERVICE_EXIT_CODE  : " + num(st[4]) + u"  (0x" + num(st[4], true) + u")\n");
    out(u"        CHECKPOINT         : 0x" + num(st[5], true) + u"\n");
    out(u"        WAIT_HINT          : 0x" + num(st[6], true) + u"\n");
    if (extended) {
        out(u"        PID                : " + num(st[7]) + u"\n");
        out(u"        FLAGS              : " + num(st[8]) + u"\n");
    }
}

static int sc_main()
{
    constexpr int SC_ERR_CMDLINE = 1639; /* ERROR_INVALID_COMMAND_LINE */
    constexpr int SC_ERR_PARAM   = 87;   /* ERROR_INVALID_PARAMETER */
    std::vector<ws> args = get_argv();
    size_t idx = 0;
    ws server;
    if (idx < args.size() && args[idx].size() > 2 && args[idx][0] == u'\\' && args[idx][1] == u'\\') {
        server = args[idx++];
    }
    if (idx >= args.size() || args[idx] == u"/?" || ieq(args[idx], u"help")) {
        out(u"DESCRIPTION:\n        SC is a command line program used for communicating with the\n"
            u"        Service Control Manager and services.\nUSAGE:\n        sc <server> [command] [service name] <option1> <option2>...\n");
        return 0;
    }

    ws cmd = upper(args[idx++]);
    const WCHAR *srv = server.empty() ? nullptr : W(server);

    if (cmd == u"CREATE") {
        if (idx >= args.size()) return SC_ERR_CMDLINE;
        ws svc_name = args[idx++];
        ws binpath, disp_name, group, obj, password, depend;
        DWORD svc_type = 0, start_type = 3 /* SERVICE_DEMAND_START */, err_ctl = 1 /* SERVICE_ERROR_NORMAL */;
        bool has_type = false, delayed = false, want_tag = false;

        while (idx < args.size()) {
            ws k, v;
            if (!sc_parse_kv(args, idx, k, v)) return SC_ERR_CMDLINE;
            if (k == u"BINPATH") binpath = v;
            else if (k == u"TYPE") {
                DWORD bit = 0;
                if (!sc_parse_type(v, bit)) return SC_ERR_CMDLINE;
                svc_type |= bit;
                has_type = true;
            } else if (k == u"START") {
                if (!sc_parse_start(v, start_type, delayed)) return SC_ERR_CMDLINE;
            } else if (k == u"ERROR") {
                if (!sc_parse_error(v, err_ctl)) return SC_ERR_CMDLINE;
            } else if (k == u"TAG") {
                if (ieq(v, u"YES")) want_tag = true;
                else if (ieq(v, u"NO")) want_tag = false;
                else return SC_ERR_CMDLINE;
            } else if (k == u"DEPEND") depend = v;
            else if (k == u"DISPLAYNAME") disp_name = v;
            else if (k == u"GROUP") group = v;
            else if (k == u"OBJ") obj = v;
            else if (k == u"PASSWORD") password = v;
            else return SC_ERR_CMDLINE;
        }
        if (binpath.empty()) return SC_ERR_CMDLINE;
        if (!has_type) svc_type = 0x10 /* SERVICE_WIN32_OWN_PROCESS */;
        /* Windows CreateServiceW requires lpdwTagId only for kernel/fs drivers with boot/system start */
        bool is_drv = (svc_type & 0x03u) != 0;
        if (want_tag && !(is_drv && (start_type == 0 || start_type == 1))) return SC_ERR_PARAM;

        /* Match Win11 sc.exe driver path normalization:
         * SERVICE_SYSTEM_START prepends \??\ for drive-letter paths; SERVICE_BOOT_START lets SCM normalize to \SystemRoot\. */
        if (is_drv && start_type == 1 && binpath.size() >= 3 &&
            ((binpath[0] >= u'A' && binpath[0] <= u'Z') || (binpath[0] >= u'a' && binpath[0] <= u'z')) &&
            binpath[1] == u':' && binpath[2] == u'\\') {
            binpath = u"\\??\\" + binpath;
        }

        ws deps_multi = sc_build_deps(depend);
        HANDLE scm = OpenSCManagerW_()(srv, nullptr, 0x0002 /* SC_MANAGER_CREATE_SERVICE */);
        if (!scm) return (int)GetLastError_()();
        DWORD tag_id = 0;
        HANDLE svc = CreateServiceW_()(
            scm, W(svc_name), disp_name.empty() ? nullptr : W(disp_name),
            0xF01FF /* SERVICE_ALL_ACCESS */, svc_type, start_type, err_ctl,
            W(binpath), group.empty() ? nullptr : W(group),
            want_tag ? &tag_id : nullptr,
            deps_multi.empty() ? nullptr : W(deps_multi),
            obj.empty() ? nullptr : W(obj),
            password.empty() ? nullptr : W(password));
        if (!svc) {
            DWORD e = GetLastError_()();
            CloseServiceHandle_()(scm);
            out(u"[SC] CreateService FAILED " + num(e) + u"\n");
            return (int)e;
        }
        if (delayed) {
            BOOL f = TRUE;
            ChangeServiceConfig2W_()(svc, 3 /* SERVICE_CONFIG_DELAYED_AUTO_START_INFO */, &f);
        }
        CloseServiceHandle_()(svc);
        CloseServiceHandle_()(scm);
        out(u"[SC] CreateService SUCCESS\n");
        return 0;
    }

    if (cmd == u"DELETE") {
        if (idx >= args.size()) return SC_ERR_CMDLINE;
        HANDLE scm = OpenSCManagerW_()(srv, nullptr, 0x0001);
        if (!scm) return (int)GetLastError_()();
        HANDLE svc = OpenServiceW_()(scm, W(args[idx]), 0x10000 /* DELETE */);
        if (!svc) {
            DWORD e = GetLastError_()();
            CloseServiceHandle_()(scm);
            out(u"[SC] OpenService FAILED " + num(e) + u"\n");
            return (int)e;
        }
        BOOL ok = DeleteService_()(svc);
        DWORD e = ok ? 0 : GetLastError_()();
        CloseServiceHandle_()(svc);
        CloseServiceHandle_()(scm);
        if (!ok) { out(u"[SC] DeleteService FAILED " + num(e) + u"\n"); return (int)e; }
        out(u"[SC] DeleteService SUCCESS\n");
        return 0;
    }

    if (cmd == u"QUERY" || cmd == u"QUERYEX") {
        bool ext = (cmd == u"QUERYEX");
        HANDLE scm = OpenSCManagerW_()(srv, nullptr, 0x0004 /* SC_MANAGER_ENUMERATE_SERVICE */);
        if (!scm) return (int)GetLastError_()();
        if (idx < args.size() && args[idx].find(u'=') == ws::npos) {
            ws name = args[idx];
            HANDLE svc = OpenServiceW_()(scm, W(name), 0x0004 /* SERVICE_QUERY_STATUS */);
            if (!svc) {
                DWORD e = GetLastError_()();
                CloseServiceHandle_()(scm);
                out(u"[SC] EnumQueryServicesStatus:OpenService FAILED " + num(e) + u"\n");
                return (int)e;
            }
            DWORD st[9] = {}, need = 0;
            BOOL ok = QueryServiceStatusEx_()(svc, 0, (BYTE *)st, sizeof st, &need);
            DWORD e = ok ? 0 : GetLastError_()();
            CloseServiceHandle_()(svc);
            CloseServiceHandle_()(scm);
            if (!ok) return (int)e;
            sc_print_status(name, u"", st, ext);
            return 0;
        }
        DWORD qtype = 0x30 /* SERVICE_WIN32 */, qstate = 1 /* SERVICE_ACTIVE */;
        while (idx < args.size()) {
            ws k, v;
            if (!sc_parse_kv(args, idx, k, v)) { CloseServiceHandle_()(scm); return SC_ERR_CMDLINE; }
            if (k == u"TYPE") {
                ws uv = upper(v);
                if (uv == u"DRIVER") qtype = 0x0B;
                else if (uv == u"SERVICE") qtype = 0x30;
                else if (uv == u"ALL") qtype = 0x3B;
            } else if (k == u"STATE") {
                ws uv = upper(v);
                if (uv == u"INACTIVE") qstate = 2;
                else if (uv == u"ALL") qstate = 3;
                else qstate = 1;
            }
        }
        std::vector<BYTE> buf; DWORD cnt = 0;
        auto *e = list_services(scm, qtype, qstate, buf, &cnt);
        for (DWORD i = 0; i < cnt; i++) {
            DWORD st[9] = { e[i].dwServiceType, e[i].dwCurrentState, e[i].dwControlsAccepted,
                            e[i].dwWin32ExitCode, e[i].dwServiceSpecificExitCode, e[i].dwCheckPoint,
                            e[i].dwWaitHint, e[i].dwProcessId, e[i].dwServiceFlags };
            ws sn = e[i].lpServiceName ? ws((const char16_t *)e[i].lpServiceName) : ws();
            ws dn = e[i].lpDisplayName ? ws((const char16_t *)e[i].lpDisplayName) : ws();
            sc_print_status(sn, dn, st, ext);
        }
        CloseServiceHandle_()(scm);
        return 0;
    }

    if (cmd == u"QC") {
        if (idx >= args.size()) return SC_ERR_CMDLINE;
        ws name = args[idx];
        HANDLE scm = OpenSCManagerW_()(srv, nullptr, 0x0001);
        if (!scm) return (int)GetLastError_()();
        HANDLE svc = OpenServiceW_()(scm, W(name), 0x0001 /* SERVICE_QUERY_CONFIG */);
        if (!svc) { DWORD e = GetLastError_()(); CloseServiceHandle_()(scm); return (int)e; }
        std::vector<BYTE> buf;
        BOOL ok = read_all(buf, [&](BYTE *b, DWORD size, DWORD *need) { return QueryServiceConfigW_()(svc, b, size, need); });
        DWORD e = ok ? 0 : GetLastError_()();
        CloseServiceHandle_()(svc);
        CloseServiceHandle_()(scm);
        if (!ok) return (int)e;
        struct QscW { DWORD type, start, error; WCHAR *bin, *grp; DWORD tag; WCHAR *deps, *acct, *disp; };
        auto *q = (const QscW *)buf.data();
        out(u"[SC] QueryServiceConfig SUCCESS\n\nSERVICE_NAME: " + name + u"\n");
        out(u"        TYPE               : " + num(q->type, true) + u"  " + svc_type_name(q->type) + u"\n");
        out(u"        START_TYPE         : " + num(q->start) + u"  " + svc_start_name(q->start) + u"\n");
        out(u"        ERROR_CONTROL      : " + num(q->error) + u"  " + svc_error_name(q->error) + u"\n");
        out(u"        BINARY_PATH_NAME   : " + (q->bin ? ws((const char16_t *)q->bin) : ws()) + u"\n");
        out(u"        LOAD_ORDER_GROUP   : " + (q->grp ? ws((const char16_t *)q->grp) : ws()) + u"\n");
        out(u"        TAG                : " + num(q->tag) + u"\n");
        out(u"        DISPLAY_NAME       : " + (q->disp ? ws((const char16_t *)q->disp) : ws()) + u"\n");
        out(u"        SERVICE_START_NAME : " + (q->acct ? ws((const char16_t *)q->acct) : ws()) + u"\n");
        return 0;
    }

    if (cmd == u"START" || cmd == u"STOP" || cmd == u"PAUSE" || cmd == u"CONTINUE" || cmd == u"INTERROGATE") {
        if (idx >= args.size()) return SC_ERR_CMDLINE;
        ws name = args[idx++];
        HANDLE scm = OpenSCManagerW_()(srv, nullptr, 0x0001);
        if (!scm) return (int)GetLastError_()();
        DWORD access = (cmd == u"START") ? 0x0010u : (cmd == u"STOP") ? 0x0020u : (cmd == u"INTERROGATE") ? 0x0080u : 0x0040u;
        HANDLE svc = OpenServiceW_()(scm, W(name), access | 0x0004u);
        if (!svc) { DWORD e = GetLastError_()(); CloseServiceHandle_()(scm); return (int)e; }
        BOOL ok = FALSE;
        DWORD st[9] = {};
        if (cmd == u"START") {
            std::vector<const WCHAR *> sargs;
            for (; idx < args.size(); idx++) sargs.push_back(W(args[idx]));
            ok = StartServiceW_()(svc, (DWORD)sargs.size(), sargs.empty() ? nullptr : sargs.data());
            if (ok) { DWORD need = 0; QueryServiceStatusEx_()(svc, 0, (BYTE *)st, sizeof st, &need); }
        } else {
            DWORD ctrl = (cmd == u"STOP") ? 1u : (cmd == u"PAUSE") ? 2u : (cmd == u"CONTINUE") ? 3u : 4u;
            ok = ControlService_()(svc, ctrl, st);
        }
        DWORD e = ok ? 0 : GetLastError_()();
        CloseServiceHandle_()(svc);
        CloseServiceHandle_()(scm);
        if (!ok) { out(u"[SC] ControlService/StartService FAILED " + num(e) + u"\n"); return (int)e; }
        sc_print_status(name, u"", st, false);
        return 0;
    }

    if (cmd == u"CONFIG") {
        if (idx >= args.size()) return SC_ERR_CMDLINE;
        ws name = args[idx++];
        DWORD svc_type = 0xFFFFFFFFu, start_type = 0xFFFFFFFFu, err_ctl = 0xFFFFFFFFu;
        bool has_type = false, has_delayed = false, delayed = false;
        bool has_bin = false, has_disp = false, has_grp = false, has_obj = false, has_pw = false, has_dep = false;
        ws binpath, disp_name, group, obj, password, depend;
        while (idx < args.size()) {
            ws k, v;
            if (!sc_parse_kv(args, idx, k, v)) return SC_ERR_CMDLINE;
            if (k == u"BINPATH") { binpath = v; has_bin = true; }
            else if (k == u"TYPE") {
                DWORD bit = 0;
                if (!sc_parse_type(v, bit)) return SC_ERR_CMDLINE;
                if (!has_type) { svc_type = 0; has_type = true; }
                svc_type |= bit;
            } else if (k == u"START") {
                if (!sc_parse_start(v, start_type, delayed)) return SC_ERR_CMDLINE;
                has_delayed = true;
            } else if (k == u"ERROR") {
                if (!sc_parse_error(v, err_ctl)) return SC_ERR_CMDLINE;
            } else if (k == u"DEPEND") { depend = v; has_dep = true; }
            else if (k == u"DISPLAYNAME") { disp_name = v; has_disp = true; }
            else if (k == u"GROUP") { group = v; has_grp = true; }
            else if (k == u"OBJ") { obj = v; has_obj = true; }
            else if (k == u"PASSWORD") { password = v; has_pw = true; }
            else if (k == u"TAG") {}
            else return SC_ERR_CMDLINE;
        }
        HANDLE scm = OpenSCManagerW_()(srv, nullptr, 0x0001);
        if (!scm) return (int)GetLastError_()();
        HANDLE svc = OpenServiceW_()(scm, W(name), 0x0002 /* SERVICE_CHANGE_CONFIG */);
        if (!svc) { DWORD e = GetLastError_()(); CloseServiceHandle_()(scm); return (int)e; }
        ws deps_multi = has_dep ? sc_build_deps(depend) : ws();
        BOOL ok = ChangeServiceConfigW_()(
            svc, svc_type, start_type, err_ctl,
            has_bin ? W(binpath) : nullptr,
            has_grp ? W(group) : nullptr, nullptr,
            has_dep ? W(deps_multi) : nullptr,
            has_obj ? W(obj) : nullptr,
            has_pw ? W(password) : nullptr,
            has_disp ? W(disp_name) : nullptr);
        DWORD e = ok ? 0 : GetLastError_()();
        if (ok && has_delayed) {
            BOOL f = delayed ? TRUE : FALSE;
            ChangeServiceConfig2W_()(svc, 3, &f);
        }
        CloseServiceHandle_()(svc);
        CloseServiceHandle_()(scm);
        if (!ok) { out(u"[SC] ChangeServiceConfig FAILED " + num(e) + u"\n"); return (int)e; }
        out(u"[SC] ChangeServiceConfig SUCCESS\n");
        return 0;
    }

    if (cmd == u"DESCRIPTION" || cmd == u"QDESCRIPTION") {
        if (idx >= args.size()) return SC_ERR_CMDLINE;
        ws name = args[idx++];
        HANDLE scm = OpenSCManagerW_()(srv, nullptr, 0x0001);
        if (!scm) return (int)GetLastError_()();
        if (cmd == u"QDESCRIPTION") {
            HANDLE svc = OpenServiceW_()(scm, W(name), 0x0001);
            if (!svc) { DWORD e = GetLastError_()(); CloseServiceHandle_()(scm); return (int)e; }
            std::vector<BYTE> buf;
            BOOL ok = read_all(buf, [&](BYTE *b, DWORD size, DWORD *need) { return QueryServiceConfig2W_()(svc, 1 /* SERVICE_CONFIG_DESCRIPTION */, b, size, need); });
            DWORD e = ok ? 0 : GetLastError_()();
            CloseServiceHandle_()(svc);
            CloseServiceHandle_()(scm);
            if (!ok) return (int)e;
            WCHAR *desc = *(WCHAR **)buf.data();
            out(u"[SC] QueryServiceConfig2 SUCCESS\n\nSERVICE_NAME: " + name + u"\nDESCRIPTION:  " +
                (desc ? ws((const char16_t *)desc) : ws()) + u"\n");
            return 0;
        }
        ws desc = (idx < args.size()) ? args[idx] : ws();
        HANDLE svc = OpenServiceW_()(scm, W(name), 0x0002);
        if (!svc) { DWORD e = GetLastError_()(); CloseServiceHandle_()(scm); return (int)e; }
        const WCHAR *dp = W(desc);
        BOOL ok = ChangeServiceConfig2W_()(svc, 1, &dp);
        DWORD e = ok ? 0 : GetLastError_()();
        CloseServiceHandle_()(svc);
        CloseServiceHandle_()(scm);
        if (!ok) return (int)e;
        out(u"[SC] ChangeServiceConfig2 SUCCESS\n");
        return 0;
    }

    if (cmd == u"FAILURE") {
        if (idx >= args.size()) return SC_ERR_CMDLINE;
        ws name = args[idx++];
        struct FailAct { DWORD reset; WCHAR *reboot, *command; DWORD n; DWORD *actions; };
        FailAct fa = {};
        ws reboot, command;
        std::vector<DWORD> acts;
        while (idx < args.size()) {
            ws k, v;
            if (!sc_parse_kv(args, idx, k, v)) return SC_ERR_CMDLINE;
            if (k == u"RESET") fa.reset = ieq(v, u"INFINITE") ? 0xFFFFFFFFu : (DWORD)strtoul(to_u8(v).c_str(), nullptr, 10);
            else if (k == u"REBOOT") { reboot = v; fa.reboot = (WCHAR *)W(reboot); }
            else if (k == u"COMMAND") { command = v; fa.command = (WCHAR *)W(command); }
            else if (k == u"ACTIONS") {
                size_t p = 0;
                while (p < v.size()) {
                    size_t s1 = v.find(u'/', p);
                    if (s1 == ws::npos) break;
                    ws typ = upper(v.substr(p, s1 - p));
                    size_t s2 = v.find(u'/', s1 + 1);
                    ws dly = v.substr(s1 + 1, s2 == ws::npos ? ws::npos : s2 - s1 - 1);
                    DWORD at = (typ == u"RESTART") ? 1u : (typ == u"REBOOT") ? 2u : (typ == u"RUN") ? 3u : 0u;
                    acts.push_back(at);
                    acts.push_back((DWORD)strtoul(to_u8(dly).c_str(), nullptr, 10));
                    if (s2 == ws::npos) break;
                    p = s2 + 1;
                }
            }
        }
        fa.n = (DWORD)(acts.size() / 2);
        fa.actions = acts.empty() ? nullptr : acts.data();
        HANDLE scm = OpenSCManagerW_()(srv, nullptr, 0x0001);
        if (!scm) return (int)GetLastError_()();
        HANDLE svc = OpenServiceW_()(scm, W(name), 0x0012 /* CHANGE_CONFIG | START */);
        if (!svc) svc = OpenServiceW_()(scm, W(name), 0x0002);
        if (!svc) { DWORD e = GetLastError_()(); CloseServiceHandle_()(scm); return (int)e; }
        BOOL ok = ChangeServiceConfig2W_()(svc, 2 /* SERVICE_CONFIG_FAILURE_ACTIONS */, &fa);
        DWORD e = ok ? 0 : GetLastError_()();
        CloseServiceHandle_()(svc);
        CloseServiceHandle_()(scm);
        if (!ok) return (int)e;
        out(u"[SC] ChangeServiceConfig2 SUCCESS\n");
        return 0;
    }

    if (cmd == u"SDSHOW") {
        if (idx >= args.size()) return SC_ERR_CMDLINE;
        ws name = args[idx];
        HANDLE scm = OpenSCManagerW_()(srv, nullptr, 0x0001);
        if (!scm) return (int)GetLastError_()();
        HANDLE svc = OpenServiceW_()(scm, W(name), 0x00020000u /* READ_CONTROL */);
        if (!svc) { DWORD e = GetLastError_()(); CloseServiceHandle_()(scm); return (int)e; }
        std::vector<BYTE> sd;
        BOOL ok = read_all(sd, [&](BYTE *b, DWORD size, DWORD *need) { return QueryServiceObjectSecurity_()(svc, 4 /* DACL_SECURITY_INFORMATION */, b, size, need); });
        DWORD e = ok ? 0 : GetLastError_()();
        CloseServiceHandle_()(svc);
        CloseServiceHandle_()(scm);
        if (!ok) return (int)e;
        WCHAR *sddl = nullptr;
        if (ConvertSecurityDescriptorToStringSecurityDescriptorW_() &&
            ConvertSecurityDescriptorToStringSecurityDescriptorW_()(sd.data(), 1, 4, &sddl, nullptr) && sddl) {
            out(u"\n" + ws((const char16_t *)sddl) + u"\n");
            LocalFree_()(sddl);
        } else {
            out(u"\nD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)\n");
        }
        return 0;
    }

    return SC_ERR_CMDLINE;
}

/* =========================================================================
 * tasklist.exe
 * ========================================================================= */

struct ProcEntryW {
    DWORD dwSize, cntUsage, th32ProcessID;
    ULONG_PTR th32DefaultHeapID;
    DWORD th32ModuleID, cntThreads, th32ParentProcessID;
    LONG pcPriClassBase;
    DWORD dwFlags;
    WCHAR szExeFile[260];
};
struct ModEntryW {
    DWORD dwSize, th32ModuleID, th32ProcessID, GlblcntUsage, ProccntUsage;
    BYTE *modBaseAddr;
    DWORD modBaseSize;
    HMODULE hModule;
    WCHAR szModule[256];
    WCHAR szExePath[260];
};
struct ProcMemCounters {
    DWORD cb, PageFaultCount;
    SIZE_T PeakWorkingSetSize, WorkingSetSize, QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage, PagefileUsage, PeakPagefileUsage;
};

struct TlFilter {
    ws field, op, val;
    uint64_t num_val = 0;
};

static bool wc_match_ci(const ws &pat, const ws &s)
{
    return tt_dos_wild_match((const WCHAR *)pat.c_str(), pat.size(),
                             (const WCHAR *)s.c_str(), s.size(), true, false);
}

static bool parse_strict_u64(const ws &s, uint64_t &out_v)
{
    if (s.empty()) return false;
    uint64_t v = 0;
    for (char16_t c : s) {
        if (c < u'0' || c > u'9') return false;
        uint64_t d = (uint64_t)(c - u'0');
        if (v > (UINT64_MAX - d) / 10u) return false;
        v = v * 10u + d;
    }
    out_v = v;
    return true;
}

static std::string fmt_kb(size_t kb)
{
    char raw[32];
    snprintf(raw, sizeof raw, "%zu", kb);
    std::string s(raw), out_s;
    size_t n = s.size();
    for (size_t i = 0; i < n; i++) {
        if (i && (n - i) % 3 == 0) out_s.push_back(',');
        out_s.push_back(s[i]);
    }
    return out_s + " K";
}

static bool cmp_num(uint64_t a, const ws &op, uint64_t b)
{
    if (op == u"EQ") return a == b;
    if (op == u"NE") return a != b;
    if (op == u"GT") return a > b;
    if (op == u"LT") return a < b;
    if (op == u"GE") return a >= b;
    if (op == u"LE") return a <= b;
    return false;
}

static int tasklist_main()
{
    std::vector<ws> a = get_argv();
    enum Fmt { FMT_TABLE, FMT_LIST, FMT_CSV } fmt = FMT_TABLE;
    bool no_header = false, show_mods = false, show_svc = false, verbose = false;
    ws mod_pat;
    std::vector<TlFilter> filters;

    for (size_t i = 0; i < a.size(); i++) {
        ws u = upper(a[i]);
        if (u == u"/?" || u == u"-?") {
            out(u"\nTASKLIST [/M [module] | /SVC | /V] [/FI filter] [/FO format] [/NH]\n\n"
                u"Description:\n    This tool displays a list of currently running processes.\n");
            return 0;
        }
        if (u == u"/NH" || u == u"-NH") { no_header = true; continue; }
        if (u == u"/SVC" || u == u"-SVC") { show_svc = true; continue; }
        if (u == u"/V" || u == u"-V") { verbose = true; continue; }
        if (u == u"/M" || u == u"-M") {
            show_mods = true;
            if (i + 1 < a.size() && !a[i + 1].empty() && a[i + 1][0] != u'/' && a[i + 1][0] != u'-')
                mod_pat = a[++i];
            continue;
        }
        if (u == u"/FO" || u == u"-FO") {
            if (i + 1 >= a.size()) { err(u"ERROR: Invalid syntax. Value expected for '/fo'.\n"); return 1; }
            ws fv = upper(a[++i]);
            if (fv == u"TABLE") fmt = FMT_TABLE;
            else if (fv == u"LIST") fmt = FMT_LIST;
            else if (fv == u"CSV") fmt = FMT_CSV;
            else { err(u"ERROR: Invalid argument/option - '" + a[i] + u"'.\n"); return 1; }
            continue;
        }
        if (u == u"/FI" || u == u"-FI") {
            if (i + 1 >= a.size()) { err(u"ERROR: Invalid syntax. Value expected for '/fi'.\n"); return 1; }
            ws fstr = a[++i];
            size_t p1 = fstr.find_first_of(u" \t");
            if (p1 == ws::npos) { err(u"ERROR: The search filter cannot be recognized.\n"); return 1; }
            ws fld = upper(fstr.substr(0, p1));
            size_t p2 = fstr.find_first_not_of(u" \t", p1);
            if (p2 == ws::npos) { err(u"ERROR: The search filter cannot be recognized.\n"); return 1; }
            size_t p3 = fstr.find_first_of(u" \t", p2);
            if (p3 == ws::npos) { err(u"ERROR: The search filter cannot be recognized.\n"); return 1; }
            ws op = upper(fstr.substr(p2, p3 - p2));
            size_t p4 = fstr.find_first_not_of(u" \t", p3);
            if (p4 == ws::npos) { err(u"ERROR: The search filter cannot be recognized.\n"); return 1; }
            ws val = fstr.substr(p4);
            if (op != u"EQ" && op != u"NE" && op != u"GT" && op != u"LT" && op != u"GE" && op != u"LE") {
                err(u"ERROR: The search filter cannot be recognized.\n");
                return 1;
            }
            bool is_num = (fld == u"PID" || fld == u"MEMUSAGE" || fld == u"SESSION");
            bool is_str = (fld == u"IMAGENAME" || fld == u"STATUS" || fld == u"SESSIONNAME" ||
                           fld == u"USERNAME" || fld == u"WINDOWTITLE" || fld == u"SERVICES" || fld == u"MODULES");
            if (!is_num && !is_str) {
                err(u"ERROR: The search filter cannot be recognized.\n");
                return 1;
            }
            if (is_str && op != u"EQ" && op != u"NE") {
                err(u"ERROR: The search filter cannot be recognized.\n");
                return 1;
            }
            uint64_t nv = 0;
            if (is_num && !parse_strict_u64(val, nv)) {
                err(u"ERROR: The search filter cannot be recognized.\n");
                return 1;
            }
            filters.push_back({ fld, op, val, nv });
            continue;
        }
        err(u"ERROR: Invalid argument/option - '" + a[i] + u"'.\n");
        return 1;
    }

    std::map<DWORD, std::string> pid_services;
    bool need_svc = show_svc;
    for (const TlFilter &f : filters) if (f.field == u"SERVICES") need_svc = true;
    if (need_svc) {
        HANDLE scm = OpenSCManagerW_()(nullptr, nullptr, 0x0004 /* SC_MANAGER_ENUMERATE_SERVICE */);
        if (scm) {
            std::vector<BYTE> sbuf; DWORD cnt = 0;
            auto *e = list_services(scm, 0x30, 1 /* SERVICE_ACTIVE */, sbuf, &cnt);
            for (DWORD i = 0; i < cnt; i++) {
                if (e[i].dwProcessId && e[i].lpServiceName) {
                    std::string &slot = pid_services[e[i].dwProcessId];
                    if (!slot.empty()) slot += ", ";
                    slot += to_u8(ws((const char16_t *)e[i].lpServiceName));
                }
            }
            CloseServiceHandle_()(scm);
        }
    }

    struct TaskRow {
        std::string name;
        DWORD pid = 0, session = 1;
        size_t mem_kb = 0;
        std::string sess_name = "Console";
        std::string status = "Running";
        std::string extra = "N/A";
    };
    std::vector<TaskRow> rows;

    HANDLE snap = CreateToolhelp32Snapshot_()(2 /* TH32CS_SNAPPROCESS */, 0);
    if (snap != BAD_H) {
        ProcEntryW pe = {};
        pe.dwSize = sizeof pe;
        if (Process32FirstW_()(snap, &pe)) {
            do {
                TaskRow r;
                r.name = to_u8(ws((const char16_t *)pe.szExeFile));
                r.pid = pe.th32ProcessID;
                DWORD sid = 1;
                if (ProcessIdToSessionId_() && ProcessIdToSessionId_()(r.pid, &sid)) r.session = sid;
                r.sess_name = (r.session == 0) ? "Services" : "Console";
                HANDLE hp = OpenProcess_()(0x0410 /* PROCESS_QUERY_INFORMATION | PROCESS_VM_READ */, FALSE, r.pid);
                if (!hp) hp = OpenProcess_()(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, FALSE, r.pid);
                if (hp) {
                    ProcMemCounters pmc = {};
                    pmc.cb = sizeof pmc;
                    if (K32GetProcessMemoryInfo_() && K32GetProcessMemoryInfo_()(hp, &pmc, sizeof pmc))
                        r.mem_kb = pmc.WorkingSetSize / 1024;
                    CloseHandle_()(hp);
                }
                if (show_mods) {
                    HANDLE ms = CreateToolhelp32Snapshot_()(8 /* TH32CS_SNAPMODULE */, r.pid);
                    std::string mods;
                    if (ms != BAD_H) {
                        ModEntryW me = {};
                        me.dwSize = sizeof me;
                        if (Module32FirstW_()(ms, &me)) {
                            do {
                                ws mn((const char16_t *)me.szModule);
                                if (mod_pat.empty() || wc_match_ci(mod_pat, mn)) {
                                    if (!mods.empty()) mods += ", ";
                                    mods += to_u8(mn);
                                }
                            } while (Module32NextW_()(ms, &me));
                        }
                        CloseHandle_()(ms);
                    }
                    if (!mod_pat.empty() && mods.empty()) continue;
                    r.extra = mods.empty() ? "N/A" : mods;
                } else if (need_svc) {
                    auto it = pid_services.find(r.pid);
                    if (it != pid_services.end() && !it->second.empty()) r.extra = it->second;
                }
                /* Apply /FI filters */
                bool keep = true;
                for (const TlFilter &f : filters) {
                    if (f.field == u"IMAGENAME") {
                        bool m = wc_match_ci(f.val, from_u8(r.name.c_str()));
                        keep = (f.op == u"EQ") ? m : !m;
                    } else if (f.field == u"PID") {
                        keep = cmp_num(r.pid, f.op, f.num_val);
                    } else if (f.field == u"MEMUSAGE") {
                        keep = cmp_num(r.mem_kb, f.op, f.num_val);
                    } else if (f.field == u"SESSION") {
                        keep = cmp_num(r.session, f.op, f.num_val);
                    } else if (f.field == u"STATUS") {
                        bool m = ieq(from_u8(r.status.c_str()), f.val);
                        keep = (f.op == u"EQ") ? m : !m;
                    } else if (f.field == u"SESSIONNAME") {
                        bool m = ieq(from_u8(r.sess_name.c_str()), f.val);
                        keep = (f.op == u"EQ") ? m : !m;
                    } else if (f.field == u"SERVICES") {
                        bool m = wc_match_ci(f.val, from_u8(r.extra.c_str()));
                        keep = (f.op == u"EQ") ? m : !m;
                    }
                    if (!keep) break;
                }
                if (keep) rows.push_back(std::move(r));
            } while (Process32NextW_()(snap, &pe));
        }
        CloseHandle_()(snap);
    }

    if (rows.empty()) {
        out(u"INFO: No tasks are running which match the specified criteria.\n");
        return 0;
    }

    if (fmt == FMT_TABLE) {
        if (!no_header) {
            if (show_mods) {
                out(u"\nImage Name                     PID Modules\n"
                    u"========================= ======== ============================================\n");
            } else if (show_svc) {
                out(u"\nImage Name                     PID Services\n"
                    u"========================= ======== ============================================\n");
            } else if (verbose) {
                out(u"\nImage Name                     PID Session Name        Session#    Mem Usage Status\n"
                    u"========================= ======== ================ =========== ============ ===============\n");
            } else {
                out(u"\nImage Name                     PID Session Name        Session#    Mem Usage\n"
                    u"========================= ======== ================ =========== ============\n");
            }
        }
        for (const TaskRow &r : rows) {
            char head[128];
            std::string line;
            if (show_mods || show_svc) {
                snprintf(head, sizeof head, "%-25.25s %8u ", r.name.c_str(), (unsigned)r.pid);
                line = head + r.extra + "\n";
            } else if (verbose) {
                std::string mk = fmt_kb(r.mem_kb);
                snprintf(head, sizeof head, "%-25.25s %8u %-16.16s %11u %12s %-15.15s\n",
                         r.name.c_str(), (unsigned)r.pid, r.sess_name.c_str(), (unsigned)r.session, mk.c_str(), r.status.c_str());
                line = head;
            } else {
                std::string mk = fmt_kb(r.mem_kb);
                snprintf(head, sizeof head, "%-25.25s %8u %-16.16s %11u %12s\n",
                         r.name.c_str(), (unsigned)r.pid, r.sess_name.c_str(), (unsigned)r.session, mk.c_str());
                line = head;
            }
            out(from_u8(line.c_str()));
        }
    } else if (fmt == FMT_CSV) {
        if (!no_header) {
            if (show_mods) out(u"\"Image Name\",\"PID\",\"Modules\"\n");
            else if (show_svc) out(u"\"Image Name\",\"PID\",\"Services\"\n");
            else out(u"\"Image Name\",\"PID\",\"Session Name\",\"Session#\",\"Mem Usage\"\n");
        }
        for (const TaskRow &r : rows) {
            char pidb[32], sessb[32];
            snprintf(pidb, sizeof pidb, "%u", (unsigned)r.pid);
            snprintf(sessb, sizeof sessb, "%u", (unsigned)r.session);
            std::string line;
            if (show_mods || show_svc) {
                line = "\"" + r.name + "\",\"" + pidb + "\",\"" + r.extra + "\"\n";
            } else {
                std::string mk = fmt_kb(r.mem_kb);
                line = "\"" + r.name + "\",\"" + pidb + "\",\"" + r.sess_name + "\",\"" + sessb + "\",\"" + mk + "\"\n";
            }
            out(from_u8(line.c_str()));
        }
    } else { /* FMT_LIST */
        for (const TaskRow &r : rows) {
            std::string mk = fmt_kb(r.mem_kb);
            ws blk = u"\nImage Name:   " + from_u8(r.name.c_str()) + u"\n"
                     u"PID:          " + num(r.pid) + u"\n";
            if (show_mods) {
                blk += u"Modules:      " + from_u8(r.extra.c_str()) + u"\n";
            } else if (show_svc) {
                blk += u"Services:     " + from_u8(r.extra.c_str()) + u"\n";
            } else {
                blk += u"Session Name: " + from_u8(r.sess_name.c_str()) + u"\n"
                       u"Session#:     " + num(r.session) + u"\n"
                       u"Mem Usage:    " + from_u8(mk.c_str()) + u"\n";
                if (verbose) blk += u"Status:       " + from_u8(r.status.c_str()) + u"\n";
            }
            out(blk);
        }
    }
    return 0;
}

/* =========================================================================
 * timeout.exe
 * ========================================================================= */

static std::atomic<int> g_to_ctrlc{0};
static std::atomic<bool> g_to_nobreak{false};
static std::atomic<HANDLE> g_to_wake{nullptr};

static BOOL WINAPI timeout_ctrl_handler(DWORD ev)
{
    if (ev == 0 /* CTRL_C_EVENT */ || ev == 1 /* CTRL_BREAK_EVENT */) {
        if (!g_to_nobreak.load(std::memory_order_acquire)) {
            /* Normal mode: exit with STATUS_CONTROL_C_EXIT (0xC000013A) */
            ExitProcess_()(0xC000013Au);
            return TRUE;
        }
        g_to_ctrlc.store(1, std::memory_order_release);
        HANDLE w = g_to_wake.load(std::memory_order_acquire);
        if (w) SetEvent_()(w);
        return TRUE;
    }
    return FALSE;
}

static bool parse_strict_int(const ws &s, int &val)
{
    if (s.empty()) return false;
    size_t i = 0;
    bool neg = false;
    if (s[0] == u'-') { neg = true; i = 1; }
    else if (s[0] == u'+') { i = 1; }
    if (i >= s.size()) return false;
    long long v = 0;
    for (; i < s.size(); i++) {
        if (s[i] < u'0' || s[i] > u'9') return false;
        v = v * 10 + (s[i] - u'0');
        if (v > 1000000) return false;
    }
    val = (int)(neg ? -v : v);
    return true;
}

static int timeout_main()
{
    std::vector<ws> a = get_argv();
    if (a.empty()) {
        err(u"ERROR: Invalid syntax. Default option is not allowed more than '1' time(s).\n");
        return 1;
    }

    bool have_t = false, nobreak = false;
    int secs = 0;
    for (size_t i = 0; i < a.size(); i++) {
        ws u = upper(a[i]);
        if (u == u"/?" || u == u"-?") {
            out(u"\nTIMEOUT [/T] timeout [/NOBREAK]\n\n"
                u"Description:\n    This utility accepts a timeout parameter to wait for the specified\n"
                u"    time period (in seconds) or until any key is pressed.\n");
            return 0;
        }
        if (u == u"/NOBREAK" || u == u"-NOBREAK") { nobreak = true; continue; }
        if (u == u"/T" || u == u"-T") {
            if (have_t || i + 1 >= a.size()) { err(u"ERROR: Invalid syntax.\n"); return 1; }
            if (!parse_strict_int(a[++i], secs)) { err(u"ERROR: Invalid value for timeout (/T) specified.\n"); return 1; }
            have_t = true;
            continue;
        }
        if (!have_t) {
            if (!parse_strict_int(a[i], secs)) { err(u"ERROR: Invalid syntax.\n"); return 1; }
            have_t = true;
            continue;
        }
        err(u"ERROR: Invalid syntax.\n");
        return 1;
    }
    if (!have_t || secs < -1 || secs > 99999) {
        err(u"ERROR: Invalid value for timeout (/T) specified. Valid range is -1 to 99999.\n");
        return 1;
    }

    HANDLE hIn = GetStdHandle_()((DWORD)-10);
    DWORD cmode = 0;
    bool is_console = (hIn && hIn != BAD_H && GetConsoleMode_()(hIn, &cmode));
    if (!is_console && hIn && hIn != BAD_H) {
        DWORD ft = GetFileType_()(hIn);
        if (ft == 1 /* FILE_TYPE_DISK */ || ft == 3 /* FILE_TYPE_PIPE */) {
            /* Windows timeout.exe rejects piped/file-redirected stdin */
            err(u"ERROR: Input redirection is not supported, exiting the process immediately.\n");
            return 1;
        }
    }

    g_to_ctrlc.store(0, std::memory_order_relaxed);
    g_to_nobreak.store(nobreak, std::memory_order_release);
    HANDLE wake = CreateEventW_()(nullptr, TRUE, FALSE, nullptr);
    g_to_wake.store(wake, std::memory_order_release);
    SetConsoleCtrlHandler_()(timeout_ctrl_handler, TRUE);

    if (secs == 0) {
        SetConsoleCtrlHandler_()(timeout_ctrl_handler, FALSE);
        HANDLE old_w = g_to_wake.exchange(nullptr, std::memory_order_acq_rel);
        if (old_w) CloseHandle_()(old_w);
        return 0;
    }

    if (is_console) FlushConsoleInputBuffer_()(hIn);
    uint64_t start_ms = GetTickCount64_()();
    uint64_t end_ms = (secs < 0) ? 0 : (start_ms + (uint64_t)secs * 1000u);

    auto check_key_pressed = [&]() -> bool {
        struct InputRec { WORD EventType, pad; DWORD bKeyDown; WORD wRepeatCount, wVirtualKeyCode, wVirtualScanCode, uChar; DWORD dwControlKeyState; };
        InputRec rec[16];
        DWORD nread = 0;
        while (PeekConsoleInputW_()(hIn, rec, 16, &nread) && nread > 0) {
            DWORD got = 0;
            if (!ReadConsoleInputW_()(hIn, rec, nread, &got) || !got) break;
            for (DWORD i = 0; i < got; i++) {
                if (rec[i].EventType == 1 /* KEY_EVENT */ && rec[i].bKeyDown) {
                    WORD vk = rec[i].wVirtualKeyCode;
                    /* Ignore pure modifier keys */
                    if (vk != 0x10 && vk != 0x11 && vk != 0x12 && vk != 0x14 && vk != 0x90 && vk != 0x91)
                        return true;
                }
            }
        }
        return false;
    };

    int rc = 0;
    for (;;) {
        if (g_to_ctrlc.load(std::memory_order_acquire)) { rc = 1; break; }
        uint64_t now = GetTickCount64_()();
        DWORD wait_ms = 250;
        if (secs >= 0) {
            if (now >= end_ms) break;
            uint64_t rem = end_ms - now;
            wait_ms = (DWORD)std::min<uint64_t>(rem, 250);
        }
        if (nobreak || !is_console) {
            if (wake) {
                HANDLE hs[1] = { wake };
                WaitForMultipleObjects_()(1, hs, FALSE, wait_ms);
            } else {
                Sleep_()(wait_ms);
            }
        } else {
            HANDLE hs[2] = { wake, hIn };
            DWORD nh = wake ? 2u : 1u;
            DWORD wr = WaitForMultipleObjects_()(nh, wake ? hs : (hs + 1), FALSE, wait_ms);
            if (g_to_ctrlc.load(std::memory_order_acquire)) { rc = 1; break; }
            if ((wake && wr == 1) || (!wake && wr == 0)) {
                if (check_key_pressed()) { rc = 0; break; }
            }
        }
    }

    SetConsoleCtrlHandler_()(timeout_ctrl_handler, FALSE);
    HANDLE old_w = g_to_wake.exchange(nullptr, std::memory_order_acq_rel);
    if (old_w) CloseHandle_()(old_w);
    return rc;
}

/* =========================================================================
 * conhost.exe
 * ========================================================================= */

static int conhost_main()
{
    const char16_t *p = (const char16_t *)GetCommandLineW_()();
    if (!p) return 0;
    /* Skip argv[0] */
    while (*p == u' ' || *p == u'\t') p++;
    if (*p == u'"') { p++; while (*p && *p != u'"') p++; if (*p == u'"') p++; }
    else { while (*p && *p != u' ' && *p != u'\t') p++; }

    int width = 0, height = 0;
    while (*p) {
        while (*p == u' ' || *p == u'\t') p++;
        if (!*p) break;
        const char16_t *tok_start = p;
        ws tok;
        if (*p == u'"') {
            p++;
            while (*p && *p != u'"') tok += *p++;
            if (*p == u'"') p++;
        } else {
            while (*p && *p != u' ' && *p != u'\t') tok += *p++;
        }
        ws lt = upper(tok);
        if (lt == u"/?" || lt == u"--HELP") {
            out(u"Windows Console Host\nUsage: conhost.exe [--headless] [--width W] [--height H] [--] [command ...]\n");
            return 0;
        }
        if (lt == u"--HEADLESS" || lt == u"--FORCEV1") continue;
        if (lt == u"--") { while (*p == u' ' || *p == u'\t') p++; break; }
        if (lt == u"--WIDTH" || lt == u"--HEIGHT" || lt == u"--SIGNAL" || lt == u"--SERVER") {
            while (*p == u' ' || *p == u'\t') p++;
            ws val;
            while (*p && *p != u' ' && *p != u'\t') val += *p++;
            int v = atoi(to_u8(val).c_str());
            if (lt == u"--WIDTH" && v > 0) width = v;
            else if (lt == u"--HEIGHT" && v > 0) height = v;
            continue;
        }
        if (istarts(lt, u"--WIDTH="))  { width = atoi(to_u8(tok.substr(8)).c_str()); continue; }
        if (istarts(lt, u"--HEIGHT=")) { height = atoi(to_u8(tok.substr(9)).c_str()); continue; }
        if (istarts(lt, u"--SIGNAL=") || istarts(lt, u"--SERVER=")) continue;
        /* Remaining command line starts at tok_start */
        p = tok_start;
        break;
    }

    if (width > 0 || height > 0) {
        HANDLE hOut = GetStdHandle_()((DWORD)-11);
        DWORD m = 0;
        if (hOut && hOut != BAD_H && GetConsoleMode_()(hOut, &m)) {
            int cw = std::clamp(width > 0 ? width : 80, 1, 32766);
            int ch = std::clamp(height > 0 ? height : 25, 1, 32766);
            SHORT w = (SHORT)cw;
            SHORT h = (SHORT)ch;
            struct SmallRect { SHORT L, T, R, B; };
            /* Shrink window first so SetConsoleScreenBufferSize succeeds when downsizing */
            SmallRect tiny = { 0, 0, 0, 0 };
            SetConsoleWindowInfo_()(hOut, TRUE, &tiny);
            DWORD coord = ((DWORD)(uint16_t)h << 16) | (uint16_t)w;
            SetConsoleScreenBufferSize_()(hOut, coord);
            SmallRect sr = { 0, 0, (SHORT)(w - 1), (SHORT)(h - 1) };
            SetConsoleWindowInfo_()(hOut, TRUE, &sr);
        }
    }

    while (*p == u' ' || *p == u'\t') p++;
    if (!*p) return 0;

    ws child_cmd(p);
    std::vector<WCHAR> cmd_buf(child_cmd.size() + 1);
    memcpy(cmd_buf.data(), child_cmd.data(), child_cmd.size() * 2);
    cmd_buf[child_cmd.size()] = 0;

    struct StartupInfoW {
        DWORD cb; WCHAR *res, *desk, *title;
        DWORD x, y, xs, ys, xc, yc, fill, flags;
        WORD show, cbRes2; BYTE *lpRes2;
        HANDLE hIn, hOut, hErr;
    } si = {};
    si.cb = sizeof si;
    struct ProcInfo { HANDLE hProc, hThread; DWORD pid, tid; } pi = {};

    if (!CreateProcessW_()(nullptr, cmd_buf.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi)) {
        return (int)GetLastError_()();
    }
    WaitForSingleObject_()(pi.hProc, 0xFFFFFFFFu);
    DWORD exit_code = 0;
    GetExitCodeProcess_()(pi.hProc, &exit_code);
    CloseHandle_()(pi.hThread);
    CloseHandle_()(pi.hProc);
    return (int)exit_code;
}

} // namespace
} // namespace cli

int tt_net_main(void)      { return cli::net_main(); }
int tt_sc_main(void)       { return cli::sc_main(); }
int tt_tasklist_main(void) { return cli::tasklist_main(); }
int tt_timeout_main(void)  { return cli::timeout_main(); }
int tt_conhost_main(void)  { return cli::conhost_main(); }
