/*
 * sensapi: IsNetworkAlive and IsDestinationReachable, the System Event Notification connectivity checks
 * games and launchers ask before going online.
 *
 * Windows: IsNetworkAlive is TRUE with NETWORK_ALIVE_LAN while a LAN adapter is connected (FALSE with
 * GetLastError 0 when none is); IsDestinationReachable resolves a host name, address, UNC name or URL and
 * tells whether a route leads there, with the link speed of that route in QOCINFO.
 * Here: the connected adapters are netlist's (the state iphlpapi and netprofm report); reachability is
 * whether the kernel routes a packet to one of the destination's addresses (a connected UDP socket, no
 * packet sent); the speed is that interface's link speed.
 */
#include "titania.h"
#include "netlist.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include <netdb.h>
#include <stdlib.h>
#include <string.h>
#include <string>

namespace {
enum : DWORD { NETWORK_ALIVE_LAN_ = 1, ERROR_HOST_UNREACHABLE_ = 1232 };
struct QOCINFO_ { DWORD dwSize, dwFlags, dwInSpeed, dwOutSpeed; };

/* the host part of "\\server\share", "scheme://[user@]host[:port]/path", "[v6]" or a plain name */
std::string host_of(const char *d)
{
    std::string s(d);
    if (s.size() > 2 && s[0] == '\\' && s[1] == '\\') return s.substr(2, s.find('\\', 2) - 2);
    size_t p = s.find("://");
    if (p != std::string::npos) {
        s = s.substr(p + 3);
        s = s.substr(0, s.find_first_of("/?#"));
        if ((p = s.rfind('@')) != std::string::npos) s = s.substr(p + 1);
        if (s[0] != '[' && (p = s.find(':')) != std::string::npos) s.resize(p);
    } else if ((p = s.find(':')) != std::string::npos && p == s.rfind(':') && p + 1 < s.size()
               && s.find_first_not_of("0123456789", p + 1) == std::string::npos) {
        s.resize(p);   /* "host:port"; more than one colon is an IPv6 address */
    }
    if (s.size() > 1 && s[0] == '[' && (p = s.find(']')) != std::string::npos) return s.substr(1, p - 1);
    return s;
}

BOOL reachable(const char *dest, QOCINFO_ *qoc)
{
    if (!dest) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string host = host_of(dest);
    addrinfo hints = {}, *res = nullptr;
    hints.ai_socktype = SOCK_DGRAM;
    uint64_t speed = 0;
    if (!host.empty() && !getaddrinfo(host.c_str(), "9", &hints, &res)) {
        for (addrinfo *a = res; a && !speed; a = a->ai_next) speed = tt_netlist_route_speed(a->ai_addr, a->ai_addrlen);
        freeaddrinfo(res);
    }
    if (!speed) { tt_set_last_error(ERROR_HOST_UNREACHABLE_); return FALSE; }
    if (qoc) {
        if (!tt_mem_writable(qoc, sizeof *qoc)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        DWORD bps = speed / 8 > 0xFFFFFFFFull ? 0xFFFFFFFFu : (DWORD)(speed / 8);   /* QOCINFO counts bytes per second */
        qoc->dwSize = sizeof *qoc; qoc->dwFlags = NETWORK_ALIVE_LAN_; qoc->dwInSpeed = qoc->dwOutSpeed = bps;
    }
    return TRUE;
}
}

static WINAPI BOOL tt_IsNetworkAlive(DWORD *flags)
{
    if (!flags || !tt_mem_writable(flags, sizeof *flags)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    bool on = !tt_netlist_connected().empty();
    DWORD v = on ? (DWORD)NETWORK_ALIVE_LAN_ : 0u;
    memcpy(flags, &v, sizeof v);
    tt_set_last_error(0);   /* FALSE with 0: no connection, not a failure */
    return on;
}
static WINAPI BOOL tt_IsDestinationReachableA(const char *dest, QOCINFO_ *qoc)
{
    if (!dest) return reachable(nullptr, qoc);
    std::string a;
    bool oom = false;
    if (!tt_peek_guest_astr(dest, a, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_CALL_NOT_IMPLEMENTED);
        return FALSE;
    }
    std::u16string w;
    std::string u;
    if (!tt_acp_to_u16(a, w) || !tt_u16_to_utf8(w, u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return reachable(u.c_str(), qoc);
}
static WINAPI BOOL tt_IsDestinationReachableW(const WCHAR *dest, QOCINFO_ *qoc)
{
    if (!dest) return reachable(nullptr, qoc);
    std::u16string w;
    bool oom = false;
    if (!tt_peek_guest_wstr(dest, w, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_CALL_NOT_IMPLEMENTED);
        return FALSE;
    }
    std::string u;
    if (!tt_u16_to_utf8(w, u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return reachable(u.c_str(), qoc);
}

TT_EXPORTS("sensapi", sensapi, TT_X(IsNetworkAlive), TT_X(IsDestinationReachableA), TT_X(IsDestinationReachableW))
