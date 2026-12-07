/*
 * rasapi32: the Remote Access Service client of a machine without dial-up/VPN devices, connections or phonebook entries.
 *
 * Windows ships rasapi32.dll on every edition; on a machine without RAS devices and phonebook entries:
 * - RasEnumConnections, RasEnumEntries, RasEnumDevices and RasEnumAutodialAddresses succeed with a count of 0;
 * - every connection handle names no connection (ERROR_INVALID_HANDLE: RasGetConnectStatus, RasHangUp, statistics,
 *   projection and subentry queries); RasConnectionNotification on INVALID_HANDLE_VALUE (every connection) registers
 *   and never signals;
 * - every named phonebook entry is missing (ERROR_CANNOT_FIND_PHONEBOOK_ENTRY: RasDial, RasGet/SetEntryDialParams,
 *   RasGet/SetCredentials, RasDeleteEntry, RasRenameEntry, ...); RasGetEntryProperties of the default entry (NULL or
 *   "") returns the defaults a new entry starts with; no entry can be created (RasSetEntryProperties:
 *   ERROR_CANNOT_WRITE_PHONEBOOK); a phonebook path that is not a file cannot be opened (ERROR_CANNOT_OPEN_PHONEBOOK);
 * - RasGetErrorString returns the text of the RAS errors (600..) and of the system errors RAS functions return;
 * - the Autodial settings (enable per dialing location, RASADP_* parameters) persist in HKCU; no address is mapped.
 * Structure sizes are checked as Windows does (ERROR_INVALID_SIZE): ras.h packs to 4 and Windows accepts the size of
 * every ras.h version, which programs built against older headers pass.
 * Programs: the .NET Framework's proxy detection (System.Net AutoWebProxyScriptEngine.AutoDetector ->
 * RasHelper.GetCurrentConnectoid -> RasEnumConnectionsW, RasConnectionNotificationW) runs for
 * WebRequest.DefaultWebProxy / GetSystemWebProxy; without the DLL every HTTP request of a .NET program fails
 * ("Error creating the Web Proxy specified in the 'system.net/defaultProxy' configuration section"). Old dialers,
 * ISP/VPN clients and MFC/Delphi "connect to the internet" code import the dial and phonebook functions statically.
 */
#include "titania.h"
#include <pthread.h>
#include <stddef.h>
#include <string.h>
#include <vector>

#define ERROR_BUFFER_TOO_SMALL 603
#define ERROR_CANNOT_OPEN_PHONEBOOK 621
#define ERROR_CANNOT_FIND_PHONEBOOK_ENTRY 623
#define ERROR_CANNOT_WRITE_PHONEBOOK 624
#define ERROR_INVALID_SIZE 632
#define ERROR_PORT_NOT_AVAILABLE 633
#define RASBASE 600
#define RASBASEEND 870

namespace {
enum { MAX_ENTRY = 256, MAX_DEVTYPE = 16, MAX_DEVNAME = 128, MAX_PATH_ = 260, MAX_PHONE = 128, MAX_AREA = 10,
       MAX_PAD = 32, MAX_X25 = 200, MAX_DNSSUFFIX = 256, MAX_ID = 256, UNLEN_ = 256, PWLEN_ = 256, DNLEN_ = 15 };
#pragma pack(push, 4)
template <typename C> struct rasconn {   /* RASCONN, WINVER 0x601 */
    DWORD dwSize; HANDLE hrasconn;
    C szEntryName[MAX_ENTRY + 1], szDeviceType[MAX_DEVTYPE + 1], szDeviceName[MAX_DEVNAME + 1];
    C szPhonebook[MAX_PATH_];                                  /* 0x401 */
    DWORD dwSubEntry;
    BYTE guidEntry[16];                                        /* 0x500 */
    DWORD dwFlags; DWORD luid[2];                              /* 0x501 */
    BYTE guidCorrelationId[16];                                /* 0x601 */
};
template <typename C> struct rasentryname {   /* RASENTRYNAME, WINVER 0x500 */
    DWORD dwSize; C szEntryName[MAX_ENTRY + 1];
    DWORD dwFlags; C szPhonebookPath[MAX_PATH_ + 1];           /* 0x500 */
};
template <typename C> struct rasconnstatus {   /* RASCONNSTATUS, WINVER 0x601 */
    DWORD dwSize; DWORD rasconnstate; DWORD dwError;
    C szDeviceType[MAX_DEVTYPE + 1], szDeviceName[MAX_DEVNAME + 1];
    C szPhoneNumber[MAX_PHONE + 1];                            /* 0x401 */
    DWORD localEndPoint[5], remoteEndPoint[5];                 /* 0x601: RASTUNNELENDPOINT (type + 16-byte address) */
    DWORD rasconnsubstate;
};
template <typename C> struct rasdevinfo { DWORD dwSize; C szDeviceType[MAX_DEVTYPE + 1], szDeviceName[MAX_DEVNAME + 1]; };
template <typename C> struct rasdialparams {   /* RASDIALPARAMS, WINVER 0xA00 */
    DWORD dwSize;
    C szEntryName[MAX_ENTRY + 1], szPhoneNumber[MAX_PHONE + 1], szCallbackNumber[MAX_PHONE + 1];
    C szUserName[UNLEN_ + 1], szPassword[PWLEN_ + 1], szDomain[DNLEN_ + 1];
    DWORD dwSubEntry; ULONG_PTR dwCallbackId;                  /* 0x401 */
    DWORD dwIfIndex;                                           /* 0x601 */
    C *szEncPassword;                                          /* 0xA00 */
};
template <typename C> struct rascredentials { DWORD dwSize, dwMask; C szUserName[UNLEN_ + 1], szPassword[PWLEN_ + 1], szDomain[DNLEN_ + 1]; };
template <typename C> struct rasautodialentry { DWORD dwSize, dwFlags, dwDialingLocation; C szEntry[MAX_ENTRY + 1]; };
struct ras_stats { DWORD dwSize, counters[14]; };
template <typename C> struct rasentry {   /* RASENTRY, WINVER 0x603 */
    DWORD dwSize, dwfOptions, dwCountryID, dwCountryCode;
    C szAreaCode[MAX_AREA + 1], szLocalPhoneNumber[MAX_PHONE + 1];
    DWORD dwAlternateOffset;
    DWORD ipaddr, ipaddrDns, ipaddrDnsAlt, ipaddrWins, ipaddrWinsAlt;
    DWORD dwFrameSize, dwfNetProtocols, dwFramingProtocol;
    C szScript[MAX_PATH_], szAutodialDll[MAX_PATH_], szAutodialFunc[MAX_PATH_];
    C szDeviceType[MAX_DEVTYPE + 1], szDeviceName[MAX_DEVNAME + 1];
    C szX25PadType[MAX_PAD + 1], szX25Address[MAX_X25 + 1], szX25Facilities[MAX_X25 + 1], szX25UserData[MAX_X25 + 1];
    DWORD dwChannels, dwReserved1, dwReserved2;
    DWORD dwSubEntries, dwDialMode, dwDialExtraPercent, dwDialExtraSampleSeconds,   /* 0x401 */
        dwHangUpExtraPercent, dwHangUpExtraSampleSeconds, dwIdleDisconnectSeconds;
    DWORD dwType, dwEncryptionType, dwCustomAuthKey; BYTE guidId[16];               /* 0x500 */
    C szCustomDialDll[MAX_PATH_]; DWORD dwVpnStrategy;
    DWORD dwfOptions2, dwfOptions3; C szDnsSuffix[MAX_DNSSUFFIX]; DWORD dwTcpWindowSize;   /* 0x501 */
    C szPrerequisitePbk[MAX_PATH_], szPrerequisiteEntry[MAX_ENTRY + 1]; DWORD dwRedialCount, dwRedialPause;
    BYTE ipv6addrDns[16], ipv6addrDnsAlt[16]; DWORD dwIPv4InterfaceMetric, dwIPv6InterfaceMetric;   /* 0x600 */
    BYTE ipv6addr[16]; DWORD dwIPv6PrefixLength, dwNetworkOutageTime;                 /* 0x601 */
    C szIDi[MAX_ID + 1], szIDr[MAX_ID + 1]; BOOL fIsImsConfig; DWORD IdiType, IdrType;   /* 0x602 */
    BOOL fDisableIKEv2Fragmentation;                                                  /* 0x603 */
};
#pragma pack(pop)

/* the end of the struct's first `n` bytes rounded to its packing: what sizeof gives in that header version */
constexpr DWORD ver(size_t end) { return (DWORD)((end + 3) & ~(size_t)3); }
template <typename C> bool conn_size(DWORD s)
{
    using T = rasconn<C>;
    return s == ver(offsetof(T, szPhonebook)) || s == ver(offsetof(T, guidEntry)) || s == ver(offsetof(T, dwFlags)) ||
        s == ver(offsetof(T, guidCorrelationId)) || s == sizeof(T);
}
template <typename C> bool entry_size(DWORD s)
{
    using T = rasentryname<C>;
    return s == ver(offsetof(T, dwFlags)) || s == sizeof(T);
}
template <typename C> bool status_size(DWORD s)
{
    using T = rasconnstatus<C>;
    return s == ver(offsetof(T, szPhoneNumber)) || s == ver(offsetof(T, localEndPoint)) || s == sizeof(T);
}
template <typename C> bool dialparams_size(DWORD s)
{
    using T = rasdialparams<C>;
    return s == ver(offsetof(T, dwSubEntry)) || s == ver(offsetof(T, dwIfIndex)) || s == ver(offsetof(T, szEncPassword)) ||
        s == sizeof(T);
}
template <typename C> bool rasentry_size(DWORD s)
{
    using T = rasentry<C>;
    return s == ver(offsetof(T, dwSubEntries)) || s == ver(offsetof(T, dwType)) || s == ver(offsetof(T, dwfOptions2)) ||
        s == ver(offsetof(T, ipv6addrDns)) || s == ver(offsetof(T, ipv6addr)) || s == ver(offsetof(T, szIDi)) ||
        s == ver(offsetof(T, fDisableIKEv2Fragmentation)) || s == sizeof(T);
}

/* no connection or entry exists: the size is checked, then nothing is listed */
template <typename T> DWORD enum_none(T *buf, DWORD *cb, DWORD *count, bool (*size_ok)(DWORD))
{
    if (!cb || !count) return ERROR_INVALID_PARAMETER;
    if (buf && !size_ok(buf->dwSize)) return ERROR_INVALID_SIZE;
    *cb = 0; *count = 0;
    return 0;
}

/* strings: W as is, A converted from the ANSI code page (NULL stays NULL) */
struct wstr {
    tt::A16 a; const WCHAR *w;
    explicit wstr(const WCHAR *s) : a(nullptr), w(s) {}
    explicit wstr(const char *s) : a(s), w(a.c_str()) {}
    operator const WCHAR *() const { return w; }
};

/* a phonebook path (NULL or "": the system's) must name a file; it is not read: it holds no entry this machine dials */
DWORD book_check(const WCHAR *book)
{
    if (!book || !*book) return 0;
    typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
    DWORD a = ((gfa_t)tt_builtin_lookup("kernel32", "GetFileAttributesW"))(book);
    return a == 0xFFFFFFFF || (a & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */) ? ERROR_CANNOT_OPEN_PHONEBOOK : 0;
}

/* RasValidateEntryName's rules: 1..RAS_MaxEntryName characters, not starting with '.', not blank, no control characters */
bool name_valid(const WCHAR *n)
{
    if (!n || !*n || *n == '.') return false;
    size_t len = 0; bool blank = true;
    for (const WCHAR *p = n; *p; p++, len++) {
        if (*p < 0x20) return false;
        if (*p != ' ' && *p != '\t') blank = false;
    }
    return !blank && len <= MAX_ENTRY;
}

struct ras_active_conn {
    HANDLE handle;
    DWORD state;
    DWORD err;
    WCHAR entry_name[MAX_ENTRY + 1];
    WCHAR device_type[MAX_DEVTYPE + 1];
    WCHAR device_name[MAX_DEVNAME + 1];
    WCHAR phone_number[MAX_PHONE + 1];
    HANDLE notify_event;
    DWORD notify_flags;
};

pthread_mutex_t ras_conn_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<ras_active_conn> ras_conns;
HANDLE ras_global_notify_event = nullptr;
DWORD ras_global_notify_flags = 0;

template <typename C> void copy_wstr_to(C *dst, size_t cap, const WCHAR *src)
{
    if (!cap) return;
    size_t i = 0;
    if constexpr (sizeof(C) == 2) {
        for (; i + 1 < cap && src[i]; i++) dst[i] = src[i];
        dst[i] = 0;
    } else {
        tt::A8 a(src);
        const char *s = a.c_str() ? a.c_str() : "";
        for (; i + 1 < cap && s[i]; i++) dst[i] = s[i];
        dst[i] = 0;
    }
}

/* Hang up and remove an active RAS connection handle; returns ERROR_INVALID_HANDLE for NULL/unknown handles. */
DWORD ras_hangup(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    HANDLE ev = nullptr, gev = nullptr;
    pthread_mutex_lock(&ras_conn_lock);
    bool found = false;
    for (auto it = ras_conns.begin(); it != ras_conns.end(); ++it) {
        if (it->handle == h) {
            if (it->notify_event && (it->notify_flags & 2u /* RASCN_Disconnection */))
                ev = it->notify_event;
            ras_conns.erase(it);
            found = true;
            break;
        }
    }
    if (found && ras_global_notify_event && (ras_global_notify_flags & 2u /* RASCN_Disconnection */))
        gev = ras_global_notify_event;
    pthread_mutex_unlock(&ras_conn_lock);
    if (!found) return ERROR_INVALID_HANDLE;
    if (ev || gev) {
        typedef BOOL (WINAPI *set_ev_t)(HANDLE);
        auto fn = (set_ev_t)tt_builtin_lookup("kernel32", "SetEvent");
        if (fn) {
            if (ev) fn(ev);
            if (gev && gev != ev) fn(gev);
        }
    }
    return 0; /* ERROR_SUCCESS */
}

} // namespace

/* ---- enumeration, connection state ---- */
template <typename C> static DWORD enum_conns(rasconn<C> *buf, DWORD *cb, DWORD *count)
{
    if (!cb || !count) return ERROR_INVALID_PARAMETER;
    if (buf && !conn_size<C>(buf->dwSize)) return ERROR_INVALID_SIZE;
    pthread_mutex_lock(&ras_conn_lock);
    DWORD n = (DWORD)ras_conns.size();
    if (!n) {
        pthread_mutex_unlock(&ras_conn_lock);
        *cb = 0;
        *count = 0;
        return 0;
    }
    DWORD esz = buf ? buf->dwSize : (DWORD)sizeof(rasconn<C>);
    DWORD need = n * esz;
    if (!buf || *cb < need) {
        pthread_mutex_unlock(&ras_conn_lock);
        *cb = need;
        *count = n;
        return ERROR_BUFFER_TOO_SMALL;
    }
    for (DWORD i = 0; i < n; i++) {
        auto *dst = (rasconn<C> *)((BYTE *)buf + (size_t)i * esz);
        memset(dst, 0, esz);
        dst->dwSize = esz;
        dst->hrasconn = ras_conns[i].handle;
        copy_wstr_to(dst->szEntryName, MAX_ENTRY + 1, ras_conns[i].entry_name);
        copy_wstr_to(dst->szDeviceType, MAX_DEVTYPE + 1, ras_conns[i].device_type);
        copy_wstr_to(dst->szDeviceName, MAX_DEVNAME + 1, ras_conns[i].device_name);
    }
    pthread_mutex_unlock(&ras_conn_lock);
    *cb = need;
    *count = n;
    return 0;
}
static WINAPI DWORD tt_RasEnumConnectionsW(rasconn<WCHAR> *c, DWORD *cb, DWORD *n) { return enum_conns(c, cb, n); }
static WINAPI DWORD tt_RasEnumConnectionsA(rasconn<char> *c, DWORD *cb, DWORD *n) { return enum_conns(c, cb, n); }
template <typename C> static DWORD enum_entries(const C *reserved, const C *book, rasentryname<C> *e, DWORD *cb, DWORD *n)
{
    if (reserved) return ERROR_NOT_SUPPORTED;
    if (!cb || !n) return ERROR_INVALID_PARAMETER;
    if (DWORD r = book_check(wstr(book))) return r;
    return enum_none(e, cb, n, entry_size<C>);
}
static WINAPI DWORD tt_RasEnumEntriesW(const WCHAR *reserved, const WCHAR *book, rasentryname<WCHAR> *e, DWORD *cb, DWORD *n) { return enum_entries(reserved, book, e, cb, n); }
static WINAPI DWORD tt_RasEnumEntriesA(const char *reserved, const char *book, rasentryname<char> *e, DWORD *cb, DWORD *n) { return enum_entries(reserved, book, e, cb, n); }
/* no device: RASDEVINFO has one size; a buffer smaller than the structure is ERROR_INVALID_SIZE (Vista and later) */
template <typename C> static DWORD enum_devices(rasdevinfo<C> *d, DWORD *cb, DWORD *n)
{
    if (!cb || !n) return ERROR_INVALID_PARAMETER;
    if (d && (d->dwSize != sizeof *d || *cb < sizeof *d)) return ERROR_INVALID_SIZE;
    *cb = 0; *n = 0;
    return 0;
}
static WINAPI DWORD tt_RasEnumDevicesW(rasdevinfo<WCHAR> *d, DWORD *cb, DWORD *n) { return enum_devices(d, cb, n); }
static WINAPI DWORD tt_RasEnumDevicesA(rasdevinfo<char> *d, DWORD *cb, DWORD *n) { return enum_devices(d, cb, n); }
/* look up connection status in the active RAS connection table */
template <typename C> static DWORD conn_status(HANDLE h, rasconnstatus<C> *s)
{
    if (!s) return ERROR_INVALID_PARAMETER;
    if (!status_size<C>(s->dwSize)) return ERROR_INVALID_SIZE;
    if (!h || h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    pthread_mutex_lock(&ras_conn_lock);
    for (const auto &c : ras_conns) {
        if (c.handle == h) {
            DWORD sz = s->dwSize;
            memset(s, 0, sz);
            s->dwSize = sz;
            s->rasconnstate = c.state;
            s->dwError = c.err;
            copy_wstr_to(s->szDeviceType, MAX_DEVTYPE + 1, c.device_type);
            copy_wstr_to(s->szDeviceName, MAX_DEVNAME + 1, c.device_name);
            if (sz >= offsetof(rasconnstatus<C>, szPhoneNumber) + sizeof(s->szPhoneNumber))
                copy_wstr_to(s->szPhoneNumber, MAX_PHONE + 1, c.phone_number);
            pthread_mutex_unlock(&ras_conn_lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&ras_conn_lock);
    return ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_RasGetConnectStatusW(HANDLE h, rasconnstatus<WCHAR> *s) { return conn_status(h, s); }
static WINAPI DWORD tt_RasGetConnectStatusA(HANDLE h, rasconnstatus<char> *s) { return conn_status(h, s); }
static WINAPI DWORD tt_RasHangUpW(HANDLE h) { return ras_hangup(h); }
static WINAPI DWORD tt_RasHangUpA(HANDLE h) { return ras_hangup(h); }
static WINAPI DWORD tt_RasGetConnectionStatistics(HANDLE h, ras_stats *s)
{
    (void)h;
    if (!s) return ERROR_INVALID_PARAMETER;
    return s->dwSize != sizeof *s ? ERROR_INVALID_SIZE : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_RasGetLinkStatistics(HANDLE h, DWORD sub, ras_stats *s) { (void)sub; return tt_RasGetConnectionStatistics(h, s); }
static WINAPI DWORD tt_RasGetProjectionInfoW(HANDLE h, DWORD proj, void *buf, DWORD *cb) { (void)h; (void)proj; (void)buf; return cb ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER; }
static WINAPI DWORD tt_RasGetProjectionInfoA(HANDLE h, DWORD proj, void *buf, DWORD *cb) { return tt_RasGetProjectionInfoW(h, proj, buf, cb); }
static WINAPI DWORD tt_RasGetProjectionInfoEx(HANDLE h, void *buf, DWORD *cb) { (void)h; (void)buf; return cb ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER; }
static WINAPI DWORD tt_RasGetSubEntryHandleW(HANDLE h, DWORD sub, HANDLE *out) { (void)h; (void)sub; return out ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER; }
static WINAPI DWORD tt_RasGetSubEntryHandleA(HANDLE h, DWORD sub, HANDLE *out) { return tt_RasGetSubEntryHandleW(h, sub, out); }
/* INVALID_HANDLE_VALUE: global notification for any connection created/ended; otherwise look up active handle in
 * ras_conns and record its notification event/flags. RASCN_BandwidthAdded/Removed require a specific connection. */
static DWORD notification(HANDLE conn, HANDLE event, DWORD flags)
{
    if (!event || !flags || (flags & ~0x7Fu)) return ERROR_INVALID_PARAMETER;
    if (conn == INVALID_HANDLE_VALUE) {
        if (flags & 0xCu /* RASCN_BandwidthAdded | RASCN_BandwidthRemoved */) return ERROR_INVALID_PARAMETER;
        pthread_mutex_lock(&ras_conn_lock);
        ras_global_notify_event = event;
        ras_global_notify_flags = flags;
        pthread_mutex_unlock(&ras_conn_lock);
        return 0;
    }
    if (!conn) return ERROR_INVALID_HANDLE;
    pthread_mutex_lock(&ras_conn_lock);
    for (auto &c : ras_conns) {
        if (c.handle == conn) {
            c.notify_event = event;
            c.notify_flags = flags;
            pthread_mutex_unlock(&ras_conn_lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&ras_conn_lock);
    return ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_RasConnectionNotificationW(HANDLE conn, HANDLE event, DWORD flags) { return notification(conn, event, flags); }
static WINAPI DWORD tt_RasConnectionNotificationA(HANDLE conn, HANDLE event, DWORD flags) { return notification(conn, event, flags); }

/* ---- dialing: no entry and no device to dial with ---- */
template <typename C> static DWORD dial(void *ext, const C *book, rasdialparams<C> *p, HANDLE *out)
{
    (void)ext;
    if (!out || !p) return ERROR_INVALID_PARAMETER;
    if (!dialparams_size<C>(p->dwSize)) return ERROR_INVALID_SIZE;
    *out = nullptr;   /* nothing to hang up: the connection never started */
    if (DWORD r = book_check(wstr(book))) return r;
    /* a named entry is looked up in the phonebook; "" dials szPhoneNumber on the first device, and there is none */
    return p->szEntryName[0] ? ERROR_CANNOT_FIND_PHONEBOOK_ENTRY : ERROR_PORT_NOT_AVAILABLE;
}
static WINAPI DWORD tt_RasDialW(void *ext, const WCHAR *book, rasdialparams<WCHAR> *p, DWORD type, void *notifier, HANDLE *out)
{
    (void)type; (void)notifier;
    return dial(ext, book, p, out);
}
static WINAPI DWORD tt_RasDialA(void *ext, const char *book, rasdialparams<char> *p, DWORD type, void *notifier, HANDLE *out)
{
    (void)type; (void)notifier;
    return dial(ext, book, p, out);
}

/* ---- phonebook entries: none exists, none can be written ---- */
/* the default entry (NULL or ""): the settings a new phone entry starts with; any named entry is missing */
template <typename C> static DWORD get_entry_props(const C *book, const C *entry, rasentry<C> *e, DWORD *cb, BYTE *dev, DWORD *devcb)
{
    (void)dev;
    if (!cb) return ERROR_INVALID_PARAMETER;
    if (DWORD r = book_check(wstr(book))) return r;
    if (entry && *entry) return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
    if (devcb) *devcb = 0;   /* no TAPI device configuration */
    if (!e) { *cb = sizeof *e; return ERROR_BUFFER_TOO_SMALL; }
    DWORD s = e->dwSize;
    if (!rasentry_size<C>(s)) return ERROR_INVALID_SIZE;
    if (*cb < s) { *cb = s; return ERROR_BUFFER_TOO_SMALL; }
    memset(e, 0, s);
    e->dwSize = s;
    e->dwfOptions = 0x318;   /* RASEO_IpHeaderCompression | RemoteDefaultGateway | ModemLights | SwCompression */
    e->dwfNetProtocols = 4;  /* RASNP_Ip */
    e->dwFramingProtocol = 1;   /* RASFP_Ppp */
    if (s > offsetof(rasentry<C>, dwDialMode)) e->dwDialMode = 1;   /* RASEDM_DialAll */
    if (s > offsetof(rasentry<C>, dwType)) { e->dwType = 1; e->dwEncryptionType = 3; }   /* RASET_Phone, ET_Optional */
    if (s > offsetof(rasentry<C>, dwRedialCount)) { e->dwRedialCount = 3; e->dwRedialPause = 60; }
    if (s > offsetof(rasentry<C>, ipv6addrDns)) e->dwfNetProtocols |= 8;   /* RASNP_Ipv6 */
    *cb = s;
    return 0;
}
static WINAPI DWORD tt_RasGetEntryPropertiesW(const WCHAR *book, const WCHAR *entry, rasentry<WCHAR> *e, DWORD *cb, BYTE *dev, DWORD *devcb) { return get_entry_props(book, entry, e, cb, dev, devcb); }
static WINAPI DWORD tt_RasGetEntryPropertiesA(const char *book, const char *entry, rasentry<char> *e, DWORD *cb, BYTE *dev, DWORD *devcb) { return get_entry_props(book, entry, e, cb, dev, devcb); }
/* creating or changing an entry: checked as Windows checks it, then the phonebook is not written */
template <typename C> static DWORD set_entry_props(const C *book, const C *entry, rasentry<C> *e, DWORD cb)
{
    if (!entry || !e) return ERROR_INVALID_PARAMETER;
    if (!rasentry_size<C>(e->dwSize)) return ERROR_INVALID_SIZE;
    if (cb < e->dwSize) return ERROR_BUFFER_TOO_SMALL;
    if (DWORD r = book_check(wstr(book))) return r;
    if (!name_valid(wstr(entry))) return ERROR_INVALID_NAME;
    return ERROR_CANNOT_WRITE_PHONEBOOK;
}
static WINAPI DWORD tt_RasSetEntryPropertiesW(const WCHAR *book, const WCHAR *entry, rasentry<WCHAR> *e, DWORD cb, BYTE *dev, DWORD devcb) { (void)dev; (void)devcb; return set_entry_props(book, entry, e, cb); }
static WINAPI DWORD tt_RasSetEntryPropertiesA(const char *book, const char *entry, rasentry<char> *e, DWORD cb, BYTE *dev, DWORD devcb) { (void)dev; (void)devcb; return set_entry_props(book, entry, e, cb); }
/* the entry named in the parameters (szEntryName) is missing */
template <typename C> static DWORD entry_dial_params(const C *book, rasdialparams<C> *p, BOOL *pw, bool set)
{
    if (!p || (!set && !pw)) return ERROR_INVALID_PARAMETER;
    if (!dialparams_size<C>(p->dwSize)) return ERROR_INVALID_SIZE;
    if (DWORD r = book_check(wstr(book))) return r;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}
static WINAPI DWORD tt_RasGetEntryDialParamsW(const WCHAR *book, rasdialparams<WCHAR> *p, BOOL *pw) { return entry_dial_params(book, p, pw, false); }
static WINAPI DWORD tt_RasGetEntryDialParamsA(const char *book, rasdialparams<char> *p, BOOL *pw) { return entry_dial_params(book, p, pw, false); }
static WINAPI DWORD tt_RasSetEntryDialParamsW(const WCHAR *book, rasdialparams<WCHAR> *p, BOOL rm) { (void)rm; return entry_dial_params(book, p, nullptr, true); }
static WINAPI DWORD tt_RasSetEntryDialParamsA(const char *book, rasdialparams<char> *p, BOOL rm) { (void)rm; return entry_dial_params(book, p, nullptr, true); }
template <typename C> static DWORD credentials(const C *book, const C *entry, rascredentials<C> *c)
{
    if (!entry || !c) return ERROR_INVALID_PARAMETER;
    if (c->dwSize != sizeof *c) return ERROR_INVALID_SIZE;
    if (DWORD r = book_check(wstr(book))) return r;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}
static WINAPI DWORD tt_RasGetCredentialsW(const WCHAR *book, const WCHAR *entry, rascredentials<WCHAR> *c) { return credentials(book, entry, c); }
static WINAPI DWORD tt_RasGetCredentialsA(const char *book, const char *entry, rascredentials<char> *c) { return credentials(book, entry, c); }
static WINAPI DWORD tt_RasSetCredentialsW(const WCHAR *book, const WCHAR *entry, rascredentials<WCHAR> *c, BOOL clear) { (void)clear; return credentials(book, entry, c); }
static WINAPI DWORD tt_RasSetCredentialsA(const char *book, const char *entry, rascredentials<char> *c, BOOL clear) { (void)clear; return credentials(book, entry, c); }
/* an operation on a named entry (and its subentries): it is missing */
static DWORD missing_entry(const WCHAR *book, const WCHAR *entry)
{
    if (!entry) return ERROR_INVALID_PARAMETER;
    if (DWORD r = book_check(book)) return r;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}
static WINAPI DWORD tt_RasDeleteEntryW(const WCHAR *book, const WCHAR *entry) { return missing_entry(book, entry); }
static WINAPI DWORD tt_RasDeleteEntryA(const char *book, const char *entry) { return missing_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasDeleteSubEntryW(const WCHAR *book, const WCHAR *entry, DWORD sub) { (void)sub; return missing_entry(book, entry); }
static WINAPI DWORD tt_RasDeleteSubEntryA(const char *book, const char *entry, DWORD sub) { (void)sub; return missing_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasSetSubEntryPropertiesW(const WCHAR *book, const WCHAR *entry, DWORD sub, void *p, DWORD cb, BYTE *dev, DWORD devcb)
{
    (void)sub; (void)cb; (void)dev; (void)devcb;
    return p ? missing_entry(book, entry) : ERROR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_RasSetSubEntryPropertiesA(const char *book, const char *entry, DWORD sub, void *p, DWORD cb, BYTE *dev, DWORD devcb)
{
    return tt_RasSetSubEntryPropertiesW(wstr(book), wstr(entry), sub, p, cb, dev, devcb);
}
static WINAPI DWORD tt_RasSetCustomAuthDataW(const WCHAR *book, const WCHAR *entry, BYTE *data, DWORD cb) { (void)data; (void)cb; return missing_entry(book, entry); }
static WINAPI DWORD tt_RasSetCustomAuthDataA(const char *book, const char *entry, BYTE *data, DWORD cb) { (void)data; (void)cb; return missing_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasRenameEntryW(const WCHAR *book, const WCHAR *from, const WCHAR *to)
{
    if (!from || !to) return ERROR_INVALID_PARAMETER;
    if (DWORD r = book_check(book)) return r;
    return name_valid(to) ? ERROR_CANNOT_FIND_PHONEBOOK_ENTRY : ERROR_INVALID_NAME;
}
static WINAPI DWORD tt_RasRenameEntryA(const char *book, const char *from, const char *to) { return tt_RasRenameEntryW(wstr(book), wstr(from), wstr(to)); }
/* a free, well-formed name: 0; no name exists, so ERROR_ALREADY_EXISTS never applies */
static WINAPI DWORD tt_RasValidateEntryNameW(const WCHAR *book, const WCHAR *entry)
{
    if (DWORD r = book_check(book)) return r;
    return name_valid(entry) ? 0 : ERROR_INVALID_NAME;
}
static WINAPI DWORD tt_RasValidateEntryNameA(const char *book, const char *entry) { return tt_RasValidateEntryNameW(wstr(book), wstr(entry)); }
/* the phonebook dialogs: no entry to edit; a new one could not be saved */
static WINAPI DWORD tt_RasCreatePhonebookEntryW(HANDLE hwnd, const WCHAR *book) { (void)hwnd; return book_check(book) ? ERROR_CANNOT_OPEN_PHONEBOOK : ERROR_CANNOT_WRITE_PHONEBOOK; }
static WINAPI DWORD tt_RasCreatePhonebookEntryA(HANDLE hwnd, const char *book) { return tt_RasCreatePhonebookEntryW(hwnd, wstr(book)); }
static WINAPI DWORD tt_RasEditPhonebookEntryW(HANDLE hwnd, const WCHAR *book, const WCHAR *entry) { (void)hwnd; return missing_entry(book, entry); }
static WINAPI DWORD tt_RasEditPhonebookEntryA(HANDLE hwnd, const char *book, const char *entry) { return missing_entry(wstr(book), wstr(entry)); }

/* ---- error strings (Windows' English text) ---- */
static const struct { WORD code; const char16_t *text; } ras_errors[] = {
    { 600, u"An operation is pending." },
    { 601, u"The port handle is invalid." },
    { 602, u"The port is already open." },
    { 603, u"Caller's buffer is too small." },
    { 604, u"Wrong information specified." },
    { 605, u"Cannot set port information." },
    { 606, u"The port is not connected." },
    { 607, u"The event is invalid." },
    { 608, u"The device does not exist." },
    { 609, u"The device type does not exist." },
    { 610, u"The buffer is invalid." },
    { 611, u"The route is not available." },
    { 612, u"The route is not allocated." },
    { 613, u"Invalid compression specified." },
    { 614, u"Not enough buffers are available." },
    { 615, u"The port was not found." },
    { 616, u"An asynchronous request is pending." },
    { 617, u"The modem (or other connecting device) is already disconnecting." },
    { 618, u"The port is not open." },
    { 619, u"A connection to the remote computer could not be established, so the port used for this connection was closed." },
    { 620, u"No endpoints could be determined." },
    { 621, u"The system could not open the phone book file." },
    { 622, u"The system could not load the phone book file." },
    { 623, u"The system could not find the phone book entry for this connection." },
    { 624, u"The system could not update the phone book file." },
    { 625, u"The system found invalid information in the phone book file." },
    { 626, u"A string could not be loaded." },
    { 627, u"A key could not be found." },
    { 628, u"The connection was terminated by the remote computer before it could be completed." },
    { 629, u"The connection was closed by the remote computer." },
    { 630, u"The modem (or other connecting device) was disconnected due to hardware failure." },
    { 631, u"The user disconnected the modem (or other connecting device)." },
    { 632, u"An incorrect structure size was detected." },
    { 633, u"The modem (or other connecting device) is already in use or is not configured properly." },
    { 634, u"Your computer could not be registered on the remote network." },
    { 635, u"There was an unknown error." },
    { 636, u"The device attached to the port is not the one expected." },
    { 637, u"A string was detected that could not be converted." },
    { 638, u"The request has timed out." },
    { 645, u"An internal authentication error has occurred." },
    { 646, u"The account is not permitted to log on at this time of day." },
    { 647, u"The account is disabled." },
    { 648, u"The password for this account has expired." },
    { 649, u"The account does not have permission to dial in." },
    { 651, u"The modem (or other connecting device) has reported an error." },
    { 652, u"There was an unrecognized response from the modem (or other connecting device)." },
    { 668, u"The connection was terminated." },
    { 676, u"The phone line is busy." },
    { 677, u"A person answered instead of a modem (or other connecting device)." },
    { 678, u"There was no answer." },
    { 679, u"The system could not detect the carrier." },
    { 680, u"There was no dial tone." },
    { 691, u"Access was denied because the username and/or password was invalid on the domain." },
    { 692, u"There was a hardware failure in the modem (or other connecting device)." },
    { 711, u"The Remote Access Connection Manager service could not be started." },
    { 718, u"The connection was terminated because the remote computer did not respond in a timely manner." },
    { 720, u"A connection to the remote computer could not be established. You might need to change the network settings for this connection." },
    { 721, u"The remote computer did not respond." },
    { 734, u"The PPP link control protocol was terminated." },
    { 738, u"The server did not assign an address." },
    { 769, u"The specified destination is not reachable." },
    { 787, u"The L2TP connection attempt failed because the security layer could not authenticate the remote computer." },
    { 789, u"The L2TP connection attempt failed because the security layer encountered a processing error during initial negotiations with the remote computer." },
    { 800, u"Unable to establish the VPN connection. The VPN server may be unreachable, or security parameters may not be configured properly for this connection." },
    { 809, u"The network connection between your computer and the VPN server could not be established because the remote server is not responding." },
    { 868, u"The remote connection was not made because the name of the remote access server did not resolve." },
};
/* the text of `code` into w (512 characters): a RAS error from the table, any other from the system's messages */
static bool error_text(UINT code, WCHAR *w)
{
    if (code >= RASBASE && code <= RASBASEEND) {
        for (auto &e : ras_errors)
            if (e.code == code) {
                size_t n = 0;
                for (; e.text[n]; n++) w[n] = e.text[n];
                w[n] = 0;
                return true;
            }
        return false;
    }
    typedef DWORD (WINAPI *fm_t)(DWORD, const void *, DWORD, DWORD, WCHAR *, DWORD, void *);
    DWORD n = ((fm_t)tt_builtin_lookup("kernel32", "FormatMessageW"))(0x1200 /* FROM_SYSTEM | IGNORE_INSERTS */, nullptr, code,
        0, w, 512, nullptr);
    while (n && (w[n - 1] == '\r' || w[n - 1] == '\n' || w[n - 1] == ' ')) n--;
    w[n] = 0;
    return n != 0;
}
/* an unknown code or a NULL buffer: ERROR_INVALID_PARAMETER; a buffer shorter than the text and its NUL:
 * ERROR_INSUFFICIENT_BUFFER (512 characters always suffice) */
static WINAPI DWORD tt_RasGetErrorStringW(UINT code, WCHAR *buf, DWORD size)
{
    WCHAR w[512];
    if (!buf || !error_text(code, w)) return ERROR_INVALID_PARAMETER;
    size_t n = 0;
    while (w[n]) n++;
    if (size <= n) return ERROR_INSUFFICIENT_BUFFER;
    memcpy(buf, w, (n + 1) * sizeof(WCHAR));
    return 0;
}
static WINAPI DWORD tt_RasGetErrorStringA(UINT code, char *buf, DWORD size)
{
    WCHAR w[512];
    if (!buf || !error_text(code, w)) return ERROR_INVALID_PARAMETER;
    tt::A8 a(w);
    size_t n = a.c_str() ? strlen(a) : 0;
    if (size <= n) return ERROR_INSUFFICIENT_BUFFER;
    memcpy(buf, a.c_str() ? a.c_str() : "", n + 1);
    return 0;
}

/* ---- Autodial: the settings persist (HKCU); no address maps to an entry, none can (no entry exists) ---- */
namespace {
const WCHAR *const ad_control = (const WCHAR *)u"Software\\Microsoft\\RAS AutoDial\\Control";
const WCHAR *const ad_locations = (const WCHAR *)u"Software\\Microsoft\\RAS AutoDial\\Locations";
/* RASADP_DisableConnectionQuery .. RASADP_ConnectionQueryTimeout: value names and defaults */
const struct { const char16_t *name; DWORD def; } ad_params[] = {
    { u"DisableConnectionQuery", 0 }, { u"LoginSessionDisable", 0 }, { u"SavedAddressesLimit", 100 },
    { u"FailedConnectionTimeout", 5 }, { u"ConnectionQueryTimeout", 60 },
};
HANDLE const HKCU = (HANDLE)(LONG_PTR)(LONG)0x80000001;
bool reg_get(const WCHAR *key, const WCHAR *name, DWORD *v)
{
    auto open = (LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *))tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    auto query = (LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *))tt_builtin_lookup("advapi32", "RegQueryValueExW");
    auto close = (LONG (WINAPI *)(HANDLE))tt_builtin_lookup("advapi32", "RegCloseKey");
    HANDLE k;
    if (open(HKCU, key, 0, 0x20019 /* KEY_READ */, &k)) return false;
    DWORD type, d, cb = sizeof d;
    bool ok = !query(k, name, nullptr, &type, (BYTE *)&d, &cb) && type == 4 /* REG_DWORD */ && cb == sizeof d;
    close(k);
    if (ok) *v = d;
    return ok;
}
DWORD reg_set(const WCHAR *key, const WCHAR *name, DWORD v)
{
    auto create = (LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *))
        tt_builtin_lookup("advapi32", "RegCreateKeyExW");
    auto set = (LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD))tt_builtin_lookup("advapi32", "RegSetValueExW");
    auto close = (LONG (WINAPI *)(HANDLE))tt_builtin_lookup("advapi32", "RegCloseKey");
    HANDLE k;
    LONG r = create(HKCU, key, 0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &k, nullptr);
    if (r) return (DWORD)r;
    r = set(k, name, 0, 4 /* REG_DWORD */, (const BYTE *)&v, sizeof v);
    close(k);
    return (DWORD)r;
}
void location_name(DWORD loc, WCHAR *out)   /* the dialing location's id in decimal */
{
    char d[11]; int n = 0;
    do d[n++] = (char)('0' + loc % 10); while (loc /= 10);
    for (int i = 0; i < n; i++) out[i] = d[n - 1 - i];
    out[n] = 0;
}
} // namespace

static WINAPI DWORD tt_RasGetAutodialEnableW(DWORD loc, BOOL *enabled)
{
    if (!enabled) return ERROR_INVALID_PARAMETER;
    WCHAR n[11]; DWORD v = 0;
    location_name(loc, n);
    *enabled = reg_get(ad_locations, n, &v) && v;
    return 0;
}
static WINAPI DWORD tt_RasGetAutodialEnableA(DWORD loc, BOOL *enabled) { return tt_RasGetAutodialEnableW(loc, enabled); }
static WINAPI DWORD tt_RasSetAutodialEnableW(DWORD loc, BOOL enabled)
{
    WCHAR n[11];
    location_name(loc, n);
    return reg_set(ad_locations, n, enabled ? 1 : 0);
}
static WINAPI DWORD tt_RasSetAutodialEnableA(DWORD loc, BOOL enabled) { return tt_RasSetAutodialEnableW(loc, enabled); }
static WINAPI DWORD tt_RasGetAutodialParamW(DWORD key, void *value, DWORD *cb)
{
    if (!value || !cb || key >= sizeof ad_params / sizeof *ad_params) return ERROR_INVALID_PARAMETER;
    if (*cb < sizeof(DWORD)) { *cb = sizeof(DWORD); return ERROR_BUFFER_TOO_SMALL; }
    DWORD v = ad_params[key].def;
    reg_get(ad_control, (const WCHAR *)ad_params[key].name, &v);
    memcpy(value, &v, sizeof v);
    *cb = sizeof v;
    return 0;
}
static WINAPI DWORD tt_RasGetAutodialParamA(DWORD key, void *value, DWORD *cb) { return tt_RasGetAutodialParamW(key, value, cb); }
static WINAPI DWORD tt_RasSetAutodialParamW(DWORD key, void *value, DWORD cb)
{
    if (!value || key >= sizeof ad_params / sizeof *ad_params) return ERROR_INVALID_PARAMETER;
    if (cb != sizeof(DWORD)) return ERROR_INVALID_SIZE;
    DWORD v;
    memcpy(&v, value, sizeof v);
    return reg_set(ad_control, (const WCHAR *)ad_params[key].name, v);
}
static WINAPI DWORD tt_RasSetAutodialParamA(DWORD key, void *value, DWORD cb) { return tt_RasSetAutodialParamW(key, value, cb); }
template <typename C> static DWORD get_ad_address(const C *addr, DWORD *reserved, rasautodialentry<C> *e, DWORD *cb, DWORD *n)
{
    if (!addr || reserved || !cb || !n) return ERROR_INVALID_PARAMETER;
    if (e && e->dwSize != sizeof *e) return ERROR_INVALID_SIZE;
    return ERROR_FILE_NOT_FOUND;
}
static WINAPI DWORD tt_RasGetAutodialAddressW(const WCHAR *a, DWORD *res, rasautodialentry<WCHAR> *e, DWORD *cb, DWORD *n) { return get_ad_address(a, res, e, cb, n); }
static WINAPI DWORD tt_RasGetAutodialAddressA(const char *a, DWORD *res, rasautodialentry<char> *e, DWORD *cb, DWORD *n) { return get_ad_address(a, res, e, cb, n); }
/* removing an address (no entries) succeeds: none is mapped; mapping one names an entry, which does not exist */
template <typename C> static DWORD set_ad_address(const C *addr, DWORD reserved, rasautodialentry<C> *e, DWORD cb, DWORD n)
{
    if (!addr || reserved) return ERROR_INVALID_PARAMETER;
    if (!e || !n) return 0;
    if (cb < (DWORD64)n * sizeof *e) return ERROR_INVALID_PARAMETER;
    for (DWORD i = 0; i < n; i++)
        if (e[i].dwSize != sizeof *e) return ERROR_INVALID_SIZE;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}
static WINAPI DWORD tt_RasSetAutodialAddressW(const WCHAR *a, DWORD res, rasautodialentry<WCHAR> *e, DWORD cb, DWORD n) { return set_ad_address(a, res, e, cb, n); }
static WINAPI DWORD tt_RasSetAutodialAddressA(const char *a, DWORD res, rasautodialentry<char> *e, DWORD cb, DWORD n) { return set_ad_address(a, res, e, cb, n); }
static WINAPI DWORD tt_RasEnumAutodialAddressesW(WCHAR **list, DWORD *cb, DWORD *n)
{
    (void)list;
    if (!cb || !n) return ERROR_INVALID_PARAMETER;
    *cb = 0; *n = 0;
    return 0;
}
static WINAPI DWORD tt_RasEnumAutodialAddressesA(char **list, DWORD *cb, DWORD *n) { return tt_RasEnumAutodialAddressesW((WCHAR **)list, cb, n); }

TT_EXPORTS("rasapi32", rasapi32,
    TT_X(RasEnumConnectionsW), TT_X(RasEnumConnectionsA), TT_X(RasEnumEntriesW), TT_X(RasEnumEntriesA),
    TT_X(RasEnumDevicesW), TT_X(RasEnumDevicesA),
    TT_X(RasGetConnectStatusW), TT_X(RasGetConnectStatusA), TT_X(RasHangUpW), TT_X(RasHangUpA),
    TT_X(RasGetConnectionStatistics), TT_X(RasGetLinkStatistics), TT_X(RasGetProjectionInfoW), TT_X(RasGetProjectionInfoA),
    TT_X(RasGetProjectionInfoEx), TT_X(RasGetSubEntryHandleW), TT_X(RasGetSubEntryHandleA),
    TT_X(RasConnectionNotificationW), TT_X(RasConnectionNotificationA),
    TT_X(RasDialW), TT_X(RasDialA),
    TT_X(RasGetEntryPropertiesW), TT_X(RasGetEntryPropertiesA), TT_X(RasSetEntryPropertiesW), TT_X(RasSetEntryPropertiesA),
    TT_X(RasGetEntryDialParamsW), TT_X(RasGetEntryDialParamsA), TT_X(RasSetEntryDialParamsW), TT_X(RasSetEntryDialParamsA),
    TT_X(RasGetCredentialsW), TT_X(RasGetCredentialsA), TT_X(RasSetCredentialsW), TT_X(RasSetCredentialsA),
    TT_X(RasDeleteEntryW), TT_X(RasDeleteEntryA), TT_X(RasDeleteSubEntryW), TT_X(RasDeleteSubEntryA),
    TT_X(RasSetSubEntryPropertiesW), TT_X(RasSetSubEntryPropertiesA), TT_X(RasSetCustomAuthDataW), TT_X(RasSetCustomAuthDataA),
    TT_X(RasRenameEntryW), TT_X(RasRenameEntryA), TT_X(RasValidateEntryNameW), TT_X(RasValidateEntryNameA),
    TT_X(RasCreatePhonebookEntryW), TT_X(RasCreatePhonebookEntryA), TT_X(RasEditPhonebookEntryW), TT_X(RasEditPhonebookEntryA),
    TT_X(RasGetErrorStringW), TT_X(RasGetErrorStringA),
    TT_X(RasGetAutodialEnableW), TT_X(RasGetAutodialEnableA), TT_X(RasSetAutodialEnableW), TT_X(RasSetAutodialEnableA),
    TT_X(RasGetAutodialParamW), TT_X(RasGetAutodialParamA), TT_X(RasSetAutodialParamW), TT_X(RasSetAutodialParamA),
    TT_X(RasGetAutodialAddressW), TT_X(RasGetAutodialAddressA), TT_X(RasSetAutodialAddressW), TT_X(RasSetAutodialAddressA),
    TT_X(RasEnumAutodialAddressesW), TT_X(RasEnumAutodialAddressesA))
