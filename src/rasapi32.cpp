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

/* strings: W as is, A converted from the ANSI code page (NULL stays NULL; unreadable -> invalid=true) */
static const char *probe_ras_astr(const char *s, bool *invalid)
{
    *invalid = false;
    if (!s) return nullptr;
    size_t len = 0;
    if (!tt_safe_cstrnlen(s, 32768, &len)) { *invalid = true; return nullptr; }
    return s;
}
struct wstr {
    bool invalid; tt::A16 a; const WCHAR *w;
    explicit wstr(const WCHAR *s) : invalid(false), a(nullptr), w(s)
    {
        size_t len = 0;
        if (s && !tt_safe_cwcsnlen(s, 32768, &len)) { w = nullptr; invalid = true; }
    }
    explicit wstr(const char *s) : invalid(false), a(probe_ras_astr(s, &invalid)), w(a.c_str()) {}
    operator const WCHAR *() const { return w; }
};

/* a phonebook path (NULL or "": the system's) must name a file; it is not read: it holds no entry this machine dials */
DWORD book_check(const WCHAR *book)
{
    if (!book) return 0;
    size_t len = 0;
    if (!tt_safe_cwcsnlen(book, 32768, &len)) return ERROR_INVALID_PARAMETER;
    if (!len) return 0;
    typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
    DWORD a = ((gfa_t)tt_builtin_lookup("kernel32", "GetFileAttributesW"))(book);
    return a == 0xFFFFFFFF || (a & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */) ? ERROR_CANNOT_OPEN_PHONEBOOK : 0;
}
DWORD book_check(const wstr &book)
{
    return book.invalid ? ERROR_INVALID_PARAMETER : book_check(book.w);
}

/* RasValidateEntryName's rules: 1..RAS_MaxEntryName characters, not starting with '.', not blank, no control characters */
bool name_valid(const WCHAR *n)
{
    size_t len = 0;
    if (!n || !tt_safe_cwcsnlen(n, MAX_ENTRY + 1, &len) || !len || n[0] == '.') return false;
    bool blank = true;
    for (size_t i = 0; i < len; i++) {
        if (n[i] < 0x20) return false;
        if (n[i] != ' ' && n[i] != '\t') blank = false;
    }
    return !blank;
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
static DWORD missing_entry(const wstr &book, const wstr &entry)
{
    if (book.invalid || entry.invalid || !entry.w) return ERROR_INVALID_PARAMETER;
    if (DWORD r = book_check(book)) return r;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}
static WINAPI DWORD tt_RasDeleteEntryW(const WCHAR *book, const WCHAR *entry) { return missing_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasDeleteEntryA(const char *book, const char *entry) { return missing_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasDeleteSubEntryW(const WCHAR *book, const WCHAR *entry, DWORD sub) { (void)sub; return missing_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasDeleteSubEntryA(const char *book, const char *entry, DWORD sub) { (void)sub; return missing_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasSetSubEntryPropertiesW(const WCHAR *book, const WCHAR *entry, DWORD sub, void *p, DWORD cb, BYTE *dev, DWORD devcb)
{
    (void)sub; (void)cb; (void)dev; (void)devcb;
    return p ? missing_entry(wstr(book), wstr(entry)) : ERROR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_RasSetSubEntryPropertiesA(const char *book, const char *entry, DWORD sub, void *p, DWORD cb, BYTE *dev, DWORD devcb)
{
    wstr wb(book), we(entry);
    if (wb.invalid || we.invalid) return ERROR_INVALID_PARAMETER;
    return tt_RasSetSubEntryPropertiesW(wb, we, sub, p, cb, dev, devcb);
}
static WINAPI DWORD tt_RasSetCustomAuthDataW(const WCHAR *book, const WCHAR *entry, BYTE *data, DWORD cb) { (void)data; (void)cb; return missing_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasSetCustomAuthDataA(const char *book, const char *entry, BYTE *data, DWORD cb) { (void)data; (void)cb; return missing_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasRenameEntryW(const WCHAR *book, const WCHAR *from, const WCHAR *to)
{
    if (!from || !to) return ERROR_INVALID_PARAMETER;
    if (DWORD r = book_check(book)) return r;
    return name_valid(to) ? ERROR_CANNOT_FIND_PHONEBOOK_ENTRY : ERROR_INVALID_NAME;
}
static WINAPI DWORD tt_RasRenameEntryA(const char *book, const char *from, const char *to)
{
    if (!from || !to) return ERROR_INVALID_PARAMETER;
    wstr wb(book), wf(from), wt(to);
    if (wb.invalid || wf.invalid) return ERROR_INVALID_PARAMETER;
    if (DWORD r = book_check(wb)) return r;
    if (wt.invalid) return ERROR_INVALID_NAME;
    return tt_RasRenameEntryW(wb, wf, wt);
}
/* a free, well-formed name: 0; no name exists, so ERROR_ALREADY_EXISTS never applies */
static WINAPI DWORD tt_RasValidateEntryNameW(const WCHAR *book, const WCHAR *entry)
{
    if (DWORD r = book_check(book)) return r;
    return name_valid(entry) ? 0 : ERROR_INVALID_NAME;
}
static WINAPI DWORD tt_RasValidateEntryNameA(const char *book, const char *entry)
{
    wstr wb(book), we(entry);
    if (wb.invalid) return ERROR_INVALID_PARAMETER;
    if (we.invalid) return ERROR_INVALID_NAME;
    return tt_RasValidateEntryNameW(wb, we);
}
/* the phonebook dialogs: no entry to edit; a new one could not be saved */
static WINAPI DWORD tt_RasCreatePhonebookEntryW(HANDLE hwnd, const WCHAR *book) { (void)hwnd; return book_check(book) ? ERROR_CANNOT_OPEN_PHONEBOOK : ERROR_CANNOT_WRITE_PHONEBOOK; }
static WINAPI DWORD tt_RasCreatePhonebookEntryA(HANDLE hwnd, const char *book)
{
    wstr wb(book);
    if (wb.invalid) return ERROR_CANNOT_OPEN_PHONEBOOK;
    return tt_RasCreatePhonebookEntryW(hwnd, wb);
}
static WINAPI DWORD tt_RasEditPhonebookEntryW(HANDLE hwnd, const WCHAR *book, const WCHAR *entry) { (void)hwnd; return missing_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasEditPhonebookEntryA(HANDLE hwnd, const char *book, const char *entry) { (void)hwnd; return missing_entry(wstr(book), wstr(entry)); }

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

/* ================================================================== Remaining RAS / DDM / Rna exports (137 -> 202/202) */

namespace {
BOOL g_ras_shared_autodial = FALSE;

bool ras_conn_exists(HANDLE h)
{
    if (!h) return false;
    pthread_mutex_lock(&ras_conn_lock);
    bool found = false;
    for (const auto &c : ras_conns) {
        if (c.handle == h) { found = true; break; }
    }
    pthread_mutex_unlock(&ras_conn_lock);
    return found;
}

#pragma pack(push, 4)
struct rasctryinfo_hdr {
    DWORD dwSize;
    DWORD dwCountryID;
    DWORD dwNextCountryID;
    DWORD dwCountryCode;
    DWORD dwCountryNameOffset;
};
#pragma pack(pop)
static_assert(sizeof(rasctryinfo_hdr) == 20);
} // anonymous namespace

static WINAPI DWORD tt_RasClearConnectionStatistics(HANDLE h)
{
    return ras_conn_exists(h) ? 0 : ERROR_INVALID_HANDLE;
}

static WINAPI DWORD tt_RasClearLinkStatistics(HANDLE h, DWORD sub_entry)
{
    (void)sub_entry;
    return ras_conn_exists(h) ? 0 : ERROR_INVALID_HANDLE;
}

template <typename C> static DWORD get_country_info(rasctryinfo_hdr *info, DWORD *cb)
{
    if (!cb || !tt_mem_writable(cb, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    static const char us_a[] = "United States";
    static const char16_t us_w[] = u"United States";
    DWORD name_bytes = (DWORD)(sizeof(C) == 2 ? sizeof(us_w) : sizeof(us_a));
    DWORD need = (DWORD)sizeof(rasctryinfo_hdr) + name_bytes;
    if (!info) {
        *cb = need;
        return ERROR_BUFFER_TOO_SMALL;
    }
    if (!tt_mem_readable(info, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (info->dwSize != sizeof(rasctryinfo_hdr)) return ERROR_INVALID_SIZE;
    if (*cb < need) {
        *cb = need;
        return ERROR_BUFFER_TOO_SMALL;
    }
    if (!tt_mem_writable(info, need)) return ERROR_INVALID_PARAMETER;
    info->dwCountryID = 1;
    info->dwNextCountryID = 0;
    info->dwCountryCode = 1;
    info->dwCountryNameOffset = (DWORD)sizeof(rasctryinfo_hdr);
    if constexpr (sizeof(C) == 2) memcpy((BYTE *)info + sizeof(rasctryinfo_hdr), us_w, name_bytes);
    else memcpy((BYTE *)info + sizeof(rasctryinfo_hdr), us_a, name_bytes);
    *cb = need;
    return 0;
}

static WINAPI DWORD tt_RasGetCountryInfoW(rasctryinfo_hdr *info, DWORD *cb) { return get_country_info<WCHAR>(info, cb); }
static WINAPI DWORD tt_RasGetCountryInfoA(rasctryinfo_hdr *info, DWORD *cb) { return get_country_info<char>(info, cb); }

template <typename C> static DWORD get_custom_auth_data(const C *book, const C *entry, BYTE *buf, DWORD *cb)
{
    (void)buf;
    if (!entry || !cb || !tt_mem_writable(cb, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    wstr wb(book), we(entry);
    if (wb.invalid || we.invalid) return ERROR_INVALID_PARAMETER;
    DWORD e = book_check(wb);
    if (e) return e;
    if (!we.w || !*we.w) return ERROR_INVALID_PARAMETER;
    *cb = 0;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}

static WINAPI DWORD tt_RasGetCustomAuthDataW(const WCHAR *book, const WCHAR *entry, BYTE *buf, DWORD *cb) { return get_custom_auth_data(book, entry, buf, cb); }
static WINAPI DWORD tt_RasGetCustomAuthDataA(const char *book, const char *entry, BYTE *buf, DWORD *cb) { return get_custom_auth_data(book, entry, buf, cb); }

template <typename C> static DWORD get_eap_user_data(HANDLE token, const C *book, const C *entry, BYTE *buf, DWORD *cb)
{
    (void)token; (void)buf;
    if (!cb || !tt_mem_writable(cb, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    wstr wb(book), we(entry);
    if (wb.invalid || we.invalid) return ERROR_INVALID_PARAMETER;
    DWORD e = book_check(wb);
    if (e) return e;
    if (!we.w || !*we.w) return ERROR_INVALID_PARAMETER;
    *cb = 0;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}

static WINAPI DWORD tt_RasGetEapUserDataW(HANDLE tok, const WCHAR *book, const WCHAR *entry, BYTE *buf, DWORD *cb) { return get_eap_user_data(tok, book, entry, buf, cb); }
static WINAPI DWORD tt_RasGetEapUserDataA(HANDLE tok, const char *book, const char *entry, BYTE *buf, DWORD *cb) { return get_eap_user_data(tok, book, entry, buf, cb); }

template <typename C> static DWORD set_eap_user_data(HANDLE token, const C *book, const C *entry, BYTE *buf, DWORD cb)
{
    (void)token;
    if (cb && (!buf || !tt_mem_readable(buf, cb))) return ERROR_INVALID_PARAMETER;
    wstr wb(book), we(entry);
    if (wb.invalid || we.invalid) return ERROR_INVALID_PARAMETER;
    DWORD e = book_check(wb);
    if (e) return e;
    if (!we.w || !*we.w) return ERROR_INVALID_PARAMETER;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}

static WINAPI DWORD tt_RasSetEapUserDataW(HANDLE tok, const WCHAR *book, const WCHAR *entry, BYTE *buf, DWORD cb) { return set_eap_user_data(tok, book, entry, buf, cb); }
static WINAPI DWORD tt_RasSetEapUserDataA(HANDLE tok, const char *book, const char *entry, BYTE *buf, DWORD cb) { return set_eap_user_data(tok, book, entry, buf, cb); }
static WINAPI DWORD tt_RasSetEapUserDataWEx(HANDLE tok, const WCHAR *book, const WCHAR *entry, BYTE *buf, DWORD cb, DWORD flags)
{
    (void)flags;
    return tt_RasSetEapUserDataW(tok, book, entry, buf, cb);
}
static WINAPI DWORD tt_RasSetEapUserDataAEx(HANDLE tok, const char *book, const char *entry, BYTE *buf, DWORD cb, DWORD flags)
{
    (void)flags;
    return tt_RasSetEapUserDataA(tok, book, entry, buf, cb);
}

template <typename C> static DWORD get_eap_user_identity(const C *book, const C *entry, DWORD flags, HWND hwnd, void **id)
{
    (void)flags; (void)hwnd;
    if (!id || !tt_mem_writable(id, sizeof(*id))) return ERROR_INVALID_PARAMETER;
    *id = nullptr;
    wstr wb(book), we(entry);
    if (wb.invalid || we.invalid) return ERROR_INVALID_PARAMETER;
    DWORD e = book_check(wb);
    if (e) return e;
    if (!we.w || !*we.w) return ERROR_INVALID_PARAMETER;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}

static WINAPI DWORD tt_RasGetEapUserIdentityW(const WCHAR *book, const WCHAR *entry, DWORD flags, HWND hwnd, void **id) { return get_eap_user_identity(book, entry, flags, hwnd, id); }
static WINAPI DWORD tt_RasGetEapUserIdentityA(const char *book, const char *entry, DWORD flags, HWND hwnd, void **id) { return get_eap_user_identity(book, entry, flags, hwnd, id); }
static WINAPI void tt_RasFreeEapUserIdentityW(void *id) { (void)id; }
static WINAPI void tt_RasFreeEapUserIdentityA(void *id) { (void)id; }

template <typename C> static DWORD get_subentry_props(const C *book, const C *entry, DWORD sub, void *props, DWORD *cb_props, BYTE *dev_cfg, DWORD *cb_dev)
{
    (void)sub; (void)props; (void)dev_cfg; (void)cb_dev;
    if (!entry || !cb_props || !tt_mem_writable(cb_props, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    wstr wb(book), we(entry);
    if (wb.invalid || we.invalid) return ERROR_INVALID_PARAMETER;
    DWORD e = book_check(wb);
    if (e) return e;
    if (!we.w || !*we.w) return ERROR_INVALID_PARAMETER;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}

static WINAPI DWORD tt_RasGetSubEntryPropertiesW(const WCHAR *b, const WCHAR *e, DWORD s, void *p, DWORD *cbp, BYTE *d, DWORD *cbd) { return get_subentry_props(b, e, s, p, cbp, d, cbd); }
static WINAPI DWORD tt_RasGetSubEntryPropertiesA(const char *b, const char *e, DWORD s, void *p, DWORD *cbp, BYTE *d, DWORD *cbd) { return get_subentry_props(b, e, s, p, cbp, d, cbd); }

static WINAPI DWORD tt_RasInvokeEapUI(HANDLE h, DWORD sub, void *ext, HWND hwnd)
{
    (void)sub; (void)ext; (void)hwnd;
    return ras_conn_exists(h) ? ERROR_NOT_SUPPORTED : ERROR_INVALID_HANDLE;
}

static WINAPI DWORD tt_RasUpdateConnection(HANDLE h, void *upd)
{
    if (!upd || !tt_mem_readable(upd, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ras_conn_exists(h) ? ERROR_NOT_SUPPORTED : ERROR_INVALID_HANDLE;
}

static WINAPI DWORD tt_RasGetNapStatus(HANDLE h, void *nap)
{
    if (!nap || !tt_mem_writable(nap, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ras_conn_exists(h) ? 0 : ERROR_INVALID_HANDLE;
}

static WINAPI DWORD tt_RasGetEntryHrasconnW(const WCHAR *book, const WCHAR *entry, HANDLE *h)
{
    if (!h || !tt_mem_writable(h, sizeof(*h))) return ERROR_INVALID_PARAMETER;
    *h = nullptr;
    DWORD e = book_check(book);
    if (e) return e;
    size_t elen = 0;
    if (!entry || !tt_safe_wcsnlen(entry, 32768, &elen) || !elen) return ERROR_INVALID_PARAMETER;
    pthread_mutex_lock(&ras_conn_lock);
    for (const auto &c : ras_conns) {
        size_t i = 0;
        while (c.entry_name[i] && entry[i] && c.entry_name[i] == entry[i]) i++;
        if (!c.entry_name[i] && !entry[i]) { *h = c.handle; break; }
    }
    pthread_mutex_unlock(&ras_conn_lock);
    return 0;
}

static WINAPI DWORD tt_RasIsSharedConnection(void *shared_conn, BOOL *is_shared)
{
    (void)shared_conn;
    if (!is_shared || !tt_mem_writable(is_shared, sizeof(*is_shared))) return ERROR_INVALID_PARAMETER;
    *is_shared = FALSE;
    return 0;
}

static WINAPI DWORD tt_RasQuerySharedAutoDial(BOOL *enabled)
{
    if (!enabled || !tt_mem_writable(enabled, sizeof(*enabled))) return ERROR_INVALID_PARAMETER;
    *enabled = __atomic_load_n(&g_ras_shared_autodial, __ATOMIC_ACQUIRE);
    return 0;
}

static WINAPI DWORD tt_RasSetSharedAutoDial(BOOL enabled)
{
    __atomic_store_n(&g_ras_shared_autodial, enabled ? TRUE : FALSE, __ATOMIC_RELEASE);
    return 0;
}

static WINAPI DWORD tt_RasQuerySharedConnection(void *shared_conn)
{
    if (!shared_conn || !tt_mem_writable(shared_conn, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}

static WINAPI DWORD tt_RasAutoDialSharedConnection(void) { return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }

static WINAPI DWORD tt_RasAutodialAddressToNetwork(const WCHAR *addr, WCHAR *net, DWORD *cch)
{
    (void)net;
    if (!addr || !cch || !tt_mem_writable(cch, sizeof(*cch))) return ERROR_INVALID_PARAMETER;
    *cch = 0;
    return ERROR_FILE_NOT_FOUND;
}

static WINAPI DWORD tt_RasAutodialEntryToNetwork(const WCHAR *entry, WCHAR *net, DWORD *cch)
{
    (void)net;
    if (!entry || !cch || !tt_mem_writable(cch, sizeof(*cch))) return ERROR_INVALID_PARAMETER;
    *cch = 0;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}

static WINAPI DWORD tt_RasGetConnectResponse(HANDLE h, char *resp)
{
    if (!resp || !tt_mem_writable(resp, 1)) return ERROR_INVALID_PARAMETER;
    *resp = 0;
    return ras_conn_exists(h) ? 0 : ERROR_INVALID_HANDLE;
}

static WINAPI HANDLE tt_RasGetHport(HANDLE h)
{
    (void)h;
    return (HANDLE)(LONG_PTR)-1;
}

static WINAPI DWORD tt_RasQueryRedialOnLinkFailure(const WCHAR *book, const WCHAR *entry, BOOL *redial)
{
    if (!redial || !tt_mem_writable(redial, sizeof(*redial))) return ERROR_INVALID_PARAMETER;
    *redial = FALSE;
    DWORD e = book_check(book);
    if (e) return e;
    size_t elen = 0;
    if (!entry || !tt_safe_wcsnlen(entry, 32768, &elen) || !elen) return ERROR_INVALID_PARAMETER;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}

static WINAPI DWORD tt_RasSetOldPassword(HANDLE h, const char *old_pw)
{
    (void)old_pw;
    return ras_conn_exists(h) ? ERROR_NOT_SUPPORTED : ERROR_INVALID_HANDLE;
}

/* WOW / 16-bit compatibility wrappers (exact librasapi32.a @N) */
static WINAPI DWORD tt_RasDialWow(const char *book, rasdialparams<char> *params, HWND hwnd, DWORD notifier, HANDLE *conn)
{
    return tt_RasDialA(nullptr, book, params, notifier ? 0xFFFFFFFFu : 0u, (void *)hwnd, conn);
}
static WINAPI DWORD tt_RasEnumConnectionsWow(rasconn<char> *buf, DWORD *cb, DWORD *n) { return tt_RasEnumConnectionsA(buf, cb, n); }
static WINAPI DWORD tt_RasEnumEntriesWow(const char *res, const char *book, rasentryname<char> *buf, DWORD *cb, DWORD *n) { return tt_RasEnumEntriesA(res, book, buf, cb, n); }
static WINAPI DWORD tt_RasGetConnectStatusWow(HANDLE h, rasconnstatus<char> *st) { return tt_RasGetConnectStatusA(h, st); }
static WINAPI DWORD tt_RasGetErrorStringWow(UINT err, char *buf, DWORD cch) { return tt_RasGetErrorStringA(err, buf, cch); }
static WINAPI DWORD tt_RasHangUpWow(HANDLE h) { return tt_RasHangUpA(h); }

/* Internal Ras*, DDM*, Dw*, AutoTrigger* exports */
static WINAPI DWORD tt_DDMGetPhonebookInfo(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7, void *a8)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}
static WINAPI DWORD tt_DDMComputeLuid(void *a1, void *a2) { (void)a1; (void)a2; return ERROR_NOT_SUPPORTED; }
static WINAPI void  tt_DDMFreeDialingParam(void *p) { (void)p; }
static WINAPI void  tt_DDMFreePhonebookContext(void *p) { (void)p; }
static WINAPI void  tt_DDMFreeRemoteEndpoint(void *p) { (void)p; }
static WINAPI DWORD tt_DDMGetAddressesFromPhonebook(void *a1, void *a2, void *a3, void *a4) { (void)a1; (void)a2; (void)a3; (void)a4; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_DDMGetEapInfo(void *a1, void *a2, void *a3) { (void)a1; (void)a2; (void)a3; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_DDMGetEapUserIdentityW(const WCHAR *b, const WCHAR *e, DWORD f, HWND h, void **id) { return tt_RasGetEapUserIdentityW(b, e, f, h, id); }
static WINAPI DWORD tt_DDMGetPhoneBookContext(void *a1, void *a2, void *a3) { (void)a1; (void)a2; (void)a3; return ERROR_CANNOT_OPEN_PHONEBOOK; }
static WINAPI DWORD tt_DDMGetProtocolStartParams(void *a1, void *a2, void *a3) { (void)a1; (void)a2; (void)a3; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_DDMGetRasDialParams(void *a1, void *a2, void *a3) { (void)a1; (void)a2; (void)a3; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_DDMGetRasDialingParams(void *a1, void *a2, void *a3) { (void)a1; (void)a2; (void)a3; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_DDMGetTunnelEndpoints(void *a1, void *a2, void *a3) { (void)a1; (void)a2; (void)a3; return ERROR_NOT_SUPPORTED; }
static WINAPI void  tt_DDMRasPbkEntryCleanup(void *p) { (void)p; }
static WINAPI DWORD tt_DDMUpdateProtocolConfigInfoFromEntry(void *a1, void *a2) { (void)a1; (void)a2; return ERROR_NOT_SUPPORTED; }

static WINAPI DWORD tt_DwCloneEntry(const WCHAR *book, const WCHAR *src, const WCHAR *dst)
{
    size_t slen = 0, dlen = 0;
    DWORD e = book_check(book);
    if (e) return e;
    if (!src || !tt_safe_wcsnlen(src, 32768, &slen) || !slen) return ERROR_INVALID_PARAMETER;
    if (dst && !tt_safe_wcsnlen(dst, 32768, &dlen)) return ERROR_INVALID_PARAMETER;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}
static WINAPI DWORD tt_DwEnumEntryDetails(const WCHAR *book, void *details, DWORD *cb, DWORD *count)
{
    (void)details;
    if (!cb || !count || !tt_mem_writable(cb, sizeof(*cb)) || !tt_mem_writable(count, sizeof(*count)))
        return ERROR_INVALID_PARAMETER;
    DWORD e = book_check(book);
    if (e) return e;
    *cb = 0; *count = 0;
    return 0;
}
static WINAPI DWORD tt_DwEnumEntryDetailsEx(const WCHAR *book, void *details, DWORD *cb, DWORD *count, DWORD flags)
{
    (void)flags;
    return tt_DwEnumEntryDetails(book, details, cb, count);
}
static WINAPI void tt_DwRasUninitialize(void) {}

static WINAPI DWORD tt_GetAutoTriggerProfileInfo(const WCHAR *entry, void *info, DWORD *cb)
{
    (void)entry; (void)info;
    if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}
static WINAPI DWORD tt_IsActiveAutoTriggerConnection(const WCHAR *entry, BOOL *active)
{
    (void)entry;
    if (!active || !tt_mem_writable(active, sizeof(*active))) return ERROR_INVALID_PARAMETER;
    *active = FALSE;
    return 0;
}
static WINAPI DWORD tt_IsActiveAutoTriggerConnectionEx(const WCHAR *book, const WCHAR *entry, BOOL *active)
{
    (void)book;
    return tt_IsActiveAutoTriggerConnection(entry, active);
}

static WINAPI DWORD tt_RasCompleteDialMachineCleanup(HANDLE h) { (void)h; return 0; }
static WINAPI DWORD tt_RasConfigUserProxySettingsW(const WCHAR *book, const WCHAR *entry, void *cfg) { (void)book; (void)entry; (void)cfg; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI void  tt_RasFreeEntryAdvancedProperties(void *p) { (void)p; }
static WINAPI DWORD tt_RasGetAutoTriggerConnectStatus(const WCHAR *entry, DWORD *status)
{
    (void)entry;
    if (!status || !tt_mem_writable(status, sizeof(*status))) return ERROR_INVALID_PARAMETER;
    *status = 0;
    return 0;
}
static WINAPI DWORD tt_RasGetConnectionErrorStringW(DWORD err, WCHAR *buf, DWORD cch) { return tt_RasGetErrorStringW(err, buf, cch); }
static WINAPI DWORD tt_RasGetEntryAdvancedProperties(const WCHAR *book, const WCHAR *entry, void **props)
{
    (void)book; (void)entry;
    if (props && tt_mem_writable(props, sizeof(*props))) *props = nullptr;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}
static WINAPI DWORD tt_RasGetPCscf(HANDLE h, void *buf, DWORD *cb)
{
    (void)buf;
    if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0;
    return ras_conn_exists(h) ? ERROR_NOT_SUPPORTED : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_RasGetPbkPath(const WCHAR *book, WCHAR *out, DWORD cch)
{
    (void)book;
    size_t bytes = 0;
    if (!out || !cch || !tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) || !tt_mem_writable(out, bytes))
        return ERROR_INVALID_PARAMETER;
    out[0] = 0;
    return ERROR_CANNOT_OPEN_PHONEBOOK;
}
static WINAPI DWORD tt_RasHandleTriggerConnDisconnect(HANDLE h) { return tt_RasHangUpW(h); }
static WINAPI BOOL  tt_RasIsPublicPhonebook(const WCHAR *book) { (void)book; return TRUE; }
static WINAPI DWORD tt_RasNQMStateEnteredNotification(DWORD state) { (void)state; return 0; }
static WINAPI DWORD tt_RasRegisterEntryChangeNotification(const WCHAR *book, HANDLE ev, DWORD flags)
{
    (void)book; (void)flags;
    if (!ev) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI DWORD tt_RasUnregisterEntryChangeNotification(const WCHAR *book, HANDLE ev) { (void)book; (void)ev; return 0; }
static WINAPI DWORD tt_RasRestoreDefaultLegacyProxySettings(void) { return 0; }
static WINAPI DWORD tt_RasScriptExecute(void *a1, void *a2, void *a3, void *a4) { (void)a1; (void)a2; (void)a3; (void)a4; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RasScriptGetIpAddress(void *h, char *ip)
{
    (void)h;
    if (ip && tt_mem_writable(ip, 1)) *ip = 0;
    return ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_RasScriptInit(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6) { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RasScriptReceive(void *h, BYTE *buf, DWORD *cb) { (void)h; (void)buf; if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_RasScriptSend(void *h, const BYTE *buf, DWORD cb) { (void)h; (void)buf; (void)cb; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_RasScriptTerm(void *h) { (void)h; return 0; }
static WINAPI DWORD tt_RasSetAutoTriggerProfile(const WCHAR *book, const WCHAR *entry, void *prof) { (void)book; (void)entry; (void)prof; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_RasSetAutoTriggerProfileEx(const WCHAR *book, const WCHAR *entry, void *prof, DWORD flags) { (void)book; (void)entry; (void)prof; (void)flags; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_RasSetEntryAdvancedProperties(const WCHAR *book, const WCHAR *entry, void *props) { (void)book; (void)entry; (void)props; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_RasSetPerConnectionProxy(const WCHAR *book, const WCHAR *entry, void *cfg) { (void)book; (void)entry; (void)cfg; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_RasTriggerConnection(const WCHAR *book, const WCHAR *entry, void *opts) { (void)book; (void)entry; (void)opts; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_RasTriggerConnectionEx(const WCHAR *book, const WCHAR *entry, void *opts, DWORD flags) { (void)book; (void)entry; (void)opts; (void)flags; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_RasTriggerDisconnection(const WCHAR *book, const WCHAR *entry) { (void)book; (void)entry; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_RasTriggerDisconnectionEx(const WCHAR *book, const WCHAR *entry, DWORD flags) { (void)book; (void)entry; (void)flags; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }

/* Legacy Win9x RNA / Supervisor / Dial engine exports (ordinals 500..537, 560..569) */
static WINAPI DWORD tt_RnaEngineRequest(void *req) { (void)req; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_DialEngineRequest(void *req) { (void)req; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_SuprvRequest(void *req) { (void)req; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_DialInMessage(void *msg) { (void)msg; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RnaEnumConnEntries(void *buf, DWORD cb, DWORD *n) { (void)buf; (void)cb; if (n && tt_mem_writable(n, sizeof(*n))) *n = 0; return 0; }
static WINAPI DWORD tt_RnaGetConnEntry(const char *name, void *entry) { (void)name; (void)entry; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_RnaFreeConnEntry(void *entry) { (void)entry; return 0; }
static WINAPI DWORD tt_RnaSaveConnEntry(void *entry) { (void)entry; return ERROR_CANNOT_WRITE_PHONEBOOK; }
static WINAPI DWORD tt_RnaDeleteConnEntry(const char *name) { (void)name; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_RnaRenameConnEntry(const char *old_n, const char *new_n) { (void)old_n; (void)new_n; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_RnaValidateEntryName(const char *name) { return tt_RasValidateEntryNameA(nullptr, name); }
static WINAPI DWORD tt_RnaEnumDevices(void *buf, DWORD *cb, DWORD *n) { (void)buf; if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; if (n && tt_mem_writable(n, sizeof(*n))) *n = 0; return 0; }
static WINAPI DWORD tt_RnaGetDeviceInfo(const char *dev, void *info) { (void)dev; (void)info; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RnaGetDefaultDevConfig(const char *dev, void *cfg, DWORD *cb) { (void)dev; (void)cfg; if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RnaBuildDevConfig(const char *dev, void *cfg, DWORD *cb) { (void)dev; (void)cfg; if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RnaDevConfigDlg(HWND hwnd, const char *dev, void *cfg) { (void)hwnd; (void)dev; (void)cfg; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RnaFreeDevConfig(void *cfg) { (void)cfg; return 0; }
static WINAPI DWORD tt_RnaActivateEngine(void) { return 0; }
static WINAPI DWORD tt_RnaDeactivateEngine(void) { return 0; }
static WINAPI DWORD tt_SuprvEnumAccessInfo(void *buf, DWORD *cb, DWORD *n) { (void)buf; if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; if (n && tt_mem_writable(n, sizeof(*n))) *n = 0; return 0; }
static WINAPI DWORD tt_SuprvGetAccessInfo(const char *user, void *info) { (void)user; (void)info; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_SuprvSetAccessInfo(const char *user, void *info) { (void)user; (void)info; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_SuprvGetAdminConfig(void *cfg) { (void)cfg; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_SuprvInitialize(void) { return 0; }
static WINAPI DWORD tt_SuprvDeInitialize(void) { return 0; }
static WINAPI DWORD tt_RnaUIDial(HWND hwnd, const char *entry) { (void)hwnd; (void)entry; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_RnaImplicitDial(HWND hwnd, const char *entry) { (void)hwnd; (void)entry; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_RasDial16(void *a1, void *a2, void *a3, void *a4) { (void)a1; (void)a2; (void)a3; (void)a4; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_RnaSMMInfoDialog(HWND hwnd, void *info) { (void)hwnd; (void)info; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RnaEnumerateMacNames(void *buf, DWORD *cb, DWORD *n) { (void)buf; if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; if (n && tt_mem_writable(n, sizeof(*n))) *n = 0; return 0; }
static WINAPI DWORD tt_RnaEnumCountryInfo(void *buf, DWORD *cb, DWORD *n) { (void)buf; if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; if (n && tt_mem_writable(n, sizeof(*n))) *n = 0; return 0; }
static WINAPI DWORD tt_RnaGetAreaCodeList(void *buf, DWORD *cb) { (void)buf; if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; return 0; }
static WINAPI DWORD tt_RnaFindDriver(const char *name, void *out) { (void)name; (void)out; return ERROR_FILE_NOT_FOUND; }
static WINAPI DWORD tt_RnaInstallDriver(const char *name) { (void)name; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RnaGetDialSettings(void *settings) { (void)settings; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RnaSetDialSettings(void *settings) { (void)settings; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RnaGetIPInfo(void *info) { (void)info; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RnaSetIPInfo(void *info) { (void)info; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RnaCloseMac(HANDLE h) { (void)h; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_RnaComplete(HANDLE h, DWORD err) { (void)h; (void)err; return 0; }
static WINAPI DWORD tt_RnaGetDevicePort(HANDLE h, HANDLE *port) { (void)h; if (port && tt_mem_writable(port, sizeof(*port))) *port = nullptr; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_RnaGetUserProfile(void *prof) { (void)prof; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RnaOpenMac(const char *name, HANDLE *h) { (void)name; if (h && tt_mem_writable(h, sizeof(*h))) *h = nullptr; return ERROR_PORT_NOT_AVAILABLE; }
static WINAPI DWORD tt_RnaSessInitialize(void *ctx) { (void)ctx; return 0; }
static WINAPI DWORD tt_RnaStartCallback(HANDLE h, const char *num) { (void)h; (void)num; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_RnaTerminate(HANDLE h) { (void)h; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_RnaUICallbackDialog(HWND hwnd, char *num, DWORD cb) { (void)hwnd; (void)num; (void)cb; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RnaUIUsernamePassword(HWND hwnd, void *cred) { (void)hwnd; (void)cred; return ERROR_NOT_SUPPORTED; }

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
    TT_X(RasEnumAutodialAddressesW), TT_X(RasEnumAutodialAddressesA),
    /* Documented + internal RAS/DDM/RNA completion (137 exports) */
    TT_X(DDMComputeLuid), TT_X(DDMFreeDialingParam), TT_X(DDMFreePhonebookContext), TT_X(DDMFreeRemoteEndpoint),
    TT_X(DDMGetAddressesFromPhonebook), TT_X(DDMGetEapInfo), TT_X(DDMGetEapUserIdentityW), TT_X(DDMGetPhoneBookContext),
    TT_X(DDMGetPhonebookInfo), TT_X(DDMGetProtocolStartParams), TT_X(DDMGetRasDialParams), TT_X(DDMGetRasDialingParams),
    TT_X(DDMGetTunnelEndpoints), TT_X(DDMRasPbkEntryCleanup), TT_X(DDMUpdateProtocolConfigInfoFromEntry),
    TT_X(DwCloneEntry), TT_X(DwEnumEntryDetails), TT_X(DwEnumEntryDetailsEx), TT_X(DwRasUninitialize),
    TT_X(GetAutoTriggerProfileInfo), TT_X(IsActiveAutoTriggerConnection), TT_X(IsActiveAutoTriggerConnectionEx),
    TT_X(RasAutoDialSharedConnection), TT_X(RasAutodialAddressToNetwork), TT_X(RasAutodialEntryToNetwork),
    TT_X(RasClearConnectionStatistics), TT_X(RasClearLinkStatistics), TT_X(RasCompleteDialMachineCleanup),
    TT_X(RasConfigUserProxySettingsW), TT_X(RasDialWow), TT_X(RasEnumConnectionsWow), TT_X(RasEnumEntriesWow),
    TT_X(RasFreeEapUserIdentityA), TT_X(RasFreeEapUserIdentityW), TT_X(RasFreeEntryAdvancedProperties),
    TT_X(RasGetAutoTriggerConnectStatus), TT_X(RasGetConnectResponse), TT_X(RasGetConnectStatusWow),
    TT_X(RasGetConnectionErrorStringW), TT_X(RasGetCountryInfoA), TT_X(RasGetCountryInfoW),
    TT_X(RasGetCustomAuthDataA), TT_X(RasGetCustomAuthDataW), TT_X(RasGetEapUserDataA), TT_X(RasGetEapUserDataW),
    TT_X(RasGetEapUserIdentityA), TT_X(RasGetEapUserIdentityW), TT_X(RasGetEntryAdvancedProperties),
    TT_X(RasGetEntryHrasconnW), TT_X(RasGetErrorStringWow), TT_X(RasGetHport), TT_X(RasGetNapStatus),
    TT_X(RasGetPCscf), TT_X(RasGetPbkPath), TT_X(RasGetSubEntryPropertiesA), TT_X(RasGetSubEntryPropertiesW),
    TT_X(RasHandleTriggerConnDisconnect), TT_X(RasHangUpWow), TT_X(RasInvokeEapUI), TT_X(RasIsPublicPhonebook),
    TT_X(RasIsSharedConnection), TT_X(RasNQMStateEnteredNotification), TT_X(RasQueryRedialOnLinkFailure),
    TT_X(RasQuerySharedAutoDial), TT_X(RasQuerySharedConnection), TT_X(RasRegisterEntryChangeNotification),
    TT_X(RasRestoreDefaultLegacyProxySettings), TT_X(RasScriptExecute), TT_X(RasScriptGetIpAddress),
    TT_X(RasScriptInit), TT_X(RasScriptReceive), TT_X(RasScriptSend), TT_X(RasScriptTerm),
    TT_X(RasSetAutoTriggerProfile), TT_X(RasSetAutoTriggerProfileEx), TT_X(RasSetEapUserDataA),
    TT_X(RasSetEapUserDataAEx), TT_X(RasSetEapUserDataW), TT_X(RasSetEapUserDataWEx),
    TT_X(RasSetEntryAdvancedProperties), TT_X(RasSetOldPassword), TT_X(RasSetPerConnectionProxy),
    TT_X(RasSetSharedAutoDial), TT_X(RasTriggerConnection), TT_X(RasTriggerConnectionEx),
    TT_X(RasTriggerDisconnection), TT_X(RasTriggerDisconnectionEx), TT_X(RasUnregisterEntryChangeNotification),
    TT_X(RasUpdateConnection),
    TT_X(RnaEngineRequest), TT_X(DialEngineRequest), TT_X(SuprvRequest), TT_X(DialInMessage),
    TT_X(RnaEnumConnEntries), TT_X(RnaGetConnEntry), TT_X(RnaFreeConnEntry), TT_X(RnaSaveConnEntry),
    TT_X(RnaDeleteConnEntry), TT_X(RnaRenameConnEntry), TT_X(RnaValidateEntryName), TT_X(RnaEnumDevices),
    TT_X(RnaGetDeviceInfo), TT_X(RnaGetDefaultDevConfig), TT_X(RnaBuildDevConfig), TT_X(RnaDevConfigDlg),
    TT_X(RnaFreeDevConfig), TT_X(RnaActivateEngine), TT_X(RnaDeactivateEngine),
    TT_X(SuprvEnumAccessInfo), TT_X(SuprvGetAccessInfo), TT_X(SuprvSetAccessInfo), TT_X(SuprvGetAdminConfig),
    TT_X(SuprvInitialize), TT_X(SuprvDeInitialize), TT_X(RnaUIDial), TT_X(RnaImplicitDial), TT_X(RasDial16),
    TT_X(RnaSMMInfoDialog), TT_X(RnaEnumerateMacNames), TT_X(RnaEnumCountryInfo), TT_X(RnaGetAreaCodeList),
    TT_X(RnaFindDriver), TT_X(RnaInstallDriver), TT_X(RnaGetDialSettings), TT_X(RnaSetDialSettings),
    TT_X(RnaGetIPInfo), TT_X(RnaSetIPInfo), TT_X(RnaCloseMac), TT_X(RnaComplete), TT_X(RnaGetDevicePort),
    TT_X(RnaGetUserProfile), TT_X(RnaOpenMac), TT_X(RnaSessInitialize), TT_X(RnaStartCallback),
    TT_X(RnaTerminate), TT_X(RnaUICallbackDialog), TT_X(RnaUIUsernamePassword))
