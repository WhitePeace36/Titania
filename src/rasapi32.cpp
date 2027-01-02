/*
 * rasapi32: the Remote Access Service client of a machine without dial-up/VPN devices or connections, with a real
 * phonebook.
 *
 * Windows ships rasapi32.dll on every edition; on a machine without RAS devices:
 * - RasEnumConnections, RasEnumDevices and RasEnumAutodialAddresses succeed with a count of 0;
 * - every connection handle names no connection (ERROR_INVALID_HANDLE: RasGetConnectStatus, RasHangUp, statistics,
 *   projection and subentry queries); RasConnectionNotification on INVALID_HANDLE_VALUE (every connection) registers
 *   and never signals; RasDial finds the entry and then no device (ERROR_PORT_NOT_AVAILABLE);
 * - the phonebook is Windows' (src/rasapi32_pbk.cpp: rasphone.pbk of all users and of the user, or a file a program
 *   names): entries are created, changed, listed, renamed and deleted (RasSet/GetEntryProperties, RasEnumEntries,
 *   RasValidateEntryName, RasRenameEntry, RasDeleteEntry, subentries, custom authentication data), every RASENTRY
 *   field mapped to the key Windows writes; RasGetEntryProperties of the default entry (NULL or "") returns the
 *   defaults a new entry starts with; a phonebook path that is not a file cannot be opened (ERROR_CANNOT_OPEN_PHONEBOOK);
 * - credentials, dial parameters, pre-shared keys and EAP user data are saved per entry outside the phonebook,
 *   DPAPI-protected; a saved password is never returned, only the handle Windows gives ("****************");
 * - RasGetErrorString returns the text of the RAS errors (600..) and of the system errors RAS functions return;
 * - the Autodial settings (enable per dialing location, RASADP_* parameters) persist in HKCU; no address is mapped.
 * Structure sizes are checked as Windows does (ERROR_INVALID_SIZE): ras.h packs to 4 and Windows accepts the size of
 * every ras.h version, which programs built against older headers pass. A smaller RASENTRY changes only what it has
 * fields and flags for.
 * Unverified against Windows (chosen from the documentation's lists, not observed): ERROR_INVALID_PARAMETER for a
 * control character in a phonebook string and for the RAS server / demand-dial pre-shared keys, RasDeleteSubEntry
 * of the only link and an AuthRestrictions bit pattern that is not Windows'; ERROR_NOT_SUPPORTED from
 * RasCreatePhonebookEntry/RasEditPhonebookEntry (no dialogs), RasGetEapUserIdentity of an EAP entry and
 * DwEnumEntryDetails; ERROR_CANNOT_WRITE_PHONEBOOK when the credential store cannot be written; the all-users scope
 * of RASCM_DefaultCreds and pre-shared keys.
 * Programs: the .NET Framework's proxy detection (System.Net AutoWebProxyScriptEngine.AutoDetector ->
 * RasHelper.GetCurrentConnectoid -> RasEnumConnectionsW, RasConnectionNotificationW) runs for
 * WebRequest.DefaultWebProxy / GetSystemWebProxy; without the DLL every HTTP request of a .NET program fails
 * ("Error creating the Web Proxy specified in the 'system.net/defaultProxy' configuration section"). Old dialers,
 * ISP/VPN clients and MFC/Delphi "connect to the internet" code import the dial and phonebook functions statically.
 */
#include "rasapi32_pbk.h"
#include "util/sysv_lock.h"

#define RAS_BUILTIN(dll, name) ({ \
    static void *tt_cached_slot_ = nullptr; \
    tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); \
})
#include "util/try_alloc.h"
#include "util/fiber_tls.h"
#include <arpa/inet.h>
#include <climits>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include "util/ascii.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/random.h"
#include "util/retire_drain.h"
#include "util/str_conv.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "rpc_server_flag.h"
#include <algorithm>
#include <atomic>
#include <errno.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <memory>
#include <new>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#define ERROR_BUFFER_TOO_SMALL 603
#define ERROR_BUFFER_INVALID 610
#define ERROR_CANNOT_OPEN_PHONEBOOK 621
#define ERROR_CANNOT_FIND_PHONEBOOK_ENTRY 623
#define ERROR_CANNOT_WRITE_PHONEBOOK 624
#define ERROR_INVALID_SIZE 632
#define ERROR_PORT_NOT_AVAILABLE 633
#define RASBASE 600
#define RASBASEEND 870

static void ras_local_write_begin(const std::string &unix_path);
static void ras_local_write_end(const std::string &unix_path, bool written);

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

/* strings: W snapshotted, A snapshotted and converted from the ANSI code page (NULL stays NULL; unreadable/OOM -> invalid=true) */
struct wstr {
    bool invalid; bool oom; std::u16string buf; const WCHAR *w;
    explicit wstr(const WCHAR *s) : invalid(false), oom(false), w(nullptr)
    {
        if (s) {
            if (!tt_peek_guest_wstr(s, buf, false, &oom)) invalid = true;
            else w = reinterpret_cast<const WCHAR *>(buf.c_str());
        }
    }
    explicit wstr(const char *s) : invalid(false), oom(false), w(nullptr)
    {
        if (s) {
            std::string a;
            if (!tt_peek_guest_astr(s, a, false, &oom)) { invalid = true; return; }
            tt::A16 conv(a.c_str());
            if (!conv.c_str()) { invalid = true; oom = true; return; }
            size_t n = tt_wcslen(conv.c_str());
            if (!tt::try_str_reset_resize(buf, n)) { invalid = true; oom = true; return; }
            if (n) memcpy(&buf[0], conv.c_str(), n * sizeof(WCHAR));
            w = reinterpret_cast<const WCHAR *>(buf.c_str());
        }
    }
    DWORD err(DWORD fault_err = ERROR_INVALID_PARAMETER) const { return oom ? ERROR_NOT_ENOUGH_MEMORY : fault_err; }
    operator const WCHAR *() const { return w; }
};
static inline DWORD wstr_err(const wstr &a, const wstr &b, DWORD d = ERROR_INVALID_PARAMETER)
{
    return (a.oom || b.oom) ? ERROR_NOT_ENOUGH_MEMORY : d;
}

/* a phonebook path (NULL or "": the system's) must name a file */
DWORD book_check(const WCHAR *book)
{
    if (!book) return 0;
    std::u16string b;
    if (!tt_peek_guest_wstr(book, b)) return ERROR_INVALID_PARAMETER;
    if (b.empty()) return 0;
    std::vector<pbk::file> f;
    if (DWORD r = pbk::books(reinterpret_cast<const WCHAR *>(b.c_str()), &f)) return r;
    struct stat st;
    return stat(f[0].unix_path.c_str(), &st) || !S_ISREG(st.st_mode) ? ERROR_CANNOT_OPEN_PHONEBOOK : 0;
}
DWORD book_check(const wstr &book)
{
    return book.invalid ? book.err() : book_check(book.w);
}

/* RasValidateEntryName's rules: 1..RAS_MaxEntryName characters, not starting with '.', not blank, no control characters or \ / : * ? < > | */
bool name_valid(const WCHAR *n)
{
    std::u16string s;
    if (!n || !tt_read_guest_wstr(n, s, MAX_ENTRY + 1) || s.empty() || s[0] == '.') return false;
    bool blank = true;
    for (char16_t c : s) {
        if (c < 0x20 || c == '\\' || c == '/' || c == ':' ||
            c == '*' || c == '?' || c == '<' || c == '>' || c == '|') return false;
        if (c != ' ' && c != '\t') blank = false;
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
        auto fn = (set_ev_t)RAS_BUILTIN("kernel32", "SetEvent");
        if (fn) {
            if (ev) fn(ev);
            if (gev && gev != ev) fn(gev);
        }
    }
    return 0; /* ERROR_SUCCESS */
}

} // namespace

/* ---- phonebook entries (src/rasapi32_pbk.cpp has the files) ---- */
namespace {
/* what Windows returns instead of a saved password; given back to RasSetCredentials / RasSetEntryDialParams it keeps
 * the saved one */
const char16_t PW_HANDLE[] = u"****************";
enum : DWORD {
    EO_CountryCodes = 0x1, EO_SpecificIp = 0x2, EO_SpecificNameServers = 0x4, EO_IpHeaderCompression = 0x8,
    EO_RemoteDefaultGateway = 0x10, EO_DisableLcp = 0x20, EO_TerminalAfter = 0x80, EO_ModemLights = 0x100,
    EO_SwCompression = 0x200, EO_EncryptedPw = 0x400, EO_MsEncryptedPw = 0x800, EO_DataEncryption = 0x1000,
    EO_LogonCredentials = 0x4000, EO_PromoteAlternates = 0x8000, EO_SecureLocalFiles = 0x10000, EO_EAP = 0x20000,
    EO_PAP = 0x40000, EO_SPAP = 0x80000, EO_PreviewPhone = 0x200000, EO_SharedPhone = 0x800000, EO_PreviewUserPw = 0x1000000,
    EO_PreviewDomain = 0x2000000, EO_ShowProgress = 0x4000000, EO_CHAP = 0x8000000, EO_MsCHAP = 0x10000000,
    EO_MsCHAP2 = 0x20000000, EO_W95MsCHAP = 0x40000000, EO_CustomScript = 0x80000000u,
    EO2_SecureFilePrint = 0x1, EO2_SecureMsClient = 0x2, EO2_NoMultilink = 0x4, EO2_NoRasCredentials = 0x8, EO2_PSK = 0x10,
    EO2_NoNbt = 0x40, EO2_GlobalDevice = 0x80, EO2_Reconnect = 0x100, EO2_SharePhone = 0x200, EO2_Ipv6NameServers = 0x1000,
    EO2_Ipv6RemoteGateway = 0x2000, EO2_RegisterDns = 0x4000, EO2_DnsSuffixRegistration = 0x8000, EO2_NoIkeNameEku = 0x40000,
    EO2_NoClassRoute = 0x80000, EO2_SpecificIpv6 = 0x100000, EO2_NoMobility = 0x200000, EO2_CacheCredentials = 0x2000000,
    EO2_AutoTrigger = 0x4000000, EO2_PlumbTsRoutes = 0x80000000u,
};
/* AuthRestrictions: the protocols allowed (AR_F_*), as Windows writes them: 632 PAP, SPAP, CHAP, MS-CHAP and
 * MS-CHAPv2 ("unsecured password"), 608 CHAP, MS-CHAP, MS-CHAPv2 ("secured password"), 512 MS-CHAPv2, 128 EAP.
 * 0x100 (custom) and bits not named here stay as the file has them */
enum : DWORD {
    AR_PAP = 0x8, AR_SPAP = 0x10, AR_CHAP = 0x20, AR_MSCHAP = 0x40, AR_EAP = 0x80, AR_MSCHAP2 = 0x200, AR_W95MSCHAP = 0x400,
    AR_MS = AR_MSCHAP | AR_MSCHAP2 | AR_W95MSCHAP, AR_PLAIN = AR_PAP | AR_SPAP,
};
constexpr struct { DWORD eo, ar; } auth_bits[] = {
    { EO_PAP, AR_PAP }, { EO_SPAP, AR_SPAP }, { EO_CHAP, AR_CHAP }, { EO_MsCHAP, AR_MSCHAP }, { EO_EAP, AR_EAP },
    { EO_MsCHAP2, AR_MSCHAP2 }, { EO_W95MsCHAP, AR_W95MSCHAP },
};
constexpr DWORD AR_KNOWN = AR_PLAIN | AR_CHAP | AR_MS | AR_EAP;

bool readable(const void *p, size_t n) { NTSTATUS st; return tt_probe_read_range(p, n, &st); }
bool writable(void *p, size_t n) { NTSTATUS st; return tt_probe_write_range(p, n, &st); }

/* strings: a fixed-size field of a structure <-> UTF-8 (A: the ANSI code page) */
template <typename C> std::string u8_of(const C *s, size_t cap)
{
    size_t n = 0;
    while (n < cap && s[n]) n++;
    if (!n) return {};
    if constexpr (sizeof(C) == 2) {
        return tt_u16_to_utf8((const WCHAR *)s, n);
    } else {
        std::u16string w;
        if (!tt_acp_to_u16((const char *)s, n, w)) return {};
        return tt_u16_to_utf8(w);
    }
}
template <typename C> std::vector<C> c_of(const std::string &u8)
{
    std::vector<C> r;
    if (u8.empty()) return r;
    std::u16string w;
    if (!tt_utf8_to_u16(u8, w)) return r;
    if constexpr (sizeof(C) == 2) {
        if (tt::try_vec_grow(r, w.size()))
            r.assign(reinterpret_cast<const WCHAR *>(w.data()), reinterpret_cast<const WCHAR *>(w.data()) + w.size());
    } else {
        std::string a;
        if (tt_u16_to_acp(w, a) && tt::try_vec_grow(r, a.size()))
            r.assign(a.data(), a.data() + a.size());
    }
    return r;
}
template <typename C> void put_field(C *dst, size_t cap, const std::string &u8)
{
    std::vector<C> s = c_of<C>(u8);
    size_t n = s.size() < cap - 1 ? s.size() : cap - 1;
    if (n) memcpy(dst, s.data(), n * sizeof(C));
    dst[n] = 0;
}
std::u16string w16(const std::string &u8) { return tt_utf8_to_u16(u8); }
std::string u8s(const std::u16string &w) { return tt_u16_to_utf8(w); }
std::string dec(DWORD v) { char b[12]; snprintf(b, sizeof b, "%u", (unsigned)v); return b; }
/* a decimal number of the file; anything else leaves *v */
bool num(const std::string *s, DWORD *v)
{
    if (!s || s->empty() || s->size() > 10) return false;
    uint64_t r = 0;
    for (char c : *s) { if (c < '0' || c > '9') return false; r = r * 10 + (uint64_t)(c - '0'); }
    if (r > 0xFFFFFFFFu) return false;
    *v = (DWORD)r;
    return true;
}
bool hex_try(const BYTE *p, size_t n, std::string *out)
{
    static const char d[] = "0123456789ABCDEF";
    size_t hlen = 0;
    if (!tt::checked_mul(n, (size_t)2, &hlen) || !tt::try_str_reset_resize(*out, hlen)) return false;
    char *dst = out->data();
    for (size_t i = 0; i < n; i++) { dst[i * 2] = d[p[i] >> 4]; dst[i * 2 + 1] = d[p[i] & 15]; }
    return true;
}
std::string hex(const BYTE *p, size_t n)
{
    std::string r;
    (void)hex_try(p, n, &r);
    return r;
}
int hexval(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
bool unhex(const std::string &s, std::string *out)
{
    if (s.size() % 2) return false;
    if (!tt::try_str_reset_resize(*out, s.size() / 2)) return false;
    char *dst = out->data();
    for (size_t i = 0; i < s.size(); i += 2) {
        int a = hexval(s[i]), b = hexval(s[i + 1]);
        if (a < 0 || b < 0) { out->clear(); return false; }
        dst[i / 2] = (char)(a << 4 | b);
    }
    return true;
}
DWORD random_dword()
{
    DWORD v = 0;
    while (!v) if (!tt_getrandom_full(&v, sizeof v, 0)) v = (DWORD)time(nullptr) ^ (DWORD)getpid();
    return v;
}

/* RASENTRY fields <-> keys of the entry block, in the order Windows writes them */
enum fkind : uint8_t { F_DW, F_STR, F_IP4, F_IP6, F_GUID, F_FLAG, F_FLAG2, F_SPECIAL };
enum special : uint8_t {
    SP_TYPE, SP_UID, SP_BASEPROTO, SP_EXCLUDED, SP_ENCRYPTION, SP_SHARED, SP_PREFDEVICE, SP_AUTH, SP_DNSFLAGS, SP_MORE, SP_MORE2,
};
struct field { const char *key; fkind kind; uint32_t off, arg; uint8_t on, off_v; };
struct field_span {
    const field *p;
    size_t n;
    constexpr const field *begin() const { return p; }
    constexpr const field *end() const { return p + n; }
};
template <typename C> struct fields_table {
    using T = rasentry<C>;
#define DW_(k, m) { k, F_DW, (uint32_t)offsetof(T, m), 0, 0, 0 }
#define STR_(k, m) { k, F_STR, (uint32_t)offsetof(T, m), (uint32_t)(sizeof(((T *)nullptr)->m) / sizeof(C)), 0, 0 }
#define IP4_(k, m) { k, F_IP4, (uint32_t)offsetof(T, m), 0, 0, 0 }
#define IP6_(k, m) { k, F_IP6, (uint32_t)offsetof(T, m), 0, 0, 0 }
#define FL_(k, bit, on, off) { k, F_FLAG, (uint32_t)offsetof(T, dwfOptions), bit, on, off }
#define FL2_(k, bit, on, off) { k, F_FLAG2, (uint32_t)offsetof(T, dwfOptions2), bit, on, off }
#define SP_(k, id) { k, F_SPECIAL, 0, id, 0, 0 }
    static constexpr field t[] = {
        SP_("Type", SP_TYPE), FL_("AutoLogon", EO_LogonCredentials, 1, 0), FL2_("UseRasCredentials", EO2_NoRasCredentials, 0, 1),
        SP_("DialParamsUID", SP_UID), { "Guid", F_GUID, (uint32_t)offsetof(T, guidId), 0, 0, 0 }, SP_("BaseProtocol", SP_BASEPROTO),
        DW_("VpnStrategy", dwVpnStrategy), SP_("ExcludedProtocols", SP_EXCLUDED), FL_("LcpExtensions", EO_DisableLcp, 0, 1),
        SP_("DataEncryption", SP_ENCRYPTION), FL_("SwCompression", EO_SwCompression, 1, 0),
        FL2_("NegotiateMultilinkAlways", EO2_NoMultilink, 0, 1), DW_("DialMode", dwDialMode), DW_("DialPercent", dwDialExtraPercent),
        DW_("DialSeconds", dwDialExtraSampleSeconds), DW_("HangUpPercent", dwHangUpExtraPercent),
        DW_("HangUpSeconds", dwHangUpExtraSampleSeconds), DW_("RedialAttempts", dwRedialCount), DW_("RedialSeconds", dwRedialPause),
        DW_("IdleDisconnectSeconds", dwIdleDisconnectSeconds), FL2_("RedialOnLinkFailure", EO2_Reconnect, 1, 0),
        STR_("CustomDialDll", szAutodialDll), STR_("CustomDialFunc", szAutodialFunc), STR_("CustomRasDialDll", szCustomDialDll),
        FL_("SecureLocalFiles", EO_SecureLocalFiles, 1, 0), FL2_("ShareMsFilePrint", EO2_SecureFilePrint, 0, 1),
        FL2_("BindMsNetClient", EO2_SecureMsClient, 0, 1), SP_("SharedPhoneNumbers", SP_SHARED),
        FL2_("GlobalDeviceSettings", EO2_GlobalDevice, 1, 0), STR_("PrerequisiteEntry", szPrerequisiteEntry),
        STR_("PrerequisitePbk", szPrerequisitePbk), SP_("PreferredDevice", SP_PREFDEVICE),
        FL_("PreviewUserPw", EO_PreviewUserPw, 1, 0), FL_("PreviewDomain", EO_PreviewDomain, 1, 0),
        FL_("PreviewPhoneNumber", EO_PreviewPhone, 1, 0), FL_("ShowDialingProgress", EO_ShowProgress, 1, 0),
        FL_("ShowMonitorIconInTaskBar", EO_ModemLights, 1, 0), DW_("CustomAuthKey", dwCustomAuthKey), SP_("AuthRestrictions", SP_AUTH),
        FL_("IpPrioritizeRemote", EO_RemoteDefaultGateway, 1, 0), DW_("IpInterfaceMetric", dwIPv4InterfaceMetric),
        FL_("IpHeaderCompression", EO_IpHeaderCompression, 1, 0), IP4_("IpAddress", ipaddr), IP4_("IpDnsAddress", ipaddrDns),
        IP4_("IpDns2Address", ipaddrDnsAlt), IP4_("IpWinsAddress", ipaddrWins), IP4_("IpWins2Address", ipaddrWinsAlt),
        FL_("IpAssign", EO_SpecificIp, 2, 1), FL_("IpNameAssign", EO_SpecificNameServers, 2, 1), DW_("IpFrameSize", dwFrameSize),
        FL2_("IpNBTFlags", EO2_NoNbt, 0, 1), DW_("TcpWindowSize", dwTcpWindowSize), FL2_("IpSecFlags", EO2_PSK, 1, 0),
        STR_("IpDnsSuffix", szDnsSuffix), IP6_("Ipv6Address", ipv6addr), DW_("Ipv6PrefixLength", dwIPv6PrefixLength),
        DW_("Ipv6InterfaceMetric", dwIPv6InterfaceMetric), IP6_("Ipv6DnsAddress", ipv6addrDns), IP6_("Ipv6Dns2Address", ipv6addrDnsAlt),
        DW_("NetworkOutageTime", dwNetworkOutageTime), STR_("IDI", szIDi), STR_("IDR", szIDr), DW_("ImsConfig", fIsImsConfig),
        DW_("IdiType", IdiType), DW_("IdrType", IdrType), DW_("Disable_IKEv2_Fragmentation", fDisableIKEv2Fragmentation),
        FL2_("Ipv6Assign", EO2_SpecificIpv6, 2, 1), FL2_("Ipv6NameAssign", EO2_Ipv6NameServers, 2, 1),
        FL2_("Ipv6PrioritizeRemote", EO2_Ipv6RemoteGateway, 1, 0), SP_("IpDnsFlags", SP_DNSFLAGS),
        FL2_("DisableClassBasedDefaultRoute", EO2_NoClassRoute, 1, 0), FL2_("DisableMobility", EO2_NoMobility, 1, 0),
        FL2_("CacheCredentials", EO2_CacheCredentials, 1, 0), FL2_("DisableIKENameEkuCheck", EO2_NoIkeNameEku, 1, 0),
        FL2_("PlumbIKEv2TSAsRoutes", EO2_PlumbTsRoutes, 1, 0), FL2_("AutoTiggerCapable", EO2_AutoTrigger, 1, 0),   /* sic */
        /* Titania's own keys: the option bits Windows' keys above do not hold, so that every flag round-trips */
        SP_("TitaniaOptions", SP_MORE), SP_("TitaniaOptions2", SP_MORE2),
    };
#undef DW_
#undef STR_
#undef IP4_
#undef IP6_
#undef FL_
#undef FL2_
#undef SP_
};
template <typename C> constexpr field_span fields()
{
    return { fields_table<C>::t, sizeof(fields_table<C>::t) / sizeof(fields_table<C>::t[0]) };
}
size_t field_size(const field &f, size_t c)
{
    switch (f.kind) {
    case F_STR: return f.arg * c;
    case F_IP6: case F_GUID: return 16;
    default: return 4;
    }
}

/* the option bits the keys above hold (the others go to TitaniaOptions, TitaniaOptions2) */
template <typename C> constexpr DWORD mapped_options_calc(bool second)
{
    DWORD m = second ? EO2_SharePhone | EO2_RegisterDns | EO2_DnsSuffixRegistration
                     : EO_CountryCodes | EO_DataEncryption | EO_SharedPhone | EO_TerminalAfter | EO_CustomScript |
                       EO_PromoteAlternates | EO_EncryptedPw | EO_MsEncryptedPw;
    for (const field &f : fields<C>())
        if (f.kind == (second ? F_FLAG2 : F_FLAG)) m |= f.arg;
    if (!second) for (const auto &a : auth_bits) m |= a.eo;
    return m;
}
template <typename C> DWORD mapped_options(bool two)
{
    static constexpr DWORD m[2] = { mapped_options_calc<C>(false), mapped_options_calc<C>(true) };
    return m[two];
}
/* strings a program gives for the phonebook: no control characters (a line break would start a key or an entry) */
template <typename C> bool clean(const C *s, size_t cap)
{
    for (size_t i = 0; i < cap && s[i]; i++)
        if ((sizeof(C) == 1 ? (unsigned)(unsigned char)s[i] : (unsigned)s[i]) < 0x20) return false;
    return true;
}
bool clean(const std::vector<std::string> &v)
{
    for (const std::string &s : v)
        for (unsigned char c : s) if (c < 0x20) return false;
    return true;
}
template <typename C> bool entry_clean(const rasentry<C> *e, DWORD s)
{
    for (const field &f : fields<C>())
        if (f.kind == F_STR && f.off + field_size(f, sizeof(C)) <= s && !clean((const C *)((const BYTE *)e + f.off), f.arg)) return false;
    return clean(e->szAreaCode, MAX_AREA + 1) && clean(e->szLocalPhoneNumber, MAX_PHONE + 1) && clean(e->szScript, MAX_PATH_) &&
           clean(e->szDeviceType, MAX_DEVTYPE + 1) && clean(e->szDeviceName, MAX_DEVNAME + 1) && clean(e->szX25PadType, MAX_PAD + 1) &&
           clean(e->szX25Address, MAX_X25 + 1) && clean(e->szX25Facilities, MAX_X25 + 1) && clean(e->szX25UserData, MAX_X25 + 1);
}

std::string new_guid()
{
    BYTE g[16];
    for (int i = 0; i < 4; i++) { DWORD r = random_dword(); memcpy(g + i * 4, &r, 4); }
    return hex(g, 16);
}
/* the protocols ExcludedProtocols covers: IP, and IPv6 for structures that know it (0x600); NetBEUI and IPX are gone */
template <typename C> DWORD net_mask(DWORD s) { return s > offsetof(rasentry<C>, ipv6addrDns) ? 0xC : 0x4; }

/* the settings a new entry starts with (also for keys a phonebook lacks) */
template <typename C> void entry_defaults(rasentry<C> *e, DWORD s)
{
    memset(e, 0, s);
    e->dwSize = s;
    e->dwfOptions = EO_IpHeaderCompression | EO_RemoteDefaultGateway | EO_ModemLights | EO_SwCompression;
    e->dwfNetProtocols = 4;     /* RASNP_Ip */
    e->dwFramingProtocol = 1;   /* RASFP_Ppp */
    if (s > offsetof(rasentry<C>, dwDialMode)) e->dwDialMode = 1;   /* RASEDM_DialAll */
    if (s > offsetof(rasentry<C>, dwType)) { e->dwType = 1; e->dwEncryptionType = 3; }   /* RASET_Phone, ET_Optional */
    if (s > offsetof(rasentry<C>, dwRedialCount)) { e->dwRedialCount = 3; e->dwRedialPause = 60; }
    if (s > offsetof(rasentry<C>, ipv6addrDns)) e->dwfNetProtocols |= 8;   /* RASNP_Ipv6 */
}

/* a link (subentry): its device and phone numbers */
struct phone { std::string number, area; DWORD country_code = 0, country_id = 0; bool rules = false; };
struct link_info { std::string dev_type, dev_name; std::vector<phone> phones; };

link_info read_link(const std::vector<pbk::line> &l, int i)
{
    link_info r;
    pbk::span lk = pbk::link_block(l, i), dev = pbk::device_block(l, lk);
    if (auto *v = pbk::get(l, lk, "Device")) r.dev_name = *v;
    if (dev.b < dev.e) r.dev_type = l[dev.b].value;
    for (pbk::span g : pbk::phone_groups(l, dev)) {
        phone p;
        p.number = l[g.b].value;
        if (auto *v = pbk::get(l, g, "AreaCode")) p.area = *v;
        num(pbk::get(l, g, "CountryCode"), &p.country_code);
        num(pbk::get(l, g, "CountryID"), &p.country_id);
        DWORD rules = 0;
        p.rules = num(pbk::get(l, g, "UseDialingRules"), &rules) && rules;
        r.phones.push_back(std::move(p));
    }
    return r;
}
/* writes link i (from 0; one past the last adds it) as Windows lays it out; keys rasapi32 does not know stay */
void write_link(std::vector<pbk::line> &l, size_t idx, const link_info &d)
{
    if (idx > (size_t)INT_MAX) return;
    int i = (int)idx;
    pbk::span lk = pbk::link_block(l, i);
    if (lk.b == lk.e) {
        l.push_back({ "MEDIA", "rastapi" });
        l.push_back({ "Port", "" });
        lk = pbk::link_block(l, i);
        if (lk.b == lk.e) return;
    }
    pbk::span dev = pbk::device_block(l, lk);
    pbk::set(l, { lk.b, dev.b }, "Device", d.dev_name);
    lk = pbk::link_block(l, i);
    dev = pbk::device_block(l, lk);
    if (dev.b == dev.e) l.insert(l.begin() + (ptrdiff_t)lk.e, pbk::line{ "DEVICE", d.dev_type });
    else l[dev.b].value = d.dev_type;
    for (size_t j = 0;; j++) {
        dev = pbk::device_block(l, pbk::link_block(l, i));
        if (dev.b >= dev.e) break;
        std::vector<pbk::span> g = pbk::phone_groups(l, dev);
        if (j >= d.phones.size()) {   /* numbers that are gone, compacted in one O(N) pass */
            if (j < g.size()) {
                size_t dst = g[j].b, cur = j, end = g.back().e;
                for (size_t src = g[j].b; src < end; src++) {
                    while (cur < g.size() && src >= g[cur].e) cur++;
                    if (cur < g.size() && src >= g[cur].b) continue;
                    if (dst != src) l[dst] = std::move(l[src]);
                    dst++;
                }
                l.erase(l.begin() + (ptrdiff_t)dst, l.begin() + (ptrdiff_t)end);
            }
            break;
        }
        if (j >= g.size()) {   /* a new group after the last one (before LastSelectedPhone and the like) */
            size_t at = g.empty() ? dev.b + 1 : g.back().e;
            if (g.empty())
                while (at < dev.e && !pbk::key_is(l[at].key, "LastSelectedPhone") && !pbk::key_is(l[at].key, "PromoteAlternates") &&
                       !pbk::key_is(l[at].key, "TryNextAlternateOnFail")) at++;
            if (at > l.size()) break;
            l.insert(l.begin() + (ptrdiff_t)at, pbk::line{ "PhoneNumber", "" });
            g = pbk::phone_groups(l, pbk::device_block(l, pbk::link_block(l, i)));
            if (j >= g.size()) break;
        }
        const phone &p = d.phones[j];
        l[g[j].b].value = p.number;
        const std::pair<const char *, std::string> keys[] = {
            { "AreaCode", p.area }, { "CountryCode", dec(p.country_code) }, { "CountryID", dec(p.country_id) },
            { "UseDialingRules", p.rules ? "1" : "0" }, { "Comment", "" }, { "FriendlyName", "" },
        };
        for (const auto &k : keys) {
            g = pbk::phone_groups(l, pbk::device_block(l, pbk::link_block(l, i)));
            if (j >= g.size()) break;
            if (k.second.empty() && pbk::get(l, g[j], k.first)) continue;   /* keeps a comment the file has */
            if (!strcmp(k.first, "Comment") || !strcmp(k.first, "FriendlyName")) { if (!pbk::get(l, g[j], k.first)) pbk::set(l, g[j], k.first, ""); continue; }
            pbk::set(l, g[j], k.first, k.second);
        }
    }
    dev = pbk::device_block(l, pbk::link_block(l, i));
    if (dev.b < dev.e && !pbk::get(l, dev, "LastSelectedPhone")) pbk::set(l, dev, "LastSelectedPhone", "0");
}

/* the alternate numbers of a RASENTRY / RASSUBENTRY: consecutive strings after the structure, ending with an empty one */
template <typename C> bool read_alternates(const BYTE *base, DWORD off, DWORD cb, std::vector<std::string> *out)
{
    if (!off) return true;
    if (off >= cb || (cb - off) / sizeof(C) < 1) return false;
    const C *p = (const C *)(base + off);
    size_t n = (cb - off) / sizeof(C), i = 0;
    for (;;) {
        size_t s = i;
        while (i < n && p[i]) i++;
        if (i >= n) return false;
        if (i == s) return true;
        out->push_back(u8_of(p + s, i - s));
        i++;
    }
}
template <typename C> size_t alternates_size(const std::vector<std::string> &alts)
{
    if (alts.empty()) return 0;
    size_t n = 1;
    for (const std::string &a : alts) n += c_of<C>(a).size() + 1;
    return n * sizeof(C);
}
template <typename C> void write_alternates(BYTE *at, const std::vector<std::string> &alts)
{
    C *p = (C *)at;
    for (const std::string &a : alts) {
        std::vector<C> s = c_of<C>(a);
        if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(C));
        p += s.size();
        *p++ = 0;
    }
    *p = 0;
}

/* RASENTRY from an entry's lines (s: the caller's dwSize) */
template <typename C> void entry_from_lines(const std::vector<pbk::line> &l, rasentry<C> *e, DWORD s)
{
    entry_defaults(e, s);
    pbk::span eb = pbk::entry_block(l);
    BYTE *base = (BYTE *)e;
    for (const field &f : fields<C>()) {
        const std::string *v = pbk::get(l, eb, f.key);
        if (f.kind != F_SPECIAL && (f.off + field_size(f, sizeof(C)) > s || !v)) continue;
        DWORD d = 0;
        switch (f.kind) {
        case F_DW: if (num(v, &d)) memcpy(base + f.off, &d, 4); break;
        case F_STR: put_field((C *)(base + f.off), f.arg, *v); break;
        case F_IP4: { BYTE a[4]; if (inet_pton(AF_INET, v->c_str(), a) == 1) memcpy(base + f.off, a, 4); break; }
        case F_IP6: { BYTE a[16]; if (inet_pton(AF_INET6, v->c_str(), a) == 1) memcpy(base + f.off, a, 16); break; }
        case F_GUID: { std::string g; if (unhex(*v, &g) && g.size() == 16) memcpy(base + f.off, g.data(), 16); break; }
        case F_FLAG: case F_FLAG2: {
            if (!num(v, &d)) break;
            DWORD w;
            memcpy(&w, base + f.off, 4);
            w = d == f.on ? (w | f.arg) : d == f.off_v ? (w & ~f.arg) : w;
            memcpy(base + f.off, &w, 4);
            break;
        }
        case F_SPECIAL:
            if (!v || !num(v, &d)) break;
            switch (f.arg) {
            case SP_TYPE: if (s > offsetof(rasentry<C>, dwType)) e->dwType = d; break;
            case SP_BASEPROTO: e->dwFramingProtocol = d == 2 ? 2 : d == 3 ? 4 : 1; break;   /* RASFP_Slip, RASFP_Ras, RASFP_Ppp */
            case SP_EXCLUDED: e->dwfNetProtocols = ~d & net_mask<C>(s); break;
            case SP_ENCRYPTION:   /* DE_None 0, DE_IfPossible 8, DE_Require 256, DE_RequireMax 512 */
                if (d >= 256) e->dwfOptions |= EO_DataEncryption; else e->dwfOptions &= ~EO_DataEncryption;
                if (s > offsetof(rasentry<C>, dwType)) e->dwEncryptionType = d == 512 ? 2 : d == 256 ? 1 : d ? 3 : 0;
                break;
            case SP_SHARED:
                if (d) e->dwfOptions |= EO_SharedPhone; else e->dwfOptions &= ~EO_SharedPhone;
                if (s > offsetof(rasentry<C>, dwfOptions2)) e->dwfOptions2 = d ? e->dwfOptions2 | EO2_SharePhone : e->dwfOptions2 & ~EO2_SharePhone;
                break;
            case SP_AUTH:   /* RequireEncryptedPw: no plain-text password; RequireMsEncryptedPw: Microsoft's only */
                for (const auto &a : auth_bits) e->dwfOptions = (d & a.ar) ? e->dwfOptions | a.eo : e->dwfOptions & ~a.eo;
                e->dwfOptions &= ~(DWORD)(EO_EncryptedPw | EO_MsEncryptedPw);
                if ((d & (AR_CHAP | AR_MS)) && !(d & AR_PLAIN)) e->dwfOptions |= EO_EncryptedPw;
                if ((d & AR_MS) && !(d & (AR_PLAIN | AR_CHAP))) e->dwfOptions |= EO_MsEncryptedPw;
                break;
            case SP_DNSFLAGS:   /* 1: register the addresses in DNS, 2: with the connection's suffix */
                if (s > offsetof(rasentry<C>, dwfOptions2))
                    e->dwfOptions2 = (e->dwfOptions2 & ~(DWORD)(EO2_RegisterDns | EO2_DnsSuffixRegistration)) |
                                     ((d & 1) ? (DWORD)EO2_RegisterDns : 0u) | ((d & 2) ? (DWORD)EO2_DnsSuffixRegistration : 0u);
                break;
            case SP_MORE: e->dwfOptions |= d & ~mapped_options<C>(false); break;
            case SP_MORE2: if (s > offsetof(rasentry<C>, dwfOptions2)) e->dwfOptions2 |= d & ~mapped_options<C>(true); break;
            }
            break;
        }
    }
    link_info lk = read_link(l, 0);
    put_field(e->szDeviceType, MAX_DEVTYPE + 1, lk.dev_type);
    put_field(e->szDeviceName, MAX_DEVNAME + 1, lk.dev_name);
    if (!lk.phones.empty()) {
        const phone &p = lk.phones[0];
        put_field(e->szLocalPhoneNumber, MAX_PHONE + 1, p.number);
        put_field(e->szAreaCode, MAX_AREA + 1, p.area);
        e->dwCountryCode = p.country_code;
        e->dwCountryID = p.country_id;
        if (p.rules) e->dwfOptions |= EO_CountryCodes;
    }
    pbk::span lb = pbk::link_block(l, 0), dev = pbk::device_block(l, lb);
    DWORD d = 0;
    if (num(pbk::get(l, dev, "PromoteAlternates"), &d) && d) e->dwfOptions |= EO_PromoteAlternates;
    if (num(pbk::get(l, { lb.b, dev.b }, "Terminal"), &d) && d) e->dwfOptions |= EO_TerminalAfter;
    if (num(pbk::get(l, { lb.b, dev.b }, "CustomScript"), &d) && d) e->dwfOptions |= EO_CustomScript;
    if (auto *v = pbk::get(l, { lb.b, dev.b }, "Name")) put_field(e->szScript, MAX_PATH_, *v);
    const std::pair<const char *, size_t> x25[] = {
        { "X25Pad", offsetof(rasentry<C>, szX25PadType) }, { "X25Address", offsetof(rasentry<C>, szX25Address) },
        { "Facilities", offsetof(rasentry<C>, szX25Facilities) }, { "UserData", offsetof(rasentry<C>, szX25UserData) },
    };
    for (const auto &x : x25)
        if (auto *v = pbk::get(l, dev, x.first)) put_field((C *)(base + x.second), x.second == offsetof(rasentry<C>, szX25PadType) ? MAX_PAD + 1 : MAX_X25 + 1, *v);
    if (s > offsetof(rasentry<C>, dwSubEntries)) e->dwSubEntries = (DWORD)pbk::link_count(l);
}

/* an entry's lines from a RASENTRY (fresh: a new entry, which gets its DialParamsUID and Guid) */
template <typename C> void entry_to_lines(std::vector<pbk::line> &l, const rasentry<C> *e, DWORD s, const std::vector<std::string> &alts, bool fresh)
{
    const BYTE *base = (const BYTE *)e;
    auto put = [&](const char *k, const std::string &v) { pbk::set(l, pbk::entry_block(l), k, v); };
    DWORD opt2 = s > offsetof(rasentry<C>, dwfOptions2) ? e->dwfOptions2 : 0;
    for (const field &f : fields<C>()) {
        if (f.kind != F_SPECIAL && f.kind != F_GUID && f.off + field_size(f, sizeof(C)) > s) continue;
        DWORD d = 0;
        char ip[64];
        switch (f.kind) {
        case F_DW: memcpy(&d, base + f.off, 4); put(f.key, dec(d)); break;
        case F_STR: put(f.key, u8_of((const C *)(base + f.off), f.arg)); break;
        case F_IP4: if (inet_ntop(AF_INET, base + f.off, ip, sizeof ip)) put(f.key, ip); break;
        case F_IP6: if (inet_ntop(AF_INET6, base + f.off, ip, sizeof ip)) put(f.key, ip); break;
        case F_GUID:   /* Windows assigns the GUID (a program's is not used); also to an entry a program wrote without */
            if (fresh || !pbk::get(l, pbk::entry_block(l), f.key)) put(f.key, new_guid());
            break;
        case F_FLAG: case F_FLAG2: memcpy(&d, base + f.off, 4); put(f.key, dec((d & f.arg) ? f.on : f.off_v)); break;
        case F_SPECIAL:
            switch (f.arg) {
            case SP_TYPE: {
                DWORD t = s > offsetof(rasentry<C>, dwType) ? e->dwType : u8_of(e->szDeviceType, MAX_DEVTYPE + 1) == "vpn" ? 2 : 1;
                put(f.key, dec(t));
                break;
            }
            case SP_UID: if (fresh || !pbk::get(l, pbk::entry_block(l), f.key)) put(f.key, dec(random_dword())); break;
            case SP_BASEPROTO: put(f.key, e->dwFramingProtocol == 2 ? "2" : e->dwFramingProtocol == 4 ? "3" : "1"); break;
            case SP_EXCLUDED: put(f.key, dec(~e->dwfNetProtocols & net_mask<C>(s))); break;
            case SP_ENCRYPTION: {
                DWORD et = s > offsetof(rasentry<C>, dwType) ? e->dwEncryptionType : (e->dwfOptions & EO_DataEncryption) ? 1 : 3;
                put(f.key, et == 0 ? "0" : et == 1 ? "256" : et == 2 ? "512" : "8");
                break;
            }
            case SP_SHARED: put(f.key, (e->dwfOptions & EO_SharedPhone) || (opt2 & EO2_SharePhone) ? "1" : "0"); break;
            case SP_PREFDEVICE: put(f.key, u8_of(e->szDeviceName, MAX_DEVNAME + 1)); break;
            case SP_AUTH: {
                DWORD ar = 0, old = 0;
                for (const auto &a : auth_bits) if (e->dwfOptions & a.eo) ar |= a.ar;
                if (e->dwfOptions & EO_MsEncryptedPw) {
                    ar &= ~(DWORD)(AR_PLAIN | AR_CHAP);
                    if (!ar) ar = AR_MSCHAP | AR_MSCHAP2;
                } else if (e->dwfOptions & EO_EncryptedPw) {
                    ar &= ~(DWORD)AR_PLAIN;
                    if (!ar) ar = AR_CHAP | AR_MSCHAP | AR_MSCHAP2;
                }
                num(pbk::get(l, pbk::entry_block(l), f.key), &old);
                put(f.key, dec(ar | (old & ~AR_KNOWN)));
                break;
            }
            case SP_DNSFLAGS:
                if (s > offsetof(rasentry<C>, dwfOptions2))
                    put(f.key, dec(((opt2 & EO2_RegisterDns) ? 1 : 0) | ((opt2 & EO2_DnsSuffixRegistration) ? 2 : 0)));
                break;
            case SP_MORE: case SP_MORE2: {
                if (f.arg == SP_MORE2 && s <= offsetof(rasentry<C>, dwfOptions2)) break;
                DWORD v = (f.arg == SP_MORE ? e->dwfOptions : opt2) & ~mapped_options<C>(f.arg == SP_MORE2);
                if (v || pbk::get(l, pbk::entry_block(l), f.key)) put(f.key, dec(v));
                break;
            }
            }
            break;
        }
    }
    if (fresh) {
        l.push_back({ "NETCOMPONENTS", "" });
        l.push_back({ "ms_msclient", (opt2 & EO2_SecureMsClient) ? "0" : "1" });
        l.push_back({ "ms_server", (opt2 & EO2_SecureFilePrint) ? "0" : "1" });
    }
    link_info lk;
    lk.dev_type = u8_of(e->szDeviceType, MAX_DEVTYPE + 1);
    lk.dev_name = u8_of(e->szDeviceName, MAX_DEVNAME + 1);
    phone p;
    p.number = u8_of(e->szLocalPhoneNumber, MAX_PHONE + 1);
    p.area = u8_of(e->szAreaCode, MAX_AREA + 1);
    p.country_code = e->dwCountryCode;
    p.country_id = e->dwCountryID;
    p.rules = e->dwfOptions & EO_CountryCodes;
    lk.phones.push_back(p);
    for (const std::string &a : alts) { p.number = a; lk.phones.push_back(p); }
    write_link(l, 0, lk);
    /* the after-dial script and terminal: keys of the link before its DEVICE= block */
    auto link_head = [&](const char *k, const std::string &v) {
        pbk::span lb = pbk::link_block(l, 0);
        pbk::set(l, { lb.b, pbk::device_block(l, lb).b }, k, v);
    };
    std::string script = u8_of(e->szScript, MAX_PATH_);
    link_head("Terminal", (e->dwfOptions & EO_TerminalAfter) ? "1" : "0");
    link_head("Script", script.empty() ? "0" : "1");
    link_head("Name", script);
    link_head("CustomScript", (e->dwfOptions & EO_CustomScript) ? "1" : "0");
    std::string ty = u8_of(e->szDeviceType, MAX_DEVTYPE + 1);
    bool x25_dev = !strcasecmp(ty.c_str(), "x25") || !strcasecmp(ty.c_str(), "pad");
    const std::pair<const char *, std::string> x25[] = {
        { "X25Pad", u8_of(e->szX25PadType, MAX_PAD + 1) }, { "X25Address", u8_of(e->szX25Address, MAX_X25 + 1) },
        { "Facilities", u8_of(e->szX25Facilities, MAX_X25 + 1) }, { "UserData", u8_of(e->szX25UserData, MAX_X25 + 1) },
    };
    for (size_t i = 0; i < 4; i++) {   /* X.25 devices' keys follow DEVICE=; kept up to date where a file has them */
        pbk::span dev = pbk::device_block(l, pbk::link_block(l, 0));
        if (pbk::get(l, dev, x25[i].first)) pbk::set(l, dev, x25[i].first, x25[i].second);
        else if (x25_dev) l.insert(l.begin() + (ptrdiff_t)(dev.b + 1 + i < dev.e ? dev.b + 1 + i : dev.e), pbk::line{ x25[i].first, x25[i].second });
    }
    pbk::span dev = pbk::device_block(l, pbk::link_block(l, 0));
    pbk::set(l, dev, "PromoteAlternates", (e->dwfOptions & EO_PromoteAlternates) ? "1" : "0");
    dev = pbk::device_block(l, pbk::link_block(l, 0));
    if (!pbk::get(l, dev, "TryNextAlternateOnFail")) pbk::set(l, dev, "TryNextAlternateOnFail", "1");
}

/* ---- finding entries ---- */
/* the phonebooks a path names, read; a named one must be a file (the system's may be missing: empty) */
DWORD open_books(const WCHAR *book, std::vector<pbk::file> *out)
{
    if (DWORD r = pbk::books(book, out)) return r;
    for (pbk::file &f : *out) {
        if (DWORD r = pbk::load(f)) return r;
        if (!f.exists && !f.is_default) {
            /* Win11 26100 (sweep103 s103_mprapi_ras op 7/9): a nonexistent .pbk in an existing
             * directory is treated as an empty phonebook; a missing parent directory fails with 621. */
            size_t sl = f.unix_path.find_last_of('/');
            std::string parent = (sl == 0) ? "/" : (sl == std::string::npos ? std::string() : f.unix_path.substr(0, sl));
            struct stat st;
            if (parent.empty() || stat(parent.c_str(), &st) != 0 || !S_ISDIR(st.st_mode))
                return ERROR_CANNOT_OPEN_PHONEBOOK;
        }
    }
    return 0;
}
struct found {
    std::vector<pbk::file> books;
    int book = -1, sec = -1;
    pbk::file &f() { return books[(size_t)book]; }
    std::vector<pbk::line> lines() const { return books[(size_t)book].read_lines(sec); }
};
/* the entry (NULL phonebook: the all-users one first, then the user's) */
DWORD find_entry(const WCHAR *book, const WCHAR *name, found *o)
{
    if (DWORD r = open_books(book, &o->books)) return r;
    if (!name || !*name) return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
    for (size_t i = 0; i < o->books.size(); i++) {
        int s = o->books[i].find(name);
        if (s >= 0) { o->book = (int)i; o->sec = s; return 0; }
    }
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}
/* changes the entry under its phonebook's lock, looked up again there (another process may have changed it) */
template <typename F> DWORD change_entry(const WCHAR *book, const WCHAR *name, F &&fn)
{
    found e;
    if (DWORD r = find_entry(book, name, &e)) return r;
    bool written = false;
    ras_local_write_begin(e.f().unix_path);
    DWORD r = pbk::modify(e.f(), false, [&](pbk::file &f) -> DWORD {
        int s = f.find(name);
        if (s < 0) return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
        DWORD fr = fn(f, s);
        if (!fr && f.changed()) written = true;
        return fr;
    });
    ras_local_write_end(e.f().unix_path, !r && written);
    return r;
}
DWORD uid_of(const std::vector<pbk::line> &l)
{
    DWORD u = 0;
    num(pbk::get(l, pbk::entry_block(l), "DialParamsUID"), &u);
    return u;
}
/* changes what is saved for an entry (all: the all-users record) under its phonebook's lock, so that writers in
 * other processes do not lose each other's changes; an entry without a DialParamsUID (a phonebook a program wrote)
 * gets one */
template <typename F> DWORD update_secret(const WCHAR *book, const WCHAR *name, bool all, F &&fn)
{
    DWORD made = 0;
    DWORD r = change_entry(book, name, [&](pbk::file &f, int s) -> DWORD {
        DWORD uid = uid_of(f.read_lines(s));
        if (!uid) {
            uid = made = random_dword();
            std::vector<pbk::line> &l = f.lines(s);
            pbk::set(l, pbk::entry_block(l), "DialParamsUID", dec(uid));
        }
        pbk::secret sec;
        pbk::secret_get(all, uid, &sec);
        fn(sec);
        return pbk::secret_put(all, uid, sec);
    });
    if (r && made) pbk::secret_put(all, made, pbk::secret());   /* the new DialParamsUID was not written: no record */
    return r;
}
/* a program's password or key as UTF-16 (dst's old text wiped); no copy on the way is freed unwiped */
template <typename C> void take_secret(std::u16string &dst, const C *src, size_t cap)
{
    pbk::wipe(dst);
    dst.clear();
    size_t n = 0;
    while (n < cap && src[n]) n++;
    if constexpr (sizeof(C) == 2) {
        if (n && tt::try_str_reset_resize(dst, n))
            memcpy(&dst[0], src, n * sizeof(char16_t));
    } else if (n) {
        (void)tt_acp_to_u16((const char *)src, n, dst);
    }
}
/* the text RasGet* gives instead of a saved password, given back: keep the saved one */
template <typename C> bool is_pw_handle(const C *s, size_t cap)
{
    size_t n = sizeof PW_HANDLE / sizeof PW_HANDLE[0];
    if (cap < n) return false;
    for (size_t i = 0; i < n; i++)
        if ((DWORD)(sizeof(C) == 1 ? (unsigned char)s[i] : s[i]) != PW_HANDLE[i]) return false;
    return true;
}
} // namespace

/* ---- enumeration, connection state ---- */
template <typename C> static DWORD enum_conns(rasconn<C> *buf, DWORD *cb, DWORD *count)
{
    if (!cb || !count || !writable(cb, sizeof *cb) || !writable(count, sizeof *count)) return ERROR_INVALID_PARAMETER;
    DWORD in_cb = *cb;
    DWORD esz = (DWORD)sizeof(rasconn<C>);
    if (buf) {
        if (!readable(buf, sizeof(DWORD))) return ERROR_INVALID_SIZE;
        esz = buf->dwSize;
        if (!conn_size<C>(esz) || in_cb < esz) return ERROR_INVALID_SIZE;
    }
    std::vector<ras_active_conn> snap;
    {
        tt::SysvScopedLock lk(ras_conn_lock);
        snap = ras_conns;
    }
    DWORD n = (DWORD)snap.size();
    if (!n) {
        *cb = 0;
        *count = 0;
        return 0;
    }
    uint64_t need64 = (uint64_t)n * (uint64_t)esz;
    if (need64 > 0xFFFFFFFFu) return ERROR_NOT_ENOUGH_MEMORY;
    DWORD need = (DWORD)need64;
    if (!buf || in_cb < need) {
        *cb = need;
        *count = n;
        return ERROR_BUFFER_TOO_SMALL;
    }
    if (!writable(buf, need)) return ERROR_INVALID_PARAMETER;
    for (DWORD i = 0; i < n; i++) {
        auto *dst = (rasconn<C> *)((BYTE *)buf + (size_t)i * esz);
        memset(dst, 0, esz);
        dst->dwSize = esz;
        dst->hrasconn = snap[i].handle;
        copy_wstr_to(dst->szEntryName, MAX_ENTRY + 1, snap[i].entry_name);
        copy_wstr_to(dst->szDeviceType, MAX_DEVTYPE + 1, snap[i].device_type);
        copy_wstr_to(dst->szDeviceName, MAX_DEVNAME + 1, snap[i].device_name);
    }
    *cb = need;
    *count = n;
    return 0;
}
static WINAPI DWORD tt_RasEnumConnectionsW(rasconn<WCHAR> *c, DWORD *cb, DWORD *n) { return enum_conns(c, cb, n); }
[[gnu::noinline]] static WINAPI DWORD tt_RasEnumConnectionsA(rasconn<char> *c, DWORD *cb, DWORD *n) { return enum_conns(c, cb, n); }
/* Win11 26100 rasapi32!RasEnumEntriesW (p8s6 m_ras_pbk): double-NUL (\0\0) terminates the phonebook stream
 * and each enumerated entry requires a MEDIA= link with a Port= line and a DEVICE= line naming a valid RAS
 * device type (empty DEVICE= is also accepted since RasSetEntryPropertiesW writes it when szDeviceType is unset). */
static bool is_valid_pbk_device_type(const char *s, size_t n)
{
    if (n == 0) return true;
    static const char *const kTypes[] = {
        "modem", "isdn", "x25", "vpn", "pad", "switch", "serial", "null",
        "pppoe", "generic", "atm", "frame", "sonet", "sw56", "irda", "parallel",
    };
    for (const char *t : kTypes) {
        size_t tl = strlen(t);
        if (tl == n && !strncasecmp(s, t, n)) return true;
    }
    return false;
}

static size_t pbk_double_nul_end(const std::string &bytes)
{
    const char *p = bytes.data();
    size_t n = bytes.size();
    for (size_t i = 0; i + 1 < n; i++) {
        if (p[i] == '\0' && p[i + 1] == '\0') return i;
    }
    return n;
}

static bool pbk_section_enumerable(const pbk::file &f, size_t idx, size_t eof_off)
{
    const pbk::section &s = f.secs[idx];
    if (s.gone || s.name_len == 0) return false;
    if ((size_t)s.off >= eof_off || (size_t)s.name_off + (size_t)s.name_len > eof_off) return false;
    size_t sec_end = (size_t)s.off + (size_t)s.len;
    if (sec_end > eof_off) sec_end = eof_off;
    const char *base = f.bytes.data();
    const char *p = base + s.off, *end = base + sec_end;
    const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
    if (!nl) return false;
    p = nl + 1;
    bool in_media = false, has_port = false, has_dev = false;
    while (p < end) {
        nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        const char *le = nl ? nl : end;
        const char *eq = (const char *)memchr(p, '=', (size_t)(le - p));
        if (eq) {
            const char *kb = p, *ke = eq;
            while (kb < ke && (*kb == ' ' || *kb == '\t')) kb++;
            while (ke > kb && (ke[-1] == ' ' || ke[-1] == '\t' || ke[-1] == '\r')) ke--;
            size_t kl = (size_t)(ke - kb);
            const char *vb = eq + 1, *ve = le;
            while (vb < ve && (*vb == ' ' || *vb == '\t')) vb++;
            while (ve > vb && (ve[-1] == ' ' || ve[-1] == '\t' || ve[-1] == '\r')) ve--;
            size_t vl = (size_t)(ve - vb);
            if (kl == 5 && !memcmp(kb, "MEDIA", 5)) {
                if (in_media && has_port && has_dev) return true;
                in_media = true;
                has_port = false;
                has_dev = false;
            } else if (kl == 13 && !memcmp(kb, "NETCOMPONENTS", 13)) {
                if (in_media && has_port && has_dev) return true;
                in_media = false;
                has_port = false;
                has_dev = false;
            } else if (in_media) {
                if (kl == 4 && !strncasecmp(kb, "Port", 4)) {
                    has_port = true;
                } else if (kl == 6 && !memcmp(kb, "DEVICE", 6) && is_valid_pbk_device_type(vb, vl)) {
                    has_dev = true;
                }
            }
        }
        p = nl ? nl + 1 : end;
    }
    return in_media && has_port && has_dev;
}

/* the entries of the phonebook named (NULL: the all-users one, then the user's), in file order */
template <typename C> static DWORD enum_entries(const C *reserved, const C *book, rasentryname<C> *e, DWORD *cb, DWORD *n)
{
    if (reserved) return ERROR_NOT_SUPPORTED;
    if (!cb || !n || !writable(cb, sizeof *cb) || !writable(n, sizeof *n)) return ERROR_INVALID_PARAMETER;
    DWORD in_cb = *cb;
    DWORD esz = (DWORD)sizeof *e;
    if (e) {
        if (!readable(e, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
        esz = e->dwSize;
        if (!entry_size<C>(esz) || in_cb < sizeof(DWORD)) return ERROR_INVALID_SIZE;
    }
    wstr wb(book);
    if (wb.invalid) return wb.err();
    std::vector<pbk::file> books;
    if (DWORD r = open_books(wb, &books)) return r;
    struct item { const pbk::file *f; std::u16string name; };
    std::vector<item> all;
    for (const pbk::file &f : books) {
        size_t eof_off = pbk_double_nul_end(f.bytes);
        for (size_t i = 0; i < f.secs.size(); i++) {
            if (!pbk_section_enumerable(f, i, eof_off)) continue;
            all.push_back({ &f, f.name((int)i) });
        }
    }
    uint64_t need = (uint64_t)esz * all.size();
    if (need > 0xFFFFFFFFu) return ERROR_NOT_ENOUGH_MEMORY;
    if (all.empty()) { *cb = 0; *n = 0; return 0; }
    if (!e || in_cb < need) { *cb = (DWORD)need; *n = (DWORD)all.size(); return ERROR_BUFFER_TOO_SMALL; }
    if (!writable(e, (size_t)need)) return ERROR_INVALID_PARAMETER;
    for (size_t i = 0; i < all.size(); i++) {
        auto *d = (rasentryname<C> *)((BYTE *)e + i * esz);
        memset(d, 0, esz);
        d->dwSize = esz;
        put_field(d->szEntryName, MAX_ENTRY + 1, u8s(all[i].name));
        if (esz > offsetof(rasentryname<C>, dwFlags)) {
            d->dwFlags = all[i].f->all_users ? 1 /* REN_AllUsers */ : 0 /* REN_User */;
            put_field(d->szPhonebookPath, MAX_PATH_ + 1, u8s(all[i].f->path));
        }
    }
    *cb = (DWORD)need;
    *n = (DWORD)all.size();
    return 0;
}
static WINAPI DWORD tt_RasEnumEntriesW(const WCHAR *reserved, const WCHAR *book, rasentryname<WCHAR> *e, DWORD *cb, DWORD *n) { return enum_entries(reserved, book, e, cb, n); }
static WINAPI DWORD tt_RasEnumEntriesA(const char *reserved, const char *book, rasentryname<char> *e, DWORD *cb, DWORD *n) { return enum_entries(reserved, book, e, cb, n); }
/* Win11 ships built-in WAN Miniport virtual RAS devices (sweep103 s103_mprapi_ras op 8). */
template <typename C> static DWORD enum_devices(rasdevinfo<C> *d, DWORD *cb, DWORD *n)
{
    static const struct { const WCHAR *type; const WCHAR *name; } kDevs[] = {
        { (const WCHAR *)u"vpn",   (const WCHAR *)u"WAN Miniport (SSTP)" },
        { (const WCHAR *)u"vpn",   (const WCHAR *)u"WAN Miniport (IKEv2)" },
        { (const WCHAR *)u"vpn",   (const WCHAR *)u"WAN Miniport (L2TP)" },
        { (const WCHAR *)u"vpn",   (const WCHAR *)u"WAN Miniport (PPTP)" },
        { (const WCHAR *)u"pppoe", (const WCHAR *)u"WAN Miniport (PPPOE)" },
        { (const WCHAR *)u"vpn",   (const WCHAR *)u"WAN Miniport (IP)" },
    };
    constexpr DWORD kCount = (DWORD)(sizeof(kDevs) / sizeof(kDevs[0]));
    if (!cb || !n || !writable(cb, sizeof *cb) || !writable(n, sizeof *n)) return ERROR_INVALID_PARAMETER;
    tt_rpc_server_start();   /* also when the buffer is too small */
    DWORD in_cb = *cb;
    if (d) {
        if (!readable(d, sizeof(DWORD))) return ERROR_INVALID_SIZE;
        DWORD dsz = d->dwSize;
        if (dsz != sizeof *d || in_cb < sizeof *d) return ERROR_INVALID_SIZE;
    }
    DWORD need = kCount * (DWORD)sizeof(*d);
    if (!d || in_cb < need) { *cb = need; *n = kCount; return ERROR_BUFFER_TOO_SMALL; }
    if (!writable(d, need)) return ERROR_INVALID_PARAMETER;
    for (DWORD i = 0; i < kCount; i++) {
        memset(&d[i], 0, sizeof(d[i]));
        d[i].dwSize = sizeof(d[i]);
        copy_wstr_to(d[i].szDeviceType, MAX_DEVTYPE + 1, kDevs[i].type);
        copy_wstr_to(d[i].szDeviceName, MAX_DEVNAME + 1, kDevs[i].name);
    }
    *cb = need; *n = kCount;
    return 0;
}
static WINAPI DWORD tt_RasEnumDevicesW(rasdevinfo<WCHAR> *d, DWORD *cb, DWORD *n) { return enum_devices(d, cb, n); }
static WINAPI DWORD tt_RasEnumDevicesA(rasdevinfo<char> *d, DWORD *cb, DWORD *n) { return enum_devices(d, cb, n); }
/* look up connection status in the active RAS connection table */
template <typename C> static DWORD conn_status(HANDLE h, rasconnstatus<C> *s)
{
    if (!h) return ERROR_INVALID_HANDLE;
    if (!s || !readable(s, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD sz = s->dwSize;
    if (!status_size<C>(sz)) return ERROR_INVALID_SIZE;
    if (!writable(s, sz)) return ERROR_INVALID_PARAMETER;
    if (h == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    ras_active_conn rec = {};
    bool found = false;
    {
        tt::SysvScopedLock lk(ras_conn_lock);
        for (const auto &c : ras_conns) {
            if (c.handle == h) {
                rec = c;
                found = true;
                break;
            }
        }
    }
    if (!found) return ERROR_INVALID_HANDLE;
    memset(s, 0, sz);
    s->dwSize = sz;
    s->rasconnstate = rec.state;
    s->dwError = rec.err;
    copy_wstr_to(s->szDeviceType, MAX_DEVTYPE + 1, rec.device_type);
    copy_wstr_to(s->szDeviceName, MAX_DEVNAME + 1, rec.device_name);
    if (sz >= offsetof(rasconnstatus<C>, szPhoneNumber) + sizeof(s->szPhoneNumber))
        copy_wstr_to(s->szPhoneNumber, MAX_PHONE + 1, rec.phone_number);
    return 0;
}
static WINAPI DWORD tt_RasGetConnectStatusW(HANDLE h, rasconnstatus<WCHAR> *s) { return conn_status(h, s); }
static WINAPI DWORD tt_RasGetConnectStatusA(HANDLE h, rasconnstatus<char> *s) { return conn_status(h, s); }
static WINAPI DWORD tt_RasHangUpW(HANDLE h) { return ras_hangup(h); }
static WINAPI DWORD tt_RasHangUpA(HANDLE h) { return ras_hangup(h); }
static WINAPI DWORD tt_RasGetConnectionStatistics(HANDLE h, ras_stats *s)
{
    (void)h;
    if (!s || !readable(s, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return s->dwSize != sizeof *s ? ERROR_INVALID_SIZE : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_RasGetLinkStatistics(HANDLE h, DWORD sub, ras_stats *s) { (void)sub; return tt_RasGetConnectionStatistics(h, s); }
static WINAPI DWORD tt_RasGetProjectionInfoW(HANDLE h, DWORD proj, void *buf, DWORD *cb)
{
    if (!h) return ERROR_INVALID_HANDLE;
    if (!cb || !writable(cb, sizeof *cb)) return ERROR_INVALID_PARAMETER;
    DWORD need = 0;
    if (!tt_peek_copy(&need, cb, sizeof need)) return ERROR_INVALID_PARAMETER;
    if (buf && need == 0) return ERROR_INVALID_SIZE;
    if (proj != 0x8021u && proj != 0x803Fu && proj != 0x802Bu && proj != 0x8057u && proj != 0xC021u && proj != 0x8029u)
        return ERROR_INVALID_PARAMETER;
    return ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_RasGetProjectionInfoA(HANDLE h, DWORD proj, void *buf, DWORD *cb) { return tt_RasGetProjectionInfoW(h, proj, buf, cb); }
static WINAPI DWORD tt_RasGetProjectionInfoEx(HANDLE h, void *buf, DWORD *cb) { (void)h; (void)buf; return cb ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER; }
static WINAPI DWORD tt_RasGetSubEntryHandleW(HANDLE h, DWORD sub, HANDLE *out) { (void)h; (void)sub; return out ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER; }
static WINAPI DWORD tt_RasGetSubEntryHandleA(HANDLE h, DWORD sub, HANDLE *out) { return tt_RasGetSubEntryHandleW(h, sub, out); }
/* INVALID_HANDLE_VALUE: global notification for any connection created/ended; otherwise look up active handle in
 * ras_conns and record its notification event/flags. RASCN_BandwidthAdded/Removed require a specific connection. */
static DWORD notification(HANDLE conn, HANDLE event, DWORD flags)
{
    if (!conn) return ERROR_INVALID_HANDLE;
    if (!event || !flags || (flags & ~0x7Fu)) return ERROR_INVALID_PARAMETER;
    if (conn == INVALID_HANDLE_VALUE) {
        if (flags & 0xCu /* RASCN_BandwidthAdded | RASCN_BandwidthRemoved */) return ERROR_INVALID_PARAMETER;
        pthread_mutex_lock(&ras_conn_lock);
        ras_global_notify_event = event;
        ras_global_notify_flags = flags;
        pthread_mutex_unlock(&ras_conn_lock);
        return 0;
    }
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
    if (!out || !p || !tt_mem_writable(out, sizeof *out) || !tt_mem_readable(p, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    DWORD sz = 0;
    if (!tt_peek_copy(&sz, &p->dwSize, sizeof sz)) return ERROR_INVALID_PARAMETER;
    if (!dialparams_size<C>(sz)) return ERROR_INVALID_SIZE;
    if (!tt_mem_readable(p, sz)) return ERROR_INVALID_PARAMETER;
    C entry_buf[MAX_ENTRY + 1] = {};
    if (!tt_peek_copy(entry_buf, p->szEntryName, sizeof entry_buf)) return ERROR_INVALID_PARAMETER;
    *out = nullptr;   /* nothing to hang up: the connection never started */
    wstr wb(book);
    if (wb.invalid) return wb.err();
    if (DWORD r = book_check(wb)) return r;
    /* a named entry is looked up in the phonebook; then (and for "", which dials szPhoneNumber) a device of its type is
     * opened, and there is none */
    if (entry_buf[0]) {
        std::vector<WCHAR> name = c_of<WCHAR>(u8_of(entry_buf, MAX_ENTRY + 1));
        name.push_back(0);
        found f;
        if (DWORD r = find_entry(wb, name.data(), &f)) return r;
    }
    return ERROR_PORT_NOT_AVAILABLE;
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

/* ---- phonebook entries ---- */
/* the default entry (NULL or ""): the settings a new phone entry starts with */
template <typename C> static DWORD get_entry_props(const C *book, const C *entry, rasentry<C> *e, DWORD *cb, BYTE *dev, DWORD *devcb)
{
    (void)dev;
    if (!cb || !writable(cb, sizeof *cb) || (devcb && !writable(devcb, sizeof *devcb))) return ERROR_INVALID_PARAMETER;
    wstr wb(book), we(entry);
    if (wb.invalid || we.invalid) return wstr_err(wb, we);
    if (book && wb.w && !*wb.w) return ERROR_CANNOT_OPEN_PHONEBOOK;
    DWORD s = 0;
    if (e) {
        if (*cb < sizeof(DWORD)) return ERROR_INVALID_SIZE;
        if (!readable(e, sizeof(DWORD))) return ERROR_BUFFER_INVALID;
        s = e->dwSize;
        if (!rasentry_size<C>(s)) return ERROR_INVALID_SIZE;
    }
    std::vector<pbk::line> lines;
    std::vector<std::string> alts;
    bool named = we.w && *we.w;
    if (named) {
        found f;
        if (DWORD r = find_entry(wb, we, &f)) return r;
        lines = f.lines();
        std::vector<phone> ph = read_link(lines, 0).phones;
        for (size_t i = 1; i < ph.size(); i++) alts.push_back(ph[i].number);
    } else if (DWORD r = book_check(wb)) return r;
    if (devcb) *devcb = 0;   /* no TAPI device configuration */
    size_t extra = alternates_size<C>(alts);
    if (!e) { *cb = (DWORD)(sizeof *e + extra); return ERROR_BUFFER_TOO_SMALL; }
    if (*cb < s + extra) { *cb = (DWORD)(s + extra); return ERROR_BUFFER_TOO_SMALL; }
    if (!writable(e, s + extra)) return ERROR_BUFFER_INVALID;
    if (named) entry_from_lines(lines, e, s);
    else entry_defaults(e, s);
    if (extra) { e->dwAlternateOffset = s; write_alternates<C>((BYTE *)e + s, alts); }
    *cb = (DWORD)(s + extra);
    return 0;
}
static WINAPI DWORD tt_RasGetEntryPropertiesW(const WCHAR *book, const WCHAR *entry, rasentry<WCHAR> *e, DWORD *cb, BYTE *dev, DWORD *devcb) { return get_entry_props(book, entry, e, cb, dev, devcb); }
static WINAPI DWORD tt_RasGetEntryPropertiesA(const char *book, const char *entry, rasentry<char> *e, DWORD *cb, BYTE *dev, DWORD *devcb) { return get_entry_props(book, entry, e, cb, dev, devcb); }
/* creates the entry (NULL phonebook: in the all-users one, unless the user's has it) or changes it */
template <typename C> static DWORD set_entry_props(const C *book, const C *entry, rasentry<C> *e, DWORD cb)
{
    if (!entry) return ERROR_INVALID_PARAMETER;
    if (!e || !readable(e, sizeof(DWORD))) return ERROR_BUFFER_INVALID;
    DWORD s = e->dwSize;
    if (!rasentry_size<C>(s)) return ERROR_INVALID_SIZE;
    if (cb < s) return ERROR_BUFFER_TOO_SMALL;
    if (!readable(e, cb)) return ERROR_BUFFER_INVALID;
    wstr wb(book), we(entry);
    if (wb.invalid || we.invalid) return wstr_err(wb, we);
    std::vector<pbk::file> books;
    if (DWORD r = pbk::books(wb, &books)) return r;
    if (!name_valid(we)) return ERROR_INVALID_NAME;
    if (s > offsetof(rasentry<C>, dwType) && (e->dwType < 1 || e->dwType > 5)) return ERROR_INVALID_PARAMETER;   /* RASET_* */
    std::vector<std::string> alts;
    if (!read_alternates<C>((const BYTE *)e, e->dwAlternateOffset, cb, &alts)) return ERROR_INVALID_PARAMETER;
    if (!entry_clean(e, s) || !clean(alts)) return ERROR_INVALID_PARAMETER;
    size_t target = 0;
    for (size_t i = 0; i < books.size(); i++)
        if (!pbk::load(books[i]) && books[i].find(we) >= 0) { target = i; break; }
    bool written = false;
    ras_local_write_begin(books[target].unix_path);
    DWORD r = pbk::modify(books[target], true, [&](pbk::file &f) -> DWORD {
        int sec = f.find(we);
        if (sec < 0) {
            entry_to_lines(f.lines(f.add(we)), e, s, alts, true);
            written = true;
            return 0;
        }
        std::vector<pbk::line> &l = f.lines(sec);
        written = true;
        if (s == sizeof(rasentry<C>)) {
            entry_to_lines(l, e, s, alts, false);
            return 0;
        }
        /* an older, smaller RASENTRY changes what it has fields and flags for; the rest stays as the file has it */
        std::unique_ptr<rasentry<C>> full(new (std::nothrow) rasentry<C>());
        if (!full) return ERROR_NOT_ENOUGH_MEMORY;
        entry_from_lines(l, full.get(), sizeof *full);
        DWORD old_opts = full->dwfOptions, old_nets = full->dwfNetProtocols;
        memcpy(full.get(), e, s);
        full->dwSize = sizeof *full;
        DWORD own = s > offsetof(rasentry<C>, dwType) ? ~0u : s > offsetof(rasentry<C>, dwSubEntries) ? 0x1FFFFu : 0xFFFFu;
        full->dwfOptions = (e->dwfOptions & own) | (old_opts & ~own);
        DWORD nets = net_mask<C>(s);
        full->dwfNetProtocols = (e->dwfNetProtocols & nets) | (old_nets & ~nets);
        /* a password-scheme flag it clears takes the protocols that would bring it back with it */
        DWORD cleared = old_opts & ~e->dwfOptions & own & (EO_EncryptedPw | EO_MsEncryptedPw);
        if (own != ~0u && (cleared & EO_EncryptedPw)) full->dwfOptions &= ~(DWORD)(EO_CHAP | EO_MsCHAP | EO_MsCHAP2 | EO_W95MsCHAP);
        else if (own != ~0u && (cleared & EO_MsEncryptedPw)) full->dwfOptions &= ~(DWORD)(EO_MsCHAP | EO_MsCHAP2 | EO_W95MsCHAP);
        if (s <= offsetof(rasentry<C>, dwType) && ((e->dwfOptions ^ old_opts) & EO_DataEncryption))
            full->dwEncryptionType = (e->dwfOptions & EO_DataEncryption) ? 1 /* ET_Require */ : 3 /* ET_Optional */;
        entry_to_lines(l, full.get(), sizeof *full, alts, false);
        return 0;
    });
    ras_local_write_end(books[target].unix_path, !r && written);
    return r;
}
static WINAPI DWORD tt_RasSetEntryPropertiesW(const WCHAR *book, const WCHAR *entry, rasentry<WCHAR> *e, DWORD cb, BYTE *dev, DWORD devcb) { (void)dev; (void)devcb; return set_entry_props(book, entry, e, cb); }
static WINAPI DWORD tt_RasSetEntryPropertiesA(const char *book, const char *entry, rasentry<char> *e, DWORD cb, BYTE *dev, DWORD devcb) { (void)dev; (void)devcb; return set_entry_props(book, entry, e, cb); }

/* dial parameters: the user's saved user name, domain, callback number and password (given back as PW_HANDLE) */
template <typename C> static DWORD entry_dial_params(const C *book, rasdialparams<C> *p, BOOL *pw, BOOL remove, bool set)
{
    if (!p || (!set && !pw) || !readable(p, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    wstr wb(book);
    if (wb.invalid) return wb.err();
    if (book && wb.w && !*wb.w) return ERROR_CANNOT_OPEN_PHONEBOOK;
    DWORD s = p->dwSize;
    if (!dialparams_size<C>(s)) return ERROR_INVALID_SIZE;
    if (!(set ? readable(p, s) : writable(p, s)) || (pw && !writable(pw, sizeof *pw))) return ERROR_INVALID_PARAMETER;
    std::string name8 = u8_of(p->szEntryName, MAX_ENTRY + 1);
    std::vector<WCHAR> name = c_of<WCHAR>(name8);
    name.push_back(0);
    if (set)
        return update_secret(wb, name.data(), false, [&](pbk::secret &sec) {
            sec.user = w16(u8_of(p->szUserName, UNLEN_ + 1));
            sec.domain = w16(u8_of(p->szDomain, DNLEN_ + 1));
            sec.callback = w16(u8_of(p->szCallbackNumber, MAX_PHONE + 1));
            sec.have |= pbk::S_USER | pbk::S_DOMAIN | pbk::S_CALLBACK;
            if (remove) { pbk::wipe(sec.password); sec.password.clear(); sec.have &= ~(DWORD)pbk::S_PASSWORD; }
            else if (!is_pw_handle(p->szPassword, PWLEN_ + 1)) { take_secret(sec.password, p->szPassword, PWLEN_ + 1); sec.have |= pbk::S_PASSWORD; }
        });
    found f;
    if (DWORD r = find_entry(wb, name.data(), &f)) return r;
    DWORD uid = uid_of(f.lines());
    pbk::secret sec;
    bool got = uid && (pbk::secret_get(false, uid, &sec) || (f.f().all_users && pbk::secret_get(true, uid, &sec)));
    BYTE *b = (BYTE *)p;
    size_t keep = offsetof(rasdialparams<C>, szPhoneNumber);
    memset(b + keep, 0, s - keep);   /* the entry name stays; szEncPassword is NULL */
    auto out = [](C *dst, size_t cap, const std::u16string &v) { put_field(dst, cap, u8s(v)); };
    if (got) {
        out(p->szUserName, UNLEN_ + 1, sec.user);
        out(p->szDomain, DNLEN_ + 1, sec.domain);
        out(p->szCallbackNumber, MAX_PHONE + 1, sec.callback);
        if (sec.have & pbk::S_PASSWORD) out(p->szPassword, PWLEN_ + 1, PW_HANDLE);
    }
    *pw = got && (sec.have & pbk::S_PASSWORD);
    return 0;
}
static WINAPI DWORD tt_RasGetEntryDialParamsW(const WCHAR *book, rasdialparams<WCHAR> *p, BOOL *pw) { return entry_dial_params(book, p, pw, FALSE, false); }
static WINAPI DWORD tt_RasGetEntryDialParamsA(const char *book, rasdialparams<char> *p, BOOL *pw) { return entry_dial_params(book, p, pw, FALSE, false); }
static WINAPI DWORD tt_RasSetEntryDialParamsW(const WCHAR *book, rasdialparams<WCHAR> *p, BOOL rm) { return entry_dial_params(book, p, nullptr, rm, true); }
static WINAPI DWORD tt_RasSetEntryDialParamsA(const char *book, rasdialparams<char> *p, BOOL rm) { return entry_dial_params(book, p, nullptr, rm, true); }

/* credentials: the user's (RASCM_DefaultCreds: every user's) user name, password and domain, and the entry's
 * pre-shared key (RASCM_PreSharedKey); passwords and keys are never returned, only PW_HANDLE */
enum : DWORD { CM_User = 1, CM_Password = 2, CM_Domain = 4, CM_Default = 8, CM_PSK = 0x10, CM_ServerPSK = 0x20, CM_DDMPSK = 0x40 };
template <typename C> static DWORD credentials(const C *book, const C *entry, rascredentials<C> *c, BOOL clear, bool set)
{
    if (!entry || !c || !(set ? readable(c, sizeof *c) : writable(c, sizeof *c))) return ERROR_INVALID_PARAMETER;
    if (c->dwSize != sizeof *c) return ERROR_INVALID_SIZE;
    wstr wb(book), we(entry);
    if (wb.invalid || we.invalid) return wstr_err(wb, we);
    DWORD mask = c->dwMask;
    if (mask & (CM_ServerPSK | CM_DDMPSK)) {   /* the keys of a RAS server and demand-dial router: none runs here */
        if (DWORD r = book_check(wb)) return r;
        return ERROR_INVALID_PARAMETER;
    }
    bool psk = mask & CM_PSK, all = (mask & CM_Default) || psk;   /* a pre-shared key belongs to the entry, not a user */
    if (!set) {   /* only what dwMask asks for; dwMask comes back as what was found */
        found f;
        if (DWORD r = find_entry(wb, we, &f)) return r;
        DWORD uid = uid_of(f.lines());
        pbk::secret sec;
        bool got = uid && pbk::secret_get(all, uid, &sec);
        memset(c->szUserName, 0, sizeof c->szUserName);
        memset(c->szPassword, 0, sizeof c->szPassword);
        memset(c->szDomain, 0, sizeof c->szDomain);
        DWORD out = 0;
        auto str = [](C *dst, size_t cap, const std::u16string &v) { put_field(dst, cap, u8s(v)); };
        if (psk) {
            if (got && (sec.have & pbk::S_PSK)) { str(c->szPassword, PWLEN_ + 1, PW_HANDLE); out = CM_PSK; }
        } else if (got) {
            if ((mask & CM_User) && (sec.have & pbk::S_USER)) { str(c->szUserName, UNLEN_ + 1, sec.user); out |= CM_User; }
            if ((mask & CM_Domain) && (sec.have & pbk::S_DOMAIN)) { str(c->szDomain, DNLEN_ + 1, sec.domain); out |= CM_Domain; }
            if ((mask & CM_Password) && (sec.have & pbk::S_PASSWORD)) { str(c->szPassword, PWLEN_ + 1, PW_HANDLE); out |= CM_Password; }
            if (out && (mask & CM_Default)) out |= CM_Default;
        }
        c->dwMask = out;
        return 0;
    }
    return update_secret(wb, we, all, [&](pbk::secret &sec) {
        auto take = [&](DWORD cm, int bit, std::u16string &dst, const C *src, size_t cap, bool is_pw) {
            if (!(mask & cm)) return;
            if (clear) { pbk::wipe(dst); dst.clear(); sec.have &= ~(DWORD)bit; }
            else if (!is_pw) { dst = w16(u8_of(src, cap)); sec.have |= (DWORD)bit; }
            else if (!is_pw_handle(src, cap)) { take_secret(dst, src, cap); sec.have |= (DWORD)bit; }
        };
        if (psk) take(CM_PSK, pbk::S_PSK, sec.psk, c->szPassword, PWLEN_ + 1, true);
        else {
            take(CM_User, pbk::S_USER, sec.user, c->szUserName, UNLEN_ + 1, false);
            take(CM_Password, pbk::S_PASSWORD, sec.password, c->szPassword, PWLEN_ + 1, true);
            take(CM_Domain, pbk::S_DOMAIN, sec.domain, c->szDomain, DNLEN_ + 1, false);
        }
    });
}
static WINAPI DWORD tt_RasGetCredentialsW(const WCHAR *book, const WCHAR *entry, rascredentials<WCHAR> *c) { return credentials(book, entry, c, FALSE, false); }
static WINAPI DWORD tt_RasGetCredentialsA(const char *book, const char *entry, rascredentials<char> *c) { return credentials(book, entry, c, FALSE, false); }
static WINAPI DWORD tt_RasSetCredentialsW(const WCHAR *book, const WCHAR *entry, rascredentials<WCHAR> *c, BOOL clear) { return credentials(book, entry, c, clear, true); }
static WINAPI DWORD tt_RasSetCredentialsA(const char *book, const char *entry, rascredentials<char> *c, BOOL clear) { return credentials(book, entry, c, clear, true); }

/* deleting an entry deletes what was saved for it */
static DWORD delete_entry(const wstr &book, const wstr &entry)
{
    if (book.invalid || entry.invalid || !entry.w) return wstr_err(book, entry);
    DWORD uid = 0;
    DWORD r = change_entry(book, entry, [&](pbk::file &f, int s) -> DWORD {
        uid = uid_of(f.read_lines(s));
        f.remove(s);
        return 0;
    });
    if (!r && uid) pbk::secret_drop(uid);
    return r;
}
static WINAPI DWORD tt_RasDeleteEntryW(const WCHAR *book, const WCHAR *entry) { return delete_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasDeleteEntryA(const char *book, const char *entry) { return delete_entry(wstr(book), wstr(entry)); }

/* subentries: the entry's links (MEDIA blocks), numbered from 1 */
template <typename C> struct rassubentry {
    DWORD dwSize, dwfFlags;
    C szDeviceType[MAX_DEVTYPE + 1], szDeviceName[MAX_DEVNAME + 1], szLocalPhoneNumber[MAX_PHONE + 1];
    DWORD dwAlternateOffset;
};
static DWORD delete_subentry(const wstr &book, const wstr &entry, DWORD sub)
{
    if (book.invalid || entry.invalid || !entry.w) return wstr_err(book, entry);
    return change_entry(book, entry, [&](pbk::file &f, int s) -> DWORD {
        std::vector<pbk::line> &l = f.lines(s);
        int n = pbk::link_count(l);
        if (!sub || n < 0 || (uint64_t)sub > (uint64_t)n) return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
        if (n == 1) return ERROR_INVALID_PARAMETER;   /* the entry's only device */
        pbk::span lk = pbk::link_block(l, (int)(sub - 1));
        l.erase(l.begin() + (ptrdiff_t)lk.b, l.begin() + (ptrdiff_t)lk.e);
        return 0;
    });
}
static WINAPI DWORD tt_RasDeleteSubEntryW(const WCHAR *book, const WCHAR *entry, DWORD sub) { return delete_subentry(wstr(book), wstr(entry), sub); }
static WINAPI DWORD tt_RasDeleteSubEntryA(const char *book, const char *entry, DWORD sub) { return delete_subentry(wstr(book), wstr(entry), sub); }
/* a new subentry is the one after the last */
template <typename C> static DWORD set_subentry_props(const C *book, const C *entry, DWORD sub, rassubentry<C> *p, DWORD cb)
{
    if (!entry || !p || !sub || !readable(p, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (p->dwSize != sizeof *p) return ERROR_INVALID_SIZE;
    if (cb < sizeof *p) return ERROR_BUFFER_TOO_SMALL;
    if (!readable(p, cb)) return ERROR_INVALID_PARAMETER;
    wstr wb(book), we(entry);
    if (wb.invalid || we.invalid) return wstr_err(wb, we);
    link_info lk;
    lk.dev_type = u8_of(p->szDeviceType, MAX_DEVTYPE + 1);
    lk.dev_name = u8_of(p->szDeviceName, MAX_DEVNAME + 1);
    std::vector<std::string> alts;
    if (!read_alternates<C>((const BYTE *)p, p->dwAlternateOffset, cb, &alts)) return ERROR_INVALID_PARAMETER;
    if (!clean(p->szDeviceType, MAX_DEVTYPE + 1) || !clean(p->szDeviceName, MAX_DEVNAME + 1) ||
        !clean(p->szLocalPhoneNumber, MAX_PHONE + 1) || !clean(alts))
        return ERROR_INVALID_PARAMETER;
    return change_entry(wb, we, [&](pbk::file &f, int s) -> DWORD {
        std::vector<pbk::line> &l = f.lines(s);
        int n = pbk::link_count(l);
        if (n < 0 || (uint64_t)sub > (uint64_t)n + 1u) return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
        phone ph = (uint64_t)sub <= (uint64_t)n ? (read_link(l, (int)(sub - 1)).phones.empty() ? phone() : read_link(l, (int)(sub - 1)).phones[0]) : phone();
        ph.number = u8_of(p->szLocalPhoneNumber, MAX_PHONE + 1);
        lk.phones.push_back(ph);
        for (const std::string &a : alts) { ph.number = a; lk.phones.push_back(ph); }
        write_link(l, (size_t)(sub - 1), lk);
        return 0;
    });
}
static WINAPI DWORD tt_RasSetSubEntryPropertiesW(const WCHAR *book, const WCHAR *entry, DWORD sub, rassubentry<WCHAR> *p, DWORD cb, BYTE *dev, DWORD devcb) { (void)dev; (void)devcb; return set_subentry_props(book, entry, sub, p, cb); }
static WINAPI DWORD tt_RasSetSubEntryPropertiesA(const char *book, const char *entry, DWORD sub, rassubentry<char> *p, DWORD cb, BYTE *dev, DWORD devcb) { (void)dev; (void)devcb; return set_subentry_props(book, entry, sub, p, cb); }
template <typename C> static DWORD get_subentry_props(const C *book, const C *entry, DWORD sub, rassubentry<C> *p, DWORD *cb, BYTE *dev, DWORD *devcb)
{
    (void)dev;
    if (!entry || !cb || !writable(cb, sizeof *cb) || (devcb && !writable(devcb, sizeof *devcb))) return ERROR_INVALID_PARAMETER;
    wstr wb(book), we(entry);
    if (wb.invalid || we.invalid || !*we.w) return wstr_err(wb, we);
    found f;
    if (DWORD r = find_entry(wb, we, &f)) return r;
    std::vector<pbk::line> l = f.lines();
    int n = pbk::link_count(l);
    if (!sub || n < 0 || (uint64_t)sub > (uint64_t)n) return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
    link_info lk = read_link(l, (int)(sub - 1));
    std::vector<std::string> alts;
    for (size_t i = 1; i < lk.phones.size(); i++) alts.push_back(lk.phones[i].number);
    size_t extra = alternates_size<C>(alts);
    if (devcb) *devcb = 0;
    if (!p) { *cb = (DWORD)(sizeof *p + extra); return ERROR_BUFFER_TOO_SMALL; }
    if (!readable(p, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (p->dwSize != sizeof *p) return ERROR_INVALID_SIZE;
    if (*cb < sizeof *p + extra) { *cb = (DWORD)(sizeof *p + extra); return ERROR_BUFFER_TOO_SMALL; }
    if (!writable(p, sizeof *p + extra)) return ERROR_INVALID_PARAMETER;
    memset(p, 0, sizeof *p);
    p->dwSize = sizeof *p;
    put_field(p->szDeviceType, MAX_DEVTYPE + 1, lk.dev_type);
    put_field(p->szDeviceName, MAX_DEVNAME + 1, lk.dev_name);
    if (!lk.phones.empty()) put_field(p->szLocalPhoneNumber, MAX_PHONE + 1, lk.phones[0].number);
    if (extra) { p->dwAlternateOffset = sizeof *p; write_alternates<C>((BYTE *)p + sizeof *p, alts); }
    *cb = (DWORD)(sizeof *p + extra);
    return 0;
}
static WINAPI DWORD tt_RasGetSubEntryPropertiesW(const WCHAR *b, const WCHAR *e, DWORD s, rassubentry<WCHAR> *p, DWORD *cbp, BYTE *d, DWORD *cbd) { return get_subentry_props(b, e, s, p, cbp, d, cbd); }
static WINAPI DWORD tt_RasGetSubEntryPropertiesA(const char *b, const char *e, DWORD s, rassubentry<char> *p, DWORD *cbp, BYTE *d, DWORD *cbd) { return get_subentry_props(b, e, s, p, cbp, d, cbd); }

/* custom authentication data: the entry's, in its phonebook (CustomAuthData, hexadecimal) */
static DWORD set_custom_auth(const wstr &book, const wstr &entry, const BYTE *data, DWORD cb)
{
    if (book.invalid || entry.invalid || !entry.w || !*entry.w || (cb && (!data || !readable(data, cb)))) return wstr_err(book, entry);
    std::string h;
    if (cb && !hex_try(data, cb, &h)) return ERROR_NOT_ENOUGH_MEMORY;
    return change_entry(book, entry, [&](pbk::file &f, int s) -> DWORD {
        std::vector<pbk::line> &l = f.lines(s);
        pbk::span eb = pbk::entry_block(l);
        l.erase(std::remove_if(l.begin() + (ptrdiff_t)eb.b, l.begin() + (ptrdiff_t)eb.e,
                               [](const pbk::line &ln) { return pbk::key_is(ln.key, "CustomAuthData"); }),
                l.begin() + (ptrdiff_t)eb.e);
        if (cb) pbk::set(l, pbk::entry_block(l), "CustomAuthData", h);
        return 0;
    });
}
static WINAPI DWORD tt_RasSetCustomAuthDataW(const WCHAR *book, const WCHAR *entry, BYTE *data, DWORD cb) { return set_custom_auth(wstr(book), wstr(entry), data, cb); }
static WINAPI DWORD tt_RasSetCustomAuthDataA(const char *book, const char *entry, BYTE *data, DWORD cb) { return set_custom_auth(wstr(book), wstr(entry), data, cb); }

static WINAPI DWORD tt_RasRenameEntryW(const WCHAR *book, const WCHAR *from, const WCHAR *to)
{
    if (!from || !to) return ERROR_INVALID_PARAMETER;
    wstr wb(book), wf(from);
    if (wb.invalid || wf.invalid) return wstr_err(wb, wf);
    if (DWORD r = book_check(wb)) return r;
    if (!name_valid(to)) return ERROR_INVALID_NAME;
    return change_entry(wb, wf, [&](pbk::file &f, int s) -> DWORD {
        int other = f.find(to);
        if (other >= 0 && other != s) return ERROR_ALREADY_EXISTS;
        f.rename(s, to);
        return 0;
    });
}
static WINAPI DWORD tt_RasRenameEntryA(const char *book, const char *from, const char *to)
{
    if (!from || !to) return ERROR_INVALID_PARAMETER;
    wstr wb(book), wf(from), wt(to);
    if (wb.invalid || wf.invalid) return wstr_err(wb, wf);
    if (DWORD r = book_check(wb)) return r;
    if (wt.invalid) return wt.err(ERROR_INVALID_NAME);
    return tt_RasRenameEntryW(wb, wf, wt);
}
/* a well-formed name no entry of the phonebook (NULL: of either system phonebook) has */
static WINAPI DWORD tt_RasValidateEntryNameW(const WCHAR *book, const WCHAR *entry)
{
    wstr wb(book), we(entry);
    if (wb.invalid) return wb.err();
    if (book && !*wb) { tt_set_last_error(ERROR_INVALID_NAME); return ERROR_CANNOT_OPEN_PHONEBOOK; }
    std::vector<pbk::file> books;
    if (DWORD r = open_books(wb, &books)) return r;
    if (!entry) return ERROR_INVALID_PARAMETER;
    if (we.invalid || !name_valid(we)) return we.err(ERROR_INVALID_NAME);
    for (const pbk::file &f : books)
        if (f.find(we) >= 0) return ERROR_ALREADY_EXISTS;
    return 0;
}
static WINAPI DWORD tt_RasValidateEntryNameA(const char *book, const char *entry)
{
    wstr wb(book), we(entry);
    if (wb.invalid) return wb.err();
    if (book && !*wb) { tt_set_last_error(ERROR_INVALID_NAME); return ERROR_CANNOT_OPEN_PHONEBOOK; }
    if (we.invalid) return we.err(ERROR_INVALID_NAME);
    return tt_RasValidateEntryNameW(wb, we);
}
/* the phonebook dialogs: Titania has no dial-up entry editor UI */
static WINAPI DWORD tt_RasCreatePhonebookEntryW(HANDLE hwnd, const WCHAR *book) { (void)hwnd; wstr wb(book); if (wb.invalid) return wb.err(); if (DWORD r = book_check(wb)) return r; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RasCreatePhonebookEntryA(HANDLE hwnd, const char *book) { (void)hwnd; wstr wb(book); if (wb.invalid) return wb.err(); if (DWORD r = book_check(wb)) return r; return ERROR_NOT_SUPPORTED; }
/* an operation Titania does not offer on an existing entry (the entry is looked up first, as Windows does) */
static DWORD unsupported_for_entry(const wstr &book, const wstr &entry)
{
    if (book.invalid || entry.invalid || !entry.w) return wstr_err(book, entry);
    found f;
    if (DWORD r = find_entry(book, entry, &f)) return r;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_RasEditPhonebookEntryW(HANDLE hwnd, const WCHAR *book, const WCHAR *entry) { (void)hwnd; return unsupported_for_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasEditPhonebookEntryA(HANDLE hwnd, const char *book, const char *entry) { (void)hwnd; return unsupported_for_entry(wstr(book), wstr(entry)); }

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
    DWORD saved_gle = tt_get_last_error();
    typedef DWORD (WINAPI *fm_t)(DWORD, const void *, DWORD, DWORD, WCHAR *, DWORD, void *);
    auto fm = (fm_t)RAS_BUILTIN("kernel32", "FormatMessageW");
    DWORD n = fm ? fm(0x1200 /* FROM_SYSTEM | IGNORE_INSERTS */, nullptr, code,
        0, w, 512, nullptr) : 0;
    tt_set_last_error(saved_gle);
    while (n && (w[n - 1] == '\r' || w[n - 1] == '\n' || w[n - 1] == ' ')) n--;
    w[n] = 0;
    return n != 0;
}
/* an unknown/zero code, NULL buffer or zero cBufSize: ERROR_INVALID_PARAMETER;
 * a small non-zero buffer: ERROR_INSUFFICIENT_BUFFER (W truncates into buf, A leaves buf untouched; Win11 26100). */
static WINAPI DWORD tt_RasGetErrorStringW(UINT code, WCHAR *buf, DWORD size)
{
    WCHAR w[512];
    if (!code || !buf || !size || !error_text(code, w)) return ERROR_INVALID_PARAMETER;
    size_t n = 0;
    while (w[n]) n++;
    if (size <= n) {
        if (!writable(buf, (size_t)size * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
        if (size > 1) memcpy(buf, w, (size_t)(size - 1) * sizeof(WCHAR));
        buf[size - 1] = 0;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if (!writable(buf, (n + 1) * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    memcpy(buf, w, (n + 1) * sizeof(WCHAR));
    return 0;
}
static WINAPI DWORD tt_RasGetErrorStringA(UINT code, char *buf, DWORD size)
{
    WCHAR w[512];
    if (!code || !buf || !size || !error_text(code, w)) return ERROR_INVALID_PARAMETER;
    tt::A8 a(w);
    size_t n = a.c_str() ? strlen(a) : 0;
    if (size <= n) return ERROR_INSUFFICIENT_BUFFER;
    if (!writable(buf, n + 1)) return ERROR_INVALID_PARAMETER;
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
    auto open = (LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *))RAS_BUILTIN("advapi32", "RegOpenKeyExW");
    auto query = (LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *))RAS_BUILTIN("advapi32", "RegQueryValueExW");
    auto close = (LONG (WINAPI *)(HANDLE))RAS_BUILTIN("advapi32", "RegCloseKey");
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
        RAS_BUILTIN("advapi32", "RegCreateKeyExW");
    auto set = (LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD))RAS_BUILTIN("advapi32", "RegSetValueExW");
    auto close = (LONG (WINAPI *)(HANDLE))RAS_BUILTIN("advapi32", "RegCloseKey");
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
    if (!enabled || !tt_mem_writable(enabled, sizeof *enabled)) return ERROR_INVALID_PARAMETER;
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
    if (!cb || !tt_mem_writable(cb, sizeof *cb) || key >= sizeof ad_params / sizeof *ad_params)
        return ERROR_INVALID_PARAMETER;
    DWORD cap = 0;
    memcpy(&cap, cb, sizeof cap);
    if (!value || cap < sizeof(DWORD)) {
        DWORD need = sizeof(DWORD);
        memcpy(cb, &need, sizeof need);
        return ERROR_BUFFER_TOO_SMALL;
    }
    if (!tt_mem_writable(value, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD v = ad_params[key].def;
    reg_get(ad_control, (const WCHAR *)ad_params[key].name, &v);
    memcpy(value, &v, sizeof v);
    DWORD wrote = sizeof v;
    memcpy(cb, &wrote, sizeof wrote);
    return 0;
}
static WINAPI DWORD tt_RasGetAutodialParamA(DWORD key, void *value, DWORD *cb) { return tt_RasGetAutodialParamW(key, value, cb); }
static WINAPI DWORD tt_RasSetAutodialParamW(DWORD key, void *value, DWORD cb)
{
    if (!value || key >= sizeof ad_params / sizeof *ad_params) return ERROR_INVALID_PARAMETER;
    if (cb != sizeof(DWORD)) return ERROR_INVALID_SIZE;
    if (!tt_mem_readable(value, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD v;
    memcpy(&v, value, sizeof v);
    return reg_set(ad_control, (const WCHAR *)ad_params[key].name, v);
}
static WINAPI DWORD tt_RasSetAutodialParamA(DWORD key, void *value, DWORD cb) { return tt_RasSetAutodialParamW(key, value, cb); }
template <typename C> static DWORD get_ad_address(const C *addr, DWORD *reserved, rasautodialentry<C> *e, DWORD *cb, DWORD *n)
{
    if (!addr || reserved || !cb || !n ||
        !tt_mem_writable(cb, sizeof *cb) || !tt_mem_writable(n, sizeof *n))
        return ERROR_INVALID_PARAMETER;
    wstr wa(addr);
    if (wa.invalid) return wa.err();
    if (e) {
        DWORD sz = 0;
        if (!tt_peek_copy(&sz, &e->dwSize, sizeof sz)) return ERROR_INVALID_PARAMETER;
        if (sz != sizeof *e) return ERROR_INVALID_SIZE;
    }
    return ERROR_FILE_NOT_FOUND;
}
static WINAPI DWORD tt_RasGetAutodialAddressW(const WCHAR *a, DWORD *res, rasautodialentry<WCHAR> *e, DWORD *cb, DWORD *n) { return get_ad_address(a, res, e, cb, n); }
static WINAPI DWORD tt_RasGetAutodialAddressA(const char *a, DWORD *res, rasautodialentry<char> *e, DWORD *cb, DWORD *n) { return get_ad_address(a, res, e, cb, n); }
/* removing an address (no entries) succeeds: none is mapped; mapping one names an entry, which does not exist */
template <typename C> static DWORD set_ad_address(const C *addr, DWORD reserved, rasautodialentry<C> *e, DWORD cb, DWORD n)
{
    if (!addr || reserved) return ERROR_INVALID_PARAMETER;
    wstr wa(addr);
    if (wa.invalid) return wa.err();
    if (!e || !n) return 0;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof *e, &bytes) || cb < bytes || !tt_mem_readable(e, bytes))
        return ERROR_INVALID_PARAMETER;
    for (DWORD i = 0; i < n; i++) {
        DWORD sz = 0;
        if (!tt_peek_copy(&sz, &e[i].dwSize, sizeof sz)) return ERROR_INVALID_PARAMETER;
        if (sz != sizeof *e) return ERROR_INVALID_SIZE;
    }
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}
static WINAPI DWORD tt_RasSetAutodialAddressW(const WCHAR *a, DWORD res, rasautodialentry<WCHAR> *e, DWORD cb, DWORD n) { return set_ad_address(a, res, e, cb, n); }
static WINAPI DWORD tt_RasSetAutodialAddressA(const char *a, DWORD res, rasautodialentry<char> *e, DWORD cb, DWORD n) { return set_ad_address(a, res, e, cb, n); }
static WINAPI DWORD tt_RasEnumAutodialAddressesW(WCHAR **list, DWORD *cb, DWORD *n)
{
    (void)list;
    if (!cb || !n || !tt_mem_writable(cb, sizeof *cb) || !tt_mem_writable(n, sizeof *n))
        return ERROR_INVALID_PARAMETER;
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

/* the entry's custom authentication data (RasSetCustomAuthData): none stored is 0 bytes */
template <typename C> static DWORD get_custom_auth_data(const C *book, const C *entry, BYTE *buf, DWORD *cb)
{
    if (!entry || !cb || !writable(cb, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    wstr wb(book), we(entry);
    if (wb.invalid || we.invalid) return wstr_err(wb, we);
    if (DWORD e = book_check(wb)) return e;
    if (!we.w || !*we.w) return ERROR_INVALID_PARAMETER;
    found f;
    if (DWORD r = find_entry(wb, we, &f)) { *cb = 0; return r; }
    std::vector<pbk::line> l = f.lines();
    std::string data;
    const std::string *h = pbk::get(l, pbk::entry_block(l), "CustomAuthData");
    if (h && !unhex(*h, &data)) data.clear();   /* malformed: none */
    if (!buf || *cb < data.size()) {
        *cb = (DWORD)data.size();
        return data.empty() ? 0 : ERROR_BUFFER_TOO_SMALL;
    }
    if (!writable(buf, data.size())) return ERROR_INVALID_PARAMETER;
    memcpy(buf, data.data(), data.size());
    *cb = (DWORD)data.size();
    return 0;
}

static WINAPI DWORD tt_RasGetCustomAuthDataW(const WCHAR *book, const WCHAR *entry, BYTE *buf, DWORD *cb) { return get_custom_auth_data(book, entry, buf, cb); }
static WINAPI DWORD tt_RasGetCustomAuthDataA(const char *book, const char *entry, BYTE *buf, DWORD *cb) { return get_custom_auth_data(book, entry, buf, cb); }

/* the user's EAP data for an entry: a secret as the credentials are (hToken: the calling user's, any other the same) */
template <typename C> static DWORD get_eap_user_data(HANDLE token, const C *book, const C *entry, BYTE *buf, DWORD *cb)
{
    (void)token;
    if (!cb || !writable(cb, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    wstr wb(book), we(entry);
    if (wb.invalid || we.invalid) return wstr_err(wb, we);
    if (DWORD e = book_check(wb)) return e;
    if (!we.w || !*we.w) return ERROR_INVALID_PARAMETER;
    found f;
    if (DWORD r = find_entry(wb, we, &f)) { *cb = 0; return r; }
    DWORD uid = uid_of(f.lines());
    pbk::secret sec;
    if (!uid || !pbk::secret_get(false, uid, &sec) || !(sec.have & pbk::S_EAP)) sec.eap.clear();
    if (!buf || *cb < sec.eap.size()) {
        *cb = (DWORD)sec.eap.size();
        return sec.eap.empty() ? 0 : ERROR_BUFFER_TOO_SMALL;
    }
    if (!writable(buf, sec.eap.size())) return ERROR_INVALID_PARAMETER;
    memcpy(buf, sec.eap.data(), sec.eap.size());
    *cb = (DWORD)sec.eap.size();
    return 0;
}

static WINAPI DWORD tt_RasGetEapUserDataW(HANDLE tok, const WCHAR *book, const WCHAR *entry, BYTE *buf, DWORD *cb) { return get_eap_user_data(tok, book, entry, buf, cb); }
static WINAPI DWORD tt_RasGetEapUserDataA(HANDLE tok, const char *book, const char *entry, BYTE *buf, DWORD *cb) { return get_eap_user_data(tok, book, entry, buf, cb); }

/* no data (cb 0) removes it */
template <typename C> static DWORD set_eap_user_data(HANDLE token, const C *book, const C *entry, BYTE *buf, DWORD cb)
{
    (void)token;
    if (cb && (!buf || !readable(buf, cb))) return ERROR_INVALID_PARAMETER;
    wstr wb(book), we(entry);
    if (wb.invalid || we.invalid) return wstr_err(wb, we);
    if (DWORD e = book_check(wb)) return e;
    if (!we.w || !*we.w) return ERROR_INVALID_PARAMETER;
    std::string snap;
    if (cb) {
        if (!tt::try_str_reset_resize(snap, cb)) return ERROR_NOT_ENOUGH_MEMORY;
        memcpy(snap.data(), buf, cb);
    }
    DWORD r = update_secret(wb, we, false, [&](pbk::secret &sec) {
        pbk::wipe(sec.eap);
        sec.eap = std::move(snap);
        sec.have = cb ? sec.have | pbk::S_EAP : sec.have & ~(DWORD)pbk::S_EAP;
    });
    pbk::wipe(snap);
    return r;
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

/* the identity comes from the entry's EAP method, and no EAP method is installed; an entry that does not use EAP
 * cannot give one (ERROR_INVALID_FUNCTION_FOR_ENTRY) */
template <typename C> static DWORD get_eap_user_identity(const C *book, const C *entry, DWORD flags, HWND hwnd, void **id)
{
    (void)flags; (void)hwnd;
    if (!id || !writable(id, sizeof(*id))) return ERROR_INVALID_PARAMETER;
    *id = nullptr;
    wstr wb(book), we(entry);
    if (wb.invalid || we.invalid) return wstr_err(wb, we);
    if (DWORD e = book_check(wb)) return e;
    if (!we.w || !*we.w) return ERROR_INVALID_PARAMETER;
    found f;
    if (DWORD r = find_entry(wb, we, &f)) return r;
    std::vector<pbk::line> l = f.lines();
    DWORD ar = 0;
    num(pbk::get(l, pbk::entry_block(l), "AuthRestrictions"), &ar);
    return (ar & AR_EAP) ? ERROR_NOT_SUPPORTED : 780 /* ERROR_INVALID_FUNCTION_FOR_ENTRY */;
}

static WINAPI DWORD tt_RasGetEapUserIdentityW(const WCHAR *book, const WCHAR *entry, DWORD flags, HWND hwnd, void **id) { return get_eap_user_identity(book, entry, flags, hwnd, id); }
static WINAPI DWORD tt_RasGetEapUserIdentityA(const char *book, const char *entry, DWORD flags, HWND hwnd, void **id) { return get_eap_user_identity(book, entry, flags, hwnd, id); }
static std::unordered_set<void *> g_eap_user_ids;
static std::unordered_set<void *> g_ras_adv_props;
static std::unordered_set<void *> g_ddm_allocs;
static std::unordered_set<void *> g_rna_allocs;
static std::unordered_set<HANDLE> g_rna_macs;
static std::unordered_set<std::string> g_rna_drivers;
static std::unordered_map<std::string, DWORD> g_suprv_access;
static DWORD g_suprv_admin_cfg = 0;
static DWORD g_rna_dial_settings = 0;
static DWORD g_rna_ip_info = 0;
static DWORD g_ras_nqm_state = 0;

struct DdmPbkContext {
    uint64_t seq = 0;
    std::u16string book;
    std::u16string entry;
};
static std::unordered_map<void *, DdmPbkContext> g_ddm_ctxs;
static uint64_t g_next_ddm_ctx_seq = 1u;

struct RasScriptSession {
    uint64_t seq = 0;
    HANDLE conn = nullptr;
    std::vector<BYTE> tx;
};
static std::unordered_map<void *, RasScriptSession> g_ras_scripts;
static uintptr_t g_next_ras_script = 0x52530001u;
static uint64_t g_next_ras_script_seq = 1u;
struct RasNotifCtx {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::atomic<uint32_t> refs{1};
    bool cancelled = false;
    bool in_cb = false;
    uint64_t cb_fid = 0;
    void *pfn_callback = nullptr;
    void *pv_context = nullptr;
    HANDLE h_event = nullptr;
    tt_object *ev_obj = nullptr;
    void *tp_wait = nullptr;
    RasNotifCtx *next_retired = nullptr;
};
struct RasChangeNotif {
    HANDLE notif_handle = nullptr;
    std::u16string book_raw;
    RasNotifCtx *ctx = nullptr;
    std::vector<std::string> unix_paths;
};
static std::vector<RasChangeNotif> g_ras_change_notifs;
static uintptr_t g_next_ras_notif = 0x524E0001u;
static int g_ras_ino_fd = -1;
static int g_ras_wake_fd = -1;
static bool g_ras_watch_started = false;
static std::unordered_map<int, std::string> g_ras_wd_to_dir;
static std::unordered_map<std::string, int> g_ras_dir_to_wd;

static void ras_split_dir_base(const std::string &path, std::string *dir, std::string *base)
{
    size_t slash = path.rfind('/');
    if (slash == std::string::npos) {
        if (dir) *dir = ".";
        if (base) *base = path;
    } else {
        if (dir) *dir = (slash == 0) ? "/" : path.substr(0, slash);
        if (base) *base = path.substr(slash + 1);
    }
}

static bool ras_same_unix_path(const std::string &a, const std::string &b)
{
    if (a == b) return true;
    std::string da, ba, db, bb;
    ras_split_dir_base(a, &da, &ba);
    ras_split_dir_base(b, &db, &bb);
    return da == db && tt_ascii_ieq(ba.c_str(), bb.c_str());
}

static void ras_sync_watches_locked()
{
    if (g_ras_ino_fd < 0) return;
    std::unordered_set<std::string> wanted;
    for (const auto &n : g_ras_change_notifs) {
        for (const auto &up : n.unix_paths) {
            size_t slash = up.rfind('/');
            const char *dp = ".";
            size_t dlen = 1u;
            if (slash != std::string::npos) {
                if (slash == 0) { dp = "/"; dlen = 1u; }
                else { dp = up.data(); dlen = slash; }
            }
            std::string dir;
            if (!tt::try_str_reserve(dir, dlen)) continue;
            dir.assign(dp, dlen);
            if (!dir.empty() && wanted.find(dir) == wanted.end() && tt::try_hash_insert_probe(wanted))
                wanted.insert(std::move(dir));
        }
    }
    for (auto it = g_ras_dir_to_wd.begin(); it != g_ras_dir_to_wd.end(); ) {
        if (!wanted.count(it->first)) {
            int wd = it->second;
            inotify_rm_watch(g_ras_ino_fd, wd);
            g_ras_wd_to_dir.erase(wd);
            it = g_ras_dir_to_wd.erase(it);
        } else {
            ++it;
        }
    }
    constexpr uint32_t kMask = IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_MODIFY | IN_ATTRIB;
    for (const auto &d : wanted) {
        if (g_ras_dir_to_wd.count(d)) continue;
        std::string dk, dv;
        if (!tt::try_str_reserve(dk, d.size()) || !tt::try_str_reserve(dv, d.size())) continue;
        dk.assign(d);
        dv.assign(d);
        size_t b1 = 0, b2 = 0, total = 0;
        if (!tt::hash_insert_probe_bytes(g_ras_dir_to_wd, &b1) ||
            !tt::hash_insert_probe_bytes(g_ras_wd_to_dir, &b2) ||
            __builtin_add_overflow(b1, b2, &total) || !tt::try_alloc_probe(total))
            continue;
        int wd = inotify_add_watch(g_ras_ino_fd, d.c_str(), kMask);
        if (wd >= 0) {
            g_ras_dir_to_wd.emplace(std::move(dk), wd);
            auto wit = g_ras_wd_to_dir.find(wd);
            if (wit != g_ras_wd_to_dir.end()) wit->second = std::move(dv);
            else g_ras_wd_to_dir.emplace(wd, std::move(dv));
        }
    }
}

static void ras_wake_watcher_locked()
{
    if (g_ras_wake_fd >= 0) {
        uint64_t one = 1;
        ssize_t r;
        do { r = write(g_ras_wake_fd, &one, sizeof one); } while (r < 0 && errno == EINTR);
    }
}

struct RasLocalStat {
    dev_t dev = 0;
    ino_t ino = 0;
    int64_t mtime_sec = 0;
    int64_t mtime_nsec = 0;
    off_t size = 0;
    bool operator==(const RasLocalStat &o) const {
        return dev == o.dev && ino == o.ino && mtime_sec == o.mtime_sec && mtime_nsec == o.mtime_nsec && size == o.size;
    }
};
static std::unordered_map<std::string, RasLocalStat> g_ras_last_local;
static std::unordered_map<std::string, uint32_t> g_ras_local_inflight;

static bool ras_stat_file(const std::string &path, RasLocalStat *out)
{
    struct stat st{};
    if (stat(path.c_str(), &st) != 0) return false;
    out->dev = st.st_dev;
    out->ino = st.st_ino;
    out->mtime_sec = (int64_t)st.st_mtim.tv_sec;
    out->mtime_nsec = (int64_t)st.st_mtim.tv_nsec;
    out->size = st.st_size;
    return true;
}

static void ras_push_unique_ev(std::vector<tt_object *> &list, tt_object *ev_obj)
{
    if (!ev_obj) return;
    for (tt_object *existing : list)
        if (existing == ev_obj) return;
    if (!tt::try_vec_grow(list, list.size() + 1u)) return;
    if (tt_object_try_ref(ev_obj)) list.push_back(ev_obj);
}

static void *ras_watch_thread(void *)
{
    std::unique_ptr<char[]> buf(new (std::nothrow) char[8192]);
    if (!buf) return nullptr;
    for (;;) {
        int ino = -1, wake = -1;
        {
            tt::SysvScopedLock lk(ras_conn_lock);
            ino = g_ras_ino_fd;
            wake = g_ras_wake_fd;
        }
        if (ino < 0 || wake < 0) break;
        struct pollfd pfds[2] = { { ino, POLLIN, 0 }, { wake, POLLIN, 0 } };
        int pr = poll(pfds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[1].revents & POLLIN) {
            uint64_t v = 0;
            ssize_t r;
            do { r = read(wake, &v, sizeof v); } while (r < 0 && errno == EINTR);
        }
        if (pfds[0].revents & POLLIN) {
            std::vector<tt_object *> to_signal;
            for (;;) {
                ssize_t n = read(ino, buf.get(), 8192);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) break;
                tt::SysvScopedLock lk(ras_conn_lock);
                for (ssize_t off = 0; off + (ssize_t)sizeof(struct inotify_event) <= n;) {
                    struct inotify_event ev{};
                    memcpy(&ev, buf.get() + off, sizeof ev);
                    if (ev.len > 0 && off + (ssize_t)sizeof(ev) + (ssize_t)ev.len <= n) {
                        auto dit = g_ras_wd_to_dir.find(ev.wd);
                        if (dit != g_ras_wd_to_dir.end()) {
                            const char *nm = buf.get() + off + sizeof(ev);
                            size_t nlen = strnlen(nm, ev.len);
                            std::string full = dit->second + "/" + std::string(nm, nlen);
                            bool dup_local = false;
                            for (const auto &inf : g_ras_local_inflight) {
                                if (inf.second > 0 && ras_same_unix_path(inf.first, full)) {
                                    dup_local = true;
                                    break;
                                }
                            }
                            if (!dup_local) {
                                RasLocalStat cur{};
                                if (ras_stat_file(full, &cur)) {
                                    for (auto lit = g_ras_last_local.begin(); lit != g_ras_last_local.end(); ++lit) {
                                        if (ras_same_unix_path(lit->first, full) && lit->second == cur) {
                                            dup_local = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            if (!dup_local) {
                                for (const auto &reg : g_ras_change_notifs) {
                                    if (!reg.ctx || !reg.ctx->ev_obj) continue;
                                    for (const auto &up : reg.unix_paths) {
                                        if (ras_same_unix_path(up, full)) {
                                            ras_push_unique_ev(to_signal, reg.ctx->ev_obj);
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    off += (ssize_t)sizeof(ev) + (ssize_t)ev.len;
                }
            }
            for (tt_object *o : to_signal) {
                tt_event_set(o);
                tt_object_release(o);
            }
        }
    }
    return nullptr;
}

static void ras_local_write_begin(const std::string &unix_path)
{
    tt::SysvScopedLock lk(ras_conn_lock);
    auto it = g_ras_local_inflight.find(unix_path);
    if (it != g_ras_local_inflight.end()) {
        it->second++;
        return;
    }
    std::string k;
    if (!tt::try_str_reserve(k, unix_path.size())) return;
    k.assign(unix_path);
    if (tt::try_hash_insert_probe(g_ras_local_inflight))
        g_ras_local_inflight.emplace(std::move(k), 1);
}

static void ras_local_write_end(const std::string &unix_path, bool written)
{
    RasLocalStat cur{};
    bool have_stat = written && ras_stat_file(unix_path, &cur);
    std::vector<tt_object *> to_signal;
    {
        tt::SysvScopedLock lk(ras_conn_lock);
        if (have_stat && !g_ras_change_notifs.empty()) {
            auto lit = g_ras_last_local.find(unix_path);
            if (lit != g_ras_last_local.end()) {
                lit->second = cur;
            } else {
                std::string k;
                if (tt::try_str_reserve(k, unix_path.size())) {
                    k.assign(unix_path);
                    if (tt::try_hash_insert_probe(g_ras_last_local))
                        g_ras_last_local.emplace(std::move(k), cur);
                }
            }
        }
        auto iit = g_ras_local_inflight.find(unix_path);
        if (iit != g_ras_local_inflight.end()) {
            if (iit->second <= 1) g_ras_local_inflight.erase(iit);
            else iit->second--;
        }
        if (!written || g_ras_change_notifs.empty()) return;
        ras_sync_watches_locked();
        for (const auto &reg : g_ras_change_notifs) {
            if (!reg.ctx || !reg.ctx->ev_obj) continue;
            for (const auto &up : reg.unix_paths) {
                if (ras_same_unix_path(up, unix_path)) {
                    ras_push_unique_ev(to_signal, reg.ctx->ev_obj);
                    break;
                }
            }
        }
    }
    for (tt_object *o : to_signal) {
        tt_event_set(o);
        tt_object_release(o);
    }
}

static std::string ras_ascii_lower(const char *s, size_t max_len, bool *ok)
{
    *ok = false;
    std::string out;
    if (!s || !tt_read_guest_astr(s, out, max_len) || out.empty()) return {};
    for (char &c : out) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    *ok = true;
    return out;
}

static void ras_free_eap_id_common(void *id)
{
    if (!id) return;
    bool owned = false;
    {
        tt::SysvScopedLock lk(ras_conn_lock);
        owned = (g_eap_user_ids.erase(id) > 0);
    }
    if (owned) tt_heap_free(id);
}

static WINAPI void tt_RasFreeEapUserIdentityW(void *id) { ras_free_eap_id_common(id); }
static WINAPI void tt_RasFreeEapUserIdentityA(void *id) { ras_free_eap_id_common(id); }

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
    std::u16string target;
    if (!entry || !tt_peek_guest_wstr(entry, target) || target.empty()) return ERROR_INVALID_PARAMETER;
    HANDLE found = nullptr;
    pthread_mutex_lock(&ras_conn_lock);
    for (const auto &c : ras_conns) {
        size_t i = 0;
        while (c.entry_name[i] && i < target.size() && c.entry_name[i] == target[i]) i++;
        if (!c.entry_name[i] && i == target.size()) { found = c.handle; break; }
    }
    pthread_mutex_unlock(&ras_conn_lock);
    *h = found;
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
    if (!h || !ras_conn_exists(h)) return (HANDLE)(LONG_PTR)-1;
    return h;
}

static WINAPI DWORD tt_RasQueryRedialOnLinkFailure(const WCHAR *book, const WCHAR *entry, BOOL *redial)
{
    if (!redial || !tt_mem_writable(redial, sizeof(*redial))) return ERROR_INVALID_PARAMETER;
    *redial = FALSE;
    DWORD e = book_check(book);
    if (e) return e;
    std::u16string entry_s;
    if (!entry || !tt_peek_guest_wstr(entry, entry_s) || entry_s.empty()) return ERROR_INVALID_PARAMETER;
    found f;
    if (DWORD r = find_entry(book, (const WCHAR *)entry_s.c_str(), &f)) return r;
    std::vector<pbk::line> l = f.lines();
    DWORD v = 0;
    *redial = num(pbk::get(l, pbk::entry_block(l), "RedialOnLinkFailure"), &v) && v;
    return 0;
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
static WINAPI DWORD tt_DDMComputeLuid(void *a1, void *a2)
{
    if (!a1 || !a2 || !tt_mem_readable(a1, 16) || !tt_mem_writable(a2, 8))
        return ERROR_INVALID_PARAMETER;
    BYTE guid[16];
    memcpy(guid, a1, 16);
    uint32_t h = tt_fnv1a_32(guid, sizeof guid);
    /* NET_LUID layout: IfType (23 = IF_TYPE_PPP) in bits 48..63, NetLuidIndex in bits 24..47 */
    uint64_t luid = ((uint64_t)23u << 48) | ((uint64_t)(h & 0x00FFFFFFu) << 24);
    memcpy(a2, &luid, sizeof(luid));
    return 0;
}
static void ddm_free_tracked(void *p)
{
    if (!p) return;
    bool owned = false;
    {
        tt::SysvScopedLock lk(ras_conn_lock);
        owned = (g_ddm_allocs.erase(p) > 0);
    }
    if (owned) tt_heap_free(p);
}
static WINAPI void  tt_DDMFreeDialingParam(void *p) { ddm_free_tracked(p); }
static WINAPI void  tt_DDMFreePhonebookContext(void *p)
{
    if (!p) return;
    bool owned = false;
    {
        tt::SysvScopedLock lk(ras_conn_lock);
        owned = (g_ddm_ctxs.erase(p) > 0);
    }
    if (owned) tt_heap_free(p);
}
static WINAPI void  tt_DDMFreeRemoteEndpoint(void *p) { ddm_free_tracked(p); }
static WINAPI DWORD tt_DDMGetAddressesFromPhonebook(void *a1, void *a2, void *a3, void *a4)
{
    (void)a4;
    if (!a1 || !a2 || !a3) return ERROR_INVALID_PARAMETER;
    const WCHAR *book = (const WCHAR *)a1;
    const WCHAR *entry = (const WCHAR *)a2;
    std::u16string book_s, entry_s;
    if (!tt_peek_guest_wstr(book, book_s) || !tt_peek_guest_wstr(entry, entry_s) || entry_s.empty())
        return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(a3, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    found f;
    if (DWORD r = find_entry(book_s.empty() ? nullptr : reinterpret_cast<const WCHAR *>(book_s.c_str()),
                             reinterpret_cast<const WCHAR *>(entry_s.c_str()), &f)) return r;
    DWORD zero = 0;
    memcpy(a3, &zero, sizeof(zero));
    return 0;
}
static WINAPI DWORD tt_DDMGetEapInfo(void *a1, void *a2, void *a3)
{
    (void)a3;
    if (!a1 || !a2) return ERROR_INVALID_PARAMETER;
    const WCHAR *book = (const WCHAR *)a1;
    const WCHAR *entry = (const WCHAR *)a2;
    std::u16string book_s, entry_s;
    if (!tt_peek_guest_wstr(book, book_s) || !tt_peek_guest_wstr(entry, entry_s) || entry_s.empty())
        return ERROR_INVALID_PARAMETER;
    found f;
    if (DWORD r = find_entry(book_s.empty() ? nullptr : reinterpret_cast<const WCHAR *>(book_s.c_str()),
                             reinterpret_cast<const WCHAR *>(entry_s.c_str()), &f)) return r;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_DDMGetEapUserIdentityW(const WCHAR *b, const WCHAR *e, DWORD f, HWND h, void **id) { return tt_RasGetEapUserIdentityW(b, e, f, h, id); }
static WINAPI DWORD tt_DDMGetPhoneBookContext(void *a1, void *a2, void *a3)
{
    void *nullp = nullptr;
    if (!a2 || !a3 || !tt_probe_poke_copy(a3, &nullp, sizeof nullp)) return ERROR_INVALID_PARAMETER;
    const WCHAR *book = (const WCHAR *)a1;
    const WCHAR *entry = (const WCHAR *)a2;
    std::u16string book_s, entry_s;
    if (!tt_peek_guest_wstr(book, book_s, true)) return ERROR_INVALID_PARAMETER;
    if (!tt_peek_guest_wstr(entry, entry_s) || entry_s.empty()) return ERROR_INVALID_PARAMETER;
    const WCHAR *bptr = book_s.empty() ? nullptr : reinterpret_cast<const WCHAR *>(book_s.c_str());
    const WCHAR *eptr = reinterpret_cast<const WCHAR *>(entry_s.c_str());
    if (DWORD e = book_check(bptr)) return e;
    found f;
    if (DWORD r = find_entry(bptr, eptr, &f)) return r;
    void *ctx = tt_heap_alloc(sizeof(DWORD), true);
    if (!ctx) return ERROR_NOT_ENOUGH_MEMORY;
    uint64_t seq = 0;
    {
        tt::SysvScopedLock lk(ras_conn_lock);
        if (!tt::try_hash_insert_probe(g_ddm_ctxs)) {
            lk.unlock();
            tt_heap_free(ctx);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        seq = g_next_ddm_ctx_seq++;
        g_ddm_ctxs.emplace(ctx, DdmPbkContext{ seq, std::move(book_s), std::move(entry_s) });
    }
    if (!tt_probe_poke_copy(a3, &ctx, sizeof ctx)) {
        bool owned = false;
        {
            tt::SysvScopedLock lk(ras_conn_lock);
            auto it = g_ddm_ctxs.find(ctx);
            if (it != g_ddm_ctxs.end() && it->second.seq == seq) {
                g_ddm_ctxs.erase(it);
                owned = true;
            }
        }
        if (owned) tt_heap_free(ctx);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_DDMGetProtocolStartParams(void *a1, void *a2, void *a3)
{
    (void)a3;
    if (!a1 || !a2 || !tt_mem_readable(a1, sizeof(DWORD)) || !tt_mem_writable(a2, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    bool known = false;
    {
        tt::ScopedLock lk(ras_conn_lock);
        known = (g_ddm_ctxs.count(a1) > 0);
    }
    return known ? ERROR_NOT_SUPPORTED : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_DDMGetRasDialParams(void *a1, void *a2, void *a3)
{
    (void)a3;
    if (!a1 || !a2 || !tt_mem_writable(a2, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    std::u16string bk, en;
    bool known = false;
    {
        tt::SysvScopedLock lk(ras_conn_lock);
        auto it = g_ddm_ctxs.find(a1);
        if (it != g_ddm_ctxs.end()) { bk = it->second.book; en = it->second.entry; known = true; }
    }
    if (!known) return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
    found f;
    if (DWORD r = find_entry(bk.empty() ? nullptr : (const WCHAR *)bk.c_str(), (const WCHAR *)en.c_str(), &f))
        return r;
    return 0;
}
static WINAPI DWORD tt_DDMGetRasDialingParams(void *a1, void *a2, void *a3)
{
    return tt_DDMGetRasDialParams(a1, a2, a3);
}
static WINAPI DWORD tt_DDMGetTunnelEndpoints(void *a1, void *a2, void *a3)
{
    (void)a3;
    if (!a1 || !a2 || !tt_mem_writable(a2, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (!ras_conn_exists((HANDLE)a1)) return ERROR_INVALID_HANDLE;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI void  tt_DDMRasPbkEntryCleanup(void *p)
{
    if (!p) return;
    bool owned = false;
    {
        tt::SysvScopedLock lk(ras_conn_lock);
        auto it = g_ddm_allocs.find(p);
        if (it != g_ddm_allocs.end()) { g_ddm_allocs.erase(it); owned = true; }
    }
    if (owned) tt_heap_free(p);
    else if (tt_mem_writable(p, sizeof(DWORD))) {
        DWORD zero = 0;
        memcpy(p, &zero, sizeof(zero));
    }
}
static WINAPI DWORD tt_DDMUpdateProtocolConfigInfoFromEntry(void *a1, void *a2)
{
    if (!a1 || !a2 || !tt_mem_readable(a1, sizeof(DWORD)) || !tt_mem_readable(a2, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_SUPPORTED;
}

static WINAPI DWORD tt_DwCloneEntry(const WCHAR *book, const WCHAR *src, const WCHAR *dst)
{
    DWORD e = book_check(book);
    if (e) return e;
    std::u16string src_s, dst_s;
    if (!src || !tt_peek_guest_wstr(src, src_s) || src_s.empty()) return ERROR_INVALID_PARAMETER;
    if (!dst || !tt_peek_guest_wstr(dst, dst_s)) return ERROR_INVALID_PARAMETER;
    const WCHAR *dst_w = (const WCHAR *)dst_s.c_str();
    if (!name_valid(dst_w)) return ERROR_INVALID_NAME;
    /* a copy in the same phonebook with its own DialParamsUID and Guid (nothing saved for the original is copied) */
    return change_entry(book, (const WCHAR *)src_s.c_str(), [&](pbk::file &f, int s) -> DWORD {
        if (f.find(dst_w) >= 0) return ERROR_ALREADY_EXISTS;
        bool cut = false;
        std::vector<pbk::line> copy = f.read_lines(s, &cut);
        if (cut) return ERROR_CANNOT_WRITE_PHONEBOOK;   /* longer than is read: a copy would be cut */
        pbk::span eb = pbk::entry_block(copy);
        pbk::set(copy, eb, "DialParamsUID", dec(random_dword()));
        pbk::set(copy, pbk::entry_block(copy), "Guid", new_guid());
        if (!pbk::get(copy, pbk::entry_block(copy), "Encoding")) copy.insert(copy.begin(), pbk::line{ "Encoding", "1" });
        pbk::set(copy, pbk::entry_block(copy), "Encoding", "1");   /* the lines are UTF-8 */
        f.lines(f.add(dst_w)) = std::move(copy);
        return 0;
    });
}
/* RASENUMENTRYDETAILS (the Network Connections folder's) is not offered: a phonebook with entries fails honestly */
static WINAPI DWORD tt_DwEnumEntryDetails(const WCHAR *book, void *details, DWORD *cb, DWORD *count)
{
    (void)details;
    if (!cb || !count || !tt_mem_writable(cb, sizeof(*cb)) || !tt_mem_writable(count, sizeof(*count)))
        return ERROR_INVALID_PARAMETER;
    std::vector<pbk::file> books;
    if (DWORD r = open_books(book, &books)) return r;
    for (const pbk::file &f : books)
        if (!f.secs.empty()) return ERROR_NOT_SUPPORTED;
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

static WINAPI DWORD tt_RasCompleteDialMachineCleanup(HANDLE h) { return ras_conn_exists(h) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_RasConfigUserProxySettingsW(const WCHAR *book, const WCHAR *entry, void *cfg) { (void)cfg; return unsupported_for_entry(wstr(book), wstr(entry)); }
static WINAPI void  tt_RasFreeEntryAdvancedProperties(void *p)
{
    if (!p) return;
    bool owned = false;
    {
        tt::SysvScopedLock lk(ras_conn_lock);
        auto it = g_ras_adv_props.find(p);
        if (it != g_ras_adv_props.end()) { g_ras_adv_props.erase(it); owned = true; }
    }
    if (owned) tt_heap_free(p);
}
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
    if (props && tt_mem_writable(props, sizeof(*props))) *props = nullptr;
    return unsupported_for_entry(wstr(book), wstr(entry));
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
/* the all-users phonebook (NULL: the default one, which is it) */
static WINAPI BOOL tt_RasIsPublicPhonebook(const WCHAR *book)
{
    std::vector<pbk::file> f;
    return !pbk::books(book, &f) && f[0].all_users;
}
static WINAPI DWORD tt_RasNQMStateEnteredNotification(DWORD state)
{
    if (state > 4u) return ERROR_INVALID_PARAMETER;
    __atomic_store_n(&g_ras_nqm_state, state, __ATOMIC_RELEASE);
    return 0;
}
WINAPI bool tt_code_callable(const void *p);             /* loader.cpp */
void tt_threadpool_wait_quiet(void *w, HANDLE h); /* threadpool.cpp */
static RasNotifCtx *g_retired_ras_notifs = nullptr;
static void ras_notif_free_one(RasNotifCtx *ctx)
{
    if (ctx->ev_obj) tt_object_release(ctx->ev_obj);
    pthread_mutex_destroy(&ctx->lock);
    delete ctx;
}
static void ras_notif_drain_retired();
TT_RETIRE_DRAIN_HOOK(g_ras_notif_drain_hook, ras_notif_drain_retired)
static void ras_notif_repush(void *p)
{
    auto *list = static_cast<RasNotifCtx *>(p);
    if (!list) return;
    RasNotifCtx *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    RasNotifCtx *h = __atomic_load_n(&g_retired_ras_notifs, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_ras_notifs, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_ras_notif_drain_hook);
}
static void ras_notif_drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_ras_notifs, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_ras_notif_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, ras_notif_repush, /*at_end=*/true);
    RasNotifCtx *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_ras_notifs, (RasNotifCtx *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        RasNotifCtx *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        ras_notif_free_one(cur);
    }
    repush.end();
}
static void ras_notif_unref(RasNotifCtx *ctx)
{
    if (ctx && ctx->refs.fetch_sub(1, std::memory_order_acq_rel) == 1)
        ras_notif_free_one(ctx);
}
static void ras_notif_cb_unwind(void *p)
{
    auto *c = static_cast<RasNotifCtx *>(p);
    if (!c) return;
    tt_mutex_lock_plain(&c->lock);
    c->in_cb = false;
    tt_mutex_unlock_plain(&c->lock);
    if (c->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        RasNotifCtx *h = __atomic_load_n(&g_retired_ras_notifs, __ATOMIC_RELAXED);
        do { c->next_retired = h; }
        while (!__atomic_compare_exchange_n(&g_retired_ras_notifs, &h, c, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_ras_notif_drain_hook);
    }
}
static WINAPI void ras_notif_tp_cb(void *, void *ctx_raw, void *wait, DWORD)
{
    ras_notif_drain_retired();
    auto *c = static_cast<RasNotifCtx *>(ctx_raw);
    if (!c) return;
    void *cb = nullptr;
    void *pv = nullptr;
    tt::UnwindUndo cb_undo((void *)nullptr, ras_notif_cb_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock lk(c->lock);
        if (c->cancelled) return;
        c->refs.fetch_add(1, std::memory_order_relaxed);
        c->in_cb = true;
        c->cb_fid = tt_fiber_id();
        cb_undo.held(c);
        cb = c->pfn_callback;
        pv = c->pv_context;
    }
    if (cb && tt_code_callable(cb)) {
        using fn_ras_cb = void (WINAPI *)(void *);
        tt::AppCall app;
        reinterpret_cast<fn_ras_cb>(cb)(pv);
    }
    {
        tt::NoStop ns;
        bool last = false;
        {
            tt::SysvScopedLock lk(c->lock);
            c->in_cb = false;
            /* Re-arm after callback (auto-reset event retains any signal during cb) only if h_event still names ev_obj. */
            if (!c->cancelled && c->h_event && c->ev_obj) {
                if (tt::Ref cur = tt::handle(c->h_event, TT_OBJ_EVENT); cur.get() == c->ev_obj)
                    tt_threadpool_wait_quiet(wait, c->h_event);
            }
            cb_undo.end();
            last = (c->refs.fetch_sub(1, std::memory_order_acq_rel) == 1);
        }
        if (last) ras_notif_free_one(c);
    }
}
static void ras_notif_destroy(RasNotifCtx *ctx)
{
    if (!ctx) return;
    using fn_wait_cb = void (WINAPI *)(void *, BOOL);
    using fn_close_wait = void (WINAPI *)(void *);
    static void *s_wait_cb, *s_close_wait;
    auto pWaitCb = (fn_wait_cb)tt_cached_builtin(&s_wait_cb, "kernel32", "WaitForThreadpoolWaitCallbacks");
    auto pCloseWait = (fn_close_wait)tt_cached_builtin(&s_close_wait, "kernel32", "CloseThreadpoolWait");
    bool self_cb = false;
    void *tp_wait = nullptr;
    HANDLE h_ev = nullptr;
    tt_object *ev_obj = nullptr;
    {
        tt::SysvScopedLock lk(ctx->lock);
        ctx->cancelled = true;
        self_cb = ctx->in_cb && ctx->cb_fid == tt_fiber_id();
        tp_wait = ctx->tp_wait;
        ctx->tp_wait = nullptr;
        h_ev = ctx->h_event;
        ctx->h_event = nullptr;
        ev_obj = ctx->ev_obj;
    }
    if (tp_wait) {
        tt_threadpool_wait_quiet(tp_wait, nullptr);
        if (!self_cb && pWaitCb) pWaitCb(tp_wait, TRUE);
        if (pCloseWait) pCloseWait(tp_wait);
    }
    if (h_ev && ev_obj) tt_handle_close_if(h_ev, ev_obj);
    ras_notif_unref(ctx);
}
/* phonebook change notification: Win11 26100 ABI is @24 (lpszPhonebook, lpszEntry, dwFlags, pfnCallback, pvContext, phNotif) */
static WINAPI DWORD tt_RasRegisterEntryChangeNotification(const WCHAR *book, const WCHAR *entry, DWORD dwFlags,
                                                          void *pfnCallback, void *pvContext, HANDLE *phNotif)
{
    (void)dwFlags;
    ras_notif_drain_retired();
    if (!book || !pfnCallback || !phNotif || !tt_mem_writable(phNotif, sizeof(HANDLE)))
        return ERROR_INVALID_PARAMETER;
    std::u16string b, e_str;
    if (!tt_peek_guest_wstr(book, b))
        return ERROR_INVALID_PARAMETER;
    if (!tt_peek_guest_wstr(entry, e_str, true))
        return ERROR_INVALID_PARAMETER;
    const WCHAR *bptr = b.empty() ? nullptr : reinterpret_cast<const WCHAR *>(b.c_str());
    if (!e_str.empty()) {
        found fe;
        DWORD fr = find_entry(bptr, reinterpret_cast<const WCHAR *>(e_str.c_str()), &fe);
        if (fr) return fr;
    }
    std::vector<pbk::file> files;
    DWORD br = pbk::books(bptr, &files);
    if (br) return br;

    using fn_create_ev = HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *);
    using fn_create_wait = void *(WINAPI *)(void (WINAPI *)(void *, void *, void *, DWORD), void *, void *);
    static void *s_create_ev, *s_create_wait;
    auto pCreateEv = (fn_create_ev)tt_cached_builtin(&s_create_ev, "kernel32", "CreateEventW");
    auto pCreateWait = (fn_create_wait)tt_cached_builtin(&s_create_wait, "kernel32", "CreateThreadpoolWait");
    if (!pCreateEv || !pCreateWait) return ERROR_NOT_ENOUGH_MEMORY;

    auto *ctx = new (std::nothrow) RasNotifCtx();
    if (!ctx) return ERROR_NOT_ENOUGH_MEMORY;
    ctx->pfn_callback = pfnCallback;
    ctx->pv_context = pvContext;
    ctx->h_event = pCreateEv(nullptr, FALSE, FALSE, nullptr);
    if (!ctx->h_event) { ras_notif_destroy(ctx); return ERROR_NOT_ENOUGH_MEMORY; }
    tt::Ref ev_ref = tt::handle(ctx->h_event, TT_OBJ_EVENT);
    if (!ev_ref) { ras_notif_destroy(ctx); return ERROR_NOT_ENOUGH_MEMORY; }
    ctx->ev_obj = ev_ref.release();
    ctx->tp_wait = pCreateWait(ras_notif_tp_cb, ctx, nullptr);
    if (!ctx->tp_wait) { ras_notif_destroy(ctx); return ERROR_NOT_ENOUGH_MEMORY; }
    tt_threadpool_wait_quiet(ctx->tp_wait, ctx->h_event);

    RasChangeNotif notif;
    notif.book_raw = std::move(b);
    notif.ctx = ctx;
    for (const auto &f : files) notif.unix_paths.push_back(f.unix_path);
    HANDLE h = nullptr;
    bool oom = false;
    {
        tt::SysvScopedLock lk(ras_conn_lock);
        if (!tt::try_vec_grow(g_ras_change_notifs, g_ras_change_notifs.size() + 1u)) {
            oom = true;
        } else {
            h = (HANDLE)(g_next_ras_notif++);
            if (!h) h = (HANDLE)(g_next_ras_notif++);
            notif.notif_handle = h;
            if (g_ras_ino_fd < 0) g_ras_ino_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
            if (g_ras_wake_fd < 0) g_ras_wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
            g_ras_change_notifs.push_back(std::move(notif));
            ras_sync_watches_locked();
            if (!g_ras_watch_started && g_ras_ino_fd >= 0 && g_ras_wake_fd >= 0) {
                pthread_t th;
                pthread_attr_t attr;
                pthread_attr_init(&attr);
                pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
                if (pthread_create(&th, &attr, ras_watch_thread, nullptr) == 0)
                    g_ras_watch_started = true;
                pthread_attr_destroy(&attr);
            }
            ras_wake_watcher_locked();
        }
    }
    if (oom) {
        ras_notif_destroy(ctx);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (!tt_poke(phNotif, h)) {
        RasNotifCtx *to_free = nullptr;
        {
            tt::SysvScopedLock lk(ras_conn_lock);
            for (auto it = g_ras_change_notifs.begin(); it != g_ras_change_notifs.end(); ++it) {
                if (it->notif_handle == h) {
                    to_free = it->ctx;
                    g_ras_change_notifs.erase(it);
                    if (g_ras_change_notifs.empty()) g_ras_last_local.clear();
                    ras_sync_watches_locked();
                    ras_wake_watcher_locked();
                    break;
                }
            }
        }
        ras_notif_destroy(to_free);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_RasUnregisterEntryChangeNotification(HANDLE hNotif)
{
    ras_notif_drain_retired();
    if (!hNotif) return ERROR_INVALID_PARAMETER;
    RasNotifCtx *to_free = nullptr;
    bool found_notif = false;
    {
        tt::SysvScopedLock lk(ras_conn_lock);
        for (auto it = g_ras_change_notifs.begin(); it != g_ras_change_notifs.end(); ++it) {
            if (it->notif_handle == hNotif) {
                to_free = it->ctx;
                g_ras_change_notifs.erase(it);
                if (g_ras_change_notifs.empty()) g_ras_last_local.clear();
                ras_sync_watches_locked();
                ras_wake_watcher_locked();
                found_notif = true;
                break;
            }
        }
    }
    ras_notif_destroy(to_free);
    return found_notif ? 0 : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_RasRestoreDefaultLegacyProxySettings(void) { return 0; }
static WINAPI DWORD tt_RasScriptExecute(void *a1, void *a2, void *a3, void *a4)
{
    (void)a2; (void)a3; (void)a4;
    if (!a1) return ERROR_INVALID_HANDLE;
    tt::ScopedLock lk(ras_conn_lock);
    return g_ras_scripts.count(a1) ? 0 : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_RasScriptGetIpAddress(void *h, char *ip)
{
    (void)h;
    if (ip && tt_mem_writable(ip, 1)) *ip = 0;
    return ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_RasScriptInit(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6)
{
    (void)a2; (void)a3; (void)a4; (void)a5;
    void *nullp = nullptr;
    if (!a6 || !tt_probe_poke_copy(a6, &nullp, sizeof nullp)) return ERROR_INVALID_PARAMETER;
    if (!a1 || !ras_conn_exists((HANDLE)a1)) return ERROR_INVALID_HANDLE;
    void *sh = nullptr;
    uint64_t seq = 0;
    {
        tt::SysvScopedLock lk(ras_conn_lock);
        if (!tt::try_hash_insert_probe(g_ras_scripts)) return ERROR_NOT_ENOUGH_MEMORY;
        uintptr_t start = g_next_ras_script;
        do {
            uintptr_t cand = g_next_ras_script++;
            if (!cand) { cand = 0x52530001u; g_next_ras_script = 0x52530002u; }
            if (g_ras_scripts.find((void *)cand) == g_ras_scripts.end()) { sh = (void *)cand; break; }
        } while (g_next_ras_script != start);
        if (!sh) return ERROR_NOT_ENOUGH_MEMORY;
        seq = g_next_ras_script_seq++;
        g_ras_scripts.emplace(sh, RasScriptSession{ seq, (HANDLE)a1, {} });
    }
    if (!tt_probe_poke_copy(a6, &sh, sizeof sh)) {
        tt::SysvScopedLock lk(ras_conn_lock);
        auto it = g_ras_scripts.find(sh);
        if (it != g_ras_scripts.end() && it->second.seq == seq) g_ras_scripts.erase(it);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_RasScriptReceive(void *h, BYTE *buf, DWORD *cb) { (void)h; (void)buf; if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_RasScriptSend(void *h, const BYTE *buf, DWORD cb)
{
    if (cb > 0 && (!buf || !tt_mem_readable(buf, cb))) return ERROR_INVALID_PARAMETER;
    if (!h) return ERROR_INVALID_HANDLE;
    std::vector<BYTE> tmp;
    if (cb > 0) {
        if (!tt::try_vec_grow(tmp, cb)) return ERROR_NOT_ENOUGH_MEMORY;
        tmp.resize(cb);
        if (!tt_peek_copy(tmp.data(), buf, cb)) return ERROR_INVALID_PARAMETER;
    }
    tt::SysvScopedLock lk(ras_conn_lock);
    auto it = g_ras_scripts.find(h);
    if (it == g_ras_scripts.end()) return ERROR_INVALID_HANDLE;
    if (!tmp.empty()) {
        size_t need = 0, ms = it->second.tx.max_size();
        if (!tt::checked_add(it->second.tx.size(), tmp.size(), &need) || need > ms) return ERROR_NOT_ENOUGH_MEMORY;
        if (need > it->second.tx.capacity()) {
            size_t cap = it->second.tx.capacity();
            size_t want = need;
            if (cap) {
                size_t doubled = cap <= ms / 2u ? cap * 2u : ms;
                if (doubled > want) want = doubled;
            }
            if (!tt::try_alloc_probe(want)) {
                if (want == need || !tt::try_alloc_probe(need))
                    return ERROR_NOT_ENOUGH_MEMORY;
                want = need;
            }
            it->second.tx.reserve(want);
        }
        it->second.tx.insert(it->second.tx.end(), tmp.begin(), tmp.end());
    }
    return 0;
}
static WINAPI DWORD tt_RasScriptTerm(void *h)
{
    if (!h) return ERROR_INVALID_HANDLE;
    tt::SysvScopedLock lk(ras_conn_lock);
    return g_ras_scripts.erase(h) ? 0 : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_RasSetAutoTriggerProfile(const WCHAR *book, const WCHAR *entry, void *prof) { (void)prof; return unsupported_for_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasSetAutoTriggerProfileEx(const WCHAR *book, const WCHAR *entry, void *prof, DWORD flags) { (void)prof; (void)flags; return unsupported_for_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasSetEntryAdvancedProperties(const WCHAR *book, const WCHAR *entry, void *props) { (void)props; return unsupported_for_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasSetPerConnectionProxy(const WCHAR *book, const WCHAR *entry, void *cfg) { (void)cfg; return unsupported_for_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasTriggerConnection(const WCHAR *book, const WCHAR *entry, void *opts) { (void)opts; return unsupported_for_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasTriggerConnectionEx(const WCHAR *book, const WCHAR *entry, void *opts, DWORD flags) { (void)opts; (void)flags; return unsupported_for_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasTriggerDisconnection(const WCHAR *book, const WCHAR *entry) { return unsupported_for_entry(wstr(book), wstr(entry)); }
static WINAPI DWORD tt_RasTriggerDisconnectionEx(const WCHAR *book, const WCHAR *entry, DWORD flags) { (void)flags; return unsupported_for_entry(wstr(book), wstr(entry)); }

/* Legacy Win9x RNA / Supervisor / Dial engine exports (ordinals 500..537, 560..569) */
static DWORD rna_req_validate(void *req)
{
    if (!req || !tt_mem_readable(req, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD sz = 0;
    memcpy(&sz, req, sizeof(sz));
    if (sz == 0) return ERROR_INVALID_SIZE;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_RnaEngineRequest(void *req) { return rna_req_validate(req); }
static WINAPI DWORD tt_DialEngineRequest(void *req) { return rna_req_validate(req); }
static WINAPI DWORD tt_SuprvRequest(void *req) { return rna_req_validate(req); }
static WINAPI DWORD tt_DialInMessage(void *msg) { return rna_req_validate(msg); }
static WINAPI DWORD tt_RnaEnumConnEntries(void *buf, DWORD cb, DWORD *n) { (void)buf; (void)cb; if (n && tt_mem_writable(n, sizeof(*n))) *n = 0; return 0; }
static WINAPI DWORD tt_RnaGetConnEntry(const char *name, void *entry)
{
    if (!name || !entry || !tt_mem_writable(entry, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    wstr we(name);
    if (we.invalid || !we.w || !*we.w) return we.err();
    found f;
    if (DWORD r = find_entry(nullptr, we, &f)) return r;
    DWORD sz = sizeof(DWORD);
    memcpy(entry, &sz, sizeof(sz));
    return 0;
}
static void rna_free_tracked(void *p)
{
    if (!p) return;
    bool owned = false;
    {
        tt::SysvScopedLock lk(ras_conn_lock);
        owned = (g_rna_allocs.erase(p) > 0);
    }
    if (owned) tt_heap_free(p);
}
static WINAPI DWORD tt_RnaFreeConnEntry(void *entry) { rna_free_tracked(entry); return 0; }
static WINAPI DWORD tt_RnaSaveConnEntry(void *entry)
{
    if (!entry || !tt_mem_readable(entry, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD sz = 0;
    memcpy(&sz, entry, sizeof(sz));
    if (sz < sizeof(DWORD)) return ERROR_INVALID_SIZE;
    return ERROR_CANNOT_WRITE_PHONEBOOK;
}
static WINAPI DWORD tt_RnaDeleteConnEntry(const char *name) { return tt_RasDeleteEntryA(nullptr, name); }
static WINAPI DWORD tt_RnaRenameConnEntry(const char *old_n, const char *new_n) { return tt_RasRenameEntryA(nullptr, old_n, new_n); }
static WINAPI DWORD tt_RnaValidateEntryName(const char *name) { return tt_RasValidateEntryNameA(nullptr, name); }
static WINAPI DWORD tt_RnaEnumDevices(void *buf, DWORD *cb, DWORD *n) { (void)buf; if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; if (n && tt_mem_writable(n, sizeof(*n))) *n = 0; return 0; }
static WINAPI DWORD tt_RnaGetDeviceInfo(const char *dev, void *info)
{
    bool ok = false;
    (void)ras_ascii_lower(dev, MAX_DEVNAME + 1, &ok);
    if (!ok || !info || !tt_mem_writable(info, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_RnaGetDefaultDevConfig(const char *dev, void *cfg, DWORD *cb) { (void)dev; (void)cfg; if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RnaBuildDevConfig(const char *dev, void *cfg, DWORD *cb) { (void)dev; (void)cfg; if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RnaDevConfigDlg(HWND hwnd, const char *dev, void *cfg)
{
    (void)hwnd;
    bool ok = false;
    (void)ras_ascii_lower(dev, MAX_DEVNAME + 1, &ok);
    if (!ok || (cfg && !tt_mem_readable(cfg, sizeof(DWORD)))) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_RnaFreeDevConfig(void *cfg) { rna_free_tracked(cfg); return 0; }
static WINAPI DWORD tt_RnaActivateEngine(void) { return ERROR_NOT_SUPPORTED; }   /* no Win9x dial engine */
static WINAPI DWORD tt_RnaDeactivateEngine(void) { return 0; }
static WINAPI DWORD tt_SuprvEnumAccessInfo(void *buf, DWORD *cb, DWORD *n) { (void)buf; if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; if (n && tt_mem_writable(n, sizeof(*n))) *n = 0; return 0; }
static WINAPI DWORD tt_SuprvGetAccessInfo(const char *user, void *info)
{
    bool ok = false;
    std::string u = ras_ascii_lower(user, UNLEN_ + 1, &ok);
    if (!ok || !info || !tt_mem_writable(info, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD flags = 0;
    bool found_u = false;
    {
        tt::SysvScopedLock lk(ras_conn_lock);
        auto it = g_suprv_access.find(u);
        if (it != g_suprv_access.end()) { flags = it->second; found_u = true; }
    }
    if (!found_u) return ERROR_FILE_NOT_FOUND;
    if (!tt_probe_poke_copy(info, &flags, sizeof(flags))) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI DWORD tt_SuprvSetAccessInfo(const char *user, void *info)
{
    bool ok = false;
    std::string u = ras_ascii_lower(user, UNLEN_ + 1, &ok);
    DWORD flags = 0;
    if (!ok || !info || !tt_mem_readable(info, sizeof(DWORD)) || !tt_probe_peek_copy(&flags, info, sizeof(flags)))
        return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(ras_conn_lock);
    auto it = g_suprv_access.find(u);
    if (it != g_suprv_access.end()) {
        it->second = flags;
        return 0;
    }
    size_t key_extra = 0;
    if (!tt::checked_add(u.size(), (size_t)1u, &key_extra) ||
        !tt::try_hash_insert_probe(g_suprv_access, key_extra))
        return ERROR_NOT_ENOUGH_MEMORY;
    g_suprv_access.emplace(std::move(u), flags);
    return 0;
}
static WINAPI DWORD tt_SuprvGetAdminConfig(void *cfg)
{
    if (!cfg || !tt_mem_writable(cfg, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD v = __atomic_load_n(&g_suprv_admin_cfg, __ATOMIC_ACQUIRE);
    memcpy(cfg, &v, sizeof(v));
    return 0;
}
static WINAPI DWORD tt_SuprvInitialize(void) { return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_SuprvDeInitialize(void) { return 0; }
static DWORD rna_dial_entry_lookup(const char *entry)
{
    if (!entry) return ERROR_INVALID_PARAMETER;
    wstr we(entry);
    if (we.invalid || !we.w || !*we.w) return we.err();
    found f;
    if (DWORD r = find_entry(nullptr, we, &f)) return r;
    return ERROR_PORT_NOT_AVAILABLE;
}
static WINAPI DWORD tt_RnaUIDial(HWND hwnd, const char *entry) { (void)hwnd; return rna_dial_entry_lookup(entry); }
static WINAPI DWORD tt_RnaImplicitDial(HWND hwnd, const char *entry) { (void)hwnd; return rna_dial_entry_lookup(entry); }
static WINAPI DWORD tt_RasDial16(void *a1, void *a2, void *a3, void *a4)
{
    (void)a1; (void)a3; (void)a4;
    if (!a2 || !tt_mem_readable(a2, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}
static WINAPI DWORD tt_RnaSMMInfoDialog(HWND hwnd, void *info)
{
    (void)hwnd;
    if (!info || !tt_mem_readable(info, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_RnaEnumerateMacNames(void *buf, DWORD *cb, DWORD *n) { (void)buf; if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; if (n && tt_mem_writable(n, sizeof(*n))) *n = 0; return 0; }
static WINAPI DWORD tt_RnaEnumCountryInfo(void *buf, DWORD *cb, DWORD *n) { (void)buf; if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; if (n && tt_mem_writable(n, sizeof(*n))) *n = 0; return 0; }
static WINAPI DWORD tt_RnaGetAreaCodeList(void *buf, DWORD *cb) { (void)buf; if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; return 0; }
static WINAPI DWORD tt_RnaFindDriver(const char *name, void *out)
{
    bool ok = false;
    std::string drv = ras_ascii_lower(name, MAX_PATH_, &ok);
    if (!ok) return ERROR_INVALID_PARAMETER;
    if (out && !tt_mem_writable(out, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    bool found_d = false;
    {
        tt::SysvScopedLock lk(ras_conn_lock);
        found_d = (g_rna_drivers.find(drv) != g_rna_drivers.end());
    }
    if (!found_d) return ERROR_FILE_NOT_FOUND;
    if (out) {
        DWORD one = 1;
        if (!tt_probe_poke_copy(out, &one, sizeof(one))) return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_RnaInstallDriver(const char *name)
{
    bool ok = false;
    std::string drv = ras_ascii_lower(name, MAX_PATH_, &ok);
    if (!ok) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(ras_conn_lock);
    if (g_rna_drivers.find(drv) != g_rna_drivers.end()) return 0;
    size_t key_extra = 0;
    if (!tt::checked_add(drv.size(), (size_t)1u, &key_extra) ||
        !tt::try_hash_insert_probe(g_rna_drivers, key_extra))
        return ERROR_NOT_ENOUGH_MEMORY;
    g_rna_drivers.emplace(std::move(drv));
    return 0;
}
static WINAPI DWORD tt_RnaGetDialSettings(void *settings)
{
    if (!settings || !tt_mem_writable(settings, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD v = __atomic_load_n(&g_rna_dial_settings, __ATOMIC_ACQUIRE);
    memcpy(settings, &v, sizeof(v));
    return 0;
}
static WINAPI DWORD tt_RnaSetDialSettings(void *settings)
{
    if (!settings || !tt_mem_readable(settings, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD v = 0;
    memcpy(&v, settings, sizeof(v));
    __atomic_store_n(&g_rna_dial_settings, v, __ATOMIC_RELEASE);
    return 0;
}
static WINAPI DWORD tt_RnaGetIPInfo(void *info)
{
    if (!info || !tt_mem_writable(info, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD v = __atomic_load_n(&g_rna_ip_info, __ATOMIC_ACQUIRE);
    memcpy(info, &v, sizeof(v));
    return 0;
}
static WINAPI DWORD tt_RnaSetIPInfo(void *info)
{
    if (!info || !tt_mem_readable(info, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD v = 0;
    memcpy(&v, info, sizeof(v));
    __atomic_store_n(&g_rna_ip_info, v, __ATOMIC_RELEASE);
    return 0;
}
static WINAPI DWORD tt_RnaCloseMac(HANDLE h)
{
    if (!h) return ERROR_INVALID_HANDLE;
    tt::SysvScopedLock lk(ras_conn_lock);
    return g_rna_macs.erase(h) ? 0 : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_RnaComplete(HANDLE h, DWORD err)
{
    (void)err;
    if (!h) return ERROR_INVALID_HANDLE;
    return ras_conn_exists(h) ? 0 : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_RnaGetDevicePort(HANDLE h, HANDLE *port) { (void)h; if (port && tt_mem_writable(port, sizeof(*port))) *port = nullptr; return ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_RnaGetUserProfile(void *prof)
{
    if (!prof || !tt_mem_writable(prof, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD zero = 0;
    memcpy(prof, &zero, sizeof(zero));
    return 0;
}
static WINAPI DWORD tt_RnaOpenMac(const char *name, HANDLE *h) { (void)name; if (h && tt_mem_writable(h, sizeof(*h))) *h = nullptr; return ERROR_PORT_NOT_AVAILABLE; }
static WINAPI DWORD tt_RnaSessInitialize(void *ctx)
{
    if (!ctx || !tt_mem_writable(ctx, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD zero = 0;
    memcpy(ctx, &zero, sizeof(zero));
    return ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_RnaStartCallback(HANDLE h, const char *num)
{
    if (num) {
        std::string tmp;
        if (!tt_peek_guest_astr(num, tmp)) return ERROR_INVALID_PARAMETER;
    }
    return ras_conn_exists(h) ? 0 : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_RnaTerminate(HANDLE h) { return tt_RasHangUpA(h); }
static WINAPI DWORD tt_RnaUICallbackDialog(HWND hwnd, char *num, DWORD cb)
{
    (void)hwnd;
    if (cb > 0) {
        if (!num || !tt_mem_writable(num, cb)) return ERROR_INVALID_PARAMETER;
        num[0] = 0;
    }
    return ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_RnaUIUsernamePassword(HWND hwnd, void *cred)
{
    (void)hwnd;
    if (!cred || !tt_mem_writable(cred, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_SUPPORTED;
}

/* ================================================================== Win11 / Server 2025 rasapi32 internal/pbk exports (51) */

namespace {
struct RasPbNode {
    DWORD kind; /* 1=entry, 2=link, 3=phone, 4=port */
    DWORD type;
    std::u16string name;
    std::u16string phone;
};
pthread_mutex_t g_ras_nodes_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<void *, DWORD> g_ras_nodes;

WINAPI void *ras_node_alloc(DWORD kind, DWORD type)
{
    auto *n = new (std::nothrow) RasPbNode{ kind, type, {}, {} };
    if (!n) return nullptr;
    {
        tt::SysvScopedLock g(g_ras_nodes_mu);
        if (!tt::try_hash_insert_probe(g_ras_nodes)) {
            g.unlock();
            delete n;
            return nullptr;
        }
        g_ras_nodes.emplace(n, kind);
    }
    return n;
}
void ras_node_free(void *node, DWORD kind)
{
    if (!node) return;
    RasPbNode *victim = nullptr;
    {
        tt::SysvScopedLock g(g_ras_nodes_mu);
        auto it = g_ras_nodes.find(node);
        if (it == g_ras_nodes.end() || it->second != kind) return;
        victim = (RasPbNode *)node;
        g_ras_nodes.erase(it);
    }
    delete victim;
}
void *ras_node_dup(void *node, DWORD kind)
{
    if (!node) return nullptr;
    RasPbNode copy;
    {
        tt::SysvScopedLock g(g_ras_nodes_mu);
        auto it = g_ras_nodes.find(node);
        if (it == g_ras_nodes.end() || it->second != kind) return nullptr;
        copy = *(const RasPbNode *)node;
    }
    auto *n = new (std::nothrow) RasPbNode(std::move(copy));
    if (!n) return nullptr;
    tt::SysvScopedLock g(g_ras_nodes_mu);
    g_ras_nodes[n] = kind;
    return n;
}
} // namespace

static WINAPI void *tt_CreateEntryNode(BOOL fEmpty) { return ras_node_alloc(1, fEmpty ? 0u : 1u); }
static WINAPI void tt_DestroyEntryNode(void *node) { ras_node_free(node, 1); }
static WINAPI void *tt_DuplicateEntryNode(void *node) { return ras_node_dup(node, 1); }
static WINAPI void *tt_CreateLinkNode(void) { return ras_node_alloc(2, 0); }
static WINAPI void tt_DestroyLinkNode(void *node) { ras_node_free(node, 2); }
static WINAPI void *tt_CreatePhoneNode(void) { return ras_node_alloc(3, 0); }
static WINAPI void tt_DestroyPhoneNode(void *node) { ras_node_free(node, 3); }
static WINAPI void *tt_DuplicatePhoneNode(void *node) { return ras_node_dup(node, 3); }
static WINAPI void *tt_CreatePortNode(void) { return ras_node_alloc(4, 0); }
static WINAPI void tt_DestroyPortNode(void *node) { ras_node_free(node, 4); }

static WINAPI DWORD tt_ChangeEntryType(void *pbk, void *node, DWORD new_type)
{
    (void)pbk;
    if (!node) return ERROR_INVALID_PARAMETER;
    tt::ScopedLock g(g_ras_nodes_mu);
    auto it = g_ras_nodes.find(node);
    if (it == g_ras_nodes.end() || it->second != 1) return ERROR_INVALID_PARAMETER;
    ((RasPbNode *)node)->type = new_type;
    return 0;
}

static WINAPI DWORD tt_ComputeHashFromEntryName(const WCHAR *name)
{
    if (!name || !tt_mem_readable(name, sizeof(WCHAR))) return 0;
    DWORD h = TT_FNV1A_32_OFFSET;
    for (size_t i = 0; i < 256; i++) {
        WCHAR c = 0;
        if (!tt_mem_readable(name + i, sizeof c)) break;
        memcpy(&c, name + i, sizeof c);
        if (!c) break;
        if (c >= u'A' && c <= u'Z') c += 32;
        h = (h ^ (DWORD)c) * TT_FNV1A_32_PRIME;
    }
    return h;
}

static WINAPI DWORD tt_CopyToPbport(void *dst, const void *src) { (void)dst; (void)src; return 0; }
static WINAPI BOOL tt_DoesProtocolListInfoContain(const void *list, DWORD proto) { (void)list; (void)proto; return FALSE; }
static WINAPI BOOL tt_IsProtocolListInfoEmpty(const void *list) { return list == nullptr ? TRUE : FALSE; }
static WINAPI BOOL tt_IsProtocolListInfoValid(const void *list) { return list != nullptr ? TRUE : FALSE; }

static WINAPI DWORD tt_DwGetCustomAuthData(const WCHAR *pbk, const WCHAR *entry, BYTE *data, DWORD *cb)
{ return tt_RasGetCustomAuthDataW(pbk, entry, data, cb); }
static WINAPI DWORD tt_DwSetCustomAuthData(const WCHAR *pbk, const WCHAR *entry, BYTE *data, DWORD cb)
{ return tt_RasSetCustomAuthDataW(pbk, entry, data, cb); }
static WINAPI DWORD tt_DwGetCustomDllEntryPoint(const WCHAR *dll, BOOL fAdmin, void **fn)
{ (void)dll; (void)fAdmin; if (fn && tt_mem_writable(fn, sizeof *fn)) *fn = nullptr; return ERROR_FILE_NOT_FOUND; }
static WINAPI DWORD tt_DwGetEntryMode(const WCHAR *pbk, const WCHAR *entry, DWORD *mode)
{
    (void)pbk; (void)entry;
    if (!mode || !tt_mem_writable(mode, sizeof *mode)) return ERROR_INVALID_PARAMETER;
    *mode = 0;
    return 0;
}

static WINAPI DWORD tt_EnableOrDisableNetComponent(const WCHAR *comp, BOOL enable)
{ (void)comp; (void)enable; return 0; }
static WINAPI BOOL tt_FIsNetComponentListed(const WCHAR *comp, void *list)
{ (void)comp; (void)list; return FALSE; }
static WINAPI void *tt_EntryNodeFromName(void *list, const WCHAR *name) { (void)list; (void)name; return nullptr; }
static WINAPI void *tt_GetFirstPhoneNode(void *link) { (void)link; return nullptr; }
static WINAPI DWORD tt_GetCountryCodeAndID(DWORD *country_id, DWORD *country_code)
{
    if (country_id && tt_mem_writable(country_id, sizeof *country_id)) *country_id = 1;
    if (country_code && tt_mem_writable(country_code, sizeof *country_code)) *country_code = 1;
    return 0;
}
static WINAPI DWORD tt_GetOverridableParam(const WCHAR *pbk, const WCHAR *entry, DWORD param, void *val)
{ (void)pbk; (void)entry; (void)param; (void)val; return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY; }
static WINAPI DWORD tt_GetPbkAndEntryName(const WCHAR *pbk, const WCHAR *entry, DWORD flags, WCHAR *out_pbk, WCHAR *out_entry)
{
    (void)pbk; (void)entry; (void)flags;
    if (out_pbk && tt_mem_writable(out_pbk, sizeof(WCHAR))) out_pbk[0] = 0;
    if (out_entry && tt_mem_writable(out_entry, sizeof(WCHAR))) out_entry[0] = 0;
    return 0;
}
static WINAPI BOOL tt_GetPhonebookDirectory(DWORD mode, WCHAR *buf)
{
    (void)mode;
    static const char16_t kDir[] = u"C:\\ProgramData\\Microsoft\\Network\\Connections\\Pbk\\";
    if (!buf || !tt_mem_writable(buf, sizeof kDir)) return FALSE;
    memcpy(buf, kDir, sizeof kDir);
    return TRUE;
}
static WINAPI BOOL tt_GetPersonalPhonebookPath(const WCHAR *dir, WCHAR *buf)
{
    (void)dir;
    static const char16_t kP[] = u"C:\\ProgramData\\Microsoft\\Network\\Connections\\Pbk\\rasphone.pbk";
    if (!buf || !tt_mem_writable(buf, sizeof kP)) return FALSE;
    memcpy(buf, kP, sizeof kP);
    return TRUE;
}
static WINAPI BOOL tt_GetPublicPhonebookPath(WCHAR *buf)
{
    return tt_GetPersonalPhonebookPath(nullptr, buf);
}
static WINAPI DWORD tt_GetPreferredDestinationForEntry(const WCHAR *pbk, const WCHAR *entry, WCHAR *dest, DWORD *cch)
{
    (void)pbk; (void)entry; (void)dest;
    if (cch && tt_mem_writable(cch, sizeof *cch)) *cch = 0;
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}
static WINAPI BOOL tt_IsCredentialIsolationEnabled(void) { return FALSE; }
static WINAPI BOOL tt_IsPublicPhonebook(const WCHAR *pbk) { return tt_RasIsPublicPhonebook(pbk); }
static WINAPI BOOL tt_IsRouterPhonebook(const WCHAR *pbk) { (void)pbk; return FALSE; }
static WINAPI BOOL tt_IsValidPbportForVPNStrategy(const void *port, DWORD strategy)
{ (void)port; (void)strategy; return FALSE; }
static WINAPI DWORD tt_LoadPortsList2(HANDLE h, void *list, BOOL fRouter)
{ (void)h; (void)list; (void)fRouter; return 0; }
static WINAPI DWORD tt_PbdevicetypeFromPszType(const WCHAR *psz_type) { (void)psz_type; return 0; }
static WINAPI DWORD tt_RdtFromPbdt(DWORD pbdt, DWORD flags) { (void)pbdt; (void)flags; return 0; }
static WINAPI DWORD tt_ReadPhonebookFile(const WCHAR *path, void *user, const WCHAR *entry, DWORD flags, void *out)
{ (void)path; (void)user; (void)entry; (void)flags; (void)out; return ERROR_FILE_NOT_FOUND; }
static WINAPI void tt_ClosePhonebookFile(void *file) { (void)file; }
static WINAPI DWORD tt_WritePhonebookFile(void *file, const WCHAR *section) { (void)file; (void)section; return 0; }
static WINAPI DWORD tt_RasGetErrorStringEx(UINT err, WCHAR *buf, DWORD cch, DWORD flags)
{ (void)flags; return tt_RasGetErrorStringW(err, buf, cch); }
static WINAPI BOOL tt_RasMobileCore(void) { return FALSE; }
static WINAPI void tt_RasParserSetThreadHandle(HANDLE h) { (void)h; }
static WINAPI DWORD tt_RasRemoveToastNotification(const WCHAR *entry) { (void)entry; return 0; }
static WINAPI DWORD tt_RasShowToastNotificationEx(const WCHAR *entry, const WCHAR *title, const WCHAR *body, DWORD flags)
{ (void)entry; (void)title; (void)body; (void)flags; return 0; }
static WINAPI DWORD tt_RasWriteSharedPbkOptions(const WCHAR *pbk, DWORD flags) { (void)pbk; (void)flags; return 0; }
static WINAPI void tt_SetDefaultModemSettings(void *link) { (void)link; }
static WINAPI DWORD tt_UnInitializeRAS(void) { tt_DwRasUninitialize(); return 0; }
static WINAPI DWORD tt_UpdatePreferredVPNDestinationInRegistry(const WCHAR *entry, const WCHAR *dest)
{ (void)entry; (void)dest; return 0; }
static WINAPI BOOL tt_ValidateEntryName(const WCHAR *entry)
{ return tt_RasValidateEntryNameW(nullptr, entry) == 0 ? TRUE : FALSE; }

TT_EXPORTS("rasapi32", rasapi32,
    /* Win11 / Server 2025 internal/pbk completion (51) */
    TT_X(ChangeEntryType), TT_X(ClosePhonebookFile), TT_X(ComputeHashFromEntryName), TT_X(CopyToPbport),
    TT_X(CreateEntryNode), TT_X(CreateLinkNode), TT_X(CreatePhoneNode), TT_X(CreatePortNode),
    TT_X(DestroyEntryNode), TT_X(DestroyLinkNode), TT_X(DestroyPhoneNode), TT_X(DestroyPortNode),
    TT_X(DoesProtocolListInfoContain), TT_X(DuplicateEntryNode), TT_X(DuplicatePhoneNode),
    TT_X(DwGetCustomAuthData), TT_X(DwGetCustomDllEntryPoint), TT_X(DwGetEntryMode), TT_X(DwSetCustomAuthData),
    TT_X(EnableOrDisableNetComponent), TT_X(EntryNodeFromName), TT_X(FIsNetComponentListed),
    TT_X(GetCountryCodeAndID), TT_X(GetFirstPhoneNode), TT_X(GetOverridableParam), TT_X(GetPbkAndEntryName),
    TT_X(GetPersonalPhonebookPath), TT_X(GetPhonebookDirectory), TT_X(GetPreferredDestinationForEntry),
    TT_X(GetPublicPhonebookPath), TT_X(IsCredentialIsolationEnabled), TT_X(IsProtocolListInfoEmpty),
    TT_X(IsProtocolListInfoValid), TT_X(IsPublicPhonebook), TT_X(IsRouterPhonebook),
    TT_X(IsValidPbportForVPNStrategy), TT_X(LoadPortsList2), TT_X(PbdevicetypeFromPszType),
    TT_X(RasGetErrorStringEx), TT_X(RasMobileCore), TT_X(RasParserSetThreadHandle),
    TT_X(RasRemoveToastNotification), TT_X(RasShowToastNotificationEx), TT_X(RasWriteSharedPbkOptions),
    TT_X(RdtFromPbdt), TT_X(ReadPhonebookFile), TT_X(SetDefaultModemSettings),
    TT_X(UnInitializeRAS), TT_X(UpdatePreferredVPNDestinationInRegistry), TT_X(ValidateEntryName),
    TT_X(WritePhonebookFile),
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
