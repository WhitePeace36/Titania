/*
 * Native Wifi (wlanapi.dll): Windows WLAN Client API backed by Linux wireless interfaces
 * (/sys/class/net/<if>/{wireless,phy80211}, /proc/net/wireless, nl80211 over NETLINK_GENERIC)
 * and Titania's shared interface/GUID state (src/iphlpapi_shared.h, src/netlist.h).
 *
 * Works without D-Bus or NetworkManager (including inside bwrap): machines without a wireless
 * adapter report a valid 0-item interface list, matching a desktop Windows host without Wi-Fi;
 * hosts with a Wi-Fi card expose live interface state, SSID/BSSID/channel/RSSI, radio rfkill
 * state, kernel statistics, cached scan BSS/available networks, and connection notifications.
 */
#include "titania.h"
#include "com.h"
#include "netlist.h"
#include "iphlpapi_shared.h"
#include "util/box_vec.h"
#include "util/fiber_tls.h"
#include "util/poll_eintr.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/io_threads.h"
#include "util/lru_map.h"
#include "util/random.h"
#include "util/readlink_str.h"
#include "util/try_alloc.h"
#include "util/plain_lock.h"
#include "util/unwind_undo.h"
#include "util/unwind_lock.h"
#include "util/retire_drain.h"
#include "util/wipe.h"
#include "util/sysv_lock.h"
#include <new>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#include <net/if.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <deque>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

/* ------------------------------------------------------------------ Win32 error codes & WLAN constants */

enum : DWORD {
    ERR_SUCCESS_                = 0,
    ERR_FILE_NOT_FOUND_         = 2,
    ERR_ACCESS_DENIED_          = 5,
    ERR_INVALID_HANDLE_         = 6,
    ERR_NOT_ENOUGH_MEMORY_      = 8,
    ERR_NOT_SUPPORTED_          = 50,
    ERR_INVALID_PARAMETER_      = 87,
    ERR_INSUFFICIENT_BUFFER_    = 122,
    ERR_ALREADY_EXISTS_         = 183,
    ERR_MORE_DATA_              = 234,
    ERR_NOT_FOUND_              = 1168,
    ERR_BAD_CONFIGURATION_      = 1610,
    ERR_INVALID_STATE_          = 5023,
    ERR_REMOTE_SESSION_LIMIT_   = 1220,
};

constexpr size_t WLAN_MAX_NAME_LEN = 256;
constexpr size_t DOT11_SSID_MAX_LEN = 32;
constexpr size_t WLAN_MAX_PHY_TYPE_NUM = 8;
constexpr size_t WLAN_MAX_PHY_IDX = 64;
constexpr size_t DOT11_RATE_SET_MAX_LEN = 126;

enum : DWORD {
    WLAN_NOTIF_SRC_NONE     = 0x00000000,
    WLAN_NOTIF_SRC_ACM      = 0x00000008,
    WLAN_NOTIF_SRC_MSM      = 0x00000010,
    WLAN_NOTIF_SRC_SECURITY = 0x00000020,
    WLAN_NOTIF_SRC_IHV      = 0x00000040,
    WLAN_NOTIF_SRC_HNWK     = 0x00000080,
    WLAN_NOTIF_SRC_ALL      = 0x0000ffff,
};

enum : DWORD {
    WLAN_IF_STATE_NOT_READY    = 0,
    WLAN_IF_STATE_CONNECTED    = 1,
    WLAN_IF_STATE_ADHOC_FORMED = 2,
    WLAN_IF_STATE_DISCONNECTING = 3,
    WLAN_IF_STATE_DISCONNECTED = 4,
    WLAN_IF_STATE_ASSOCIATING  = 5,
    WLAN_IF_STATE_DISCOVERING  = 6,
    WLAN_IF_STATE_AUTH         = 7,
};

enum : DWORD {
    WLAN_CONN_MODE_PROFILE = 0,
    WLAN_CONN_MODE_AUTO    = 4,
};

enum : DWORD {
    DOT11_BSS_INFRA = 1,
    DOT11_BSS_IND   = 2,
    DOT11_BSS_ANY   = 3,
};

enum : DWORD {
    DOT11_PHY_UNKNOWN = 0,
    DOT11_PHY_OFDM    = 4,
    DOT11_PHY_HRDSSS  = 5,
    DOT11_PHY_ERP     = 6,
    DOT11_PHY_HT      = 7,
    DOT11_PHY_VHT     = 8,
    DOT11_PHY_HE      = 10,
};

enum : DWORD {
    DOT11_AUTH_OPEN     = 1,
    DOT11_AUTH_SHARED   = 2,
    DOT11_AUTH_WPA      = 3,
    DOT11_AUTH_WPA_PSK  = 4,
    DOT11_AUTH_RSNA     = 6,
    DOT11_AUTH_RSNA_PSK = 7,
};

enum : DWORD {
    DOT11_CIPHER_NONE = 0,
    DOT11_CIPHER_WEP40 = 1,
    DOT11_CIPHER_TKIP = 2,
    DOT11_CIPHER_CCMP = 4,
    DOT11_CIPHER_WEP  = 0x101,
};

enum : DWORD {
    DOT11_RADIO_UNKNOWN = 0,
    DOT11_RADIO_ON      = 1,
    DOT11_RADIO_OFF     = 2,
};

enum : DWORD {
    WLAN_OPCODE_VAL_QUERY_ONLY   = 0,
    WLAN_OPCODE_VAL_GROUP_POLICY = 1,
    WLAN_OPCODE_VAL_USER         = 2,
    WLAN_OPCODE_VAL_INVALID      = 3,
};

enum : DWORD {
    OP_AUTOCONF_ENABLED     = 1,
    OP_BG_SCAN_ENABLED      = 2,
    OP_MEDIA_STREAMING      = 3,
    OP_RADIO_STATE          = 4,
    OP_BSS_TYPE             = 5,
    OP_INTERFACE_STATE      = 6,
    OP_CURRENT_CONNECTION   = 7,
    OP_CHANNEL_NUMBER       = 8,
    OP_SUPP_INFRA_PAIRS     = 9,
    OP_SUPP_ADHOC_PAIRS     = 10,
    OP_SUPP_COUNTRIES       = 11,
    OP_CURRENT_OP_MODE      = 12,
    OP_SUPP_SAFE_MODE       = 13,
    OP_CERT_SAFE_MODE       = 14,
    OP_HOSTED_NET_CAPABLE   = 15,
    OP_MFP_CAPABLE          = 16,
    OP_SEC_STA_INTERFACES   = 17,
    OP_SEC_STA_SYNC_CONN    = 18,
    OP_STATISTICS           = 0x10000101,
    OP_RSSI                 = 0x10000102,
};

enum : DWORD {
    AC_OP_SHOW_DENIED        = 1,
    AC_OP_POWER_SETTING      = 2,
    AC_OP_ONLY_GP_PROFILES   = 3,
    AC_OP_ALLOW_EXPLICIT     = 4,
    AC_OP_BLOCK_PERIOD       = 5,
    AC_OP_VIRTUAL_STATION    = 6,
};

enum : DWORD {
    WLAN_NOTIF_ACM_SCAN_COMPLETE      = 7,
    WLAN_NOTIF_ACM_CONNECTION_COMPLETE = 10,
    WLAN_NOTIF_ACM_INTERFACE_ARRIVAL  = 13,
    WLAN_NOTIF_ACM_INTERFACE_REMOVAL  = 14,
    WLAN_NOTIF_ACM_DISCONNECTED       = 21,
};

enum : DWORD {
    WLAN_AVAIL_CONNECTED   = 0x00000001,
    WLAN_AVAIL_HAS_PROFILE = 0x00000002,
};

enum : DWORD {
    WLAN_HOSTED_UNAVAILABLE = 0,
    WLAN_HOSTED_IDLE        = 1,
    WLAN_HOSTED_OP_CONN     = 0,
    WLAN_HOSTED_OP_SEC      = 1,
    WLAN_HOSTED_OP_PROFILE  = 2,
    WLAN_HOSTED_OP_ENABLE   = 3,
    WLAN_HOSTED_REASON_SUCCESS    = 0,
    WLAN_HOSTED_REASON_BAD_PARAMS = 4,
    WLAN_HOSTED_REASON_IF_UNAVAIL = 12,
};

enum : DWORD {
    WLAN_REASON_SUCCESS = 0,
    WLAN_REASON_UNKNOWN = 0x10001,
    WLAN_REASON_INVALID_PROFILE_SCHEMA = 0x80001,
};

/* ------------------------------------------------------------------ Windows ABI structs (x64 & i386 pinned) */

struct DOT11_SSID_ {
    ULONG uSSIDLength;
    BYTE ucSSID[DOT11_SSID_MAX_LEN];
};
static_assert(sizeof(DOT11_SSID_) == 36);

struct WLAN_INTERFACE_INFO_ {
    GUID InterfaceGuid;
    WCHAR strInterfaceDescription[WLAN_MAX_NAME_LEN];
    DWORD isState;
};
static_assert(sizeof(WLAN_INTERFACE_INFO_) == 532);
static_assert(offsetof(WLAN_INTERFACE_INFO_, isState) == 528);

struct WLAN_INTERFACE_INFO_LIST_ {
    DWORD dwNumberOfItems;
    DWORD dwIndex;
    WLAN_INTERFACE_INFO_ InterfaceInfo[1];
};
static_assert(offsetof(WLAN_INTERFACE_INFO_LIST_, InterfaceInfo) == 8);

struct WLAN_ASSOCIATION_ATTRIBUTES_ {
    DOT11_SSID_ dot11Ssid;
    DWORD dot11BssType;
    BYTE dot11Bssid[6];
    DWORD dot11PhyType;
    ULONG uDot11PhyIndex;
    ULONG wlanSignalQuality;
    ULONG ulRxRate;
    ULONG ulTxRate;
};
static_assert(sizeof(WLAN_ASSOCIATION_ATTRIBUTES_) == 68);
static_assert(offsetof(WLAN_ASSOCIATION_ATTRIBUTES_, dot11Bssid) == 40);
static_assert(offsetof(WLAN_ASSOCIATION_ATTRIBUTES_, dot11PhyType) == 48);

struct WLAN_SECURITY_ATTRIBUTES_ {
    BOOL bSecurityEnabled;
    BOOL bOneXEnabled;
    DWORD dot11AuthAlgorithm;
    DWORD dot11CipherAlgorithm;
};
static_assert(sizeof(WLAN_SECURITY_ATTRIBUTES_) == 16);

struct WLAN_CONNECTION_ATTRIBUTES_ {
    DWORD isState;
    DWORD wlanConnectionMode;
    WCHAR strProfileName[WLAN_MAX_NAME_LEN];
    WLAN_ASSOCIATION_ATTRIBUTES_ wlanAssociationAttributes;
    WLAN_SECURITY_ATTRIBUTES_ wlanSecurityAttributes;
};
static_assert(sizeof(WLAN_CONNECTION_ATTRIBUTES_) == 604);
static_assert(offsetof(WLAN_CONNECTION_ATTRIBUTES_, wlanAssociationAttributes) == 520);
static_assert(offsetof(WLAN_CONNECTION_ATTRIBUTES_, wlanSecurityAttributes) == 588);

struct WLAN_AVAILABLE_NETWORK_ {
    WCHAR strProfileName[WLAN_MAX_NAME_LEN];
    DOT11_SSID_ dot11Ssid;
    DWORD dot11BssType;
    ULONG uNumberOfBssids;
    BOOL bNetworkConnectable;
    DWORD wlanNotConnectableReason;
    ULONG uNumberOfPhyTypes;
    DWORD dot11PhyTypes[WLAN_MAX_PHY_TYPE_NUM];
    BOOL bMorePhyTypes;
    ULONG wlanSignalQuality;
    BOOL bSecurityEnabled;
    DWORD dot11DefaultAuthAlgorithm;
    DWORD dot11DefaultCipherAlgorithm;
    DWORD dwFlags;
    DWORD dwReserved;
};
static_assert(sizeof(WLAN_AVAILABLE_NETWORK_) == 628);

struct WLAN_AVAILABLE_NETWORK_LIST_ {
    DWORD dwNumberOfItems;
    DWORD dwIndex;
    WLAN_AVAILABLE_NETWORK_ Network[1];
};
static_assert(sizeof(WLAN_AVAILABLE_NETWORK_LIST_) == 636);

struct DOT11_ACCESSNETWORKOPTIONS_ {
    BYTE AccessNetworkType, Internet, ASRA, ESR, UESA;
};
struct DOT11_VENUEINFO_ {
    BYTE VenueGroup, VenueType;
};

struct WLAN_AVAILABLE_NETWORK_V2_ {
    WCHAR strProfileName[WLAN_MAX_NAME_LEN];
    DOT11_SSID_ dot11Ssid;
    DWORD dot11BssType;
    ULONG uNumberOfBssids;
    BOOL bNetworkConnectable;
    DWORD wlanNotConnectableReason;
    ULONG uNumberOfPhyTypes;
    DWORD dot11PhyTypes[WLAN_MAX_PHY_TYPE_NUM];
    BOOL bMorePhyTypes;
    ULONG wlanSignalQuality;
    BOOL bSecurityEnabled;
    DWORD dot11DefaultAuthAlgorithm;
    DWORD dot11DefaultCipherAlgorithm;
    DWORD dwFlags;
    DOT11_ACCESSNETWORKOPTIONS_ AccessNetworkOptions;
    BYTE dot11HESSID[6];
    DOT11_VENUEINFO_ VenueInfo;
    DWORD dwReserved;
};
static_assert(sizeof(WLAN_AVAILABLE_NETWORK_V2_) == 644);
static_assert(offsetof(WLAN_AVAILABLE_NETWORK_V2_, AccessNetworkOptions) == 624);
static_assert(offsetof(WLAN_AVAILABLE_NETWORK_V2_, dot11HESSID) == 629);
static_assert(offsetof(WLAN_AVAILABLE_NETWORK_V2_, VenueInfo) == 635);
static_assert(offsetof(WLAN_AVAILABLE_NETWORK_V2_, dwReserved) == 640);

struct WLAN_AVAILABLE_NETWORK_LIST_V2_ {
    DWORD dwNumberOfItems;
    DWORD dwIndex;
    WLAN_AVAILABLE_NETWORK_V2_ Network[1];
};
static_assert(sizeof(WLAN_AVAILABLE_NETWORK_LIST_V2_) == 652);

struct WLAN_RATE_SET_ {
    ULONG uRateSetLength;
    WORD usRateSet[DOT11_RATE_SET_MAX_LEN];
};
static_assert(sizeof(WLAN_RATE_SET_) == 256);

struct WLAN_BSS_ENTRY_ {
    DOT11_SSID_ dot11Ssid;
    ULONG uPhyId;
    BYTE dot11Bssid[6];
    DWORD dot11BssType;
    DWORD dot11BssPhyType;
    int32_t lRssi;
    ULONG uLinkQuality;
    BYTE bInRegDomain;
    WORD usBeaconPeriod;
    alignas(8) uint64_t ullTimestamp;
    alignas(8) uint64_t ullHostTimestamp;
    WORD usCapabilityInformation;
    ULONG ulChCenterFrequency;
    WLAN_RATE_SET_ wlanRateSet;
    ULONG ulIeOffset;
    ULONG ulIeSize;
};
static_assert(sizeof(WLAN_BSS_ENTRY_) == 360);
static_assert(offsetof(WLAN_BSS_ENTRY_, ullTimestamp) == 72);
static_assert(offsetof(WLAN_BSS_ENTRY_, usCapabilityInformation) == 88);
static_assert(offsetof(WLAN_BSS_ENTRY_, ulChCenterFrequency) == 92);
static_assert(offsetof(WLAN_BSS_ENTRY_, wlanRateSet) == 96);
static_assert(offsetof(WLAN_BSS_ENTRY_, ulIeOffset) == 352);

struct WLAN_BSS_LIST_ {
    DWORD dwTotalSize;
    DWORD dwNumberOfItems;
    WLAN_BSS_ENTRY_ wlanBssEntries[1];
};
static_assert(sizeof(WLAN_BSS_LIST_) == 368);
static_assert(offsetof(WLAN_BSS_LIST_, wlanBssEntries) == 8);

struct WLAN_PROFILE_INFO_ {
    WCHAR strProfileName[WLAN_MAX_NAME_LEN];
    DWORD dwFlags;
};
static_assert(sizeof(WLAN_PROFILE_INFO_) == 516);

struct WLAN_PROFILE_INFO_LIST_ {
    DWORD dwNumberOfItems;
    DWORD dwIndex;
    WLAN_PROFILE_INFO_ ProfileInfo[1];
};
static_assert(sizeof(WLAN_PROFILE_INFO_LIST_) == 524);

struct WLAN_INTERFACE_CAPABILITY_ {
    DWORD interfaceType;
    BOOL bDot11DSupported;
    DWORD dwMaxDesiredSsidListSize;
    DWORD dwMaxDesiredBssidListSize;
    DWORD dwNumberOfSupportedPhys;
    DWORD dot11PhyTypes[WLAN_MAX_PHY_IDX];
};
static_assert(sizeof(WLAN_INTERFACE_CAPABILITY_) == 276);

struct WLAN_PHY_RADIO_STATE_ {
    DWORD dwPhyIndex;
    DWORD dot11SoftwareRadioState;
    DWORD dot11HardwareRadioState;
};
struct WLAN_RADIO_STATE_ {
    DWORD dwNumberOfPhys;
    WLAN_PHY_RADIO_STATE_ PhyRadioState[WLAN_MAX_PHY_IDX];
};
static_assert(sizeof(WLAN_RADIO_STATE_) == 772);

struct WLAN_MAC_FRAME_STATISTICS_ {
    alignas(8) uint64_t ullTransmittedFrameCount;
    alignas(8) uint64_t ullReceivedFrameCount;
    alignas(8) uint64_t ullWEPExcludedCount;
    alignas(8) uint64_t ullTKIPLocalMICFailures;
    alignas(8) uint64_t ullTKIPReplays;
    alignas(8) uint64_t ullTKIPICVErrorCount;
    alignas(8) uint64_t ullCCMPReplays;
    alignas(8) uint64_t ullCCMPDecryptErrors;
    alignas(8) uint64_t ullWEPUndecryptableCount;
    alignas(8) uint64_t ullWEPICVErrorCount;
    alignas(8) uint64_t ullDecryptSuccessCount;
    alignas(8) uint64_t ullDecryptFailureCount;
};
static_assert(sizeof(WLAN_MAC_FRAME_STATISTICS_) == 96);

struct WLAN_PHY_FRAME_STATISTICS_ {
    alignas(8) uint64_t ullTransmittedFrameCount;
    alignas(8) uint64_t ullMulticastTransmittedFrameCount;
    alignas(8) uint64_t ullFailedCount;
    alignas(8) uint64_t ullRetryCount;
    alignas(8) uint64_t ullMultipleRetryCount;
    alignas(8) uint64_t ullMaxTXLifetimeExceededCount;
    alignas(8) uint64_t ullTransmittedFragmentCount;
    alignas(8) uint64_t ullRTSSuccessCount;
    alignas(8) uint64_t ullRTSFailureCount;
    alignas(8) uint64_t ullACKFailureCount;
    alignas(8) uint64_t ullReceivedFrameCount;
    alignas(8) uint64_t ullMulticastReceivedFrameCount;
    alignas(8) uint64_t ullPromiscuousReceivedFrameCount;
    alignas(8) uint64_t ullMaxRXLifetimeExceededCount;
    alignas(8) uint64_t ullFrameDuplicateCount;
    alignas(8) uint64_t ullReceivedFragmentCount;
    alignas(8) uint64_t ullPromiscuousReceivedFragmentCount;
    alignas(8) uint64_t ullFCSErrorCount;
};
static_assert(sizeof(WLAN_PHY_FRAME_STATISTICS_) == 144);

struct WLAN_STATISTICS_ {
    alignas(8) uint64_t ullFourWayHandshakeFailures;
    alignas(8) uint64_t ullTKIPCounterMeasuresInvoked;
    alignas(8) uint64_t ullReserved;
    WLAN_MAC_FRAME_STATISTICS_ MacUcastCounters;
    WLAN_MAC_FRAME_STATISTICS_ MacMcastCounters;
    DWORD dwNumberOfPhys;
    WLAN_PHY_FRAME_STATISTICS_ PhyCounters[1];
};
static_assert(sizeof(WLAN_STATISTICS_) == 368);
static_assert(offsetof(WLAN_STATISTICS_, dwNumberOfPhys) == 216);
static_assert(offsetof(WLAN_STATISTICS_, PhyCounters) == 224);

struct WLAN_NOTIFICATION_DATA_ {
    DWORD NotificationSource;
    DWORD NotificationCode;
    GUID InterfaceGuid;
    DWORD dwDataSize;
    void *pData;
};
static_assert(sizeof(WLAN_NOTIFICATION_DATA_) == (TT_64 ? 40 : 32));
static_assert(offsetof(WLAN_NOTIFICATION_DATA_, pData) == (TT_64 ? 32 : 28));

struct WLAN_CONNECTION_NOTIFICATION_DATA_ {
    DWORD wlanConnectionMode;
    WCHAR strProfileName[WLAN_MAX_NAME_LEN];
    DOT11_SSID_ dot11Ssid;
    DWORD dot11BssType;
    BOOL bSecurityEnabled;
    DWORD wlanReasonCode;
    DWORD dwFlags;
    WCHAR strProfileXml[1];
};
static_assert(sizeof(WLAN_CONNECTION_NOTIFICATION_DATA_) == 572);
static_assert(offsetof(WLAN_CONNECTION_NOTIFICATION_DATA_, dot11Ssid) == 516);
static_assert(offsetof(WLAN_CONNECTION_NOTIFICATION_DATA_, wlanReasonCode) == 560);
static_assert(offsetof(WLAN_CONNECTION_NOTIFICATION_DATA_, strProfileXml) == 568);

typedef void (WINAPI *WLAN_NOTIFICATION_CALLBACK_)(WLAN_NOTIFICATION_DATA_ *, void *);

struct WLAN_RAW_DATA_ {
    DWORD dwDataSize;
    BYTE DataBlob[1];
};
static_assert(sizeof(WLAN_RAW_DATA_) == 8);

struct WLAN_RAW_DATA_LIST_ {
    DWORD dwTotalSize;
    DWORD dwNumberOfItems;
    struct {
        DWORD dwDataOffset;
        DWORD dwDataSize;
    } DataList[1];
};
static_assert(sizeof(WLAN_RAW_DATA_LIST_) == 16);

struct DOT11_NETWORK_ {
    DOT11_SSID_ dot11Ssid;
    DWORD dot11BssType;
};
static_assert(sizeof(DOT11_NETWORK_) == 40);

struct DOT11_NETWORK_LIST_ {
    DWORD dwNumberOfItems;
    DWORD dwIndex;
    DOT11_NETWORK_ Network[1];
};
static_assert(sizeof(DOT11_NETWORK_LIST_) == 48);

struct DOT11_AUTH_CIPHER_PAIR_ {
    DWORD AuthAlgoId;
    DWORD CipherAlgoId;
};
struct WLAN_AUTH_CIPHER_PAIR_LIST_ {
    DWORD dwNumberOfItems;
    DOT11_AUTH_CIPHER_PAIR_ pAuthCipherPairList[1];
};

struct EAP_TYPE_ {
    BYTE type;
    DWORD dwVendorId;
    DWORD dwVendorType;
};
struct EAP_METHOD_TYPE_ {
    EAP_TYPE_ eapType;
    DWORD dwAuthorId;
};
static_assert(sizeof(EAP_METHOD_TYPE_) == 16);

struct WLAN_CONNECTION_PARAMETERS_ {
    DWORD wlanConnectionMode;
    const WCHAR *strProfile;
    DOT11_SSID_ *pDot11Ssid;
    void *pDesiredBssidList;
    DWORD dot11BssType;
    DWORD dwFlags;
};
static_assert(sizeof(WLAN_CONNECTION_PARAMETERS_) == (TT_64 ? 40 : 24));

struct WLAN_HOSTED_NETWORK_PEER_STATE_ {
    BYTE PeerMacAddress[6];
    DWORD PeerAuthState;
};
struct WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS_ {
    DOT11_SSID_ hostedNetworkSSID;
    DWORD dwMaxNumberOfPeers;
};
static_assert(sizeof(WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS_) == 40);

struct WLAN_HOSTED_NETWORK_SECURITY_SETTINGS_ {
    DWORD dot11AuthAlgo;
    DWORD dot11CipherAlgo;
};
static_assert(sizeof(WLAN_HOSTED_NETWORK_SECURITY_SETTINGS_) == 8);

struct WLAN_COUNTRY_OR_REGION_STRING_LIST_ {
    DWORD dwNumberOfItems;
    char pCountryOrRegionStringList[1][3];
};

struct WLAN_HOSTED_NETWORK_STATUS_ {
    DWORD HostedNetworkState;
    GUID IPDeviceID;
    BYTE wlanHostedNetworkBSSID[6];
    DWORD dot11PhyType;
    ULONG ulChannelFrequency;
    DWORD dwNumberOfPeers;
    WLAN_HOSTED_NETWORK_PEER_STATE_ PeerList[1];
};
static_assert(sizeof(WLAN_HOSTED_NETWORK_STATUS_) == 52);

/* ------------------------------------------------------------------ Linux wireless probing */

void *wlan_alloc(size_t n) { return tt_heap_alloc(n, true); }
void wlan_free(void *p) { if (p) tt_heap_free(p); }

void copy_utf8_to_wbuf(const std::string &s, WCHAR *dst, size_t cap)
{
    if (!cap) return;
    tt::U16 w(s.c_str());
    size_t len = w.c_str() ? tt_wcslen(w.c_str()) : 0;
    if (len >= cap) len = cap - 1;
    if (len) memcpy(dst, w.c_str(), len * sizeof(WCHAR));
    dst[len] = 0;
}

bool read_wlan_str(const WCHAR *s, std::u16string &out, bool *oom = nullptr)
{
    return tt_peek_guest_wstr(s, out, /*allow_null=*/false, oom);
}

std::string read_trimmed(const std::string &path)
{
    FILE *f = fopen(path.c_str(), "re");
    if (!f) return {};
    std::string line;
    bool ok = tt_getline_str(f, line);
    fclose(f);
    if (!ok) return {};
    while (!line.empty() && (line.back() == '\n' || line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
        line.pop_back();
    return line;
}

uint64_t wlan_mono_ms(void)
{
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

struct WlanBoolCache { bool val = false; uint64_t ts_ms = 0; };
struct WlanStrCache { std::string val; uint64_t ts_ms = 0; };
struct WlanRfkillCache {
    std::string rfkill_dir;
    bool has_dir = false;
    DWORD sw = DOT11_RADIO_ON;
    DWORD hw = DOT11_RADIO_ON;
    uint64_t ts_ms = 0;
};
struct WlanProcEntry { int rssi = -60; uint32_t quality = 75; };

pthread_mutex_t g_wlan_sysfs_mu = PTHREAD_MUTEX_INITIALIZER;
tt::LruMap<std::string, WlanBoolCache> g_wlan_is_wireless_cache;
tt::LruMap<std::string, WlanStrCache> g_wlan_desc_cache;
tt::LruMap<std::string, WlanRfkillCache> g_wlan_rfkill_cache;
std::unordered_map<std::string, WlanProcEntry> g_wlan_proc_snap;
uint64_t g_wlan_proc_ts_ms = 0;
bool g_wlan_proc_valid = false;
bool g_wlan_proc_missing = false;
int g_wlan_proc_fd = -1;
DWORD g_wlan_proc_pid = 0;
std::string g_wlan_regdom_val;
uint64_t g_wlan_regdom_ts_ms = 0;
bool g_wlan_regdom_valid = false;

bool is_wireless_name(const std::string &name)
{
    constexpr uint64_t kTtlMs = 5000ULL;
    uint64_t now = wlan_mono_ms();
    {
        tt::SysvScopedLock lk(g_wlan_sysfs_mu);
        if (WlanBoolCache *e = g_wlan_is_wireless_cache.find(name); e && (now - e->ts_ms) < kTtlMs)
            return e->val;
    }
    struct stat st;
    bool w = stat(("/sys/class/net/" + name + "/wireless").c_str(), &st) == 0 ||
             stat(("/sys/class/net/" + name + "/phy80211").c_str(), &st) == 0;
    {
        tt::SysvScopedLock lk(g_wlan_sysfs_mu);
        g_wlan_is_wireless_cache.try_put(name, WlanBoolCache{ w, now }, 256, name.size() + 1u);
    }
    return w;
}

bool is_wireless_if(const tt_net::ifc &i)
{
    return i.wireless || is_wireless_name(i.name);
}

std::string wireless_description(const std::string &ifname)
{
    constexpr uint64_t kTtlMs = 5000ULL;
    uint64_t now = wlan_mono_ms();
    {
        tt::SysvScopedLock lk(g_wlan_sysfs_mu);
        if (WlanStrCache *e = g_wlan_desc_cache.find(ifname); e && (now - e->ts_ms) < kTtlMs) {
            std::string res;
            if (tt::try_str_reserve(res, e->val.size())) {
                res.assign(e->val);
                return res;
            }
        }
    }
    FILE *f = fopen(("/sys/class/net/" + ifname + "/device/uevent").c_str(), "re");
    std::string drv;
    if (f) {
        std::string line;
        while (tt_getline_str(f, line)) {
            if (line.size() >= 7 && !memcmp(line.data(), "DRIVER=", 7)) {
                size_t n = line.size() - 7;
                while (n && (line[7 + n - 1] == '\n' || line[7 + n - 1] == '\r')) n--;
                drv.assign(line, 7, n);
                break;
            }
        }
        fclose(f);
    }
    std::string desc = drv.empty() ? ifname : (drv + " (" + ifname + ")");
    std::string cached_desc;
    if (tt::try_str_reserve(cached_desc, desc.size())) {
        cached_desc.assign(desc);
        tt::SysvScopedLock lk(g_wlan_sysfs_mu);
        g_wlan_desc_cache.try_put(ifname, WlanStrCache{ std::move(cached_desc), now }, 256, ifname.size() + 1u);
    }
    return desc;
}

uint32_t freq_to_channel(uint32_t mhz)
{
    if (mhz == 2484) return 14;
    if (mhz >= 2412 && mhz <= 2472) return (mhz - 2407) / 5;
    if (mhz >= 5000 && mhz <= 5895) return (mhz - 5000) / 5;
    if (mhz >= 5955 && mhz <= 7115) return (mhz - 5950) / 5;
    return 0;
}

uint32_t rssi_to_quality(int rssi_dbm)
{
    if (rssi_dbm <= -100) return 0;
    if (rssi_dbm >= -50) return 100;
    return (uint32_t)(2 * (rssi_dbm + 100));
}

bool read_proc_wireless(const std::string &ifname, int *rssi_dbm, uint32_t *quality)
{
    constexpr uint64_t kProcTtlMs = 250ULL;
    constexpr uint64_t kMissingTtlMs = 5000ULL;
    uint64_t now = wlan_mono_ms();
    int fd = -1;
    {
        tt::SysvScopedLock lk(g_wlan_sysfs_mu);
        if (g_wlan_proc_valid) {
            uint64_t ttl = g_wlan_proc_missing ? kMissingTtlMs : kProcTtlMs;
            if ((now - g_wlan_proc_ts_ms) < ttl) {
                auto it = g_wlan_proc_snap.find(ifname);
                if (it == g_wlan_proc_snap.end()) return false;
                if (rssi_dbm) *rssi_dbm = it->second.rssi;
                if (quality) *quality = it->second.quality;
                return true;
            }
        }
        if (g_wlan_proc_fd >= 0 && g_wlan_proc_pid == tt_self_pid()) fd = g_wlan_proc_fd;
    }
    bool opened_new = false;
    if (fd < 0) {
        do { fd = open("/proc/net/wireless", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
        if (fd < 0) {
            tt::SysvScopedLock lk(g_wlan_sysfs_mu);
            g_wlan_proc_snap.clear();
            g_wlan_proc_ts_ms = now;
            g_wlan_proc_valid = true;
            g_wlan_proc_missing = true;
            return false;
        }
        opened_new = true;
    }
    std::string body;
    char chunk[2048];
    off_t off = 0;
    for (;;) {
        ssize_t nr;
        do { nr = pread(fd, chunk, sizeof chunk, off); } while (nr < 0 && errno == EINTR);
        if (nr <= 0) break;
        body.append(chunk, (size_t)nr);
        off += nr;
    }
    std::unordered_map<std::string, WlanProcEntry> snap;
    size_t pos = 0;
    while (pos < body.size()) {
        size_t eol = body.find('\n', pos);
        if (eol == std::string::npos) eol = body.size();
        size_t colon = body.find(':', pos);
        if (colon != std::string::npos && colon < eol) {
            size_t p = pos;
            while (p < colon && (body[p] == ' ' || body[p] == '\t')) p++;
            if (colon > p) {
                std::string name(body, p, colon - p);
                std::string rest(body, colon + 1, eol - (colon + 1));
                unsigned status = 0;
                double link = 0, level = 0, noise = 0;
                if (sscanf(rest.c_str(), " %x %lf %lf %lf", &status, &link, &level, &noise) >= 3) {
                    /* Modern cfg80211 drivers report level == 0 when WEXT signal stats are unsupported */
                    int rssi = (level > 0 && level <= 255) ? (int)(level - 256) : (int)level;
                    bool valid_rssi = (level != 0.0) && (rssi >= -120 && rssi < 0);
                    bool valid_link = (link > 0.0);
                    if (valid_rssi || valid_link) {
                        if (!valid_rssi) rssi = -60;
                        uint32_t q = valid_rssi ? rssi_to_quality(rssi) : 75;
                        if (valid_link && link <= 70.0) q = (uint32_t)((link * 100.0) / 70.0 + 0.5);
                        else if (valid_link && link <= 100.0 && !valid_rssi) q = (uint32_t)(link + 0.5);
                        if (q > 100) q = 100;
                        snap.emplace(std::move(name), WlanProcEntry{ rssi, q });
                    }
                }
            }
        }
        pos = eol + 1;
    }
    int drop_fd = -1;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_wlan_sysfs_mu);
        if (opened_new) {
            DWORD self = tt_self_pid();
            if (g_wlan_proc_fd >= 0 && g_wlan_proc_pid == self) drop_fd = fd;
            else { g_wlan_proc_fd = fd; g_wlan_proc_pid = self; }
        }
        g_wlan_proc_snap = std::move(snap);
        g_wlan_proc_ts_ms = now;
        g_wlan_proc_valid = true;
        g_wlan_proc_missing = false;
        auto it = g_wlan_proc_snap.find(ifname);
        if (it != g_wlan_proc_snap.end()) {
            if (rssi_dbm) *rssi_dbm = it->second.rssi;
            if (quality) *quality = it->second.quality;
            found = true;
        }
    }
    if (drop_fd >= 0) close(drop_fd);
    return found;
}

void read_rfkill_state(const std::string &ifname, DWORD *sw_state, DWORD *hw_state)
{
    *sw_state = DOT11_RADIO_ON;
    *hw_state = DOT11_RADIO_ON;
    constexpr uint64_t kRfkillTtlMs = 250ULL;
    constexpr uint64_t kRfkillMissingTtlMs = 5000ULL;
    uint64_t now = wlan_mono_ms();
    std::string cached_dir;
    bool had_dir = false;
    {
        tt::SysvScopedLock lk(g_wlan_sysfs_mu);
        if (WlanRfkillCache *e = g_wlan_rfkill_cache.find(ifname)) {
            uint64_t ttl = e->has_dir ? kRfkillTtlMs : kRfkillMissingTtlMs;
            if ((now - e->ts_ms) < ttl) {
                *sw_state = e->sw;
                *hw_state = e->hw;
                return;
            }
            if (e->has_dir && tt::try_str_reserve(cached_dir, e->rfkill_dir.size())) {
                cached_dir.assign(e->rfkill_dir);
                had_dir = true;
            }
        }
    }
    DWORD sw = DOT11_RADIO_ON, hw = DOT11_RADIO_ON;
    bool has_dir = false;
    std::string found_dir;
    if (had_dir) {
        std::string soft = read_trimmed(cached_dir + "/soft");
        std::string hard = read_trimmed(cached_dir + "/hard");
        if (!soft.empty() || !hard.empty()) {
            if (soft == "1") sw = DOT11_RADIO_OFF;
            if (hard == "1") hw = DOT11_RADIO_OFF;
            has_dir = true;
            found_dir = std::move(cached_dir);
        }
    }
    if (!has_dir) {
        std::string dirp = "/sys/class/net/" + ifname + "/phy80211";
        int dfd;
        do { dfd = open(dirp.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (dfd < 0 && errno == EINTR);
        if (dfd >= 0) {
            DIR *d = fdopendir(dfd);
            if (!d) {
                close(dfd);
            } else {
                while (dirent *e = readdir(d)) {
                    if (strncmp(e->d_name, "rfkill", 6)) continue;
                    std::string base = dirp + "/" + e->d_name;
                    std::string soft = read_trimmed(base + "/soft");
                    std::string hard = read_trimmed(base + "/hard");
                    if (soft == "1") sw = DOT11_RADIO_OFF;
                    if (hard == "1") hw = DOT11_RADIO_OFF;
                    found_dir = std::move(base);
                    has_dir = true;
                    break;
                }
                closedir(d);
            }
        }
    }
    {
        tt::SysvScopedLock lk(g_wlan_sysfs_mu);
        g_wlan_rfkill_cache.try_put(ifname, WlanRfkillCache{ std::move(found_dir), has_dir, sw, hw, now }, 256, ifname.size() + 1u);
    }
    *sw_state = sw;
    *hw_state = hw;
}

std::string cached_ieee80211_regdom(void)
{
    constexpr uint64_t kRegdomTtlMs = 5000ULL;
    uint64_t now = wlan_mono_ms();
    {
        tt::SysvScopedLock lk(g_wlan_sysfs_mu);
        if (g_wlan_regdom_valid && (now - g_wlan_regdom_ts_ms) < kRegdomTtlMs) {
            std::string res;
            if (tt::try_str_reserve(res, g_wlan_regdom_val.size())) {
                res.assign(g_wlan_regdom_val);
                return res;
            }
        }
    }
    std::string reg = read_trimmed("/sys/module/cfg80211/parameters/ieee80211_regdom");
    std::string cached_reg;
    if (tt::try_str_reserve(cached_reg, reg.size())) {
        cached_reg.assign(reg);
        tt::SysvScopedLock lk(g_wlan_sysfs_mu);
        g_wlan_regdom_val = std::move(cached_reg);
        g_wlan_regdom_ts_ms = now;
        g_wlan_regdom_valid = true;
    }
    return reg;
}

/* Minimal self-contained NETLINK_GENERIC / nl80211 reader (arch-independent, unprivileged) */
struct nl_bss {
    std::string ssid;
    BYTE bssid[6] = {};
    uint32_t freq_mhz = 0;
    int32_t rssi_dbm = -60;
    bool has_signal = false;
    uint16_t beacon_int = 100;
    uint16_t capability = 0;
    uint64_t tsf = 0;
    DWORD phy_type = DOT11_PHY_UNKNOWN;
    DWORD bss_type = DOT11_BSS_INFRA;
    bool associated = false;
    bool security = false;
    DWORD auth_algo = DOT11_AUTH_OPEN;
    DWORD cipher_algo = DOT11_CIPHER_NONE;
    std::vector<BYTE> ies;
};

struct nl_if_info {
    std::string ssid;
    uint32_t freq_mhz = 0;
    DWORD bss_type = DOT11_BSS_INFRA;
    bool got = false;
};

void parse_80211_ies(const BYTE *ies, size_t len, nl_bss &out)
{
    size_t pos = 0;
    bool has_rsn = false, has_wpa = false;
    while (pos <= len && len - pos >= 2) {
        BYTE id = ies[pos], elen = ies[pos + 1];
        pos += 2;
        if (elen > len - pos) break;
        const BYTE *data = ies + pos;
        if (id == 0 && elen <= DOT11_SSID_MAX_LEN) {
            out.ssid.assign((const char *)data, elen);
        } else if (id == 48) {
            has_rsn = true;
        } else if (id == 45 && out.phy_type < DOT11_PHY_HT) {
            out.phy_type = DOT11_PHY_HT;
        } else if (id == 191 && out.phy_type < DOT11_PHY_VHT) {
            out.phy_type = DOT11_PHY_VHT;
        } else if (id == 255 && elen >= 1 && data[0] == 35) {
            out.phy_type = DOT11_PHY_HE;
        } else if (id == 221 && elen >= 4 && data[0] == 0x00 && data[1] == 0x50 && data[2] == 0xf2 && data[3] == 0x01) {
            has_wpa = true;
        }
        pos += elen;
    }
    if (has_rsn) {
        out.security = true;
        out.auth_algo = DOT11_AUTH_RSNA_PSK;
        out.cipher_algo = DOT11_CIPHER_CCMP;
    } else if (has_wpa) {
        out.security = true;
        out.auth_algo = DOT11_AUTH_WPA_PSK;
        out.cipher_algo = DOT11_CIPHER_TKIP;
    } else if (out.capability & 0x0010) {
        out.security = true;
        out.auth_algo = DOT11_AUTH_OPEN;
        out.cipher_algo = DOT11_CIPHER_WEP;
    }
}

uint64_t mono_ms()
{
    timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

bool nl_send_recv(int fd, const void *req, size_t req_len, uint32_t seq,
                  void (*cb)(const nlmsghdr *, const genlmsghdr *, const BYTE *, size_t, void *), void *ctx, bool *changed = nullptr)
{
    sockaddr_nl sa = {};
    sa.nl_family = AF_NETLINK;
    ssize_t sr;
    do { sr = sendto(fd, req, req_len, 0, (sockaddr *)&sa, sizeof sa); } while (sr < 0 && errno == EINTR);
    if (sr < 0) return false;

    size_t buf_cap = 16384;
    BYTE *buf = (BYTE *)malloc(buf_cap);
    if (!buf) return false;
    bool ok = false;
    uint64_t deadline = mono_ms() + 250;

    for (;;) {
        uint64_t now = mono_ms();
        if (now >= deadline) { free(buf); return false; }
        uint64_t left = deadline - now;
        int pr = tt_poll_fd_eintr(fd, POLLIN, left > (uint64_t)INT_MAX ? INT_MAX : (int)left);
        if (pr <= 0) break;

        ssize_t peek;
        do { peek = recv(fd, nullptr, 0, MSG_PEEK | MSG_TRUNC); } while (peek < 0 && errno == EINTR);
        if (peek < 0) break;
        if (peek == 0) { ok = true; break; }
        size_t need = (size_t)peek;
        if (need > buf_cap) {
            BYTE *nb = (BYTE *)realloc(buf, need);
            if (!nb) break;
            buf = nb;
            buf_cap = need;
        }

        ssize_t n;
        do { n = recv(fd, buf, buf_cap, 0); } while (n < 0 && errno == EINTR);
        if (n < 0) break;
        if (n == 0) { ok = true; break; }

        size_t off = 0, un = (size_t)n;
        bool finished = false;
        while (off <= un && un - off >= sizeof(nlmsghdr)) {
            nlmsghdr hdr;
            memcpy(&hdr, buf + off, sizeof hdr);
            if (hdr.nlmsg_len < sizeof(nlmsghdr) || hdr.nlmsg_len > un - off) break;
            if (hdr.nlmsg_seq == seq) {
                if (changed && (hdr.nlmsg_flags & NLM_F_DUMP_INTR)) *changed = true;
                if (hdr.nlmsg_type == NLMSG_DONE) { ok = true; finished = true; break; }
                if (hdr.nlmsg_type == NLMSG_ERROR) {
                    if (hdr.nlmsg_len >= sizeof(nlmsghdr) + sizeof(nlmsgerr)) {
                        nlmsgerr err;
                        memcpy(&err, buf + off + sizeof(nlmsghdr), sizeof err);
                        ok = (err.error == 0);
                    }
                    finished = true;
                    break;
                }
                if (hdr.nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN) {
                    genlmsghdr gh;
                    memcpy(&gh, buf + off + NLMSG_HDRLEN, sizeof gh);
                    const BYTE *attrs = buf + off + NLMSG_HDRLEN + GENL_HDRLEN;
                    size_t alen = hdr.nlmsg_len - (NLMSG_HDRLEN + GENL_HDRLEN);
                    cb(&hdr, &gh, attrs, alen, ctx);
                }
                if (!(hdr.nlmsg_flags & NLM_F_MULTI)) { ok = true; finished = true; break; }
            }
            size_t step = NLMSG_ALIGN((size_t)hdr.nlmsg_len);
            if (step < sizeof(nlmsghdr) || step > un - off) break;
            off += step;
        }
        if (finished) break;
    }
    free(buf);
    return ok;
}

void put_nla(BYTE *buf, size_t &off, uint16_t type, const void *data, size_t len)
{
    nlattr a;
    a.nla_len = (uint16_t)(NLA_HDRLEN + len);
    a.nla_type = type;
    memcpy(buf + off, &a, sizeof a);
    if (len) memcpy(buf + off + NLA_HDRLEN, data, len);
    off += NLA_ALIGN(a.nla_len);
}

int nl80211_open(uint16_t *fam_out)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0) return -1;
    sockaddr_nl sa = {};
    sa.nl_family = AF_NETLINK;
    if (bind(fd, (sockaddr *)&sa, sizeof sa) < 0) { close(fd); return -1; }

    BYTE req[128] = {};
    nlmsghdr *nh = (nlmsghdr *)req;
    genlmsghdr *gh = (genlmsghdr *)(req + NLMSG_HDRLEN);
    size_t off = NLMSG_HDRLEN + GENL_HDRLEN;
    put_nla(req, off, CTRL_ATTR_FAMILY_NAME, NL80211_GENL_NAME, strlen(NL80211_GENL_NAME) + 1);
    nh->nlmsg_len = (uint32_t)off;
    nh->nlmsg_type = GENL_ID_CTRL;
    nh->nlmsg_flags = NLM_F_REQUEST;
    nh->nlmsg_seq = 1;
    gh->cmd = CTRL_CMD_GETFAMILY;
    gh->version = 1;

    uint16_t fam = 0;
    auto on_fam = [](const nlmsghdr *, const genlmsghdr *, const BYTE *attrs, size_t alen, void *c) {
        size_t p = 0;
        while (p <= alen && alen - p >= NLA_HDRLEN) {
            nlattr a;
            memcpy(&a, attrs + p, sizeof a);
            if (a.nla_len < NLA_HDRLEN || a.nla_len > alen - p) break;
            if ((a.nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID && a.nla_len >= NLA_HDRLEN + 2) {
                uint16_t id = 0;
                memcpy(&id, attrs + p + NLA_HDRLEN, 2);
                *(uint16_t *)c = id;
            }
            size_t step = NLA_ALIGN((size_t)a.nla_len);
            if (step < NLA_HDRLEN || step > alen - p) break;
            p += step;
        }
    };
    if (!nl_send_recv(fd, req, off, 1, on_fam, &fam) || !fam) { close(fd); return -1; }
    *fam_out = fam;
    return fd;
}

void nl80211_query_if(int fd, uint16_t fam, uint32_t ifindex, nl_if_info &out)
{
    BYTE req[128] = {};
    nlmsghdr *nh = (nlmsghdr *)req;
    genlmsghdr *gh = (genlmsghdr *)(req + NLMSG_HDRLEN);
    size_t off = NLMSG_HDRLEN + GENL_HDRLEN;
    put_nla(req, off, NL80211_ATTR_IFINDEX, &ifindex, sizeof ifindex);
    nh->nlmsg_len = (uint32_t)off;
    nh->nlmsg_type = fam;
    nh->nlmsg_flags = NLM_F_REQUEST;
    nh->nlmsg_seq = 2;
    gh->cmd = NL80211_CMD_GET_INTERFACE;
    gh->version = 1;

    auto on_if = [](const nlmsghdr *, const genlmsghdr *, const BYTE *attrs, size_t alen, void *c) {
        nl_if_info *info = (nl_if_info *)c;
        info->got = true;
        size_t p = 0;
        while (p <= alen && alen - p >= NLA_HDRLEN) {
            nlattr a;
            memcpy(&a, attrs + p, sizeof a);
            if (a.nla_len < NLA_HDRLEN || a.nla_len > alen - p) break;
            const BYTE *val = attrs + p + NLA_HDRLEN;
            size_t vlen = a.nla_len - NLA_HDRLEN;
            switch (a.nla_type & NLA_TYPE_MASK) {
            case NL80211_ATTR_SSID:
                if (vlen <= DOT11_SSID_MAX_LEN) info->ssid.assign((const char *)val, vlen);
                break;
            case NL80211_ATTR_WIPHY_FREQ:
                if (vlen >= 4) memcpy(&info->freq_mhz, val, 4);
                break;
            case NL80211_ATTR_IFTYPE:
                if (vlen >= 4) {
                    uint32_t t = 0;
                    memcpy(&t, val, 4);
                    if (t == NL80211_IFTYPE_ADHOC) info->bss_type = DOT11_BSS_IND;
                }
                break;
            }
            size_t step = NLA_ALIGN((size_t)a.nla_len);
            if (step < NLA_HDRLEN || step > alen - p) break;
            p += step;
        }
    };
    nl_send_recv(fd, req, off, 2, on_if, &out);
}

void nl80211_query_scan(int fd, uint16_t fam, uint32_t ifindex, std::vector<nl_bss> &out)
{
    BYTE req[128] = {};
    nlmsghdr *nh = (nlmsghdr *)req;
    genlmsghdr *gh = (genlmsghdr *)(req + NLMSG_HDRLEN);
    size_t off = NLMSG_HDRLEN + GENL_HDRLEN;
    put_nla(req, off, NL80211_ATTR_IFINDEX, &ifindex, sizeof ifindex);
    nh->nlmsg_len = (uint32_t)off;
    nh->nlmsg_type = fam;
    nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    nh->nlmsg_seq = 3;
    gh->cmd = NL80211_CMD_GET_SCAN;
    gh->version = 1;

    auto on_bss = [](const nlmsghdr *, const genlmsghdr *, const BYTE *attrs, size_t alen, void *c) {
        auto *vec = (std::vector<nl_bss> *)c;
        size_t p = 0;
        while (p <= alen && alen - p >= NLA_HDRLEN) {
            nlattr a;
            memcpy(&a, attrs + p, sizeof a);
            if (a.nla_len < NLA_HDRLEN || a.nla_len > alen - p) break;
            if ((a.nla_type & NLA_TYPE_MASK) == NL80211_ATTR_BSS) {
                nl_bss b;
                const BYTE *sub = attrs + p + NLA_HDRLEN;
                size_t slen = a.nla_len - NLA_HDRLEN, sp = 0;
                while (sp <= slen && slen - sp >= NLA_HDRLEN) {
                    nlattr sa;
                    memcpy(&sa, sub + sp, sizeof sa);
                    if (sa.nla_len < NLA_HDRLEN || sa.nla_len > slen - sp) break;
                    const BYTE *v = sub + sp + NLA_HDRLEN;
                    size_t vl = sa.nla_len - NLA_HDRLEN;
                    switch (sa.nla_type & NLA_TYPE_MASK) {
                    case NL80211_BSS_BSSID:
                        if (vl >= 6) memcpy(b.bssid, v, 6);
                        break;
                    case NL80211_BSS_FREQUENCY:
                        if (vl >= 4) memcpy(&b.freq_mhz, v, 4);
                        break;
                    case NL80211_BSS_TSF:
                        if (vl >= 8) memcpy(&b.tsf, v, 8);
                        break;
                    case NL80211_BSS_BEACON_INTERVAL:
                        if (vl >= 2) memcpy(&b.beacon_int, v, 2);
                        break;
                    case NL80211_BSS_CAPABILITY:
                        if (vl >= 2) {
                            memcpy(&b.capability, v, 2);
                            if (b.capability & 0x0002) b.bss_type = DOT11_BSS_IND;
                        }
                        break;
                    case NL80211_BSS_SIGNAL_MBM:
                        if (vl >= 4) { int32_t mbm = 0; memcpy(&mbm, v, 4); b.rssi_dbm = mbm / 100; b.has_signal = true; }
                        break;
                    case NL80211_BSS_STATUS:
                        if (vl >= 4) {
                            uint32_t st = 0;
                            memcpy(&st, v, 4);
                            if (st == NL80211_BSS_STATUS_ASSOCIATED || st == NL80211_BSS_STATUS_IBSS_JOINED)
                                b.associated = true;
                        }
                        break;
                    case NL80211_BSS_INFORMATION_ELEMENTS:
                        if (vl <= 65536) b.ies.assign(v, v + vl);
                        break;
                    }
                    size_t sstep = NLA_ALIGN((size_t)sa.nla_len);
                    if (sstep < NLA_HDRLEN || sstep > slen - sp) break;
                    sp += sstep;
                }
                if (!b.ies.empty()) parse_80211_ies(b.ies.data(), b.ies.size(), b);
                if (b.phy_type == DOT11_PHY_UNKNOWN)
                    b.phy_type = (b.freq_mhz >= 5000) ? DOT11_PHY_OFDM : DOT11_PHY_ERP;
                vec->push_back(std::move(b));
            }
            size_t step = NLA_ALIGN((size_t)a.nla_len);
            if (step < NLA_HDRLEN || step > alen - p) break;
            p += step;
        }
    };
    for (int tries = 0; tries < 4; tries++) {   /* again when the kernel says that its list changed meanwhile (networks missing or double) */
        bool changed = false;
        out.clear();
        if (!nl_send_recv(fd, req, off, 3, on_bss, &out, &changed) || !changed) break;
    }
}

struct wlan_if_snap {
    tt_net::ifc ifc;
    GUID guid;
    std::string desc;
    DWORD state;
    std::string ssid;
    bool secured = false;
};

std::vector<wlan_if_snap> enum_wlan_ifs()
{
    std::vector<wlan_if_snap> out;
    for (const tt_net::ifc &i : tt_net::interfaces()) {
        if (!is_wireless_if(i)) continue;
        wlan_if_snap s;
        s.ifc = i;
        tt_net::IP_GUID ig = tt_net::guid_of(i.name);
        memcpy(&s.guid, &ig, 16);
        s.desc = wireless_description(i.name);
        DWORD sw = DOT11_RADIO_ON, hw = DOT11_RADIO_ON;
        read_rfkill_state(i.name, &sw, &hw);
        if (sw == DOT11_RADIO_OFF || hw == DOT11_RADIO_OFF) s.state = WLAN_IF_STATE_NOT_READY;
        else if (tt_net::up(i)) s.state = WLAN_IF_STATE_CONNECTED;
        else s.state = WLAN_IF_STATE_DISCONNECTED;
        out.push_back(std::move(s));
    }
    return out;
}

bool find_wlan_if(const GUID *guid, wlan_if_snap *out)
{
    GUID g;
    if (!guid || !tt_peek_copy(&g, guid, sizeof g)) return false;
    for (wlan_if_snap &s : enum_wlan_ifs()) {
        if (s.guid == g) {
            if (out) *out = std::move(s);
            return true;
        }
    }
    return false;
}

/* ------------------------------------------------------------------ handle table, notifications & per-process state */

struct active_cb_rec {
    size_t idx;
    uint32_t gen;
    uint64_t fid;
    uint32_t epoch;
    active_cb_rec *next_retired = nullptr;
};

struct wlan_handle {
    bool active = false;
    uint32_t gen = 0;
    DWORD version = 0;
    DWORD notif_src = 0;
    BOOL ignore_dup = FALSE;
    WLAN_NOTIFICATION_CALLBACK_ callback = nullptr;
    void *callback_ctx = nullptr;
    uint32_t cb_epoch = 0;
    uint32_t waiters = 0;
    bool has_last = false;
    DWORD last_src = 0;
    DWORD last_code = 0;
    GUID last_guid = {};
    std::vector<active_cb_rec *> active_cbs;
};

struct wlan_profile {
    std::u16string name;
    std::u16string xml;
    DWORD flags = 0;
    std::vector<BYTE> custom_data;
    std::vector<BYTE> eap_data;
    std::u16string eap_xml;
};

struct wlan_if_state_cfg {
    GUID guid;
    BOOL autoconf = TRUE;
    BOOL bg_scan = TRUE;
    BOOL media_streaming = FALSE;
    BOOL sec_sta_sync_conn = FALSE;
    DWORD sw_radio_override = 0; /* 0 = query host rfkill, else DOT11_RADIO_ON/OFF */
    DWORD bss_type = DOT11_BSS_INFRA;
    DWORD op_mode = 0x00000004; /* DOT11_OPERATION_MODE_EXTENSIBLE_STATION */
    std::vector<wlan_profile> profiles;
};

struct wlan_hosted_cfg {
    BOOL enabled = FALSE;
    bool has_conn = false;
    bool has_sec = false;
    bool has_key = false;
    WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS_ conn{};
    WLAN_HOSTED_NETWORK_SECURITY_SETTINGS_ sec{ DOT11_AUTH_RSNA_PSK, DOT11_CIPHER_CCMP };
    std::vector<BYTE> key;
    BOOL key_is_passphrase = TRUE;
    BOOL key_persistent = TRUE;
    ~wlan_hosted_cfg() { tt_wipe(key); }
};

struct wlan_state {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cb_cond = PTHREAD_COND_INITIALIZER;
    pthread_cond_t scan_cond = PTHREAD_COND_INITIALIZER;
    std::vector<wlan_handle> handles;
    std::unordered_map<HANDLE, size_t> handle_map;
    uint32_t next_gen = 1;
    bool listening = false;
    std::vector<wlan_if_snap> last_ifs;
    bool scan_worker_started = false;
    std::vector<GUID> scan_queue;
    active_cb_rec *retired_cbs = nullptr;

    /* Global AutoConfig parameters */
    BOOL show_denied = FALSE;
    DWORD power_setting = 0;
    BOOL only_gp = FALSE;
    BOOL allow_explicit = TRUE;
    DWORD block_period = 60;
    BOOL allow_vsta = FALSE;

    /* Hosted network software configuration */
    wlan_hosted_cfg hosted;

    /* Per-interface mutable settings & profiles */
    std::vector<wlan_if_state_cfg> cfgs;
    /* Filter lists indexed by WLAN_FILTER_LIST_TYPE (0..3) */
    std::vector<DOT11_NETWORK_> filters[4];
    /* Security SDDLs indexed by WLAN_SECURABLE_OBJECT (0..16) */
    std::u16string sddls[17];
};

wlan_state &state()
{
    alignas(wlan_state) static unsigned char storage[sizeof(wlan_state)];
    static wlan_state *s = new (storage) wlan_state();
    return *s;
}

wlan_if_state_cfg *find_cfg_locked(wlan_state &st, const GUID &g)
{
    for (auto &c : st.cfgs) if (c.guid == g) return &c;
    return nullptr;
}

wlan_if_state_cfg *cfg_locked(wlan_state &st, const GUID &g)
{
    if (wlan_if_state_cfg *p = find_cfg_locked(st, g)) return p;
    if (!tt::try_vec_grow(st.cfgs, st.cfgs.size() + 1u)) return nullptr;
    wlan_if_state_cfg n;
    n.guid = g;
    st.cfgs.push_back(std::move(n));
    return &st.cfgs.back();
}

HANDLE alloc_handle_id_locked(wlan_state &st)
{
    for (;;) {
        uint32_t id = st.next_gen++;
        if (id == 0) id = st.next_gen++;
        HANDLE h = (HANDLE)((uintptr_t)id << 2);
        if (h && h != (HANDLE)(intptr_t)-1 && !st.handle_map.count(h)) return h;
    }
}

wlan_handle *lookup_handle_locked(wlan_state &st, HANDLE h, size_t *idx_out = nullptr)
{
    auto it = st.handle_map.find(h);
    if (it == st.handle_map.end()) return nullptr;
    size_t idx = it->second;
    if (idx >= st.handles.size() || !st.handles[idx].active) return nullptr;
    if (idx_out) *idx_out = idx;
    return &st.handles[idx];
}

bool has_other_cb_locked(const wlan_handle &h, bool filter_epoch = false, uint32_t max_epoch = 0)
{
    uint64_t self = tt_fiber_id();
    for (const active_cb_rec *r : h.active_cbs) {
        if (r->fid == self) continue;
        if (filter_epoch && (int32_t)(r->epoch - max_epoch) > 0) continue;
        return true;
    }
    return false;
}

void cb_done_locked(wlan_state &st, active_cb_rec *rec)
{
    if (rec->idx < st.handles.size() && st.handles[rec->idx].gen == rec->gen) {
        auto &v = st.handles[rec->idx].active_cbs;
        for (size_t k = 0; k < v.size(); k++) {
            if (v[k] == rec) { v.erase(v.begin() + (long)k); break; }
        }
        /* Unconditionally broadcast so a waiter inside another concurrent callback is never missed */
        pthread_cond_broadcast(&st.cb_cond);
    }
}

DWORD check_handle(HANDLE h)
{
    if (!h) return ERR_INVALID_PARAMETER_;
    wlan_state &st = state();
    tt::SysvScopedLock l(st.lock);
    return lookup_handle_locked(st, h) ? ERR_SUCCESS_ : ERR_INVALID_HANDLE_;
}

static void wlan_drain_retired_cbs_hook(void);
TT_RETIRE_DRAIN_HOOK(g_wlan_cb_drain_hook, wlan_drain_retired_cbs_hook)
static void wlan_repush_retired_cbs(void *p)
{
    auto *list = static_cast<active_cb_rec *>(p);
    if (!list) return;
    active_cb_rec *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    wlan_state &st = state();
    {
        tt::PlainLock l(st.lock);
        tail->next_retired = st.retired_cbs;
        __atomic_store_n(&st.retired_cbs, list, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_wlan_cb_drain_hook);
}
void reap_retired_cbs(wlan_state &st)
{
    if (__builtin_expect(!__atomic_load_n(&st.retired_cbs, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_wlan_cb_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, wlan_repush_retired_cbs, /*at_end=*/true);
    active_cb_rec *list = nullptr;
    {
        tt::NoStop ns;
        tt::PlainLock l(st.lock);
        list = st.retired_cbs;
        __atomic_store_n(&st.retired_cbs, nullptr, __ATOMIC_RELEASE);
        repush.held(list);
    }
    while (list) {
        active_cb_rec *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush.end();
}
static void wlan_drain_retired_cbs_hook(void) { reap_retired_cbs(state()); }

[[gnu::noinline]] void dispatch_wlan_event(DWORD src, DWORD code, const GUID &guid, const void *data = nullptr, DWORD data_size = 0)
{
    wlan_state &st = state();
    reap_retired_cbs(st);
    struct target { size_t idx; uint32_t gen; };
    tt::BoxVec<target> targets_b;
    if (!targets_b.v) return;
    auto &targets = *targets_b.v;
    {
        tt::SysvScopedLock l(st.lock);
        for (size_t i = 0; i < st.handles.size(); i++) {
            const wlan_handle &h = st.handles[i];
            if (h.active && h.callback && (h.notif_src & src)) {
                if (!tt::try_vec_grow(targets, targets.size() + 1)) break;
                targets.push_back({ i, h.gen });
            }
        }
    }
    WLAN_NOTIFICATION_DATA_ nd = {};
    nd.NotificationSource = src;
    nd.NotificationCode = code;
    nd.InterfaceGuid = guid;
    nd.dwDataSize = data_size;
    nd.pData = const_cast<void *>(data);
    uint64_t self = tt_fiber_id();
    for (const target &t : targets) {
        WLAN_NOTIFICATION_CALLBACK_ cb = nullptr;
        void *ctx = nullptr;
        active_cb_rec *rec = nullptr;
        tt::UnwindUndo cb_unwind(nullptr, [](void *p) {
            if (!p) return;
            auto *r = static_cast<active_cb_rec *>(p);
            wlan_state &st_u = state();
            tt_mutex_lock_plain(&st_u.lock);
            cb_done_locked(st_u, r);
            if (tt_unwind_ending || tt_nosuspend) {
                r->next_retired = st_u.retired_cbs;
                __atomic_store_n(&st_u.retired_cbs, r, __ATOMIC_RELEASE);
                tt_retire_drain_mark(&g_wlan_cb_drain_hook);
                tt_mutex_unlock_plain(&st_u.lock);
                return;
            }
            tt_mutex_unlock_plain(&st_u.lock);
            delete r;
        }, true);
        {
            tt::SysvScopedLock l(st.lock);
            if (t.idx < st.handles.size()) {
                wlan_handle &h = st.handles[t.idx];
                if (h.active && h.gen == t.gen && h.callback && (h.notif_src & src)) {
                    if (h.ignore_dup && h.has_last && h.last_src == src && h.last_code == code && h.last_guid == guid)
                        continue;
                    rec = new (std::nothrow) active_cb_rec{ t.idx, t.gen, self, h.cb_epoch };
                    if (!rec || !tt::try_vec_grow(h.active_cbs, h.active_cbs.size() + 1)) {
                        delete rec;
                        rec = nullptr;
                        continue;
                    }
                    h.has_last = true;
                    h.last_src = src;
                    h.last_code = code;
                    h.last_guid = guid;
                    cb = h.callback;
                    ctx = h.callback_ctx;
                    h.active_cbs.push_back(rec);
                    cb_unwind.held(rec);
                }
            }
        }
        if (!cb) continue;
        if (tt_code_callable((const void *)cb)) { tt::AppCall app; cb(&nd, ctx); }
        {
            tt::SysvScopedLock l(st.lock);
            cb_done_locked(st, rec);
            cb_unwind.end();
        }
        delete rec;
    }
}

void fill_conn_notif(WLAN_CONNECTION_NOTIFICATION_DATA_ &cnd, const std::string &ssid, const std::string &fallback_name, bool secured)
{
    memset(&cnd, 0, sizeof cnd);
    cnd.wlanConnectionMode = WLAN_CONN_MODE_AUTO;
    const std::string &name = ssid.empty() ? fallback_name : ssid;
    copy_utf8_to_wbuf(name, cnd.strProfileName, WLAN_MAX_NAME_LEN);
    size_t slen = ssid.size() > DOT11_SSID_MAX_LEN ? DOT11_SSID_MAX_LEN : ssid.size();
    cnd.dot11Ssid.uSSIDLength = (ULONG)slen;
    if (slen) memcpy(cnd.dot11Ssid.ucSSID, ssid.data(), slen);
    cnd.dot11BssType = DOT11_BSS_INFRA;
    cnd.bSecurityEnabled = secured ? TRUE : FALSE;
    cnd.wlanReasonCode = WLAN_REASON_SUCCESS;
}

bool tt_wlan_query_link_impl(const char *ifname, std::string *ssid_out, int *rssi_out, uint32_t *quality_out, bool *secured_out);

void on_net_change(void *)
{
    wlan_state &st = state();
    struct acm_ev { DWORD code; GUID guid; bool has_cnd; WLAN_CONNECTION_NOTIFICATION_DATA_ cnd; };
    tt::BoxVec<acm_ev> events_b;
    if (!events_b.v) return;
    auto &events = *events_b.v;
    {
        std::vector<wlan_if_snap> now = enum_wlan_ifs();
        for (auto &cur : now) {
            if (cur.state == WLAN_IF_STATE_CONNECTED)
                tt_wlan_query_link_impl(cur.ifc.name.c_str(), &cur.ssid, nullptr, nullptr, &cur.secured);
        }
        tt::SysvScopedLock l(st.lock);
        auto find_old = [&](const GUID &g) -> const wlan_if_snap * {
            for (const auto &x : st.last_ifs) if (x.guid == g) return &x;
            return nullptr;
        };
        for (const auto &cur : now) {
            const wlan_if_snap *old = find_old(cur.guid);
            if (!old) {
                if (tt::try_vec_grow(events, events.size() + 1))
                    events.push_back({ WLAN_NOTIF_ACM_INTERFACE_ARRIVAL, cur.guid, false, {} });
            } else if (old->state != cur.state) {
                if (cur.state == WLAN_IF_STATE_CONNECTED) {
                    acm_ev ev{ WLAN_NOTIF_ACM_CONNECTION_COMPLETE, cur.guid, true, {} };
                    fill_conn_notif(ev.cnd, cur.ssid, cur.ifc.name, cur.secured);
                    if (tt::try_vec_grow(events, events.size() + 1))
                        events.push_back(ev);
                } else if (old->state == WLAN_IF_STATE_CONNECTED) {
                    acm_ev ev{ WLAN_NOTIF_ACM_DISCONNECTED, cur.guid, true, {} };
                    fill_conn_notif(ev.cnd, old->ssid, old->ifc.name, old->secured);
                    if (tt::try_vec_grow(events, events.size() + 1))
                        events.push_back(ev);
                }
            }
        }
        for (const auto &old : st.last_ifs) {
            bool kept = false;
            for (const auto &cur : now) if (cur.guid == old.guid) { kept = true; break; }
            if (!kept && tt::try_vec_grow(events, events.size() + 1))
                events.push_back({ WLAN_NOTIF_ACM_INTERFACE_REMOVAL, old.guid, false, {} });
        }
        st.last_ifs = std::move(now);
    }
    for (const auto &ev : events) {
        if (ev.has_cnd)
            dispatch_wlan_event(WLAN_NOTIF_SRC_ACM, ev.code, ev.guid, &ev.cnd, sizeof(ev.cnd));
        else
            dispatch_wlan_event(WLAN_NOTIF_SRC_ACM, ev.code, ev.guid);
    }
}

pthread_once_t listen_once = PTHREAD_ONCE_INIT;
void start_iphlp_listener()
{
    std::vector<wlan_if_snap> init = enum_wlan_ifs();
    for (auto &cur : init) {
        if (cur.state == WLAN_IF_STATE_CONNECTED)
            tt_wlan_query_link_impl(cur.ifc.name.c_str(), &cur.ssid, nullptr, nullptr, &cur.secured);
    }
    {
        wlan_state &st = state();
        tt::SysvScopedLock l(st.lock);
        if (!st.listening) {
            st.last_ifs = std::move(init);
            st.listening = true;
        }
    }
    tt_iphlp_listen(on_net_change, nullptr);
}

DWORD WINAPI scan_worker_proc(void *)
{
    wlan_state &st = state();
    for (;;) {
        GUID guid = {};
        {
            tt::SysvScopedLock l(st.lock);
            while (st.scan_queue.empty() && !tt_process_is_terminating()) tt_cond_wait_look(&st.scan_cond, &st.lock);
            if (st.scan_queue.empty()) { st.scan_worker_started = false; return 0; }
            guid = st.scan_queue.front();
            st.scan_queue.erase(st.scan_queue.begin());
        }
        dispatch_wlan_event(WLAN_NOTIF_SRC_ACM, WLAN_NOTIF_ACM_SCAN_COMPLETE, guid);
    }
    return 0;
}

void enqueue_scan_complete(const GUID &guid)
{
    wlan_state &st = state();
    bool need_spawn = false;
    {
        tt::SysvScopedLock l(st.lock);
        if (!tt::try_vec_grow(st.scan_queue, st.scan_queue.size() + 1u)) return;
        st.scan_queue.push_back(guid);
        if (!st.scan_worker_started) {
            st.scan_worker_started = true;
            need_spawn = true;
        }
        pthread_cond_signal(&st.scan_cond);
    }
    if (need_spawn) {
        using ct_t = HANDLE (WINAPI *)(void *, size_t, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
        using ch_t = BOOL (WINAPI *)(HANDLE);
        auto ct = (ct_t)tt_builtin_lookup("kernel32", "CreateThread");
        auto ch = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle");
        HANDLE th = ct ? ct(nullptr, 64 << 10, scan_worker_proc, nullptr, 0, nullptr) : nullptr;
        if (th) { if (ch) ch(th); }
        else {
            tt::SysvScopedLock l(st.lock);
            st.scan_worker_started = false;
        }
    }
}

bool tt_wlan_query_link_impl(const char *ifname, std::string *ssid_out, int *rssi_out, uint32_t *quality_out, bool *secured_out)
{
    if (!ifname || !*ifname) return false;
    std::string name(ifname);
    int rssi = -60;
    uint32_t quality = 75;
    bool got_proc = read_proc_wireless(name, &rssi, &quality);
    bool got_any = got_proc;
    std::string ssid;
    bool secured = false;

    uint16_t fam = 0;
    int fd = nl80211_open(&fam);
    if (fd >= 0) {
        uint32_t idx = if_nametoindex(name.c_str());
        if (idx) {
            nl_if_info info;
            nl80211_query_if(fd, fam, idx, info);
            if (!info.ssid.empty()) { ssid = info.ssid; got_any = true; }
            std::vector<nl_bss> bss;
            nl80211_query_scan(fd, fam, idx, bss);
            for (const nl_bss &b : bss) {
                if (!b.associated) continue;
                if (ssid.empty() && !b.ssid.empty()) ssid = b.ssid;
                /* Prefer live nl80211 signal strength over /proc/net/wireless */
                if (b.has_signal) { rssi = b.rssi_dbm; quality = rssi_to_quality(rssi); }
                secured = b.security;
                got_any = true;
                break;
            }
        }
        close(fd);
    }
    if (ssid_out) *ssid_out = ssid;
    if (rssi_out) *rssi_out = rssi;
    if (quality_out) *quality_out = quality;
    if (secured_out) *secured_out = secured;
    return got_any;
}

std::u16string extract_xml_tag(const WCHAR *xml, const char16_t *open_tag, const char16_t *close_tag)
{
    if (!xml) return {};
    std::u16string s((const char16_t *)xml);
    size_t a = s.find(open_tag);
    if (a == std::u16string::npos) return {};
    a += std::char_traits<char16_t>::length(open_tag);
    size_t b = s.find(close_tag, a);
    if (b == std::u16string::npos || b <= a) return {};
    return s.substr(a, b - a);
}

const char16_t *reason_text(DWORD code)
{
    switch (code) {
    case 0: return u"The operation was successful.";
    case 0x10001: return u"The reason is unknown.";
    case 0x20001: return u"The network is not compatible with the system.";
    case 0x20002: return u"The profile is not compatible with the system.";
    case 0x28001: return u"Automatic connection is not enabled for this network.";
    case 0x28002: return u"The network is not visible.";
    case 0x28003: return u"The network is blocked by group policy.";
    case 0x28004: return u"The network is blocked by the user.";
    case 0x28005: return u"The BSS type is not allowed.";
    case 0x28006: return u"The network is in the failed connection list.";
    case 0x28007: return u"The network is in the blocked list.";
    case 0x28008: return u"The SSID list is too long.";
    case 0x28009: return u"The connect call failed.";
    case 0x2800a: return u"The scan call failed.";
    case 0x2800b: return u"The network is not available.";
    case 0x2800c: return u"The profile was changed or deleted.";
    case 0x2800d: return u"The wireless network security key is not correct.";
    case 0x2800e: return u"The user did not respond.";
    case 0x30001: return u"Unsupported security setting by the operating system.";
    case 0x30002: return u"Unsupported security setting.";
    case 0x30003: return u"BSS type mismatch.";
    case 0x30004: return u"PHY type mismatch.";
    case 0x30005: return u"Data rate mismatch.";
    case 0x38001: return u"The connection was cancelled by the user.";
    case 0x38002: return u"Wireless association failed.";
    case 0x38003: return u"Wireless association timed out.";
    case 0x38004: return u"Pre-security setup failed.";
    case 0x38005: return u"Security negotiation failed to start.";
    case 0x38006: return u"Wireless security negotiation failed.";
    case 0x38007: return u"Wireless security negotiation timed out.";
    case 0x38008: return u"Roaming failed.";
    case 0x38009: return u"Roaming security failed.";
    case 0x3800b: return u"The wireless driver disconnected.";
    case 0x3800c: return u"Wireless driver operation failed.";
    case 0x38010: return u"An internal wireless failure occurred.";
    case 0x38014: return u"No visible access point was found.";
    case 0x40001: return u"The key index in the profile is invalid.";
    case 0x40003: return u"The key length in the profile is invalid.";
    case 0x40004: return u"The pre-shared key length in the profile is invalid.";
    case 0x40009: return u"The authentication or cipher algorithm in the profile is invalid.";
    case 0x48002: return u"Authentication timed out.";
    case 0x48004: return u"Key exchange timed out.";
    case 0x48014: return u"The network security key appears to be incorrect.";
    case 0x80001: return u"The profile XML schema is invalid.";
    case 0x80002: return u"The wireless profile is missing.";
    case 0x80003: return u"The wireless profile name is invalid.";
    case 0x80004: return u"The wireless profile type is invalid.";
    case 0x80005: return u"The PHY type in the profile is invalid.";
    case 0x8000c: return u"The security settings in the profile are missing.";
    case 0x80013: return u"The SSID in the profile is invalid.";
    default: return nullptr;
    }
}

} // namespace

/* Internal helpers shared with src/winrt_net.cpp for WLAN ConnectionProfile details */
bool tt_wlan_is_wireless(const char *ifname)
{
    return ifname && *ifname && is_wireless_name(ifname);
}

bool tt_wlan_query_link(const char *ifname, std::string *ssid_out, int *rssi_out, uint32_t *quality_out, bool *secured_out)
{
    return tt_wlan_query_link_impl(ifname, ssid_out, rssi_out, quality_out, secured_out);
}

/* ------------------------------------------------------------------ Exported WLAN API */

static WINAPI void *tt_WlanAllocateMemory(DWORD dwMemorySize)
{
    if (!dwMemorySize) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return nullptr;
    }
    void *p = wlan_alloc(dwMemorySize);
    if (!p) tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
    return p;
}

static WINAPI void tt_WlanFreeMemory(void *pMemory)
{
    wlan_free(pMemory);
}

static WINAPI DWORD tt_WlanCloseHandle(HANDLE hClientHandle, void *pReserved);

static WINAPI DWORD tt_WlanOpenHandle(DWORD dwClientVersion, void *pReserved, DWORD *pdwNegotiatedVersion, HANDLE *phClientHandle)
{
    if (pReserved || !pdwNegotiatedVersion || !phClientHandle)
        return ERR_INVALID_PARAMETER_;
    if (dwClientVersion != 1 && dwClientVersion != 2)
        return ERR_NOT_SUPPORTED_;
    if (!tt_mem_writable(pdwNegotiatedVersion, sizeof *pdwNegotiatedVersion) ||
        !tt_mem_writable(phClientHandle, sizeof *phClientHandle))
        return 998 /* ERROR_NOACCESS */;

    HANDLE out_h = nullptr;
    size_t out_slot = 0;
    uint32_t out_gen = 0;
    {
        wlan_state &st = state();
        tt::SysvScopedLock l(st.lock);
        size_t slot = st.handles.size();
        for (size_t i = 0; i < st.handles.size(); i++) {
            if (!st.handles[i].active && st.handles[i].active_cbs.empty() && st.handles[i].waiters == 0) { slot = i; break; }
        }
        bool need_push = (slot == st.handles.size());
        if (need_push && !tt::try_vec_grow(st.handles, st.handles.size() + 1)) return ERR_NOT_ENOUGH_MEMORY_;
        if (!tt::try_hash_insert_probe(st.handle_map)) return ERR_NOT_ENOUGH_MEMORY_;
        if (need_push) st.handles.push_back(wlan_handle{});
        uint32_t gen = st.next_gen++;
        if (gen == 0) gen = st.next_gen++;
        out_h = alloc_handle_id_locked(st);
        wlan_handle &e = st.handles[slot];
        e = wlan_handle{};
        e.active = true;
        e.gen = gen;
        e.version = dwClientVersion;
        st.handle_map[out_h] = slot;
        out_slot = slot;
        out_gen = gen;
    }
    if (!tt_poke(pdwNegotiatedVersion, dwClientVersion) || !tt_poke(phClientHandle, out_h)) {
        wlan_state &st = state();
        tt::SysvScopedLock l(st.lock);
        auto it = st.handle_map.find(out_h);
        if (it != st.handle_map.end() && it->second == out_slot &&
            out_slot < st.handles.size() && st.handles[out_slot].gen == out_gen) {
            wlan_handle &e = st.handles[out_slot];
            e.active = false;
            e.notif_src = 0;
            e.callback = nullptr;
            e.callback_ctx = nullptr;
            e.cb_epoch++;
            st.handle_map.erase(it);
        }
        return 998 /* ERROR_NOACCESS */;
    }
    return ERR_SUCCESS_;
}

static void wlan_waiter_at_end(void *p)
{
    if (!p) return;
    auto *r = static_cast<active_cb_rec *>(p);
    wlan_state &st = state();
    tt::PlainLock l(st.lock);
    if (r->idx < st.handles.size() && st.handles[r->idx].gen == r->gen && st.handles[r->idx].waiters > 0)
        st.handles[r->idx].waiters--;
    r->next_retired = st.retired_cbs;
    __atomic_store_n(&st.retired_cbs, r, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_wlan_cb_drain_hook);
}

static WINAPI DWORD tt_WlanCloseHandle(HANDLE hClientHandle, void *pReserved)
{
    if (!hClientHandle || pReserved) return ERR_INVALID_PARAMETER_;
    tt_undo_left();
    wlan_state &st = state();
    reap_retired_cbs(st);
    tt::UnwindUndo w_undo(nullptr, wlan_waiter_at_end, true);
    active_cb_rec *wrec = nullptr;
    {
        tt::SysvScopedLock l(st.lock);
        size_t idx = 0;
        wlan_handle *e = lookup_handle_locked(st, hClientHandle, &idx);
        if (!e) return ERR_INVALID_HANDLE_;
        uint32_t my_gen = e->gen;
        e->active = false;
        st.handle_map.erase(hClientHandle);
        e->notif_src = 0;
        e->callback = nullptr;
        e->callback_ctx = nullptr;
        e->cb_epoch++;
        if (has_other_cb_locked(st.handles[idx]) && !tt_process_only_exiter()) {
            wrec = new (std::nothrow) active_cb_rec{ idx, my_gen, 0, 0 };
            if (wrec) {
                e->waiters++;
                w_undo.held(wrec);
            }
            while (st.handles[idx].gen == my_gen && has_other_cb_locked(st.handles[idx]) && !tt_process_only_exiter())
                tt_cond_wait_look(&st.cb_cond, &st.lock);
            if (wrec) {
                if (st.handles[idx].gen == my_gen && st.handles[idx].waiters > 0)
                    st.handles[idx].waiters--;
                w_undo.end();
                delete wrec;
                wrec = nullptr;
            }
        }
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanEnumInterfaces(HANDLE hClientHandle, void *pReserved, WLAN_INTERFACE_INFO_LIST_ **ppInterfaceList)
{
    if (!hClientHandle || pReserved || !ppInterfaceList || !tt_mem_writable(ppInterfaceList, sizeof *ppInterfaceList))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;

    std::vector<wlan_if_snap> ifs = enum_wlan_ifs();
    size_t alloc_items = ifs.empty() ? 1 : ifs.size();
    size_t bytes = offsetof(WLAN_INTERFACE_INFO_LIST_, InterfaceInfo) + alloc_items * sizeof(WLAN_INTERFACE_INFO_);
    WLAN_INTERFACE_INFO_LIST_ *list = (WLAN_INTERFACE_INFO_LIST_ *)wlan_alloc(bytes);
    if (!list) return ERR_NOT_ENOUGH_MEMORY_;

    list->dwNumberOfItems = (DWORD)ifs.size();
    list->dwIndex = 0;
    for (size_t i = 0; i < ifs.size(); i++) {
        list->InterfaceInfo[i].InterfaceGuid = ifs[i].guid;
        copy_utf8_to_wbuf(ifs[i].desc, list->InterfaceInfo[i].strInterfaceDescription, WLAN_MAX_NAME_LEN);
        list->InterfaceInfo[i].isState = ifs[i].state;
    }
    if (!tt_poke(ppInterfaceList, list)) { wlan_free(list); return ERR_INVALID_PARAMETER_; }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanRegisterNotification(HANDLE hClientHandle, DWORD dwNotifSource, BOOL bIgnoreDuplicate,
                                                WLAN_NOTIFICATION_CALLBACK_ funcCallback, void *pCallbackContext,
                                                void *pReserved, DWORD *pdwPrevNotifSource)
{
    if (!hClientHandle || pReserved) return ERR_INVALID_PARAMETER_;
    if (pdwPrevNotifSource && !tt_mem_writable(pdwPrevNotifSource, sizeof *pdwPrevNotifSource)) return ERR_INVALID_PARAMETER_;
    if (dwNotifSource != WLAN_NOTIF_SRC_NONE && (!funcCallback || !tt_code_callable((const void *)funcCallback))) return ERR_INVALID_PARAMETER_;

    wlan_state &st = state();
    DWORD prev = 0;
    tt_undo_left();
    reap_retired_cbs(st);
    tt::UnwindUndo w_undo(nullptr, wlan_waiter_at_end, true);
    {
        tt::SysvScopedLock l(st.lock);
        size_t idx = 0;
        wlan_handle *e = lookup_handle_locked(st, hClientHandle, &idx);
        if (!e) return ERR_INVALID_HANDLE_;
        prev = e->notif_src;
        WLAN_NOTIFICATION_CALLBACK_ new_cb = dwNotifSource ? funcCallback : nullptr;
        void *new_ctx = dwNotifSource ? pCallbackContext : nullptr;
        bool need_drain = (dwNotifSource == WLAN_NOTIF_SRC_NONE) ||
                          (e->callback && (e->callback != new_cb || e->callback_ctx != new_ctx));
        uint32_t my_gen = e->gen;
        uint32_t drain_epoch = e->cb_epoch;
        if (need_drain) e->cb_epoch++;
        e->notif_src = dwNotifSource;
        e->ignore_dup = bIgnoreDuplicate;
        e->callback = new_cb;
        e->callback_ctx = new_ctx;
        e->has_last = false;
        if (need_drain && has_other_cb_locked(st.handles[idx], true, drain_epoch) && !tt_process_only_exiter()) {
            active_cb_rec *wrec = new (std::nothrow) active_cb_rec{ idx, my_gen, 0, 0 };
            if (wrec) {
                e->waiters++;
                w_undo.held(wrec);
            }
            while (st.handles[idx].gen == my_gen &&
                   has_other_cb_locked(st.handles[idx], true, drain_epoch) &&
                   !tt_process_only_exiter())
                tt_cond_wait_look(&st.cb_cond, &st.lock);
            if (wrec) {
                if (st.handles[idx].gen == my_gen && st.handles[idx].waiters > 0)
                    st.handles[idx].waiters--;
                w_undo.end();
                delete wrec;
            }
        }
    }
    /* Ensure the shared rtnetlink monitor is active before any registering caller returns */
    if (dwNotifSource != WLAN_NOTIF_SRC_NONE) pthread_once(&listen_once, start_iphlp_listener);
    if (pdwPrevNotifSource && !tt_poke(pdwPrevNotifSource, prev)) return ERR_INVALID_PARAMETER_;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanQueryInterface(HANDLE hClientHandle, const GUID *pInterfaceGuid, DWORD OpCode,
                                          void *pReserved, DWORD *pdwDataSize, void **ppData, DWORD *pWlanOpcodeValueType)
{
    if (!hClientHandle || !pInterfaceGuid || pReserved || !pdwDataSize || !ppData ||
        !tt_mem_writable(pdwDataSize, sizeof *pdwDataSize) ||
        !tt_mem_writable(ppData, sizeof *ppData) ||
        (pWlanOpcodeValueType && !tt_mem_writable(pWlanOpcodeValueType, sizeof *pWlanOpcodeValueType)))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;

    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;

    auto finish = [&](void *buf, DWORD sz, DWORD vtype) -> DWORD {
        if (!buf) return ERR_NOT_ENOUGH_MEMORY_;
        if (!tt_poke(pdwDataSize, sz) || !tt_poke(ppData, buf) ||
            (pWlanOpcodeValueType && !tt_poke(pWlanOpcodeValueType, vtype))) {
            wlan_free(buf);
            return ERR_INVALID_PARAMETER_;
        }
        return ERR_SUCCESS_;
    };

    switch (OpCode) {
    case OP_INTERFACE_STATE: {
        DWORD *v = (DWORD *)wlan_alloc(sizeof(DWORD));
        if (v) *v = snap.state;
        return finish(v, sizeof(DWORD), WLAN_OPCODE_VAL_QUERY_ONLY);
    }
    case OP_AUTOCONF_ENABLED:
    case OP_BG_SCAN_ENABLED:
    case OP_MEDIA_STREAMING:
    case OP_BSS_TYPE:
    case OP_CURRENT_OP_MODE:
    case OP_SEC_STA_SYNC_CONN: {
        DWORD val = 0;
        {
            wlan_state &st = state();
            tt::SysvScopedLock l(st.lock);
            static const wlan_if_state_cfg kDef{};
            const wlan_if_state_cfg *cp = find_cfg_locked(st, snap.guid);
            const wlan_if_state_cfg &c = cp ? *cp : kDef;
            if (OpCode == OP_AUTOCONF_ENABLED) val = (DWORD)c.autoconf;
            else if (OpCode == OP_BG_SCAN_ENABLED) val = (DWORD)c.bg_scan;
            else if (OpCode == OP_MEDIA_STREAMING) val = (DWORD)c.media_streaming;
            else if (OpCode == OP_BSS_TYPE) val = c.bss_type;
            else if (OpCode == OP_SEC_STA_SYNC_CONN) val = (DWORD)c.sec_sta_sync_conn;
            else val = c.op_mode;
        }
        DWORD *v = (DWORD *)wlan_alloc(sizeof(DWORD));
        if (v) *v = val;
        return finish(v, sizeof(DWORD), WLAN_OPCODE_VAL_USER);
    }
    case OP_SUPP_SAFE_MODE:
    case OP_CERT_SAFE_MODE:
    case OP_HOSTED_NET_CAPABLE:
    case OP_MFP_CAPABLE: {
        BOOL *v = (BOOL *)wlan_alloc(sizeof(BOOL));
        if (v) *v = (OpCode == OP_MFP_CAPABLE) ? TRUE : FALSE;
        return finish(v, sizeof(BOOL), WLAN_OPCODE_VAL_QUERY_ONLY);
    }
    case OP_RADIO_STATE: {
        WLAN_RADIO_STATE_ *rs = (WLAN_RADIO_STATE_ *)wlan_alloc(sizeof(WLAN_RADIO_STATE_));
        if (rs) {
            DWORD sw = DOT11_RADIO_ON, hw = DOT11_RADIO_ON;
            read_rfkill_state(snap.ifc.name, &sw, &hw);
            {
                wlan_state &st = state();
                tt::SysvScopedLock l(st.lock);
                const wlan_if_state_cfg *cp = find_cfg_locked(st, snap.guid);
                DWORD ov = cp ? cp->sw_radio_override : 0;
                if (ov == DOT11_RADIO_ON || ov == DOT11_RADIO_OFF) sw = ov;
            }
            rs->dwNumberOfPhys = 1;
            rs->PhyRadioState[0].dwPhyIndex = 0;
            rs->PhyRadioState[0].dot11SoftwareRadioState = sw;
            rs->PhyRadioState[0].dot11HardwareRadioState = hw;
        }
        return finish(rs, sizeof(WLAN_RADIO_STATE_), WLAN_OPCODE_VAL_QUERY_ONLY);
    }
    case OP_CHANNEL_NUMBER: {
        if (snap.state != WLAN_IF_STATE_CONNECTED) return ERR_INVALID_STATE_;
        uint32_t ch = 0;
        uint16_t fam = 0;
        int fd = nl80211_open(&fam);
        if (fd >= 0) {
            nl_if_info info;
            nl80211_query_if(fd, fam, snap.ifc.index, info);
            if (info.freq_mhz) ch = freq_to_channel(info.freq_mhz);
            close(fd);
        }
        ULONG *v = (ULONG *)wlan_alloc(sizeof(ULONG));
        if (v) *v = ch ? ch : 1;
        return finish(v, sizeof(ULONG), WLAN_OPCODE_VAL_QUERY_ONLY);
    }
    case OP_RSSI: {
        if (snap.state != WLAN_IF_STATE_CONNECTED) return ERR_INVALID_STATE_;
        int rssi = -60;
        tt_wlan_query_link(snap.ifc.name.c_str(), nullptr, &rssi, nullptr, nullptr);
        int32_t *v = (int32_t *)wlan_alloc(sizeof(int32_t));
        if (v) *v = rssi;
        return finish(v, sizeof(int32_t), WLAN_OPCODE_VAL_QUERY_ONLY);
    }
    case OP_CURRENT_CONNECTION: {
        if (snap.state != WLAN_IF_STATE_CONNECTED) return ERR_INVALID_STATE_;
        WLAN_CONNECTION_ATTRIBUTES_ *ca = (WLAN_CONNECTION_ATTRIBUTES_ *)wlan_alloc(sizeof(WLAN_CONNECTION_ATTRIBUTES_));
        if (!ca) return ERR_NOT_ENOUGH_MEMORY_;
        ca->isState = WLAN_IF_STATE_CONNECTED;
        ca->wlanConnectionMode = WLAN_CONN_MODE_AUTO;

        std::string ssid;
        int rssi = -60;
        uint32_t quality = 75;
        bool got_proc = read_proc_wireless(snap.ifc.name, &rssi, &quality);
        nl_bss assoc_bss;
        bool has_bss = false;
        uint16_t fam = 0;
        int fd = nl80211_open(&fam);
        if (fd >= 0) {
            nl_if_info info;
            nl80211_query_if(fd, fam, snap.ifc.index, info);
            if (!info.ssid.empty()) ssid = info.ssid;
            std::vector<nl_bss> bss;
            nl80211_query_scan(fd, fam, snap.ifc.index, bss);
            for (const nl_bss &b : bss) {
                if (b.associated) { assoc_bss = b; has_bss = true; break; }
            }
            close(fd);
        }
        if (ssid.empty() && has_bss) ssid = assoc_bss.ssid;
        if (ssid.empty()) ssid = snap.ifc.name;
        copy_utf8_to_wbuf(ssid, ca->strProfileName, WLAN_MAX_NAME_LEN);
        size_t slen = ssid.size() > DOT11_SSID_MAX_LEN ? DOT11_SSID_MAX_LEN : ssid.size();
        ca->wlanAssociationAttributes.dot11Ssid.uSSIDLength = (ULONG)slen;
        memcpy(ca->wlanAssociationAttributes.dot11Ssid.ucSSID, ssid.data(), slen);
        ca->wlanAssociationAttributes.dot11BssType = has_bss ? assoc_bss.bss_type : DOT11_BSS_INFRA;
        if (has_bss) memcpy(ca->wlanAssociationAttributes.dot11Bssid, assoc_bss.bssid, 6);
        ca->wlanAssociationAttributes.dot11PhyType = has_bss ? assoc_bss.phy_type : DOT11_PHY_HT;
        ca->wlanAssociationAttributes.uDot11PhyIndex = 0;
        ca->wlanAssociationAttributes.wlanSignalQuality =
            (has_bss && assoc_bss.has_signal) ? rssi_to_quality(assoc_bss.rssi_dbm) : (got_proc ? quality : 75);
        ULONG kbps = (ULONG)(snap.ifc.speed / 1000);
        if (!kbps) kbps = 54000;
        ca->wlanAssociationAttributes.ulRxRate = kbps;
        ca->wlanAssociationAttributes.ulTxRate = kbps;
        ca->wlanSecurityAttributes.bSecurityEnabled = has_bss ? (assoc_bss.security ? TRUE : FALSE) : FALSE;
        ca->wlanSecurityAttributes.bOneXEnabled = FALSE;
        ca->wlanSecurityAttributes.dot11AuthAlgorithm = has_bss ? assoc_bss.auth_algo : DOT11_AUTH_OPEN;
        ca->wlanSecurityAttributes.dot11CipherAlgorithm = has_bss ? assoc_bss.cipher_algo : DOT11_CIPHER_NONE;
        return finish(ca, sizeof(WLAN_CONNECTION_ATTRIBUTES_), WLAN_OPCODE_VAL_QUERY_ONLY);
    }
    case OP_STATISTICS: {
        WLAN_STATISTICS_ *s = (WLAN_STATISTICS_ *)wlan_alloc(sizeof(WLAN_STATISTICS_));
        if (s) {
            uint64_t txp = tt_net::stat_of(snap.ifc, "tx_packets");
            uint64_t rxp = tt_net::stat_of(snap.ifc, "rx_packets");
            uint64_t txe = tt_net::stat_of(snap.ifc, "tx_errors");
            uint64_t fcs = tt_net::stat_of(snap.ifc, "rx_crc_errors");
            uint64_t mcast = tt_net::stat_of(snap.ifc, "multicast");
            s->MacUcastCounters.ullTransmittedFrameCount = txp;
            s->MacUcastCounters.ullReceivedFrameCount = rxp;
            s->MacMcastCounters.ullReceivedFrameCount = mcast;
            s->dwNumberOfPhys = 1;
            s->PhyCounters[0].ullTransmittedFrameCount = txp;
            s->PhyCounters[0].ullFailedCount = txe;
            s->PhyCounters[0].ullReceivedFrameCount = rxp;
            s->PhyCounters[0].ullMulticastReceivedFrameCount = mcast;
            s->PhyCounters[0].ullFCSErrorCount = fcs;
        }
        return finish(s, sizeof(WLAN_STATISTICS_), WLAN_OPCODE_VAL_QUERY_ONLY);
    }
    case OP_SUPP_INFRA_PAIRS:
    case OP_SUPP_ADHOC_PAIRS: {
        static const DOT11_AUTH_CIPHER_PAIR_ pairs[] = {
            { DOT11_AUTH_OPEN, DOT11_CIPHER_NONE },
            { DOT11_AUTH_WPA_PSK, DOT11_CIPHER_TKIP },
            { DOT11_AUTH_WPA_PSK, DOT11_CIPHER_CCMP },
            { DOT11_AUTH_RSNA_PSK, DOT11_CIPHER_CCMP },
            { DOT11_AUTH_RSNA, DOT11_CIPHER_CCMP },
        };
        DWORD count = (OpCode == OP_SUPP_INFRA_PAIRS) ? 5u : 2u;
        size_t sz = offsetof(WLAN_AUTH_CIPHER_PAIR_LIST_, pAuthCipherPairList) + count * sizeof(DOT11_AUTH_CIPHER_PAIR_);
        WLAN_AUTH_CIPHER_PAIR_LIST_ *l = (WLAN_AUTH_CIPHER_PAIR_LIST_ *)wlan_alloc(sz);
        if (l) {
            l->dwNumberOfItems = count;
            memcpy(l->pAuthCipherPairList, pairs, count * sizeof(DOT11_AUTH_CIPHER_PAIR_));
        }
        return finish(l, (DWORD)sz, WLAN_OPCODE_VAL_QUERY_ONLY);
    }
    case OP_SUPP_COUNTRIES: {
        WLAN_COUNTRY_OR_REGION_STRING_LIST_ *cl =
            (WLAN_COUNTRY_OR_REGION_STRING_LIST_ *)wlan_alloc(sizeof(WLAN_COUNTRY_OR_REGION_STRING_LIST_));
        if (cl) {
            cl->dwNumberOfItems = 1;
            std::string reg = cached_ieee80211_regdom();
            cl->pCountryOrRegionStringList[0][0] = (reg.size() >= 2 && reg[0] != '0') ? reg[0] : 'U';
            cl->pCountryOrRegionStringList[0][1] = (reg.size() >= 2 && reg[1] != '0') ? reg[1] : 'S';
            cl->pCountryOrRegionStringList[0][2] = ' ';
        }
        return finish(cl, sizeof(WLAN_COUNTRY_OR_REGION_STRING_LIST_), WLAN_OPCODE_VAL_QUERY_ONLY);
    }
    case OP_SEC_STA_INTERFACES: {
        size_t sz = offsetof(WLAN_INTERFACE_INFO_LIST_, InterfaceInfo);
        WLAN_INTERFACE_INFO_LIST_ *l = (WLAN_INTERFACE_INFO_LIST_ *)wlan_alloc(sz);
        return finish(l, (DWORD)sz, WLAN_OPCODE_VAL_QUERY_ONLY);
    }
    default:
        return ERR_NOT_SUPPORTED_;
    }
}

static WINAPI DWORD tt_WlanSetInterface(HANDLE hClientHandle, const GUID *pInterfaceGuid, DWORD OpCode,
                                        DWORD dwDataSize, const void *pData, void *pReserved)
{
    if (!hClientHandle || !pInterfaceGuid || !pData || pReserved) return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;

    if (OpCode == OP_RADIO_STATE) {
        if (dwDataSize != sizeof(WLAN_PHY_RADIO_STATE_)) return ERR_INVALID_PARAMETER_;
        WLAN_PHY_RADIO_STATE_ prs{};
        if (!tt_peek_copy(&prs, pData, sizeof(prs))) return ERR_INVALID_PARAMETER_;
        if (prs.dot11SoftwareRadioState != DOT11_RADIO_ON && prs.dot11SoftwareRadioState != DOT11_RADIO_OFF)
            return ERR_INVALID_PARAMETER_;
        wlan_state &st = state();
        tt::SysvScopedLock l(st.lock);
        wlan_if_state_cfg *cp = cfg_locked(st, snap.guid);
        if (!cp) return ERR_NOT_ENOUGH_MEMORY_;
        cp->sw_radio_override = prs.dot11SoftwareRadioState;
        return ERR_SUCCESS_;
    }

    switch (OpCode) {
    case OP_AUTOCONF_ENABLED:
    case OP_BG_SCAN_ENABLED:
    case OP_MEDIA_STREAMING:
    case OP_BSS_TYPE:
    case OP_CURRENT_OP_MODE:
    case OP_SEC_STA_SYNC_CONN:
        break;
    default:
        return ERR_NOT_SUPPORTED_;
    }
    if (dwDataSize != sizeof(DWORD)) return ERR_INVALID_PARAMETER_;

    DWORD val = 0;
    if (!tt_peek_copy(&val, pData, sizeof val)) return ERR_INVALID_PARAMETER_;
    wlan_state &st = state();
    tt::SysvScopedLock l(st.lock);
    wlan_if_state_cfg *cp = cfg_locked(st, snap.guid);
    if (!cp) return ERR_NOT_ENOUGH_MEMORY_;
    wlan_if_state_cfg &c = *cp;
    switch (OpCode) {
    case OP_AUTOCONF_ENABLED: c.autoconf = val ? TRUE : FALSE; return ERR_SUCCESS_;
    case OP_BG_SCAN_ENABLED: c.bg_scan = val ? TRUE : FALSE; return ERR_SUCCESS_;
    case OP_MEDIA_STREAMING: c.media_streaming = val ? TRUE : FALSE; return ERR_SUCCESS_;
    case OP_SEC_STA_SYNC_CONN: c.sec_sta_sync_conn = val ? TRUE : FALSE; return ERR_SUCCESS_;
    case OP_BSS_TYPE:
        if (val < DOT11_BSS_INFRA || val > DOT11_BSS_ANY) return ERR_INVALID_PARAMETER_;
        c.bss_type = val;
        return ERR_SUCCESS_;
    case OP_CURRENT_OP_MODE: c.op_mode = val; return ERR_SUCCESS_;
    default: return ERR_NOT_SUPPORTED_;
    }
}

static WINAPI DWORD tt_WlanGetInterfaceCapability(HANDLE hClientHandle, const GUID *pInterfaceGuid,
                                                  void *pReserved, WLAN_INTERFACE_CAPABILITY_ **ppCapability)
{
    if (!hClientHandle || !pInterfaceGuid || pReserved || !ppCapability ||
        !tt_mem_writable(ppCapability, sizeof *ppCapability))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    if (!find_wlan_if(pInterfaceGuid, nullptr)) return ERR_NOT_FOUND_;

    WLAN_INTERFACE_CAPABILITY_ *cap = (WLAN_INTERFACE_CAPABILITY_ *)wlan_alloc(sizeof(WLAN_INTERFACE_CAPABILITY_));
    if (!cap) return ERR_NOT_ENOUGH_MEMORY_;
    cap->interfaceType = 1; /* wlan_interface_type_native_802_11 */
    cap->bDot11DSupported = TRUE;
    cap->dwMaxDesiredSsidListSize = 1;
    cap->dwMaxDesiredBssidListSize = 1;
    cap->dwNumberOfSupportedPhys = 4;
    cap->dot11PhyTypes[0] = DOT11_PHY_OFDM;
    cap->dot11PhyTypes[1] = DOT11_PHY_ERP;
    cap->dot11PhyTypes[2] = DOT11_PHY_HT;
    cap->dot11PhyTypes[3] = DOT11_PHY_VHT;
    if (!tt_poke(ppCapability, cap)) { wlan_free(cap); return ERR_INVALID_PARAMETER_; }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanQueryAutoConfigParameter(HANDLE hClientHandle, DWORD OpCode, void *pReserved,
                                                    DWORD *pdwDataSize, void **ppData, DWORD *pWlanOpcodeValueType)
{
    if (!hClientHandle || pReserved || !pdwDataSize || !ppData ||
        !tt_mem_writable(pdwDataSize, sizeof *pdwDataSize) ||
        !tt_mem_writable(ppData, sizeof *ppData) ||
        (pWlanOpcodeValueType && !tt_mem_writable(pWlanOpcodeValueType, sizeof *pWlanOpcodeValueType)))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;

    DWORD val = 0;
    {
        wlan_state &st = state();
        tt::SysvScopedLock l(st.lock);
        switch (OpCode) {
        case AC_OP_SHOW_DENIED:      val = (DWORD)st.show_denied; break;
        case AC_OP_POWER_SETTING:    val = st.power_setting; break;
        case AC_OP_ONLY_GP_PROFILES: val = (DWORD)st.only_gp; break;
        case AC_OP_ALLOW_EXPLICIT:   val = (DWORD)st.allow_explicit; break;
        case AC_OP_BLOCK_PERIOD:     val = st.block_period; break;
        case AC_OP_VIRTUAL_STATION:  val = (DWORD)st.allow_vsta; break;
        default: return ERR_NOT_SUPPORTED_;
        }
    }
    DWORD *out = (DWORD *)wlan_alloc(sizeof(DWORD));
    if (!out) return ERR_NOT_ENOUGH_MEMORY_;
    *out = val;
    DWORD sz = sizeof(DWORD);
    DWORD vtype = WLAN_OPCODE_VAL_USER;
    if (!tt_poke(pdwDataSize, sz) || !tt_poke(ppData, (void *)out) ||
        (pWlanOpcodeValueType && !tt_poke(pWlanOpcodeValueType, vtype))) {
        wlan_free(out);
        return ERR_INVALID_PARAMETER_;
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanSetAutoConfigParameter(HANDLE hClientHandle, DWORD OpCode, DWORD dwDataSize,
                                                  const void *pData, void *pReserved)
{
    if (!hClientHandle || !pData || pReserved || dwDataSize != sizeof(DWORD)) return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;

    DWORD val = 0;
    if (!tt_peek_copy(&val, pData, sizeof val)) return ERR_INVALID_PARAMETER_;
    wlan_state &st = state();
    tt::SysvScopedLock l(st.lock);
    switch (OpCode) {
    case AC_OP_SHOW_DENIED:      st.show_denied = val ? TRUE : FALSE; return ERR_SUCCESS_;
    case AC_OP_POWER_SETTING:    if (val > 3) return ERR_INVALID_PARAMETER_; st.power_setting = val; return ERR_SUCCESS_;
    case AC_OP_ONLY_GP_PROFILES: st.only_gp = val ? TRUE : FALSE; return ERR_SUCCESS_;
    case AC_OP_ALLOW_EXPLICIT:   st.allow_explicit = val ? TRUE : FALSE; return ERR_SUCCESS_;
    case AC_OP_BLOCK_PERIOD:     st.block_period = val; return ERR_SUCCESS_;
    case AC_OP_VIRTUAL_STATION:  st.allow_vsta = val ? TRUE : FALSE; return ERR_SUCCESS_;
    default: return ERR_NOT_SUPPORTED_;
    }
}

static WINAPI DWORD tt_WlanScan(HANDLE hClientHandle, const GUID *pInterfaceGuid, const DOT11_SSID_ *pDot11Ssid,
                                const WLAN_RAW_DATA_ *, void *pReserved)
{
    if (!hClientHandle || !pInterfaceGuid || pReserved) return ERR_INVALID_PARAMETER_;
    if (pDot11Ssid) {
        DOT11_SSID_ ssid;
        if (!tt_peek_copy(&ssid, pDot11Ssid, sizeof ssid) || ssid.uSSIDLength > DOT11_SSID_MAX_LEN)
            return ERR_INVALID_PARAMETER_;
    }
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;
    enqueue_scan_complete(snap.guid);
    return ERR_SUCCESS_;
}

static void collect_available_networks(const wlan_if_snap &snap, std::vector<nl_bss> &dedup, std::vector<ULONG> &counts)
{
    std::vector<nl_bss> raw;
    uint16_t fam = 0;
    int fd = nl80211_open(&fam);
    if (fd >= 0) {
        nl80211_query_scan(fd, fam, snap.ifc.index, raw);
        close(fd);
    }
    for (const nl_bss &b : raw) {
        size_t match = dedup.size();
        for (size_t i = 0; i < dedup.size(); i++) {
            if (dedup[i].ssid == b.ssid && dedup[i].bss_type == b.bss_type && dedup[i].security == b.security) {
                match = i;
                break;
            }
        }
        if (match == dedup.size()) {
            dedup.push_back(b);
            counts.push_back(1);
        } else {
            counts[match]++;
            if (b.associated) dedup[match].associated = true;
            if (b.rssi_dbm > dedup[match].rssi_dbm) dedup[match].rssi_dbm = b.rssi_dbm;
        }
    }
}

static void fill_avail_v1(WLAN_AVAILABLE_NETWORK_ &dst, const nl_bss &b, ULONG nbss)
{
    size_t slen = b.ssid.size() > DOT11_SSID_MAX_LEN ? DOT11_SSID_MAX_LEN : b.ssid.size();
    dst.dot11Ssid.uSSIDLength = (ULONG)slen;
    memcpy(dst.dot11Ssid.ucSSID, b.ssid.data(), slen);
    dst.dot11BssType = b.bss_type;
    dst.uNumberOfBssids = nbss;
    dst.bNetworkConnectable = TRUE;
    dst.wlanNotConnectableReason = WLAN_REASON_SUCCESS;
    dst.uNumberOfPhyTypes = 1;
    dst.dot11PhyTypes[0] = b.phy_type;
    dst.bMorePhyTypes = FALSE;
    dst.wlanSignalQuality = rssi_to_quality(b.rssi_dbm);
    dst.bSecurityEnabled = b.security ? TRUE : FALSE;
    dst.dot11DefaultAuthAlgorithm = b.auth_algo;
    dst.dot11DefaultCipherAlgorithm = b.cipher_algo;
    if (b.associated) {
        copy_utf8_to_wbuf(b.ssid, dst.strProfileName, WLAN_MAX_NAME_LEN);
        dst.dwFlags = WLAN_AVAIL_CONNECTED | WLAN_AVAIL_HAS_PROFILE;
    }
}

static WINAPI DWORD tt_WlanGetAvailableNetworkList(HANDLE hClientHandle, const GUID *pInterfaceGuid, DWORD,
                                                   void *pReserved, WLAN_AVAILABLE_NETWORK_LIST_ **ppList)
{
    if (!hClientHandle || !pInterfaceGuid || pReserved || !ppList || !tt_mem_writable(ppList, sizeof *ppList))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;

    std::vector<nl_bss> nets;
    std::vector<ULONG> counts;
    collect_available_networks(snap, nets, counts);
    size_t n = nets.empty() ? 1 : nets.size();
    size_t bytes = offsetof(WLAN_AVAILABLE_NETWORK_LIST_, Network) + n * sizeof(WLAN_AVAILABLE_NETWORK_);
    WLAN_AVAILABLE_NETWORK_LIST_ *list = (WLAN_AVAILABLE_NETWORK_LIST_ *)wlan_alloc(bytes);
    if (!list) return ERR_NOT_ENOUGH_MEMORY_;
    list->dwNumberOfItems = (DWORD)nets.size();
    list->dwIndex = 0;
    for (size_t i = 0; i < nets.size(); i++) fill_avail_v1(list->Network[i], nets[i], counts[i]);
    if (!tt_poke(ppList, list)) { wlan_free(list); return ERR_INVALID_PARAMETER_; }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanGetAvailableNetworkList2(HANDLE hClientHandle, const GUID *pInterfaceGuid, DWORD,
                                                    void *pReserved, WLAN_AVAILABLE_NETWORK_LIST_V2_ **ppList)
{
    if (!hClientHandle || !pInterfaceGuid || pReserved || !ppList || !tt_mem_writable(ppList, sizeof *ppList))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;

    std::vector<nl_bss> nets;
    std::vector<ULONG> counts;
    collect_available_networks(snap, nets, counts);
    size_t n = nets.empty() ? 1 : nets.size();
    size_t bytes = offsetof(WLAN_AVAILABLE_NETWORK_LIST_V2_, Network) + n * sizeof(WLAN_AVAILABLE_NETWORK_V2_);
    WLAN_AVAILABLE_NETWORK_LIST_V2_ *list = (WLAN_AVAILABLE_NETWORK_LIST_V2_ *)wlan_alloc(bytes);
    if (!list) return ERR_NOT_ENOUGH_MEMORY_;
    list->dwNumberOfItems = (DWORD)nets.size();
    list->dwIndex = 0;
    for (size_t i = 0; i < nets.size(); i++) {
        WLAN_AVAILABLE_NETWORK_ v1 = {};
        fill_avail_v1(v1, nets[i], counts[i]);
        static_assert(offsetof(WLAN_AVAILABLE_NETWORK_, dwReserved) == offsetof(WLAN_AVAILABLE_NETWORK_V2_, AccessNetworkOptions));
        memcpy(&list->Network[i], &v1, offsetof(WLAN_AVAILABLE_NETWORK_, dwReserved));
    }
    if (!tt_poke(ppList, list)) { wlan_free(list); return ERR_INVALID_PARAMETER_; }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanGetNetworkBssList(HANDLE hClientHandle, const GUID *pInterfaceGuid, const DOT11_SSID_ *pDot11Ssid,
                                             DWORD dot11BssType, BOOL bSecurityEnabled, void *pReserved,
                                             WLAN_BSS_LIST_ **ppWlanBssList)
{
    if (!hClientHandle || !pInterfaceGuid || pReserved || !ppWlanBssList ||
        !tt_mem_writable(ppWlanBssList, sizeof *ppWlanBssList))
        return ERR_INVALID_PARAMETER_;
    DOT11_SSID_ ssid = {};
    if (pDot11Ssid) {
        if (!tt_peek_copy(&ssid, pDot11Ssid, sizeof ssid) || ssid.uSSIDLength > DOT11_SSID_MAX_LEN)
            return ERR_INVALID_PARAMETER_;
        if (dot11BssType < DOT11_BSS_INFRA || dot11BssType > DOT11_BSS_ANY) return ERR_INVALID_PARAMETER_;
    }
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;

    std::vector<nl_bss> raw, filtered;
    uint16_t fam = 0;
    int fd = nl80211_open(&fam);
    if (fd >= 0) {
        nl80211_query_scan(fd, fam, snap.ifc.index, raw);
        close(fd);
    }
    for (const nl_bss &b : raw) {
        if (pDot11Ssid) {
            if (b.ssid.size() != ssid.uSSIDLength ||
                (ssid.uSSIDLength && memcmp(b.ssid.data(), ssid.ucSSID, ssid.uSSIDLength) != 0))
                continue;
            if (dot11BssType != DOT11_BSS_ANY && b.bss_type != dot11BssType) continue;
            if ((bSecurityEnabled ? true : false) != b.security) continue;
        }
        filtered.push_back(b);
    }

    size_t entries_sz = offsetof(WLAN_BSS_LIST_, wlanBssEntries) + (filtered.empty() ? 1 : filtered.size()) * sizeof(WLAN_BSS_ENTRY_);
    size_t ies_sz = 0;
    for (const nl_bss &b : filtered) ies_sz += (b.ies.size() + 3) & ~size_t(3);
    size_t total = entries_sz + ies_sz;
    WLAN_BSS_LIST_ *list = (WLAN_BSS_LIST_ *)wlan_alloc(total);
    if (!list) return ERR_NOT_ENOUGH_MEMORY_;
    list->dwTotalSize = (DWORD)total;
    list->dwNumberOfItems = (DWORD)filtered.size();

    size_t ie_cursor = entries_sz;
    for (size_t i = 0; i < filtered.size(); i++) {
        const nl_bss &b = filtered[i];
        WLAN_BSS_ENTRY_ &e = list->wlanBssEntries[i];
        size_t slen = b.ssid.size() > DOT11_SSID_MAX_LEN ? DOT11_SSID_MAX_LEN : b.ssid.size();
        e.dot11Ssid.uSSIDLength = (ULONG)slen;
        memcpy(e.dot11Ssid.ucSSID, b.ssid.data(), slen);
        e.uPhyId = 0;
        memcpy(e.dot11Bssid, b.bssid, 6);
        e.dot11BssType = b.bss_type;
        e.dot11BssPhyType = b.phy_type;
        e.lRssi = b.rssi_dbm;
        e.uLinkQuality = rssi_to_quality(b.rssi_dbm);
        e.bInRegDomain = 1;
        e.usBeaconPeriod = b.beacon_int;
        e.ullTimestamp = b.tsf;
        e.usCapabilityInformation = b.capability;
        e.ulChCenterFrequency = b.freq_mhz * 1000;
        if (!b.ies.empty()) {
            size_t entry_off = offsetof(WLAN_BSS_LIST_, wlanBssEntries) + i * sizeof(WLAN_BSS_ENTRY_);
            e.ulIeOffset = (ULONG)(ie_cursor - entry_off);
            e.ulIeSize = (ULONG)b.ies.size();
            memcpy((BYTE *)list + ie_cursor, b.ies.data(), b.ies.size());
            ie_cursor += (b.ies.size() + 3) & ~size_t(3);
        }
    }
    *ppWlanBssList = list;
    return ERR_SUCCESS_;
}

/* ------------------------------------------------------------------ Profiles, Filters, Security & Hosted Network */

static WINAPI DWORD tt_WlanGetProfileList(HANDLE hClientHandle, const GUID *pInterfaceGuid, void *pReserved,
                                          WLAN_PROFILE_INFO_LIST_ **ppProfileList)
{
    if (!hClientHandle || !pInterfaceGuid || pReserved || !ppProfileList ||
        !tt_mem_writable(ppProfileList, sizeof *ppProfileList))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;

    std::vector<std::pair<std::u16string, DWORD>> items;
    {
        wlan_state &st = state();
        tt::SysvScopedLock l(st.lock);
        const wlan_if_state_cfg *cp = find_cfg_locked(st, snap.guid);
        if (cp) {
            if (!tt::try_vec_grow(items, cp->profiles.size())) return ERR_NOT_ENOUGH_MEMORY_;
            for (const auto &p : cp->profiles) {
                std::u16string nm;
                if (!tt::try_str_reserve(nm, p.name.size())) return ERR_NOT_ENOUGH_MEMORY_;
                nm.assign(p.name);
                items.push_back({ std::move(nm), p.flags });
            }
        }
    }
    size_t n = items.empty() ? 1 : items.size();
    size_t arr_bytes = 0, bytes = 0;
    if (items.size() > UINT32_MAX ||
        !tt::checked_mul(n, sizeof(WLAN_PROFILE_INFO_), &arr_bytes) ||
        !tt::checked_add(offsetof(WLAN_PROFILE_INFO_LIST_, ProfileInfo), arr_bytes, &bytes))
        return ERR_NOT_ENOUGH_MEMORY_;
    WLAN_PROFILE_INFO_LIST_ *list = (WLAN_PROFILE_INFO_LIST_ *)wlan_alloc(bytes);
    if (!list) return ERR_NOT_ENOUGH_MEMORY_;
    list->dwNumberOfItems = (DWORD)items.size();
    list->dwIndex = 0;
    for (size_t i = 0; i < items.size(); i++) {
        size_t len = items[i].first.size() >= WLAN_MAX_NAME_LEN ? WLAN_MAX_NAME_LEN - 1 : items[i].first.size();
        memcpy(list->ProfileInfo[i].strProfileName, items[i].first.data(), len * sizeof(WCHAR));
        list->ProfileInfo[i].strProfileName[len] = 0;
        list->ProfileInfo[i].dwFlags = items[i].second;
    }
    if (!tt_poke(ppProfileList, list)) { wlan_free(list); return ERR_INVALID_PARAMETER_; }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanGetProfile(HANDLE hClientHandle, const GUID *pInterfaceGuid, const WCHAR *strProfileName,
                                      void *pReserved, WCHAR **pstrProfileXml, DWORD *pdwFlags, DWORD *pdwGrantedAccess)
{
    std::u16string want;
    if (!hClientHandle || !pInterfaceGuid || pReserved || !pstrProfileXml ||
        !tt_mem_writable(pstrProfileXml, sizeof *pstrProfileXml) ||
        (pdwFlags && !tt_mem_writable(pdwFlags, sizeof *pdwFlags)) ||
        (pdwGrantedAccess && !tt_mem_writable(pdwGrantedAccess, sizeof *pdwGrantedAccess)) ||
        !read_wlan_str(strProfileName, want) || want.empty())
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;

    std::u16string xml;
    DWORD flags = 0;
    {
        wlan_state &st = state();
        tt::SysvScopedLock l(st.lock);
        const wlan_if_state_cfg *cp = find_cfg_locked(st, snap.guid);
        bool found = false;
        if (cp) {
            for (const auto &p : cp->profiles) {
                if (p.name == want) {
                    if (!tt::try_str_reserve(xml, p.xml.size())) return ERR_NOT_ENOUGH_MEMORY_;
                    xml.assign(p.xml);
                    flags = p.flags;
                    found = true;
                    break;
                }
            }
        }
        if (!found) return ERR_NOT_FOUND_;
    }
    WCHAR *out = (WCHAR *)wlan_alloc((xml.size() + 1) * sizeof(WCHAR));
    if (!out) return ERR_NOT_ENOUGH_MEMORY_;
    memcpy(out, xml.data(), xml.size() * sizeof(WCHAR));
    out[xml.size()] = 0;
    DWORD granted = 0x001F0003; /* WLAN_WRITE_ACCESS */
    if ((pdwFlags && !tt_poke_copy(pdwFlags, &flags, sizeof flags)) ||
        (pdwGrantedAccess && !tt_poke_copy(pdwGrantedAccess, &granted, sizeof granted)) ||
        !tt_poke_copy(pstrProfileXml, &out, sizeof out)) {
        wlan_free(out);
        return ERR_INVALID_PARAMETER_;
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanSetProfile(HANDLE hClientHandle, const GUID *pInterfaceGuid, DWORD dwFlags,
                                      const WCHAR *strProfileXml, const WCHAR *, BOOL bOverwrite,
                                      void *pReserved, DWORD *pdwReasonCode)
{
    if (!hClientHandle || !pInterfaceGuid || !strProfileXml || pReserved || !pdwReasonCode)
        return ERR_INVALID_PARAMETER_;
    std::u16string xml_copy;
    bool oom = false;
    if (!read_wlan_str(strProfileXml, xml_copy, &oom))
        return oom ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;

    if (!tt_mem_writable(pdwReasonCode, sizeof(*pdwReasonCode))) return ERR_INVALID_PARAMETER_;
    std::u16string name = extract_xml_tag((const WCHAR *)xml_copy.c_str(), u"<name>", u"</name>");
    if (name.empty() || name.size() >= WLAN_MAX_NAME_LEN) {
        *pdwReasonCode = WLAN_REASON_INVALID_PROFILE_SCHEMA;
        return ERR_BAD_CONFIGURATION_;
    }
    DWORD reason = WLAN_REASON_SUCCESS;
    DWORD rc = ERR_SUCCESS_;
    bool write_reason = false;
    {
        wlan_state &st = state();
        tt::SysvScopedLock l(st.lock);
        wlan_if_state_cfg *cp = cfg_locked(st, snap.guid);
        if (!cp) return ERR_NOT_ENOUGH_MEMORY_;
        wlan_if_state_cfg &c = *cp;
        bool found = false;
        for (auto &p : c.profiles) {
            if (p.name == name) {
                found = true;
                if (!bOverwrite) { reason = WLAN_REASON_SUCCESS; write_reason = true; rc = ERR_ALREADY_EXISTS_; break; }
                p.xml = std::move(xml_copy);
                p.flags = dwFlags;
                reason = WLAN_REASON_SUCCESS;
                write_reason = true;
                rc = ERR_SUCCESS_;
                break;
            }
        }
        if (!found) {
            if (!tt::try_vec_grow(c.profiles, c.profiles.size() + 1)) {
                rc = ERR_NOT_ENOUGH_MEMORY_;
            } else {
                wlan_profile np;
                np.name = std::move(name);
                np.xml = std::move(xml_copy);
                np.flags = dwFlags;
                c.profiles.push_back(std::move(np));
                reason = WLAN_REASON_SUCCESS;
                write_reason = true;
                rc = ERR_SUCCESS_;
            }
        }
    }
    if (write_reason) *pdwReasonCode = reason;
    return rc;
}

static WINAPI DWORD tt_WlanDeleteProfile(HANDLE hClientHandle, const GUID *pInterfaceGuid,
                                         const WCHAR *strProfileName, void *pReserved)
{
    std::u16string want;
    if (!hClientHandle || !pInterfaceGuid || pReserved ||
        !read_wlan_str(strProfileName, want) || want.empty())
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;

    wlan_state &st = state();
    tt::SysvScopedLock l(st.lock);
    wlan_if_state_cfg *cp = find_cfg_locked(st, snap.guid);
    if (!cp) return ERR_NOT_FOUND_;
    wlan_if_state_cfg &c = *cp;
    for (size_t i = 0; i < c.profiles.size(); i++) {
        if (c.profiles[i].name == want) { c.profiles.erase(c.profiles.begin() + (long)i); return ERR_SUCCESS_; }
    }
    return ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_WlanRenameProfile(HANDLE hClientHandle, const GUID *pInterfaceGuid,
                                         const WCHAR *strOldProfileName, const WCHAR *strNewProfileName, void *pReserved)
{
    std::u16string oldn, newn;
    if (!hClientHandle || !pInterfaceGuid || pReserved ||
        !read_wlan_str(strOldProfileName, oldn) || oldn.empty() ||
        !read_wlan_str(strNewProfileName, newn) || newn.empty())
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;

    if (newn.size() >= WLAN_MAX_NAME_LEN) return ERR_INVALID_PARAMETER_;
    wlan_state &st = state();
    tt::SysvScopedLock l(st.lock);
    wlan_if_state_cfg *cp = find_cfg_locked(st, snap.guid);
    if (!cp) return ERR_NOT_FOUND_;
    wlan_if_state_cfg &c = *cp;
    wlan_profile *target = nullptr;
    for (auto &p : c.profiles) if (p.name == oldn) { target = &p; break; }
    if (!target) return ERR_NOT_FOUND_;
    if (oldn == newn) return ERR_SUCCESS_;
    for (const auto &p : c.profiles) if (p.name == newn) return ERR_ALREADY_EXISTS_;
    target->name = std::move(newn);
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanGetProfileCustomUserData(HANDLE hClientHandle, const GUID *pInterfaceGuid,
                                                    const WCHAR *strProfileName, void *pReserved,
                                                    DWORD *pdwDataSize, BYTE **ppData)
{
    std::u16string want;
    if (!hClientHandle || !pInterfaceGuid || pReserved || !pdwDataSize || !ppData ||
        !tt_mem_writable(pdwDataSize, sizeof *pdwDataSize) || !tt_mem_writable(ppData, sizeof *ppData) ||
        !read_wlan_str(strProfileName, want) || want.empty())
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;

    std::vector<BYTE> data;
    {
        wlan_state &st = state();
        tt::SysvScopedLock l(st.lock);
        const wlan_if_state_cfg *cp = find_cfg_locked(st, snap.guid);
        bool found = false;
        if (cp) {
            for (const auto &p : cp->profiles) {
                if (p.name == want) {
                    if (!tt::try_vec_grow(data, p.custom_data.size())) return ERR_NOT_ENOUGH_MEMORY_;
                    data.assign(p.custom_data.begin(), p.custom_data.end());
                    found = true;
                    break;
                }
            }
        }
        if (!found) return ERR_NOT_FOUND_;
    }
    if (data.empty()) { *pdwDataSize = 0; *ppData = nullptr; return ERR_FILE_NOT_FOUND_; }
    BYTE *out = (BYTE *)wlan_alloc(data.size());
    if (!out) return ERR_NOT_ENOUGH_MEMORY_;
    memcpy(out, data.data(), data.size());
    *pdwDataSize = (DWORD)data.size();
    *ppData = out;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanSetProfileCustomUserData(HANDLE hClientHandle, const GUID *pInterfaceGuid,
                                                    const WCHAR *strProfileName, DWORD dwDataSize,
                                                    const BYTE *pData, void *pReserved)
{
    std::u16string want;
    if (!hClientHandle || !pInterfaceGuid || pReserved ||
        !read_wlan_str(strProfileName, want) || want.empty() ||
        (dwDataSize && (!pData || !tt_mem_readable(pData, dwDataSize))))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;

    std::vector<BYTE> data_copy;
    if (dwDataSize) {
        if (!tt::try_alloc_probe(dwDataSize)) return ERR_NOT_ENOUGH_MEMORY_;
        data_copy.resize(dwDataSize);
        if (!tt_peek_copy(data_copy.data(), pData, dwDataSize)) return ERR_INVALID_PARAMETER_;
    }
    wlan_state &st = state();
    tt::SysvScopedLock l(st.lock);
    wlan_if_state_cfg *cp = find_cfg_locked(st, snap.guid);
    if (!cp) return ERR_NOT_FOUND_;
    wlan_if_state_cfg &c = *cp;
    for (auto &p : c.profiles) {
        if (p.name == want) {
            p.custom_data = std::move(data_copy);
            return ERR_SUCCESS_;
        }
    }
    return ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_WlanSetProfileList(HANDLE hClientHandle, const GUID *pInterfaceGuid, DWORD dwItems,
                                          const WCHAR **strProfileNames, void *pReserved)
{
    if (!hClientHandle || !pInterfaceGuid || pReserved || (dwItems && !strProfileNames))
        return ERR_INVALID_PARAMETER_;
    std::vector<std::u16string> names;
    if (dwItems) {
        size_t ptr_bytes = 0, vec_bytes = 0;
        if (!tt::checked_mul((size_t)dwItems, sizeof(const WCHAR *), &ptr_bytes) ||
            !tt_mem_readable(strProfileNames, ptr_bytes))
            return ERR_INVALID_PARAMETER_;
        if (!tt::checked_mul((size_t)dwItems, sizeof(std::u16string), &vec_bytes) ||
            !tt::try_alloc_probe(vec_bytes))
            return ERR_NOT_ENOUGH_MEMORY_;
        names.reserve(dwItems);
        for (DWORD i = 0; i < dwItems; i++) {
            const WCHAR *p = nullptr;
            if (!tt_peek_copy(&p, strProfileNames + i, sizeof(p)) || !p) return ERR_INVALID_PARAMETER_;
            std::u16string nm;
            bool oom = false;
            if (!tt_peek_guest_wstr(p, nm, false, &oom))
                return oom ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_;
            if (nm.size() > WLAN_MAX_NAME_LEN) nm.resize(WLAN_MAX_NAME_LEN);
            names.push_back(std::move(nm));
        }
    }
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;

    wlan_state &st = state();
    tt::SysvScopedLock l(st.lock);
    wlan_if_state_cfg *cp = find_cfg_locked(st, snap.guid);
    if (!cp || cp->profiles.empty()) return ERR_SUCCESS_;
    wlan_if_state_cfg &c = *cp;
    std::vector<wlan_profile> reordered;
    std::vector<uint8_t> used;
    if (!tt::try_vec_grow(reordered, c.profiles.size()) || !tt::try_vec_grow(used, c.profiles.size()))
        return ERR_NOT_ENOUGH_MEMORY_;
    used.assign(c.profiles.size(), 0);
    for (const std::u16string &want : names) {
        for (size_t j = 0; j < c.profiles.size(); j++) {
            if (!used[j] && c.profiles[j].name == want) {
                used[j] = 1;
                reordered.push_back(std::move(c.profiles[j]));
                break;
            }
        }
    }
    for (size_t j = 0; j < c.profiles.size(); j++) {
        if (!used[j]) reordered.push_back(std::move(c.profiles[j]));
    }
    c.profiles = std::move(reordered);
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanSetProfilePosition(HANDLE hClientHandle, const GUID *pInterfaceGuid,
                                              const WCHAR *strProfileName, DWORD dwPosition, void *pReserved)
{
    std::u16string want;
    if (!hClientHandle || !pInterfaceGuid || pReserved ||
        !read_wlan_str(strProfileName, want) || want.empty())
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;

    wlan_state &st = state();
    tt::SysvScopedLock l(st.lock);
    wlan_if_state_cfg *cp = find_cfg_locked(st, snap.guid);
    if (!cp) return ERR_NOT_FOUND_;
    wlan_if_state_cfg &c = *cp;
    for (size_t i = 0; i < c.profiles.size(); i++) {
        if (c.profiles[i].name == want) {
            size_t pos = dwPosition < c.profiles.size() ? dwPosition : c.profiles.size() - 1u;
            if (pos < i)
                std::rotate(c.profiles.begin() + (ptrdiff_t)pos, c.profiles.begin() + (ptrdiff_t)i, c.profiles.begin() + (ptrdiff_t)i + 1);
            else if (pos > i)
                std::rotate(c.profiles.begin() + (ptrdiff_t)i, c.profiles.begin() + (ptrdiff_t)i + 1, c.profiles.begin() + (ptrdiff_t)pos + 1);
            return ERR_SUCCESS_;
        }
    }
    return ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_WlanSetProfileEapUserData(HANDLE hClientHandle, const GUID *pInterfaceGuid,
                                                 const WCHAR *strProfileName, EAP_METHOD_TYPE_, DWORD,
                                                 DWORD dwEapUserDataSize, const BYTE *pbEapUserData, void *pReserved)
{
    std::u16string want;
    if (!hClientHandle || !pInterfaceGuid || pReserved ||
        !read_wlan_str(strProfileName, want) || want.empty() ||
        (dwEapUserDataSize && (!pbEapUserData || !tt_mem_readable(pbEapUserData, dwEapUserDataSize))))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;

    std::vector<BYTE> eap_copy;
    if (dwEapUserDataSize) {
        if (!tt::try_alloc_probe(dwEapUserDataSize)) return ERR_NOT_ENOUGH_MEMORY_;
        eap_copy.resize(dwEapUserDataSize);
        if (!tt_peek_copy(eap_copy.data(), pbEapUserData, dwEapUserDataSize)) return ERR_INVALID_PARAMETER_;
    }
    wlan_state &st = state();
    tt::SysvScopedLock l(st.lock);
    wlan_if_state_cfg *cp = find_cfg_locked(st, snap.guid);
    if (!cp) return ERR_NOT_FOUND_;
    wlan_if_state_cfg &c = *cp;
    for (auto &p : c.profiles) {
        if (p.name == want) {
            p.eap_data = std::move(eap_copy);
            return ERR_SUCCESS_;
        }
    }
    return ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_WlanSetProfileEapXmlUserData(HANDLE hClientHandle, const GUID *pInterfaceGuid,
                                                    const WCHAR *strProfileName, DWORD,
                                                    const WCHAR *strEapXmlUserData, void *pReserved)
{
    std::u16string want, eap_xml_copy;
    bool oom = false;
    if (!hClientHandle || !pInterfaceGuid || pReserved ||
        !read_wlan_str(strProfileName, want) || want.empty() ||
        !read_wlan_str(strEapXmlUserData, eap_xml_copy, &oom))
        return oom ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_if_snap snap;
    if (!find_wlan_if(pInterfaceGuid, &snap)) return ERR_NOT_FOUND_;

    wlan_state &st = state();
    tt::SysvScopedLock l(st.lock);
    wlan_if_state_cfg *cp = find_cfg_locked(st, snap.guid);
    if (!cp) return ERR_NOT_FOUND_;
    wlan_if_state_cfg &c = *cp;
    for (auto &p : c.profiles) {
        if (p.name == want) {
            p.eap_xml = std::move(eap_xml_copy);
            return ERR_SUCCESS_;
        }
    }
    return ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_WlanSaveTemporaryProfile(HANDLE hClientHandle, const GUID *pInterfaceGuid,
                                                 const WCHAR *strProfileName, const WCHAR *, DWORD, BOOL, void *pReserved)
{
    std::u16string want;
    if (!hClientHandle || !pInterfaceGuid || pReserved ||
        !read_wlan_str(strProfileName, want) || want.empty())
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    if (!find_wlan_if(pInterfaceGuid, nullptr)) return ERR_NOT_FOUND_;
    return ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_WlanConnect(HANDLE hClientHandle, const GUID *pInterfaceGuid,
                                   const WLAN_CONNECTION_PARAMETERS_ *pParams, void *pReserved)
{
    if (!hClientHandle || !pInterfaceGuid || !pParams || pReserved) return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    if (!find_wlan_if(pInterfaceGuid, nullptr)) return ERR_NOT_FOUND_;
    return ERR_ACCESS_DENIED_;
}

static WINAPI DWORD tt_WlanDisconnect(HANDLE hClientHandle, const GUID *pInterfaceGuid, void *pReserved)
{
    if (!hClientHandle || !pInterfaceGuid || pReserved) return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    if (!find_wlan_if(pInterfaceGuid, nullptr)) return ERR_NOT_FOUND_;
    return ERR_ACCESS_DENIED_;
}

static WINAPI DWORD tt_WlanReasonCodeToString(DWORD dwReasonCode, DWORD dwBufferSize, WCHAR *pStringBuffer, void *pReserved)
{
    if (pReserved || !pStringBuffer || !dwBufferSize) return ERR_INVALID_PARAMETER_;
    const char16_t *txt = reason_text(dwReasonCode);
    char fallback[64];
    std::u16string tmp;
    if (!txt) {
        snprintf(fallback, sizeof fallback, "WLAN reason code 0x%08X", (unsigned)dwReasonCode);
        for (const char *p = fallback; *p; p++) tmp.push_back((char16_t)(unsigned char)*p);
        txt = tmp.c_str();
    }
    size_t len = std::char_traits<char16_t>::length(txt);
    if (len >= dwBufferSize) len = dwBufferSize - 1;
    size_t out_bytes = 0;
    if (!tt::checked_mul(len + 1, sizeof(WCHAR), &out_bytes) || !tt_mem_writable(pStringBuffer, out_bytes))
        return ERR_INVALID_PARAMETER_;
    WCHAR nul = 0;
    if (len && !tt_poke_copy(pStringBuffer, txt, len * sizeof(WCHAR))) return ERR_INVALID_PARAMETER_;
    if (!tt_poke_copy(&pStringBuffer[len], &nul, sizeof nul)) return ERR_INVALID_PARAMETER_;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanGetFilterList(HANDLE hClientHandle, DWORD wlanFilterListType, void *pReserved,
                                         DOT11_NETWORK_LIST_ **ppNetworkList)
{
    if (!hClientHandle || pReserved || !ppNetworkList || wlanFilterListType > 3) return ERR_INVALID_PARAMETER_;
    DOT11_NETWORK_LIST_ *null_list = nullptr;
    if (!tt_probe_poke_copy(ppNetworkList, &null_list, sizeof null_list)) return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;

    std::vector<DOT11_NETWORK_> copy;
    {
        wlan_state &st = state();
        tt::SysvScopedLock l(st.lock);
        if (!tt::try_vec_grow(copy, st.filters[wlanFilterListType].size())) return ERR_NOT_ENOUGH_MEMORY_;
        copy = st.filters[wlanFilterListType];
    }
    if (copy.empty()) {
        return tt_probe_poke_copy(ppNetworkList, &null_list, sizeof null_list) ? ERR_SUCCESS_ : ERR_INVALID_PARAMETER_;
    }
    size_t arr_bytes = 0, bytes = 0;
    if (copy.size() > UINT32_MAX ||
        !tt::checked_mul(copy.size(), sizeof(DOT11_NETWORK_), &arr_bytes) ||
        !tt::checked_add(offsetof(DOT11_NETWORK_LIST_, Network), arr_bytes, &bytes))
        return ERR_NOT_ENOUGH_MEMORY_;
    DOT11_NETWORK_LIST_ *list = (DOT11_NETWORK_LIST_ *)wlan_alloc(bytes);
    if (!list) return ERR_NOT_ENOUGH_MEMORY_;
    list->dwNumberOfItems = (DWORD)copy.size();
    list->dwIndex = 0;
    memcpy(list->Network, copy.data(), copy.size() * sizeof(DOT11_NETWORK_));
    if (!tt_probe_poke_copy(ppNetworkList, &list, sizeof list)) {
        wlan_free(list);
        return ERR_INVALID_PARAMETER_;
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanSetFilterList(HANDLE hClientHandle, DWORD wlanFilterListType,
                                         const DOT11_NETWORK_LIST_ *pNetworkList, void *pReserved)
{
    if (!hClientHandle || pReserved || wlanFilterListType > 3) return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;

    std::vector<DOT11_NETWORK_> items;
    if (pNetworkList) {
        if (!tt_mem_readable(pNetworkList, offsetof(DOT11_NETWORK_LIST_, Network)))
            return ERR_INVALID_PARAMETER_;
        DWORD n = pNetworkList->dwNumberOfItems;
        if (n > 0) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)n, sizeof(DOT11_NETWORK_), &bytes) ||
                !tt_mem_readable(pNetworkList->Network, bytes))
                return ERR_INVALID_PARAMETER_;
            if (!tt::try_vec_grow(items, n)) return ERR_NOT_ENOUGH_MEMORY_;
            items.resize(n);
            if (!tt_peek_copy(items.data(), pNetworkList->Network, bytes))
                return ERR_INVALID_PARAMETER_;
        }
    }
    std::vector<DOT11_NETWORK_> old_items;
    {
        wlan_state &st = state();
        tt::SysvScopedLock l(st.lock);
        old_items = std::move(st.filters[wlanFilterListType]);
        st.filters[wlanFilterListType] = std::move(items);
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanGetSecuritySettings(HANDLE hClientHandle, DWORD SecurableObject,
                                               DWORD *pValueType, WCHAR **pstrCurrentSDDL, DWORD *pdwGrantedAccess)
{
    if (!hClientHandle || SecurableObject >= 17 || !pstrCurrentSDDL)
        return ERR_INVALID_PARAMETER_;
    WCHAR *null_sddl = nullptr;
    if (!tt_probe_poke_copy(pstrCurrentSDDL, &null_sddl, sizeof null_sddl))
        return ERR_INVALID_PARAMETER_;
    if (pValueType && !tt_mem_writable(pValueType, sizeof *pValueType))
        return ERR_INVALID_PARAMETER_;
    if (pdwGrantedAccess && !tt_mem_writable(pdwGrantedAccess, sizeof *pdwGrantedAccess))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;

    static const char16_t default_sddl[] = u"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;AU)";
    std::u16string sddl;
    bool user_set = false;
    {
        wlan_state &st = state();
        tt::SysvScopedLock l(st.lock);
        user_set = !st.sddls[SecurableObject].empty();
        if (user_set) {
            if (!tt::try_str_reserve(sddl, st.sddls[SecurableObject].size()))
                return ERR_NOT_ENOUGH_MEMORY_;
            sddl = st.sddls[SecurableObject];
        }
    }
    const char16_t *src = user_set ? sddl.data() : default_sddl;
    const size_t len = user_set ? sddl.size() : (sizeof(default_sddl) / sizeof(default_sddl[0]) - 1u);
    WCHAR *out = (WCHAR *)wlan_alloc((len + 1u) * sizeof(WCHAR));
    if (!out) return ERR_NOT_ENOUGH_MEMORY_;
    memcpy(out, src, len * sizeof(WCHAR));
    out[len] = 0;
    DWORD vtype = user_set ? WLAN_OPCODE_VAL_USER : WLAN_OPCODE_VAL_QUERY_ONLY;
    DWORD access = 0x001200A9; /* WLAN_EXECUTE_ACCESS */
    bool ok = (!pValueType || tt_probe_poke_copy(pValueType, &vtype, sizeof vtype)) &&
              (!pdwGrantedAccess || tt_probe_poke_copy(pdwGrantedAccess, &access, sizeof access)) &&
              tt_probe_poke_copy(pstrCurrentSDDL, &out, sizeof out);
    if (!ok) {
        wlan_free(out);
        (void)tt_probe_poke_copy(pstrCurrentSDDL, &null_sddl, sizeof null_sddl);
        return ERR_INVALID_PARAMETER_;
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanSetSecuritySettings(HANDLE hClientHandle, DWORD SecurableObject, const WCHAR *strModifiedSDDL)
{
    std::u16string sddl_copy;
    bool oom = false;
    if (!hClientHandle || SecurableObject >= 17 ||
        !read_wlan_str(strModifiedSDDL, sddl_copy, &oom) || sddl_copy.empty())
        return oom ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    wlan_state &st = state();
    tt::SysvScopedLock l(st.lock);
    st.sddls[SecurableObject] = std::move(sddl_copy);
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanExtractPsdIEDataList(HANDLE hClientHandle, DWORD dwIeDataSize, const BYTE *pRawIeData,
                                                const WCHAR *strFormat, void *pReserved, WLAN_RAW_DATA_LIST_ **ppPsdIEDataList)
{
    std::u16string fmt;
    if (!hClientHandle || !dwIeDataSize || !pRawIeData || pReserved ||
        !ppPsdIEDataList || !tt_mem_writable(ppPsdIEDataList, sizeof *ppPsdIEDataList) ||
        !read_wlan_str(strFormat, fmt) || fmt.empty() ||
        !tt_mem_readable(pRawIeData, dwIeDataSize))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;

    if (!tt::try_alloc_probe(dwIeDataSize)) return ERR_NOT_ENOUGH_MEMORY_;
    std::vector<BYTE> raw(dwIeDataSize);
    if (!tt_peek_copy(raw.data(), pRawIeData, dwIeDataSize)) return ERR_INVALID_PARAMETER_;

    /* Extract 802.11 vendor-specific PSD IEs (0xDD, Microsoft OUI 00:50:F2:06) */
    std::vector<std::pair<const BYTE *, size_t>> found;
    size_t pos = 0;
    while (raw.size() - pos >= 2 && found.size() < 5) {
        BYTE id = raw[pos], len = raw[pos + 1];
        pos += 2;
        if (len > raw.size() - pos) break;
        if (id == 0xDD && len > 4 && raw[pos] == 0x00 && raw[pos + 1] == 0x50 &&
            raw[pos + 2] == 0xF2 && raw[pos + 3] == 0x06) {
            found.push_back({ raw.data() + pos + 4, (size_t)(len - 4) });
        }
        pos += len;
    }
    if (found.empty()) return ERR_NOT_FOUND_;
    size_t hdr = offsetof(WLAN_RAW_DATA_LIST_, DataList) + found.size() * sizeof(WLAN_RAW_DATA_LIST_::DataList[0]);
    size_t total = hdr;
    for (const auto &f : found) total += (f.second + 3) & ~size_t(3);
    WLAN_RAW_DATA_LIST_ *out = (WLAN_RAW_DATA_LIST_ *)wlan_alloc(total);
    if (!out) return ERR_NOT_ENOUGH_MEMORY_;
    out->dwTotalSize = (DWORD)total;
    out->dwNumberOfItems = (DWORD)found.size();
    size_t cur = hdr;
    for (size_t i = 0; i < found.size(); i++) {
        size_t desc_off = offsetof(WLAN_RAW_DATA_LIST_, DataList) + i * sizeof(out->DataList[0]);
        out->DataList[i].dwDataOffset = (DWORD)(cur - desc_off);
        out->DataList[i].dwDataSize = (DWORD)found[i].second;
        memcpy((BYTE *)out + cur, found[i].first, found[i].second);
        cur += (found[i].second + 3) & ~size_t(3);
    }
    if (!tt_poke(ppPsdIEDataList, out)) {
        wlan_free(out);
        return ERR_INVALID_PARAMETER_;
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanSetPsdIEDataList(HANDLE hClientHandle, const WCHAR *strFormat,
                                            const WLAN_RAW_DATA_LIST_ *, void *pReserved)
{
    std::u16string fmt;
    if (!hClientHandle || pReserved || !read_wlan_str(strFormat, fmt) || fmt.empty())
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanIhvControl(HANDLE hClientHandle, const GUID *pInterfaceGuid, DWORD, DWORD, void *,
                                      DWORD, void *, DWORD *pdwBytesReturned)
{
    if (!hClientHandle || !pInterfaceGuid || !pdwBytesReturned || !tt_mem_writable(pdwBytesReturned, sizeof(*pdwBytesReturned)))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    if (!tt_poke(pdwBytesReturned, (DWORD)0)) return ERR_INVALID_PARAMETER_;
    if (!find_wlan_if(pInterfaceGuid, nullptr)) return ERR_NOT_FOUND_;
    return ERR_NOT_SUPPORTED_;
}

static WINAPI DWORD tt_WlanHostedNetworkQueryStatus(HANDLE hClientHandle, WLAN_HOSTED_NETWORK_STATUS_ **ppStatus, void *pReserved)
{
    if (!hClientHandle || !ppStatus || pReserved || !tt_mem_writable(ppStatus, sizeof(*ppStatus)))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    BOOL en = FALSE;
    {
        wlan_state &st = state();
        tt::SysvScopedLock l(st.lock);
        en = st.hosted.enabled;
    }
    WLAN_HOSTED_NETWORK_STATUS_ *st = (WLAN_HOSTED_NETWORK_STATUS_ *)wlan_alloc(sizeof(WLAN_HOSTED_NETWORK_STATUS_));
    if (!st) return ERR_NOT_ENOUGH_MEMORY_;
    st->HostedNetworkState = en ? WLAN_HOSTED_IDLE : WLAN_HOSTED_UNAVAILABLE;
    st->dwNumberOfPeers = 0;
    if (!tt_poke(ppStatus, st)) { wlan_free(st); return ERR_INVALID_PARAMETER_; }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanHostedNetworkQueryProperty(HANDLE hClientHandle, DWORD OpCode, DWORD *pdwDataSize,
                                                      void **ppvData, DWORD *pWlanOpcodeValueType, void *pReserved)
{
    if (!hClientHandle || !pdwDataSize || !ppvData || pReserved ||
        !tt_mem_writable(pdwDataSize, sizeof(*pdwDataSize)) ||
        !tt_mem_writable(ppvData, sizeof(*ppvData)) ||
        (pWlanOpcodeValueType && !tt_mem_writable(pWlanOpcodeValueType, sizeof(*pWlanOpcodeValueType))))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    if (OpCode > WLAN_HOSTED_OP_ENABLE) return ERR_INVALID_PARAMETER_;

    wlan_state &st = state();
    if (OpCode == WLAN_HOSTED_OP_ENABLE) {
        BOOL en = FALSE;
        { tt::SysvScopedLock l(st.lock); en = st.hosted.enabled; }
        BOOL *v = (BOOL *)wlan_alloc(sizeof(BOOL));
        if (!v) return ERR_NOT_ENOUGH_MEMORY_;
        *v = en;
        *pdwDataSize = sizeof(BOOL);
        *ppvData = v;
        if (pWlanOpcodeValueType) *pWlanOpcodeValueType = WLAN_OPCODE_VAL_USER;
        return ERR_SUCCESS_;
    }
    if (OpCode == WLAN_HOSTED_OP_CONN) {
        WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS_ cs{};
        bool has = false;
        { tt::SysvScopedLock l(st.lock); has = st.hosted.has_conn; cs = st.hosted.conn; }
        if (!has) return ERR_BAD_CONFIGURATION_;
        auto *v = (WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS_ *)wlan_alloc(sizeof(WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS_));
        if (!v) return ERR_NOT_ENOUGH_MEMORY_;
        *v = cs;
        *pdwDataSize = sizeof(*v);
        *ppvData = v;
        if (pWlanOpcodeValueType) *pWlanOpcodeValueType = WLAN_OPCODE_VAL_USER;
        return ERR_SUCCESS_;
    }
    if (OpCode == WLAN_HOSTED_OP_SEC) {
        WLAN_HOSTED_NETWORK_SECURITY_SETTINGS_ ss{};
        bool has = false;
        { tt::SysvScopedLock l(st.lock); has = st.hosted.has_sec || st.hosted.has_conn; ss = st.hosted.sec; }
        if (!has) return ERR_BAD_CONFIGURATION_;
        auto *v = (WLAN_HOSTED_NETWORK_SECURITY_SETTINGS_ *)wlan_alloc(sizeof(WLAN_HOSTED_NETWORK_SECURITY_SETTINGS_));
        if (!v) return ERR_NOT_ENOUGH_MEMORY_;
        *v = ss;
        *pdwDataSize = sizeof(*v);
        *ppvData = v;
        if (pWlanOpcodeValueType) *pWlanOpcodeValueType = WLAN_OPCODE_VAL_QUERY_ONLY;
        return ERR_SUCCESS_;
    }
    return ERR_BAD_CONFIGURATION_;
}

static WINAPI DWORD tt_WlanHostedNetworkQuerySecondaryKey(HANDLE hClientHandle, DWORD *pdwKeyLength, BYTE **ppucKeyData,
                                                          BOOL *pbIsPassPhrase, BOOL *pbPersistent, DWORD *pFailReason,
                                                          void *pReserved)
{
    if (!hClientHandle || !pdwKeyLength || !ppucKeyData || !pbIsPassPhrase || !pbPersistent || pReserved ||
        !tt_mem_writable(pdwKeyLength, sizeof(*pdwKeyLength)) ||
        !tt_mem_writable(ppucKeyData, sizeof(*ppucKeyData)) ||
        !tt_mem_writable(pbIsPassPhrase, sizeof(*pbIsPassPhrase)) ||
        !tt_mem_writable(pbPersistent, sizeof(*pbPersistent)) ||
        (pFailReason && !tt_mem_writable(pFailReason, sizeof(*pFailReason))))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    std::vector<BYTE> key_copy;
    BOOL is_pp = FALSE, persist = FALSE;
    bool has_key = false;
    {
        wlan_state &st = state();
        tt::SysvScopedLock l(st.lock);
        has_key = st.hosted.has_key;
        if (has_key) {
            key_copy = st.hosted.key;
            is_pp = st.hosted.key_is_passphrase;
            persist = st.hosted.key_persistent;
        }
    }
    if (!has_key) {
        *pdwKeyLength = 0;
        *ppucKeyData = nullptr;
        *pbIsPassPhrase = FALSE;
        *pbPersistent = FALSE;
        if (pFailReason) *pFailReason = WLAN_HOSTED_REASON_IF_UNAVAIL;
        return ERR_INVALID_STATE_;
    }
    BYTE *buf = (BYTE *)wlan_alloc(key_copy.size());
    if (!buf) {
        tt_wipe(key_copy);
        return ERR_NOT_ENOUGH_MEMORY_;
    }
    memcpy(buf, key_copy.data(), key_copy.size());
    tt_wipe(key_copy);
    *pdwKeyLength = (DWORD)key_copy.size();
    *ppucKeyData = buf;
    *pbIsPassPhrase = is_pp;
    *pbPersistent = persist;
    if (pFailReason) *pFailReason = WLAN_HOSTED_REASON_SUCCESS;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanHostedNetworkSetProperty(HANDLE hClientHandle, DWORD OpCode, DWORD dwDataSize, void *pvData,
                                                    DWORD *pFailReason, void *pReserved)
{
    if (!hClientHandle || !pvData || !dwDataSize || pReserved || OpCode > WLAN_HOSTED_OP_ENABLE ||
        (pFailReason && !tt_mem_writable(pFailReason, sizeof(*pFailReason))))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;

    if (OpCode == WLAN_HOSTED_OP_ENABLE) {
        if (dwDataSize != sizeof(BOOL)) {
            if (pFailReason) *pFailReason = WLAN_HOSTED_REASON_BAD_PARAMS;
            return ERR_INVALID_PARAMETER_;
        }
        BOOL val = FALSE;
        if (!tt_peek_copy(&val, pvData, sizeof(val))) return ERR_INVALID_PARAMETER_;
        {
            wlan_state &st = state();
            tt::SysvScopedLock l(st.lock);
            st.hosted.enabled = val ? TRUE : FALSE;
        }
        if (pFailReason) *pFailReason = WLAN_HOSTED_REASON_SUCCESS;
        return ERR_SUCCESS_;
    }
    if (OpCode == WLAN_HOSTED_OP_CONN) {
        if (dwDataSize != sizeof(WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS_)) {
            if (pFailReason) *pFailReason = WLAN_HOSTED_REASON_BAD_PARAMS;
            return ERR_INVALID_PARAMETER_;
        }
        WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS_ cs{};
        if (!tt_peek_copy(&cs, pvData, sizeof(cs))) return ERR_INVALID_PARAMETER_;
        if (cs.hostedNetworkSSID.uSSIDLength == 0 || cs.hostedNetworkSSID.uSSIDLength > DOT11_SSID_MAX_LEN ||
            cs.dwMaxNumberOfPeers == 0 || cs.dwMaxNumberOfPeers > 100u) {
            if (pFailReason) *pFailReason = WLAN_HOSTED_REASON_BAD_PARAMS;
            return ERR_INVALID_PARAMETER_;
        }
        {
            wlan_state &st = state();
            tt::SysvScopedLock l(st.lock);
            st.hosted.conn = cs;
            st.hosted.has_conn = true;
            st.hosted.has_sec = true;
        }
        if (pFailReason) *pFailReason = WLAN_HOSTED_REASON_SUCCESS;
        return ERR_SUCCESS_;
    }
    if (pFailReason) *pFailReason = WLAN_HOSTED_REASON_BAD_PARAMS;
    return ERR_ACCESS_DENIED_;
}

static WINAPI DWORD tt_WlanHostedNetworkSetSecondaryKey(HANDLE hClientHandle, DWORD dwKeyLength, BYTE *pucKeyData,
                                                        BOOL bIsPassPhrase, BOOL bPersistent, DWORD *pFailReason, void *pReserved)
{
    if (!hClientHandle || !dwKeyLength || !pucKeyData || pReserved ||
        (pFailReason && !tt_mem_writable(pFailReason, sizeof(*pFailReason))))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    if (bIsPassPhrase) {
        if (dwKeyLength < 9u || dwKeyLength > 64u) {
            if (pFailReason) (void)tt_poke(pFailReason, (DWORD)WLAN_HOSTED_REASON_BAD_PARAMS);
            return ERR_INVALID_PARAMETER_;
        }
    } else if (dwKeyLength != 32u) {
        if (pFailReason) (void)tt_poke(pFailReason, (DWORD)WLAN_HOSTED_REASON_BAD_PARAMS);
        return ERR_INVALID_PARAMETER_;
    }
    std::vector<BYTE> key(dwKeyLength);
    if (!tt_peek_copy(key.data(), pucKeyData, dwKeyLength)) return ERR_INVALID_PARAMETER_;
    if (bIsPassPhrase && key.back() != 0) {
        tt_wipe(key);
        if (pFailReason) (void)tt_poke(pFailReason, (DWORD)WLAN_HOSTED_REASON_BAD_PARAMS);
        return ERR_INVALID_PARAMETER_;
    }
    {
        wlan_state &st = state();
        tt::SysvScopedLock l(st.lock);
        tt_wipe(st.hosted.key);
        st.hosted.key = std::move(key);
        st.hosted.key_is_passphrase = bIsPassPhrase ? TRUE : FALSE;
        st.hosted.key_persistent = bPersistent ? TRUE : FALSE;
        st.hosted.has_key = true;
        st.hosted.has_sec = true;
    }
    if (pFailReason && !tt_poke(pFailReason, (DWORD)WLAN_HOSTED_REASON_SUCCESS)) return ERR_INVALID_PARAMETER_;
    return ERR_SUCCESS_;
}

static DWORD hosted_init_settings_impl(HANDLE hClientHandle, DWORD *pFailReason, void *pReserved, bool force_refresh)
{
    if (!hClientHandle || pReserved ||
        (pFailReason && !tt_mem_writable(pFailReason, sizeof(*pFailReason))))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    {
        wlan_state &st = state();
        tt::SysvScopedLock l(st.lock);
        if (!st.hosted.has_conn) {
            static const char kDefSsid[] = "TitaniaHosted";
            st.hosted.conn.hostedNetworkSSID.uSSIDLength = (ULONG)(sizeof(kDefSsid) - 1);
            memcpy(st.hosted.conn.hostedNetworkSSID.ucSSID, kDefSsid, sizeof(kDefSsid) - 1);
            st.hosted.conn.dwMaxNumberOfPeers = 100;
            st.hosted.has_conn = true;
        }
        st.hosted.has_sec = true;
        if (force_refresh || !st.hosted.has_key) {
            BYTE rnd[16]{};
            if (tt_getrandom_full(rnd, sizeof(rnd))) {
                static const char kAlnum[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
                std::vector<BYTE> prev;
                if (!tt::try_vec_grow(prev, st.hosted.key.size()))
                    return ERR_NOT_ENOUGH_MEMORY_;
                prev = st.hosted.key;
                tt_wipe(st.hosted.key);
                st.hosted.key.clear();
                if (!tt::try_vec_grow(st.hosted.key, 17)) {
                    st.hosted.key = std::move(prev);
                    return ERR_NOT_ENOUGH_MEMORY_;
                }
                st.hosted.key.resize(17);
                for (size_t i = 0; i < 16; i++) st.hosted.key[i] = (BYTE)kAlnum[rnd[i] % (sizeof(kAlnum) - 1)];
                st.hosted.key[16] = 0;
                if (force_refresh && st.hosted.key == prev)
                    st.hosted.key[0] = (st.hosted.key[0] == 'A') ? (BYTE)'B' : (BYTE)'A';
                tt_wipe(prev);
                st.hosted.key_is_passphrase = TRUE;
                st.hosted.key_persistent = TRUE;
                st.hosted.has_key = true;
                explicit_bzero(rnd, sizeof(rnd));
            }
        }
    }
    if (pFailReason && !tt_poke(pFailReason, (DWORD)WLAN_HOSTED_REASON_SUCCESS))
        return ERR_INVALID_PARAMETER_;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_WlanHostedNetworkInitSettings(HANDLE hClientHandle, DWORD *pFailReason, void *pReserved)
{
    return hosted_init_settings_impl(hClientHandle, pFailReason, pReserved, false);
}

static WINAPI DWORD tt_WlanHostedNetworkRefreshSecuritySettings(HANDLE hClientHandle, DWORD *pFailReason, void *pReserved)
{
    return hosted_init_settings_impl(hClientHandle, pFailReason, pReserved, true);
}

static WINAPI DWORD tt_WlanHostedNetworkAction(HANDLE hClientHandle, DWORD *pFailReason, void *pReserved)
{
    if (!hClientHandle || pReserved ||
        (pFailReason && !tt_mem_writable(pFailReason, sizeof(*pFailReason))))
        return ERR_INVALID_PARAMETER_;
    DWORD herr = check_handle(hClientHandle);
    if (herr) return herr;
    if (pFailReason) *pFailReason = WLAN_HOSTED_REASON_IF_UNAVAIL;
    return ERR_NOT_SUPPORTED_;
}

TT_EXPORTS("wlanapi", wlanapi,
    TT_X(WlanAllocateMemory),
    TT_X(WlanCloseHandle),
    TT_X(WlanConnect),
    TT_X(WlanDeleteProfile),
    TT_X(WlanDisconnect),
    TT_X(WlanEnumInterfaces),
    TT_X(WlanExtractPsdIEDataList),
    TT_X(WlanFreeMemory),
    TT_X(WlanGetAvailableNetworkList),
    TT_X(WlanGetAvailableNetworkList2),
    TT_X(WlanGetFilterList),
    TT_X(WlanGetInterfaceCapability),
    TT_X(WlanGetNetworkBssList),
    TT_X(WlanGetProfile),
    TT_X(WlanGetProfileCustomUserData),
    TT_X(WlanGetProfileList),
    TT_X(WlanGetSecuritySettings),
    { "WlanHostedNetworkForceStart", (void *)tt_WlanHostedNetworkAction },
    { "WlanHostedNetworkForceStop", (void *)tt_WlanHostedNetworkAction },
    TT_X(WlanHostedNetworkInitSettings),
    TT_X(WlanHostedNetworkQueryProperty),
    TT_X(WlanHostedNetworkQuerySecondaryKey),
    TT_X(WlanHostedNetworkQueryStatus),
    TT_X(WlanHostedNetworkRefreshSecuritySettings),
    TT_X(WlanHostedNetworkSetProperty),
    TT_X(WlanHostedNetworkSetSecondaryKey),
    { "WlanHostedNetworkStartUsing", (void *)tt_WlanHostedNetworkAction },
    { "WlanHostedNetworkStopUsing", (void *)tt_WlanHostedNetworkAction },
    TT_X(WlanIhvControl),
    TT_X(WlanOpenHandle),
    TT_X(WlanQueryAutoConfigParameter),
    TT_X(WlanQueryInterface),
    TT_X(WlanReasonCodeToString),
    TT_X(WlanRegisterNotification),
    TT_X(WlanRenameProfile),
    TT_X(WlanSaveTemporaryProfile),
    TT_X(WlanScan),
    TT_X(WlanSetAutoConfigParameter),
    TT_X(WlanSetFilterList),
    TT_X(WlanSetInterface),
    TT_X(WlanSetProfile),
    TT_X(WlanSetProfileCustomUserData),
    TT_X(WlanSetProfileEapUserData),
    TT_X(WlanSetProfileEapXmlUserData),
    TT_X(WlanSetProfileList),
    TT_X(WlanSetProfilePosition),
    TT_X(WlanSetPsdIEDataList),
    TT_X(WlanSetSecuritySettings))
