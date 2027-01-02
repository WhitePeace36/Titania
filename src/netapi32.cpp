/*
 * netapi32.dll (plus netutils.dll / wkscli.dll exports): LAN Manager, workstation/server info,
 * local users/groups/aliases, shares, uses, schedules, WebDAV path helpers, NetBIOS over Linux
 * network interfaces, and standalone workgroup domain/DC responses.
 */
#include "titania.h"
#include "util/filetime.h"
#include "util/host_clock.h"
#include "util/time64.h"
#include "util/clock_sync.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/code_ptr.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include "fingerprint.h"
#include "iphlpapi_shared.h"
#include "netapi32_internal.h"
#include "security_internal.h"
#include <algorithm>
#include <cctype>
#include <cwctype>
#include <deque>
#include <mutex>
#include <string>
#include <time.h>
#include <vector>

extern bool tt_heap_free_checked(void *p);

namespace {

using LPDWORD = DWORD *;
using LPBYTE  = BYTE *;
using PULONG  = ULONG *;

/* ---- LAN Manager / NetAPI status codes ---- */
enum : DWORD {
    NERR_Success_             = 0,
    NERR_BASE_                = 2100,
    NERR_UnknownDevDir_       = 2116,
    NERR_RedirectedPath_      = 2117,
    NERR_DuplicateShare_      = 2118,
    NERR_BufTooSmall_         = 2123,
    NERR_ServiceNotInstalled_ = 2184,
    NERR_BadUsername_         = 2202,
    NERR_GroupNotFound_       = 2220,
    NERR_UserNotFound_        = 2221,
    NERR_GroupExists_         = 2223,
    NERR_UserExists_          = 2224,
    NERR_UserInGroup_         = 2236,
    NERR_PasswordTooShort_    = 2245,
    NERR_UseNotFound_         = 2250,
    NERR_NetNameNotFound_     = 2310,
    NERR_InvalidComputer_     = 2351,
    NERR_DCNotFound_          = 2453,
    APE_AT_ID_NOT_FOUND_      = 3806,

    ERR_BAD_NETPATH_          = 53,
    ERR_BAD_NET_NAME_         = 67,
    ERR_ALREADY_ASSIGNED_     = 85,
    ERR_INVALID_PASSWORD_     = 86,
    ERR_INVALID_LEVEL_        = 124,
    ERR_NO_LOGON_SERVERS_     = 1311,
    ERR_NO_SUCH_USER_         = 1317,
    ERR_NO_SUCH_DOMAIN_       = 1355,
    ERR_NO_SUCH_ALIAS_        = 1376,
    ERR_MEMBER_NOT_IN_ALIAS_  = 1377,
    ERR_MEMBER_IN_ALIAS_      = 1378,
    ERR_ALIAS_EXISTS_         = 1379,
    ERR_NO_SUCH_MEMBER_       = 1387,
    ERR_INVALID_MEMBER_       = 1388,
    ERR_RPC_S_SERVER_UNAVAIL_ = 1722,
    ERR_NO_SITENAME_          = 1919,
};

constexpr DWORD MAX_PREFERRED_LEN_ = 0xFFFFFFFFu;
constexpr DWORD PLATFORM_ID_NT_    = 500;
constexpr DWORD SV_TYPE_WORKSTATION_ = 0x00000001u;
constexpr DWORD SV_TYPE_SERVER_      = 0x00000002u;
constexpr DWORD SV_TYPE_NT_          = 0x00001000u;
constexpr DWORD SV_TYPE_LOCAL_BITS_  = SV_TYPE_WORKSTATION_ | SV_TYPE_SERVER_ | SV_TYPE_NT_;

constexpr DWORD UF_SCRIPT_                = 0x0001u;
constexpr DWORD UF_ACCOUNTDISABLE_        = 0x0002u;
constexpr DWORD UF_PASSWD_NOTREQD_        = 0x0020u;
constexpr DWORD UF_NORMAL_ACCOUNT_        = 0x0200u;
constexpr DWORD UF_DONT_EXPIRE_PASSWD_    = 0x10000u;
constexpr DWORD USER_PRIV_GUEST_          = 0;
constexpr DWORD USER_PRIV_USER_           = 1;
constexpr DWORD USER_PRIV_ADMIN_          = 2;
constexpr DWORD FILTER_TEMP_DUP_          = 0x0001u;
constexpr DWORD FILTER_NORMAL_            = 0x0002u;
constexpr DWORD FILTER_INTERDOMAIN_       = 0x0008u;
constexpr DWORD FILTER_WORKSTATION_       = 0x0010u;
constexpr DWORD FILTER_SERVER_            = 0x0020u;

constexpr DWORD STYPE_DISKTREE_           = 0;
constexpr DWORD STYPE_IPC_                = 3;
constexpr DWORD STYPE_SPECIAL_            = 0x80000000u;
constexpr DWORD SHI_USES_UNLIMITED_       = 0xFFFFFFFFu;

constexpr DWORD USE_OK_                   = 0;
constexpr DWORD USE_DISKDEV_              = 0;
constexpr DWORD USE_WILDCARD_             = 0xFFFFFFFFu;

/* ---- Win32 / LM structures (exact x64 & i386 layouts) ---- */
struct DSREG_USER_INFO_ {
    LPWSTR pszUserEmail;
    LPWSTR pszUserKeyId;
    LPWSTR pszUserKeyName;
};

struct DSREG_JOIN_INFO_ {
    DWORD  joinType;
    void  *pJoinCertificate;
    LPWSTR pszDeviceId;
    LPWSTR pszIdpDomain;
    LPWSTR pszTenantId;
    LPWSTR pszJoinUserEmail;
    LPWSTR pszTenantDisplayName;
    LPWSTR pszMdmEnrollmentUrl;
    LPWSTR pszMdmTermsOfUseUrl;
    LPWSTR pszMdmComplianceUrl;
    LPWSTR pszUserSettingSyncUrl;
    DSREG_USER_INFO_ *pUserInfo;
};

struct WKSTA_INFO_100_ {
    DWORD  wki100_platform_id;
    LPWSTR wki100_computername;
    LPWSTR wki100_langroup;
    DWORD  wki100_ver_major;
    DWORD  wki100_ver_minor;
};

struct WKSTA_INFO_101_ {
    DWORD  wki101_platform_id;
    LPWSTR wki101_computername;
    LPWSTR wki101_langroup;
    DWORD  wki101_ver_major;
    DWORD  wki101_ver_minor;
    LPWSTR wki101_lanroot;
};

struct WKSTA_INFO_102_ {
    DWORD  wki102_platform_id;
    LPWSTR wki102_computername;
    LPWSTR wki102_langroup;
    DWORD  wki102_ver_major;
    DWORD  wki102_ver_minor;
    LPWSTR wki102_lanroot;
    DWORD  wki102_logged_on_users;
};

struct WKSTA_USER_INFO_0_ {
    LPWSTR wkui0_username;
};

struct WKSTA_USER_INFO_1_ {
    LPWSTR wkui1_username;
    LPWSTR wkui1_logon_domain;
    LPWSTR wkui1_oth_domains;
    LPWSTR wkui1_logon_server;
};

struct WKSTA_USER_INFO_1101_ {
    LPWSTR wkui1101_oth_domains;
};

struct WKSTA_TRANSPORT_INFO_0_ {
    DWORD  wkti0_quality_of_service;
    DWORD  wkti0_number_of_vcs;
    LPWSTR wkti0_transport_name;
    LPWSTR wkti0_transport_address;
    BOOL   wkti0_wan_ish;
};

struct SERVER_INFO_100_ {
    DWORD  sv100_platform_id;
    LPWSTR sv100_name;
};

struct SERVER_INFO_101_ {
    DWORD  sv101_platform_id;
    LPWSTR sv101_name;
    DWORD  sv101_version_major;
    DWORD  sv101_version_minor;
    DWORD  sv101_type;
    LPWSTR sv101_comment;
};

struct SERVER_INFO_102_ {
    DWORD  sv102_platform_id;
    LPWSTR sv102_name;
    DWORD  sv102_version_major;
    DWORD  sv102_version_minor;
    DWORD  sv102_type;
    LPWSTR sv102_comment;
    DWORD  sv102_users;
    LONG   sv102_disc;
    BOOL   sv102_hidden;
    DWORD  sv102_announce;
    DWORD  sv102_anndelta;
    DWORD  sv102_licenses;
    LPWSTR sv102_userpath;
};

struct TIME_OF_DAY_INFO_ {
    DWORD tod_elapsedt;
    DWORD tod_msecs;
    DWORD tod_hours;
    DWORD tod_mins;
    DWORD tod_secs;
    DWORD tod_hunds;
    LONG  tod_timezone;
    DWORD tod_tinterval;
    DWORD tod_day;
    DWORD tod_month;
    DWORD tod_year;
    DWORD tod_weekday;
};
static_assert(sizeof(TIME_OF_DAY_INFO_) == 48);

struct SHARE_INFO_0_ { LPWSTR shi0_netname; };
struct SHARE_INFO_1_ { LPWSTR shi1_netname; DWORD shi1_type; LPWSTR shi1_remark; };
struct SHARE_INFO_2_ {
    LPWSTR shi2_netname;
    DWORD  shi2_type;
    LPWSTR shi2_remark;
    DWORD  shi2_permissions;
    DWORD  shi2_max_uses;
    DWORD  shi2_current_uses;
    LPWSTR shi2_path;
    LPWSTR shi2_passwd;
};
struct SHARE_INFO_501_ { LPWSTR shi501_netname; DWORD shi501_type; LPWSTR shi501_remark; DWORD shi501_flags; };
struct SHARE_INFO_502_ {
    LPWSTR shi502_netname;
    DWORD  shi502_type;
    LPWSTR shi502_remark;
    DWORD  shi502_permissions;
    DWORD  shi502_max_uses;
    DWORD  shi502_current_uses;
    LPWSTR shi502_path;
    LPWSTR shi502_passwd;
    DWORD  shi502_reserved;
    void  *shi502_security_descriptor;
};
struct SHARE_INFO_1005_ { DWORD shi1005_flags; };

struct USE_INFO_0_ { LPWSTR ui0_local; LPWSTR ui0_remote; };
struct USE_INFO_1_ {
    LPWSTR ui1_local;
    LPWSTR ui1_remote;
    LPWSTR ui1_password;
    DWORD  ui1_status;
    DWORD  ui1_asg_type;
    DWORD  ui1_refcount;
    DWORD  ui1_usecount;
};
struct USE_INFO_2_ {
    LPWSTR ui2_local;
    LPWSTR ui2_remote;
    LPWSTR ui2_password;
    DWORD  ui2_status;
    DWORD  ui2_asg_type;
    DWORD  ui2_refcount;
    DWORD  ui2_usecount;
    LPWSTR ui2_username;
    LPWSTR ui2_domainname;
};
struct USE_INFO_3_ { USE_INFO_2_ ui3_ui2; ULONG ui3_flags; };

struct STAT_WORKSTATION_0_ {
    LONGLONG StatisticsStartTime;
    LONGLONG BytesReceived;
    LONGLONG SmbsReceived;
    LONGLONG PagingReadBytesRequested;
    LONGLONG NonPagingReadBytesRequested;
    LONGLONG CacheReadBytesRequested;
    LONGLONG NetworkReadBytesRequested;
    LONGLONG BytesTransmitted;
    LONGLONG SmbsTransmitted;
    LONGLONG PagingWriteBytesRequested;
    LONGLONG NonPagingWriteBytesRequested;
    LONGLONG CacheWriteBytesRequested;
    LONGLONG NetworkWriteBytesRequested;
    DWORD InitiallyFailedOperations;
    DWORD FailedCompletionOperations;
    DWORD ReadOperations;
    DWORD RandomReadOperations;
    DWORD ReadSmbs;
    DWORD LargeReadSmbs;
    DWORD SmallReadSmbs;
    DWORD WriteOperations;
    DWORD RandomWriteOperations;
    DWORD WriteSmbs;
    DWORD LargeWriteSmbs;
    DWORD SmallWriteSmbs;
    DWORD RawReadsDenied;
    DWORD RawWritesDenied;
    DWORD NetworkErrors;
    DWORD Sessions;
    DWORD FailedSessions;
    DWORD Reconnects;
    DWORD CoreConnects;
    DWORD Lanman20Connects;
    DWORD Lanman21Connects;
    DWORD LanmanNtConnects;
    DWORD ServerDisconnects;
    DWORD HungSessions;
    DWORD UseCount;
    DWORD FailedUseCount;
    DWORD CurrentCommands;
};
static_assert(sizeof(STAT_WORKSTATION_0_) == 216);

struct STAT_SERVER_0_ {
    DWORD sts0_start;
    DWORD sts0_fopens;
    DWORD sts0_devopens;
    DWORD sts0_jobsqueued;
    DWORD sts0_sopens;
    DWORD sts0_stimedout;
    DWORD sts0_serrorout;
    DWORD sts0_pwerrors;
    DWORD sts0_permerrors;
    DWORD sts0_syserrors;
    DWORD sts0_bytessent_low;
    DWORD sts0_bytessent_high;
    DWORD sts0_bytesrcvd_low;
    DWORD sts0_bytesrcvd_high;
    DWORD sts0_avresponse;
    DWORD sts0_reqbufneed;
    DWORD sts0_bigbufneed;
};
static_assert(sizeof(STAT_SERVER_0_) == 68);

struct USER_INFO_0_ { LPWSTR usri0_name; };
struct USER_INFO_1_ {
    LPWSTR usri1_name;
    LPWSTR usri1_password;
    DWORD  usri1_password_age;
    DWORD  usri1_priv;
    LPWSTR usri1_home_dir;
    LPWSTR usri1_comment;
    DWORD  usri1_flags;
    LPWSTR usri1_script_path;
};
struct USER_INFO_2_ {
    LPWSTR usri2_name;
    LPWSTR usri2_password;
    DWORD  usri2_password_age;
    DWORD  usri2_priv;
    LPWSTR usri2_home_dir;
    LPWSTR usri2_comment;
    DWORD  usri2_flags;
    LPWSTR usri2_script_path;
    DWORD  usri2_auth_flags;
    LPWSTR usri2_full_name;
    LPWSTR usri2_usr_comment;
    LPWSTR usri2_parms;
    LPWSTR usri2_workstations;
    DWORD  usri2_last_logon;
    DWORD  usri2_last_logoff;
    DWORD  usri2_acct_expires;
    DWORD  usri2_max_storage;
    DWORD  usri2_units_per_week;
    BYTE  *usri2_logon_hours;
    DWORD  usri2_bad_pw_count;
    DWORD  usri2_num_logons;
    LPWSTR usri2_logon_server;
    DWORD  usri2_country_code;
    DWORD  usri2_code_page;
};
struct USER_INFO_3_ {
    LPWSTR usri3_name;
    LPWSTR usri3_password;
    DWORD  usri3_password_age;
    DWORD  usri3_priv;
    LPWSTR usri3_home_dir;
    LPWSTR usri3_comment;
    DWORD  usri3_flags;
    LPWSTR usri3_script_path;
    DWORD  usri3_auth_flags;
    LPWSTR usri3_full_name;
    LPWSTR usri3_usr_comment;
    LPWSTR usri3_parms;
    LPWSTR usri3_workstations;
    DWORD  usri3_last_logon;
    DWORD  usri3_last_logoff;
    DWORD  usri3_acct_expires;
    DWORD  usri3_max_storage;
    DWORD  usri3_units_per_week;
    BYTE  *usri3_logon_hours;
    DWORD  usri3_bad_pw_count;
    DWORD  usri3_num_logons;
    LPWSTR usri3_logon_server;
    DWORD  usri3_country_code;
    DWORD  usri3_code_page;
    DWORD  usri3_user_id;
    DWORD  usri3_primary_group_id;
    LPWSTR usri3_profile;
    LPWSTR usri3_home_dir_drive;
    DWORD  usri3_password_expired;
};
struct USER_INFO_4_ {
    LPWSTR usri4_name;
    LPWSTR usri4_password;
    DWORD  usri4_password_age;
    DWORD  usri4_priv;
    LPWSTR usri4_home_dir;
    LPWSTR usri4_comment;
    DWORD  usri4_flags;
    LPWSTR usri4_script_path;
    DWORD  usri4_auth_flags;
    LPWSTR usri4_full_name;
    LPWSTR usri4_usr_comment;
    LPWSTR usri4_parms;
    LPWSTR usri4_workstations;
    DWORD  usri4_last_logon;
    DWORD  usri4_last_logoff;
    DWORD  usri4_acct_expires;
    DWORD  usri4_max_storage;
    DWORD  usri4_units_per_week;
    BYTE  *usri4_logon_hours;
    DWORD  usri4_bad_pw_count;
    DWORD  usri4_num_logons;
    LPWSTR usri4_logon_server;
    DWORD  usri4_country_code;
    DWORD  usri4_code_page;
    void  *usri4_user_sid;
    DWORD  usri4_primary_group_id;
    LPWSTR usri4_profile;
    LPWSTR usri4_home_dir_drive;
    DWORD  usri4_password_expired;
};
struct USER_INFO_10_ { LPWSTR usri10_name; LPWSTR usri10_comment; LPWSTR usri10_usr_comment; LPWSTR usri10_full_name; };
struct USER_INFO_11_ {
    LPWSTR usri11_name;
    LPWSTR usri11_comment;
    LPWSTR usri11_usr_comment;
    LPWSTR usri11_full_name;
    DWORD  usri11_priv;
    DWORD  usri11_auth_flags;
    DWORD  usri11_password_age;
    LPWSTR usri11_home_dir;
    LPWSTR usri11_parms;
    DWORD  usri11_last_logon;
    DWORD  usri11_last_logoff;
    DWORD  usri11_bad_pw_count;
    DWORD  usri11_num_logons;
    LPWSTR usri11_logon_server;
    DWORD  usri11_country_code;
    LPWSTR usri11_workstations;
    DWORD  usri11_max_storage;
    DWORD  usri11_units_per_week;
    BYTE  *usri11_logon_hours;
    DWORD  usri11_code_page;
};
struct USER_INFO_20_ { LPWSTR usri20_name; LPWSTR usri20_full_name; LPWSTR usri20_comment; DWORD usri20_flags; DWORD usri20_user_id; };
struct USER_INFO_23_ { LPWSTR usri23_name; LPWSTR usri23_full_name; LPWSTR usri23_comment; DWORD usri23_flags; void *usri23_user_sid; };
struct USER_INFO_24_ {
    BOOL   usri24_internet_identity;
    DWORD  usri24_flags;
    LPWSTR usri24_internet_provider_name;
    LPWSTR usri24_internet_principal_name;
    void  *usri24_user_sid;
};

struct USER_MODALS_INFO_0_ {
    DWORD usrmod0_min_passwd_len;
    DWORD usrmod0_max_passwd_age;
    DWORD usrmod0_min_passwd_age;
    DWORD usrmod0_force_logoff;
    DWORD usrmod0_password_hist_len;
};
struct USER_MODALS_INFO_1_ { DWORD usrmod1_role; LPWSTR usrmod1_primary; };
struct USER_MODALS_INFO_2_ { LPWSTR usrmod2_domain_name; void *usrmod2_domain_id; };
struct USER_MODALS_INFO_3_ { DWORD usrmod3_lockout_duration; DWORD usrmod3_lockout_observation_window; DWORD usrmod3_lockout_threshold; };

struct GROUP_INFO_0_ { LPWSTR grpi0_name; };
struct GROUP_INFO_1_ { LPWSTR grpi1_name; LPWSTR grpi1_comment; };
struct GROUP_INFO_2_ { LPWSTR grpi2_name; LPWSTR grpi2_comment; DWORD grpi2_group_id; DWORD grpi2_attributes; };
struct GROUP_INFO_3_ { LPWSTR grpi3_name; LPWSTR grpi3_comment; void *grpi3_group_sid; DWORD grpi3_attributes; };
struct GROUP_USERS_INFO_0_ { LPWSTR grui0_name; };
struct GROUP_USERS_INFO_1_ { LPWSTR grui1_name; DWORD grui1_attributes; };

struct LOCALGROUP_INFO_0_ { LPWSTR lgrpi0_name; };
struct LOCALGROUP_INFO_1_ { LPWSTR lgrpi1_name; LPWSTR lgrpi1_comment; };
struct LOCALGROUP_INFO_1002_ { LPWSTR lgrpi1002_comment; };
struct LOCALGROUP_USERS_INFO_0_ { LPWSTR lgrui0_name; };
struct LOCALGROUP_MEMBERS_INFO_0_ { void *lgrmi0_sid; };
struct LOCALGROUP_MEMBERS_INFO_1_ { void *lgrmi1_sid; DWORD lgrmi1_sidusage; LPWSTR lgrmi1_name; };
struct LOCALGROUP_MEMBERS_INFO_2_ { void *lgrmi2_sid; DWORD lgrmi2_sidusage; LPWSTR lgrmi2_domainandname; };
struct LOCALGROUP_MEMBERS_INFO_3_ { LPWSTR lgrmi3_domainandname; };

struct NET_DISPLAY_USER_ {
    LPWSTR usri1_name;
    LPWSTR usri1_comment;
    DWORD  usri1_flags;
    LPWSTR usri1_full_name;
    DWORD  usri1_user_id;
    DWORD  usri1_next_index;
};
struct NET_DISPLAY_GROUP_ {
    LPWSTR grpi3_name;
    LPWSTR grpi3_comment;
    DWORD  grpi3_group_id;
    DWORD  grpi3_attributes;
    DWORD  grpi3_next_index;
};

struct NET_VALIDATE_PASSWORD_HASH_ { ULONG Length; BYTE *Hash; };
struct NET_VALIDATE_PERSISTED_FIELDS_ {
    ULONG PresentFields;
    DWORD PasswordLastSetLow, PasswordLastSetHigh;
    DWORD BadPasswordTimeLow, BadPasswordTimeHigh;
    DWORD LockoutTimeLow, LockoutTimeHigh;
    ULONG BadPasswordCount;
    ULONG PasswordHistoryLength;
    NET_VALIDATE_PASSWORD_HASH_ *PasswordHistory;
};
struct NET_VALIDATE_OUTPUT_ARG_ {
    NET_VALIDATE_PERSISTED_FIELDS_ ChangedPersistedFields;
    DWORD ValidationStatus;
};
struct NET_VALIDATE_AUTHENTICATION_INPUT_ARG_ {
    NET_VALIDATE_PERSISTED_FIELDS_ InputPersistedFields;
    BOOLEAN PasswordMatched;
};
struct NET_VALIDATE_PASSWORD_CHANGE_INPUT_ARG_ {
    NET_VALIDATE_PERSISTED_FIELDS_ InputPersistedFields;
    LPWSTR ClearPassword;
    LPWSTR UserAccountName;
    NET_VALIDATE_PASSWORD_HASH_ HashedPassword;
    BOOLEAN PasswordMatch;
};
struct NET_VALIDATE_PASSWORD_RESET_INPUT_ARG_ {
    NET_VALIDATE_PERSISTED_FIELDS_ InputPersistedFields;
    LPWSTR ClearPassword;
    LPWSTR UserAccountName;
    NET_VALIDATE_PASSWORD_HASH_ HashedPassword;
    BOOLEAN PasswordMustChangeAtNextLogon;
    BOOLEAN ClearLockout;
};

struct AT_INFO_ {
    DWORD_PTR JobTime;
    DWORD     DaysOfMonth;
    UCHAR     DaysOfWeek;
    UCHAR     Flags;
    LPWSTR    Command;
};
struct AT_ENUM_ {
    DWORD     JobId;
    DWORD_PTR JobTime;
    DWORD     DaysOfMonth;
    UCHAR     DaysOfWeek;
    UCHAR     Flags;
    LPWSTR    Command;
};

/* NetBIOS (nb30.h) */
constexpr size_t NCBNAMSZ_ = tt_netapi::NCBNAMSZ_;
constexpr size_t MAX_LANA_ = 254;
using NCB_ = tt_netapi::NCB_;

struct ADAPTER_STATUS_ {
    UCHAR adapter_address[6];
    UCHAR rev_major;
    UCHAR reserved0;
    UCHAR adapter_type;
    UCHAR rev_minor;
    WORD  duration;
    WORD  frmr_recv;
    WORD  frmr_xmit;
    WORD  iframe_recv_err;
    WORD  xmit_aborts;
    DWORD xmit_success;
    DWORD recv_success;
    WORD  iframe_xmit_err;
    WORD  recv_buff_unavail;
    WORD  t1_timeouts;
    WORD  ti_timeouts;
    DWORD reserved1;
    WORD  free_ncbs;
    WORD  max_cfg_ncbs;
    WORD  max_ncbs;
    WORD  xmit_buf_unavail;
    WORD  max_dgram_size;
    WORD  pending_sess;
    WORD  max_cfg_sess;
    WORD  max_sess;
    WORD  max_sess_pkt_size;
    WORD  name_count;
};
static_assert(sizeof(ADAPTER_STATUS_) == 60);

struct NAME_BUFFER_ {
    UCHAR name[NCBNAMSZ_];
    UCHAR name_num;
    UCHAR name_flags;
};
static_assert(sizeof(NAME_BUFFER_) == 18);

struct SESSION_HEADER_ {
    UCHAR sess_name;
    UCHAR num_sess;
    UCHAR rcv_dg_outstanding;
    UCHAR rcv_any_outstanding;
};
static_assert(sizeof(SESSION_HEADER_) == 4);

struct LANA_ENUM_ {
    UCHAR length;
    UCHAR lana[MAX_LANA_ + 1];
};
static_assert(sizeof(LANA_ENUM_) == 256);

enum : UCHAR {
    NCBCALL_      = 0x10,
    NCBHANGUP_    = 0x12,
    NCBSEND_      = 0x14,
    NCBRECV_      = 0x15,
    NCBADDNAME_   = 0x30,
    NCBDELNAME_   = 0x31,
    NCBRESET_     = 0x32,
    NCBASTAT_     = 0x33,
    NCBSSTAT_     = 0x34,
    NCBCANCEL_    = 0x35,
    NCBADDGRNAME_ = 0x36,
    NCBENUM_      = 0x37,
    NCB_ASYNCH_   = 0x80,

    NRC_GOODRET_  = 0x00,
    NRC_BUFLEN_   = 0x01,
    NRC_ILLCMD_   = 0x03,
    NRC_CMDTMO_   = 0x05,
    NRC_BADDR_    = 0x07,
    NRC_SNUMOUT_  = 0x08,
    NRC_NORES_    = 0x09,
    NRC_CMDCAN_   = 0x0B,
    NRC_DUPNAME_  = 0x0D,
    NRC_NAMTFUL_  = 0x0E,
    NRC_NOCALL_   = 0x14,
    NRC_NOWILD_   = 0x15,
    NRC_NAMERR_   = 0x17,
    NRC_BRIDGE_   = 0x23,
    NRC_CANOCCR_  = 0x24,
    NRC_PENDING_  = 0xFF,
};

/* ---- String & guest probe helpers ---- */
static std::u16string upper_u16(const std::u16string &s)
{
    std::u16string r = s;
    for (char16_t &c : r) if (c >= 'a' && c <= 'z') c = (char16_t)(c - 'a' + 'A');
    return r;
}

static bool ieq_u16(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= 'a' && ca <= 'z') ca = (char16_t)(ca - 'a' + 'A');
        if (cb >= 'a' && cb <= 'z') cb = (char16_t)(cb - 'a' + 'A');
        if (ca != cb) return false;
    }
    return true;
}

static bool iless_u16(const std::u16string &a, const std::u16string &b)
{
    size_t n = std::min(a.size(), b.size());
    for (size_t i = 0; i < n; i++) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= 'a' && ca <= 'z') ca = (char16_t)(ca - 'a' + 'A');
        if (cb >= 'a' && cb <= 'z') cb = (char16_t)(cb - 'a' + 'A');
        if (ca != cb) return ca < cb;
    }
    return a.size() < b.size();
}

/* Key-based resume handles for paginated Net*Enum calls (LI-5): remembers the last returned
 * item's key (capped at 256 handles) so deleting/inserting entries between pages never skips or duplicates. */
enum : uint8_t {
    NET_RESUME_WKSTA_XPORT_ = 1,
    NET_RESUME_DISK_        = 2,
    NET_RESUME_SHARE_       = 3,
    NET_RESUME_USE_         = 4,
    NET_RESUME_USER_        = 5,
    NET_RESUME_GROUP_       = 6,
    NET_RESUME_GROUP_USERS_ = 7,
    NET_RESUME_LGROUP_      = 8,
    NET_RESUME_LG_MEMBERS_  = 9,
    NET_RESUME_JOB_         = 10,
};
struct NetResumeEntry { uint8_t tag; DWORD h; std::u16string key; };
static pthread_mutex_t g_net_resume_mu = PTHREAD_MUTEX_INITIALIZER;
static std::deque<NetResumeEntry> g_net_resume;
static uint16_t g_net_resume_gen = 0;

static void net_resume_drop(uint8_t tag, DWORD_PTR raw_h)
{
    if (!raw_h || raw_h > 0xFFFFFFFFu) return;
    DWORD h = (DWORD)raw_h;
    tt::SysvScopedLock lk(g_net_resume_mu);
    auto it = std::find_if(g_net_resume.begin(), g_net_resume.end(),
        [tag, h](const NetResumeEntry &e) { return e.tag == tag && e.h == h; });
    if (it != g_net_resume.end()) g_net_resume.erase(it);
}

template <class D>
static bool net_deque_push_probe(const D &d, size_t extra = 0) noexcept
{
    using T = typename D::value_type;
    const size_t chunk_bytes = sizeof(T) > 512u ? sizeof(T) : 512u;
    const size_t per_chunk = sizeof(T) < 512u ? (512u / sizeof(T)) : 1u;
    const size_t chunks = d.size() / per_chunk + 2u;
    size_t map_bytes = 0, need = 0;
    if (!tt::checked_add(chunks, (size_t)8u, &map_bytes) ||
        !tt::checked_mul(map_bytes, (size_t)4u * sizeof(void *), &map_bytes) ||
        !tt::checked_add(chunk_bytes, map_bytes, &need) ||
        !tt::checked_add(need, extra, &need) ||
        !tt::checked_add(need, (size_t)128u, &need))
        return false;
    return tt::try_alloc_probe(need);
}

static DWORD net_resume_save(uint8_t tag, DWORD_PTR prev_raw_h, DWORD pos, const std::u16string &last_key)
{
    tt::SysvScopedLock lk(g_net_resume_mu);
    if (prev_raw_h && prev_raw_h <= 0xFFFFFFFFu) {
        DWORD ph = (DWORD)prev_raw_h;
        auto pit = std::find_if(g_net_resume.begin(), g_net_resume.end(),
            [tag, ph](const NetResumeEntry &e) { return e.tag == tag && e.h == ph; });
        if (pit != g_net_resume.end()) g_net_resume.erase(pit);
    }
    DWORD lo = pos & 0xFFFFu;
    auto find_h = [&](DWORD cand) {
        return std::find_if(g_net_resume.begin(), g_net_resume.end(),
            [tag, cand](const NetResumeEntry &e) { return e.tag == tag && e.h == cand; });
    };
    DWORD h = 0;
    bool free_slot = false;
    for (uint32_t tries = 0; tries < 65536u; tries++) {
        uint16_t gen = ++g_net_resume_gen;
        DWORD cand = ((DWORD)gen << 16) | lo;
        if (!cand) { gen = ++g_net_resume_gen; cand = ((DWORD)gen << 16) | lo; }
        if (find_h(cand) == g_net_resume.end()) { h = cand; free_slot = true; break; }
    }
    if (!free_slot) return lo ? lo : 0x10000u;
    size_t key_chars = 0, key_bytes = 0;
    if (!tt::checked_add(last_key.size(), (size_t)1u, &key_chars) ||
        !tt::checked_mul(key_chars, sizeof(char16_t), &key_bytes) ||
        !net_deque_push_probe(g_net_resume, key_bytes))
        return h;
    g_net_resume.push_back({ tag, h, last_key });
    return h;
}

template <class Vec, class KeyFn>
static size_t net_resume_start(uint8_t tag, DWORD_PTR raw_h, const Vec &sorted, KeyFn key_of)
{
    if (!raw_h) return 0;
    if (raw_h > 0xFFFFFFFFu) return sorted.size();
    DWORD h = (DWORD)raw_h;
    std::u16string last_key;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_net_resume_mu);
        for (const auto &e : g_net_resume) {
            if (e.tag == tag && e.h == h) {
                if (tt::try_str_reserve(last_key, e.key.size())) {
                    last_key = e.key;
                    found = true;
                }
                break;
            }
        }
    }
    if (!found) return std::min<size_t>(h & 0xFFFFu, sorted.size());
    return (size_t)(std::upper_bound(sorted.begin(), sorted.end(), last_key,
        [&](const std::u16string &k, const auto &item) { return iless_u16(k, key_of(item)); }) - sorted.begin());
}

static std::u16string hex_u32_key(DWORD v)
{
    static const char hex[] = "0123456789ABCDEF";
    std::u16string k(8, u'0');
    for (int i = 7; i >= 0; i--) { k[i] = (char16_t)hex[v & 0xFu]; v >>= 4; }
    return k;
}

static std::u16string sid_hex_key(const tt_sec::sid_buf &s)
{
    static const char hex[] = "0123456789ABCDEF";
    DWORD n = tt_sec::sid_len(s.b);
    std::u16string k;
    k.reserve(n * 2);
    for (DWORD i = 0; i < n; i++) {
        k.push_back((char16_t)hex[s.b[i] >> 4]);
        k.push_back((char16_t)hex[s.b[i] & 0xFu]);
    }
    return k;
}

static std::u16string use_rec_key(const std::u16string &local, const std::u16string &remote)
{
    std::u16string k = local;
    k.push_back(u'\x01');
    k += remote;
    return k;
}

static bool read_guest_wstr(LPCWSTR p, std::u16string &out)
{
    return tt_peek_guest_wstr(p, out, true);
}

static bool read_guest_astr(LPCSTR p, std::string &out)
{
    return tt_peek_guest_astr(p, out, true);
}

static bool probe_guest_wstr(LPCWSTR p)
{
    return !p || tt_peek_len(p, nullptr);
}

static inline bool poke_parm_err(LPDWORD parm_err, DWORD val)
{
    return !parm_err || tt_probe_poke_copy(parm_err, &val, sizeof(val));
}

static void wipe_u16(std::u16string &s)
{
    if (!s.empty()) explicit_bzero(&s[0], s.size() * sizeof(char16_t));
    s.clear();
}

struct WipeU16 {
    std::u16string &s;
    ~WipeU16() { wipe_u16(s); }
};

static std::u16string local_computer_u16()
{
    return upper_u16(tt_utf8_to_u16(tt_fp::computer_name()));
}

static std::u16string local_user_u16()
{
    return tt_utf8_to_u16(tt_user_name());
}

static DWORD WINAPI check_local_server_impl(LPCWSTR server, bool bad_netpath)
{
    if (!server) return 0;
    std::u16string s;
    if (!read_guest_wstr(server, s)) return ERROR_NOACCESS;
    if (s.empty()) return 0;
    if (s[0] == '\\') {
        if (s.size() < 3 || s[1] != '\\') return 123 /* ERROR_INVALID_NAME */;
        s.erase(0, 2);
        if (s.find(u'\\') != std::u16string::npos) return 123 /* ERROR_INVALID_NAME */;
    }
    if (s.empty() || s == u"." || ieq_u16(s, u"localhost") || s == u"127.0.0.1") return 0;
    if (ieq_u16(s, local_computer_u16())) return 0;
    std::u16string dns = tt_utf8_to_u16(tt_fp::dns_host_name());
    if (!dns.empty() && ieq_u16(s, dns)) return 0;
    if (bad_netpath) {
        tt_set_last_error(0);
        return 53u /* ERROR_BAD_NETPATH */;
    }
    return ERR_RPC_S_SERVER_UNAVAIL_;
}

static inline bool is_local_server(LPCWSTR server, DWORD *err_out = nullptr, bool bad_netpath = false)
{
    if (!server) return true;
    DWORD err = check_local_server_impl(server, bad_netpath);
    if (!err) return true;
    if (err_out) *err_out = err;
    return false;
}

/* ---- Overflow-safe single-buffer flat allocator (NetApiBufferFree-compatible) ---- */
struct FlatBuf {
    size_t total = 0;
    BYTE  *base  = nullptr;
    size_t pos   = 0;
    bool   overflow = false;

    static size_t align_up(size_t v, size_t a, bool &ov)
    {
        size_t r = 0;
        if (!tt::checked_add(v, a - 1, &r)) { ov = true; return 0; }
        return r & ~(a - 1);
    }

    void reserve_bytes(size_t n, size_t align = 8)
    {
        if (overflow) return;
        size_t a = align_up(total, align, overflow);
        if (overflow || !tt::checked_add(a, n, &total)) overflow = true;
    }

    void reserve_str(const std::u16string &s)
    {
        if (overflow) return;
        size_t chars = 0, bytes = 0;
        if (!tt::checked_add(s.size(), (size_t)1, &chars) ||
            !tt::checked_mul(chars, sizeof(WCHAR), &bytes)) { overflow = true; return; }
        reserve_bytes(bytes, 2);
    }

    void reserve_blob(size_t n)
    {
        if (n) reserve_bytes(n, 8);
    }

    bool alloc()
    {
        if (overflow) return false;
        size_t sz = total ? total : 1;
        base = (BYTE *)tt_heap_alloc(sz, true);
        pos = 0;
        return base != nullptr;
    }

    BYTE *take_bytes(size_t n, size_t align = 8)
    {
        bool ov = false;
        size_t p = align_up(pos, align, ov);
        if (ov || p > total || n > total - p) return nullptr;
        pos = p + n;
        return base + p;
    }

    LPWSTR put_str(const std::u16string &s)
    {
        size_t bytes = (s.size() + 1) * sizeof(WCHAR);
        BYTE *dst = take_bytes(bytes, 2);
        if (!dst) return nullptr;
        if (!s.empty()) memcpy(dst, s.data(), s.size() * sizeof(WCHAR));
        reinterpret_cast<WCHAR *>(dst)[s.size()] = 0;
        return reinterpret_cast<LPWSTR>(dst);
    }

    BYTE *put_blob(const void *src, size_t n)
    {
        if (!n) return nullptr;
        BYTE *dst = take_bytes(n, 8);
        if (!dst) return nullptr;
        memcpy(dst, src, n);
        return dst;
    }
};

/* Binary-search the largest prefix [0..k) whose FlatBuf fits within prefmaxlen. */
template <class ReserveFn>
static size_t fit_prefix_count(size_t count, size_t elem_sz, DWORD prefmaxlen, ReserveFn &&reserve_one, FlatBuf &fb_out)
{
    if (prefmaxlen == MAX_PREFERRED_LEN_) {
        FlatBuf fb;
        size_t arr_bytes = 0;
        if (!tt::checked_mul(count, elem_sz, &arr_bytes)) { fb.overflow = true; fb_out = fb; return 0; }
        fb.reserve_bytes(arr_bytes, 8);
        for (size_t i = 0; i < count; i++) reserve_one(fb, i);
        fb_out = fb;
        return fb.overflow ? 0 : count;
    }
    size_t lo = 0, hi = count;
    FlatBuf best;
    while (lo < hi) {
        size_t mid = lo + (hi - lo + 1) / 2;
        FlatBuf fb;
        size_t arr_bytes = 0;
        if (!tt::checked_mul(mid, elem_sz, &arr_bytes)) { hi = mid - 1; continue; }
        fb.reserve_bytes(arr_bytes, 8);
        for (size_t i = 0; i < mid; i++) reserve_one(fb, i);
        if (!fb.overflow && fb.total <= prefmaxlen) {
            lo = mid;
            best = fb;
        } else {
            hi = mid - 1;
        }
    }
    fb_out = best;
    return lo;
}

/* ---- Real NIC / MAC enumeration (shared with iphlpapi / nsi) ---- */
struct NetAdapter {
    std::string ifname;
    std::string guid;
    uint8_t     mac[6];
};

static std::vector<NetAdapter> collect_adapters()
{
    std::vector<NetAdapter> out;
    auto ifs = tt_net::interfaces();
    for (const auto &i : ifs) {
        if (i.iftype == 24 /* loopback */ || i.name == "lo") continue;
        if (i.maclen < 6) continue;
        bool nonzero = false;
        for (int k = 0; k < 6; k++) if (i.mac[k]) { nonzero = true; break; }
        if (!nonzero) continue;
        NetAdapter a{};
        a.ifname = i.name;
        a.guid = tt_net::guid_str(tt_net::guid_of(i.name));
        memcpy(a.mac, i.mac, 6);
        out.push_back(std::move(a));
        if (out.size() >= MAX_LANA_) break;
    }
    /* Isolated network namespaces (e.g. bwrap without external NIC) still expose 1 deterministic adapter */
    if (out.empty()) {
        NetAdapter a{};
        a.ifname = "eth0";
        a.guid = tt_net::guid_str(tt_net::guid_of("eth0"));
        uint64_t h = tt_fp::machine_hash("netapi_fallback_mac");
        a.mac[0] = (uint8_t)((h & 0xFEu) | 0x02u); /* locally administered unicast */
        for (int k = 1; k < 6; k++) a.mac[k] = (uint8_t)((h >> (k * 8)) & 0xFFu);
        out.push_back(std::move(a));
    }
    return out;
}

/* ---- Local SAM-like Users, Groups, LocalGroups, Shares, Uses, Schedules, NetBIOS ---- */
static bool try_copy_u16(std::u16string &dst, const std::u16string &src)
{
    if (!tt::try_str_reserve(dst, src.size())) return false;
    dst = src;
    return true;
}
static bool try_assign_u16(std::u16string &dst, const char16_t *src)
{
    size_t n = std::char_traits<char16_t>::length(src);
    if (!tt::try_str_reserve(dst, n)) return false;
    dst.assign(src, n);
    return true;
}
static bool try_join_u16(std::u16string &dst, const std::u16string &a, const char16_t *mid, const std::u16string &b)
{
    size_t ml = std::char_traits<char16_t>::length(mid), need = 0;
    if (!tt::checked_add(a.size(), ml, &need) || !tt::checked_add(need, b.size(), &need) ||
        !tt::try_str_reserve(dst, need))
        return false;
    dst.assign(a);
    dst.append(mid, ml);
    dst.append(b);
    return true;
}

struct UserRec {
    std::u16string name;
    std::u16string full_name;
    std::u16string comment;
    std::u16string usr_comment;
    std::u16string home_dir;
    std::u16string script_path;
    std::u16string password;
    DWORD          priv = USER_PRIV_USER_;
    DWORD          flags = UF_SCRIPT_ | UF_NORMAL_ACCOUNT_;
    DWORD          rid = 1000;
    tt_sec::sid_buf sid{};
    bool           builtin = false;

    bool try_public_copy(UserRec *out) const
    {
        UserRec c;
        if (!try_copy_u16(c.name, name) || !try_copy_u16(c.full_name, full_name) ||
            !try_copy_u16(c.comment, comment) || !try_copy_u16(c.usr_comment, usr_comment) ||
            !try_copy_u16(c.home_dir, home_dir) || !try_copy_u16(c.script_path, script_path))
            return false;
        c.priv    = priv;
        c.flags   = flags;
        c.rid     = rid;
        c.sid     = sid;
        c.builtin = builtin;
        *out = std::move(c);
        return true;
    }
};

struct GlobalGroupRec {
    std::u16string name;
    std::u16string comment;
    DWORD          rid = 513;
    DWORD          attributes = 7; /* SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED */
    tt_sec::sid_buf sid{};
    std::vector<std::u16string> members;
};

struct LocalGroupRec {
    std::u16string name;
    std::u16string comment;
    DWORD          rid = 545;
    tt_sec::sid_buf sid{};
    std::vector<tt_sec::sid_buf> members;
    bool           builtin = false;
};

struct ShareRec {
    std::u16string netname;
    DWORD          type = STYPE_DISKTREE_;
    std::u16string remark;
    DWORD          permissions = 0;
    DWORD          max_uses = SHI_USES_UNLIMITED_;
    DWORD          current_uses = 0;
    std::u16string path;
    DWORD          flags = 0;
};

struct UseRec {
    std::u16string local;
    std::u16string remote;
    std::u16string username;
    std::u16string domainname;
    DWORD          status = USE_OK_;
    DWORD          asg_type = USE_DISKDEV_;
    DWORD          refcount = 1;
    DWORD          usecount = 1;
    ULONG          flags = 0;
};

struct SchedJobRec {
    DWORD          job_id = 0;
    DWORD_PTR      job_time = 0;
    DWORD          days_of_month = 0;
    UCHAR          days_of_week = 0;
    UCHAR          flags = 0;
    std::u16string command;
};

struct NbNameRec {
    UCHAR name[NCBNAMSZ_];
    UCHAR num;
    UCHAR flags;
};

struct NetState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    bool initialized = false;
    DWORD next_rid = 1001;
    DWORD next_job_id = 1;
    std::vector<UserRec> users;
    std::vector<GlobalGroupRec> groups;
    std::vector<LocalGroupRec> local_groups;
    std::vector<ShareRec> shares;
    std::vector<UseRec> uses;
    std::vector<SchedJobRec> jobs;
    std::vector<std::vector<NbNameRec>> nb_names;
    std::vector<std::pair<void *, uint64_t>> dc_ctxs;   /* live DsGetDcOpen contexts */
    uint64_t next_dc_ctx_gen = 0;
    std::vector<std::u16string> server_aliases;
    std::vector<std::u16string> emulated_names;
    std::u16string server_comment;
    /* Join, computer names, workstation config, and user modals */
    std::u16string join_name;
    bool           join_name_set = false;
    int            join_status = 2; /* NetSetupWorkgroupName */
    bool copy_join_name(std::u16string &dst) const noexcept
    {
        if (join_name_set) return try_copy_u16(dst, join_name);
        static constexpr char16_t kDef[] = u"WORKGROUP";
        constexpr size_t n = sizeof(kDef) / sizeof(kDef[0]) - 1u;
        if (!tt::try_str_reserve(dst, n)) return false;
        dst.assign(kDef, n);
        return true;
    }
    std::u16string primary_computer_name;
    std::vector<std::u16string> alt_computer_names;
    std::u16string wksta_lanroot;
    std::u16string wksta_oth_domains;
    struct WkstaTransportRec {
        std::u16string name;
        std::u16string address;
        DWORD qos = 0;
        DWORD vcs = 0;
        BOOL  wan_ish = TRUE;
    };
    std::vector<WkstaTransportRec> custom_wksta_transports;
    DWORD modal_min_passwd_len    = 0;
    DWORD modal_max_passwd_age    = 42u * 86400u;
    DWORD modal_min_passwd_age    = 0;
    DWORD modal_force_logoff      = 0xFFFFFFFFu;
    DWORD modal_password_hist_len = 0;
    DWORD modal_role              = 3; /* UAS_ROLE_PRIMARY */
    std::u16string modal_primary;
    DWORD modal_lockout_duration           = 1800;
    DWORD modal_lockout_observation_window = 1800;
    DWORD modal_lockout_threshold          = 0;

    static tt_sec::sid_buf domain_rid_sid(DWORD rid)
    {
        tt_sec::sid_buf s = tt_sec::account_domain_sid();
        if (s.b[1] < 15) {
            memcpy(s.b + 8 + 4 * s.b[1], &rid, 4);
            s.b[1]++;
        }
        return s;
    }

    void ensure_init_locked()
    {
        if (initialized) return;

        std::u16string me = local_user_u16();
        tt_sec::sid_buf me_sid = tt_sec::user_sid();
        tt_sec::sid_buf admin_sid = domain_rid_sid(500);
        tt_sec::sid_buf guest_sid = domain_rid_sid(501);

        std::vector<UserRec> init_users;
        std::vector<GlobalGroupRec> init_groups;
        std::vector<LocalGroupRec> init_local_groups;
        std::vector<ShareRec> init_shares;
        if (!tt::try_vec_grow(init_users, 3u) || !tt::try_vec_grow(init_groups, 1u) ||
            !tt::try_vec_grow(init_local_groups, 3u) || !tt::try_vec_grow(init_shares, 3u))
            return;

        UserRec cur;
        if (!try_copy_u16(cur.name, me) || !try_copy_u16(cur.full_name, me) ||
            !try_join_u16(cur.home_dir, {}, u"C:\\users\\", me))
            return;
        cur.priv = USER_PRIV_USER_;
        cur.flags = UF_SCRIPT_ | UF_NORMAL_ACCOUNT_;
        cur.rid = 1000;
        cur.sid = me_sid;
        cur.builtin = true;
        init_users.push_back(std::move(cur));

        if (!ieq_u16(me, u"Administrator")) {
            UserRec adm;
            if (!try_assign_u16(adm.name, u"Administrator") || !try_assign_u16(adm.full_name, u"Administrator") ||
                !try_assign_u16(adm.comment, u"Built-in account for administering the computer/domain"))
                return;
            adm.priv = USER_PRIV_ADMIN_;
            adm.flags = UF_SCRIPT_ | UF_NORMAL_ACCOUNT_ | UF_DONT_EXPIRE_PASSWD_;
            adm.rid = 500;
            adm.sid = admin_sid;
            adm.builtin = true;
            init_users.push_back(std::move(adm));
        }
        if (!ieq_u16(me, u"Guest")) {
            UserRec gst;
            if (!try_assign_u16(gst.name, u"Guest") || !try_assign_u16(gst.full_name, u"Guest") ||
                !try_assign_u16(gst.comment, u"Built-in account for guest access to the computer/domain"))
                return;
            gst.priv = USER_PRIV_GUEST_;
            gst.flags = UF_SCRIPT_ | UF_NORMAL_ACCOUNT_ | UF_ACCOUNTDISABLE_ | UF_PASSWD_NOTREQD_;
            gst.rid = 501;
            gst.sid = guest_sid;
            gst.builtin = true;
            init_users.push_back(std::move(gst));
        }

        GlobalGroupRec none_g;
        if (!try_assign_u16(none_g.name, u"None") || !try_assign_u16(none_g.comment, u"Ordinary users") ||
            !tt::try_vec_grow(none_g.members, init_users.size()))
            return;
        none_g.rid = 513;
        none_g.sid = tt_sec::none_group_sid();
        for (const auto &u : init_users) {
            std::u16string nm;
            if (!try_copy_u16(nm, u.name)) return;
            none_g.members.push_back(std::move(nm));
        }
        init_groups.push_back(std::move(none_g));

        LocalGroupRec admins;
        if (!try_assign_u16(admins.name, u"Administrators") ||
            !try_assign_u16(admins.comment, u"Administrators have complete and unrestricted access to the computer/domain") ||
            !tt::try_vec_grow(admins.members, 2u))
            return;
        admins.rid = 544;
        admins.sid = tt_sec::make_sid(5, { 32, 544 });
        admins.members.push_back(me_sid);
        if (!tt_sec::sid_eq(me_sid.b, admin_sid.b)) admins.members.push_back(admin_sid);
        admins.builtin = true;
        init_local_groups.push_back(std::move(admins));

        LocalGroupRec usrs;
        if (!try_assign_u16(usrs.name, u"Users") ||
            !try_assign_u16(usrs.comment, u"Users are prevented from making accidental or intentional system-wide changes") ||
            !tt::try_vec_grow(usrs.members, 1u))
            return;
        usrs.rid = 545;
        usrs.sid = tt_sec::make_sid(5, { 32, 545 });
        usrs.members.push_back(me_sid);
        usrs.builtin = true;
        init_local_groups.push_back(std::move(usrs));

        LocalGroupRec gsts;
        if (!try_assign_u16(gsts.name, u"Guests") ||
            !try_assign_u16(gsts.comment, u"Guests have the same access as members of the Users group by default") ||
            !tt::try_vec_grow(gsts.members, 1u))
            return;
        gsts.rid = 546;
        gsts.sid = tt_sec::make_sid(5, { 32, 546 });
        gsts.members.push_back(guest_sid);
        gsts.builtin = true;
        init_local_groups.push_back(std::move(gsts));

        auto add_share = [&](const char16_t *nm, DWORD tp, const char16_t *rem, const char16_t *pth) -> bool {
            ShareRec s{};
            if (!try_assign_u16(s.netname, nm) || !try_assign_u16(s.remark, rem) || !try_assign_u16(s.path, pth))
                return false;
            s.type = tp;
            s.max_uses = SHI_USES_UNLIMITED_;
            init_shares.push_back(std::move(s));
            return true;
        };
        if (!add_share(u"IPC$",   STYPE_IPC_ | STYPE_SPECIAL_,      u"Remote IPC",    u"") ||
            !add_share(u"ADMIN$", STYPE_DISKTREE_ | STYPE_SPECIAL_, u"Remote Admin",  u"C:\\Windows") ||
            !add_share(u"C$",     STYPE_DISKTREE_ | STYPE_SPECIAL_, u"Default share", u"C:\\"))
            return;

        users = std::move(init_users);
        groups = std::move(init_groups);
        local_groups = std::move(init_local_groups);
        shares = std::move(init_shares);
        initialized = true;
    }

    UserRec *find_user_locked(const std::u16string &name)
    {
        for (auto &u : users) if (ieq_u16(u.name, name)) return &u;
        return nullptr;
    }

    const UserRec *find_user_by_sid_locked(const void *sid) const
    {
        for (const auto &u : users) if (tt_sec::sid_eq(u.sid.b, sid)) return &u;
        return nullptr;
    }

    GlobalGroupRec *find_group_locked(const std::u16string &name)
    {
        for (auto &g : groups) if (ieq_u16(g.name, name)) return &g;
        return nullptr;
    }

    LocalGroupRec *find_local_group_locked(const std::u16string &name)
    {
        for (auto &g : local_groups) if (ieq_u16(g.name, name)) return &g;
        return nullptr;
    }

    ShareRec *find_share_locked(const std::u16string &name)
    {
        for (auto &s : shares) if (ieq_u16(s.netname, name)) return &s;
        return nullptr;
    }

    bool resolve_name_to_sid_locked(const std::u16string &dom_and_name, tt_sec::sid_buf &out)
    {
        std::u16string acct = dom_and_name;
        size_t slash = acct.find(u'\\');
        if (slash != std::u16string::npos) acct = acct.substr(slash + 1);
        if (const UserRec *u = find_user_locked(acct)) { out = u->sid; return true; }
        if (const GlobalGroupRec *g = find_group_locked(acct)) { out = g->sid; return true; }
        if (const LocalGroupRec *lg = find_local_group_locked(acct)) { out = lg->sid; return true; }
        DWORD slen = sizeof(out.b), dlen = 128;
        WCHAR dom[128];
        int use = 0;
        if (tt_sec::tt_LookupAccountNameW(nullptr, reinterpret_cast<LPCWSTR>(dom_and_name.c_str()), out.b, &slen, dom, &dlen, &use))
            return true;
        return false;
    }

    bool describe_sid_locked(const tt_sec::sid_buf &sid, const std::u16string &comp,
                             std::u16string &name_out, std::u16string &dom_name_out, DWORD &usage_out)
    {
        if (const UserRec *u = find_user_by_sid_locked(sid.b)) {
            if (!try_copy_u16(name_out, u->name) || !try_join_u16(dom_name_out, comp, u"\\", u->name)) return false;
            usage_out = 1; /* SidTypeUser */
            return true;
        }
        for (const auto &g : groups) {
            if (tt_sec::sid_eq(g.sid.b, sid.b)) {
                if (!try_copy_u16(name_out, g.name) || !try_join_u16(dom_name_out, comp, u"\\", g.name)) return false;
                usage_out = 2; /* SidTypeGroup */
                return true;
            }
        }
        for (const auto &lg : local_groups) {
            if (tt_sec::sid_eq(lg.sid.b, sid.b)) {
                if (!try_copy_u16(name_out, lg.name) || !try_join_u16(dom_name_out, {}, u"BUILTIN\\", lg.name)) return false;
                usage_out = 4; /* SidTypeAlias */
                return true;
            }
        }
        char *ss = tt_sec::sid_string(sid.b);
        std::u16string u16 = ss ? tt_utf8_to_u16(ss) : std::u16string();
        free(ss);
        if (!try_copy_u16(dom_name_out, u16)) return false;
        name_out = std::move(u16);
        usage_out = 8; /* SidTypeUnknown */
        return true;
    }
};

static NetState &net_state()
{
    alignas(NetState) static unsigned char storage[sizeof(NetState)];
    static NetState *s = new (storage) NetState();
    return *s;
}

/* ============================================================================
 * 1. NetApiBuffer family (+ NetapipBufferAllocate)
 * ============================================================================ */

static WINAPI DWORD tt_NetApiBufferAllocate(DWORD ByteCount, LPVOID *Buffer)
{
    if (!Buffer) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(Buffer, sizeof(LPVOID))) return ERROR_NOACCESS;
    *Buffer = nullptr;
    void *p = tt_heap_alloc(ByteCount, true);
    if (!p) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_poke(Buffer, p)) {
        tt_heap_free(p);
        return ERROR_NOACCESS;
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetApiBufferFree(LPVOID Buffer)
{
    if (!Buffer) return NERR_Success_;
    return tt_heap_free_checked(Buffer) ? (DWORD)NERR_Success_ : (DWORD)ERROR_INVALID_PARAMETER;
}

static __attribute__((always_inline)) inline DWORD publish_flat_buf(LPBYTE *bufptr, LPBYTE base,
    LPDWORD entriesread = nullptr, DWORD er = 0, LPDWORD totalentries = nullptr, DWORD tot = 0,
    DWORD ok_ret = NERR_Success_)
{
    bool ok = true;
    if (entriesread && !tt_poke_copy(entriesread, &er, sizeof(er))) ok = false;
    if (ok && totalentries && !tt_poke_copy(totalentries, &tot, sizeof(tot))) ok = false;
    if (ok && !tt_poke_copy(bufptr, &base, sizeof(base))) ok = false;
    if (!ok) {
        if (base) tt_NetApiBufferFree(base);
        LPBYTE nil = nullptr;
        DWORD zero = 0;
        (void)tt_poke_copy(bufptr, &nil, sizeof(nil));
        if (entriesread) (void)tt_poke_copy(entriesread, &zero, sizeof(zero));
        if (totalentries) (void)tt_poke_copy(totalentries, &zero, sizeof(zero));
        return ERROR_NOACCESS;
    }
    return ok_ret;
}

template <typename RhT>
static __attribute__((always_inline)) inline DWORD publish_enum_out(uint8_t tag, DWORD r, LPBYTE local_buf, DWORD local_er, DWORD local_tot,
    DWORD_PTR prev_rh, DWORD pos, const std::u16string *last_key,
    LPBYTE *bufptr, LPDWORD entriesread, LPDWORD totalentries, RhT *resumehandle)
{
    DWORD new_rh = 0;
    bool saved_rh = false;
    if (resumehandle && r == ERROR_MORE_DATA && local_er > 0 && last_key) {
        new_rh = net_resume_save(tag, prev_rh, pos, *last_key);
        saved_rh = true;
    }
    bool ok = true;
    if (entriesread && !tt_poke_copy(entriesread, &local_er, sizeof(local_er))) ok = false;
    if (ok && totalentries && !tt_poke_copy(totalentries, &local_tot, sizeof(local_tot))) ok = false;
    if (ok && !tt_poke_copy(bufptr, &local_buf, sizeof(local_buf))) ok = false;
    if (ok && resumehandle && (saved_rh || r == NERR_Success_)) {
        RhT rh_out = saved_rh ? (RhT)new_rh : (RhT)0;
        if (!tt_poke_copy(resumehandle, &rh_out, sizeof(rh_out))) ok = false;
    }
    if (!ok) {
        if (saved_rh) net_resume_drop(tag, new_rh);
        if (local_buf) tt_NetApiBufferFree(local_buf);
        LPBYTE nil = nullptr;
        DWORD zero = 0;
        (void)tt_poke_copy(bufptr, &nil, sizeof(nil));
        if (entriesread) (void)tt_poke_copy(entriesread, &zero, sizeof(zero));
        if (totalentries) (void)tt_poke_copy(totalentries, &zero, sizeof(zero));
        return ERROR_NOACCESS;
    }
    if (resumehandle && !saved_rh && r == NERR_Success_) net_resume_drop(tag, prev_rh);
    return r;
}

static WINAPI DWORD tt_NetApiBufferReallocate(LPVOID OldBuffer, DWORD NewByteCount, LPVOID *NewBuffer)
{
    if (!NewBuffer) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(NewBuffer, sizeof(LPVOID))) return ERROR_NOACCESS;
    if (!OldBuffer && !NewByteCount) { *NewBuffer = nullptr; return NERR_Success_; }   /* no buffer, also from NULL (Win11 26100) */
    if (!OldBuffer) return tt_NetApiBufferAllocate(NewByteCount, NewBuffer);
    if (tt_heap_size(OldBuffer) == (size_t)-1) return ERROR_INVALID_PARAMETER;
    if (NewByteCount == 0) {
        if (!tt_heap_free_checked(OldBuffer)) return ERROR_INVALID_PARAMETER;
        *NewBuffer = nullptr;
        return NERR_Success_;
    }
    void *p = tt_heap_realloc(OldBuffer, NewByteCount, true);
    if (!p) return ERROR_NOT_ENOUGH_MEMORY;
    *NewBuffer = p;
    return NERR_Success_;
}

static WINAPI DWORD tt_NetApiBufferSize(LPVOID Buffer, LPDWORD ByteCount)
{
    if (!Buffer || !ByteCount) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(ByteCount, sizeof(DWORD))) return ERROR_NOACCESS;
    size_t sz = tt_heap_size(Buffer);
    if (sz == (size_t)-1) return ERROR_INVALID_PARAMETER;
    *ByteCount = sz > 0xFFFFFFFFu ? 0xFFFFFFFFu : (DWORD)sz;
    return NERR_Success_;
}

/* ============================================================================
 * 2. AAD & Join Information
 * ============================================================================ */

static WINAPI LONG tt_NetGetAadJoinInformation(LPCWSTR tenant, void **info)
{
    if (!info) return (LONG)0x80070057u; /* E_INVALIDARG */
    if (!tt_mem_writable(info, sizeof(void *))) return (LONG)0x80004003u; /* E_POINTER */
    if (tenant) {
        std::u16string tmp;
        if (!read_guest_wstr(tenant, tmp)) return (LONG)0x80070057u;
    }
    *info = nullptr;
    return 0; /* S_OK: not Azure AD joined */
}

static WINAPI void tt_NetFreeAadJoinInformation(DSREG_JOIN_INFO_ *join_info)
{
    if (!join_info || tt_heap_size(join_info) == (size_t)-1) return;
    if (!tt_mem_writable(join_info, sizeof(DSREG_JOIN_INFO_))) return;
    DSREG_JOIN_INFO_ copy = *join_info;
    explicit_bzero(join_info, sizeof(DSREG_JOIN_INFO_));
    auto free_w = [](LPWSTR s) {
        if (s && tt_heap_size(s) != (size_t)-1) tt_heap_free_checked(s);
    };
    if (copy.pJoinCertificate) {
        typedef BOOL (WINAPI *free_cert_t)(const void *);
        static void *slot_;
        if (auto fn = (free_cert_t)tt_cached_builtin(&slot_, "crypt32", "CertFreeCertificateContext"))
            fn(copy.pJoinCertificate);
    }
    free_w(copy.pszDeviceId);
    free_w(copy.pszIdpDomain);
    free_w(copy.pszTenantId);
    free_w(copy.pszJoinUserEmail);
    free_w(copy.pszTenantDisplayName);
    free_w(copy.pszMdmEnrollmentUrl);
    free_w(copy.pszMdmTermsOfUseUrl);
    free_w(copy.pszMdmComplianceUrl);
    free_w(copy.pszUserSettingSyncUrl);
    if (copy.pUserInfo && tt_heap_size(copy.pUserInfo) != (size_t)-1 &&
        tt_mem_writable(copy.pUserInfo, sizeof(DSREG_USER_INFO_))) {
        DSREG_USER_INFO_ ui = *copy.pUserInfo;
        explicit_bzero(copy.pUserInfo, sizeof(DSREG_USER_INFO_));
        free_w(ui.pszUserEmail);
        free_w(ui.pszUserKeyId);
        free_w(ui.pszUserKeyName);
        tt_heap_free_checked(copy.pUserInfo);
    }
    tt_heap_free_checked(join_info);
}

static WINAPI DWORD tt_NetGetJoinInformation(LPCWSTR server, LPWSTR *name, int *status)
{
    if (!name || !status) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(name, sizeof(LPWSTR)) || !tt_mem_writable(status, sizeof(int))) return ERROR_NOACCESS;
    DWORD err = 0;
    if (!is_local_server(server, &err, true)) return err;
    std::u16string jname;
    int jstatus = 2;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        if (!st.copy_join_name(jname)) return ERROR_NOT_ENOUGH_MEMORY;
        jstatus = st.join_status;
    }
    size_t chars = 0, bytes = 0;
    if (!tt::checked_add(jname.size(), (size_t)1, &chars) ||
        !tt::checked_mul(chars, sizeof(WCHAR), &bytes))
        return ERROR_NOT_ENOUGH_MEMORY;
    WCHAR *buf = (WCHAR *)tt_heap_alloc(bytes, false);
    if (!buf) return ERROR_NOT_ENOUGH_MEMORY;
    if (!jname.empty()) memcpy(buf, jname.data(), jname.size() * sizeof(WCHAR));
    buf[jname.size()] = 0;
    if (!tt_poke_copy(status, &jstatus, sizeof(jstatus)) ||
        !tt_poke_copy(name, &buf, sizeof(buf))) {
        tt_heap_free(buf);
        return ERROR_NOACCESS;
    }
    return NERR_Success_;
}

/* ============================================================================
 * 3. Workstation, Server, TOD, Disks, Shares, Sessions, Files, Uses, Statistics
 * ============================================================================ */

static WINAPI DWORD tt_NetWkstaGetInfo(LPCWSTR servername, DWORD level, LPBYTE *bufptr)
{
    if (!bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(servername, &err, true)) return err;
    if (level != 100 && level != 101 && level != 102 && level != 502) return ERR_INVALID_LEVEL_;
    if (level == 502) {   /* WKSTA_INFO_502: 35 DWORD tunables, all defaults (0) */
        BYTE *z = (BYTE *)tt_heap_alloc(35 * sizeof(DWORD), true);
        if (!z) return ERROR_NOT_ENOUGH_MEMORY;
        if (!tt_poke_copy(bufptr, &z, sizeof(z))) { tt_heap_free(z); return ERROR_NOACCESS; }
        return NERR_Success_;
    }

    std::u16string comp, wg, lanroot;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        comp = st.primary_computer_name.empty() ? local_computer_u16() : st.primary_computer_name;
        if (!st.copy_join_name(wg)) return ERROR_NOT_ENOUGH_MEMORY;
        lanroot = st.wksta_lanroot;
    }
    FlatBuf fb;
    size_t hdr = (level == 100) ? sizeof(WKSTA_INFO_100_)
               : (level == 101) ? sizeof(WKSTA_INFO_101_)
                                : sizeof(WKSTA_INFO_102_);
    fb.reserve_bytes(hdr, 8);
    fb.reserve_str(comp);
    fb.reserve_str(wg);
    if (level >= 101) fb.reserve_str(lanroot);
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;

    BYTE *p = fb.take_bytes(hdr, 8);
    LPWSTR wcomp = fb.put_str(comp);
    LPWSTR wwg   = fb.put_str(wg);
    if (level == 100) {
        auto *w = (WKSTA_INFO_100_ *)p;
        w->wki100_platform_id  = PLATFORM_ID_NT_;
        w->wki100_computername = wcomp;
        w->wki100_langroup     = wwg;
        w->wki100_ver_major    = TT_WIN_MAJOR;
        w->wki100_ver_minor    = TT_WIN_MINOR;
    } else if (level == 101) {
        auto *w = (WKSTA_INFO_101_ *)p;
        w->wki101_platform_id  = PLATFORM_ID_NT_;
        w->wki101_computername = wcomp;
        w->wki101_langroup     = wwg;
        w->wki101_ver_major    = TT_WIN_MAJOR;
        w->wki101_ver_minor    = TT_WIN_MINOR;
        w->wki101_lanroot      = fb.put_str(lanroot);
    } else {
        auto *w = (WKSTA_INFO_102_ *)p;
        w->wki102_platform_id     = PLATFORM_ID_NT_;
        w->wki102_computername    = wcomp;
        w->wki102_langroup        = wwg;
        w->wki102_ver_major       = TT_WIN_MAJOR;
        w->wki102_ver_minor       = TT_WIN_MINOR;
        w->wki102_lanroot         = fb.put_str(lanroot);
        w->wki102_logged_on_users = 1;
    }
    return publish_flat_buf(bufptr, fb.base);
}

static WINAPI DWORD tt_NetWkstaUserGetInfo(LPCWSTR reserved, DWORD level, LPBYTE *bufptr)
{
    if (reserved != nullptr || !bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    if (level != 0 && level != 1 && level != 1101) return ERR_INVALID_LEVEL_;

    std::u16string user = local_user_u16();
    std::u16string comp = local_computer_u16();
    std::u16string oth;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        oth = st.wksta_oth_domains;
    }
    FlatBuf fb;
    if (level == 0) {
        fb.reserve_bytes(sizeof(WKSTA_USER_INFO_0_), 8);
        fb.reserve_str(user);
        if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
        auto *w = (WKSTA_USER_INFO_0_ *)fb.take_bytes(sizeof(WKSTA_USER_INFO_0_), 8);
        w->wkui0_username = fb.put_str(user);
    } else if (level == 1) {
        fb.reserve_bytes(sizeof(WKSTA_USER_INFO_1_), 8);
        fb.reserve_str(user);
        fb.reserve_str(comp);
        fb.reserve_str(oth);
        fb.reserve_str(comp);
        if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
        auto *w = (WKSTA_USER_INFO_1_ *)fb.take_bytes(sizeof(WKSTA_USER_INFO_1_), 8);
        w->wkui1_username     = fb.put_str(user);
        w->wkui1_logon_domain = fb.put_str(comp);
        w->wkui1_oth_domains  = fb.put_str(oth);
        w->wkui1_logon_server = fb.put_str(comp);
    } else {
        fb.reserve_bytes(sizeof(WKSTA_USER_INFO_1101_), 8);
        fb.reserve_str(oth);
        if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
        auto *w = (WKSTA_USER_INFO_1101_ *)fb.take_bytes(sizeof(WKSTA_USER_INFO_1101_), 8);
        w->wkui1101_oth_domains = fb.put_str(oth);
    }
    if (!tt_poke_copy(bufptr, &fb.base, sizeof(fb.base))) { tt_NetApiBufferFree(fb.base); return ERROR_NOACCESS; }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetWkstaUserEnum(LPCWSTR servername, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle)
{
    if (!bufptr || !entriesread) return ERROR_INVALID_PARAMETER;
    if (!totalentries) return 1780 /* RPC_X_NULL_REF_POINTER */;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(servername, &err, true)) return err;
    if (level != 0 && level != 1) return ERR_INVALID_LEVEL_;
    if (resumehandle && *resumehandle >= 1) {
        *resumehandle = 0;
        return NERR_Success_;
    }

    std::u16string user = local_user_u16();
    std::u16string comp = local_computer_u16();
    std::u16string empty;
    FlatBuf fb;
    if (level == 0) {
        fb.reserve_bytes(sizeof(WKSTA_USER_INFO_0_), 8);
        fb.reserve_str(user);
    } else {
        fb.reserve_bytes(sizeof(WKSTA_USER_INFO_1_), 8);
        fb.reserve_str(user);
        fb.reserve_str(comp);
        fb.reserve_str(empty);
        fb.reserve_str(comp);
    }
    if (prefmaxlen != MAX_PREFERRED_LEN_ && fb.total > prefmaxlen) {
        *totalentries = 1;
        return prefmaxlen == 0 ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    if (level == 0) {
        auto *w = (WKSTA_USER_INFO_0_ *)fb.take_bytes(sizeof(WKSTA_USER_INFO_0_), 8);
        w->wkui0_username = fb.put_str(user);
    } else {
        auto *w = (WKSTA_USER_INFO_1_ *)fb.take_bytes(sizeof(WKSTA_USER_INFO_1_), 8);
        w->wkui1_username     = fb.put_str(user);
        w->wkui1_logon_domain = fb.put_str(comp);
        w->wkui1_oth_domains  = fb.put_str(empty);
        w->wkui1_logon_server = fb.put_str(comp);
    }
    DWORD r = publish_flat_buf(bufptr, fb.base, entriesread, 1, totalentries, 1);
    if (r == NERR_Success_ && resumehandle) {
        DWORD zero = 0;
        if (!tt_poke_copy(resumehandle, &zero, sizeof(zero))) {
            LPBYTE nil = nullptr;
            tt_NetApiBufferFree(fb.base);
            (void)tt_poke_copy(bufptr, &nil, sizeof(nil));
            (void)tt_poke_copy(entriesread, &zero, sizeof(zero));
            (void)tt_poke_copy(totalentries, &zero, sizeof(zero));
            return ERROR_NOACCESS;
        }
    }
    return r;
}

static WINAPI DWORD tt_NetWkstaTransportEnum(LPCWSTR servername, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle)
{
    if (!bufptr || !entriesread) return ERROR_INVALID_PARAMETER;
    if (!totalentries) return 1780 /* RPC_X_NULL_REF_POINTER */;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(servername, &err, true)) return err;
    if (level != 0) return ERR_INVALID_LEVEL_;

    auto adapters = collect_adapters();
    struct XportItem { std::u16string name, addr; DWORD qos, vcs; BOOL wan; };
    std::vector<XportItem> all;
    for (size_t i = 0; i < adapters.size(); i++) {
        char macbuf[16];
        snprintf(macbuf, sizeof macbuf, "%02X%02X%02X%02X%02X%02X",
                 adapters[i].mac[0], adapters[i].mac[1], adapters[i].mac[2],
                 adapters[i].mac[3], adapters[i].mac[4], adapters[i].mac[5]);
        all.push_back({ tt_utf8_to_u16("\\Device\\NetBT_Tcpip_" + adapters[i].guid),
                        tt_utf8_to_u16(macbuf), 0, 0, TRUE });
    }
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        size_t need = 0;
        if (!tt::checked_add(all.size(), st.custom_wksta_transports.size(), &need) ||
            !tt::try_vec_grow(all, need))
            return ERROR_NOT_ENOUGH_MEMORY;
        for (const auto &c : st.custom_wksta_transports) {
            XportItem xi{ {}, {}, c.qos, c.vcs, c.wan_ish };
            if (!try_copy_u16(xi.name, c.name) || !try_copy_u16(xi.addr, c.address))
                return ERROR_NOT_ENOUGH_MEMORY;
            all.push_back(std::move(xi));
        }
    }
    auto key_of = [](const XportItem &x) -> const std::u16string & { return x.name; };
    std::sort(all.begin(), all.end(), [&](const XportItem &a, const XportItem &b) { return iless_u16(a.name, b.name); });
    DWORD_PTR prev_rh = resumehandle ? *resumehandle : 0;
    size_t start = resumehandle ? net_resume_start(NET_RESUME_WKSTA_XPORT_, prev_rh, all, key_of) : 0;
    if (start >= all.size()) {
        if (resumehandle) { net_resume_drop(NET_RESUME_WKSTA_XPORT_, prev_rh); *resumehandle = 0; }
        return NERR_Success_;
    }

    size_t count = all.size() - start;
    FlatBuf fb;
    size_t take = fit_prefix_count(count, sizeof(WKSTA_TRANSPORT_INFO_0_), prefmaxlen,
        [&](FlatBuf &f, size_t i) {
            f.reserve_str(all[start + i].name);
            f.reserve_str(all[start + i].addr);
        }, fb);
    if (take == 0) {
        if (fb.overflow) return ERROR_NOT_ENOUGH_MEMORY;
        *totalentries = (DWORD)count;
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    size_t arr_bytes = take * sizeof(WKSTA_TRANSPORT_INFO_0_);
    auto *arr = (WKSTA_TRANSPORT_INFO_0_ *)fb.take_bytes(arr_bytes, 8);
    for (size_t i = 0; i < take; i++) {
        arr[i].wkti0_quality_of_service = all[start + i].qos;
        arr[i].wkti0_number_of_vcs      = all[start + i].vcs;
        arr[i].wkti0_transport_name     = fb.put_str(all[start + i].name);
        arr[i].wkti0_transport_address  = fb.put_str(all[start + i].addr);
        arr[i].wkti0_wan_ish            = all[start + i].wan;
    }
    /* all of them: the total stays 0 (Win7 and later, Win11 26100; Wine's wksta.c 148 marks it broken) */
    DWORD r = (take < count) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_;
    const std::u16string *last_key = (take < count && take > 0) ? &all[start + take - 1].name : nullptr;
    return publish_enum_out(NET_RESUME_WKSTA_XPORT_, r, fb.base, (DWORD)take, (DWORD)count,
        prev_rh, (DWORD)(start + take), last_key, bufptr, entriesread,
        (take < count) ? totalentries : nullptr, resumehandle);
}

static WINAPI DWORD tt_NetWkstaSetInfo(LPCWSTR servername, DWORD level, LPBYTE buffer, LPDWORD parm_err)
{
    if (!poke_parm_err(parm_err, 0)) return ERROR_NOACCESS;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (!buffer) return ERROR_INVALID_PARAMETER;
    if (level == 100 || level == 101 || level == 102) {
        if (level == 100) {
            if (!tt_mem_readable(buffer, sizeof(WKSTA_INFO_100_))) return ERROR_NOACCESS;
        } else {
            if (level == 102 && !tt_mem_readable(buffer, sizeof(WKSTA_INFO_102_))) return ERROR_NOACCESS;
            WKSTA_INFO_101_ w101{};
            if (!tt_probe_peek_copy(&w101, buffer, sizeof(w101))) return ERROR_NOACCESS;
            std::u16string lr;
            if (!read_guest_wstr(w101.wki101_lanroot, lr)) return ERROR_NOACCESS;
            auto &st = net_state();
            tt::SysvScopedLock lk(st.mu);
            st.wksta_lanroot = std::move(lr);
        }
        return NERR_Success_;
    }
    if (level == 502) {
        constexpr size_t WKSTA_INFO_502_SIZE_ = 140; /* 35 DWORD/BOOL fields on x64 and i386 */
        if (!tt_mem_readable(buffer, WKSTA_INFO_502_SIZE_)) return ERROR_NOACCESS;
        return NERR_Success_;
    }
    if (level >= 1010 && level <= 1062) {
        if (!tt_mem_readable(buffer, sizeof(DWORD))) return ERROR_NOACCESS;
        return NERR_Success_;
    }
    return ERR_INVALID_LEVEL_;
}

static WINAPI DWORD tt_NetWkstaTransportAdd(LPCWSTR servername, DWORD level, LPBYTE buf, LPDWORD parm_err)
{
    if (!poke_parm_err(parm_err, 0)) return ERROR_NOACCESS;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level != 0) return ERR_INVALID_LEVEL_;
    if (!buf) return ERROR_INVALID_PARAMETER;
    WKSTA_TRANSPORT_INFO_0_ ti{};
    if (!tt_probe_peek_copy(&ti, buf, sizeof(ti))) return ERROR_NOACCESS;
    std::u16string tname, taddr;
    if (!read_guest_wstr(ti.wkti0_transport_name, tname) ||
        !read_guest_wstr(ti.wkti0_transport_address, taddr))
        return ERROR_NOACCESS;
    if (tname.empty()) {
        (void)poke_parm_err(parm_err, 3);
        return ERROR_INVALID_PARAMETER;
    }
    const DWORD qos = ti.wkti0_quality_of_service;
    const DWORD vcs = ti.wkti0_number_of_vcs;
    const DWORD wan_ish = ti.wkti0_wan_ish;
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    for (auto &t : st.custom_wksta_transports) {
        if (ieq_u16(t.name, tname)) {
            t.address = std::move(taddr);
            t.qos = qos;
            t.vcs = vcs;
            t.wan_ish = wan_ish;
            return NERR_Success_;
        }
    }
    NetState::WkstaTransportRec rec;
    rec.name = std::move(tname);
    rec.address = std::move(taddr);
    rec.qos = qos;
    rec.vcs = vcs;
    rec.wan_ish = wan_ish;
    if (!tt::try_vec_grow(st.custom_wksta_transports, st.custom_wksta_transports.size() + 1u))
        return ERROR_NOT_ENOUGH_MEMORY;
    st.custom_wksta_transports.push_back(std::move(rec));
    return NERR_Success_;
}

static WINAPI DWORD tt_NetWkstaTransportDel(LPCWSTR servername, LPCWSTR transportname, DWORD ucond)
{
    (void)ucond;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (!transportname) return ERROR_INVALID_PARAMETER;
    std::u16string tname;
    if (!read_guest_wstr(transportname, tname)) return ERROR_NOACCESS;
    if (tname.empty()) return ERROR_INVALID_PARAMETER;
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    for (auto it = st.custom_wksta_transports.begin(); it != st.custom_wksta_transports.end(); ++it) {
        if (ieq_u16(it->name, tname)) {
            st.custom_wksta_transports.erase(it);
            return NERR_Success_;
        }
    }
    return tt_netapi::ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_NetWkstaUserSetInfo(LPCWSTR reserved, DWORD level, LPBYTE buf, LPDWORD parm_err)
{
    if (!poke_parm_err(parm_err, 0)) return ERROR_NOACCESS;
    if (reserved != nullptr || !buf) return ERROR_INVALID_PARAMETER;
    if (level == 1101) {
        WKSTA_USER_INFO_1101_ w{};
        if (!tt_probe_peek_copy(&w, buf, sizeof(w))) return ERROR_NOACCESS;
        std::u16string oth;
        if (!read_guest_wstr(w.wkui1101_oth_domains, oth)) return ERROR_NOACCESS;
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.wksta_oth_domains = std::move(oth);
        return NERR_Success_;
    }
    if (level == 1) {
        WKSTA_USER_INFO_1_ w{};
        if (!tt_probe_peek_copy(&w, buf, sizeof(w))) return ERROR_NOACCESS;
        std::u16string oth;
        if (!read_guest_wstr(w.wkui1_oth_domains, oth)) return ERROR_NOACCESS;
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.wksta_oth_domains = std::move(oth);
        return NERR_Success_;
    }
    return ERR_INVALID_LEVEL_;
}

static WINAPI DWORD tt_NetServerGetInfo(LPCWSTR servername, DWORD level, LPBYTE *bufptr)
{
    if (!bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(servername, &err, true)) return err;
    if (level != 100 && level != 101 && level != 102 && level != 103 && level != 502 && level != 503) return ERR_INVALID_LEVEL_;
    if (level >= 502) {   /* SERVER_INFO_502/503: server tunables, all defaults (0); 503 adds the domain */
        struct SERVER_INFO_503_ { DWORD a[18]; LPWSTR domain; DWORD b[23]; };
        std::u16string wg;
        {
            auto &st = net_state();
            tt::SysvScopedLock lk(st.mu);
            if (!st.copy_join_name(wg)) return ERROR_NOT_ENOUGH_MEMORY;
        }
        FlatBuf fb;
        fb.reserve_bytes(level == 502 ? 18 * sizeof(DWORD) : sizeof(SERVER_INFO_503_), 8);
        if (level == 503) fb.reserve_str(wg);
        if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
        BYTE *p = fb.take_bytes(level == 502 ? 18 * sizeof(DWORD) : sizeof(SERVER_INFO_503_), 8);
        if (level == 503) ((SERVER_INFO_503_ *)p)->domain = fb.put_str(wg);
        if (!tt_poke_copy(bufptr, &fb.base, sizeof(fb.base))) { tt_NetApiBufferFree(fb.base); return ERROR_NOACCESS; }
        return NERR_Success_;
    }

    std::u16string comp, comment;
    bool empty_comp = false;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        empty_comp = st.primary_computer_name.empty();
        if ((!empty_comp && !try_copy_u16(comp, st.primary_computer_name)) ||
            !try_copy_u16(comment, st.server_comment))
            return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (empty_comp) comp = local_computer_u16();
    std::u16string upath = u"C:\\Users";
    FlatBuf fb;
    struct SERVER_INFO_103_ : SERVER_INFO_102_ { DWORD sv103_capabilities; };   /* 103: 102 + capabilities (0) */
    size_t hdr = (level == 100) ? sizeof(SERVER_INFO_100_)
               : (level == 101) ? sizeof(SERVER_INFO_101_)
               : (level == 102) ? sizeof(SERVER_INFO_102_)
                                : sizeof(SERVER_INFO_103_);
    fb.reserve_bytes(hdr, 8);
    fb.reserve_str(comp);
    if (level >= 101) fb.reserve_str(comment);
    if (level >= 102) fb.reserve_str(upath);
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;

    BYTE *p = fb.take_bytes(hdr, 8);
    LPWSTR wcomp = fb.put_str(comp);
    if (level == 100) {
        auto *s = (SERVER_INFO_100_ *)p;
        s->sv100_platform_id = PLATFORM_ID_NT_;
        s->sv100_name        = wcomp;
    } else if (level == 101) {
        auto *s = (SERVER_INFO_101_ *)p;
        s->sv101_platform_id   = PLATFORM_ID_NT_;
        s->sv101_name          = wcomp;
        s->sv101_version_major = TT_WIN_MAJOR;
        s->sv101_version_minor = TT_WIN_MINOR;
        s->sv101_type          = SV_TYPE_LOCAL_BITS_;
        s->sv101_comment       = fb.put_str(comment);
    } else {
        auto *s = (SERVER_INFO_102_ *)p;
        s->sv102_platform_id   = PLATFORM_ID_NT_;
        s->sv102_name          = wcomp;
        s->sv102_version_major = TT_WIN_MAJOR;
        s->sv102_version_minor = TT_WIN_MINOR;
        s->sv102_type          = SV_TYPE_LOCAL_BITS_;
        s->sv102_comment       = fb.put_str(comment);
        s->sv102_users         = 0xFFFFFFFFu;
        s->sv102_disc          = 15;
        s->sv102_hidden        = FALSE;
        s->sv102_announce      = 240;
        s->sv102_anndelta      = 3000;
        s->sv102_licenses      = 0;
        s->sv102_userpath      = fb.put_str(upath);
    }
    return publish_flat_buf(bufptr, fb.base);
}

static WINAPI DWORD tt_NetServerDiskEnum(LPCWSTR servername, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle)
{
    if (!totalentries) return 1780 /* RPC_X_NULL_REF_POINTER */;
    if (!bufptr || !entriesread) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(servername, &err, true)) return err;
    if (level != 0) return ERR_INVALID_LEVEL_;

    typedef DWORD (WINAPI *gld_t)(void);
    static void *gld_slot_;
    gld_t gld = (gld_t)tt_cached_builtin(&gld_slot_, "kernel32", "GetLogicalDrives");
    DWORD mask = gld ? gld() : ((1u << 2) | (1u << 25)); /* fallback C: and Z: */

    std::vector<WCHAR> drives;
    for (int i = 0; i < 26; i++) {
        if (mask & (1u << i)) drives.push_back((WCHAR)('A' + i));
    }
    auto key_of = [](WCHAR d) { return std::u16string(1, (char16_t)d); };
    DWORD total = (DWORD)drives.size();
    DWORD_PTR prev_rh = resumehandle ? *resumehandle : 0;
    DWORD start = resumehandle ? (DWORD)net_resume_start(NET_RESUME_DISK_, prev_rh, drives, key_of) : 0;
    if (start >= total) {
        if (resumehandle) { net_resume_drop(NET_RESUME_DISK_, prev_rh); *resumehandle = 0; }
        return NERR_Success_;
    }

    DWORD rem = total - start;
    /* Each entry is 3 WCHARs ("X:\0"), followed by 1 terminating NUL WCHAR */
    DWORD take = rem;
    if (prefmaxlen != MAX_PREFERRED_LEN_) {
        if (prefmaxlen < 8) { /* 1 entry (6 bytes) + trailing NUL (2 bytes) */
            *totalentries = rem;
            return NERR_BufTooSmall_;
        }
        DWORD max_fit = (prefmaxlen - 2) / 6;
        if (max_fit < take) take = max_fit;
    }
    size_t bytes = ((size_t)take * 3 + 1) * sizeof(WCHAR);
    WCHAR *out = (WCHAR *)tt_heap_alloc(bytes, true);
    if (!out) return ERROR_NOT_ENOUGH_MEMORY;
    for (DWORD i = 0; i < take; i++) {
        out[i * 3 + 0] = drives[start + i];
        out[i * 3 + 1] = ':';
        out[i * 3 + 2] = 0;
    }
    out[take * 3] = 0;
    BYTE *out_p = (BYTE *)out;
    DWORD new_rh = 0;
    if (take < rem && resumehandle)
        new_rh = net_resume_save(NET_RESUME_DISK_, prev_rh, start + take, key_of(drives[start + take - 1]));
    if (!tt_poke_copy(entriesread, &take, sizeof(take)) ||
        !tt_poke_copy(totalentries, &rem, sizeof(rem)) ||
        (resumehandle && !tt_poke_copy(resumehandle, &new_rh, sizeof(new_rh))) ||
        !tt_poke_copy(bufptr, &out_p, sizeof(out_p))) {
        if (take < rem && resumehandle) net_resume_drop(NET_RESUME_DISK_, new_rh);
        tt_heap_free(out);
        return ERROR_NOACCESS;
    }
    if (take < rem) return ERROR_MORE_DATA;
    if (resumehandle) net_resume_drop(NET_RESUME_DISK_, prev_rh);
    return NERR_Success_;
}

static DWORD server_enum_impl(LPCWSTR servername, DWORD level, LPBYTE *bufptr, DWORD prefmaxlen,
    LPDWORD entriesread, LPDWORD totalentries, DWORD servertype, LPCWSTR domain,
    LPDWORD resumehandle, LPCWSTR first_name)
{
    if (servername != nullptr) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return ERROR_INVALID_PARAMETER;
    }
    if (level != 100 && level != 101) {
        tt_set_last_error(0);
        return ERR_INVALID_LEVEL_;
    }
    if (!bufptr || !entriesread) return ERROR_INVALID_PARAMETER;
    if (!totalentries) return 1780 /* RPC_X_NULL_REF_POINTER */;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;

    std::u16string dom_s, first_s;
    if (!read_guest_wstr(domain, dom_s) || !read_guest_wstr(first_name, first_s))
        return ERROR_NOACCESS;
    if (resumehandle && *resumehandle >= 1) {
        *resumehandle = 0;
        return NERR_Success_;
    }

    std::u16string join_name, comp, comment;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        if (!st.copy_join_name(join_name)) return ERROR_NOT_ENOUGH_MEMORY;
        comp = st.primary_computer_name.empty() ? local_computer_u16() : st.primary_computer_name;
        comment = st.server_comment;
    }
    bool match_dom = dom_s.empty() || ieq_u16(dom_s, join_name);
    bool match_type = (servertype == 0xFFFFFFFFu) || ((servertype & SV_TYPE_LOCAL_BITS_) != 0);
    bool match_first = first_s.empty() || !iless_u16(comp, first_s);
    if (!match_dom || !match_type || !match_first) {
        if (resumehandle) *resumehandle = 0;
        return NERR_Success_;
    }

    FlatBuf fb;
    size_t hdr = (level == 100) ? sizeof(SERVER_INFO_100_) : sizeof(SERVER_INFO_101_);
    fb.reserve_bytes(hdr, 8);
    fb.reserve_str(comp);
    if (level == 101) fb.reserve_str(comment);
    if (prefmaxlen != MAX_PREFERRED_LEN_ && fb.total > prefmaxlen) {
        *totalentries = 1;
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    BYTE *p = fb.take_bytes(hdr, 8);
    if (level == 100) {
        auto *s = (SERVER_INFO_100_ *)p;
        s->sv100_platform_id = PLATFORM_ID_NT_;
        s->sv100_name        = fb.put_str(comp);
    } else {
        auto *s = (SERVER_INFO_101_ *)p;
        s->sv101_platform_id   = PLATFORM_ID_NT_;
        s->sv101_name          = fb.put_str(comp);
        s->sv101_version_major = TT_WIN_MAJOR;
        s->sv101_version_minor = TT_WIN_MINOR;
        s->sv101_type          = SV_TYPE_LOCAL_BITS_;
        s->sv101_comment       = fb.put_str(comment);
    }
    DWORD r = publish_flat_buf(bufptr, fb.base, entriesread, 1, totalentries, 1);
    if (r == NERR_Success_ && resumehandle) {
        DWORD zero = 0;
        if (!tt_poke_copy(resumehandle, &zero, sizeof(zero))) {
            LPBYTE nil = nullptr;
            tt_NetApiBufferFree(fb.base);
            (void)tt_poke_copy(bufptr, &nil, sizeof(nil));
            (void)tt_poke_copy(entriesread, &zero, sizeof(zero));
            (void)tt_poke_copy(totalentries, &zero, sizeof(zero));
            return ERROR_NOACCESS;
        }
    }
    return r;
}

static WINAPI DWORD tt_NetServerEnum(LPCWSTR servername, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, DWORD servertype,
    LPCWSTR domain, LPDWORD resumehandle)
{
    return server_enum_impl(servername, level, bufptr, prefmaxlen, entriesread, totalentries,
                            servertype, domain, resumehandle, nullptr);
}

static WINAPI DWORD tt_NetServerEnumEx(LPCWSTR servername, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, DWORD servertype,
    LPCWSTR domain, LPCWSTR firstNameToReturn)
{
    return server_enum_impl(servername, level, bufptr, prefmaxlen, entriesread, totalentries,
                            servertype, domain, nullptr, firstNameToReturn);
}

static WINAPI DWORD tt_NetRemoteTOD(LPCWSTR servername, LPBYTE *bufptr)
{
    if (!bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) {
        if (err == ERR_RPC_S_SERVER_UNAVAIL_) {
            tt_set_last_error(1060u /* ERROR_SERVICE_DOES_NOT_EXIST */);
            return 2184u /* NERR_ServiceNotInstalled */;
        }
        return err;
    }

    tt_host_time ht = tt_host_clock(CLOCK_REALTIME);
    int64_t days = ht.sec >= 0 ? ht.sec / 86400LL : (ht.sec - 86399LL) / 86400LL;
    int64_t rem = ht.sec - days * 86400LL;
    int64_t year = 0;
    int mon = 0, mday = 0;
    tt_civil_from_days(days, &year, &mon, &mday);
    int wday = (int)((days + 4LL) % 7LL);
    if (wday < 0) wday += 7;
    int32_t gmtoff = tt_local_offset(ht.sec);

    auto *tod = (TIME_OF_DAY_INFO_ *)tt_heap_alloc(sizeof(TIME_OF_DAY_INFO_), true);
    if (!tod) return ERROR_NOT_ENOUGH_MEMORY;
    tod->tod_elapsedt  = (DWORD)(uint64_t)ht.sec;
    tod->tod_msecs     = (DWORD)tt_tick_ms();
    tod->tod_hours     = (DWORD)(rem / 3600);
    tod->tod_mins      = (DWORD)((rem % 3600) / 60);
    tod->tod_secs      = (DWORD)(rem % 60);
    tod->tod_hunds     = (DWORD)(ht.nsec / 10000000u);
    /* MSDN: minutes west of UTC (positive west, negative east); tt_local_offset is seconds east */
    tod->tod_timezone  = -(LONG)(gmtoff / 60);
    tod->tod_tinterval = 310;
    tod->tod_day       = (DWORD)mday;
    tod->tod_month     = (DWORD)mon;
    tod->tod_year      = (DWORD)year;
    tod->tod_weekday   = (DWORD)wday;
    BYTE *tod_p = (BYTE *)tod;
    if (!tt_poke_copy(bufptr, &tod_p, sizeof(tod_p))) { tt_heap_free(tod); return ERROR_NOACCESS; }
    return NERR_Success_;
}

static DWORD pack_share_info(const std::vector<ShareRec> &list, DWORD level, DWORD prefmaxlen,
    LPBYTE *bufptr, LPDWORD entriesread, LPDWORD totalentries)
{
    size_t elem_sz = 0;
    switch (level) {
    case 0:    elem_sz = sizeof(SHARE_INFO_0_); break;
    case 1:    elem_sz = sizeof(SHARE_INFO_1_); break;
    case 2:    elem_sz = sizeof(SHARE_INFO_2_); break;
    case 501:  elem_sz = sizeof(SHARE_INFO_501_); break;
    case 502:  elem_sz = sizeof(SHARE_INFO_502_); break;
    case 1005: elem_sz = sizeof(SHARE_INFO_1005_); break;
    default:   return ERR_INVALID_LEVEL_;
    }
    if (list.empty()) {
        *bufptr = nullptr;
        if (entriesread) *entriesread = 0;
        if (totalentries) *totalentries = 0;
        return NERR_Success_;
    }
    FlatBuf fb;
    size_t take = fit_prefix_count(list.size(), elem_sz, prefmaxlen,
        [&](FlatBuf &f, size_t i) {
            const auto &s = list[i];
            switch (level) {
            case 0:
                f.reserve_str(s.netname);
                break;
            case 1:
            case 501:
                f.reserve_str(s.netname);
                f.reserve_str(s.remark);
                break;
            case 2:
            case 502:
                f.reserve_str(s.netname);
                f.reserve_str(s.remark);
                f.reserve_str(s.path);
                break;
            case 1005:
                break;
            }
        }, fb);
    if (take == 0) {
        if (fb.overflow) return ERROR_NOT_ENOUGH_MEMORY;
        if (entriesread) *entriesread = 0;
        if (totalentries) *totalentries = (DWORD)list.size();
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    size_t arr_bytes = take * elem_sz;
    BYTE *arr = fb.take_bytes(arr_bytes, 8);
    for (size_t i = 0; i < take; i++) {
        const auto &s = list[i];
        BYTE *ep = arr + i * elem_sz;
        switch (level) {
        case 0:
            ((SHARE_INFO_0_ *)ep)->shi0_netname = fb.put_str(s.netname);
            break;
        case 1: {
            auto *d = (SHARE_INFO_1_ *)ep;
            d->shi1_netname = fb.put_str(s.netname);
            d->shi1_type    = s.type;
            d->shi1_remark  = fb.put_str(s.remark);
            break;
        }
        case 2: {
            auto *d = (SHARE_INFO_2_ *)ep;
            d->shi2_netname      = fb.put_str(s.netname);
            d->shi2_type         = s.type;
            d->shi2_remark       = fb.put_str(s.remark);
            d->shi2_permissions  = s.permissions;
            d->shi2_max_uses     = s.max_uses;
            d->shi2_current_uses = s.current_uses;
            d->shi2_path         = fb.put_str(s.path);
            d->shi2_passwd       = nullptr;
            break;
        }
        case 501: {
            auto *d = (SHARE_INFO_501_ *)ep;
            d->shi501_netname = fb.put_str(s.netname);
            d->shi501_type    = s.type;
            d->shi501_remark  = fb.put_str(s.remark);
            d->shi501_flags   = s.flags;
            break;
        }
        case 502: {
            auto *d = (SHARE_INFO_502_ *)ep;
            d->shi502_netname             = fb.put_str(s.netname);
            d->shi502_type                = s.type;
            d->shi502_remark              = fb.put_str(s.remark);
            d->shi502_permissions         = s.permissions;
            d->shi502_max_uses            = s.max_uses;
            d->shi502_current_uses        = s.current_uses;
            d->shi502_path                = fb.put_str(s.path);
            d->shi502_passwd              = nullptr;
            d->shi502_reserved            = 0;
            d->shi502_security_descriptor = nullptr;
            break;
        }
        case 1005:
            ((SHARE_INFO_1005_ *)ep)->shi1005_flags = s.flags;
            break;
        }
    }
    return publish_flat_buf(bufptr, fb.base, entriesread, (DWORD)take, totalentries, (DWORD)list.size(),
        (take < list.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_);
}

static WINAPI __attribute__((noinline)) DWORD tt_NetShareAdd(LPCWSTR servername, DWORD level, LPBYTE buf, LPDWORD parm_err)
{
    if (!poke_parm_err(parm_err, 0)) return ERROR_NOACCESS;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (!buf) return ERROR_INVALID_PARAMETER;
    if (level != 2 && level != 502) return ERR_INVALID_LEVEL_;
    if (level == 502 && !tt_mem_readable(buf, sizeof(SHARE_INFO_502_))) return ERROR_NOACCESS;

    SHARE_INFO_2_ in{}; /* SHARE_INFO_502_ shares identical prefix with SHARE_INFO_2_ */
    if (!tt_probe_peek_copy(&in, buf, sizeof(in))) return ERROR_NOACCESS;
    ShareRec rec;
    if (!read_guest_wstr(in.shi2_netname, rec.netname) ||
        !read_guest_wstr(in.shi2_remark, rec.remark) ||
        !read_guest_wstr(in.shi2_path, rec.path) ||
        !probe_guest_wstr(in.shi2_passwd))
        return ERROR_NOACCESS;
    if (rec.netname.empty()) {
        (void)poke_parm_err(parm_err, 1); /* SHARE_NETNAME_PARMNUM */
        return ERROR_INVALID_PARAMETER;
    }
    rec.type = in.shi2_type;
    rec.permissions = in.shi2_permissions;
    rec.max_uses = in.shi2_max_uses ? in.shi2_max_uses : SHI_USES_UNLIMITED_;
    rec.current_uses = 0;

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    if (st.find_share_locked(rec.netname)) return NERR_DuplicateShare_;
    if (!tt::try_vec_grow(st.shares, st.shares.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    st.shares.push_back(std::move(rec));
    return NERR_Success_;
}

static WINAPI DWORD tt_NetShareDel(LPCWSTR servername, LPCWSTR netname, DWORD reserved)
{
    if (reserved != 0 || !netname) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string name;
    if (!read_guest_wstr(netname, name)) return ERROR_NOACCESS;
    if (name.empty()) return ERROR_INVALID_PARAMETER;

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    for (auto it = st.shares.begin(); it != st.shares.end(); ++it) {
        if (ieq_u16(it->netname, name)) {
            st.shares.erase(it);
            return NERR_Success_;
        }
    }
    return NERR_NetNameNotFound_;
}

static WINAPI DWORD tt_NetShareEnum(LPCWSTR servername, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle)
{
    if (!bufptr || !entriesread) return ERROR_INVALID_PARAMETER;
    if (!totalentries) return 1780 /* RPC_X_NULL_REF_POINTER */;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(servername, &err, true)) return err;
    if (level != 0 && level != 1 && level != 2 && level != 501 && level != 502) return ERR_INVALID_LEVEL_;

    std::vector<ShareRec> all;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        all = st.shares;
    }
    auto key_of = [](const ShareRec &s) -> const std::u16string & { return s.netname; };
    std::sort(all.begin(), all.end(), [&](const ShareRec &a, const ShareRec &b) { return iless_u16(a.netname, b.netname); });
    DWORD prev_rh_val = 0;
    if (resumehandle && !tt_peek_copy(&prev_rh_val, resumehandle, sizeof(prev_rh_val))) return ERROR_NOACCESS;
    DWORD_PTR prev_rh = prev_rh_val;
    size_t start = resumehandle ? net_resume_start(NET_RESUME_SHARE_, prev_rh, all, key_of) : 0;
    std::vector<ShareRec> snap;
    if (start < all.size()) snap.assign(all.begin() + start, all.end());
    LPBYTE local_buf = nullptr;
    DWORD local_er = 0, local_tot = 0;
    DWORD r = pack_share_info(snap, level, prefmaxlen, &local_buf, &local_er, &local_tot);
    const std::u16string *last_key = (local_er > 0 && local_er <= snap.size()) ? &snap[local_er - 1].netname : nullptr;
    return publish_enum_out(NET_RESUME_SHARE_, r, local_buf, local_er, local_tot, prev_rh, (DWORD)(start + local_er),
        last_key, bufptr, entriesread, totalentries, resumehandle);
}

static WINAPI DWORD tt_NetShareGetInfo(LPCWSTR servername, LPCWSTR netname, DWORD level, LPBYTE *bufptr)
{
    if (!netname || !bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(servername, &err, true)) return err;
    if (level != 0 && level != 1 && level != 2 && level != 501 && level != 502 && level != 1005)
        return ERR_INVALID_LEVEL_;
    std::u16string name;
    if (!read_guest_wstr(netname, name)) return ERROR_NOACCESS;
    if (name.empty()) return ERROR_INVALID_PARAMETER;

    ShareRec found;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        ShareRec *s = st.find_share_locked(name);
        if (!s) return NERR_NetNameNotFound_;
        found = *s;
    }
    std::vector<ShareRec> one = { std::move(found) };
    return pack_share_info(one, level, MAX_PREFERRED_LEN_, bufptr, nullptr, nullptr);
}

static WINAPI __attribute__((noinline)) DWORD tt_NetSessionEnum(LPCWSTR servername, LPCWSTR uncClientName, LPCWSTR username,
    DWORD level, LPBYTE *bufptr, DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries,
    LPDWORD resumehandle)
{
    (void)prefmaxlen;
    if (!totalentries) return 1780 /* RPC_X_NULL_REF_POINTER */;
    if (!bufptr || !entriesread) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(servername, &err, true)) return err;
    std::u16string tmp;
    if (!read_guest_wstr(uncClientName, tmp) || !read_guest_wstr(username, tmp))
        return ERROR_NOACCESS;
    if (level != 0 && level != 1 && level != 2 && level != 10 && level != 502) return ERR_INVALID_LEVEL_;
    if (resumehandle) *resumehandle = 0;
    return NERR_Success_;
}

static WINAPI __attribute__((noinline)) DWORD tt_NetFileEnum(LPCWSTR servername, LPCWSTR basepath, LPCWSTR username,
    DWORD level, LPBYTE *bufptr, DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries,
    DWORD_PTR *resumehandle)
{
    (void)prefmaxlen;
    if (!totalentries) return 1780 /* RPC_X_NULL_REF_POINTER */;
    if (!bufptr || !entriesread) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD_PTR))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(servername, &err, true)) return err;
    std::u16string tmp;
    if (!read_guest_wstr(basepath, tmp) || !read_guest_wstr(username, tmp))
        return ERROR_NOACCESS;
    if (level != 2 && level != 3) return ERR_INVALID_LEVEL_;
    if (resumehandle) *resumehandle = 0;
    return NERR_Success_;
}

static DWORD pack_use_info(const std::vector<UseRec> &list, DWORD level, DWORD prefmaxlen,
    LPBYTE *bufptr, LPDWORD entriesread, LPDWORD totalentries)
{
    size_t elem_sz = 0;
    switch (level) {
    case 0: elem_sz = sizeof(USE_INFO_0_); break;
    case 1: elem_sz = sizeof(USE_INFO_1_); break;
    case 2: elem_sz = sizeof(USE_INFO_2_); break;
    case 3: elem_sz = sizeof(USE_INFO_3_); break;
    default: return ERR_INVALID_LEVEL_;
    }
    if (list.empty()) {
        *bufptr = nullptr;
        if (entriesread) *entriesread = 0;
        if (totalentries) *totalentries = 0;
        return NERR_Success_;
    }
    FlatBuf fb;
    size_t take = fit_prefix_count(list.size(), elem_sz, prefmaxlen,
        [&](FlatBuf &f, size_t i) {
            const auto &u = list[i];
            if (!u.local.empty()) f.reserve_str(u.local);
            f.reserve_str(u.remote);
            if (level >= 2) {
                f.reserve_str(u.username);
                f.reserve_str(u.domainname);
            }
        }, fb);
    if (take == 0) {
        if (fb.overflow) return ERROR_NOT_ENOUGH_MEMORY;
        if (entriesread) *entriesread = 0;
        if (totalentries) *totalentries = (DWORD)list.size();
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    size_t arr_bytes = take * elem_sz;
    BYTE *arr = fb.take_bytes(arr_bytes, 8);
    for (size_t i = 0; i < take; i++) {
        const auto &u = list[i];
        BYTE *ep = arr + i * elem_sz;
        LPWSTR wloc = u.local.empty() ? nullptr : fb.put_str(u.local);
        LPWSTR wrem = fb.put_str(u.remote);
        if (level == 0) {
            auto *d = (USE_INFO_0_ *)ep;
            d->ui0_local  = wloc;
            d->ui0_remote = wrem;
        } else if (level == 1) {
            auto *d = (USE_INFO_1_ *)ep;
            d->ui1_local    = wloc;
            d->ui1_remote   = wrem;
            d->ui1_password = nullptr;
            d->ui1_status   = u.status;
            d->ui1_asg_type = u.asg_type;
            d->ui1_refcount = u.refcount;
            d->ui1_usecount = u.usecount;
        } else if (level == 2) {
            auto *d = (USE_INFO_2_ *)ep;
            d->ui2_local      = wloc;
            d->ui2_remote     = wrem;
            d->ui2_password   = nullptr;
            d->ui2_status     = u.status;
            d->ui2_asg_type   = u.asg_type;
            d->ui2_refcount   = u.refcount;
            d->ui2_usecount   = u.usecount;
            d->ui2_username   = fb.put_str(u.username);
            d->ui2_domainname = fb.put_str(u.domainname);
        } else {
            auto *d = (USE_INFO_3_ *)ep;
            d->ui3_ui2.ui2_local      = wloc;
            d->ui3_ui2.ui2_remote     = wrem;
            d->ui3_ui2.ui2_password   = nullptr;
            d->ui3_ui2.ui2_status     = u.status;
            d->ui3_ui2.ui2_asg_type   = u.asg_type;
            d->ui3_ui2.ui2_refcount   = u.refcount;
            d->ui3_ui2.ui2_usecount   = u.usecount;
            d->ui3_ui2.ui2_username   = fb.put_str(u.username);
            d->ui3_ui2.ui2_domainname = fb.put_str(u.domainname);
            d->ui3_flags              = u.flags;
        }
    }
    return publish_flat_buf(bufptr, fb.base, entriesread, (DWORD)take, totalentries, (DWORD)list.size(),
        (take < list.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_);
}

static WINAPI DWORD tt_NetUseAdd(LPCWSTR servername, DWORD level, LPBYTE buf, LPDWORD parm_err)
{
    if (!poke_parm_err(parm_err, 0)) return ERROR_NOACCESS;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (!buf) return ERROR_INVALID_PARAMETER;
    if (level != 1 && level != 2 && level != 3) return ERR_INVALID_LEVEL_;
    size_t sz = (level == 1) ? sizeof(USE_INFO_1_) : (level == 2 ? sizeof(USE_INFO_2_) : sizeof(USE_INFO_3_));
    if (level >= 2 && !tt_mem_readable(buf, sz)) return ERROR_NOACCESS;

    USE_INFO_1_ u1{};
    if (!tt_probe_peek_copy(&u1, buf, sizeof(u1))) return ERROR_NOACCESS;
    UseRec rec;
    if (!read_guest_wstr(u1.ui1_local, rec.local) ||
        !read_guest_wstr(u1.ui1_remote, rec.remote) ||
        !probe_guest_wstr(u1.ui1_password))
        return ERROR_NOACCESS;
    if (rec.remote.empty()) {
        (void)poke_parm_err(parm_err, 2); /* USE_REMOTE_PARMNUM */
        return ERROR_INVALID_PARAMETER;
    }
    rec.asg_type = (u1.ui1_asg_type == USE_WILDCARD_) ? USE_DISKDEV_ : u1.ui1_asg_type;
    rec.username = local_user_u16();
    rec.domainname = local_computer_u16();
    if (level >= 2) {
        USE_INFO_2_ u2{};
        if (!tt_probe_peek_copy(&u2, buf, sizeof(u2))) return ERROR_NOACCESS;
        std::u16string un, dn;
        if (!read_guest_wstr(u2.ui2_username, un) || !read_guest_wstr(u2.ui2_domainname, dn))
            return ERROR_NOACCESS;
        if (!un.empty()) rec.username = un;
        if (!dn.empty()) rec.domainname = dn;
        if (level == 3) {
            USE_INFO_3_ u3{};
            memcpy(&u3, buf, sizeof(u3));
            rec.flags = u3.ui3_flags;
        }
    }
    if (!rec.local.empty()) rec.local = upper_u16(rec.local);

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    if (!rec.local.empty()) {
        for (const auto &ex : st.uses) {
            if (!ex.local.empty() && ieq_u16(ex.local, rec.local))
                return ERR_ALREADY_ASSIGNED_;
        }
    }
    if (!tt::try_vec_grow(st.uses, st.uses.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    st.uses.push_back(std::move(rec));
    return NERR_Success_;
}

static WINAPI DWORD tt_NetUseDel(LPCWSTR servername, LPCWSTR usename, DWORD force_cond)
{
    (void)force_cond;
    if (!usename) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string name;
    if (!read_guest_wstr(usename, name)) return ERROR_NOACCESS;
    if (name.empty()) return ERROR_INVALID_PARAMETER;

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    for (auto it = st.uses.begin(); it != st.uses.end(); ++it) {
        if ((!it->local.empty() && ieq_u16(it->local, name)) || ieq_u16(it->remote, name)) {
            st.uses.erase(it);
            return NERR_Success_;
        }
    }
    return NERR_UseNotFound_;
}

static WINAPI DWORD tt_NetUseEnum(LPCWSTR servername, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle)
{
    if (!bufptr || !entriesread) return ERROR_INVALID_PARAMETER;
    if (!totalentries) return 1780 /* RPC_X_NULL_REF_POINTER */;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) {
        if (err == ERR_RPC_S_SERVER_UNAVAIL_) return 123u /* ERROR_INVALID_NAME */;
        return err;
    }
    if (level > 3) return ERR_INVALID_LEVEL_;
    if (level == 3) {
        if (resumehandle) *resumehandle = 0;
        return NERR_Success_;
    }

    std::vector<UseRec> all;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        all = st.uses;
    }
    auto key_of = [](const UseRec &u) { return use_rec_key(u.local, u.remote); };
    std::sort(all.begin(), all.end(), [&](const UseRec &a, const UseRec &b) { return iless_u16(key_of(a), key_of(b)); });
    DWORD prev_rh_val = 0;
    if (resumehandle && !tt_peek_copy(&prev_rh_val, resumehandle, sizeof(prev_rh_val))) return ERROR_NOACCESS;
    DWORD_PTR prev_rh = prev_rh_val;
    size_t start = resumehandle ? net_resume_start(NET_RESUME_USE_, prev_rh, all, key_of) : 0;
    std::vector<UseRec> snap;
    if (start < all.size()) snap.assign(all.begin() + start, all.end());
    LPBYTE local_buf = nullptr;
    DWORD local_er = 0, local_tot = 0;
    DWORD r = pack_use_info(snap, level, prefmaxlen, &local_buf, &local_er, &local_tot);
    std::u16string last_k;
    if (local_er > 0 && local_er <= snap.size()) last_k = key_of(snap[local_er - 1]);
    return publish_enum_out(NET_RESUME_USE_, r, local_buf, local_er, local_tot, prev_rh, (DWORD)(start + local_er),
        (local_er > 0 && local_er <= snap.size()) ? &last_k : nullptr, bufptr, entriesread, totalentries, resumehandle);
}

static WINAPI DWORD tt_NetUseGetInfo(LPCWSTR servername, LPCWSTR usename, DWORD level, LPBYTE *bufptr)
{
    if (!usename || !bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level > 3) return ERR_INVALID_LEVEL_;
    std::u16string name;
    if (!read_guest_wstr(usename, name)) return ERROR_NOACCESS;
    if (name.empty()) return NERR_UseNotFound_;

    UseRec found;
    bool ok = false;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        for (const auto &u : st.uses) {
            if ((!u.local.empty() && ieq_u16(u.local, name)) || ieq_u16(u.remote, name)) {
                found = u;
                ok = true;
                break;
            }
        }
    }
    if (!ok) return NERR_UseNotFound_;
    std::vector<UseRec> one = { std::move(found) };
    return pack_use_info(one, level, MAX_PREFERRED_LEN_, bufptr, nullptr, nullptr);
}

static WINAPI DWORD tt_NetStatisticsGet(LPCWSTR server, LPCWSTR service, DWORD level,
    DWORD options, LPBYTE *bufptr)
{
    if (!service || !bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    std::u16string svc;
    if (!read_guest_wstr(service, svc)) return ERROR_NOACCESS;
    bool is_wksta = ieq_u16(svc, u"LanmanWorkstation") || ieq_u16(svc, u"Workstation");
    bool is_srv   = ieq_u16(svc, u"LanmanServer") || ieq_u16(svc, u"Server");
    if (!is_wksta && !is_srv) return 50u /* ERROR_NOT_SUPPORTED */;
    if (level != 0) return ERR_INVALID_LEVEL_;
    if (options != 0) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;

    uint64_t boot_ft = tt_boot_filetime_100ns();
    int64_t boot_unix = tt_ft100_to_unix_sec(boot_ft);
    if (boot_unix < 0) boot_unix = 0;

    if (is_wksta) {
        auto *st = (STAT_WORKSTATION_0_ *)tt_heap_alloc(sizeof(STAT_WORKSTATION_0_), true);
        if (!st) return ERROR_NOT_ENOUGH_MEMORY;
        /* Windows FILETIME = 100ns intervals since 1601-01-01 */
        st->StatisticsStartTime = static_cast<LONGLONG>(boot_ft);
        BYTE *st_p = (BYTE *)st;
        if (!tt_poke_copy(bufptr, &st_p, sizeof(st_p))) { tt_heap_free(st); return ERROR_NOACCESS; }
        return NERR_Success_;
    }
    if (is_srv) {
        auto *st = (STAT_SERVER_0_ *)tt_heap_alloc(sizeof(STAT_SERVER_0_), true);
        if (!st) return ERROR_NOT_ENOUGH_MEMORY;
        st->sts0_start = (DWORD)boot_unix;
        BYTE *st_p = (BYTE *)st;
        if (!tt_poke_copy(bufptr, &st_p, sizeof(st_p))) { tt_heap_free(st); return ERROR_NOACCESS; }
        return NERR_Success_;
    }
    return NERR_ServiceNotInstalled_;
}

/* ============================================================================
 * 4. Users, Groups, LocalGroups, Modals, Password Policy, Display Info
 * ============================================================================ */

static DWORD pack_user_info(const std::vector<UserRec> &list, DWORD level, DWORD prefmaxlen,
    LPBYTE *bufptr, LPDWORD entriesread, LPDWORD totalentries)
{
    size_t elem_sz = 0;
    switch (level) {
    case 0:  elem_sz = sizeof(USER_INFO_0_); break;
    case 1:  elem_sz = sizeof(USER_INFO_1_); break;
    case 2:  elem_sz = sizeof(USER_INFO_2_); break;
    case 3:  elem_sz = sizeof(USER_INFO_3_); break;
    case 4:  elem_sz = sizeof(USER_INFO_4_); break;
    case 10: elem_sz = sizeof(USER_INFO_10_); break;
    case 11: elem_sz = sizeof(USER_INFO_11_); break;
    case 20: elem_sz = sizeof(USER_INFO_20_); break;
    case 23: elem_sz = sizeof(USER_INFO_23_); break;
    case 24: elem_sz = sizeof(USER_INFO_24_); break;
    default: return ERR_INVALID_LEVEL_;
    }
    if (list.empty()) {
        *bufptr = nullptr;
        if (entriesread) *entriesread = 0;
        if (totalentries) *totalentries = 0;
        return NERR_Success_;
    }

    static const BYTE all_hours[21] = {
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
    };
    std::u16string empty;
    std::u16string logon_srv = u"\\\\*";
    FlatBuf fb;
    size_t take = fit_prefix_count(list.size(), elem_sz, prefmaxlen,
        [&](FlatBuf &f, size_t i) {
            const auto &u = list[i];
            DWORD slen = tt_sec::sid_len(u.sid.b);
            switch (level) {
            case 0:
                f.reserve_str(u.name);
                break;
            case 1:
                f.reserve_str(u.name);
                f.reserve_str(u.home_dir);
                f.reserve_str(u.comment);
                f.reserve_str(u.script_path);
                break;
            case 2:
            case 3:
            case 4:
                f.reserve_str(u.name);
                f.reserve_str(u.home_dir);
                f.reserve_str(u.comment);
                f.reserve_str(u.script_path);
                f.reserve_str(u.full_name);
                f.reserve_str(u.usr_comment);
                f.reserve_str(empty); /* parms */
                f.reserve_str(empty); /* workstations */
                f.reserve_blob(sizeof(all_hours));
                f.reserve_str(logon_srv);
                if (level == 3) {
                    f.reserve_str(empty); /* profile */
                    f.reserve_str(empty); /* home_dir_drive */
                } else if (level == 4) {
                    f.reserve_blob(slen);
                    f.reserve_str(empty); /* profile */
                    f.reserve_str(empty); /* home_dir_drive */
                }
                break;
            case 10:
                f.reserve_str(u.name);
                f.reserve_str(u.comment);
                f.reserve_str(u.usr_comment);
                f.reserve_str(u.full_name);
                break;
            case 11:
                f.reserve_str(u.name);
                f.reserve_str(u.comment);
                f.reserve_str(u.usr_comment);
                f.reserve_str(u.full_name);
                f.reserve_str(u.home_dir);
                f.reserve_str(empty);
                f.reserve_str(logon_srv);
                f.reserve_str(empty);
                f.reserve_blob(sizeof(all_hours));
                break;
            case 20:
                f.reserve_str(u.name);
                f.reserve_str(u.full_name);
                f.reserve_str(u.comment);
                break;
            case 23:
                f.reserve_str(u.name);
                f.reserve_str(u.full_name);
                f.reserve_str(u.comment);
                f.reserve_blob(slen);
                break;
            case 24:
                f.reserve_blob(slen);
                break;
            }
        }, fb);
    if (take == 0) {
        if (fb.overflow) return ERROR_NOT_ENOUGH_MEMORY;
        if (entriesread) *entriesread = 0;
        if (totalentries) *totalentries = (DWORD)list.size();
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    size_t arr_bytes = take * elem_sz;
    BYTE *arr = fb.take_bytes(arr_bytes, 8);
    for (size_t i = 0; i < take; i++) {
        const auto &u = list[i];
        DWORD slen = tt_sec::sid_len(u.sid.b);
        BYTE *ep = arr + i * elem_sz;
        switch (level) {
        case 0:
            ((USER_INFO_0_ *)ep)->usri0_name = fb.put_str(u.name);
            break;
        case 1: {
            auto *d = (USER_INFO_1_ *)ep;
            d->usri1_name         = fb.put_str(u.name);
            d->usri1_password     = nullptr;
            d->usri1_password_age = 0;
            d->usri1_priv         = u.priv;
            d->usri1_home_dir     = fb.put_str(u.home_dir);
            d->usri1_comment      = fb.put_str(u.comment);
            d->usri1_flags        = u.flags;
            d->usri1_script_path  = fb.put_str(u.script_path);
            break;
        }
        case 2:
        case 3:
        case 4: {
            auto *d = (USER_INFO_2_ *)ep;
            d->usri2_name           = fb.put_str(u.name);
            d->usri2_password       = nullptr;
            d->usri2_password_age   = 0;
            d->usri2_priv           = u.priv;
            d->usri2_home_dir       = fb.put_str(u.home_dir);
            d->usri2_comment        = fb.put_str(u.comment);
            d->usri2_flags          = u.flags;
            d->usri2_script_path    = fb.put_str(u.script_path);
            d->usri2_auth_flags     = 0;
            d->usri2_full_name      = fb.put_str(u.full_name);
            d->usri2_usr_comment    = fb.put_str(u.usr_comment);
            d->usri2_parms          = fb.put_str(empty);
            d->usri2_workstations   = fb.put_str(empty);
            d->usri2_last_logon     = 0;
            d->usri2_last_logoff    = 0;
            d->usri2_acct_expires   = 0xFFFFFFFFu;
            d->usri2_max_storage    = 0xFFFFFFFFu;
            d->usri2_units_per_week = 168;
            d->usri2_logon_hours    = fb.put_blob(all_hours, sizeof(all_hours));
            d->usri2_bad_pw_count   = 0;
            d->usri2_num_logons     = 1;
            d->usri2_logon_server   = fb.put_str(logon_srv);
            d->usri2_country_code   = 0;
            d->usri2_code_page      = 0;
            if (level == 3) {
                auto *d3 = (USER_INFO_3_ *)ep;
                d3->usri3_user_id          = u.rid;
                d3->usri3_primary_group_id = 513;
                d3->usri3_profile          = fb.put_str(empty);
                d3->usri3_home_dir_drive   = fb.put_str(empty);
                d3->usri3_password_expired = 0;
            } else if (level == 4) {
                auto *d4 = (USER_INFO_4_ *)ep;
                d4->usri4_user_sid         = fb.put_blob(u.sid.b, slen);
                d4->usri4_primary_group_id = 513;
                d4->usri4_profile          = fb.put_str(empty);
                d4->usri4_home_dir_drive   = fb.put_str(empty);
                d4->usri4_password_expired = 0;
            }
            break;
        }
        case 10: {
            auto *d = (USER_INFO_10_ *)ep;
            d->usri10_name        = fb.put_str(u.name);
            d->usri10_comment     = fb.put_str(u.comment);
            d->usri10_usr_comment = fb.put_str(u.usr_comment);
            d->usri10_full_name   = fb.put_str(u.full_name);
            break;
        }
        case 11: {
            auto *d = (USER_INFO_11_ *)ep;
            d->usri11_name           = fb.put_str(u.name);
            d->usri11_comment        = fb.put_str(u.comment);
            d->usri11_usr_comment    = fb.put_str(u.usr_comment);
            d->usri11_full_name      = fb.put_str(u.full_name);
            d->usri11_priv           = u.priv;
            d->usri11_auth_flags     = 0;
            d->usri11_password_age   = 0;
            d->usri11_home_dir       = fb.put_str(u.home_dir);
            d->usri11_parms          = fb.put_str(empty);
            d->usri11_last_logon     = 0;
            d->usri11_last_logoff    = 0;
            d->usri11_bad_pw_count   = 0;
            d->usri11_num_logons     = 1;
            d->usri11_logon_server   = fb.put_str(logon_srv);
            d->usri11_country_code   = 0;
            d->usri11_workstations   = fb.put_str(empty);
            d->usri11_max_storage    = 0xFFFFFFFFu;
            d->usri11_units_per_week = 168;
            d->usri11_logon_hours    = fb.put_blob(all_hours, sizeof(all_hours));
            d->usri11_code_page      = 0;
            break;
        }
        case 20: {
            auto *d = (USER_INFO_20_ *)ep;
            d->usri20_name      = fb.put_str(u.name);
            d->usri20_full_name = fb.put_str(u.full_name);
            d->usri20_comment   = fb.put_str(u.comment);
            d->usri20_flags     = u.flags;
            d->usri20_user_id   = u.rid;
            break;
        }
        case 23: {
            auto *d = (USER_INFO_23_ *)ep;
            d->usri23_name      = fb.put_str(u.name);
            d->usri23_full_name = fb.put_str(u.full_name);
            d->usri23_comment   = fb.put_str(u.comment);
            d->usri23_flags     = u.flags;
            d->usri23_user_sid  = fb.put_blob(u.sid.b, slen);
            break;
        }
        case 24: {
            auto *d = (USER_INFO_24_ *)ep;
            d->usri24_internet_identity       = FALSE;
            d->usri24_flags                   = 0;
            d->usri24_internet_provider_name  = nullptr;
            d->usri24_internet_principal_name = nullptr;
            d->usri24_user_sid                = fb.put_blob(u.sid.b, slen);
            break;
        }
        }
    }
    return publish_flat_buf(bufptr, fb.base, entriesread, (DWORD)take, totalentries, (DWORD)list.size(),
        (take < list.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_);
}

static WINAPI DWORD tt_NetUserGetInfo(LPCWSTR server, LPCWSTR user, DWORD level, LPBYTE *buf)
{
    if (!buf) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(buf, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *buf = nullptr;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string uname;
    if (user) {
        if (!read_guest_wstr(user, uname)) return ERROR_NOACCESS;
    } else {
        uname = local_user_u16();
    }
    UserRec found;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        UserRec *u = st.find_user_locked(uname);
        if (!u) return NERR_UserNotFound_;
        if (!u->try_public_copy(&found)) return ERROR_NOT_ENOUGH_MEMORY;
    }
    std::vector<UserRec> one = { std::move(found) };
    return pack_user_info(one, level, MAX_PREFERRED_LEN_, buf, nullptr, nullptr);
}

static WINAPI DWORD tt_NetUserEnum(LPCWSTR servername, DWORD level, DWORD filter, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle)
{
    if (!bufptr || !entriesread) return ERROR_INVALID_PARAMETER;
    if (!totalentries) return 1780 /* RPC_X_NULL_REF_POINTER */;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level != 0 && level != 1 && level != 2 && level != 3 && level != 10 && level != 11 && level != 20)
        return ERR_INVALID_LEVEL_;

    std::vector<UserRec> filtered;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        if (!tt::try_vec_grow(filtered, st.users.size())) return ERROR_NOT_ENOUGH_MEMORY;
        for (const auto &u : st.users) {
            if (filter != 0) {
                bool ok = false;
                if ((filter & FILTER_NORMAL_) && (u.flags & UF_NORMAL_ACCOUNT_)) ok = true;
                if ((filter & FILTER_TEMP_DUP_) && (u.flags & 0x0100u)) ok = true;
                if ((filter & FILTER_INTERDOMAIN_) && (u.flags & 0x0800u)) ok = true;
                if ((filter & FILTER_WORKSTATION_) && (u.flags & 0x1000u)) ok = true;
                if ((filter & FILTER_SERVER_) && (u.flags & 0x2000u)) ok = true;
                if (!ok) continue;
            }
            UserRec uc;
            if (!u.try_public_copy(&uc)) return ERROR_NOT_ENOUGH_MEMORY;
            filtered.push_back(std::move(uc));
        }
    }
    auto key_of = [](const UserRec &u) -> const std::u16string & { return u.name; };
    std::sort(filtered.begin(), filtered.end(), [&](const UserRec &a, const UserRec &b) { return iless_u16(a.name, b.name); });
    DWORD_PTR prev_rh = resumehandle ? *resumehandle : 0;
    size_t start = resumehandle ? net_resume_start(NET_RESUME_USER_, prev_rh, filtered, key_of) : 0;
    if (start >= filtered.size()) {
        if (resumehandle) { net_resume_drop(NET_RESUME_USER_, prev_rh); *resumehandle = 0; }
        return NERR_Success_;
    }
    std::vector<UserRec> slice(filtered.begin() + start, filtered.end());
    DWORD r = pack_user_info(slice, level, prefmaxlen, bufptr, entriesread, totalentries);
    if (resumehandle) {
        if (r == ERROR_MORE_DATA && *entriesread > 0)
            *resumehandle = net_resume_save(NET_RESUME_USER_, prev_rh, (DWORD)(start + *entriesread), slice[*entriesread - 1].name);
        else if (r == NERR_Success_) { net_resume_drop(NET_RESUME_USER_, prev_rh); *resumehandle = 0; }
    }
    return r;
}

static bool valid_account_name(const std::u16string &name, size_t max_len)
{
    if (name.empty() || name.size() > max_len) return false;
    static const char bad[] = "\"/\\[]:|<>+=;,?*";
    for (char16_t c : name) {
        if (c < 0x20) return false;
        if (c < 0x80 && strchr(bad, (char)c)) return false;
    }
    return true;
}

static WINAPI DWORD tt_NetUserAdd(LPCWSTR servername, DWORD level, LPBYTE buf, LPDWORD parm_err)
{
    if (!poke_parm_err(parm_err, 0)) return ERROR_NOACCESS;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (!buf) return ERROR_INVALID_PARAMETER;
    if (level != 1 && level != 2 && level != 3) return ERR_INVALID_LEVEL_;
    size_t sz = (level == 1) ? sizeof(USER_INFO_1_) : (level == 2 ? sizeof(USER_INFO_2_) : sizeof(USER_INFO_3_));
    if (level == 3 && !tt_mem_readable(buf, sz)) return ERROR_NOACCESS;

    USER_INFO_1_ u1{};
    if (!tt_probe_peek_copy(&u1, buf, sizeof(u1))) return ERROR_NOACCESS;
    UserRec rec;
    WipeU16 wipe_pwd(rec.password);
    if (!read_guest_wstr(u1.usri1_name, rec.name) ||
        !read_guest_wstr(u1.usri1_password, rec.password) ||
        !read_guest_wstr(u1.usri1_home_dir, rec.home_dir) ||
        !read_guest_wstr(u1.usri1_comment, rec.comment) ||
        !read_guest_wstr(u1.usri1_script_path, rec.script_path))
        return ERROR_NOACCESS;
    if (!valid_account_name(rec.name, 20)) {
        (void)poke_parm_err(parm_err, 1);
        return NERR_BadUsername_;
    }
    if (rec.password.size() > 256) {
        (void)poke_parm_err(parm_err, 2);
        return 2245 /* NERR_PasswordTooShort */;
    }
    rec.priv = u1.usri1_priv <= USER_PRIV_ADMIN_ ? u1.usri1_priv : USER_PRIV_USER_;
    rec.flags = u1.usri1_flags ? (u1.usri1_flags | UF_SCRIPT_) : (UF_SCRIPT_ | UF_NORMAL_ACCOUNT_);
    rec.full_name = rec.name;
    if (level >= 2) {
        USER_INFO_2_ u2{};
        if (!tt_probe_peek_copy(&u2, buf, sizeof(u2))) return ERROR_NOACCESS;
        std::u16string fn, uc;
        if (!read_guest_wstr(u2.usri2_full_name, fn) || !read_guest_wstr(u2.usri2_usr_comment, uc))
            return ERROR_NOACCESS;
        if (!fn.empty()) rec.full_name = fn;
        rec.usr_comment = uc;
    }

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    if (st.find_user_locked(rec.name)) return NERR_UserExists_;
    if (!tt::try_vec_grow(st.users, st.users.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    auto *none_g = st.find_group_locked(u"None");
    if (none_g && !tt::try_vec_grow(none_g->members, none_g->members.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    auto *usrs = st.find_local_group_locked(u"Users");
    if (usrs && !tt::try_vec_grow(usrs->members, usrs->members.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    rec.rid = st.next_rid++;
    rec.sid = NetState::domain_rid_sid(rec.rid);
    tt_sec::sid_buf new_sid = rec.sid;
    std::u16string new_name = rec.name;
    st.users.push_back(std::move(rec));
    if (none_g) none_g->members.push_back(std::move(new_name));
    if (usrs) usrs->members.push_back(new_sid);
    return NERR_Success_;
}

static WINAPI DWORD tt_NetUserDel(LPCWSTR servername, LPCWSTR username)
{
    if (!username) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string name;
    if (!read_guest_wstr(username, name)) return ERROR_NOACCESS;
    if (name.empty()) return NERR_UserNotFound_;

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    for (auto it = st.users.begin(); it != st.users.end(); ++it) {
        if (ieq_u16(it->name, name)) {
            if (it->builtin) return ERROR_ACCESS_DENIED;
            tt_sec::sid_buf sid = it->sid;
            wipe_u16(it->password);
            st.users.erase(it);
            for (auto &g : st.groups) {
                g.members.erase(std::remove_if(g.members.begin(), g.members.end(),
                    [&](const std::u16string &m) { return ieq_u16(m, name); }), g.members.end());
            }
            for (auto &lg : st.local_groups) {
                lg.members.erase(std::remove_if(lg.members.begin(), lg.members.end(),
                    [&](const tt_sec::sid_buf &m) { return tt_sec::sid_eq(m.b, sid.b); }), lg.members.end());
            }
            return NERR_Success_;
        }
    }
    return NERR_UserNotFound_;
}

static WINAPI DWORD tt_NetUserChangePassword(LPCWSTR domainname, LPCWSTR username,
    LPCWSTR oldpassword, LPCWSTR newpassword)
{
    if (!oldpassword || !newpassword) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (domainname) {
        std::u16string dom;
        if (!read_guest_wstr(domainname, dom)) return ERROR_NOACCESS;
        if (!dom.empty() && !ieq_u16(dom, u"WORKGROUP") && !is_local_server(domainname, &err))
            return NERR_DCNotFound_;
    }
    std::u16string uname, oldp, newp;
    WipeU16 wipe_old(oldp), wipe_new(newp);
    if (username) {
        if (!read_guest_wstr(username, uname)) return ERROR_NOACCESS;
    } else {
        uname = local_user_u16();
    }
    if (!read_guest_wstr(oldpassword, oldp) || !read_guest_wstr(newpassword, newp))
        return ERROR_NOACCESS;

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    UserRec *u = st.find_user_locked(uname);
    if (!u) return NERR_UserNotFound_;
    if (u->password != oldp) return ERR_INVALID_PASSWORD_;
    wipe_u16(u->password);
    u->password = newp;
    return NERR_Success_;
}

static WINAPI DWORD tt_NetUserGetGroups(LPCWSTR servername, LPCWSTR username, DWORD level,
    LPBYTE *bufptr, DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries)
{
    if (!username || !bufptr || !entriesread || !totalentries) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level != 0 && level != 1) return ERR_INVALID_LEVEL_;
    std::u16string uname;
    if (!read_guest_wstr(username, uname)) return ERROR_NOACCESS;

    std::vector<std::pair<std::u16string, DWORD>> matched;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        if (!st.find_user_locked(uname)) return NERR_UserNotFound_;
        for (const auto &g : st.groups) {
            for (const auto &m : g.members) {
                if (ieq_u16(m, uname)) {
                    std::u16string gn;
                    if (!try_copy_u16(gn, g.name) || !tt::try_vec_grow(matched, matched.size() + 1u))
                        return ERROR_NOT_ENOUGH_MEMORY;
                    matched.push_back({ std::move(gn), g.attributes });
                    break;
                }
            }
        }
    }
    if (matched.empty()) return NERR_Success_;
    size_t elem_sz = (level == 0) ? sizeof(GROUP_USERS_INFO_0_) : sizeof(GROUP_USERS_INFO_1_);
    FlatBuf fb;
    size_t take = fit_prefix_count(matched.size(), elem_sz, prefmaxlen,
        [&](FlatBuf &f, size_t i) { f.reserve_str(matched[i].first); }, fb);
    if (take == 0) {
        if (fb.overflow) return ERROR_NOT_ENOUGH_MEMORY;
        *totalentries = (DWORD)matched.size();
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    size_t arr_bytes = take * elem_sz;
    BYTE *arr = fb.take_bytes(arr_bytes, 8);
    for (size_t i = 0; i < take; i++) {
        if (level == 0) {
            ((GROUP_USERS_INFO_0_ *)arr)[i].grui0_name = fb.put_str(matched[i].first);
        } else {
            ((GROUP_USERS_INFO_1_ *)arr)[i].grui1_name = fb.put_str(matched[i].first);
            ((GROUP_USERS_INFO_1_ *)arr)[i].grui1_attributes = matched[i].second;
        }
    }
    return publish_flat_buf(bufptr, fb.base, entriesread, (DWORD)take, totalentries, (DWORD)matched.size(),
        (take < matched.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_);
}

static WINAPI DWORD tt_NetUserGetLocalGroups(LPCWSTR servername, LPCWSTR username, DWORD level,
    DWORD flags, LPBYTE *bufptr, DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries)
{
    if (!username || !bufptr || !entriesread || !totalentries) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    if (flags & ~1u /* LG_INCLUDE_INDIRECT */) return ERROR_INVALID_PARAMETER;
    if (level != 0) return ERR_INVALID_LEVEL_;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string uname;
    if (!read_guest_wstr(username, uname)) return ERROR_NOACCESS;
    size_t slash = uname.find(u'\\');
    if (slash != std::u16string::npos) uname = uname.substr(slash + 1);

    std::vector<std::u16string> matched;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        UserRec *u = st.find_user_locked(uname);
        if (!u) return NERR_UserNotFound_;
        for (const auto &lg : st.local_groups) {
            for (const auto &msid : lg.members) {
                if (tt_sec::sid_eq(msid.b, u->sid.b)) {
                    std::u16string lgn;
                    if (!try_copy_u16(lgn, lg.name) || !tt::try_vec_grow(matched, matched.size() + 1u))
                        return ERROR_NOT_ENOUGH_MEMORY;
                    matched.push_back(std::move(lgn));
                    break;
                }
            }
        }
    }
    if (matched.empty()) return NERR_Success_;
    FlatBuf fb;
    size_t take = fit_prefix_count(matched.size(), sizeof(LOCALGROUP_USERS_INFO_0_), prefmaxlen,
        [&](FlatBuf &f, size_t i) { f.reserve_str(matched[i]); }, fb);
    if (take == 0) {
        if (fb.overflow) return ERROR_NOT_ENOUGH_MEMORY;
        *totalentries = (DWORD)matched.size();
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    size_t arr_bytes = take * sizeof(LOCALGROUP_USERS_INFO_0_);
    auto *arr = (LOCALGROUP_USERS_INFO_0_ *)fb.take_bytes(arr_bytes, 8);
    for (size_t i = 0; i < take; i++) arr[i].lgrui0_name = fb.put_str(matched[i]);
    return publish_flat_buf(bufptr, fb.base, entriesread, (DWORD)take, totalentries, (DWORD)matched.size(),
        (take < matched.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_);
}

static WINAPI DWORD tt_NetUserModalsGet(LPCWSTR servername, DWORD level, LPBYTE *bufptr)
{
    if (!bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;

    auto &st = net_state();
    if (level == 0) {
        DWORD min_len, max_age, min_age, force_logoff, hist_len;
        {
            tt::SysvScopedLock lk(st.mu);
            st.ensure_init_locked();
            min_len      = st.modal_min_passwd_len;
            max_age      = st.modal_max_passwd_age;
            min_age      = st.modal_min_passwd_age;
            force_logoff = st.modal_force_logoff;
            hist_len     = st.modal_password_hist_len;
        }
        auto *m = (USER_MODALS_INFO_0_ *)tt_heap_alloc(sizeof(USER_MODALS_INFO_0_), true);
        if (!m) return ERROR_NOT_ENOUGH_MEMORY;
        m->usrmod0_min_passwd_len    = min_len;
        m->usrmod0_max_passwd_age    = max_age;
        m->usrmod0_min_passwd_age    = min_age;
        m->usrmod0_force_logoff      = force_logoff;
        m->usrmod0_password_hist_len = hist_len;
        BYTE *mp = (BYTE *)m;
        if (!tt_poke_copy(bufptr, &mp, sizeof(mp))) { tt_heap_free(m); return ERROR_NOACCESS; }
        return NERR_Success_;
    }
    if (level == 1) {
        DWORD role;
        std::u16string primary;
        {
            tt::SysvScopedLock lk(st.mu);
            st.ensure_init_locked();
            role    = st.modal_role;
            primary = st.modal_primary;
        }
        FlatBuf fb;
        fb.reserve_bytes(sizeof(USER_MODALS_INFO_1_), 8);
        fb.reserve_str(primary);
        if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
        auto *m = (USER_MODALS_INFO_1_ *)fb.take_bytes(sizeof(USER_MODALS_INFO_1_), 8);
        m->usrmod1_role    = role;
        m->usrmod1_primary = fb.put_str(primary);
        if (!tt_poke_copy(bufptr, &fb.base, sizeof(fb.base))) { tt_heap_free(fb.base); return ERROR_NOACCESS; }
        return NERR_Success_;
    }
    if (level == 2) {
        std::u16string comp;
        {
            tt::SysvScopedLock lk(st.mu);
            st.ensure_init_locked();
            comp = st.primary_computer_name.empty() ? local_computer_u16() : st.primary_computer_name;
        }
        tt_sec::sid_buf dsid = tt_sec::account_domain_sid();
        DWORD slen = tt_sec::sid_len(dsid.b);
        FlatBuf fb;
        fb.reserve_bytes(sizeof(USER_MODALS_INFO_2_), 8);
        fb.reserve_str(comp);
        fb.reserve_blob(slen);
        if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
        auto *m = (USER_MODALS_INFO_2_ *)fb.take_bytes(sizeof(USER_MODALS_INFO_2_), 8);
        m->usrmod2_domain_name = fb.put_str(comp);
        m->usrmod2_domain_id   = fb.put_blob(dsid.b, slen);
        if (!tt_poke_copy(bufptr, &fb.base, sizeof(fb.base))) { tt_heap_free(fb.base); return ERROR_NOACCESS; }
        return NERR_Success_;
    }
    if (level == 3) {
        DWORD dur, obs, thresh;
        {
            tt::SysvScopedLock lk(st.mu);
            st.ensure_init_locked();
            dur    = st.modal_lockout_duration;
            obs    = st.modal_lockout_observation_window;
            thresh = st.modal_lockout_threshold;
        }
        auto *m = (USER_MODALS_INFO_3_ *)tt_heap_alloc(sizeof(USER_MODALS_INFO_3_), true);
        if (!m) return ERROR_NOT_ENOUGH_MEMORY;
        m->usrmod3_lockout_duration           = dur;
        m->usrmod3_lockout_observation_window = obs;
        m->usrmod3_lockout_threshold          = thresh;
        BYTE *mp = (BYTE *)m;
        if (!tt_poke_copy(bufptr, &mp, sizeof(mp))) { tt_heap_free(m); return ERROR_NOACCESS; }
        return NERR_Success_;
    }
    return ERR_INVALID_LEVEL_;
}

static WINAPI DWORD tt_NetUserModalsSet(LPCWSTR servername, DWORD level, LPBYTE buf, LPDWORD parm_err)
{
    if (!poke_parm_err(parm_err, 0)) return ERROR_NOACCESS;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (!buf) return ERROR_INVALID_PARAMETER;

    switch (level) {
    case 0: {
        USER_MODALS_INFO_0_ m{};
        if (!tt_probe_peek_copy(&m, buf, sizeof(m))) return ERROR_NOACCESS;
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        st.modal_min_passwd_len    = m.usrmod0_min_passwd_len;
        st.modal_max_passwd_age    = m.usrmod0_max_passwd_age;
        st.modal_min_passwd_age    = m.usrmod0_min_passwd_age;
        st.modal_force_logoff      = m.usrmod0_force_logoff;
        st.modal_password_hist_len = m.usrmod0_password_hist_len;
        return NERR_Success_;
    }
    case 1: {
        USER_MODALS_INFO_1_ m{};
        if (!tt_probe_peek_copy(&m, buf, sizeof(m))) return ERROR_NOACCESS;
        std::u16string p;
        if (!read_guest_wstr(m.usrmod1_primary, p)) return ERROR_NOACCESS;
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        st.modal_role = m.usrmod1_role;
        st.modal_primary = std::move(p);
        return NERR_Success_;
    }
    case 2: {
        if (!tt_mem_readable(buf, sizeof(USER_MODALS_INFO_2_))) return ERROR_NOACCESS;
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        return NERR_Success_;
    }
    case 3: {
        USER_MODALS_INFO_3_ m{};
        if (!tt_probe_peek_copy(&m, buf, sizeof(m))) return ERROR_NOACCESS;
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        st.modal_lockout_duration           = m.usrmod3_lockout_duration;
        st.modal_lockout_observation_window = m.usrmod3_lockout_observation_window;
        st.modal_lockout_threshold          = m.usrmod3_lockout_threshold;
        return NERR_Success_;
    }
    case 1001: case 1002: case 1003: case 1004: case 1005: case 1007: {
        DWORD v = 0;
        if (!tt_probe_peek_copy(&v, buf, sizeof(v))) return ERROR_NOACCESS;
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        if (level == 1001) st.modal_min_passwd_len = v;
        else if (level == 1002) st.modal_max_passwd_age = v;
        else if (level == 1003) st.modal_min_passwd_age = v;
        else if (level == 1004) st.modal_force_logoff = v;
        else if (level == 1005) st.modal_password_hist_len = v;
        else if (level == 1007) st.modal_role = v;
        return NERR_Success_;
    }
    case 1006: {
        if (!tt_mem_readable(buf, sizeof(LPWSTR))) return ERROR_NOACCESS;
        LPWSTR s = nullptr;
        memcpy(&s, buf, sizeof(s));
        std::u16string p;
        if (!read_guest_wstr(s, p)) return ERROR_NOACCESS;
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        st.modal_primary = std::move(p);
        return NERR_Success_;
    }
    default:
        return ERR_INVALID_LEVEL_;
    }
}

static WINAPI DWORD tt_NetUserSetInfo(LPCWSTR servername, LPCWSTR username, DWORD level, LPBYTE buf, LPDWORD parm_err)
{
    if (!poke_parm_err(parm_err, 0)) return ERROR_NOACCESS;
    if (!username || !buf) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string uname;
    if (!read_guest_wstr(username, uname)) return ERROR_NOACCESS;
    if (uname.empty()) return NERR_UserNotFound_;

    DWORD parse_err = NERR_Success_;
    std::u16string nn, pw, hd, cmt, sp, fn, ucmt, str_val;
    WipeU16 wipe_pw(pw);
    bool has_pw = false;
    DWORD dw_val = 0, priv_val = 0, flags_val = 0;

    switch (level) {
    case 0: {
        USER_INFO_0_ u0{};
        if (!tt_probe_peek_copy(&u0, buf, sizeof(u0))) { parse_err = ERROR_NOACCESS; break; }
        if (!u0.usri0_name || !read_guest_wstr(u0.usri0_name, nn)) {
            parse_err = u0.usri0_name ? (DWORD)ERROR_NOACCESS : (DWORD)NERR_BadUsername_;
            break;
        }
        if (!valid_account_name(nn, 20)) parse_err = NERR_BadUsername_;
        break;
    }
    case 1: case 2: case 3: case 4: {
        size_t sz = (level == 1) ? sizeof(USER_INFO_1_)
                  : (level == 2) ? sizeof(USER_INFO_2_)
                  : (level == 3) ? sizeof(USER_INFO_3_)
                                 : sizeof(USER_INFO_4_);
        if (level >= 3 && !tt_mem_readable(buf, sz)) { parse_err = ERROR_NOACCESS; break; }
        USER_INFO_1_ u1{};
        if (!tt_probe_peek_copy(&u1, buf, sizeof(u1))) { parse_err = ERROR_NOACCESS; break; }
        priv_val = u1.usri1_priv;
        flags_val = u1.usri1_flags;
        if (u1.usri1_password) {
            has_pw = true;
            if (!read_guest_wstr(u1.usri1_password, pw)) { parse_err = ERROR_NOACCESS; break; }
        }
        if (!read_guest_wstr(u1.usri1_home_dir, hd) ||
            !read_guest_wstr(u1.usri1_comment, cmt) ||
            !read_guest_wstr(u1.usri1_script_path, sp)) {
            parse_err = ERROR_NOACCESS;
            break;
        }
        if (level >= 2) {
            USER_INFO_2_ u2{};
            if (!tt_probe_peek_copy(&u2, buf, sizeof(u2))) { parse_err = ERROR_NOACCESS; break; }
            if (!read_guest_wstr(u2.usri2_full_name, fn) ||
                !read_guest_wstr(u2.usri2_usr_comment, ucmt)) {
                parse_err = ERROR_NOACCESS;
                break;
            }
        }
        break;
    }
    case 1003: { /* password */
        LPWSTR p = nullptr;
        if (!tt_probe_peek_copy(&p, buf, sizeof(p))) { parse_err = ERROR_NOACCESS; break; }
        if (!read_guest_wstr(p, pw)) parse_err = ERROR_NOACCESS;
        break;
    }
    case 1005: case 1008: case 1017: case 1024: case 1025: case 1051: {
        if (!tt_probe_peek_copy(&dw_val, buf, sizeof(dw_val))) { parse_err = ERROR_NOACCESS; break; }
        break;
    }
    case 1006: case 1007: case 1009: case 1011: case 1012: case 1014: case 1052: case 1053: {
        LPWSTR p = nullptr;
        if (!tt_probe_peek_copy(&p, buf, sizeof(p))) { parse_err = ERROR_NOACCESS; break; }
        if (!read_guest_wstr(p, str_val)) parse_err = ERROR_NOACCESS;
        break;
    }
    case 1020: {
        struct USER_INFO_1020_ {
            DWORD  usri1020_units_per_week;
            LPBYTE usri1020_logon_hours;
        };
        static_assert(sizeof(USER_INFO_1020_) == (TT_64 ? 16 : 8));
        if (!tt_mem_readable(buf, sizeof(USER_INFO_1020_))) parse_err = ERROR_NOACCESS;
        break;
    }
    default:
        parse_err = ERR_INVALID_LEVEL_;
        break;
    }

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    UserRec *u = st.find_user_locked(uname);
    if (!u) return NERR_UserNotFound_;
    if (parse_err != NERR_Success_) return parse_err;

    switch (level) {
    case 0: {
        if (!ieq_u16(nn, u->name) && st.find_user_locked(nn)) return NERR_UserExists_;
        for (auto &g : st.groups)
            for (auto &m : g.members)
                if (ieq_u16(m, u->name) && !tt::try_str_reserve(m, nn.size()))
                    return ERROR_NOT_ENOUGH_MEMORY;
        std::u16string old_name = std::move(u->name);
        u->name = std::move(nn);
        for (auto &g : st.groups)
            for (auto &m : g.members)
                if (ieq_u16(m, old_name)) m = u->name;
        return NERR_Success_;
    }
    case 1: case 2: case 3: case 4: {
        if (has_pw && pw.size() < st.modal_min_passwd_len) return NERR_PasswordTooShort_;
        if (has_pw) { wipe_u16(u->password); u->password = std::move(pw); }
        u->priv = priv_val;
        u->home_dir = std::move(hd);
        u->comment = std::move(cmt);
        u->flags = flags_val;
        u->script_path = std::move(sp);
        if (level >= 2) {
            u->full_name = std::move(fn);
            u->usr_comment = std::move(ucmt);
        }
        return NERR_Success_;
    }
    case 1003: {
        if (pw.size() < st.modal_min_passwd_len) return NERR_PasswordTooShort_;
        wipe_u16(u->password);
        u->password = std::move(pw);
        return NERR_Success_;
    }
    case 1005: case 1008: case 1017: case 1024: case 1025: case 1051: {
        if (level == 1005) u->priv = dw_val;
        else if (level == 1008) u->flags = dw_val;
        return NERR_Success_;
    }
    case 1006: case 1007: case 1009: case 1011: case 1012: case 1014: case 1052: case 1053: {
        if (level == 1006) u->home_dir = std::move(str_val);
        else if (level == 1007) u->comment = std::move(str_val);
        else if (level == 1009) u->script_path = std::move(str_val);
        else if (level == 1011) u->full_name = std::move(str_val);
        else if (level == 1012) u->usr_comment = std::move(str_val);
        return NERR_Success_;
    }
    case 1020:
        return NERR_Success_;
    default:
        return ERR_INVALID_LEVEL_;
    }
}

static WINAPI DWORD tt_NetUserSetGroups(LPCWSTR servername, LPCWSTR username, DWORD level, LPBYTE buf, DWORD num_entries)
{
    if (!username) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level != 0) return ERR_INVALID_LEVEL_;
    if (num_entries > 0 && !buf) return ERROR_INVALID_PARAMETER;
    std::u16string uname;
    if (!read_guest_wstr(username, uname)) return ERROR_NOACCESS;
    if (uname.empty()) return NERR_UserNotFound_;

    size_t arr_bytes = 0, vec_bytes = 0;
    if (num_entries > 0) {
        if (!tt::checked_mul((size_t)num_entries, sizeof(GROUP_USERS_INFO_0_), &arr_bytes))
            return ERROR_INVALID_PARAMETER;
        if (!tt_mem_readable(buf, arr_bytes)) return ERROR_NOACCESS;
        if (!tt::checked_mul((size_t)num_entries, sizeof(std::u16string), &vec_bytes) ||
            !tt::try_alloc_probe(vec_bytes))
            return ERROR_NOT_ENOUGH_MEMORY;
    }
    std::vector<std::u16string> desired;
    desired.reserve(num_entries);
    for (DWORD i = 0; i < num_entries; i++) {
        GROUP_USERS_INFO_0_ item{};
        if (!tt_probe_peek_copy(&item, buf + (size_t)i * sizeof(GROUP_USERS_INFO_0_), sizeof(item)))
            return ERROR_NOACCESS;
        LPWSTR nm = item.grui0_name;
        std::u16string gn;
        if (!nm || !read_guest_wstr(nm, gn))
            return nm ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
        if (gn.empty()) return NERR_GroupNotFound_;
        desired.push_back(std::move(gn));
    }

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    UserRec *u = st.find_user_locked(uname);
    if (!u) return NERR_UserNotFound_;
    std::vector<GlobalGroupRec *> targets;
    if (!tt::try_vec_grow(targets, desired.size())) return ERROR_NOT_ENOUGH_MEMORY;
    for (const auto &gn : desired) {
        GlobalGroupRec *g = st.find_group_locked(gn);
        if (!g) return NERR_GroupNotFound_;
        bool dup = false;
        for (GlobalGroupRec *t : targets) if (t == g) { dup = true; break; }
        if (!dup) targets.push_back(g);
    }
    /* Pre-grow every target vector and pre-copy u->name BEFORE removing existing memberships so OOM cannot partially commit. */
    std::vector<std::u16string> copies;
    if (!tt::try_vec_grow(copies, targets.size())) return ERROR_NOT_ENOUGH_MEMORY;
    for (GlobalGroupRec *g : targets) {
        if (!tt::try_vec_grow(g->members, g->members.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
        std::u16string c;
        if (!tt::try_str_reserve(c, u->name.size())) return ERROR_NOT_ENOUGH_MEMORY;
        c = u->name;
        copies.push_back(std::move(c));
    }
    for (auto &g : st.groups) {
        g.members.erase(std::remove_if(g.members.begin(), g.members.end(),
            [&](const std::u16string &m) { return ieq_u16(m, u->name); }), g.members.end());
    }
    for (size_t i = 0; i < targets.size(); i++) {
        targets[i]->members.push_back(std::move(copies[i]));
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetValidatePasswordPolicy(LPCWSTR servername, LPVOID qualifier,
    DWORD validation_type, LPVOID input_arg, LPVOID *output_arg)
{
    if (qualifier != nullptr) return ERROR_INVALID_PARAMETER;
    if (!output_arg || !input_arg) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(output_arg, sizeof(LPVOID))) return ERROR_NOACCESS;
    *output_arg = nullptr;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    size_t in_sz = 0;
    switch (validation_type) {
    case 1: in_sz = sizeof(NET_VALIDATE_AUTHENTICATION_INPUT_ARG_); break;
    case 2: in_sz = sizeof(NET_VALIDATE_PASSWORD_CHANGE_INPUT_ARG_); break;
    case 3: in_sz = sizeof(NET_VALIDATE_PASSWORD_RESET_INPUT_ARG_); break;
    default: return ERROR_INVALID_PARAMETER;
    }
    if (!tt_mem_readable(input_arg, in_sz)) return ERROR_NOACCESS;

    auto *out = (NET_VALIDATE_OUTPUT_ARG_ *)tt_heap_alloc(sizeof(NET_VALIDATE_OUTPUT_ARG_), true);
    if (!out) return ERROR_NOT_ENOUGH_MEMORY;
    out->ValidationStatus = NERR_Success_;
    LPVOID out_p = out;
    if (!tt_poke_copy(output_arg, &out_p, sizeof(out_p))) { tt_heap_free(out); return ERROR_NOACCESS; }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetValidatePasswordPolicyFree(LPVOID *output_arg)
{
    if (!output_arg) return NERR_Success_;
    if (!tt_mem_writable(output_arg, sizeof(LPVOID))) return ERROR_NOACCESS;
    if (*output_arg) {
        if (!tt_heap_free_checked(*output_arg)) return ERROR_INVALID_PARAMETER;
        *output_arg = nullptr;
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetQueryDisplayInformation(LPCWSTR servername, DWORD level, DWORD index,
    DWORD entries_requested, DWORD prefmaxlen, LPDWORD returned_count, PVOID *sorted_buffer)
{
    if (!returned_count || !sorted_buffer) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(returned_count, sizeof(DWORD)) ||
        !tt_mem_writable(sorted_buffer, sizeof(PVOID))) return ERROR_NOACCESS;
    *returned_count = 0;
    *sorted_buffer = nullptr;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level != 1 && level != 2 && level != 3) return ERR_INVALID_LEVEL_;
    if (entries_requested == 0 || level == 2) return NERR_Success_;

    if (level == 1) {
        std::vector<UserRec> sorted;
        {
            auto &st = net_state();
            tt::SysvScopedLock lk(st.mu);
            st.ensure_init_locked();
            if (!tt::try_vec_grow(sorted, st.users.size())) return ERROR_NOT_ENOUGH_MEMORY;
            for (const auto &u : st.users) {
                UserRec uc;
                if (!u.try_public_copy(&uc)) return ERROR_NOT_ENOUGH_MEMORY;
                sorted.push_back(std::move(uc));
            }
        }
        std::sort(sorted.begin(), sorted.end(), [](const UserRec &a, const UserRec &b) {
            return iless_u16(a.name, b.name);
        });
        if (index >= sorted.size()) return NERR_Success_;
        size_t max_take = std::min((size_t)entries_requested, sorted.size() - index);
        FlatBuf fb;
        size_t take = fit_prefix_count(max_take, sizeof(NET_DISPLAY_USER_), prefmaxlen,
            [&](FlatBuf &f, size_t i) {
                const auto &u = sorted[index + i];
                f.reserve_str(u.name);
                f.reserve_str(u.comment);
                f.reserve_str(u.full_name);
            }, fb);
        if (take == 0) {
            if (fb.overflow) return ERROR_NOT_ENOUGH_MEMORY;
            return NERR_BufTooSmall_;
        }
        if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
        size_t arr_bytes = take * sizeof(NET_DISPLAY_USER_);
        auto *arr = (NET_DISPLAY_USER_ *)fb.take_bytes(arr_bytes, 8);
        for (size_t i = 0; i < take; i++) {
            const auto &u = sorted[index + i];
            arr[i].usri1_name       = fb.put_str(u.name);
            arr[i].usri1_comment    = fb.put_str(u.comment);
            arr[i].usri1_flags      = u.flags;
            arr[i].usri1_full_name  = fb.put_str(u.full_name);
            arr[i].usri1_user_id    = u.rid;
            arr[i].usri1_next_index = (DWORD)(index + i + 1);
        }
        return publish_flat_buf(reinterpret_cast<LPBYTE *>(sorted_buffer), fb.base, returned_count, (DWORD)take, nullptr, 0,
            (index + take < sorted.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_);
    }

    /* level == 3: NET_DISPLAY_GROUP */
    std::vector<GlobalGroupRec> sorted;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        if (!tt::try_vec_grow(sorted, st.groups.size())) return ERROR_NOT_ENOUGH_MEMORY;
        for (const auto &g : st.groups) {
            GlobalGroupRec gc;
            if (!try_copy_u16(gc.name, g.name) || !try_copy_u16(gc.comment, g.comment))
                return ERROR_NOT_ENOUGH_MEMORY;
            gc.rid = g.rid;
            gc.attributes = g.attributes;
            gc.sid = g.sid;
            sorted.push_back(std::move(gc));
        }
    }
    std::sort(sorted.begin(), sorted.end(), [](const GlobalGroupRec &a, const GlobalGroupRec &b) {
        return iless_u16(a.name, b.name);
    });
    if (index >= sorted.size()) return NERR_Success_;
    size_t max_take = std::min((size_t)entries_requested, sorted.size() - index);
    FlatBuf fb;
    size_t take = fit_prefix_count(max_take, sizeof(NET_DISPLAY_GROUP_), prefmaxlen,
        [&](FlatBuf &f, size_t i) {
            f.reserve_str(sorted[index + i].name);
            f.reserve_str(sorted[index + i].comment);
        }, fb);
    if (take == 0) {
        if (fb.overflow) return ERROR_NOT_ENOUGH_MEMORY;
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    size_t arr_bytes = take * sizeof(NET_DISPLAY_GROUP_);
    auto *arr = (NET_DISPLAY_GROUP_ *)fb.take_bytes(arr_bytes, 8);
    for (size_t i = 0; i < take; i++) {
        const auto &g = sorted[index + i];
        arr[i].grpi3_name       = fb.put_str(g.name);
        arr[i].grpi3_comment    = fb.put_str(g.comment);
        arr[i].grpi3_group_id   = g.rid;
        arr[i].grpi3_attributes = g.attributes;
        arr[i].grpi3_next_index = (DWORD)(index + i + 1);
    }
    return publish_flat_buf(reinterpret_cast<LPBYTE *>(sorted_buffer), fb.base, returned_count, (DWORD)take, nullptr, 0,
        (index + take < sorted.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_);
}

static WINAPI DWORD tt_NetGetDisplayInformationIndex(LPCWSTR servername, DWORD level, LPCWSTR prefix, LPDWORD index)
{
    if (!index) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(index, sizeof(DWORD))) return ERROR_NOACCESS;
    *index = 0;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level != 1 && level != 2 && level != 3) return ERR_INVALID_LEVEL_;
    std::u16string pref;
    if (!read_guest_wstr(prefix, pref)) return ERROR_NOACCESS;
    if (level == 2) return NERR_Success_;

    std::vector<std::u16string> names;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        if (level == 1) {
            if (!tt::try_vec_grow(names, st.users.size())) return ERROR_NOT_ENOUGH_MEMORY;
            for (const auto &u : st.users) {
                std::u16string nm;
                if (!try_copy_u16(nm, u.name)) return ERROR_NOT_ENOUGH_MEMORY;
                names.push_back(std::move(nm));
            }
        } else {
            if (!tt::try_vec_grow(names, st.groups.size())) return ERROR_NOT_ENOUGH_MEMORY;
            for (const auto &g : st.groups) {
                std::u16string nm;
                if (!try_copy_u16(nm, g.name)) return ERROR_NOT_ENOUGH_MEMORY;
                names.push_back(std::move(nm));
            }
        }
    }
    std::sort(names.begin(), names.end(), iless_u16);
    DWORD idx = 0;
    for (const auto &n : names) {
        if (!iless_u16(n, pref)) break;
        idx++;
    }
    *index = idx;
    return NERR_Success_;
}

static DWORD pack_group_info(const std::vector<GlobalGroupRec> &list, DWORD level, DWORD prefmaxlen,
    LPBYTE *bufptr, LPDWORD entriesread, LPDWORD totalentries)
{
    size_t elem_sz = 0;
    switch (level) {
    case 0: elem_sz = sizeof(GROUP_INFO_0_); break;
    case 1: elem_sz = sizeof(GROUP_INFO_1_); break;
    case 2: elem_sz = sizeof(GROUP_INFO_2_); break;
    case 3: elem_sz = sizeof(GROUP_INFO_3_); break;
    default: return ERR_INVALID_LEVEL_;
    }
    if (list.empty()) {
        *bufptr = nullptr;
        if (entriesread) *entriesread = 0;
        if (totalentries) *totalentries = 0;
        return NERR_Success_;
    }
    FlatBuf fb;
    size_t take = fit_prefix_count(list.size(), elem_sz, prefmaxlen,
        [&](FlatBuf &f, size_t i) {
            const auto &g = list[i];
            f.reserve_str(g.name);
            if (level >= 1) f.reserve_str(g.comment);
            if (level == 3) f.reserve_blob(tt_sec::sid_len(g.sid.b));
        }, fb);
    if (take == 0) {
        if (fb.overflow) return ERROR_NOT_ENOUGH_MEMORY;
        if (entriesread) *entriesread = 0;
        if (totalentries) *totalentries = (DWORD)list.size();
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    size_t arr_bytes = take * elem_sz;
    BYTE *arr = fb.take_bytes(arr_bytes, 8);
    for (size_t i = 0; i < take; i++) {
        const auto &g = list[i];
        BYTE *ep = arr + i * elem_sz;
        if (level == 0) {
            ((GROUP_INFO_0_ *)ep)->grpi0_name = fb.put_str(g.name);
        } else if (level == 1) {
            auto *d = (GROUP_INFO_1_ *)ep;
            d->grpi1_name    = fb.put_str(g.name);
            d->grpi1_comment = fb.put_str(g.comment);
        } else if (level == 2) {
            auto *d = (GROUP_INFO_2_ *)ep;
            d->grpi2_name       = fb.put_str(g.name);
            d->grpi2_comment    = fb.put_str(g.comment);
            d->grpi2_group_id   = g.rid;
            d->grpi2_attributes = g.attributes;
        } else {
            auto *d = (GROUP_INFO_3_ *)ep;
            d->grpi3_name       = fb.put_str(g.name);
            d->grpi3_comment    = fb.put_str(g.comment);
            d->grpi3_group_sid  = fb.put_blob(g.sid.b, tt_sec::sid_len(g.sid.b));
            d->grpi3_attributes = g.attributes;
        }
    }
    return publish_flat_buf(bufptr, fb.base, entriesread, (DWORD)take, totalentries, (DWORD)list.size(),
        (take < list.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_);
}

static WINAPI DWORD tt_NetGroupEnum(LPCWSTR servername, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, DWORD_PTR *resumehandle)
{
    if (!bufptr || !entriesread) return ERROR_INVALID_PARAMETER;
    if (!totalentries) return 1780 /* RPC_X_NULL_REF_POINTER */;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD_PTR))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level > 2) return ERR_INVALID_LEVEL_;

    std::vector<GlobalGroupRec> all;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        all = st.groups;
    }
    auto key_of = [](const GlobalGroupRec &g) -> const std::u16string & { return g.name; };
    std::sort(all.begin(), all.end(), [&](const GlobalGroupRec &a, const GlobalGroupRec &b) { return iless_u16(a.name, b.name); });
    DWORD_PTR prev_rh = 0;
    if (resumehandle && !tt_peek_copy(&prev_rh, resumehandle, sizeof(prev_rh))) return ERROR_NOACCESS;
    size_t start = resumehandle ? net_resume_start(NET_RESUME_GROUP_, prev_rh, all, key_of) : 0;
    std::vector<GlobalGroupRec> snap;
    if (start < all.size()) snap.assign(all.begin() + start, all.end());
    LPBYTE local_buf = nullptr;
    DWORD local_er = 0, local_tot = 0;
    DWORD r = pack_group_info(snap, level, prefmaxlen, &local_buf, &local_er, &local_tot);
    const std::u16string *last_key = (local_er > 0 && local_er <= snap.size()) ? &snap[local_er - 1].name : nullptr;
    return publish_enum_out(NET_RESUME_GROUP_, r, local_buf, local_er, local_tot, prev_rh, (DWORD)(start + local_er),
        last_key, bufptr, entriesread, totalentries, resumehandle);
}

static WINAPI DWORD tt_NetGroupGetInfo(LPCWSTR servername, LPCWSTR groupname, DWORD level, LPBYTE *bufptr)
{
    if (!groupname) return 2202u /* NERR_BadUsername */;
    if (!bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string gname;
    if (!read_guest_wstr(groupname, gname)) return ERROR_NOACCESS;

    GlobalGroupRec found;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        GlobalGroupRec *g = st.find_group_locked(gname);
        if (!g) return NERR_GroupNotFound_;
        found = *g;
    }
    if (level > 3) return ERR_INVALID_LEVEL_;
    std::vector<GlobalGroupRec> one = { std::move(found) };
    return pack_group_info(one, level, MAX_PREFERRED_LEN_, bufptr, nullptr, nullptr);
}

static WINAPI DWORD tt_NetGroupAddUser(LPCWSTR servername, LPCWSTR groupname, LPCWSTR username)
{
    if (!groupname || !username) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string gname, uname;
    if (!read_guest_wstr(groupname, gname) || !read_guest_wstr(username, uname))
        return ERROR_NOACCESS;

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    GlobalGroupRec *g = st.find_group_locked(gname);
    if (!g) return NERR_GroupNotFound_;
    UserRec *u = st.find_user_locked(uname);
    if (!u) return NERR_UserNotFound_;
    for (const auto &m : g->members) if (ieq_u16(m, u->name)) return NERR_UserInGroup_;
    if (!tt::try_vec_grow(g->members, g->members.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    g->members.push_back(u->name);
    return NERR_Success_;
}

static WINAPI DWORD tt_NetGroupAdd(LPCWSTR servername, DWORD level, LPBYTE buf, LPDWORD parm_err)
{
    if (!poke_parm_err(parm_err, 0)) return ERROR_NOACCESS;
    if (!buf) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level > 3) return ERR_INVALID_LEVEL_;
    GROUP_INFO_0_ g0{};
    if (!tt_probe_peek_copy(&g0, buf, sizeof(g0))) return ERROR_NOACCESS;
    std::u16string gname, cmt;
    if (!g0.grpi0_name || !read_guest_wstr(g0.grpi0_name, gname))
        return g0.grpi0_name ? ERROR_NOACCESS : ERROR_INVALID_NAME;
    if (!valid_account_name(gname, 20)) {
        (void)poke_parm_err(parm_err, 1);
        return ERROR_INVALID_NAME;
    }
    if (level >= 1) {
        GROUP_INFO_1_ g1{};
        if (!tt_probe_peek_copy(&g1, buf, sizeof(g1))) return ERROR_NOACCESS;
        if (!read_guest_wstr(g1.grpi1_comment, cmt)) return ERROR_NOACCESS;
    }
    DWORD attrs = 0;
    if (level == 2) { GROUP_INFO_2_ g2{}; if (!tt_probe_peek_copy(&g2, buf, sizeof(g2))) return ERROR_NOACCESS; attrs = g2.grpi2_attributes; }
    else if (level == 3) { GROUP_INFO_3_ g3{}; if (!tt_probe_peek_copy(&g3, buf, sizeof(g3))) return ERROR_NOACCESS; attrs = g3.grpi3_attributes; }
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    if (st.find_group_locked(gname)) return NERR_GroupExists_;
    GlobalGroupRec rec;
    if (!tt::try_vec_grow(st.groups, st.groups.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    rec.name = std::move(gname);
    rec.comment = std::move(cmt);
    rec.rid = st.next_rid++;
    rec.sid = NetState::domain_rid_sid(rec.rid);
    rec.attributes = attrs ? attrs : 7;
    st.groups.push_back(std::move(rec));
    return NERR_Success_;
}

static WINAPI DWORD tt_NetGroupDel(LPCWSTR servername, LPCWSTR groupname)
{
    if (!groupname) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string gname;
    if (!read_guest_wstr(groupname, gname)) return ERROR_NOACCESS;
    if (gname.empty()) return NERR_GroupNotFound_;
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    for (auto it = st.groups.begin(); it != st.groups.end(); ++it) {
        if (ieq_u16(it->name, gname)) {
            if (it->rid == 513) return ERROR_ACCESS_DENIED;
            st.groups.erase(it);
            return NERR_Success_;
        }
    }
    return NERR_GroupNotFound_;
}

static WINAPI DWORD tt_NetGroupDelUser(LPCWSTR servername, LPCWSTR groupname, LPCWSTR username)
{
    if (!groupname || !username) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string gname, uname;
    if (!read_guest_wstr(groupname, gname) || !read_guest_wstr(username, uname))
        return ERROR_NOACCESS;
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    GlobalGroupRec *g = st.find_group_locked(gname);
    if (!g) return NERR_GroupNotFound_;
    for (auto it = g->members.begin(); it != g->members.end(); ++it) {
        if (ieq_u16(*it, uname)) {
            g->members.erase(it);
            return NERR_Success_;
        }
    }
    return tt_netapi::NERR_UserNotInGroup_;
}

static WINAPI DWORD tt_NetGroupGetUsers(LPCWSTR servername, LPCWSTR groupname, DWORD level,
    LPBYTE *bufptr, DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, DWORD_PTR *resumehandle)
{
    if (!groupname || !bufptr || !entriesread || !totalentries) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD_PTR))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level != 0 && level != 1) return ERR_INVALID_LEVEL_;
    std::u16string gname;
    if (!read_guest_wstr(groupname, gname)) return ERROR_NOACCESS;

    std::vector<std::u16string> all;
    DWORD attrs = 7;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        GlobalGroupRec *g = st.find_group_locked(gname);
        if (!g) return NERR_GroupNotFound_;
        attrs = g->attributes;
        all = g->members;
    }
    auto key_of = [](const std::u16string &s) -> const std::u16string & { return s; };
    std::sort(all.begin(), all.end(), iless_u16);
    DWORD_PTR prev_rh = resumehandle ? *resumehandle : 0;
    size_t start = resumehandle ? net_resume_start(NET_RESUME_GROUP_USERS_, prev_rh, all, key_of) : 0;
    std::vector<std::u16string> snap;
    if (start < all.size()) snap.assign(all.begin() + start, all.end());
    if (snap.empty()) {
        if (resumehandle) { net_resume_drop(NET_RESUME_GROUP_USERS_, prev_rh); *resumehandle = 0; }
        return NERR_Success_;
    }
    size_t elem_sz = (level == 0) ? sizeof(GROUP_USERS_INFO_0_) : sizeof(GROUP_USERS_INFO_1_);
    FlatBuf fb;
    size_t take = fit_prefix_count(snap.size(), elem_sz, prefmaxlen,
        [&](FlatBuf &f, size_t i) { f.reserve_str(snap[i]); }, fb);
    if (take == 0) {
        if (fb.overflow) return ERROR_NOT_ENOUGH_MEMORY;
        *totalentries = (DWORD)snap.size();
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    BYTE *arr = fb.take_bytes(take * elem_sz, 8);
    for (size_t i = 0; i < take; i++) {
        if (level == 0) {
            ((GROUP_USERS_INFO_0_ *)arr)[i].grui0_name = fb.put_str(snap[i]);
        } else {
            ((GROUP_USERS_INFO_1_ *)arr)[i].grui1_name = fb.put_str(snap[i]);
            ((GROUP_USERS_INFO_1_ *)arr)[i].grui1_attributes = attrs;
        }
    }
    DWORD r = (take < snap.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_;
    const std::u16string *last_key = (take < snap.size() && take > 0) ? &snap[take - 1] : nullptr;
    return publish_enum_out(NET_RESUME_GROUP_USERS_, r, fb.base, (DWORD)take, (DWORD)snap.size(),
        prev_rh, (DWORD)(start + take), last_key, bufptr, entriesread, totalentries, resumehandle);
}

static WINAPI DWORD tt_NetGroupSetInfo(LPCWSTR servername, LPCWSTR groupname, DWORD level, LPBYTE buf, LPDWORD parm_err)
{
    if (!poke_parm_err(parm_err, 0)) return ERROR_NOACCESS;
    if (!groupname || !buf) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string gname;
    if (!read_guest_wstr(groupname, gname)) return ERROR_NOACCESS;

    DWORD parse_err = NERR_Success_;
    std::u16string nn, cmt;
    DWORD attr_val = 0;
    if (level == 0) {
        GROUP_INFO_0_ g0{};
        if (!tt_probe_peek_copy(&g0, buf, sizeof(g0))) {
            parse_err = ERROR_NOACCESS;
        } else {
            if (!g0.grpi0_name || !read_guest_wstr(g0.grpi0_name, nn))
                parse_err = g0.grpi0_name ? (DWORD)ERROR_NOACCESS : (DWORD)ERROR_INVALID_NAME;
            else if (!valid_account_name(nn, 20))
                parse_err = ERROR_INVALID_NAME;
        }
    } else if (level == 1 || level == 2) {
        GROUP_INFO_1_ g1{};
        if (!tt_probe_peek_copy(&g1, buf, sizeof(g1))) {
            parse_err = ERROR_NOACCESS;
        } else if (!read_guest_wstr(g1.grpi1_comment, cmt)) {
            parse_err = ERROR_NOACCESS;
        } else if (level == 2) {
            GROUP_INFO_2_ g2{};
            if (!tt_probe_peek_copy(&g2, buf, sizeof(g2))) parse_err = ERROR_NOACCESS;
            else attr_val = g2.grpi2_attributes;
        }
    } else if (level == 1002) {
        LPWSTR p = nullptr;
        if (!tt_probe_peek_copy(&p, buf, sizeof(p))) {
            parse_err = ERROR_NOACCESS;
        } else if (!read_guest_wstr(p, cmt)) {
            parse_err = ERROR_NOACCESS;
        }
    } else if (level == 1005) {
        if (!tt_probe_peek_copy(&attr_val, buf, sizeof(attr_val))) parse_err = ERROR_NOACCESS;
    } else {
        parse_err = ERR_INVALID_LEVEL_;
    }

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    GlobalGroupRec *g = st.find_group_locked(gname);
    if (!g) return NERR_GroupNotFound_;
    if (parse_err != NERR_Success_) return parse_err;

    if (level == 0) {
        if (!ieq_u16(nn, g->name) && st.find_group_locked(nn)) return NERR_GroupExists_;
        g->name = std::move(nn);
        return NERR_Success_;
    }
    if (level == 1 || level == 2) {
        g->comment = std::move(cmt);
        if (level == 2) g->attributes = attr_val;
        return NERR_Success_;
    }
    if (level == 1002) {
        g->comment = std::move(cmt);
        return NERR_Success_;
    }
    g->attributes = attr_val;
    return NERR_Success_;
}

static WINAPI DWORD tt_NetGroupSetUsers(LPCWSTR servername, LPCWSTR groupname, DWORD level, LPBYTE buf, DWORD totalentries)
{
    if (!groupname) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level != 0 && level != 1) return ERR_INVALID_LEVEL_;
    if (totalentries > 0 && !buf) return ERROR_INVALID_PARAMETER;
    std::u16string gname;
    if (!read_guest_wstr(groupname, gname)) return ERROR_NOACCESS;

    size_t elem_sz = (level == 0) ? sizeof(GROUP_USERS_INFO_0_) : sizeof(GROUP_USERS_INFO_1_);
    size_t arr_bytes = 0, vec_bytes = 0;
    if (totalentries > 0) {
        if (!tt::checked_mul((size_t)totalentries, elem_sz, &arr_bytes))
            return ERROR_INVALID_PARAMETER;
        if (!tt_mem_readable(buf, arr_bytes)) return ERROR_NOACCESS;
        if (!tt::checked_mul((size_t)totalentries, sizeof(std::u16string), &vec_bytes) ||
            !tt::try_alloc_probe(vec_bytes))
            return ERROR_NOT_ENOUGH_MEMORY;
    }
    std::vector<std::u16string> members;
    members.reserve(totalentries);
    for (DWORD i = 0; i < totalentries; i++) {
        LPWSTR un = nullptr;
        if (level == 0) {
            GROUP_USERS_INFO_0_ item{};
            if (!tt_probe_peek_copy(&item, buf + (size_t)i * sizeof(GROUP_USERS_INFO_0_), sizeof(item)))
                return ERROR_NOACCESS;
            un = item.grui0_name;
        } else {
            GROUP_USERS_INFO_1_ item{};
            if (!tt_probe_peek_copy(&item, buf + (size_t)i * sizeof(GROUP_USERS_INFO_1_), sizeof(item)))
                return ERROR_NOACCESS;
            un = item.grui1_name;
        }
        std::u16string s;
        if (!un || !read_guest_wstr(un, s))
            return un ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
        members.push_back(std::move(s));
    }

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    GlobalGroupRec *g = st.find_group_locked(gname);
    if (!g) return NERR_GroupNotFound_;
    std::vector<std::u16string> canonical;
    if (!tt::try_vec_grow(canonical, members.size())) return ERROR_NOT_ENOUGH_MEMORY;
    for (const auto &m : members) {
        UserRec *u = st.find_user_locked(m);
        if (!u) return NERR_UserNotFound_;
        bool dup = false;
        for (const auto &c : canonical) if (ieq_u16(c, u->name)) { dup = true; break; }
        if (!dup) {
            std::u16string copy;
            if (!tt::try_str_reserve(copy, u->name.size())) return ERROR_NOT_ENOUGH_MEMORY;
            copy = u->name;
            canonical.push_back(std::move(copy));
        }
    }
    g->members = std::move(canonical);
    return NERR_Success_;
}

static DWORD pack_local_group_info(const std::vector<LocalGroupRec> &list, DWORD level, DWORD prefmaxlen,
    LPBYTE *bufptr, LPDWORD entriesread, LPDWORD totalentries)
{
    if (level != 0 && level != 1) return ERR_INVALID_LEVEL_;
    if (list.empty()) {
        *bufptr = nullptr;
        if (entriesread) *entriesread = 0;
        if (totalentries) *totalentries = 0;
        return NERR_Success_;
    }
    size_t elem_sz = (level == 0) ? sizeof(LOCALGROUP_INFO_0_) : sizeof(LOCALGROUP_INFO_1_);
    FlatBuf fb;
    size_t take = fit_prefix_count(list.size(), elem_sz, prefmaxlen,
        [&](FlatBuf &f, size_t i) {
            f.reserve_str(list[i].name);
            if (level == 1) f.reserve_str(list[i].comment);
        }, fb);
    if (take == 0) {
        if (fb.overflow) return ERROR_NOT_ENOUGH_MEMORY;
        if (entriesread) *entriesread = 0;
        if (totalentries) *totalentries = (DWORD)list.size();
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    size_t arr_bytes = take * elem_sz;
    BYTE *arr = fb.take_bytes(arr_bytes, 8);
    for (size_t i = 0; i < take; i++) {
        if (level == 0) {
            ((LOCALGROUP_INFO_0_ *)arr)[i].lgrpi0_name = fb.put_str(list[i].name);
        } else {
            ((LOCALGROUP_INFO_1_ *)arr)[i].lgrpi1_name    = fb.put_str(list[i].name);
            ((LOCALGROUP_INFO_1_ *)arr)[i].lgrpi1_comment = fb.put_str(list[i].comment);
        }
    }
    return publish_flat_buf(bufptr, fb.base, entriesread, (DWORD)take, totalentries, (DWORD)list.size(),
        (take < list.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_);
}

static WINAPI DWORD tt_NetLocalGroupEnum(LPCWSTR servername, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, DWORD_PTR *resumehandle)
{
    if (!bufptr || !entriesread) return ERROR_INVALID_PARAMETER;
    if (!totalentries) return 1780 /* RPC_X_NULL_REF_POINTER */;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD_PTR))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level != 0 && level != 1) return ERR_INVALID_LEVEL_;

    std::vector<LocalGroupRec> all;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        all = st.local_groups;
    }
    auto key_of = [](const LocalGroupRec &g) -> const std::u16string & { return g.name; };
    std::sort(all.begin(), all.end(), [&](const LocalGroupRec &a, const LocalGroupRec &b) { return iless_u16(a.name, b.name); });
    DWORD_PTR prev_rh = 0;
    if (resumehandle && !tt_peek_copy(&prev_rh, resumehandle, sizeof(prev_rh))) return ERROR_NOACCESS;
    size_t start = resumehandle ? net_resume_start(NET_RESUME_LGROUP_, prev_rh, all, key_of) : 0;
    std::vector<LocalGroupRec> snap;
    if (start < all.size()) snap.assign(all.begin() + start, all.end());
    LPBYTE local_buf = nullptr;
    DWORD local_er = 0, local_tot = 0;
    DWORD r = pack_local_group_info(snap, level, prefmaxlen, &local_buf, &local_er, &local_tot);
    const std::u16string *last_key = (local_er > 0 && local_er <= snap.size()) ? &snap[local_er - 1].name : nullptr;
    return publish_enum_out(NET_RESUME_LGROUP_, r, local_buf, local_er, local_tot, prev_rh, (DWORD)(start + local_er),
        last_key, bufptr, entriesread, totalentries, resumehandle);
}

static WINAPI DWORD tt_NetLocalGroupGetInfo(LPCWSTR servername, LPCWSTR groupname, DWORD level, LPBYTE *bufptr)
{
    if (!groupname || !bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level != 0 && level != 1) return ERR_INVALID_LEVEL_;
    std::u16string gname;
    if (!read_guest_wstr(groupname, gname)) return ERROR_NOACCESS;

    LocalGroupRec found;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        LocalGroupRec *g = st.find_local_group_locked(gname);
        if (!g) return NERR_GroupNotFound_;
        found = *g;
    }
    std::vector<LocalGroupRec> one = { std::move(found) };
    return pack_local_group_info(one, level, MAX_PREFERRED_LEN_, bufptr, nullptr, nullptr);
}

static WINAPI DWORD tt_NetLocalGroupSetInfo(LPCWSTR servername, LPCWSTR groupname, DWORD level,
    LPBYTE buf, LPDWORD parm_err)
{
    if (!poke_parm_err(parm_err, 0)) return ERROR_NOACCESS;
    if (!groupname || !buf) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string gname;
    if (!read_guest_wstr(groupname, gname)) return ERROR_NOACCESS;

    std::u16string new_name, new_comment;
    bool set_name = false, set_comment = false;
    if (level == 0) {
        LOCALGROUP_INFO_0_ in{};
        if (!tt_probe_peek_copy(&in, buf, sizeof(in))) return ERROR_NOACCESS;
        if (!read_guest_wstr(in.lgrpi0_name, new_name)) return ERROR_NOACCESS;
        set_name = true;
    } else if (level == 1) {
        LOCALGROUP_INFO_1_ in{};
        if (!tt_probe_peek_copy(&in, buf, sizeof(in))) return ERROR_NOACCESS;
        if (!read_guest_wstr(in.lgrpi1_name, new_name) ||
            !read_guest_wstr(in.lgrpi1_comment, new_comment)) return ERROR_NOACCESS;
        set_name = !new_name.empty();
        set_comment = true;
    } else if (level == 1002) {
        LOCALGROUP_INFO_1002_ in{};
        if (!tt_probe_peek_copy(&in, buf, sizeof(in))) return ERROR_NOACCESS;
        if (!read_guest_wstr(in.lgrpi1002_comment, new_comment))
            return ERROR_NOACCESS;
        set_comment = true;
    } else {
        return ERR_INVALID_LEVEL_;
    }

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    LocalGroupRec *g = st.find_local_group_locked(gname);
    if (!g) return NERR_GroupNotFound_;
    if (set_name) {
        if (!valid_account_name(new_name, 256)) { lk.unlock(); (void)poke_parm_err(parm_err, 1); return ERROR_INVALID_NAME; }
        if (!ieq_u16(new_name, g->name) && st.find_local_group_locked(new_name)) return ERR_ALIAS_EXISTS_;
        g->name = std::move(new_name);
    }
    if (set_comment) g->comment = std::move(new_comment);
    return NERR_Success_;
}

static WINAPI DWORD tt_NetLocalGroupAdd(LPCWSTR servername, DWORD level, LPBYTE buf, LPDWORD parm_err)
{
    if (!poke_parm_err(parm_err, 0)) return ERROR_NOACCESS;
    if (!buf) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level != 0 && level != 1) return ERR_INVALID_LEVEL_;

    LocalGroupRec rec;
    if (level == 0) {
        LOCALGROUP_INFO_0_ in{};
        if (!tt_probe_peek_copy(&in, buf, sizeof(in))) return ERROR_NOACCESS;
        if (!read_guest_wstr(in.lgrpi0_name, rec.name)) return ERROR_NOACCESS;
    } else {
        LOCALGROUP_INFO_1_ in{};
        if (!tt_probe_peek_copy(&in, buf, sizeof(in))) return ERROR_NOACCESS;
        if (!read_guest_wstr(in.lgrpi1_name, rec.name) ||
            !read_guest_wstr(in.lgrpi1_comment, rec.comment))
            return ERROR_NOACCESS;
    }
    if (!valid_account_name(rec.name, 256)) {
        (void)poke_parm_err(parm_err, 1);
        return ERROR_INVALID_NAME;
    }

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    if (st.find_local_group_locked(rec.name)) return ERR_ALIAS_EXISTS_;
    if (!tt::try_vec_grow(st.local_groups, st.local_groups.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    rec.rid = st.next_rid++;
    rec.sid = NetState::domain_rid_sid(rec.rid);
    st.local_groups.push_back(std::move(rec));
    return NERR_Success_;
}

static WINAPI DWORD tt_NetLocalGroupDel(LPCWSTR servername, LPCWSTR groupname)
{
    if (!groupname) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string gname;
    if (!read_guest_wstr(groupname, gname)) return ERROR_NOACCESS;

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    for (auto it = st.local_groups.begin(); it != st.local_groups.end(); ++it) {
        if (ieq_u16(it->name, gname)) {
            if (it->builtin) return ERROR_ACCESS_DENIED;
            st.local_groups.erase(it);
            return NERR_Success_;
        }
    }
    return NERR_GroupNotFound_;
}

static bool copy_guest_sid(const void *src, tt_sec::sid_buf &out)
{
    if (!src || !tt_mem_readable(src, 8)) return false;
    BYTE rev = ((const BYTE *)src)[0];
    BYTE sub = ((const BYTE *)src)[1];
    if (rev != 1 || sub > 15) return false;
    size_t len = 8u + 4u * sub;
    if (!tt_mem_readable(src, len)) return false;
    memset(out.b, 0, sizeof(out.b));
    memcpy(out.b, src, len);
    return tt_sec::sid_valid(out.b);
}

static WINAPI DWORD tt_NetLocalGroupGetMembers(LPCWSTR servername, LPCWSTR localgroupname,
    DWORD level, LPBYTE *bufptr, DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries,
    DWORD_PTR *resumehandle)
{
    if (!localgroupname || !bufptr || !entriesread || !totalentries) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD_PTR))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level > 3) return ERR_INVALID_LEVEL_;
    std::u16string gname;
    if (!read_guest_wstr(localgroupname, gname)) return ERROR_NOACCESS;

    struct MemberItem {
        tt_sec::sid_buf sid;
        DWORD usage;
        std::u16string name;
        std::u16string dom_name;
        std::u16string key;
    };
    std::u16string comp = local_computer_u16();
    std::vector<MemberItem> all_items;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        LocalGroupRec *g = st.find_local_group_locked(gname);
        if (!g) return NERR_GroupNotFound_;
        if (!tt::try_vec_grow(all_items, g->members.size())) return ERROR_NOT_ENOUGH_MEMORY;
        for (size_t i = 0; i < g->members.size(); i++) {
            MemberItem mi{};
            mi.sid = g->members[i];
            if (!st.describe_sid_locked(mi.sid, comp, mi.name, mi.dom_name, mi.usage))
                return ERROR_NOT_ENOUGH_MEMORY;
            all_items.push_back(std::move(mi));
        }
    }
    for (auto &mi : all_items) mi.key = sid_hex_key(mi.sid);
    auto key_of = [](const MemberItem &m) -> const std::u16string & { return m.key; };
    std::sort(all_items.begin(), all_items.end(), [&](const MemberItem &a, const MemberItem &b) { return iless_u16(a.key, b.key); });
    DWORD_PTR prev_rh = resumehandle ? *resumehandle : 0;
    size_t start = resumehandle ? net_resume_start(NET_RESUME_LG_MEMBERS_, prev_rh, all_items, key_of) : 0;
    std::vector<MemberItem> items;
    if (start < all_items.size()) items.assign(all_items.begin() + start, all_items.end());
    if (items.empty()) {
        if (resumehandle) { net_resume_drop(NET_RESUME_LG_MEMBERS_, prev_rh); *resumehandle = 0; }
        return NERR_Success_;
    }

    size_t elem_sz = (level == 0) ? sizeof(LOCALGROUP_MEMBERS_INFO_0_)
                   : (level == 1) ? sizeof(LOCALGROUP_MEMBERS_INFO_1_)
                   : (level == 2) ? sizeof(LOCALGROUP_MEMBERS_INFO_2_)
                                  : sizeof(LOCALGROUP_MEMBERS_INFO_3_);
    FlatBuf fb;
    size_t take = fit_prefix_count(items.size(), elem_sz, prefmaxlen,
        [&](FlatBuf &f, size_t i) {
            const auto &mi = items[i];
            if (level <= 2) f.reserve_blob(tt_sec::sid_len(mi.sid.b));
            if (level == 1) f.reserve_str(mi.name);
            if (level == 2 || level == 3) f.reserve_str(mi.dom_name);
        }, fb);
    if (take == 0) {
        if (fb.overflow) return ERROR_NOT_ENOUGH_MEMORY;
        *totalentries = (DWORD)items.size();
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    size_t arr_bytes = take * elem_sz;
    BYTE *arr = fb.take_bytes(arr_bytes, 8);
    for (size_t i = 0; i < take; i++) {
        const auto &mi = items[i];
        BYTE *ep = arr + i * elem_sz;
        DWORD slen = tt_sec::sid_len(mi.sid.b);
        if (level == 0) {
            ((LOCALGROUP_MEMBERS_INFO_0_ *)ep)->lgrmi0_sid = fb.put_blob(mi.sid.b, slen);
        } else if (level == 1) {
            auto *d = (LOCALGROUP_MEMBERS_INFO_1_ *)ep;
            d->lgrmi1_sid      = fb.put_blob(mi.sid.b, slen);
            d->lgrmi1_sidusage = mi.usage;
            d->lgrmi1_name     = fb.put_str(mi.name);
        } else if (level == 2) {
            auto *d = (LOCALGROUP_MEMBERS_INFO_2_ *)ep;
            d->lgrmi2_sid           = fb.put_blob(mi.sid.b, slen);
            d->lgrmi2_sidusage      = mi.usage;
            d->lgrmi2_domainandname = fb.put_str(mi.dom_name);
        } else {
            ((LOCALGROUP_MEMBERS_INFO_3_ *)ep)->lgrmi3_domainandname = fb.put_str(mi.dom_name);
        }
    }
    DWORD r = (take < items.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_;
    const std::u16string *last_key = (take < items.size() && take > 0) ? &items[take - 1].key : nullptr;
    return publish_enum_out(NET_RESUME_LG_MEMBERS_, r, fb.base, (DWORD)take, (DWORD)items.size(),
        prev_rh, (DWORD)(start + take), last_key, bufptr, entriesread, totalentries, resumehandle);
}

static WINAPI DWORD tt_NetLocalGroupAddMember(LPCWSTR servername, LPCWSTR groupname, void *membersid)
{
    if (!groupname || !membersid) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string gname;
    if (!read_guest_wstr(groupname, gname)) return ERROR_NOACCESS;
    tt_sec::sid_buf sid{};
    if (!copy_guest_sid(membersid, sid)) return ERROR_INVALID_SID;

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    LocalGroupRec *g = st.find_local_group_locked(gname);
    if (!g) return NERR_GroupNotFound_;
    for (const auto &m : g->members) if (tt_sec::sid_eq(m.b, sid.b)) return ERR_MEMBER_IN_ALIAS_;
    if (!tt::try_vec_grow(g->members, g->members.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    g->members.push_back(sid);
    return NERR_Success_;
}

static WINAPI DWORD tt_NetLocalGroupDelMember(LPCWSTR servername, LPCWSTR groupname, void *membersid)
{
    if (!groupname || !membersid) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string gname;
    if (!read_guest_wstr(groupname, gname)) return ERROR_NOACCESS;
    tt_sec::sid_buf sid{};
    if (!copy_guest_sid(membersid, sid)) return ERROR_INVALID_SID;

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    LocalGroupRec *g = st.find_local_group_locked(gname);
    if (!g) return NERR_GroupNotFound_;
    for (auto it = g->members.begin(); it != g->members.end(); ++it) {
        if (tt_sec::sid_eq(it->b, sid.b)) {
            g->members.erase(it);
            return NERR_Success_;
        }
    }
    return ERR_MEMBER_NOT_IN_ALIAS_;
}

struct StagedMemberInputs {
    std::vector<tt_sec::sid_buf> sids;
    std::vector<std::u16string> names;
    DWORD err = NERR_Success_;
};

static void stage_member_inputs(DWORD level, LPBYTE buf, DWORD totalentries, StagedMemberInputs &in)
{
    in.sids.clear();
    in.names.clear();
    in.err = NERR_Success_;
    if (totalentries == 0) return;
    if (!buf) { in.err = ERROR_INVALID_PARAMETER; return; }
    if (level != 0 && level != 3) { in.err = ERR_INVALID_LEVEL_; return; }
    size_t elem_sz = (level == 0) ? sizeof(LOCALGROUP_MEMBERS_INFO_0_) : sizeof(LOCALGROUP_MEMBERS_INFO_3_);
    size_t bytes = 0, vec_bytes = 0;
    if (!tt::checked_mul((size_t)totalentries, elem_sz, &bytes)) { in.err = ERROR_INVALID_PARAMETER; return; }
    if (!tt_mem_readable(buf, bytes)) { in.err = ERROR_NOACCESS; return; }
    size_t item_sz = (level == 0) ? sizeof(tt_sec::sid_buf) : sizeof(std::u16string);
    if (!tt::checked_mul((size_t)totalentries, item_sz, &vec_bytes) || !tt::try_alloc_probe(vec_bytes)) {
        in.err = ERROR_NOT_ENOUGH_MEMORY;
        return;
    }

    if (level == 0) {
        in.sids.reserve(totalentries);
        for (DWORD i = 0; i < totalentries; i++) {
            LOCALGROUP_MEMBERS_INFO_0_ item{};
            if (!tt_probe_peek_copy(&item, buf + (size_t)i * sizeof(LOCALGROUP_MEMBERS_INFO_0_), sizeof(item))) {
                in.err = ERROR_NOACCESS;
                return;
            }
            tt_sec::sid_buf sid{};
            if (!copy_guest_sid(item.lgrmi0_sid, sid)) { in.err = ERR_NO_SUCH_MEMBER_; return; }
            in.sids.push_back(sid);
        }
    } else {
        in.names.reserve(totalentries);
        for (DWORD i = 0; i < totalentries; i++) {
            LOCALGROUP_MEMBERS_INFO_3_ item{};
            if (!tt_probe_peek_copy(&item, buf + (size_t)i * sizeof(LOCALGROUP_MEMBERS_INFO_3_), sizeof(item))) {
                in.err = ERROR_NOACCESS;
                return;
            }
            LPCWSTR nm = item.lgrmi3_domainandname;
            std::u16string s;
            if (!nm || !read_guest_wstr(nm, s) || s.empty()) { in.err = ERR_NO_SUCH_MEMBER_; return; }
            in.names.push_back(std::move(s));
        }
    }
}

static DWORD resolve_staged_member_sids_locked(NetState &st, DWORD level, const StagedMemberInputs &in,
    std::vector<tt_sec::sid_buf> &out)
{
    if (in.err != NERR_Success_) return in.err;
    if (level == 0) {
        if (!tt::try_vec_grow(out, in.sids.size())) return ERROR_NOT_ENOUGH_MEMORY;
        out.assign(in.sids.begin(), in.sids.end());
        return NERR_Success_;
    }
    out.clear();
    if (!tt::try_vec_grow(out, in.names.size())) return ERROR_NOT_ENOUGH_MEMORY;
    for (const auto &s : in.names) {
        tt_sec::sid_buf sid{};
        if (!st.resolve_name_to_sid_locked(s, sid)) return ERR_NO_SUCH_MEMBER_;
        out.push_back(sid);
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetLocalGroupAddMembers(LPCWSTR servername, LPCWSTR groupname, DWORD level,
    LPBYTE buf, DWORD totalentries)
{
    if (!groupname) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string gname;
    if (!read_guest_wstr(groupname, gname)) return ERROR_NOACCESS;
    StagedMemberInputs staged;
    stage_member_inputs(level, buf, totalentries, staged);

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    LocalGroupRec *g = st.find_local_group_locked(gname);
    if (!g) return NERR_GroupNotFound_;
    std::vector<tt_sec::sid_buf> to_add;
    DWORD pr = resolve_staged_member_sids_locked(st, level, staged, to_add);
    if (pr != NERR_Success_) return pr;
    for (size_t i = 0; i < to_add.size(); i++) {
        for (size_t j = 0; j < i; j++)
            if (tt_sec::sid_eq(to_add[i].b, to_add[j].b)) return ERR_MEMBER_IN_ALIAS_;
        for (const auto &m : g->members)
            if (tt_sec::sid_eq(m.b, to_add[i].b)) return ERR_MEMBER_IN_ALIAS_;
    }
    size_t need_m = 0;
    if (!tt::checked_add(g->members.size(), to_add.size(), &need_m) ||
        !tt::try_vec_grow(g->members, need_m))
        return ERROR_NOT_ENOUGH_MEMORY;
    for (const auto &s : to_add) g->members.push_back(s);
    return NERR_Success_;
}

static WINAPI DWORD tt_NetLocalGroupDelMembers(LPCWSTR servername, LPCWSTR groupname, DWORD level,
    LPBYTE buf, DWORD totalentries)
{
    if (!groupname) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string gname;
    if (!read_guest_wstr(groupname, gname)) return ERROR_NOACCESS;
    StagedMemberInputs staged;
    stage_member_inputs(level, buf, totalentries, staged);

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    LocalGroupRec *g = st.find_local_group_locked(gname);
    if (!g) return NERR_GroupNotFound_;
    std::vector<tt_sec::sid_buf> to_del;
    DWORD pr = resolve_staged_member_sids_locked(st, level, staged, to_del);
    if (pr != NERR_Success_) return pr;
    for (const auto &s : to_del) {
        bool found = false;
        for (const auto &m : g->members) if (tt_sec::sid_eq(m.b, s.b)) { found = true; break; }
        if (!found) return ERR_MEMBER_NOT_IN_ALIAS_;
    }
    for (const auto &s : to_del) {
        g->members.erase(std::remove_if(g->members.begin(), g->members.end(),
            [&](const tt_sec::sid_buf &m) { return tt_sec::sid_eq(m.b, s.b); }), g->members.end());
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetLocalGroupSetMembers(LPCWSTR servername, LPCWSTR groupname, DWORD level,
    LPBYTE buf, DWORD totalentries)
{
    if (!groupname) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string gname;
    if (!read_guest_wstr(groupname, gname)) return ERROR_NOACCESS;
    StagedMemberInputs staged;
    stage_member_inputs(level, buf, totalentries, staged);

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    LocalGroupRec *g = st.find_local_group_locked(gname);
    if (!g) return NERR_GroupNotFound_;
    std::vector<tt_sec::sid_buf> replacement, dedup;
    DWORD pr = resolve_staged_member_sids_locked(st, level, staged, replacement);
    if (pr != NERR_Success_) return pr;
    if (!tt::try_vec_grow(dedup, replacement.size())) return ERROR_NOT_ENOUGH_MEMORY;
    for (const auto &s : replacement) {
        bool dup = false;
        for (const auto &d : dedup) if (tt_sec::sid_eq(d.b, s.b)) { dup = true; break; }
        if (!dup) dedup.push_back(s);
    }
    g->members = std::move(dedup);
    return NERR_Success_;
}

/* ============================================================================
 * 5. Domain / DC, WebDAV, Schedule, NetBIOS, Internal Helpers
 * ============================================================================ */

static WINAPI DWORD tt_DsGetDcNameW(LPCWSTR computer, LPCWSTR domain, void *domain_guid,
    LPCWSTR site, ULONG flags, void **dc_info)
{
    (void)domain_guid; (void)flags;
    if (!dc_info) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(dc_info, sizeof(void *))) return ERROR_NOACCESS;
    *dc_info = nullptr;
    std::u16string comp, tmp;
    if (!read_guest_wstr(computer, comp) || !read_guest_wstr(domain, tmp) ||
        !read_guest_wstr(site, tmp)) return ERROR_NOACCESS;
    DWORD err = 0;
    if (!comp.empty() && !is_local_server(computer, &err)) {
        tt_set_last_error(53u /* ERROR_BAD_NETPATH */);
        return ERR_RPC_S_SERVER_UNAVAIL_;
    }
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsGetDcNameA(LPCSTR computer, LPCSTR domain, void *domain_guid,
    LPCSTR site, ULONG flags, void **dc_info)
{
    (void)domain_guid; (void)flags;
    if (!dc_info) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(dc_info, sizeof(void *))) return ERROR_NOACCESS;
    *dc_info = nullptr;
    std::string comp, tmp;
    if (!read_guest_astr(computer, comp) || !read_guest_astr(domain, tmp) ||
        !read_guest_astr(site, tmp)) return ERROR_NOACCESS;
    if (!comp.empty()) {
        std::u16string comp_w = tt_acp_to_u16(comp);
        DWORD err = 0;
        if (!is_local_server(reinterpret_cast<LPCWSTR>(comp_w.c_str()), &err)) {
            tt_set_last_error(53u /* ERROR_BAD_NETPATH */);
            return ERR_RPC_S_SERVER_UNAVAIL_;
        }
    }
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsGetSiteNameW(LPCWSTR computer, LPWSTR *site_name)
{
    if (!site_name) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(site_name, sizeof(LPWSTR))) return ERROR_NOACCESS;
    *site_name = nullptr;
    std::u16string comp;
    if (!read_guest_wstr(computer, comp)) return ERROR_NOACCESS;
    DWORD err = 0;
    if (!comp.empty() && !is_local_server(computer, &err)) {
        tt_set_last_error(53u /* ERROR_BAD_NETPATH */);
        return ERR_RPC_S_SERVER_UNAVAIL_;
    }
    return ERR_NO_SITENAME_;
}

static WINAPI DWORD tt_DsGetSiteNameA(LPCSTR computer, LPSTR *site_name)
{
    if (!site_name) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(site_name, sizeof(LPSTR))) return ERROR_NOACCESS;
    *site_name = nullptr;
    std::string comp;
    if (!read_guest_astr(computer, comp)) return ERROR_NOACCESS;
    if (!comp.empty()) {
        std::u16string comp_w = tt_acp_to_u16(comp);
        DWORD err = 0;
        if (!is_local_server(reinterpret_cast<LPCWSTR>(comp_w.c_str()), &err)) {
            tt_set_last_error(53u /* ERROR_BAD_NETPATH */);
            return ERR_RPC_S_SERVER_UNAVAIL_;
        }
    }
    return ERR_NO_SITENAME_;
}

static WINAPI DWORD tt_DsEnumerateDomainTrustsW(LPWSTR server, ULONG flags, void **domains, PULONG count)
{
    if ((flags & ~0x3Fu) != 0 || (flags == 0 && (!domains || !count || server != nullptr)))
        return 1004u /* ERROR_INVALID_FLAGS */;
    if (!domains || !count) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(domains, sizeof(void *)) || !tt_mem_writable(count, sizeof(ULONG))) return ERROR_NOACCESS;
    *domains = nullptr;
    *count = 0;
    std::u16string srv;
    if (!read_guest_wstr(server, srv)) return ERROR_NOACCESS;
    DWORD err = 0;
    if (!srv.empty() && !is_local_server(server, &err)) {
        tt_set_last_error(53u /* ERROR_BAD_NETPATH */);
        return ERR_RPC_S_SERVER_UNAVAIL_;
    }
    if (server != nullptr) return ERR_RPC_S_SERVER_UNAVAIL_;
    return ERR_NO_LOGON_SERVERS_;
}

static WINAPI DWORD tt_DsEnumerateDomainTrustsA(LPSTR server, ULONG flags, void **domains, PULONG count)
{
    if ((flags & ~0x3Fu) != 0 || (flags == 0 && (!domains || !count || server != nullptr)))
        return 1004u /* ERROR_INVALID_FLAGS */;
    if (!domains || !count) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(domains, sizeof(void *)) || !tt_mem_writable(count, sizeof(ULONG))) return ERROR_NOACCESS;
    *domains = nullptr;
    *count = 0;
    std::string srv;
    if (!read_guest_astr(server, srv)) return ERROR_NOACCESS;
    if (!srv.empty()) {
        std::u16string srv_w = tt_acp_to_u16(srv);
        DWORD err = 0;
        if (!is_local_server(reinterpret_cast<LPCWSTR>(srv_w.c_str()), &err)) {
            tt_set_last_error(53u /* ERROR_BAD_NETPATH */);
            return ERR_RPC_S_SERVER_UNAVAIL_;
        }
    }
    if (server != nullptr) return ERR_RPC_S_SERVER_UNAVAIL_;
    return ERR_NO_LOGON_SERVERS_;
}

/* DsGetDcOpen context: a heap block whose address is the handle, so DsGetDcNext/DsGetDcClose see only live ones */
static HANDLE dc_ctx_open(uint64_t *gen_out)
{
    void *h = malloc(1);
    if (!h) return nullptr;
    auto &st = net_state();
    {
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_vec_grow(st.dc_ctxs, st.dc_ctxs.size() + 1u)) {
            lk.unlock();
            free(h);
            return nullptr;
        }
        uint64_t gen = ++st.next_dc_ctx_gen;
        st.dc_ctxs.push_back({ h, gen });
        if (gen_out) *gen_out = gen;
    }
    return h;
}

static void dc_ctx_rollback(HANDLE ctx, uint64_t gen)
{
    bool owned = false;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        for (auto it = st.dc_ctxs.begin(); it != st.dc_ctxs.end(); ++it) {
            if (it->first == ctx && it->second == gen) {
                st.dc_ctxs.erase(it);
                owned = true;
                break;
            }
        }
    }
    if (owned) free(ctx);
}

static WINAPI DWORD tt_DsGetDcOpenW(LPCWSTR dns_name, ULONG option_flags, LPCWSTR site_name,
    void *domain_guid, LPCWSTR dns_forest_name, ULONG dc_flags, HANDLE *ret_ctx)
{
    (void)option_flags; (void)domain_guid; (void)dc_flags;
    if (!dns_name || !ret_ctx) return ERROR_INVALID_PARAMETER;
    HANDLE null_h = nullptr;
    if (!tt_mem_writable(ret_ctx, sizeof(HANDLE)) || !tt_poke_copy(ret_ctx, &null_h, sizeof(HANDLE)))
        return ERROR_NOACCESS;
    std::u16string dns, tmp;
    if (!read_guest_wstr(dns_name, dns) || !read_guest_wstr(site_name, tmp) ||
        !read_guest_wstr(dns_forest_name, tmp)) return ERROR_NOACCESS;
    if (dns.empty()) return ERROR_INVALID_PARAMETER;
    uint64_t gen = 0;
    HANDLE h = dc_ctx_open(&gen);
    if (!h) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_poke_copy(ret_ctx, &h, sizeof(HANDLE))) {
        dc_ctx_rollback(h, gen);
        return ERROR_NOACCESS;
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_DsGetDcOpenA(LPCSTR dns_name, ULONG option_flags, LPCSTR site_name,
    void *domain_guid, LPCSTR dns_forest_name, ULONG dc_flags, HANDLE *ret_ctx)
{
    (void)option_flags; (void)domain_guid; (void)dc_flags;
    if (!dns_name || !ret_ctx) return ERROR_INVALID_PARAMETER;
    HANDLE null_h = nullptr;
    if (!tt_mem_writable(ret_ctx, sizeof(HANDLE)) || !tt_poke_copy(ret_ctx, &null_h, sizeof(HANDLE)))
        return ERROR_NOACCESS;
    std::string dns, tmp;
    if (!read_guest_astr(dns_name, dns) || !read_guest_astr(site_name, tmp) ||
        !read_guest_astr(dns_forest_name, tmp)) return ERROR_NOACCESS;
    if (dns.empty()) return ERROR_INVALID_PARAMETER;
    uint64_t gen = 0;
    HANDLE h = dc_ctx_open(&gen);
    if (!h) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_poke_copy(ret_ctx, &h, sizeof(HANDLE))) {
        dc_ctx_rollback(h, gen);
        return ERROR_NOACCESS;
    }
    tt_set_last_error(0);
    return NERR_Success_;
}

static WINAPI DWORD tt_NetGetDCName(LPCWSTR servername, LPCWSTR domainname, LPBYTE *bufptr)
{
    if (!bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    std::u16string srv, tmp;
    if (!read_guest_wstr(servername, srv) || !read_guest_wstr(domainname, tmp))
        return ERROR_NOACCESS;
    DWORD err = 0;
    if (!srv.empty() && !is_local_server(servername, &err)) return 123u /* ERROR_INVALID_NAME */;
    return NERR_DCNotFound_;
}

static WINAPI DWORD tt_NetGetAnyDCName(LPCWSTR servername, LPCWSTR domainname, LPBYTE *bufptr)
{
    if (!bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    std::u16string srv, tmp;
    if (!read_guest_wstr(servername, srv) || !read_guest_wstr(domainname, tmp))
        return ERROR_NOACCESS;
    if (servername != nullptr) {
        if (!srv.empty()) tt_set_last_error(53u /* ERROR_BAD_NETPATH */);
        return ERR_RPC_S_SERVER_UNAVAIL_;
    }
    return NERR_DCNotFound_;
}

/* ---- WebDAV UNC <-> HTTP path conversions ---- */
static WINAPI DWORD tt_DavGetHTTPFromUNCPath(LPCWSTR unc_path, LPWSTR buf, LPDWORD buflen)
{
    if (!unc_path || !buflen) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(buflen, sizeof(DWORD))) return ERROR_NOACCESS;
    std::u16string in;
    if (!read_guest_wstr(unc_path, in)) return ERROR_NOACCESS;
    if (in.size() < 3 || !((in[0] == '\\' && in[1] == '\\') || (in[0] == '/' && in[1] == '/')))
        return ERR_BAD_NET_NAME_;

    size_t i = 2;
    while (i < in.size() && in[i] != '\\' && in[i] != '/' && in[i] != '@') i++;
    std::u16string server = in.substr(2, i - 2);
    if (server.empty() || server == u".") return ERR_BAD_NET_NAME_;

    bool ssl = false;
    unsigned long port = 0;
    auto parse_port = [&](size_t start, size_t end) -> bool {
        if (start >= end || end - start > 5) return false;
        unsigned long v = 0;
        for (size_t k = start; k < end; k++) {
            if (in[k] < '0' || in[k] > '9') return false;
            v = v * 10 + (unsigned long)(in[k] - '0');
        }
        if (v == 0 || v > 65535) return false;
        port = v;
        return true;
    };

    if (i < in.size() && in[i] == '@') {
        size_t start = ++i;
        while (i < in.size() && in[i] != '\\' && in[i] != '/' && in[i] != '@') i++;
        std::u16string tok = in.substr(start, i - start);
        if (ieq_u16(tok, u"SSL")) {
            ssl = true;
        } else if (!parse_port(start, i)) {
            return ERROR_INVALID_PARAMETER;
        }
    }
    if (ssl && i < in.size() && in[i] == '@') {
        size_t start = ++i;
        while (i < in.size() && in[i] != '\\' && in[i] != '/' && in[i] != '@') i++;
        if (!parse_port(start, i)) return ERROR_INVALID_PARAMETER;
    }
    if (i < in.size() && in[i] != '\\' && in[i] != '/') return ERROR_INVALID_PARAMETER;
    if (i < in.size()) i++;
    std::u16string path = in.substr(i);
    auto is_sep = [](char16_t c) { return c == '\\' || c == '/'; };
    if (!path.empty() && is_sep(path.front())) return ERR_BAD_NET_NAME_;
    for (size_t k = 0; k < path.size(); k++) {
        if (path[k] == ':') return ERR_BAD_NET_NAME_;
        if (k + 1 < path.size() && is_sep(path[k]) && is_sep(path[k + 1])) return ERR_BAD_NET_NAME_;
    }
    if (!path.empty() && is_sep(path.back())) path.pop_back();
    for (char16_t &c : path) if (c == '\\') c = '/';

    std::u16string out = ssl ? u"https://" : u"http://";
    out += server;
    if (port && ((ssl && port != 443) || (!ssl && port != 80))) {
        char pbuf[16];
        snprintf(pbuf, sizeof pbuf, ":%lu", port);
        out += tt_utf8_to_u16(pbuf);
    }
    if (!path.empty()) {
        out.push_back('/');
        out += path;
    }

    DWORD need = (DWORD)(out.size() + 1);
    if (*buflen < need) {
        *buflen = need;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if (!buf) return ERROR_INVALID_PARAMETER;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
        return ERROR_NOACCESS;
    memcpy(buf, out.data(), out.size() * sizeof(WCHAR));
    buf[out.size()] = 0;
    *buflen = need;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DavGetUNCFromHTTPPath(LPCWSTR http_path, LPWSTR buf, LPDWORD buflen)
{
    if (!http_path || !buflen) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(buflen, sizeof(DWORD))) return ERROR_NOACCESS;
    std::u16string in;
    if (!read_guest_wstr(http_path, in)) return ERROR_NOACCESS;

    bool ssl = false;
    size_t i = 0;
    if (in.size() >= 7 && ieq_u16(in.substr(0, 7), u"http://")) {
        ssl = false; i = 7;
    } else if (in.size() >= 8 && ieq_u16(in.substr(0, 8), u"https://")) {
        ssl = true; i = 8;
    } else if ((in.size() >= 5 && ieq_u16(in.substr(0, 5), u"http:")) ||
               (in.size() >= 6 && ieq_u16(in.substr(0, 6), u"https:"))) {
        return ERR_BAD_NET_NAME_;
    } else {
        return ERROR_INVALID_PARAMETER;
    }

    size_t srv_start = i;
    while (i < in.size() && in[i] != ':' && in[i] != '/') i++;
    std::u16string server = in.substr(srv_start, i - srv_start);
    if (server.empty()) return ERR_BAD_NETPATH_;

    std::u16string port;
    if (i < in.size() && in[i] == ':') {
        size_t pstart = ++i;
        while (i < in.size() && in[i] != '/') i++;
        if (pstart == i) return ERR_BAD_NETPATH_;
        unsigned long pv = 0;
        for (size_t k = pstart; k < i; k++) {
            if (in[k] < '0' || in[k] > '9') return ERROR_INVALID_PARAMETER;
            pv = pv * 10 + (unsigned long)(in[k] - '0');
            if (pv > 65535) return ERR_BAD_NETPATH_;
        }
        if (pv == 0) return ERROR_INVALID_PARAMETER;
        if ((!ssl && pv != 80) || (ssl && pv != 443)) {
            char pbuf[16];
            snprintf(pbuf, sizeof pbuf, "%lu", pv);
            port = tt_utf8_to_u16(pbuf);
        }
    }

    std::u16string path;
    if (i < in.size()) {
        if (in[i] != '/') return ERR_BAD_NET_NAME_;
        path = in.substr(i);
        while (!path.empty() && path.back() == '/') path.pop_back();
        for (size_t k = 0; k + 1 < path.size(); k++) {
            if (path[k] == '/' && path[k + 1] == '/') return ERR_BAD_NET_NAME_;
        }
        for (char16_t &c : path) if (c == '/') c = '\\';
    }

    std::u16string out = u"\\\\" + server;
    if (ssl) out += u"@SSL";
    if (!port.empty()) { out.push_back('@'); out += port; }
    out += u"\\DavWWWRoot";
    out += path;

    DWORD need = (DWORD)(out.size() + 1);
    if (*buflen < need) {
        *buflen = need;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if (!buf) return ERROR_INVALID_PARAMETER;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
        return ERROR_NOACCESS;
    memcpy(buf, out.data(), out.size() * sizeof(WCHAR));
    buf[out.size()] = 0;
    *buflen = need;
    return ERROR_SUCCESS;
}

/* ---- Schedule jobs (AT service) ---- */
static WINAPI DWORD tt_NetScheduleJobAdd(LPCWSTR server, LPBYTE bufptr, LPDWORD jobid)
{
    if (!bufptr || !jobid) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(bufptr, sizeof(AT_INFO_)) || !tt_mem_writable(jobid, sizeof(DWORD)))
        return ERROR_NOACCESS;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;

    AT_INFO_ in{};
    if (!tt_probe_peek_copy(&in, bufptr, sizeof in)) return ERROR_NOACCESS;
    SchedJobRec rec;
    rec.job_time      = in.JobTime;
    rec.days_of_month = in.DaysOfMonth;
    rec.days_of_week  = in.DaysOfWeek;
    rec.flags         = in.Flags;
    if (!in.Command || !read_guest_wstr(in.Command, rec.command) || rec.command.empty())
        return ERROR_INVALID_PARAMETER;

    DWORD id = 0;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        if (!tt::try_vec_grow(st.jobs, st.jobs.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
        id = rec.job_id = st.next_job_id++;
        st.jobs.push_back(std::move(rec));
    }
    if (!tt_probe_poke_copy(jobid, &id, sizeof id)) {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        for (auto it = st.jobs.begin(); it != st.jobs.end(); ++it) {
            if (it->job_id == id) { st.jobs.erase(it); break; }
        }
        return ERROR_NOACCESS;
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetScheduleJobDel(LPCWSTR server, DWORD minjobid, DWORD maxjobid)
{
    if (minjobid > maxjobid) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    size_t before = st.jobs.size();
    st.jobs.erase(std::remove_if(st.jobs.begin(), st.jobs.end(),
        [&](const SchedJobRec &j) { return j.job_id >= minjobid && j.job_id <= maxjobid; }),
        st.jobs.end());
    return st.jobs.size() < before ? NERR_Success_ : APE_AT_ID_NOT_FOUND_;
}

static WINAPI DWORD tt_NetScheduleJobEnum(LPCWSTR server, LPBYTE *bufptr, DWORD prefmaxlen,
    LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle)
{
    if (!bufptr || !entriesread) return ERROR_INVALID_PARAMETER;
    if (!totalentries) return 1780 /* RPC_X_NULL_REF_POINTER */;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;

    std::vector<SchedJobRec> all;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        all = st.jobs;
    }
    auto key_of = [](const SchedJobRec &j) { return hex_u32_key(j.job_id); };
    std::sort(all.begin(), all.end(), [](const SchedJobRec &a, const SchedJobRec &b) { return a.job_id < b.job_id; });
    DWORD_PTR prev_rh = resumehandle ? *resumehandle : 0;
    size_t start = resumehandle ? net_resume_start(NET_RESUME_JOB_, prev_rh, all, key_of) : 0;
    std::vector<SchedJobRec> snap;
    if (start < all.size()) snap.assign(all.begin() + start, all.end());
    if (snap.empty()) {
        if (resumehandle) { net_resume_drop(NET_RESUME_JOB_, prev_rh); *resumehandle = 0; }
        return NERR_Success_;
    }

    FlatBuf fb;
    size_t take = fit_prefix_count(snap.size(), sizeof(AT_ENUM_), prefmaxlen,
        [&](FlatBuf &f, size_t i) { f.reserve_str(snap[i].command); }, fb);
    if (take == 0) {
        if (fb.overflow) return ERROR_NOT_ENOUGH_MEMORY;
        *totalentries = (DWORD)snap.size();
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    size_t arr_bytes = take * sizeof(AT_ENUM_);
    auto *arr = (AT_ENUM_ *)fb.take_bytes(arr_bytes, 8);
    for (size_t i = 0; i < take; i++) {
        arr[i].JobId       = snap[i].job_id;
        arr[i].JobTime     = snap[i].job_time;
        arr[i].DaysOfMonth = snap[i].days_of_month;
        arr[i].DaysOfWeek  = snap[i].days_of_week;
        arr[i].Flags       = snap[i].flags;
        arr[i].Command     = fb.put_str(snap[i].command);
    }
    DWORD r = (take < snap.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_;
    std::u16string last_k;
    if (take < snap.size() && take > 0) last_k = key_of(snap[take - 1]);
    return publish_enum_out(NET_RESUME_JOB_, r, fb.base, (DWORD)take, (DWORD)snap.size(),
        prev_rh, (DWORD)(start + take), (take < snap.size() && take > 0) ? &last_k : nullptr,
        bufptr, entriesread, totalentries, resumehandle);
}

static WINAPI DWORD tt_NetScheduleJobGetInfo(LPCWSTR server, DWORD jobid, LPBYTE *bufptr)
{
    if (!bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;

    SchedJobRec found;
    bool ok = false;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        for (const auto &j : st.jobs) {
            if (j.job_id == jobid) { found = j; ok = true; break; }
        }
    }
    if (!ok) return APE_AT_ID_NOT_FOUND_;

    FlatBuf fb;
    fb.reserve_bytes(sizeof(AT_INFO_), 8);
    fb.reserve_str(found.command);
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    auto *info = (AT_INFO_ *)fb.take_bytes(sizeof(AT_INFO_), 8);
    info->JobTime     = found.job_time;
    info->DaysOfMonth = found.days_of_month;
    info->DaysOfWeek  = found.days_of_week;
    info->Flags       = found.flags;
    info->Command     = fb.put_str(found.command);
    if (!tt_poke_copy(bufptr, &fb.base, sizeof(fb.base))) { tt_NetApiBufferFree(fb.base); return ERROR_NOACCESS; }
    return NERR_Success_;
}

/* ---- NetBIOS ---- */
static void format_nb_name(const std::string &src, UCHAR dst[NCBNAMSZ_])
{
    memset(dst, ' ', NCBNAMSZ_);
    size_t n = std::min(src.size(), (size_t)15);
    for (size_t i = 0; i < n; i++) dst[i] = (UCHAR)toupper((unsigned char)src[i]);
    dst[15] = 0;
}

static WINAPI UCHAR tt_Netbios(NCB_ *pncb)
{
    if (!pncb || !tt_mem_writable(pncb, sizeof(NCB_))) return NRC_BADDR_;
    NCB_ ncb{};
    if (!tt_peek_copy(&ncb, pncb, sizeof ncb)) return NRC_BADDR_;

    bool async = (ncb.ncb_command & NCB_ASYNCH_) != 0;
    if (async && ncb.ncb_event && ncb.ncb_post) {
        UCHAR ill = NRC_ILLCMD_;
        (void)tt_poke_copy(&pncb->ncb_retcode, &ill, sizeof ill);
        (void)tt_poke_copy(&pncb->ncb_cmd_cplt, &ill, sizeof ill);
        return NRC_ILLCMD_;
    }
    UCHAR cmd = ncb.ncb_command & ~NCB_ASYNCH_;
    UCHAR rc = NRC_ILLCMD_;
    bool immediate_reject = false;

    auto adapters = collect_adapters();
    if (cmd == NCBENUM_) {
        if (!ncb.ncb_buffer || ncb.ncb_length < (WORD)(1 + adapters.size())) {
            rc = NRC_BUFLEN_;
            immediate_reject = true;
        } else if (!tt_mem_writable(ncb.ncb_buffer, ncb.ncb_length)) {
            rc = NRC_BADDR_;
            immediate_reject = true;
        } else {
            std::vector<BYTE> out;
            if (!tt::try_vec_grow(out, ncb.ncb_length)) {
                rc = NRC_NORES_;
            } else {
                out.assign(ncb.ncb_length, 0);
                auto *le = (LANA_ENUM_ *)out.data();
                le->length = (UCHAR)adapters.size();
                for (size_t i = 0; i < adapters.size(); i++) le->lana[i] = (UCHAR)i;
                if (!tt_poke_copy(ncb.ncb_buffer, out.data(), out.size())) {
                    rc = NRC_BADDR_;
                    immediate_reject = true;
                } else {
                    rc = NRC_GOODRET_;
                }
            }
        }
    } else if (ncb.ncb_lana_num >= adapters.size()) {
        rc = NRC_BRIDGE_;
        immediate_reject = true;
    } else if (cmd == NCBRESET_) {
        UCHAR lana = ncb.ncb_lana_num;
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        if (st.nb_names.size() <= lana) {
            if (!tt::try_vec_grow(st.nb_names, (size_t)lana + 1u)) {
                rc = NRC_NORES_;
            } else {
                st.nb_names.resize((size_t)lana + 1u);
                st.nb_names[lana].clear();
                rc = NRC_GOODRET_;
            }
        } else {
            st.nb_names[lana].clear();
            rc = NRC_GOODRET_;
        }
    } else if (cmd == NCBASTAT_) {
        if (!ncb.ncb_buffer || ncb.ncb_length < sizeof(ADAPTER_STATUS_)) {
            rc = NRC_BUFLEN_;
            immediate_reject = true;
        } else if (!tt_mem_writable(ncb.ncb_buffer, ncb.ncb_length)) {
            rc = NRC_BADDR_;
            immediate_reject = true;
        } else if (ncb.ncb_callname[0] != '*') {
            rc = NRC_CMDTMO_;
        } else {
            UCHAR lana = ncb.ncb_lana_num;
            std::vector<BYTE> out;
            std::vector<NbNameRec> names;
            bool oom = !tt::try_vec_grow(out, ncb.ncb_length);
            if (!oom) {
                out.assign(ncb.ncb_length, 0);
                {
                    auto &st = net_state();
                    tt::SysvScopedLock lk(st.mu);
                    if (lana < st.nb_names.size()) {
                        if (!tt::try_vec_grow(names, st.nb_names[lana].size()))
                            oom = true;
                        else
                            names = st.nb_names[lana];
                    }
                }
            }
            if (!oom && names.empty()) {
                if (!tt::try_vec_grow(names, 1u)) {
                    oom = true;
                } else {
                    NbNameRec self{};
                    format_nb_name(tt_fp::computer_name(), self.name);
                    self.num = 1;
                    self.flags = 0x04; /* REGISTERED | UNIQUE_NAME */
                    names.push_back(self);
                }
            }
            if (oom) {
                rc = NRC_NORES_;
            } else {
                auto *as = (ADAPTER_STATUS_ *)out.data();
                memcpy(as->adapter_address, adapters[lana].mac, 6);
                as->rev_major         = 3;
                as->adapter_type      = 0xFE; /* Ethernet */
                as->rev_minor         = 0;
                as->free_ncbs         = 254;
                as->max_cfg_ncbs      = 254;
                as->max_ncbs          = 254;
                as->max_dgram_size    = 512;
                as->max_cfg_sess      = 254;
                as->max_sess          = 254;
                as->max_sess_pkt_size = 512;

                size_t avail = (ncb.ncb_length - sizeof(ADAPTER_STATUS_)) / sizeof(NAME_BUFFER_);
                size_t write_n = std::min(avail, names.size());
                auto *nb = (NAME_BUFFER_ *)(out.data() + sizeof(ADAPTER_STATUS_));
                for (size_t i = 0; i < write_n; i++) {
                    memcpy(nb[i].name, names[i].name, NCBNAMSZ_);
                    nb[i].name_num   = names[i].num;
                    nb[i].name_flags = names[i].flags;
                }
                as->name_count = (WORD)write_n;
                if (!tt_poke_copy(ncb.ncb_buffer, out.data(), out.size())) {
                    rc = NRC_BADDR_;
                    immediate_reject = true;
                } else {
                    rc = NRC_GOODRET_;
                }
            }
        }
    } else if (cmd == NCBADDNAME_ || cmd == NCBADDGRNAME_) {
        if (ncb.ncb_name[0] == '*') {
            rc = NRC_NOWILD_;
        } else {
            UCHAR lana = ncb.ncb_lana_num;
            UCHAR req_name[NCBNAMSZ_];
            memcpy(req_name, ncb.ncb_name, NCBNAMSZ_);
            UCHAR assigned_num = 0;
            {
                auto &st = net_state();
                tt::SysvScopedLock lk(st.mu);
                if (st.nb_names.size() <= lana) {
                    if (!tt::try_vec_grow(st.nb_names, (size_t)lana + 1u)) {
                        rc = NRC_NORES_;
                    } else {
                        st.nb_names.resize((size_t)lana + 1u);
                    }
                }
                if (rc != NRC_NORES_) {
                    auto &vec = st.nb_names[lana];
                    UCHAR self_name[NCBNAMSZ_];
                    format_nb_name(tt_fp::computer_name(), self_name);
                    bool dup = (memcmp(self_name, req_name, NCBNAMSZ_) == 0);
                    bool used[256] = {};
                    for (const auto &ex : vec) {
                        used[ex.num] = true;
                        if (memcmp(ex.name, req_name, NCBNAMSZ_) == 0) {
                            if (cmd == NCBADDNAME_ || (ex.flags & 0x80) == 0) dup = true;
                        }
                    }
                    if (dup) {
                        rc = NRC_DUPNAME_;
                    } else {
                        UCHAR free_num = 0;
                        for (unsigned n = 2; n <= 251; n++) {
                            if (!used[n]) { free_num = (UCHAR)n; break; }
                        }
                        if (!free_num) {
                            rc = NRC_NAMTFUL_;
                        } else if (!tt::try_vec_grow(vec, vec.size() + 1u)) {
                            rc = NRC_NORES_;
                        } else {
                            NbNameRec nr{};
                            memcpy(nr.name, req_name, NCBNAMSZ_);
                            nr.num = free_num;
                            nr.flags = (UCHAR)(0x04 | (cmd == NCBADDGRNAME_ ? 0x80 : 0x00));
                            vec.push_back(nr);
                            assigned_num = nr.num;
                            rc = NRC_GOODRET_;
                        }
                    }
                }
            }
            if (rc == NRC_GOODRET_) (void)tt_poke_copy(&pncb->ncb_num, &assigned_num, sizeof assigned_num);
        }
    } else if (cmd == NCBDELNAME_) {
        UCHAR lana = ncb.ncb_lana_num;
        UCHAR req_name[NCBNAMSZ_];
        memcpy(req_name, ncb.ncb_name, NCBNAMSZ_);
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        rc = NRC_NAMERR_;
        if (lana < st.nb_names.size()) {
            auto &vec = st.nb_names[lana];
            for (auto it = vec.begin(); it != vec.end(); ++it) {
                if (memcmp(it->name, req_name, NCBNAMSZ_) == 0) {
                    vec.erase(it);
                    rc = NRC_GOODRET_;
                    break;
                }
            }
        }
    } else if (cmd == NCBSSTAT_) {
        if (!ncb.ncb_buffer || ncb.ncb_length < sizeof(SESSION_HEADER_)) {
            rc = NRC_BUFLEN_;
            immediate_reject = true;
        } else if (!tt_mem_writable(ncb.ncb_buffer, sizeof(SESSION_HEADER_))) {
            rc = NRC_BADDR_;
            immediate_reject = true;
        } else {
            SESSION_HEADER_ sh{};
            if (!tt_poke_copy(ncb.ncb_buffer, &sh, sizeof sh)) {
                rc = NRC_BADDR_;
                immediate_reject = true;
            } else {
                rc = NRC_GOODRET_;
            }
        }
    } else if (cmd == NCBCANCEL_) {
        rc = NRC_CANOCCR_;
    } else if (cmd == NCBCALL_) {
        rc = NRC_NOCALL_;   /* no NetBIOS-over-TCP transport: no remote name ever answers */
    } else if (cmd == NCBHANGUP_ || cmd == NCBSEND_ || cmd == NCBRECV_) {
        rc = NRC_SNUMOUT_;  /* a call never connects, so no local session number is valid */
    } else {
        immediate_reject = true;
    }

    (void)tt_poke_copy(&pncb->ncb_retcode, &rc, sizeof rc);
    (void)tt_poke_copy(&pncb->ncb_cmd_cplt, &rc, sizeof rc);
    if (async && !immediate_reject) {
        if (ncb.ncb_event) {
            typedef BOOL (WINAPI *set_ev_t)(HANDLE);
            static void *ev_slot_;
            if (auto fn = (set_ev_t)tt_cached_builtin(&ev_slot_, "kernel32", "SetEvent"))
                fn(ncb.ncb_event);
        } else if (ncb.ncb_post && tt_code_callable((const void *)ncb.ncb_post)) {
            tt::AppCall ac;
            ncb.ncb_post(pncb);
        }
    }
    return rc;
}

/* ---- Internal helpers ---- */
static WINAPI DWORD tt_I_NetNameValidate(LPCWSTR server, LPCWSTR name, DWORD name_type, DWORD flags)
{
    (void)flags;
    if (!name) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string s;
    if (!read_guest_wstr(name, s)) return ERROR_NOACCESS;
    if (s.empty()) return ERROR_INVALID_NAME;

    size_t max_len = 256;
    bool strict_chars = true;
    switch (name_type) {
    case 1:  max_len = 20;  break; /* NAMETYPE_USER */
    case 2:  max_len = 127; strict_chars = false; break; /* NAMETYPE_PASSWORD */
    case 3:  max_len = 20;  break; /* NAMETYPE_GROUP */
    case 4:  max_len = 15;  break; /* NAMETYPE_COMPUTER */
    case 5:  max_len = 16;  break; /* NAMETYPE_EVENT */
    case 6:  max_len = 15;  break; /* NAMETYPE_DOMAIN */
    case 7:  max_len = 80;  break; /* NAMETYPE_SERVICE */
    case 8:  max_len = 15;  break; /* NAMETYPE_NET */
    case 9:  max_len = 80;  break; /* NAMETYPE_SHARE */
    case 10: max_len = 15;  break; /* NAMETYPE_MESSAGE */
    case 11: max_len = 15;  break; /* NAMETYPE_MESSAGEDEST */
    case 12: max_len = 8;   strict_chars = false; break; /* NAMETYPE_SHAREPASSWORD */
    case 13: max_len = 15;  break; /* NAMETYPE_WORKGROUP */
    default: return ERROR_INVALID_PARAMETER;
    }
    if (s.size() > max_len) return ERROR_INVALID_NAME;
    if (strict_chars && !valid_account_name(s, max_len)) return ERROR_INVALID_NAME;
    return NERR_Success_;
}

static WINAPI LONG tt_I_NetNameCompare(LPCWSTR server, LPCWSTR name1, LPCWSTR name2,
    DWORD name_type, DWORD flags)
{
    (void)server; (void)name_type; (void)flags;
    if (!name1 || !name2) return ERROR_INVALID_PARAMETER;
    std::u16string s1, s2;
    if (!read_guest_wstr(name1, s1) || !read_guest_wstr(name2, s2))
        return ERROR_NOACCESS;
    if (ieq_u16(s1, s2)) return 0;
    return iless_u16(s1, s2) ? -1 : 1;
}

static WINAPI DWORD tt_I_BrowserQueryEmulatedDomains(LPCWSTR server, PVOID *emulated_domains, LPDWORD entries_read)
{
    if (!emulated_domains || !entries_read) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(emulated_domains, sizeof(PVOID)) ||
        !tt_mem_writable(entries_read, sizeof(DWORD))) return ERROR_NOACCESS;
    *emulated_domains = nullptr;
    *entries_read = 0;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    return NERR_Success_;
}

static WINAPI DWORD tt_I_BrowserSetNetlogonState(LPCWSTR server, LPCWSTR domain, LPCWSTR emulated_computer, DWORD role)
{
    (void)role;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string tmp;
    if (!read_guest_wstr(domain, tmp) || !read_guest_wstr(emulated_computer, tmp))
        return ERROR_NOACCESS;
    return NERR_Success_;
}

static WINAPI DWORD tt_NetpGetComputerName(LPWSTR *buffer)
{
    if (!buffer) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(buffer, sizeof(LPWSTR))) return ERROR_NOACCESS;
    *buffer = nullptr;
    std::u16string comp = local_computer_u16();
    size_t bytes = (comp.size() + 1) * sizeof(WCHAR);
    WCHAR *p = (WCHAR *)tt_heap_alloc(bytes, true);
    if (!p) return ERROR_NOT_ENOUGH_MEMORY;
    memcpy(p, comp.data(), comp.size() * sizeof(WCHAR));
    p[comp.size()] = 0;
    if (!tt_poke_copy(buffer, &p, sizeof(p))) { tt_heap_free(p); return ERROR_NOACCESS; }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetpNetBiosStatusToApiStatus(DWORD nb_status)
{
    switch (nb_status) {
    case 0x00: return NERR_Success_;                  /* NRC_GOODRET */
    case 0x05: return 121u;                           /* NRC_CMDTMO -> ERROR_SEM_TIMEOUT */
    case 0x06: return ERROR_MORE_DATA;                /* NRC_INCOMP (234) */
    case 0x07: return ERROR_NOACCESS;                 /* NRC_BADDR (998) */
    case 0x08: return ERROR_INVALID_HANDLE;           /* NRC_SNUMOUT (6) */
    case 0x09: return ERROR_NOT_ENOUGH_MEMORY;        /* NRC_NORES (8) */
    case 0x0A: return 240u;                           /* NRC_SCLOSED -> ERROR_VC_DISCONNECTED */
    case 0x0B: return 995u;                           /* NRC_CMDCAN -> ERROR_OPERATION_ABORTED */
    case 0x0D: return 52u;                            /* NRC_DUPNAME -> ERROR_DUP_NAME */
    case 0x0E: return 68u;                            /* NRC_NAMTFUL -> ERROR_TOO_MANY_NAMES */
    case 0x0F: return 57u;                            /* NRC_ACTSES -> ERROR_ADAP_HDW_ERR */
    case 0x11: return 69u;                            /* NRC_LOCTFUL -> ERROR_TOO_MANY_SESS */
    case 0x12: return 51u;                            /* NRC_REMTFUL -> ERROR_REM_NOT_LIST */
    case 0x13: return ERROR_INVALID_PARAMETER;        /* NRC_ILLNN (87) */
    case 0x14: return 53u;                            /* NRC_NOCALL -> ERROR_BAD_NETPATH */
    case 0x15: return ERROR_INVALID_PARAMETER;        /* NRC_NOWILD (87) */
    case 0x16: return 52u;                            /* NRC_INUSE -> ERROR_DUP_NAME */
    case 0x17: return ERROR_INVALID_NAME;             /* NRC_NAMERR (123) */
    case 0x18: return 64u;                            /* NRC_SABORT -> ERROR_NETNAME_DELETED */
    case 0x19: return 52u;                            /* NRC_NAMCONF -> ERROR_DUP_NAME */
    case 0x21: return 170u;                           /* NRC_IFBUSY -> ERROR_BUSY */
    case 0x22: return 56u;                            /* NRC_TOOMANY -> ERROR_TOO_MANY_CMDS */
    case 0x23: return ERROR_INVALID_PARAMETER;        /* NRC_BRIDGE (87) */
    case 0x24: return 995u;                           /* NRC_CANOCCR -> ERROR_OPERATION_ABORTED */
    case 0x26: return ERROR_INVALID_PARAMETER;        /* NRC_CANCEL (87) */
    case 0x30: return 52u;                            /* NRC_DUPENV -> ERROR_DUP_NAME */
    case 0x34: return 21u;                            /* NRC_ENVNOTDEF -> ERROR_NOT_READY */
    case 0x35: return ERROR_NOT_ENOUGH_MEMORY;        /* NRC_OSRESNOTAV (8) */
    case 0x36: return 68u;                            /* NRC_MAXAPPS -> ERROR_TOO_MANY_NAMES */
    case 0x37: return 1450u;                          /* NRC_NOSAPS -> ERROR_NO_SYSTEM_RESOURCES */
    case 0x38: return ERROR_NOT_ENOUGH_MEMORY;        /* NRC_NORESOURCES (8) */
    case 0x39: return 487u;                           /* NRC_INVADDRESS -> ERROR_INVALID_ADDRESS */
    case 0x3B: return ERROR_INVALID_PARAMETER;        /* NRC_INVDDID (87) */
    case 0x3C: return 167u;                           /* NRC_LOCKFAIL -> ERROR_LOCK_FAILED */
    case 0x3F: return 110u;                           /* NRC_OPENERR -> ERROR_OPEN_FAILED */
    case 0x40: return 31u;                            /* NRC_SYSTEM -> ERROR_GEN_FAILURE */
    case 0xFF: return ERROR_IO_PENDING;               /* NRC_PENDING (997) */
    default:   return 2136u;                          /* NERR_NetworkError (0x858) */
    }
}

/* ---- srvcli.dll complete surface (52 additional exports -> 61/61) ---- */

constexpr DWORD NERR_BufTooSmall_srv_ = 2123u;
constexpr DWORD NERR_DeviceNotShared_srv_ = 2311u;
constexpr DWORD NERR_ClientNameNotFound_srv_ = 2312u;
constexpr DWORD NERR_FileIdNotFound_srv_ = 2314u;
constexpr DWORD ERR_NOT_FOUND_srv_ = 1168u;

struct SERVER_ALIAS_INFO_0_ {
    LPWSTR srvai0_alias;
    LPWSTR srvai0_target;
    BOOLEAN srvai0_default;
    ULONG srvai0_reserved;
};

static WINAPI DWORD tt_I_NetDfsGetVersion(LPCWSTR server, LPDWORD version)
{
    if (!version) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(version, sizeof(DWORD))) return ERROR_NOACCESS;
    *version = 0;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    *version = 4;
    return NERR_Success_;
}

static WINAPI DWORD tt_I_NetServerSetServiceBits(LPCWSTR server, LPCWSTR transport, DWORD service_bits, DWORD update_immediately)
{
    (void)service_bits; (void)update_immediately;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string tmp;
    if (!read_guest_wstr(transport, tmp)) return ERROR_NOACCESS;
    return NERR_Success_;
}

static WINAPI DWORD tt_I_NetServerSetServiceBitsEx(LPCWSTR server, LPCWSTR emulated_server, LPCWSTR transport,
    DWORD bits_of_interest, DWORD service_bits, DWORD update_immediately)
{
    (void)bits_of_interest; (void)service_bits; (void)update_immediately;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string tmp;
    if (!read_guest_wstr(emulated_server, tmp) || !read_guest_wstr(transport, tmp))
        return ERROR_NOACCESS;
    return NERR_Success_;
}

static WINAPI DWORD tt_NetConnectionEnum(LPCWSTR server, LPCWSTR qualifier, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle)
{
    (void)prefmaxlen;
    if (!qualifier || !bufptr || !entriesread || !totalentries) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string q;
    if (!read_guest_wstr(qualifier, q)) return ERROR_NOACCESS;
    if (q.empty()) return ERROR_INVALID_PARAMETER;
    if (level != 0 && level != 1) return ERR_INVALID_LEVEL_;
    if (resumehandle) *resumehandle = 0;
    return NERR_Success_;
}

static WINAPI DWORD tt_NetFileClose(LPCWSTR server, DWORD fileid)
{
    (void)fileid;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    return NERR_FileIdNotFound_srv_;
}

static WINAPI DWORD tt_NetFileGetInfo(LPCWSTR server, DWORD fileid, DWORD level, LPBYTE *bufptr)
{
    (void)fileid;
    if (!bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (level != 2 && level != 3) return ERR_INVALID_LEVEL_;
    return NERR_FileIdNotFound_srv_;
}

static WINAPI DWORD tt_NetServerAliasAdd(LPCWSTR server, DWORD level, LPBYTE buf)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (level != 0) return ERR_INVALID_LEVEL_;
    if (!buf) return ERROR_INVALID_PARAMETER;
    SERVER_ALIAS_INFO_0_ info{};
    if (!tt_probe_peek_copy(&info, buf, sizeof(info))) return ERROR_NOACCESS;
    std::u16string alias;
    if (!read_guest_wstr(info.srvai0_alias, alias)) return ERROR_NOACCESS;
    if (alias.empty()) return ERROR_INVALID_PARAMETER;
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    for (const auto &a : st.server_aliases)
        if (ieq_u16(a, alias)) return NERR_Success_;
    if (!tt::try_vec_grow(st.server_aliases, st.server_aliases.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    st.server_aliases.push_back(std::move(alias));
    return NERR_Success_;
}

static WINAPI DWORD tt_NetServerAliasDel(LPCWSTR server, DWORD level, LPBYTE buf)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (level != 0) return ERR_INVALID_LEVEL_;
    if (!buf) return ERROR_INVALID_PARAMETER;
    SERVER_ALIAS_INFO_0_ info{};
    if (!tt_probe_peek_copy(&info, buf, sizeof(info))) return ERROR_NOACCESS;
    std::u16string alias;
    if (!read_guest_wstr(info.srvai0_alias, alias)) return ERROR_NOACCESS;
    if (alias.empty()) return ERROR_INVALID_PARAMETER;
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    for (auto it = st.server_aliases.begin(); it != st.server_aliases.end(); ++it) {
        if (ieq_u16(*it, alias)) {
            st.server_aliases.erase(it);
            return NERR_Success_;
        }
    }
    return NERR_NetNameNotFound_;
}

static WINAPI DWORD tt_NetServerAliasEnum(LPCWSTR server, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle)
{
    (void)prefmaxlen;
    if (!bufptr || !entriesread) return ERROR_INVALID_PARAMETER;
    if (!totalentries) return 1780 /* RPC_X_NULL_REF_POINTER */;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (level != 0) return ERR_INVALID_LEVEL_;
    std::vector<std::u16string> snap;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        snap = st.server_aliases;
    }
    if (resumehandle) *resumehandle = 0;
    if (snap.empty()) return NERR_Success_;
    std::u16string comp = local_computer_u16();
    FlatBuf fb;
    size_t fixed = 0;
    if (!tt::checked_mul(snap.size(), sizeof(SERVER_ALIAS_INFO_0_), &fixed))
        return ERROR_NOT_ENOUGH_MEMORY;
    fb.reserve_bytes(fixed, 8);
    for (const auto &a : snap) {
        fb.reserve_str(a);
        fb.reserve_str(comp);
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    auto *arr = (SERVER_ALIAS_INFO_0_ *)fb.take_bytes(fixed, 8);
    for (size_t i = 0; i < snap.size(); i++) {
        arr[i].srvai0_alias    = fb.put_str(snap[i]);
        arr[i].srvai0_target   = fb.put_str(comp);
        arr[i].srvai0_default  = (i == 0) ? 1 : 0;
        arr[i].srvai0_reserved = 0;
    }
    DWORD cnt = (DWORD)snap.size();
    if (!tt_poke_copy(entriesread, &cnt, sizeof(cnt)) ||
        !tt_poke_copy(totalentries, &cnt, sizeof(cnt)) ||
        !tt_poke_copy(bufptr, &fb.base, sizeof(fb.base))) {
        tt_NetApiBufferFree(fb.base);
        LPBYTE nil = nullptr;
        DWORD zero = 0;
        (void)tt_poke_copy(bufptr, &nil, sizeof(nil));
        (void)tt_poke_copy(entriesread, &zero, sizeof(zero));
        (void)tt_poke_copy(totalentries, &zero, sizeof(zero));
        return ERROR_NOACCESS;
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetServerComputerNameAdd(LPCWSTR server, LPCWSTR domain, LPCWSTR emulated_name)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string dom, emu;
    if (!read_guest_wstr(domain, dom) || !read_guest_wstr(emulated_name, emu)) return ERROR_NOACCESS;
    if (emu.empty()) return ERROR_INVALID_PARAMETER;
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    for (const auto &n : st.emulated_names)
        if (ieq_u16(n, emu)) return NERR_Success_;
    if (!tt::try_vec_grow(st.emulated_names, st.emulated_names.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    st.emulated_names.push_back(std::move(emu));
    return NERR_Success_;
}

static WINAPI DWORD tt_NetServerComputerNameDel(LPCWSTR server, LPCWSTR emulated_name)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string emu;
    if (!read_guest_wstr(emulated_name, emu)) return ERROR_NOACCESS;
    if (emu.empty()) return ERROR_INVALID_PARAMETER;
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    for (auto it = st.emulated_names.begin(); it != st.emulated_names.end(); ++it) {
        if (ieq_u16(*it, emu)) {
            st.emulated_names.erase(it);
            return NERR_Success_;
        }
    }
    return ERR_NOT_FOUND_srv_;
}

static WINAPI DWORD tt_NetServerSetInfo(LPCWSTR server, DWORD level, LPBYTE buf, LPDWORD parm_err)
{
    if (!poke_parm_err(parm_err, 0)) return ERROR_NOACCESS;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (!buf) return ERROR_INVALID_PARAMETER;
    if (level == 1005) {
        LPWSTR cmt = nullptr;
        if (!tt_probe_peek_copy(&cmt, buf, sizeof(cmt))) return ERROR_NOACCESS;
        std::u16string s;
        if (!read_guest_wstr(cmt, s)) return ERROR_NOACCESS;
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.server_comment = std::move(s);
        return NERR_Success_;
    }
    if (level != 101 && level != 102 && level != 402 && level != 403 && level != 502 && level != 503)
        return ERR_INVALID_LEVEL_;
    if (!tt_mem_readable(buf, sizeof(DWORD))) return ERROR_NOACCESS;
    return NERR_Success_;
}

static WINAPI DWORD tt_NetServerStatisticsGet(LPCWSTR server, DWORD level, DWORD options, LPBYTE *bufptr)
{
    return tt_NetStatisticsGet(server, (LPCWSTR)u"LanmanServer", level, options, bufptr);
}

static WINAPI DWORD tt_NetWkstaStatisticsGet(LPCWSTR server, DWORD level, DWORD options, LPBYTE *bufptr)
{
    return tt_NetStatisticsGet(server, (LPCWSTR)u"LanmanWorkstation", level, options, bufptr);
}

static WINAPI DWORD tt_NetServerTransportAdd(LPCWSTR server, DWORD level, LPBYTE bufptr)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (level != 0) return ERR_INVALID_LEVEL_;
    if (!bufptr || !tt_mem_readable(bufptr, sizeof(DWORD))) return bufptr ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    return NERR_Success_;
}

static WINAPI DWORD tt_NetServerTransportAddEx(LPCWSTR server, DWORD level, LPBYTE bufptr)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (level != 0 && level != 1 && level != 2 && level != 3) return ERR_INVALID_LEVEL_;
    if (!bufptr || !tt_mem_readable(bufptr, sizeof(DWORD))) return bufptr ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    return NERR_Success_;
}

static WINAPI DWORD tt_NetServerTransportDel(LPCWSTR server, DWORD level, LPBYTE bufptr)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (level != 0 && level != 1) return ERR_INVALID_LEVEL_;
    if (!bufptr || !tt_mem_readable(bufptr, sizeof(DWORD))) return bufptr ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    return NERR_Success_;
}

static WINAPI DWORD tt_NetServerTransportEnum(LPCWSTR server, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle)
{
    (void)prefmaxlen;
    if (!bufptr || !entriesread) return ERROR_INVALID_PARAMETER;
    if (!totalentries) return 1780 /* RPC_X_NULL_REF_POINTER */;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (level != 0 && level != 1 && level != 2) return ERR_INVALID_LEVEL_;
    if (resumehandle) *resumehandle = 0;
    return NERR_Success_;
}

static WINAPI __attribute__((noinline)) DWORD tt_NetSessionDel(LPCWSTR server, LPCWSTR unc_client, LPCWSTR username)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string cli, usr;
    if (!read_guest_wstr(unc_client, cli) || !read_guest_wstr(username, usr)) return ERROR_NOACCESS;
    if (cli.empty() && usr.empty()) return NERR_Success_;
    return NERR_ClientNameNotFound_srv_;
}

static WINAPI __attribute__((noinline)) DWORD tt_NetSessionGetInfo(LPCWSTR server, LPCWSTR unc_client, LPCWSTR username, DWORD level, LPBYTE *bufptr)
{
    if (!bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (!unc_client || !username) return ERROR_INVALID_PARAMETER;
    std::u16string cli, usr;
    if (!read_guest_wstr(unc_client, cli) || !read_guest_wstr(username, usr)) return ERROR_NOACCESS;
    if (level != 0 && level != 1 && level != 2 && level != 10) return ERR_INVALID_LEVEL_;
    return NERR_ClientNameNotFound_srv_;
}

static WINAPI DWORD tt_NetShareCheck(LPCWSTR server, LPCWSTR device, LPDWORD type)
{
    if (!device || !type) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(type, sizeof(DWORD))) return ERROR_NOACCESS;
    *type = 0;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string dev;
    if (!read_guest_wstr(device, dev)) return ERROR_NOACCESS;
    if (dev.empty()) return ERROR_INVALID_PARAMETER;
    DWORD found_type = 0;
    bool found = false;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_init_locked();
        for (const auto &s : st.shares) {
            if (!s.path.empty() && ieq_u16(s.path, dev)) {
                found_type = s.type;
                found = true;
                break;
            }
        }
    }
    if (!found) return NERR_DeviceNotShared_srv_;
    *type = found_type;
    return NERR_Success_;
}

static WINAPI DWORD tt_NetShareDelEx(LPCWSTR server, DWORD level, LPBYTE buf)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (level != 0 && level != 1 && level != 2 && level != 502 && level != 503) return ERR_INVALID_LEVEL_;
    if (!buf || !tt_mem_readable(buf, sizeof(LPWSTR))) return buf ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    LPWSTR netname = nullptr;
    memcpy(&netname, buf, sizeof(netname));
    return tt_NetShareDel(server, netname, 0);
}

static WINAPI DWORD tt_NetShareDelSticky(LPCWSTR server, LPCWSTR netname, DWORD reserved)
{
    return tt_NetShareDel(server, netname, reserved);
}

static WINAPI DWORD tt_NetShareEnumSticky(LPCWSTR server, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle)
{
    return tt_NetShareEnum(server, level, bufptr, prefmaxlen, entriesread, totalentries, resumehandle);
}

static WINAPI __attribute__((noinline)) DWORD tt_NetShareSetInfo(LPCWSTR server, LPCWSTR netname, DWORD level, LPBYTE buf, LPDWORD parm_err)
{
    if (!poke_parm_err(parm_err, 0)) return ERROR_NOACCESS;
    if (!netname || !buf) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string name;
    if (!read_guest_wstr(netname, name)) return ERROR_NOACCESS;
    if (name.empty()) return NERR_NetNameNotFound_;

    DWORD parse_err = NERR_Success_;
    std::u16string rem_str;
    DWORD max_uses_val = 0, perm_val = 0, flags_val = 0;
    if (level == 1004) {
        LPWSTR rem = nullptr;
        if (!tt_probe_peek_copy(&rem, buf, sizeof(rem)) || !read_guest_wstr(rem, rem_str))
            parse_err = ERROR_NOACCESS;
    } else if (level == 1006) {
        if (!tt_probe_peek_copy(&max_uses_val, buf, sizeof(max_uses_val))) parse_err = ERROR_NOACCESS;
    } else if (level == 1 || level == 2 || level == 502) {
        if (level == 502 && !tt_mem_readable(buf, sizeof(SHARE_INFO_502_))) {
            parse_err = ERROR_NOACCESS;
        } else {
            SHARE_INFO_1_ s1{};
            if (!tt_probe_peek_copy(&s1, buf, sizeof(s1)) || !read_guest_wstr(s1.shi1_remark, rem_str)) {
                parse_err = ERROR_NOACCESS;
            } else if (level >= 2) {
                SHARE_INFO_2_ s2{};
                if (!tt_probe_peek_copy(&s2, buf, sizeof(s2))) {
                    parse_err = ERROR_NOACCESS;
                } else {
                    perm_val = s2.shi2_permissions;
                    max_uses_val = s2.shi2_max_uses;
                }
            }
        }
    } else if (level == 1005) {
        SHARE_INFO_1005_ s1005{};
        if (!tt_probe_peek_copy(&s1005, buf, sizeof(s1005))) parse_err = ERROR_NOACCESS;
        else flags_val = s1005.shi1005_flags;
    } else if (level == 1501) {
        if (!tt_mem_readable(buf, sizeof(DWORD))) parse_err = ERROR_NOACCESS;
    } else {
        parse_err = ERR_INVALID_LEVEL_;
    }

    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_init_locked();
    ShareRec *s = st.find_share_locked(name);
    if (!s) return NERR_NetNameNotFound_;
    if (parse_err != NERR_Success_) return parse_err;

    if (level == 1004) {
        s->remark = std::move(rem_str);
        return NERR_Success_;
    }
    if (level == 1005) {
        s->flags = flags_val;
        return NERR_Success_;
    }
    if (level == 1006) {
        s->max_uses = max_uses_val ? max_uses_val : SHI_USES_UNLIMITED_;
        return NERR_Success_;
    }
    if (level == 1 || level == 2 || level == 502) {
        s->remark = std::move(rem_str);
        if (level >= 2) {
            s->permissions = perm_val;
            s->max_uses = max_uses_val ? max_uses_val : SHI_USES_UNLIMITED_;
        }
        return NERR_Success_;
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetpsNameValidate(LPCWSTR server, LPCWSTR name, DWORD name_type, DWORD flags)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    return tt_netapi::name_validate_impl(name, name_type, flags);
}

static WINAPI LONG tt_NetpsNameCompare(LPCWSTR server, LPCWSTR name1, LPCWSTR name2, DWORD name_type, DWORD flags)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return (LONG)err;
    return tt_netapi::name_compare_impl(name1, name2, name_type, flags);
}

static WINAPI DWORD tt_NetpsNameCanonicalize(LPCWSTR server, LPCWSTR name, LPWSTR outbuf, DWORD outbuf_len, DWORD name_type, DWORD flags)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    return tt_netapi::name_canonicalize_impl(name, outbuf, outbuf_len, name_type, flags);
}

static WINAPI DWORD tt_NetpsPathType(LPCWSTR server, LPCWSTR path, LPDWORD path_type, DWORD flags)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    return tt_netapi::path_type_impl(path, path_type, flags);
}

static WINAPI DWORD tt_NetpsPathCanonicalize(LPCWSTR server, LPCWSTR path, LPWSTR outbuf, DWORD outbuf_len,
    LPCWSTR prefix, LPDWORD path_type, DWORD flags)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    return tt_netapi::path_canonicalize_impl(path, outbuf, outbuf_len, prefix, path_type, flags);
}

static WINAPI LONG tt_NetpsPathCompare(LPCWSTR server, LPCWSTR path1, LPCWSTR path2, DWORD path_type, DWORD flags)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return (LONG)err;
    return tt_netapi::path_compare_impl(path1, path2, path_type, flags);
}

/* Local* internal srvcli variants */
static WINAPI DWORD tt_LocalAliasGet(LPCWSTR server, LPCWSTR alias, DWORD level, LPBYTE *bufptr)
{
    if (!bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (level != 0) return ERR_INVALID_LEVEL_;
    std::u16string a;
    if (!alias || !read_guest_wstr(alias, a)) return alias ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    return NERR_NetNameNotFound_;
}

static WINAPI DWORD tt_LocalFileClose(LPCWSTR server, DWORD fileid) { return tt_NetFileClose(server, fileid); }
static WINAPI DWORD tt_LocalFileEnum(LPCWSTR server, LPCWSTR basepath, LPCWSTR username, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, DWORD_PTR *resumehandle)
{
    return tt_NetFileEnum(server, basepath, username, level, bufptr, prefmaxlen, entriesread, totalentries, resumehandle);
}
static WINAPI DWORD tt_LocalFileEnumEx(LPCWSTR server, LPCWSTR basepath, LPCWSTR username, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, DWORD_PTR *resumehandle, DWORD flags)
{
    (void)flags;
    return tt_NetFileEnum(server, basepath, username, level, bufptr, prefmaxlen, entriesread, totalentries, resumehandle);
}
static WINAPI DWORD tt_LocalFileGetInfo(LPCWSTR server, DWORD fileid, DWORD level, LPBYTE *bufptr)
{
    return tt_NetFileGetInfo(server, fileid, level, bufptr);
}
static WINAPI DWORD tt_LocalFileGetInfoEx(LPCWSTR server, DWORD fileid, DWORD level, LPBYTE *bufptr, DWORD flags)
{
    (void)flags;
    return tt_NetFileGetInfo(server, fileid, level, bufptr);
}

static WINAPI DWORD tt_LocalServerCertificateMappingAdd(LPCWSTR server, DWORD level, LPBYTE buf)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (level != 0) return ERR_INVALID_LEVEL_;
    if (!buf || !tt_mem_readable(buf, sizeof(DWORD))) return buf ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    return NERR_Success_;
}
static WINAPI DWORD tt_LocalServerCertificateMappingEnum(LPCWSTR server, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle)
{
    (void)prefmaxlen;
    if (!bufptr || !entriesread) return ERROR_INVALID_PARAMETER;
    if (!totalentries) return 1780 /* RPC_X_NULL_REF_POINTER */;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resumehandle && !tt_mem_writable(resumehandle, sizeof(DWORD))) return ERROR_NOACCESS;
    *bufptr = nullptr; *entriesread = 0; *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (level != 0) return ERR_INVALID_LEVEL_;
    if (resumehandle) *resumehandle = 0;
    return NERR_Success_;
}
static WINAPI DWORD tt_LocalServerCertificateMappingGet(LPCWSTR server, LPCWSTR name, DWORD level, LPBYTE *bufptr)
{
    if (!bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (level != 0) return ERR_INVALID_LEVEL_;
    std::u16string tmp;
    if (!name || !read_guest_wstr(name, tmp)) return name ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    return ERR_NOT_FOUND_srv_;
}
static WINAPI DWORD tt_LocalServerCertificateMappingRemove(LPCWSTR server, DWORD level, LPBYTE buf)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (level != 0) return ERR_INVALID_LEVEL_;
    if (!buf || !tt_mem_readable(buf, sizeof(DWORD))) return buf ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    return ERR_NOT_FOUND_srv_;
}

static WINAPI DWORD tt_LocalSessionDel(LPCWSTR server, LPCWSTR unc_client, LPCWSTR username)
{
    return tt_NetSessionDel(server, unc_client, username);
}
static WINAPI DWORD tt_LocalSessionEnum(LPCWSTR server, LPCWSTR unc_client, LPCWSTR username, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle)
{
    return tt_NetSessionEnum(server, unc_client, username, level, bufptr, prefmaxlen, entriesread, totalentries, resumehandle);
}
static WINAPI DWORD tt_LocalSessionEnumEx(LPCWSTR server, LPCWSTR unc_client, LPCWSTR username, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle, DWORD flags)
{
    (void)flags;
    return tt_NetSessionEnum(server, unc_client, username, level, bufptr, prefmaxlen, entriesread, totalentries, resumehandle);
}
static WINAPI DWORD tt_LocalSessionGetInfo(LPCWSTR server, LPCWSTR unc_client, LPCWSTR username, DWORD level, LPBYTE *bufptr)
{
    return tt_NetSessionGetInfo(server, unc_client, username, level, bufptr);
}
static WINAPI DWORD tt_LocalSessionGetInfoEx(LPCWSTR server, LPCWSTR unc_client, LPCWSTR username, DWORD level, LPBYTE *bufptr, DWORD flags)
{
    (void)flags;
    return tt_NetSessionGetInfo(server, unc_client, username, level, bufptr);
}

static WINAPI DWORD tt_LocalShareAdd(LPCWSTR server, DWORD level, LPBYTE buf, LPDWORD parm_err)
{
    return tt_NetShareAdd(server, level, buf, parm_err);
}
static WINAPI DWORD tt_LocalShareDelEx(LPCWSTR server, DWORD level, LPBYTE buf)
{
    return tt_NetShareDelEx(server, level, buf);
}
static WINAPI DWORD tt_LocalShareEnum(LPCWSTR server, DWORD level, LPBYTE *bufptr, DWORD prefmaxlen,
    LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle)
{
    return tt_NetShareEnum(server, level, bufptr, prefmaxlen, entriesread, totalentries, resumehandle);
}
static WINAPI DWORD tt_LocalShareEnumEx(LPCWSTR server, DWORD level, LPBYTE *bufptr, DWORD prefmaxlen,
    LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle, DWORD flags)
{
    (void)flags;
    return tt_NetShareEnum(server, level, bufptr, prefmaxlen, entriesread, totalentries, resumehandle);
}
static WINAPI DWORD tt_LocalShareGetInfo(LPCWSTR server, LPCWSTR netname, DWORD level, LPBYTE *bufptr)
{
    return tt_NetShareGetInfo(server, netname, level, bufptr);
}
static WINAPI DWORD tt_LocalShareGetInfoEx(LPCWSTR server, LPCWSTR netname, DWORD level, LPBYTE *bufptr, DWORD flags)
{
    (void)flags;
    return tt_NetShareGetInfo(server, netname, level, bufptr);
}
static WINAPI DWORD tt_LocalShareSetInfo(LPCWSTR server, LPCWSTR netname, DWORD level, LPBYTE buf, LPDWORD parm_err)
{
    return tt_NetShareSetInfo(server, netname, level, buf, parm_err);
}

/* srvcli Win10+ server configuration helpers: alternative ports, certificate-mapping ACEs and SMB Direct have no state
 * here (same contract as LocalServerCertificateMapping*: local server only, level 0) */
static DWORD local_server_buf_op(LPCWSTR server, DWORD level, LPBYTE buf, DWORD ok)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (level != 0) return ERR_INVALID_LEVEL_;
    if (!buf || !tt_mem_readable(buf, sizeof(DWORD))) return buf ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    return ok;
}
static WINAPI DWORD tt_LocalServerAlternativePortEnum(LPCWSTR server, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle)
{
    return tt_LocalServerCertificateMappingEnum(server, level, bufptr, prefmaxlen, entriesread, totalentries, resumehandle);
}
static WINAPI DWORD tt_LocalServerAlternativePortUpdate(LPCWSTR server, DWORD level, LPBYTE buf)
{ return local_server_buf_op(server, level, buf, ERROR_NOT_SUPPORTED); }
static WINAPI DWORD tt_LocalServerCertificateMappingAceAdd(LPCWSTR server, DWORD level, LPBYTE buf)
{ return local_server_buf_op(server, level, buf, ERR_NOT_FOUND_srv_); }
static WINAPI DWORD tt_LocalServerCertificateMappingAceRemove(LPCWSTR server, DWORD level, LPBYTE buf)
{ return local_server_buf_op(server, level, buf, ERR_NOT_FOUND_srv_); }
static WINAPI DWORD tt_LocalServerCertificateMappingModify(LPCWSTR server, DWORD level, LPBYTE buf)
{ return local_server_buf_op(server, level, buf, ERR_NOT_FOUND_srv_); }
static WINAPI DWORD tt_LocalServerSmbDirectModuleControl(LPCWSTR server, DWORD level, LPBYTE buf)
{ return local_server_buf_op(server, level, buf, ERROR_NOT_SUPPORTED); }

/* wkscli SMB client certificate mappings: none are stored (same contract as the srvcli ones) */
static WINAPI DWORD tt_NetpWkstaClientCertificateMappingAdd(LPCWSTR server, DWORD level, LPBYTE buf)
{ return local_server_buf_op(server, level, buf, ERROR_NOT_SUPPORTED); }
static WINAPI DWORD tt_NetpWkstaClientCertificateMappingEnum(LPCWSTR server, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resumehandle)
{
    return tt_LocalServerCertificateMappingEnum(server, level, bufptr, prefmaxlen, entriesread, totalentries, resumehandle);
}
static WINAPI DWORD tt_NetpWkstaClientCertificateMappingGet(LPCWSTR server, LPCWSTR name, DWORD level, LPBYTE *bufptr)
{ return tt_LocalServerCertificateMappingGet(server, name, level, bufptr); }
static WINAPI DWORD tt_NetpWkstaClientCertificateMappingModify(LPCWSTR server, DWORD level, LPBYTE buf)
{ return local_server_buf_op(server, level, buf, ERR_NOT_FOUND_srv_); }
static WINAPI DWORD tt_NetpWkstaClientCertificateMappingRemove(LPCWSTR server, DWORD level, LPBYTE buf)
{ return local_server_buf_op(server, level, buf, ERR_NOT_FOUND_srv_); }
static WINAPI DWORD tt_NetpWkstaClientSmbDirectModuleControl(LPCWSTR server, DWORD level, LPBYTE buf)
{ return local_server_buf_op(server, level, buf, ERROR_NOT_SUPPORTED); }

/* samcli: local accounts carry no Microsoft-account (internet) identity */
static WINAPI DWORD tt_NetUserGetInternetIdentityInfo(LPCWSTR user, DWORD *flags, LPWSTR *provider, LPWSTR *principal, void **sid)
{
    (void)user;
    if (flags && tt_mem_writable(flags, sizeof(*flags))) *flags = 0;
    if (provider && tt_mem_writable(provider, sizeof(*provider))) *provider = nullptr;
    if (principal && tt_mem_writable(principal, sizeof(*principal))) *principal = nullptr;
    if (sid && tt_mem_writable(sid, sizeof(*sid))) *sid = nullptr;
    return ERROR_NOT_SUPPORTED;
}


} // anonymous namespace

namespace tt_netapi {

std::u16string u8_to_u16(const std::string &s) { return tt_utf8_to_u16(s); }
std::string u16_to_u8(const std::u16string &s) { return tt_u16_to_utf8(s); }
std::u16string upper_u16(const std::u16string &s) { return ::upper_u16(s); }
bool ieq_u16(const std::u16string &a, const std::u16string &b) { return ::ieq_u16(a, b); }
bool iless_u16(const std::u16string &a, const std::u16string &b) { return ::iless_u16(a, b); }
bool read_guest_wstr(LPCWSTR p, std::u16string &out, size_t max_chars) { (void)max_chars; return ::read_guest_wstr(p, out); }
bool read_guest_astr(LPCSTR p, std::string &out, size_t max_chars) { (void)max_chars; return ::read_guest_astr(p, out); }
bool probe_guest_wstr(LPCWSTR p, size_t max_chars) { (void)max_chars; return ::probe_guest_wstr(p); }
std::u16string local_computer_u16() { return ::local_computer_u16(); }
std::u16string local_user_u16() { return ::local_user_u16(); }
DWORD WINAPI check_local_server(LPCWSTR server) { return ::check_local_server_impl(server, false); }
bool valid_account_name(const std::u16string &s, size_t max_len) { return ::valid_account_name(s, max_len); }

void get_join_info(std::u16string &name_out, int &status_out)
{
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    if (!st.copy_join_name(name_out)) name_out.clear();
    status_out = st.join_status;
}

void set_join_info(const std::u16string &name, int status)
{
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    if (try_copy_u16(st.join_name, name)) st.join_name_set = true;
    st.join_status = status;
}

std::u16string get_primary_computer_name()
{
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    return st.primary_computer_name.empty() ? ::local_computer_u16() : st.primary_computer_name;
}

void set_primary_computer_name(const std::u16string &name)
{
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    st.primary_computer_name = name;
}

std::vector<std::u16string> get_alternate_computer_names()
{
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    return st.alt_computer_names;
}

DWORD add_alternate_computer_name(const std::u16string &name)
{
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    std::u16string prim = st.primary_computer_name.empty() ? ::local_computer_u16() : st.primary_computer_name;
    if (::ieq_u16(prim, name)) return ERROR_ALREADY_EXISTS;
    for (const auto &a : st.alt_computer_names)
        if (::ieq_u16(a, name)) return ERROR_ALREADY_EXISTS;
    if (!tt::try_vec_grow(st.alt_computer_names, st.alt_computer_names.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    std::u16string copy;
    if (!tt::try_str_reserve(copy, name.size())) return ERROR_NOT_ENOUGH_MEMORY;
    copy = name;
    st.alt_computer_names.push_back(std::move(copy));
    return NERR_Success_;
}

DWORD remove_alternate_computer_name(const std::u16string &name)
{
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    for (auto it = st.alt_computer_names.begin(); it != st.alt_computer_names.end(); ++it) {
        if (::ieq_u16(*it, name)) {
            st.alt_computer_names.erase(it);
            return NERR_Success_;
        }
    }
    return ERR_NOT_FOUND_;
}

DWORD buf_alloc(DWORD byte_count, LPVOID *buffer) { return tt_NetApiBufferAllocate(byte_count, buffer); }
DWORD buf_free(LPVOID buffer) { return tt_NetApiBufferFree(buffer); }
DWORD WINAPI server_enum_ex(LPCWSTR servername, DWORD level, LPBYTE *bufptr, DWORD prefmaxlen,
    LPDWORD entriesread, LPDWORD totalentries, DWORD servertype, LPCWSTR domain, LPCWSTR first_name)
{
    return tt_NetServerEnumEx(servername, level, bufptr, prefmaxlen, entriesread, totalentries, servertype, domain, first_name);
}
UCHAR netbios_call(void *pncb) { return tt_Netbios(static_cast<NCB_ *>(pncb)); }
DWORD netbios_api_status(DWORD nb_status) { return tt_NetpNetBiosStatusToApiStatus(nb_status); }

bool WINAPI dc_ctx_valid(HANDLE ctx)
{
    if (!ctx) return false;
    auto &st = net_state();
    tt::SysvScopedLock lk(st.mu);
    for (const auto &e : st.dc_ctxs)
        if (e.first == ctx) return true;
    return false;
}

void dc_ctx_close(HANDLE ctx)
{
    if (!ctx) return;
    bool owned = false;
    {
        auto &st = net_state();
        tt::SysvScopedLock lk(st.mu);
        for (auto it = st.dc_ctxs.begin(); it != st.dc_ctxs.end(); ++it) {
            if (it->first == ctx) {
                st.dc_ctxs.erase(it);
                owned = true;
                break;
            }
        }
    }
    if (owned) free(ctx);
}

} // namespace tt_netapi

TT_EXPORTS("netapi32", netapi32_api,
    /* NetApiBuffer */
    TT_X(NetApiBufferAllocate),
    TT_X(NetApiBufferReallocate),
    TT_X(NetApiBufferSize),
    TT_X(NetApiBufferFree),
    { "NetapipBufferAllocate", (void *)tt_NetApiBufferAllocate },
    /* AAD & Join */
    TT_X(NetGetAadJoinInformation),
    TT_X(NetFreeAadJoinInformation),
    TT_X(NetGetJoinInformation),
    /* Workstation, Server, TOD, Disks, Shares, Sessions, Files, Uses, Statistics */
    TT_X(NetWkstaGetInfo),
    TT_X(NetWkstaSetInfo),
    TT_X(NetWkstaUserGetInfo),
    TT_X(NetWkstaUserSetInfo),
    TT_X(NetWkstaUserEnum),
    TT_X(NetWkstaTransportAdd),
    TT_X(NetWkstaTransportDel),
    TT_X(NetWkstaTransportEnum),
    TT_X(NetServerGetInfo),
    TT_X(NetServerSetInfo),
    TT_X(NetServerComputerNameAdd),
    TT_X(NetServerComputerNameDel),
    TT_X(NetServerDiskEnum),
    TT_X(NetServerEnum),
    TT_X(NetServerEnumEx),
    TT_X(NetServerTransportAdd),
    TT_X(NetServerTransportAddEx),
    TT_X(NetServerTransportDel),
    TT_X(NetServerTransportEnum),
    TT_X(NetRemoteTOD),
    TT_X(NetShareAdd),
    TT_X(NetShareCheck),
    TT_X(NetShareDel),
    TT_X(NetShareDelSticky),
    TT_X(NetShareEnum),
    TT_X(NetShareEnumSticky),
    TT_X(NetShareGetInfo),
    TT_X(NetShareSetInfo),
    TT_X(NetConnectionEnum),
    TT_X(NetSessionDel),
    TT_X(NetSessionEnum),
    TT_X(NetSessionGetInfo),
    TT_X(NetFileClose),
    TT_X(NetFileEnum),
    TT_X(NetFileGetInfo),
    TT_X(NetUseAdd),
    TT_X(NetUseDel),
    TT_X(NetUseEnum),
    TT_X(NetUseGetInfo),
    TT_X(NetStatisticsGet),
    /* Users, Groups, LocalGroups & Modals */
    TT_X(NetUserGetInfo),
    TT_X(NetUserSetInfo),
    TT_X(NetUserEnum),
    TT_X(NetUserAdd),
    TT_X(NetUserDel),
    TT_X(NetUserChangePassword),
    TT_X(NetUserGetGroups),
    TT_X(NetUserSetGroups),
    TT_X(NetUserGetLocalGroups),
    TT_X(NetUserModalsGet),
    TT_X(NetUserModalsSet),
    TT_X(NetValidatePasswordPolicy),
    TT_X(NetValidatePasswordPolicyFree),
    TT_X(NetQueryDisplayInformation),
    TT_X(NetGetDisplayInformationIndex),
    TT_X(NetGroupAdd),
    TT_X(NetGroupDel),
    TT_X(NetGroupDelUser),
    TT_X(NetGroupEnum),
    TT_X(NetGroupGetInfo),
    TT_X(NetGroupGetUsers),
    TT_X(NetGroupSetInfo),
    TT_X(NetGroupSetUsers),
    TT_X(NetGroupAddUser),
    TT_X(NetLocalGroupEnum),
    TT_X(NetLocalGroupGetInfo),
    TT_X(NetLocalGroupSetInfo),
    TT_X(NetLocalGroupAdd),
    TT_X(NetLocalGroupDel),
    TT_X(NetLocalGroupGetMembers),
    TT_X(NetLocalGroupAddMember),
    TT_X(NetLocalGroupAddMembers),
    TT_X(NetLocalGroupDelMember),
    TT_X(NetLocalGroupDelMembers),
    TT_X(NetLocalGroupSetMembers),
    /* Domain / DC, WebDAV, Schedule, NetBIOS, Internal */
    TT_X(DsGetDcNameA),
    TT_X(DsGetDcNameW),
    TT_X(DsGetSiteNameA),
    TT_X(DsGetSiteNameW),
    TT_X(DsEnumerateDomainTrustsA),
    TT_X(DsEnumerateDomainTrustsW),
    TT_X(DsGetDcOpenA),
    TT_X(DsGetDcOpenW),
    TT_X(NetGetDCName),
    TT_X(NetGetAnyDCName),
    TT_X(DavGetHTTPFromUNCPath),
    TT_X(DavGetUNCFromHTTPPath),
    TT_X(NetScheduleJobAdd),
    TT_X(NetScheduleJobDel),
    TT_X(NetScheduleJobEnum),
    TT_X(NetScheduleJobGetInfo),
    TT_X(Netbios),
    TT_X(I_NetNameValidate),
    TT_X(I_NetNameCompare),
    TT_X(I_NetDfsGetVersion),
    TT_X(I_NetServerSetServiceBits),
    TT_X(I_NetServerSetServiceBitsEx),
    TT_X(I_BrowserQueryEmulatedDomains),
    TT_X(I_BrowserSetNetlogonState),
    TT_X(NetpGetComputerName),
    TT_X(NetpNetBiosStatusToApiStatus),
    TT_X(NetServerAliasAdd),
    TT_X(NetServerAliasDel),
    TT_X(NetServerAliasEnum),
    TT_X(NetShareDelEx)
)

/* Forwarder parity tables for netutils.dll and wkscli.dll (same pointers, zero duplicates) */
TT_EXPORTS("netutils", netutils_api,
    TT_X(NetApiBufferAllocate),
    TT_X(NetApiBufferReallocate),
    TT_X(NetApiBufferSize),
    TT_X(NetApiBufferFree),
    { "NetapipBufferAllocate", (void *)tt_NetApiBufferAllocate }
)

TT_EXPORTS("wkscli", wkscli_api,
    TT_X(NetGetJoinInformation),
    TT_X(NetUseAdd),
    TT_X(NetUseDel),
    TT_X(NetUseEnum),
    TT_X(NetUseGetInfo),
    TT_X(NetWkstaGetInfo),
    TT_X(NetWkstaSetInfo),
    TT_X(NetWkstaStatisticsGet),
    TT_X(NetWkstaTransportAdd),
    TT_X(NetWkstaTransportDel),
    TT_X(NetWkstaUserEnum),
    TT_X(NetWkstaUserGetInfo),
    TT_X(NetWkstaUserSetInfo),
    TT_X(NetWkstaTransportEnum),
    TT_X(NetpWkstaClientCertificateMappingAdd),
    TT_X(NetpWkstaClientCertificateMappingEnum),
    TT_X(NetpWkstaClientCertificateMappingGet),
    TT_X(NetpWkstaClientCertificateMappingModify),
    TT_X(NetpWkstaClientCertificateMappingRemove),
    TT_X(NetpWkstaClientSmbDirectModuleControl)
)

TT_EXPORTS("srvcli", srvcli_api,
    TT_X(I_NetDfsGetVersion),
    TT_X(I_NetServerSetServiceBits),
    TT_X(I_NetServerSetServiceBitsEx),
    TT_X(LocalAliasGet),
    TT_X(LocalFileClose),
    TT_X(LocalFileEnum),
    TT_X(LocalFileEnumEx),
    TT_X(LocalFileGetInfo),
    TT_X(LocalFileGetInfoEx),
    TT_X(LocalServerCertificateMappingAdd),
    TT_X(LocalServerCertificateMappingEnum),
    TT_X(LocalServerCertificateMappingGet),
    TT_X(LocalServerCertificateMappingRemove),
    TT_X(LocalSessionDel),
    TT_X(LocalSessionEnum),
    TT_X(LocalSessionEnumEx),
    TT_X(LocalSessionGetInfo),
    TT_X(LocalSessionGetInfoEx),
    TT_X(LocalShareAdd),
    TT_X(LocalShareDelEx),
    TT_X(LocalShareEnum),
    TT_X(LocalShareEnumEx),
    TT_X(LocalShareGetInfo),
    TT_X(LocalShareGetInfoEx),
    TT_X(LocalShareSetInfo),
    TT_X(NetConnectionEnum),
    TT_X(NetFileClose),
    TT_X(NetFileEnum),
    TT_X(NetFileGetInfo),
    TT_X(NetRemoteTOD),
    TT_X(NetServerAliasAdd),
    TT_X(NetServerAliasDel),
    TT_X(NetServerAliasEnum),
    TT_X(NetServerComputerNameAdd),
    TT_X(NetServerComputerNameDel),
    TT_X(NetServerDiskEnum),
    TT_X(NetServerGetInfo),
    TT_X(NetServerSetInfo),
    TT_X(NetServerStatisticsGet),
    TT_X(NetServerTransportAdd),
    TT_X(NetServerTransportAddEx),
    TT_X(NetServerTransportDel),
    TT_X(NetServerTransportEnum),
    TT_X(NetSessionDel),
    TT_X(NetSessionEnum),
    TT_X(NetSessionGetInfo),
    TT_X(NetShareAdd),
    TT_X(NetShareCheck),
    TT_X(NetShareDel),
    TT_X(NetShareDelEx),
    TT_X(NetShareDelSticky),
    TT_X(NetShareEnum),
    TT_X(NetShareEnumSticky),
    TT_X(NetShareGetInfo),
    TT_X(NetShareSetInfo),
    TT_X(NetpsNameCanonicalize),
    TT_X(NetpsNameCompare),
    TT_X(NetpsNameValidate),
    TT_X(NetpsPathCanonicalize),
    TT_X(NetpsPathCompare),
    TT_X(NetpsPathType),
    TT_X(LocalServerAlternativePortEnum),
    TT_X(LocalServerAlternativePortUpdate),
    TT_X(LocalServerCertificateMappingAceAdd),
    TT_X(LocalServerCertificateMappingAceRemove),
    TT_X(LocalServerCertificateMappingModify),
    TT_X(LocalServerSmbDirectModuleControl)
)

TT_EXPORTS("logoncli", logoncli_api,
    TT_X(DsEnumerateDomainTrustsA),
    TT_X(DsEnumerateDomainTrustsW),
    TT_X(DsGetDcNameA),
    TT_X(DsGetDcNameW),
    TT_X(DsGetDcOpenA),
    TT_X(DsGetDcOpenW),
    TT_X(DsGetSiteNameA),
    TT_X(DsGetSiteNameW),
    TT_X(NetGetAnyDCName),
    TT_X(NetGetDCName)
)

TT_EXPORTS("samcli", samcli_api,
    TT_X(NetGetDisplayInformationIndex),
    TT_X(NetGroupAdd),
    TT_X(NetGroupAddUser),
    TT_X(NetGroupDel),
    TT_X(NetGroupDelUser),
    TT_X(NetGroupEnum),
    TT_X(NetGroupGetInfo),
    TT_X(NetGroupGetUsers),
    TT_X(NetGroupSetInfo),
    TT_X(NetGroupSetUsers),
    TT_X(NetLocalGroupAdd),
    TT_X(NetLocalGroupAddMember),
    TT_X(NetLocalGroupAddMembers),
    TT_X(NetLocalGroupDel),
    TT_X(NetLocalGroupDelMember),
    TT_X(NetLocalGroupDelMembers),
    TT_X(NetLocalGroupEnum),
    TT_X(NetLocalGroupGetInfo),
    TT_X(NetLocalGroupGetMembers),
    TT_X(NetLocalGroupSetInfo),
    TT_X(NetLocalGroupSetMembers),
    TT_X(NetQueryDisplayInformation),
    TT_X(NetUserAdd),
    TT_X(NetUserChangePassword),
    TT_X(NetUserDel),
    TT_X(NetUserEnum),
    TT_X(NetUserGetGroups),
    TT_X(NetUserGetInfo),
    TT_X(NetUserGetLocalGroups),
    TT_X(NetUserModalsGet),
    TT_X(NetUserModalsSet),
    TT_X(NetUserSetGroups),
    TT_X(NetUserSetInfo),
    TT_X(NetValidatePasswordPolicy),
    TT_X(NetValidatePasswordPolicyFree),
    TT_X(NetUserGetInternetIdentityInfo)
)
