/*
 * Windows Filtering Platform (WFP) management API (fwpuclnt.dll): engine sessions, transactions,
 * dynamic-session auto-cleanup, providers, sublayers, built-in layers, callouts, filters,
 * enumerators, FwpmGetAppIdFromFileName0, and FwpmFreeMemory0.
 *
 * All WFP state is maintained strictly in-process (never touches Linux host firewall / netfilter).
 * Titania refuses block filters and IPsec protection with an error, because it does neither: docs/UNSUPPORTED.md.
 * Every structure returned to callers is packed into a single flat arena allocation so one
 * FwpmFreeMemory0() releases the entire deep graph cleanly and safely.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/ascii.h"
#include "util/code_ptr.h"
#include "util/fiber_tls.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/read_once.h"
#include "util/sd_probe.h"
#include "util/try_alloc.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/plain_lock.h"
#include "util/io_threads.h"
#include "com.h"
#include <new>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "util/random.h"
#include <algorithm>
#include <memory>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using UINT8  = uint8_t;
using UINT16 = uint16_t;
using INT8   = int8_t;
using INT16  = int16_t;
using INT32  = int32_t;

namespace {

/* ---- WFP error codes (winerror.h) ---- */
constexpr DWORD FWP_E_CALLOUT_NOT_FOUND_          = 0x80320001u;
constexpr DWORD FWP_E_FILTER_NOT_FOUND_           = 0x80320003u;
constexpr DWORD FWP_E_LAYER_NOT_FOUND_            = 0x80320004u;
constexpr DWORD FWP_E_PROVIDER_NOT_FOUND_         = 0x80320005u;
constexpr DWORD FWP_E_PROVIDER_CONTEXT_NOT_FOUND_ = 0x80320006u;
constexpr DWORD FWP_E_SUBLAYER_NOT_FOUND_         = 0x80320007u;
constexpr DWORD FWP_E_NOT_FOUND_                  = 0x80320008u;
constexpr DWORD FWP_E_ALREADY_EXISTS_             = 0x80320009u;
constexpr DWORD FWP_E_IN_USE_                     = 0x8032000Au;
constexpr DWORD FWP_E_DYNAMIC_SESSION_IN_PROGRESS_= 0x8032000Bu;
constexpr DWORD FWP_E_NO_TXN_IN_PROGRESS_         = 0x8032000Du;
constexpr DWORD FWP_E_TXN_IN_PROGRESS_            = 0x8032000Eu;
constexpr DWORD FWP_E_INCOMPATIBLE_TXN_           = 0x80320011u;
constexpr DWORD FWP_E_LIFETIME_MISMATCH_          = 0x80320016u;
constexpr DWORD FWP_E_BUILTIN_OBJECT_             = 0x80320017u;
constexpr DWORD FWP_E_NULL_POINTER_               = 0x8032001Cu;
constexpr DWORD FWP_E_INVALID_ENUMERATOR_         = 0x8032001Du;
constexpr DWORD FWP_E_INVALID_FLAGS_              = 0x8032001Eu;
constexpr DWORD FWP_E_NULL_DISPLAY_NAME_          = 0x80320023u;
constexpr DWORD FWP_E_INVALID_ACTION_TYPE_        = 0x80320024u;
constexpr DWORD FWP_E_INVALID_WEIGHT_             = 0x80320025u;
constexpr DWORD FWP_E_TYPE_MISMATCH_              = 0x80320027u;
constexpr DWORD FWP_E_INCOMPATIBLE_AUTH_METHOD_   = 0x80320030u;
constexpr DWORD FWP_E_EM_NOT_SUPPORTED_           = 0x80320032u;
constexpr DWORD FWP_E_PROVIDER_CONTEXT_MISMATCH_  = 0x80320034u;
constexpr DWORD FWP_E_INVALID_PARAMETER_          = 0x80320035u;
constexpr DWORD FWP_E_CONNECTIONS_DISABLED_       = 0x80320041u;
constexpr DWORD ERROR_ACCESS_DENIED_              = 5u;
constexpr DWORD ERROR_INVALID_ACL_                = 1336u;
constexpr DWORD ERROR_INVALID_SID_                = 1337u;
constexpr DWORD ERROR_INVALID_SECURITY_DESCR_     = 1338u;
constexpr DWORD RPC_S_SERVER_UNAVAILABLE_         = 1722u;

/* ---- WFP flags & constants ---- */
constexpr UINT32 FWPM_SESSION_FLAG_DYNAMIC_             = 0x00000001u;
constexpr UINT32 FWPM_TXN_READ_ONLY_                    = 0x00000001u;
constexpr UINT16 FWPM_SUBLAYER_FLAG_PERSISTENT_         = 0x0001u;
constexpr UINT32 FWPM_PROVIDER_FLAG_PERSISTENT_         = 0x00000001u;
constexpr UINT32 FWPM_PROVIDER_CONTEXT_FLAG_PERSISTENT_ = 0x00000001u;
constexpr UINT32 FWPM_PROVIDER_CONTEXT_FLAG_DOWNLEVEL_  = 0x00000002u;
constexpr UINT32 FWPM_CALLOUT_FLAG_PERSISTENT_          = 0x00010000u;
constexpr UINT32 FWPM_FILTER_FLAG_PERSISTENT_                  = 0x00000001u;
constexpr UINT32 FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT_        = 0x00000004u;
constexpr UINT32 FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED_ = 0x00000010u;
constexpr UINT32 FWPM_FILTER_FLAG_DISABLED_                    = 0x00000020u;
constexpr UINT32 FWPM_LAYER_FLAG_KERNEL_                = 0x00000001u;
constexpr UINT32 FWPM_LAYER_FLAG_BUILTIN_               = 0x00000002u;

constexpr UINT32 FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_ADD_    = 0x00000001u;
constexpr UINT32 FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_DELETE_ = 0x00000002u;

constexpr UINT32 FWPM_TUNNEL_FLAG_POINT_TO_POINT_               = 0x00000001u;
constexpr UINT32 FWPM_TUNNEL_FLAG_ENABLE_VIRTUAL_IF_TUNNELING_  = 0x00000002u;
constexpr UINT32 FWPM_TUNNEL_FLAG_RESERVED0_                    = 0x00000004u;

constexpr UINT32 SEC_OWNER_INFO_            = 0x00000001u;
constexpr UINT32 SEC_GROUP_INFO_            = 0x00000002u;
constexpr UINT32 SEC_DACL_INFO_             = 0x00000004u;
constexpr UINT32 SEC_SACL_INFO_             = 0x00000008u;
constexpr UINT32 SEC_LABEL_INFO_            = 0x00000010u;
constexpr UINT32 SEC_UNPROTECTED_SACL_INFO_ = 0x10000000u;
constexpr UINT32 SEC_UNPROTECTED_DACL_INFO_ = 0x20000000u;
constexpr UINT32 SEC_PROTECTED_SACL_INFO_   = 0x40000000u;
constexpr UINT32 SEC_PROTECTED_DACL_INFO_   = 0x80000000u;

constexpr UINT16 SE_DACL_PRESENT_   = 0x0004u;
constexpr UINT16 SE_SACL_PRESENT_   = 0x0010u;
constexpr UINT16 SE_DACL_PROTECTED_ = 0x1000u;
constexpr UINT16 SE_SACL_PROTECTED_ = 0x2000u;
constexpr UINT16 SE_SELF_RELATIVE_  = 0x8000u;

enum FWPM_ENGINE_OPTION_ : UINT32 {
    FWPM_ENGINE_COLLECT_NET_EVENTS_           = 0,
    FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS_ = 1,
    FWPM_ENGINE_NAME_CACHE_                   = 2,
    FWPM_ENGINE_MONITOR_IPSEC_CONNECTIONS_    = 3,
    FWPM_ENGINE_PACKET_QUEUING_               = 4,
    FWPM_ENGINE_TXN_WATCHDOG_TIMEOUT_IN_MSEC_ = 5,
    FWPM_ENGINE_OPTION_MAX_                   = 6,
};

enum FWPM_CHANGE_TYPE_ : UINT32 {
    FWPM_CHANGE_ADD_    = 1,
    FWPM_CHANGE_DELETE_ = 2,
};

enum FWPM_PROVIDER_CONTEXT_TYPE_ : UINT32 {
    FWPM_IPSEC_KEYING_CONTEXT_              = 0,
    FWPM_IPSEC_IKE_QM_TRANSPORT_CONTEXT_    = 1,
    FWPM_IPSEC_IKE_QM_TUNNEL_CONTEXT_       = 2,
    FWPM_IPSEC_AUTHIP_QM_TRANSPORT_CONTEXT_ = 3,
    FWPM_IPSEC_AUTHIP_QM_TUNNEL_CONTEXT_    = 4,
    FWPM_IPSEC_IKE_MM_CONTEXT_              = 5,
    FWPM_IPSEC_AUTHIP_MM_CONTEXT_           = 6,
    FWPM_CLASSIFY_OPTIONS_CONTEXT_          = 7,
    FWPM_GENERAL_CONTEXT_                   = 8,
    FWPM_IPSEC_IKEV2_QM_TUNNEL_CONTEXT_     = 9,
    FWPM_IPSEC_IKEV2_MM_CONTEXT_            = 10,
    FWPM_DOSP_CONTEXT_                      = 11,
    FWPM_PROVIDER_CONTEXT_TYPE_MAX_         = 12,
};

enum FWP_IP_VERSION_ : UINT32 {
    FWP_IP_VERSION_V4_   = 0,
    FWP_IP_VERSION_V6_   = 1,
    FWP_IP_VERSION_NONE_ = 2,
    FWP_IP_VERSION_MAX_  = 3,
};

enum FWP_DIRECTION_ : UINT32 {
    FWP_DIRECTION_OUTBOUND_ = 0,
    FWP_DIRECTION_INBOUND_  = 1,
    FWP_DIRECTION_MAX_      = 2,
};

enum IPSEC_TRAFFIC_TYPE_ : UINT32 {
    IPSEC_TRAFFIC_TYPE_TRANSPORT_ = 0,
    IPSEC_TRAFFIC_TYPE_TUNNEL_    = 1,
    IPSEC_TRAFFIC_TYPE_MAX_       = 2,
};

enum IPSEC_TRANSFORM_TYPE_ : UINT32 {
    IPSEC_TRANSFORM_AH_                  = 1,
    IPSEC_TRANSFORM_ESP_AUTH_            = 2,
    IPSEC_TRANSFORM_ESP_CIPHER_          = 3,
    IPSEC_TRANSFORM_ESP_AUTH_AND_CIPHER_ = 4,
    IPSEC_TRANSFORM_ESP_AUTH_FW_         = 5,
    IPSEC_TRANSFORM_TYPE_MAX_            = 6,
};

enum IPSEC_PFS_GROUP_ : UINT32 {
    IPSEC_PFS_NONE_    = 0,
    IPSEC_PFS_1_       = 1,
    IPSEC_PFS_2_       = 2,
    IPSEC_PFS_2048_    = 3,
    IPSEC_PFS_ECP_256_ = 4,
    IPSEC_PFS_ECP_384_ = 5,
    IPSEC_PFS_MM_      = 6,
    IPSEC_PFS_MAX_     = 7,
};

constexpr UINT32 FWP_FILTER_ENUM_FLAG_SORTED_           = 0x00000002u;
constexpr UINT32 FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED_ = 0x00000010u;

constexpr UINT32 FWP_ACTION_FLAG_TERMINATING_     = 0x00001000u;
constexpr UINT32 FWP_ACTION_FLAG_NON_TERMINATING_ = 0x00002000u;
constexpr UINT32 FWP_ACTION_FLAG_CALLOUT_         = 0x00004000u;
constexpr UINT32 FWP_ACTION_BLOCK_                = 0x1u | FWP_ACTION_FLAG_TERMINATING_;
constexpr UINT32 FWP_ACTION_PERMIT_               = 0x2u | FWP_ACTION_FLAG_TERMINATING_;
constexpr UINT32 FWP_ACTION_CALLOUT_TERMINATING_  = 0x3u | FWP_ACTION_FLAG_CALLOUT_ | FWP_ACTION_FLAG_TERMINATING_;
constexpr UINT32 FWP_ACTION_CALLOUT_INSPECTION_   = 0x4u | FWP_ACTION_FLAG_CALLOUT_ | FWP_ACTION_FLAG_NON_TERMINATING_;
constexpr UINT32 FWP_ACTION_CALLOUT_UNKNOWN_      = 0x5u | FWP_ACTION_FLAG_CALLOUT_;
constexpr UINT32 FWP_ACTION_CONTINUE_             = 0x6u | FWP_ACTION_FLAG_NON_TERMINATING_;
constexpr UINT32 FWP_ACTION_NONE_                 = 0x7u;
constexpr UINT32 FWP_ACTION_NONE_NO_MATCH_        = 0x8u;

enum FWP_DATA_TYPE_ : UINT32 {
    FWP_EMPTY_                    = 0,
    FWP_UINT8_                    = 1,
    FWP_UINT16_                   = 2,
    FWP_UINT32_                   = 3,
    FWP_UINT64_                   = 4,
    FWP_INT8_                     = 5,
    FWP_INT16_                    = 6,
    FWP_INT32_                    = 7,
    FWP_INT64_                    = 8,
    FWP_FLOAT_                    = 9,
    FWP_DOUBLE_                   = 10,
    FWP_BYTE_ARRAY16_TYPE_        = 11,
    FWP_BYTE_BLOB_TYPE_           = 12,
    FWP_SID_                      = 13,
    FWP_SECURITY_DESCRIPTOR_TYPE_ = 14,
    FWP_TOKEN_INFORMATION_TYPE_   = 15,
    FWP_TOKEN_ACCESS_INFO_TYPE_   = 16,
    FWP_UNICODE_STRING_TYPE_      = 17,
    FWP_BYTE_ARRAY6_TYPE_         = 18,
    FWP_V4_ADDR_MASK_             = 0x100,
    FWP_V6_ADDR_MASK_             = 0x101,
    FWP_RANGE_TYPE_               = 0x102,
};

/* ---- Windows ABI WFP structs (verified against mingw-w64 on x64 and i386) ---- */
struct FWP_BYTE_ARRAY6_W { UINT8 byteArray6[6]; };
struct FWP_BYTE_ARRAY16_W { UINT8 byteArray16[16]; };
struct FWP_BYTE_BLOB_W { UINT32 size; UINT8 *data; };
static_assert(sizeof(FWP_BYTE_BLOB_W) == (TT_64 ? 16 : 8));

struct FWP_V4_ADDR_AND_MASK_W { UINT32 addr; UINT32 mask; };
struct FWP_V6_ADDR_AND_MASK_W { UINT8 addr[16]; UINT8 prefixLength; };
static_assert(sizeof(FWP_V4_ADDR_AND_MASK_W) == 8);
static_assert(sizeof(FWP_V6_ADDR_AND_MASK_W) == 17);

struct FWP_VALUE0_W {
    UINT32 type;
    union {
        UINT8 uint8;
        UINT16 uint16;
        UINT32 uint32;
        UINT64 *uint64;
        INT8 int8;
        INT16 int16;
        INT32 int32;
        LONGLONG *int64;
        float float32;
        double *double64;
        FWP_BYTE_ARRAY16_W *byteArray16;
        FWP_BYTE_BLOB_W *byteBlob;
        void *sid;
        FWP_BYTE_BLOB_W *sd;
        void *tokenInformation;
        FWP_BYTE_BLOB_W *tokenAccessInformation;
        WCHAR *unicodeString;
        FWP_BYTE_ARRAY6_W *byteArray6;
    };
};
static_assert(sizeof(FWP_VALUE0_W) == (TT_64 ? 16 : 8));
static_assert(offsetof(FWP_VALUE0_W, uint64) == (TT_64 ? 8 : 4));

struct FWP_RANGE0_W {
    FWP_VALUE0_W valueLow;
    FWP_VALUE0_W valueHigh;
};
static_assert(sizeof(FWP_RANGE0_W) == (TT_64 ? 32 : 16));

struct FWP_CONDITION_VALUE0_W {
    UINT32 type;
    union {
        UINT8 uint8;
        UINT16 uint16;
        UINT32 uint32;
        UINT64 *uint64;
        INT8 int8;
        INT16 int16;
        INT32 int32;
        LONGLONG *int64;
        float float32;
        double *double64;
        FWP_BYTE_ARRAY16_W *byteArray16;
        FWP_BYTE_BLOB_W *byteBlob;
        void *sid;
        FWP_BYTE_BLOB_W *sd;
        void *tokenInformation;
        FWP_BYTE_BLOB_W *tokenAccessInformation;
        WCHAR *unicodeString;
        FWP_BYTE_ARRAY6_W *byteArray6;
        FWP_V4_ADDR_AND_MASK_W *v4AddrMask;
        FWP_V6_ADDR_AND_MASK_W *v6AddrMask;
        FWP_RANGE0_W *rangeValue;
    };
};
static_assert(sizeof(FWP_CONDITION_VALUE0_W) == (TT_64 ? 16 : 8));

struct FWPM_DISPLAY_DATA0_W {
    WCHAR *name;
    WCHAR *description;
};
static_assert(sizeof(FWPM_DISPLAY_DATA0_W) == (TT_64 ? 16 : 8));

struct FWPM_ACTION0_W {
    UINT32 type;
    union {
        GUID filterType;
        GUID calloutKey;
    };
};
static_assert(sizeof(FWPM_ACTION0_W) == 20);

struct FWPM_SESSION0_W {
    GUID sessionKey;
    FWPM_DISPLAY_DATA0_W displayData;
    UINT32 flags;
    UINT32 txnWaitTimeoutInMSec;
    DWORD processId;
    void *sid;
    WCHAR *username;
    BOOL kernelMode;
};
static_assert(sizeof(FWPM_SESSION0_W) == (TT_64 ? 72 : 48));
static_assert(offsetof(FWPM_SESSION0_W, displayData) == 16);
static_assert(offsetof(FWPM_SESSION0_W, flags) == (TT_64 ? 32 : 24));
static_assert(offsetof(FWPM_SESSION0_W, sid) == (TT_64 ? 48 : 36));
static_assert(offsetof(FWPM_SESSION0_W, kernelMode) == (TT_64 ? 64 : 44));

struct FWPM_SUBLAYER0_W {
    GUID subLayerKey;
    FWPM_DISPLAY_DATA0_W displayData;
    UINT16 flags;
    GUID *providerKey;
    FWP_BYTE_BLOB_W providerData;
    UINT16 weight;
};
static_assert(sizeof(FWPM_SUBLAYER0_W) == (TT_64 ? 72 : 44));
static_assert(offsetof(FWPM_SUBLAYER0_W, flags) == (TT_64 ? 32 : 24));
static_assert(offsetof(FWPM_SUBLAYER0_W, providerKey) == (TT_64 ? 40 : 28));
static_assert(offsetof(FWPM_SUBLAYER0_W, providerData) == (TT_64 ? 48 : 32));
static_assert(offsetof(FWPM_SUBLAYER0_W, weight) == (TT_64 ? 64 : 40));

struct FWPM_SUBLAYER_ENUM_TEMPLATE0_W {
    GUID *providerKey;
};
static_assert(sizeof(FWPM_SUBLAYER_ENUM_TEMPLATE0_W) == (TT_64 ? 8 : 4));

struct FWPM_FILTER_CONDITION0_W {
    GUID fieldKey;
    UINT32 matchType;
    FWP_CONDITION_VALUE0_W conditionValue;
};
static_assert(sizeof(FWPM_FILTER_CONDITION0_W) == (TT_64 ? 40 : 28));
static_assert(offsetof(FWPM_FILTER_CONDITION0_W, matchType) == 16);
static_assert(offsetof(FWPM_FILTER_CONDITION0_W, conditionValue) == (TT_64 ? 24 : 20));

struct FWPM_FILTER_ENUM_TEMPLATE0_W {
    GUID *providerKey;
    GUID layerKey;
    UINT32 enumType;
    UINT32 flags;
    void *providerContextTemplate;
    UINT32 numFilterConditions;
    FWPM_FILTER_CONDITION0_W *filterCondition;
    UINT32 actionMask;
    GUID *calloutKey;
};
static_assert(sizeof(FWPM_FILTER_ENUM_TEMPLATE0_W) == (TT_64 ? 72 : 48));
static_assert(offsetof(FWPM_FILTER_ENUM_TEMPLATE0_W, enumType) == (TT_64 ? 24 : 20));
static_assert(offsetof(FWPM_FILTER_ENUM_TEMPLATE0_W, providerContextTemplate) == (TT_64 ? 32 : 28));
static_assert(offsetof(FWPM_FILTER_ENUM_TEMPLATE0_W, filterCondition) == (TT_64 ? 48 : 36));
static_assert(offsetof(FWPM_FILTER_ENUM_TEMPLATE0_W, calloutKey) == (TT_64 ? 64 : 44));

struct FWPM_FILTER0_W {
    GUID filterKey;
    FWPM_DISPLAY_DATA0_W displayData;
    UINT32 flags;
    GUID *providerKey;
    FWP_BYTE_BLOB_W providerData;
    GUID layerKey;
    GUID subLayerKey;
    FWP_VALUE0_W weight;
    UINT32 numFilterConditions;
    FWPM_FILTER_CONDITION0_W *filterCondition;
    FWPM_ACTION0_W action;
    union {
        alignas(8) UINT64 rawContext;
        GUID providerContextKey;
    };
    GUID *reserved;
    alignas(8) UINT64 filterId;
    FWP_VALUE0_W effectiveWeight;
};
static_assert(sizeof(FWPM_FILTER0_W) == (TT_64 ? 200 : 152));
static_assert(offsetof(FWPM_FILTER0_W, displayData) == 16);
static_assert(offsetof(FWPM_FILTER0_W, flags) == (TT_64 ? 32 : 24));
static_assert(offsetof(FWPM_FILTER0_W, providerKey) == (TT_64 ? 40 : 28));
static_assert(offsetof(FWPM_FILTER0_W, providerData) == (TT_64 ? 48 : 32));
static_assert(offsetof(FWPM_FILTER0_W, layerKey) == (TT_64 ? 64 : 40));
static_assert(offsetof(FWPM_FILTER0_W, subLayerKey) == (TT_64 ? 80 : 56));
static_assert(offsetof(FWPM_FILTER0_W, weight) == (TT_64 ? 96 : 72));
static_assert(offsetof(FWPM_FILTER0_W, numFilterConditions) == (TT_64 ? 112 : 80));
static_assert(offsetof(FWPM_FILTER0_W, filterCondition) == (TT_64 ? 120 : 84));
static_assert(offsetof(FWPM_FILTER0_W, action) == (TT_64 ? 128 : 88));
static_assert(offsetof(FWPM_FILTER0_W, rawContext) == (TT_64 ? 152 : 112));
static_assert(offsetof(FWPM_FILTER0_W, reserved) == (TT_64 ? 168 : 128));
static_assert(offsetof(FWPM_FILTER0_W, filterId) == (TT_64 ? 176 : 136));
static_assert(offsetof(FWPM_FILTER0_W, effectiveWeight) == (TT_64 ? 184 : 144));

struct FWPM_PROVIDER0_W {
    GUID providerKey;
    FWPM_DISPLAY_DATA0_W displayData;
    UINT32 flags;
    FWP_BYTE_BLOB_W providerData;
    WCHAR *serviceName;
};
static_assert(sizeof(FWPM_PROVIDER0_W) == (TT_64 ? 64 : 40));
static_assert(offsetof(FWPM_PROVIDER0_W, flags) == (TT_64 ? 32 : 24));
static_assert(offsetof(FWPM_PROVIDER0_W, providerData) == (TT_64 ? 40 : 28));
static_assert(offsetof(FWPM_PROVIDER0_W, serviceName) == (TT_64 ? 56 : 36));

struct FWPM_PROVIDER_ENUM_TEMPLATE0_W { alignas(8) UINT64 reserved; };
static_assert(sizeof(FWPM_PROVIDER_ENUM_TEMPLATE0_W) == 8);
static_assert(alignof(FWPM_PROVIDER_ENUM_TEMPLATE0_W) == 8);

struct FWPM_FIELD0_W {
    GUID *fieldKey;
    UINT32 type;
    UINT32 dataType;
};
static_assert(sizeof(FWPM_FIELD0_W) == (TT_64 ? 16 : 12));

struct FWPM_LAYER0_W {
    GUID layerKey;
    FWPM_DISPLAY_DATA0_W displayData;
    UINT32 flags;
    UINT32 numFields;
    FWPM_FIELD0_W *field;
    GUID defaultSubLayerKey;
    UINT16 layerId;
};
static_assert(sizeof(FWPM_LAYER0_W) == (TT_64 ? 72 : 56));
static_assert(offsetof(FWPM_LAYER0_W, numFields) == (TT_64 ? 36 : 28));
static_assert(offsetof(FWPM_LAYER0_W, field) == (TT_64 ? 40 : 32));
static_assert(offsetof(FWPM_LAYER0_W, defaultSubLayerKey) == (TT_64 ? 48 : 36));
static_assert(offsetof(FWPM_LAYER0_W, layerId) == (TT_64 ? 64 : 52));

struct FWPM_LAYER_ENUM_TEMPLATE0_W { alignas(8) UINT64 reserved; };
static_assert(sizeof(FWPM_LAYER_ENUM_TEMPLATE0_W) == 8);
static_assert(alignof(FWPM_LAYER_ENUM_TEMPLATE0_W) == 8);

struct FWPM_CALLOUT0_W {
    GUID calloutKey;
    FWPM_DISPLAY_DATA0_W displayData;
    UINT32 flags;
    GUID *providerKey;
    FWP_BYTE_BLOB_W providerData;
    GUID applicableLayer;
    UINT32 calloutId;
};
static_assert(sizeof(FWPM_CALLOUT0_W) == (TT_64 ? 88 : 60));
static_assert(offsetof(FWPM_CALLOUT0_W, flags) == (TT_64 ? 32 : 24));
static_assert(offsetof(FWPM_CALLOUT0_W, providerKey) == (TT_64 ? 40 : 28));
static_assert(offsetof(FWPM_CALLOUT0_W, providerData) == (TT_64 ? 48 : 32));
static_assert(offsetof(FWPM_CALLOUT0_W, applicableLayer) == (TT_64 ? 64 : 40));
static_assert(offsetof(FWPM_CALLOUT0_W, calloutId) == (TT_64 ? 80 : 56));

struct FWPM_CALLOUT_ENUM_TEMPLATE0_W {
    GUID *providerKey;
    GUID layerKey;
};
static_assert(sizeof(FWPM_CALLOUT_ENUM_TEMPLATE0_W) == (TT_64 ? 24 : 20));

struct FWPM_SESSION_ENUM_TEMPLATE0_W { alignas(8) UINT64 reserved; };
static_assert(sizeof(FWPM_SESSION_ENUM_TEMPLATE0_W) == 8);
static_assert(alignof(FWPM_SESSION_ENUM_TEMPLATE0_W) == 8);

struct LUID_W {
    DWORD LowPart;
    INT32 HighPart;
};
static_assert(sizeof(LUID_W) == 8);

struct SD_RELATIVE_W {
    UINT8  Revision;
    UINT8  Sbz1;
    UINT16 Control;
    UINT32 Owner;
    UINT32 Group;
    UINT32 Sacl;
    UINT32 Dacl;
};
static_assert(sizeof(SD_RELATIVE_W) == 20);

struct SD_ABSOLUTE_W {
    UINT8  Revision;
    UINT8  Sbz1;
    UINT16 Control;
    void  *Owner;
    void  *Group;
    void  *Sacl;
    void  *Dacl;
};
static_assert(sizeof(SD_ABSOLUTE_W) == (TT_64 ? 40 : 20));

struct ACL_HDR_W {
    UINT8  AclRevision;
    UINT8  Sbz1;
    UINT16 AclSize;
    UINT16 AceCount;
    UINT16 Sbz2;
};
static_assert(sizeof(ACL_HDR_W) == 8);

/* ---- Provider Context, IPsec Policy, Subscription, NetEvent & SA Context ABI structs ---- */
struct FWPM_CLASSIFY_OPTION0_W {
    UINT32 type;
    FWP_VALUE0_W value;
};
static_assert(sizeof(FWPM_CLASSIFY_OPTION0_W) == (TT_64 ? 24 : 12));
static_assert(offsetof(FWPM_CLASSIFY_OPTION0_W, value) == (TT_64 ? 8 : 4));

struct FWPM_CLASSIFY_OPTIONS0_W {
    UINT32 numOptions;
    FWPM_CLASSIFY_OPTION0_W *options;
};
static_assert(sizeof(FWPM_CLASSIFY_OPTIONS0_W) == (TT_64 ? 16 : 8));

struct IPSEC_KEYING_POLICY0_W {
    UINT32 numKeyMods;
    GUID *keyModKeys;
};
static_assert(sizeof(IPSEC_KEYING_POLICY0_W) == (TT_64 ? 16 : 8));
static_assert(offsetof(IPSEC_KEYING_POLICY0_W, keyModKeys) == (TT_64 ? 8 : 4));

struct IPSEC_SA_LIFETIME0_W {
    UINT32 lifetimeSeconds;
    UINT32 lifetimeKilobytes;
    UINT32 lifetimePackets;
};
static_assert(sizeof(IPSEC_SA_LIFETIME0_W) == 12);

struct IPSEC_SA_IDLE_TIMEOUT0_W {
    UINT32 idleTimeoutSeconds;
    UINT32 idleTimeoutSecondsFailOver;
};
static_assert(sizeof(IPSEC_SA_IDLE_TIMEOUT0_W) == 8);

struct IPSEC_AUTH_TRANSFORM_ID0_W {
    UINT32 authType;
    UINT32 authConfig;
};
static_assert(sizeof(IPSEC_AUTH_TRANSFORM_ID0_W) == 8);

struct IPSEC_CIPHER_TRANSFORM_ID0_W {
    UINT32 cipherType;
    UINT32 cipherConfig;
};
static_assert(sizeof(IPSEC_CIPHER_TRANSFORM_ID0_W) == 8);

struct IPSEC_AUTH_TRANSFORM0_W {
    IPSEC_AUTH_TRANSFORM_ID0_W authTransformId;
    GUID *cryptoModuleId;
};
static_assert(sizeof(IPSEC_AUTH_TRANSFORM0_W) == (TT_64 ? 16 : 12));
static_assert(offsetof(IPSEC_AUTH_TRANSFORM0_W, cryptoModuleId) == 8);

struct IPSEC_CIPHER_TRANSFORM0_W {
    IPSEC_CIPHER_TRANSFORM_ID0_W cipherTransformId;
    GUID *cryptoModuleId;
};
static_assert(sizeof(IPSEC_CIPHER_TRANSFORM0_W) == (TT_64 ? 16 : 12));
static_assert(offsetof(IPSEC_CIPHER_TRANSFORM0_W, cryptoModuleId) == 8);

struct IPSEC_AUTH_AND_CIPHER_TRANSFORM0_W {
    IPSEC_AUTH_TRANSFORM0_W authTransform;
    IPSEC_CIPHER_TRANSFORM0_W cipherTransform;
};
static_assert(sizeof(IPSEC_AUTH_AND_CIPHER_TRANSFORM0_W) == (TT_64 ? 32 : 24));
static_assert(offsetof(IPSEC_AUTH_AND_CIPHER_TRANSFORM0_W, cipherTransform) == (TT_64 ? 16 : 12));

struct IPSEC_SA_TRANSFORM0_W {
    UINT32 ipsecTransformType;
    union {
        IPSEC_AUTH_TRANSFORM0_W *ahTransform;
        IPSEC_AUTH_TRANSFORM0_W *espAuthTransform;
        IPSEC_CIPHER_TRANSFORM0_W *espCipherTransform;
        IPSEC_AUTH_AND_CIPHER_TRANSFORM0_W *espAuthAndCipherTransform;
        IPSEC_AUTH_TRANSFORM0_W *espAuthFwTransform;
    };
};
static_assert(sizeof(IPSEC_SA_TRANSFORM0_W) == (TT_64 ? 16 : 8));
static_assert(offsetof(IPSEC_SA_TRANSFORM0_W, ahTransform) == (TT_64 ? 8 : 4));

struct IPSEC_PROPOSAL0_W {
    IPSEC_SA_LIFETIME0_W lifetime;
    UINT32 numSaTransforms;
    IPSEC_SA_TRANSFORM0_W *saTransforms;
    UINT32 pfsGroup;
};
static_assert(sizeof(IPSEC_PROPOSAL0_W) == (TT_64 ? 32 : 24));
static_assert(offsetof(IPSEC_PROPOSAL0_W, numSaTransforms) == 12);
static_assert(offsetof(IPSEC_PROPOSAL0_W, saTransforms) == 16);
static_assert(offsetof(IPSEC_PROPOSAL0_W, pfsGroup) == (TT_64 ? 24 : 20));

struct IPSEC_TUNNEL_ENDPOINTS0_W {
    UINT32 ipVersion;
    union {
        UINT32 localV4Address;
        UINT8 localV6Address[16];
    };
    union {
        UINT32 remoteV4Address;
        UINT8 remoteV6Address[16];
    };
};
static_assert(sizeof(IPSEC_TUNNEL_ENDPOINTS0_W) == 36);
static_assert(offsetof(IPSEC_TUNNEL_ENDPOINTS0_W, localV4Address) == 4);
static_assert(offsetof(IPSEC_TUNNEL_ENDPOINTS0_W, remoteV4Address) == 20);

struct IPSEC_TRANSPORT_POLICY0_W {
    UINT32 numIpsecProposals;
    IPSEC_PROPOSAL0_W *ipsecProposals;
    UINT32 flags;
    UINT32 ndAllowClearTimeoutSeconds;
    IPSEC_SA_IDLE_TIMEOUT0_W saIdleTimeout;
    void *emPolicy;
};
static_assert(sizeof(IPSEC_TRANSPORT_POLICY0_W) == (TT_64 ? 40 : 28));
static_assert(offsetof(IPSEC_TRANSPORT_POLICY0_W, ipsecProposals) == (TT_64 ? 8 : 4));
static_assert(offsetof(IPSEC_TRANSPORT_POLICY0_W, flags) == (TT_64 ? 16 : 8));
static_assert(offsetof(IPSEC_TRANSPORT_POLICY0_W, saIdleTimeout) == (TT_64 ? 24 : 16));
static_assert(offsetof(IPSEC_TRANSPORT_POLICY0_W, emPolicy) == (TT_64 ? 32 : 24));

struct IPSEC_TUNNEL_POLICY0_W {
    UINT32 flags;
    UINT32 numIpsecProposals;
    IPSEC_PROPOSAL0_W *ipsecProposals;
    IPSEC_TUNNEL_ENDPOINTS0_W tunnelEndpoints;
    IPSEC_SA_IDLE_TIMEOUT0_W saIdleTimeout;
    void *emPolicy;
};
static_assert(sizeof(IPSEC_TUNNEL_POLICY0_W) == (TT_64 ? 72 : 60));
static_assert(offsetof(IPSEC_TUNNEL_POLICY0_W, numIpsecProposals) == 4);
static_assert(offsetof(IPSEC_TUNNEL_POLICY0_W, ipsecProposals) == 8);
static_assert(offsetof(IPSEC_TUNNEL_POLICY0_W, tunnelEndpoints) == (TT_64 ? 16 : 12));
static_assert(offsetof(IPSEC_TUNNEL_POLICY0_W, saIdleTimeout) == (TT_64 ? 52 : 48));
static_assert(offsetof(IPSEC_TUNNEL_POLICY0_W, emPolicy) == (TT_64 ? 64 : 56));

struct IKEEXT_CIPHER_ALGORITHM0_W {
    UINT32 algoIdentifier;
    UINT32 keyLen;
    UINT32 rounds;
};
struct IKEEXT_INTEGRITY_ALGORITHM0_W {
    UINT32 algoIdentifier;
};
struct IKEEXT_PROPOSAL0_W {
    IKEEXT_CIPHER_ALGORITHM0_W cipherAlgorithm;
    IKEEXT_INTEGRITY_ALGORITHM0_W integrityAlgorithm;
    UINT32 maxLifetimeSeconds;
    UINT32 dhGroup;
    UINT32 quickModeLimit;
};
static_assert(sizeof(IKEEXT_PROPOSAL0_W) == 28);

struct IKEEXT_POLICY0_W {
    UINT32 softExpirationTime;
    UINT32 numAuthenticationMethods;
    void *authenticationMethods;
    UINT32 initiatorImpersonationType;
    UINT32 numIkeProposals;
    IKEEXT_PROPOSAL0_W *ikeProposals;
    UINT32 flags;
    UINT32 maxDynamicFilters;
};
static_assert(sizeof(IKEEXT_POLICY0_W) == (TT_64 ? 40 : 32));
static_assert(offsetof(IKEEXT_POLICY0_W, authenticationMethods) == 8);
static_assert(offsetof(IKEEXT_POLICY0_W, initiatorImpersonationType) == (TT_64 ? 16 : 12));
static_assert(offsetof(IKEEXT_POLICY0_W, numIkeProposals) == (TT_64 ? 20 : 16));
static_assert(offsetof(IKEEXT_POLICY0_W, ikeProposals) == (TT_64 ? 24 : 20));
static_assert(offsetof(IKEEXT_POLICY0_W, flags) == (TT_64 ? 32 : 24));
static_assert(offsetof(IKEEXT_POLICY0_W, maxDynamicFilters) == (TT_64 ? 36 : 28));

struct FWPM_PROVIDER_CONTEXT0_W {
    GUID providerContextKey;
    FWPM_DISPLAY_DATA0_W displayData;
    UINT32 flags;
    GUID *providerKey;
    FWP_BYTE_BLOB_W providerData;
    UINT32 type;
    union {
        IPSEC_KEYING_POLICY0_W *keyingPolicy;
        IPSEC_TRANSPORT_POLICY0_W *ikeQmTransportPolicy;
        IPSEC_TUNNEL_POLICY0_W *ikeQmTunnelPolicy;
        IPSEC_TRANSPORT_POLICY0_W *authipQmTransportPolicy;
        IPSEC_TUNNEL_POLICY0_W *authipQmTunnelPolicy;
        IKEEXT_POLICY0_W *ikeMmPolicy;
        IKEEXT_POLICY0_W *authIpMmPolicy;
        FWP_BYTE_BLOB_W *dataBuffer;
        FWPM_CLASSIFY_OPTIONS0_W *classifyOptions;
    };
    alignas(8) UINT64 providerContextId;
};
static_assert(sizeof(FWPM_PROVIDER_CONTEXT0_W) == (TT_64 ? 88 : 56));
static_assert(offsetof(FWPM_PROVIDER_CONTEXT0_W, displayData) == 16);
static_assert(offsetof(FWPM_PROVIDER_CONTEXT0_W, flags) == (TT_64 ? 32 : 24));
static_assert(offsetof(FWPM_PROVIDER_CONTEXT0_W, providerKey) == (TT_64 ? 40 : 28));
static_assert(offsetof(FWPM_PROVIDER_CONTEXT0_W, providerData) == (TT_64 ? 48 : 32));
static_assert(offsetof(FWPM_PROVIDER_CONTEXT0_W, type) == (TT_64 ? 64 : 40));
static_assert(offsetof(FWPM_PROVIDER_CONTEXT0_W, dataBuffer) == (TT_64 ? 72 : 44));
static_assert(offsetof(FWPM_PROVIDER_CONTEXT0_W, providerContextId) == (TT_64 ? 80 : 48));

struct FWPM_PROVIDER_CONTEXT_ENUM_TEMPLATE0_W {
    GUID *providerKey;
    UINT32 providerContextType;
};
static_assert(sizeof(FWPM_PROVIDER_CONTEXT_ENUM_TEMPLATE0_W) == (TT_64 ? 16 : 8));
static_assert(offsetof(FWPM_PROVIDER_CONTEXT_ENUM_TEMPLATE0_W, providerContextType) == (TT_64 ? 8 : 4));

/* ---- Subscription & Change ABI structs ---- */
struct FWPM_CALLOUT_SUBSCRIPTION0_W {
    FWPM_CALLOUT_ENUM_TEMPLATE0_W *enumTemplate;
    UINT32 flags;
    GUID sessionKey;
};
static_assert(sizeof(FWPM_CALLOUT_SUBSCRIPTION0_W) == (TT_64 ? 32 : 24));
static_assert(offsetof(FWPM_CALLOUT_SUBSCRIPTION0_W, flags) == (TT_64 ? 8 : 4));
static_assert(offsetof(FWPM_CALLOUT_SUBSCRIPTION0_W, sessionKey) == (TT_64 ? 12 : 8));

struct FWPM_CALLOUT_CHANGE0_W {
    UINT32 changeType;
    GUID calloutKey;
    UINT32 calloutId;
};
static_assert(sizeof(FWPM_CALLOUT_CHANGE0_W) == 24);
static_assert(offsetof(FWPM_CALLOUT_CHANGE0_W, calloutKey) == 4);
static_assert(offsetof(FWPM_CALLOUT_CHANGE0_W, calloutId) == 20);

struct FWPM_FILTER_SUBSCRIPTION0_W {
    FWPM_FILTER_ENUM_TEMPLATE0_W *enumTemplate;
    UINT32 flags;
    GUID sessionKey;
};
static_assert(sizeof(FWPM_FILTER_SUBSCRIPTION0_W) == (TT_64 ? 32 : 24));
static_assert(offsetof(FWPM_FILTER_SUBSCRIPTION0_W, flags) == (TT_64 ? 8 : 4));
static_assert(offsetof(FWPM_FILTER_SUBSCRIPTION0_W, sessionKey) == (TT_64 ? 12 : 8));

struct FWPM_FILTER_CHANGE0_W {
    UINT32 changeType;
    GUID filterKey;
    alignas(8) UINT64 filterId;
};
static_assert(sizeof(FWPM_FILTER_CHANGE0_W) == 32);
static_assert(offsetof(FWPM_FILTER_CHANGE0_W, filterKey) == 4);
static_assert(offsetof(FWPM_FILTER_CHANGE0_W, filterId) == 24);

struct FWPM_PROVIDER_SUBSCRIPTION0_W {
    FWPM_PROVIDER_ENUM_TEMPLATE0_W *enumTemplate;
    UINT32 flags;
    GUID sessionKey;
};
static_assert(sizeof(FWPM_PROVIDER_SUBSCRIPTION0_W) == (TT_64 ? 32 : 24));
static_assert(offsetof(FWPM_PROVIDER_SUBSCRIPTION0_W, flags) == (TT_64 ? 8 : 4));
static_assert(offsetof(FWPM_PROVIDER_SUBSCRIPTION0_W, sessionKey) == (TT_64 ? 12 : 8));

struct FWPM_PROVIDER_CHANGE0_W {
    UINT32 changeType;
    GUID providerKey;
};
static_assert(sizeof(FWPM_PROVIDER_CHANGE0_W) == 20);
static_assert(offsetof(FWPM_PROVIDER_CHANGE0_W, providerKey) == 4);

struct FWPM_PROVIDER_CONTEXT_SUBSCRIPTION0_W {
    FWPM_PROVIDER_CONTEXT_ENUM_TEMPLATE0_W *enumTemplate;
    UINT32 flags;
    GUID sessionKey;
};
static_assert(sizeof(FWPM_PROVIDER_CONTEXT_SUBSCRIPTION0_W) == (TT_64 ? 32 : 24));
static_assert(offsetof(FWPM_PROVIDER_CONTEXT_SUBSCRIPTION0_W, flags) == (TT_64 ? 8 : 4));
static_assert(offsetof(FWPM_PROVIDER_CONTEXT_SUBSCRIPTION0_W, sessionKey) == (TT_64 ? 12 : 8));

struct FWPM_PROVIDER_CONTEXT_CHANGE0_W {
    UINT32 changeType;
    GUID providerContextKey;
    alignas(8) UINT64 providerContextId;
};
static_assert(sizeof(FWPM_PROVIDER_CONTEXT_CHANGE0_W) == 32);
static_assert(offsetof(FWPM_PROVIDER_CONTEXT_CHANGE0_W, providerContextKey) == 4);
static_assert(offsetof(FWPM_PROVIDER_CONTEXT_CHANGE0_W, providerContextId) == 24);

struct FWPM_SUBLAYER_SUBSCRIPTION0_W {
    FWPM_SUBLAYER_ENUM_TEMPLATE0_W *enumTemplate;
    UINT32 flags;
    GUID sessionKey;
};
static_assert(sizeof(FWPM_SUBLAYER_SUBSCRIPTION0_W) == (TT_64 ? 32 : 24));
static_assert(offsetof(FWPM_SUBLAYER_SUBSCRIPTION0_W, flags) == (TT_64 ? 8 : 4));
static_assert(offsetof(FWPM_SUBLAYER_SUBSCRIPTION0_W, sessionKey) == (TT_64 ? 12 : 8));

struct FWPM_SUBLAYER_CHANGE0_W {
    UINT32 changeType;
    GUID subLayerKey;
};
static_assert(sizeof(FWPM_SUBLAYER_CHANGE0_W) == 20);
static_assert(offsetof(FWPM_SUBLAYER_CHANGE0_W, subLayerKey) == 4);

typedef void (WINAPI *FWPM_CALLOUT_CHANGE_CALLBACK0_W)(void *context, const FWPM_CALLOUT_CHANGE0_W *change);
typedef void (WINAPI *FWPM_FILTER_CHANGE_CALLBACK0_W)(void *context, const FWPM_FILTER_CHANGE0_W *change);
typedef void (WINAPI *FWPM_PROVIDER_CHANGE_CALLBACK0_W)(void *context, const FWPM_PROVIDER_CHANGE0_W *change);
typedef void (WINAPI *FWPM_PROVIDER_CONTEXT_CHANGE_CALLBACK0_W)(void *context, const FWPM_PROVIDER_CONTEXT_CHANGE0_W *change);
typedef void (WINAPI *FWPM_SUBLAYER_CHANGE_CALLBACK0_W)(void *context, const FWPM_SUBLAYER_CHANGE0_W *change);

/* ---- NetEvent & IPsec Statistics / SA Context ABI structs ---- */
struct FILETIME_W {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};
struct FWPM_NET_EVENT_ENUM_TEMPLATE0_W {
    FILETIME_W startTime;
    FILETIME_W endTime;
    UINT32 numFilterConditions;
    FWPM_FILTER_CONDITION0_W *filterCondition;
};
static_assert(sizeof(FWPM_NET_EVENT_ENUM_TEMPLATE0_W) == (TT_64 ? 32 : 24));
static_assert(offsetof(FWPM_NET_EVENT_ENUM_TEMPLATE0_W, endTime) == 8);
static_assert(offsetof(FWPM_NET_EVENT_ENUM_TEMPLATE0_W, numFilterConditions) == 16);
static_assert(offsetof(FWPM_NET_EVENT_ENUM_TEMPLATE0_W, filterCondition) == (TT_64 ? 24 : 20));

struct IPSEC_AGGREGATE_SA_STATISTICS0_W {
    UINT32 activeSas;
    UINT32 pendingSaNegotiations;
    UINT32 totalSasAdded;
    UINT32 totalSasDeleted;
    UINT32 successfulRekeys;
    UINT32 activeTunnels;
    UINT32 offloadedSas;
};
struct IPSEC_ESP_DROP_PACKET_STATISTICS0_W {
    UINT32 invalidSpisOnInbound;
    UINT32 decryptionFailuresOnInbound;
    UINT32 authenticationFailuresOnInbound;
    UINT32 replayCheckFailuresOnInbound;
    UINT32 saNotInitializedOnInbound;
};
struct IPSEC_AH_DROP_PACKET_STATISTICS0_W {
    UINT32 invalidSpisOnInbound;
    UINT32 authenticationFailuresOnInbound;
    UINT32 replayCheckFailuresOnInbound;
    UINT32 saNotInitializedOnInbound;
};
struct IPSEC_AGGREGATE_DROP_PACKET_STATISTICS0_W {
    UINT32 invalidSpisOnInbound;
    UINT32 decryptionFailuresOnInbound;
    UINT32 authenticationFailuresOnInbound;
    UINT32 udpEspValidationFailuresOnInbound;
    UINT32 replayCheckFailuresOnInbound;
    UINT32 invalidClearTextInbound;
    UINT32 saNotInitializedOnInbound;
    UINT32 receiveOverIncorrectSaInbound;
    UINT32 secureReceivesNotMatchingFilters;
};
struct IPSEC_TRAFFIC_STATISTICS0_W {
    alignas(8) UINT64 encryptedByteCount;
    alignas(8) UINT64 authenticatedAHByteCount;
    alignas(8) UINT64 authenticatedESPByteCount;
    alignas(8) UINT64 transportByteCount;
    alignas(8) UINT64 tunnelByteCount;
    alignas(8) UINT64 offloadByteCount;
};
struct IPSEC_STATISTICS0_W {
    IPSEC_AGGREGATE_SA_STATISTICS0_W aggregateSaStatistics;
    IPSEC_ESP_DROP_PACKET_STATISTICS0_W espDropPacketStatistics;
    IPSEC_AH_DROP_PACKET_STATISTICS0_W ahDropPacketStatistics;
    IPSEC_AGGREGATE_DROP_PACKET_STATISTICS0_W aggregateDropPacketStatistics;
    IPSEC_TRAFFIC_STATISTICS0_W inboundTrafficStatistics;
    IPSEC_TRAFFIC_STATISTICS0_W outboundTrafficStatistics;
};
static_assert(sizeof(IPSEC_STATISTICS0_W) == 200);
static_assert(offsetof(IPSEC_STATISTICS0_W, espDropPacketStatistics) == 28);
static_assert(offsetof(IPSEC_STATISTICS0_W, ahDropPacketStatistics) == 48);
static_assert(offsetof(IPSEC_STATISTICS0_W, aggregateDropPacketStatistics) == 64);
static_assert(offsetof(IPSEC_STATISTICS0_W, inboundTrafficStatistics) == 104);
static_assert(offsetof(IPSEC_STATISTICS0_W, outboundTrafficStatistics) == 152);

struct IPSEC_TRAFFIC0_W {
    UINT32 ipVersion;
    union {
        UINT32 localV4Address;
        UINT8 localV6Address[16];
    };
    union {
        UINT32 remoteV4Address;
        UINT8 remoteV6Address[16];
    };
    UINT32 trafficType;
    union {
        alignas(8) UINT64 ipsecFilterId;
        alignas(8) UINT64 tunnelPolicyId;
    };
    UINT16 remotePort;
};
static_assert(sizeof(IPSEC_TRAFFIC0_W) == 56);
static_assert(offsetof(IPSEC_TRAFFIC0_W, localV4Address) == 4);
static_assert(offsetof(IPSEC_TRAFFIC0_W, remoteV4Address) == 20);
static_assert(offsetof(IPSEC_TRAFFIC0_W, trafficType) == 36);
static_assert(offsetof(IPSEC_TRAFFIC0_W, ipsecFilterId) == 40);
static_assert(offsetof(IPSEC_TRAFFIC0_W, remotePort) == 48);

struct IPSEC_V4_UDP_ENCAPSULATION0_W {
    UINT16 localUdpEncapPort;
    UINT16 remoteUdpEncapPort;
};
static_assert(sizeof(IPSEC_V4_UDP_ENCAPSULATION0_W) == 4);

struct IPSEC_SA_AUTH_INFORMATION0_W {
    IPSEC_AUTH_TRANSFORM0_W authTransform;
    FWP_BYTE_BLOB_W authKey;
};
static_assert(sizeof(IPSEC_SA_AUTH_INFORMATION0_W) == (TT_64 ? 32 : 20));
static_assert(offsetof(IPSEC_SA_AUTH_INFORMATION0_W, authKey) == (TT_64 ? 16 : 12));

struct IPSEC_SA_CIPHER_INFORMATION0_W {
    IPSEC_CIPHER_TRANSFORM0_W cipherTransform;
    FWP_BYTE_BLOB_W cipherKey;
};
static_assert(sizeof(IPSEC_SA_CIPHER_INFORMATION0_W) == (TT_64 ? 32 : 20));
static_assert(offsetof(IPSEC_SA_CIPHER_INFORMATION0_W, cipherKey) == (TT_64 ? 16 : 12));

struct IPSEC_SA_AUTH_AND_CIPHER_INFORMATION0_W {
    IPSEC_SA_CIPHER_INFORMATION0_W saCipherInformation;
    IPSEC_SA_AUTH_INFORMATION0_W saAuthInformation;
};
static_assert(sizeof(IPSEC_SA_AUTH_AND_CIPHER_INFORMATION0_W) == (TT_64 ? 64 : 40));
static_assert(offsetof(IPSEC_SA_AUTH_AND_CIPHER_INFORMATION0_W, saAuthInformation) == (TT_64 ? 32 : 20));

struct IPSEC_SA0_W {
    UINT32 spi;
    UINT32 saTransformType;
    union {
        IPSEC_SA_AUTH_INFORMATION0_W *ahInformation;
        IPSEC_SA_AUTH_INFORMATION0_W *espAuthInformation;
        IPSEC_SA_CIPHER_INFORMATION0_W *espCipherInformation;
        IPSEC_SA_AUTH_AND_CIPHER_INFORMATION0_W *espAuthAndCipherInformation;
        IPSEC_SA_AUTH_INFORMATION0_W *espAuthFwInformation;
    };
};
static_assert(sizeof(IPSEC_SA0_W) == (TT_64 ? 16 : 12));
static_assert(offsetof(IPSEC_SA0_W, saTransformType) == 4);
static_assert(offsetof(IPSEC_SA0_W, ahInformation) == 8);

struct IPSEC_TOKEN0_W {
    UINT32 type;
    UINT32 principal;
    UINT32 mode;
    alignas(8) UINT64 token;
};
static_assert(sizeof(IPSEC_TOKEN0_W) == 24);
static_assert(offsetof(IPSEC_TOKEN0_W, token) == 16);

struct IPSEC_ID0_W {
    WCHAR *mmTargetName;
    WCHAR *emTargetName;
    UINT32 numTokens;
    IPSEC_TOKEN0_W *tokens;
    alignas(8) UINT64 explicitCredentials;
    alignas(8) UINT64 logonId;
};
static_assert(sizeof(IPSEC_ID0_W) == (TT_64 ? 48 : 32));
static_assert(offsetof(IPSEC_ID0_W, numTokens) == (TT_64 ? 16 : 8));
static_assert(offsetof(IPSEC_ID0_W, tokens) == (TT_64 ? 24 : 12));
static_assert(offsetof(IPSEC_ID0_W, explicitCredentials) == (TT_64 ? 32 : 16));
static_assert(offsetof(IPSEC_ID0_W, logonId) == (TT_64 ? 40 : 24));

struct IPSEC_KEYMODULE_STATE0_W {
    GUID keyModuleKey;
    FWP_BYTE_BLOB_W stateBlob;
};
static_assert(sizeof(IPSEC_KEYMODULE_STATE0_W) == (TT_64 ? 32 : 24));
static_assert(offsetof(IPSEC_KEYMODULE_STATE0_W, stateBlob) == 16);

struct IPSEC_SA_BUNDLE0_W {
    UINT32 flags;
    IPSEC_SA_LIFETIME0_W lifetime;
    UINT32 idleTimeoutSeconds;
    UINT32 ndAllowClearTimeoutSeconds;
    IPSEC_ID0_W *ipsecId;
    UINT32 napContext;
    UINT32 qmSaId;
    UINT32 numSAs;
    IPSEC_SA0_W *saList;
    IPSEC_KEYMODULE_STATE0_W *keyModuleState;
    UINT32 ipVersion;
    UINT32 peerV4PrivateAddress;
    alignas(8) UINT64 mmSaId;
    UINT32 pfsGroup;
};
static_assert(sizeof(IPSEC_SA_BUNDLE0_W) == (TT_64 ? 88 : 72));
static_assert(offsetof(IPSEC_SA_BUNDLE0_W, lifetime) == 4);
static_assert(offsetof(IPSEC_SA_BUNDLE0_W, ipsecId) == 24);
static_assert(offsetof(IPSEC_SA_BUNDLE0_W, numSAs) == (TT_64 ? 40 : 36));
static_assert(offsetof(IPSEC_SA_BUNDLE0_W, saList) == (TT_64 ? 48 : 40));
static_assert(offsetof(IPSEC_SA_BUNDLE0_W, keyModuleState) == (TT_64 ? 56 : 44));
static_assert(offsetof(IPSEC_SA_BUNDLE0_W, ipVersion) == (TT_64 ? 64 : 48));
static_assert(offsetof(IPSEC_SA_BUNDLE0_W, peerV4PrivateAddress) == (TT_64 ? 68 : 52));
static_assert(offsetof(IPSEC_SA_BUNDLE0_W, mmSaId) == (TT_64 ? 72 : 56));
static_assert(offsetof(IPSEC_SA_BUNDLE0_W, pfsGroup) == (TT_64 ? 80 : 64));

struct IPSEC_SA_DETAILS0_W {
    UINT32 ipVersion;
    UINT32 saDirection;
    IPSEC_TRAFFIC0_W traffic;
    IPSEC_SA_BUNDLE0_W saBundle;
    IPSEC_V4_UDP_ENCAPSULATION0_W *udpEncapsulation;
    FWPM_FILTER0_W *transportFilter;
};
static_assert(sizeof(IPSEC_SA_DETAILS0_W) == (TT_64 ? 168 : 144));
static_assert(offsetof(IPSEC_SA_DETAILS0_W, saDirection) == 4);
static_assert(offsetof(IPSEC_SA_DETAILS0_W, traffic) == 8);
static_assert(offsetof(IPSEC_SA_DETAILS0_W, saBundle) == 64);
static_assert(offsetof(IPSEC_SA_DETAILS0_W, udpEncapsulation) == (TT_64 ? 152 : 136));
static_assert(offsetof(IPSEC_SA_DETAILS0_W, transportFilter) == (TT_64 ? 160 : 140));

struct IPSEC_SA_CONTEXT0_W {
    alignas(8) UINT64 saContextId;
    IPSEC_SA_DETAILS0_W *inboundSa;
    IPSEC_SA_DETAILS0_W *outboundSa;
};
static_assert(sizeof(IPSEC_SA_CONTEXT0_W) == (TT_64 ? 24 : 16));
static_assert(offsetof(IPSEC_SA_CONTEXT0_W, inboundSa) == 8);
static_assert(offsetof(IPSEC_SA_CONTEXT0_W, outboundSa) == (TT_64 ? 16 : 12));

struct IPSEC_SA_CONTEXT_ENUM_TEMPLATE0_W {
    FWP_CONDITION_VALUE0_W localSubNet;
    FWP_CONDITION_VALUE0_W remoteSubNet;
};
static_assert(sizeof(IPSEC_SA_CONTEXT_ENUM_TEMPLATE0_W) == (TT_64 ? 32 : 16));
static_assert(offsetof(IPSEC_SA_CONTEXT_ENUM_TEMPLATE0_W, remoteSubNet) == (TT_64 ? 16 : 8));

/* ---- Built-in WFP GUIDs ---- */
constexpr GUID ZERO_GUID = {};
TT_GUID(FWPM_SUBLAYER_UNIVERSAL_GUID,          0xeebecc03, 0xced4, 0x4380, 0x81, 0x9a, 0x27, 0x34, 0x39, 0x7b, 0x2b, 0x74);
TT_GUID(FWPM_LAYER_INBOUND_IPPACKET_V4_GUID,   0xc86fd1bf, 0x21cd, 0x497e, 0xa0, 0xbb, 0x17, 0x42, 0x5c, 0x88, 0x5c, 0x58);
TT_GUID(FWPM_LAYER_OUTBOUND_IPPACKET_V4_GUID,  0x1e5c9fae, 0x8a84, 0x4135, 0xa3, 0x31, 0x95, 0x0b, 0x54, 0x22, 0x9e, 0xcd);
TT_GUID(FWPM_LAYER_INBOUND_TRANSPORT_V4_GUID,  0x5926dfc8, 0xe3cf, 0x4426, 0xa2, 0x83, 0xdc, 0x39, 0x3f, 0x5d, 0x0f, 0x9d);
TT_GUID(FWPM_LAYER_INBOUND_TRANSPORT_V6_GUID,  0x634a869f, 0xfc23, 0x4b90, 0xb0, 0xc1, 0xbf, 0x62, 0x0a, 0x36, 0xae, 0x6f);
TT_GUID(FWPM_LAYER_OUTBOUND_TRANSPORT_V4_GUID, 0x09e61aea, 0xd214, 0x46e2, 0x9b, 0x21, 0xb2, 0x6b, 0x0b, 0x2f, 0x28, 0xc8);
TT_GUID(FWPM_LAYER_OUTBOUND_TRANSPORT_V6_GUID, 0xe1735bde, 0x013f, 0x4655, 0xb3, 0x51, 0xa4, 0x9e, 0x15, 0x76, 0x2d, 0xf0);
TT_GUID(FWPM_LAYER_STREAM_V4_GUID,             0x3b89653c, 0xc170, 0x49e4, 0xb1, 0xcd, 0xe0, 0xee, 0xee, 0xe1, 0x9a, 0x3e);
TT_GUID(FWPM_LAYER_STREAM_V6_GUID,             0x47c9137a, 0x7ec4, 0x46b3, 0xb6, 0xe4, 0x48, 0xe9, 0x26, 0xb1, 0xed, 0xa4);
TT_GUID(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4_G,  0xe1cd9fe7, 0xf4b5, 0x4273, 0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50);
TT_GUID(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6_G,  0xa3b42c97, 0x9f04, 0x4672, 0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f);
TT_GUID(FWPM_LAYER_ALE_AUTH_CONNECT_V4_GUID,   0xc38d57d1, 0x05a7, 0x4c33, 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82);
TT_GUID(FWPM_LAYER_ALE_AUTH_CONNECT_V6_GUID,   0x4a72393b, 0x319f, 0x44bc, 0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4);
TT_GUID(FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4_G,  0xaf80470a, 0x5596, 0x4c13, 0x99, 0x92, 0x53, 0x9e, 0x6f, 0xe5, 0x79, 0x67);
TT_GUID(FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6_G,  0x7021d2b3, 0xdfa4, 0x406e, 0xaf, 0xeb, 0x6a, 0xfa, 0xf7, 0xe7, 0x0e, 0xfd);

bool is_zero_guid(const GUID &g) { return g == ZERO_GUID; }

GUID gen_guid(uint64_t seq)
{
    GUID g = {};
    if (!tt_getrandom_full(&g, sizeof g, 0)) {
        uint64_t a = seq * 0x9E3779B97F4A7C15ULL ^ 0x517CC1B727220A95ULL;
        uint64_t b = (seq + 1) * 0xBF58476D1CE4E5B9ULL;
        memcpy(&g, &a, 8);
        memcpy((uint8_t *)&g + 8, &b, 8);
    }
    g.d3 = (WORD)((g.d3 & 0x0FFFu) | 0x4000u);
    g.d4[0] = (BYTE)((g.d4[0] & 0x3Fu) | 0x80u);
    return g;
}

#define FWP_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })

/* ---- Flat arena allocator tracked for safe FwpmFreeMemory0 ---- */
struct AllocTracker {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_set<void *> live;
};

AllocTracker &alloc_tracker()
{
    alignas(AllocTracker) static unsigned char storage[sizeof(AllocTracker)];
    static AllocTracker *t = new (storage) AllocTracker();
    return *t;
}

void *fwp_alloc(size_t sz)
{
    size_t actual = sz ? sz : 16;
    void *p = tt_heap_alloc(actual, true);
    if (!p) return nullptr;
    bool inserted = false;
    {
        AllocTracker &t = alloc_tracker();
        tt::SysvScopedLock g(t.lock);
        if (tt::try_hash_insert_probe(t.live)) {
            t.live.insert(p);
            inserted = true;
        }
    }
    if (!inserted) { tt_heap_free(p); return nullptr; }
    return p;
}

void fwp_free(void *p)
{
    if (!p) return;
    bool owned = false;
    {
        AllocTracker &t = alloc_tracker();
        tt::SysvScopedLock g(t.lock);
        auto it = t.live.find(p);
        if (it != t.live.end()) { t.live.erase(it); owned = true; }
    }
    if (owned) tt_heap_free(p);
}

/* Two-pass flat arena writer: pass 1 (buf == nullptr) computes size; pass 2 writes into one block of `cap` bytes.
 * Every size computation is checked: on i386 (32-bit size_t) many large blobs could otherwise wrap the measured
 * size to a small allocation that pass 2 then overruns. Once `overflow` is set every further alloc returns null. */
struct ArenaWriter {
    uint8_t *buf = nullptr;
    size_t pos = 0;
    size_t cap = 0;
    bool overflow = false;

    void *alloc(size_t sz, size_t align = 8)
    {
        if (overflow) return nullptr;
        if (align - 1 > SIZE_MAX - pos) { overflow = true; return nullptr; }
        size_t aligned = (pos + align - 1) & ~(align - 1);
        if (sz > SIZE_MAX - aligned || (buf && aligned + sz > cap)) { overflow = true; return nullptr; }
        pos = aligned + sz;
        return buf ? (buf + aligned) : nullptr;
    }
    template <class T> T *alloc_arr(size_t n)
    {
        if (n > SIZE_MAX / sizeof(T)) { overflow = true; return nullptr; }
        return (T *)alloc(n * sizeof(T), alignof(T) > 8 ? alignof(T) : 8);
    }
    WCHAR *put_str(bool has, const std::u16string &s)
    {
        if (!has) return nullptr;
        if (s.size() >= SIZE_MAX / sizeof(WCHAR)) { overflow = true; return nullptr; }
        WCHAR *p = (WCHAR *)alloc((s.size() + 1) * sizeof(WCHAR), sizeof(WCHAR));
        if (p) {
            if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
            p[s.size()] = 0;
        }
        return p;
    }
    GUID *put_guid(bool has, const GUID &g)
    {
        if (!has) return nullptr;
        GUID *p = (GUID *)alloc(sizeof(GUID), 8);
        if (p) memcpy(p, &g, sizeof g);
        return p;
    }
    UINT8 *put_bytes(const std::vector<uint8_t> &b)
    {
        if (b.empty()) return nullptr;
        UINT8 *p = (UINT8 *)alloc(b.size(), 8);
        if (p) memcpy(p, b.data(), b.size());
        return p;
    }
};

/* ---- Guest pointer probing helpers ---- */
template <class T>
DWORD probe_read_struct(const T *p, T &out)
{
    if (!p) return FWP_E_NULL_POINTER_;
    if (!tt_peek_copy(&out, p, sizeof(T))) return FWP_E_INVALID_PARAMETER_;
    return 0;
}

template <class T>
DWORD probe_write_out(T *p)
{
    if (!p) return FWP_E_NULL_POINTER_;
    return tt_probe_write_obj(p) ? 0 : FWP_E_INVALID_PARAMETER_;
}

DWORD probe_read_bytes(const UINT8 *p, UINT32 sz, std::vector<uint8_t> &out)
{
    out.clear();
    if (sz == 0) return 0;
    if (!p) return FWP_E_NULL_POINTER_;
    if (!tt_mem_readable(p, sz)) return FWP_E_INVALID_PARAMETER_;
    if (!tt::try_vec_grow(out, sz)) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    out.resize(sz);
    if (!tt_peek_copy(out.data(), p, sz)) { out.clear(); return FWP_E_INVALID_PARAMETER_; }
    return 0;
}

bool probe_read_wstr(const WCHAR *p, std::u16string &out, DWORD &err)
{
    out.clear();
    if (!p) { err = FWP_E_NULL_POINTER_; return false; }
    bool oom = false;
    if (!tt_peek_guest_wstr(p, out, false, &oom)) {
        err = oom ? 8u /* ERROR_NOT_ENOUGH_MEMORY */ : FWP_E_INVALID_PARAMETER_;
        return false;
    }
    return true;
}

/* ---- Self-relative Security Descriptor storage & helpers ---- */
struct SecurityDescRec {
    std::vector<uint8_t> owner;
    std::vector<uint8_t> group;
    bool dacl_present = false;
    bool dacl_protected = false;
    std::vector<uint8_t> dacl;
    bool sacl_present = false;
    bool sacl_protected = false;
    std::vector<uint8_t> sacl;
};

SecurityDescRec default_security_desc()
{
    /* S-1-5-32-544 (BUILTIN\Administrators): Revision=1, SubAuthCount=2, Auth={0,0,0,0,0,5}, 32, 544 */
    static const uint8_t kAdminSid[16] = {
        1, 2, 0, 0, 0, 0, 0, 5,
        32, 0, 0, 0, 0x20, 0x02, 0, 0
    };
    /* Valid 1-ACE DACL granting GENERIC_ALL (0x10000000) to BUILTIN\Administrators:
     * ACL header (8) + ACCESS_ALLOWED_ACE header (4) + Mask (4) + AdminSid (16) = 32 bytes */
    static const uint8_t kAdminDacl[32] = {
        2, 0, 32, 0, 1, 0, 0, 0,          /* ACL: rev=2, size=32, aceCount=1 */
        0, 0, 24, 0,                       /* ACE: type=ACCESS_ALLOWED(0), flags=0, size=24 */
        0x00, 0x00, 0x00, 0x10,            /* Mask: GENERIC_ALL */
        1, 2, 0, 0, 0, 0, 0, 5,
        32, 0, 0, 0, 0x20, 0x02, 0, 0      /* SID: S-1-5-32-544 */
    };
    SecurityDescRec r;
    r.owner.assign(kAdminSid, kAdminSid + sizeof kAdminSid);
    r.group.assign(kAdminSid, kAdminSid + sizeof kAdminSid);
    r.dacl_present = true;
    r.dacl.assign(kAdminDacl, kAdminDacl + sizeof kAdminDacl);
    return r;
}

DWORD read_sid_in(const void *p, std::vector<uint8_t> &out)
{
    out.clear();
    NTSTATUS st = 0;
    if (!p || !tt_probe_sid_read(p, &st)) return ERROR_INVALID_SID_;
    uint8_t hdr[8];
    if (!tt_probe_peek_copy(hdr, p, sizeof hdr)) return ERROR_INVALID_SID_;
    if (hdr[0] != 1u || hdr[1] > 15u) return ERROR_INVALID_SID_;
    const size_t sz = 8u + (size_t)hdr[1] * 4u;
    if (!tt_probe_read_range(p, sz, &st)) return ERROR_INVALID_SID_;
    if (!tt::try_vec_grow(out, sz)) return 8u /* ERROR_NOT_ENOUGH_MEMORY */;
    out.resize(sz);
    if (!tt_probe_peek_copy(out.data(), p, sz) || out[0] != 1u || out[1] != hdr[1]) {
        out.clear();
        return ERROR_INVALID_SID_;
    }
    return 0;
}

DWORD read_acl_in(const void *p, std::vector<uint8_t> &out)
{
    out.clear();
    NTSTATUS st = 0;
    if (!p || !tt_probe_acl_read(p, &st)) return ERROR_INVALID_ACL_;
    ACL_HDR_W hdr = {};
    if (!tt_probe_peek_copy(&hdr, p, sizeof hdr)) return ERROR_INVALID_ACL_;
    if ((hdr.AclRevision < 2 || hdr.AclRevision > 4) || hdr.AclSize < sizeof hdr || (hdr.AclSize & 3u) != 0)
        return ERROR_INVALID_ACL_;
    if (!tt_probe_read_range(p, hdr.AclSize, &st)) return ERROR_INVALID_ACL_;
    std::vector<uint8_t> tmp;
    if (!tt::try_vec_grow(tmp, hdr.AclSize)) return 8u /* ERROR_NOT_ENOUGH_MEMORY */;
    tmp.resize(hdr.AclSize);
    if (!tt_probe_peek_copy(tmp.data(), p, hdr.AclSize) || memcmp(tmp.data(), &hdr, sizeof hdr) != 0)
        return ERROR_INVALID_ACL_;
    size_t off = sizeof hdr;
    for (UINT16 i = 0; i < hdr.AceCount; i++) {
        if (off + 4 > tmp.size()) return ERROR_INVALID_ACL_;
        UINT16 ace_sz = 0;
        memcpy(&ace_sz, tmp.data() + off + 2, 2);
        if (ace_sz < 4 || (ace_sz & 3u) != 0 || off + ace_sz > tmp.size()) return ERROR_INVALID_ACL_;
        off += ace_sz;
    }
    out = std::move(tmp);
    return 0;
}

DWORD read_sd_in(const void *p, SecurityDescRec &out)
{
    if (!p) { out = default_security_desc(); return 0; }
    NTSTATUS st = 0;
    if (!tt_probe_sd_read(p, &st)) return ERROR_INVALID_SECURITY_DESCR_;
    uint32_t hdr = 0;
    if (!tt_probe_peek_copy(&hdr, p, sizeof hdr)) return ERROR_INVALID_SECURITY_DESCR_;
    if ((uint8_t)hdr != 1u) return ERROR_INVALID_SECURITY_DESCR_;
    const uint16_t ctrl = (uint16_t)(hdr >> 16);
    out = SecurityDescRec{};
    if (ctrl & SE_SELF_RELATIVE_) {
        SD_RELATIVE_W rel = {};
        if (!tt_probe_read_range(p, sizeof rel, &st) || !tt_probe_peek_copy(&rel, p, sizeof rel) ||
            rel.Revision != 1u || !(rel.Control & SE_SELF_RELATIVE_))
            return ERROR_INVALID_SECURITY_DESCR_;
        const uintptr_t base = (uintptr_t)p;
        const uintptr_t umax = tt_probe_user_max();
        auto rel_ptr = [&](UINT32 off) -> const uint8_t * {
            if (off < sizeof(SD_RELATIVE_W) || (off & 3u) != 0) return nullptr;
            if (base > umax || (uintptr_t)off > umax - base) return nullptr;
            return (const uint8_t *)(base + (uintptr_t)off);
        };
        if (rel.Owner) {
            const uint8_t *op = rel_ptr(rel.Owner);
            DWORD e = op ? read_sid_in(op, out.owner) : ERROR_INVALID_SECURITY_DESCR_;
            if (e) return e == 8u ? e : ERROR_INVALID_SECURITY_DESCR_;
        }
        if (rel.Group) {
            const uint8_t *gp = rel_ptr(rel.Group);
            DWORD e = gp ? read_sid_in(gp, out.group) : ERROR_INVALID_SECURITY_DESCR_;
            if (e) return e == 8u ? e : ERROR_INVALID_SECURITY_DESCR_;
        }
        if (rel.Control & SE_DACL_PRESENT_) {
            out.dacl_present = true;
            out.dacl_protected = (rel.Control & SE_DACL_PROTECTED_) != 0;
            if (rel.Dacl) {
                const uint8_t *dp = rel_ptr(rel.Dacl);
                DWORD e = dp ? read_acl_in(dp, out.dacl) : ERROR_INVALID_SECURITY_DESCR_;
                if (e) return e == 8u ? e : ERROR_INVALID_SECURITY_DESCR_;
            }
        }
        if (rel.Control & SE_SACL_PRESENT_) {
            out.sacl_present = true;
            out.sacl_protected = (rel.Control & SE_SACL_PROTECTED_) != 0;
            if (rel.Sacl) {
                const uint8_t *sp = rel_ptr(rel.Sacl);
                DWORD e = sp ? read_acl_in(sp, out.sacl) : ERROR_INVALID_SECURITY_DESCR_;
                if (e) return e == 8u ? e : ERROR_INVALID_SECURITY_DESCR_;
            }
        }
    } else {
        SD_ABSOLUTE_W abs = {};
        if (!tt_probe_read_range(p, sizeof abs, &st) || !tt_probe_peek_copy(&abs, p, sizeof abs) ||
            abs.Revision != 1u || (abs.Control & SE_SELF_RELATIVE_))
            return ERROR_INVALID_SECURITY_DESCR_;
        if (abs.Owner) {
            DWORD e = read_sid_in(abs.Owner, out.owner);
            if (e) return e == 8u ? e : ERROR_INVALID_SECURITY_DESCR_;
        }
        if (abs.Group) {
            DWORD e = read_sid_in(abs.Group, out.group);
            if (e) return e == 8u ? e : ERROR_INVALID_SECURITY_DESCR_;
        }
        if (abs.Control & SE_DACL_PRESENT_) {
            out.dacl_present = true;
            out.dacl_protected = (abs.Control & SE_DACL_PROTECTED_) != 0;
            if (abs.Dacl) {
                DWORD e = read_acl_in(abs.Dacl, out.dacl);
                if (e) return e == 8u ? e : ERROR_INVALID_SECURITY_DESCR_;
            }
        }
        if (abs.Control & SE_SACL_PRESENT_) {
            out.sacl_present = true;
            out.sacl_protected = (abs.Control & SE_SACL_PROTECTED_) != 0;
            if (abs.Sacl) {
                DWORD e = read_acl_in(abs.Sacl, out.sacl);
                if (e) return e == 8u ? e : ERROR_INVALID_SECURITY_DESCR_;
            }
        }
    }
    return 0;
}

struct SecurityInfoPatch {
    UINT32 mask = 0;
    std::vector<uint8_t> owner;
    std::vector<uint8_t> group;
    bool has_dacl = false;
    std::vector<uint8_t> dacl;
    bool has_sacl = false;
    std::vector<uint8_t> sacl;
};

DWORD parse_security_info_patch(UINT32 securityInfo, const void *sidOwner, const void *sidGroup,
                                const void *dacl, const void *sacl, SecurityInfoPatch &patch)
{
    constexpr UINT32 kKnown = SEC_OWNER_INFO_ | SEC_GROUP_INFO_ | SEC_DACL_INFO_ | SEC_SACL_INFO_ |
                              SEC_LABEL_INFO_ | SEC_UNPROTECTED_SACL_INFO_ | SEC_UNPROTECTED_DACL_INFO_ |
                              SEC_PROTECTED_SACL_INFO_ | SEC_PROTECTED_DACL_INFO_;
    if (securityInfo == 0 || (securityInfo & ~kKnown)) return FWP_E_INVALID_PARAMETER_;
    if ((securityInfo & SEC_PROTECTED_DACL_INFO_) && (securityInfo & SEC_UNPROTECTED_DACL_INFO_))
        return FWP_E_INVALID_PARAMETER_;
    if ((securityInfo & SEC_PROTECTED_SACL_INFO_) && (securityInfo & SEC_UNPROTECTED_SACL_INFO_))
        return FWP_E_INVALID_PARAMETER_;
    patch = SecurityInfoPatch{};
    patch.mask = securityInfo;
    if (securityInfo & SEC_OWNER_INFO_) {
        if (DWORD err = read_sid_in(sidOwner, patch.owner)) return err;
    }
    if (securityInfo & SEC_GROUP_INFO_) {
        if (DWORD err = read_sid_in(sidGroup, patch.group)) return err;
    }
    if (securityInfo & SEC_DACL_INFO_) {
        patch.has_dacl = true;
        if (dacl) {
            if (DWORD err = read_acl_in(dacl, patch.dacl)) return err;
        }
    }
    if (securityInfo & (SEC_SACL_INFO_ | SEC_LABEL_INFO_)) {
        patch.has_sacl = true;
        if (sacl) {
            if (DWORD err = read_acl_in(sacl, patch.sacl)) return err;
        }
    }
    return 0;
}

void apply_security_info_patch(SecurityDescRec &dst, const SecurityInfoPatch &p)
{
    if (p.mask & SEC_OWNER_INFO_) dst.owner = p.owner;
    if (p.mask & SEC_GROUP_INFO_) dst.group = p.group;
    if (p.mask & SEC_DACL_INFO_) {
        dst.dacl_present = true;
        dst.dacl = p.dacl;
        if (p.mask & SEC_PROTECTED_DACL_INFO_) dst.dacl_protected = true;
        else if (p.mask & SEC_UNPROTECTED_DACL_INFO_) dst.dacl_protected = false;
    }
    if (p.mask & (SEC_SACL_INFO_ | SEC_LABEL_INFO_)) {
        dst.sacl_present = true;
        dst.sacl = p.sacl;
        if (p.mask & SEC_PROTECTED_SACL_INFO_) dst.sacl_protected = true;
        else if (p.mask & SEC_UNPROTECTED_SACL_INFO_) dst.sacl_protected = false;
    }
}

struct SecurityInfoOut {
    void *sd = nullptr;
    void *owner = nullptr;
    void *group = nullptr;
    void *dacl = nullptr;
    void *sacl = nullptr;
};

DWORD marshal_security_info(const SecurityDescRec &src, UINT32 securityInfo, SecurityInfoOut &out)
{
    out = SecurityInfoOut{};
    bool want_owner = (securityInfo & SEC_OWNER_INFO_) && !src.owner.empty();
    bool want_group = (securityInfo & SEC_GROUP_INFO_) && !src.group.empty();
    bool want_dacl_hdr = (securityInfo & SEC_DACL_INFO_) != 0 && src.dacl_present;
    bool want_dacl_bytes = want_dacl_hdr && !src.dacl.empty();
    bool want_sacl_hdr = (securityInfo & (SEC_SACL_INFO_ | SEC_LABEL_INFO_)) != 0 && src.sacl_present;
    bool want_sacl_bytes = want_sacl_hdr && !src.sacl.empty();

    ArenaWriter measure;
    measure.alloc(sizeof(SD_RELATIVE_W), 4);
    if (want_owner) measure.alloc(src.owner.size(), 4);
    if (want_group) measure.alloc(src.group.size(), 4);
    if (want_sacl_bytes) measure.alloc(src.sacl.size(), 4);
    if (want_dacl_bytes) measure.alloc(src.dacl.size(), 4);
    if (measure.overflow || measure.pos > UINT32_MAX) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;

    void *mem = fwp_alloc(measure.pos);
    if (!mem) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    uint8_t *base = (uint8_t *)mem;
    ArenaWriter w{ base, 0, measure.pos };
    SD_RELATIVE_W *hdr = (SD_RELATIVE_W *)w.alloc(sizeof(SD_RELATIVE_W), 4);
    if (!hdr) { fwp_free(mem); return 8; }
    hdr->Revision = 1;
    hdr->Sbz1 = 0;
    hdr->Control = SE_SELF_RELATIVE_;
    if (want_owner) {
        uint8_t *p = (uint8_t *)w.alloc(src.owner.size(), 4);
        if (p) { memcpy(p, src.owner.data(), src.owner.size()); hdr->Owner = (UINT32)(p - base); out.owner = p; }
    }
    if (want_group) {
        uint8_t *p = (uint8_t *)w.alloc(src.group.size(), 4);
        if (p) { memcpy(p, src.group.data(), src.group.size()); hdr->Group = (UINT32)(p - base); out.group = p; }
    }
    if (want_sacl_hdr) {
        hdr->Control |= SE_SACL_PRESENT_;
        if (src.sacl_protected) hdr->Control |= SE_SACL_PROTECTED_;
        if (want_sacl_bytes) {
            uint8_t *p = (uint8_t *)w.alloc(src.sacl.size(), 4);
            if (p) { memcpy(p, src.sacl.data(), src.sacl.size()); hdr->Sacl = (UINT32)(p - base); out.sacl = p; }
        }
    }
    if (want_dacl_hdr) {
        hdr->Control |= SE_DACL_PRESENT_;
        if (src.dacl_protected) hdr->Control |= SE_DACL_PROTECTED_;
        if (want_dacl_bytes) {
            uint8_t *p = (uint8_t *)w.alloc(src.dacl.size(), 4);
            if (p) { memcpy(p, src.dacl.data(), src.dacl.size()); hdr->Dacl = (UINT32)(p - base); out.dacl = p; }
        }
    }
    if (w.overflow) { fwp_free(mem); return 8; }
    out.sd = mem;
    return 0;
}

DWORD validate_security_get_ptrs(void **sidOwner, void **sidGroup, void **dacl, void **sacl, void **ppSD)
{
    if (DWORD e = probe_write_out(ppSD)) return e;
    if (sidOwner && !tt_mem_writable(sidOwner, sizeof(void *))) return FWP_E_INVALID_PARAMETER_;
    if (sidGroup && !tt_mem_writable(sidGroup, sizeof(void *))) return FWP_E_INVALID_PARAMETER_;
    if (dacl && !tt_mem_writable(dacl, sizeof(void *))) return FWP_E_INVALID_PARAMETER_;
    if (sacl && !tt_mem_writable(sacl, sizeof(void *))) return FWP_E_INVALID_PARAMETER_;
    *ppSD = nullptr;
    if (sidOwner) *sidOwner = nullptr;
    if (sidGroup) *sidGroup = nullptr;
    if (dacl) *dacl = nullptr;
    if (sacl) *sacl = nullptr;
    return 0;
}

void write_security_get_out(const SecurityInfoOut &res, void **sidOwner, void **sidGroup,
                            void **dacl, void **sacl, void **ppSD)
{
    *ppSD = res.sd;
    if (sidOwner) *sidOwner = res.owner;
    if (sidGroup) *sidGroup = res.group;
    if (dacl) *dacl = res.dacl;
    if (sacl) *sacl = res.sacl;
}

/* ---- Deep-copied internal WFP value & object records ---- */
struct ValueRec {
    UINT32 type = FWP_EMPTY_;
    uint64_t scalar = 0; /* uint8/16/32/64, int8/16/32/64, float32 bits, double64 bits */
    std::vector<uint8_t> bytes; /* byteArray6, byteArray16, byteBlob, sd, sid, tokenAccessInfo, v4/v6 */
    std::u16string str;
    bool has_str = false;
    /* FWP_RANGE_TYPE: [0] = valueLow, [1] = valueHigh, each a full simple value (strings and blobs included;
     * WFP cannot nest ranges) */
    std::vector<ValueRec> range;
};

bool copy_simple_value_in(const FWP_VALUE0_W &src, ValueRec &dst, DWORD &err)
{
    dst = ValueRec{};
    dst.type = src.type;
    switch (src.type) {
    case FWP_EMPTY_: return true;
    case FWP_UINT8_:  dst.scalar = src.uint8; return true;
    case FWP_UINT16_: dst.scalar = src.uint16; return true;
    case FWP_UINT32_: dst.scalar = src.uint32; return true;
    case FWP_INT8_:   dst.scalar = (uint64_t)(int64_t)src.int8; return true;
    case FWP_INT16_:  dst.scalar = (uint64_t)(int64_t)src.int16; return true;
    case FWP_INT32_:  dst.scalar = (uint64_t)(int64_t)src.int32; return true;
    case FWP_FLOAT_:  memcpy(&dst.scalar, &src.float32, sizeof src.float32); return true;
    case FWP_UINT64_:
    case FWP_INT64_:
    case FWP_DOUBLE_:
        if (!src.uint64) { err = FWP_E_NULL_POINTER_; return false; }
        if (!tt_peek_copy(&dst.scalar, src.uint64, 8)) { err = FWP_E_INVALID_PARAMETER_; return false; }
        return true;
    case FWP_BYTE_ARRAY6_TYPE_:
        if (!src.byteArray6) { err = FWP_E_NULL_POINTER_; return false; }
        if ((err = probe_read_bytes(src.byteArray6->byteArray6, 6, dst.bytes)) != 0) return false;
        return true;
    case FWP_BYTE_ARRAY16_TYPE_:
        if (!src.byteArray16) { err = FWP_E_NULL_POINTER_; return false; }
        if ((err = probe_read_bytes(src.byteArray16->byteArray16, 16, dst.bytes)) != 0) return false;
        return true;
    case FWP_BYTE_BLOB_TYPE_:
    case FWP_SECURITY_DESCRIPTOR_TYPE_:
    case FWP_TOKEN_ACCESS_INFO_TYPE_: {
        FWP_BYTE_BLOB_W bl = {};
        if ((err = probe_read_struct(src.byteBlob, bl)) != 0) return false;
        if ((err = probe_read_bytes(bl.data, bl.size, dst.bytes)) != 0) return false;
        return true;
    }
    case FWP_UNICODE_STRING_TYPE_:
        if (!probe_read_wstr(src.unicodeString, dst.str, err)) return false;
        dst.has_str = true;
        return true;
    case FWP_SID_: {
        if (!src.sid) { err = FWP_E_NULL_POINTER_; return false; }
        if (read_sid_in(src.sid, dst.bytes)) { err = FWP_E_INVALID_PARAMETER_; return false; }
        return true;
    }
    default:
        err = FWP_E_INVALID_PARAMETER_;
        return false;
    }
}

bool copy_cond_value_in(const FWP_CONDITION_VALUE0_W &src, ValueRec &dst, DWORD &err)
{
    if (src.type == FWP_V4_ADDR_MASK_) {
        FWP_V4_ADDR_AND_MASK_W v4 = {};
        if ((err = probe_read_struct(src.v4AddrMask, v4)) != 0) return false;
        dst = ValueRec{};
        dst.type = FWP_V4_ADDR_MASK_;
        dst.bytes.resize(sizeof v4);
        memcpy(dst.bytes.data(), &v4, sizeof v4);
        return true;
    }
    if (src.type == FWP_V6_ADDR_MASK_) {
        FWP_V6_ADDR_AND_MASK_W v6 = {};
        if ((err = probe_read_struct(src.v6AddrMask, v6)) != 0) return false;
        if (v6.prefixLength > 128) { err = FWP_E_INVALID_PARAMETER_; return false; }
        dst = ValueRec{};
        dst.type = FWP_V6_ADDR_MASK_;
        dst.bytes.resize(sizeof v6);
        memcpy(dst.bytes.data(), &v6, sizeof v6);
        return true;
    }
    if (src.type == FWP_RANGE_TYPE_) {
        FWP_RANGE0_W r = {};
        if ((err = probe_read_struct(src.rangeValue, r)) != 0) return false;
        ValueRec lo, hi;
        if (!copy_simple_value_in(r.valueLow, lo, err)) return false;
        if (!copy_simple_value_in(r.valueHigh, hi, err)) return false;
        /* both ends of an FWP_RANGE0 have one (non-empty) type */
        if (lo.type != hi.type || lo.type == FWP_EMPTY_) { err = FWP_E_INVALID_PARAMETER_; return false; }
        dst = ValueRec{};
        dst.type = FWP_RANGE_TYPE_;
        dst.range.reserve(2);
        dst.range.push_back(std::move(lo));
        dst.range.push_back(std::move(hi));
        return true;
    }
    FWP_VALUE0_W v;
    memcpy(&v, &src, sizeof v);
    return copy_simple_value_in(v, dst, err);
}

void write_simple_value(ArenaWriter &aw, const ValueRec &src, FWP_VALUE0_W *dst)
{
    if (dst) { memset(dst, 0, sizeof *dst); dst->type = src.type; }
    switch (src.type) {
    case FWP_EMPTY_: break;
    case FWP_UINT8_:  if (dst) dst->uint8 = (UINT8)src.scalar; break;
    case FWP_UINT16_: if (dst) dst->uint16 = (UINT16)src.scalar; break;
    case FWP_UINT32_: if (dst) dst->uint32 = (UINT32)src.scalar; break;
    case FWP_INT8_:   if (dst) dst->int8 = (INT8)src.scalar; break;
    case FWP_INT16_:  if (dst) dst->int16 = (INT16)src.scalar; break;
    case FWP_INT32_:  if (dst) dst->int32 = (INT32)src.scalar; break;
    case FWP_FLOAT_:  if (dst) memcpy(&dst->float32, &src.scalar, sizeof dst->float32); break;
    case FWP_UINT64_:
    case FWP_INT64_:
    case FWP_DOUBLE_: {
        UINT64 *p = (UINT64 *)aw.alloc(8, 8);
        if (p) memcpy(p, &src.scalar, 8);
        if (dst) dst->uint64 = p;
        break;
    }
    case FWP_BYTE_ARRAY6_TYPE_: {
        FWP_BYTE_ARRAY6_W *p = (FWP_BYTE_ARRAY6_W *)aw.alloc(sizeof(FWP_BYTE_ARRAY6_W), 8);
        if (p && src.bytes.size() == 6) memcpy(p->byteArray6, src.bytes.data(), 6);
        if (dst) dst->byteArray6 = p;
        break;
    }
    case FWP_BYTE_ARRAY16_TYPE_: {
        FWP_BYTE_ARRAY16_W *p = (FWP_BYTE_ARRAY16_W *)aw.alloc(sizeof(FWP_BYTE_ARRAY16_W), 8);
        if (p && src.bytes.size() == 16) memcpy(p->byteArray16, src.bytes.data(), 16);
        if (dst) dst->byteArray16 = p;
        break;
    }
    case FWP_BYTE_BLOB_TYPE_:
    case FWP_SECURITY_DESCRIPTOR_TYPE_:
    case FWP_TOKEN_ACCESS_INFO_TYPE_: {
        FWP_BYTE_BLOB_W *bl = (FWP_BYTE_BLOB_W *)aw.alloc(sizeof(FWP_BYTE_BLOB_W), 8);
        UINT8 *data = aw.put_bytes(src.bytes);
        if (bl) { bl->size = (UINT32)src.bytes.size(); bl->data = data; }
        if (dst) dst->byteBlob = bl;
        break;
    }
    case FWP_UNICODE_STRING_TYPE_: {
        WCHAR *s = aw.put_str(src.has_str, src.str);
        if (dst) dst->unicodeString = s;
        break;
    }
    case FWP_SID_: {
        UINT8 *s = aw.put_bytes(src.bytes);
        if (dst) dst->sid = s;
        break;
    }
    default: break;
    }
}

void write_cond_value(ArenaWriter &aw, const ValueRec &src, FWP_CONDITION_VALUE0_W *dst)
{
    if (src.type == FWP_V4_ADDR_MASK_) {
        FWP_V4_ADDR_AND_MASK_W *p = (FWP_V4_ADDR_AND_MASK_W *)aw.alloc(sizeof(FWP_V4_ADDR_AND_MASK_W), 8);
        if (p && src.bytes.size() == sizeof *p) memcpy(p, src.bytes.data(), sizeof *p);
        if (dst) { memset(dst, 0, sizeof *dst); dst->type = FWP_V4_ADDR_MASK_; dst->v4AddrMask = p; }
        return;
    }
    if (src.type == FWP_V6_ADDR_MASK_) {
        FWP_V6_ADDR_AND_MASK_W *p = (FWP_V6_ADDR_AND_MASK_W *)aw.alloc(sizeof(FWP_V6_ADDR_AND_MASK_W), 8);
        if (p && src.bytes.size() == sizeof *p) memcpy(p, src.bytes.data(), sizeof *p);
        if (dst) { memset(dst, 0, sizeof *dst); dst->type = FWP_V6_ADDR_MASK_; dst->v6AddrMask = p; }
        return;
    }
    if (src.type == FWP_RANGE_TYPE_) {
        FWP_RANGE0_W *r = (FWP_RANGE0_W *)aw.alloc(sizeof(FWP_RANGE0_W), 8);
        const ValueRec empty;
        const ValueRec &lo = src.range.size() == 2 ? src.range[0] : empty;
        const ValueRec &hi = src.range.size() == 2 ? src.range[1] : empty;
        write_simple_value(aw, lo, r ? &r->valueLow : nullptr);
        write_simple_value(aw, hi, r ? &r->valueHigh : nullptr);
        if (dst) { memset(dst, 0, sizeof *dst); dst->type = FWP_RANGE_TYPE_; dst->rangeValue = r; }
        return;
    }
    FWP_VALUE0_W tmp = {};
    write_simple_value(aw, src, dst ? &tmp : nullptr);
    if (dst) memcpy(dst, &tmp, sizeof tmp);
}

struct ConditionRec {
    GUID field_key = {};
    UINT32 match_type = 0;
    ValueRec value;
};

struct ProviderRec {
    GUID key = {};
    bool has_name = false, has_desc = false, has_svc = false;
    std::u16string name, desc, service_name;
    UINT32 flags = 0;
    std::vector<uint8_t> provider_data;
    bool builtin = false;
    SecurityDescRec sd = default_security_desc();
    HANDLE owner_session = nullptr; /* non-null if added in dynamic session */
};

struct SubLayerRec {
    GUID key = {};
    bool has_name = false, has_desc = false;
    std::u16string name, desc;
    UINT16 flags = 0;
    bool has_provider = false;
    GUID provider_key = {};
    std::vector<uint8_t> provider_data;
    UINT16 weight = 0;
    bool builtin = false;
    SecurityDescRec sd = default_security_desc();
    HANDLE owner_session = nullptr;
};

struct CalloutRec {
    GUID key = {};
    bool has_name = false, has_desc = false;
    std::u16string name, desc;
    UINT32 flags = 0;
    bool has_provider = false;
    GUID provider_key = {};
    std::vector<uint8_t> provider_data;
    GUID applicable_layer = {};
    UINT32 callout_id = 0;
    SecurityDescRec sd = default_security_desc();
    HANDLE owner_session = nullptr;
};

struct FilterRec {
    GUID key = {};
    bool has_name = false, has_desc = false;
    std::u16string name, desc;
    UINT32 flags = 0;
    bool has_provider = false;
    GUID provider_key = {};
    std::vector<uint8_t> provider_data;
    GUID layer_key = {};
    GUID sublayer_key = {};
    ValueRec weight;
    std::vector<ConditionRec> conditions;
    UINT32 action_type = 0;
    GUID action_guid = {};
    GUID provider_context_key = {}; /* also holds rawContext in low 8 bytes */
    UINT64 filter_id = 0;
    UINT64 effective_weight = 0;
    SecurityDescRec sd = default_security_desc();
    HANDLE owner_session = nullptr;
};

struct LayerRec {
    GUID key = {};
    std::u16string name, desc;
    UINT32 flags = FWPM_LAYER_FLAG_KERNEL_ | FWPM_LAYER_FLAG_BUILTIN_;
    GUID default_sublayer = FWPM_SUBLAYER_UNIVERSAL_GUID;
    UINT16 layer_id = 0;
    SecurityDescRec sd = default_security_desc();
};

/* ---- Provider Context, IPsec Tunnel & SA Context internal records ---- */
struct ClassifyOptionRec {
    UINT32 type = 0;
    ValueRec value;
};

struct IpsecTransformRec {
    UINT32 type = 0;
    IPSEC_AUTH_TRANSFORM_ID0_W auth_id = {};
    bool has_auth_mod = false;
    GUID auth_mod = {};
    IPSEC_CIPHER_TRANSFORM_ID0_W cipher_id = {};
    bool has_cipher_mod = false;
    GUID cipher_mod = {};
};

struct IpsecProposalRec {
    IPSEC_SA_LIFETIME0_W lifetime = {};
    std::vector<IpsecTransformRec> transforms;
    UINT32 pfs_group = 0;
};

struct IpsecTransportPolicyRec {
    std::vector<IpsecProposalRec> proposals;
    UINT32 flags = 0;
    UINT32 nd_allow_clear_timeout = 0;
    IPSEC_SA_IDLE_TIMEOUT0_W idle_timeout = {};
};

struct IpsecTunnelPolicyRec {
    UINT32 flags = 0;
    std::vector<IpsecProposalRec> proposals;
    IPSEC_TUNNEL_ENDPOINTS0_W endpoints = {};
    IPSEC_SA_IDLE_TIMEOUT0_W idle_timeout = {};
};

struct IkePolicyRec {
    UINT32 soft_expiration_time = 0;
    UINT32 initiator_impersonation_type = 0;
    std::vector<IKEEXT_PROPOSAL0_W> proposals;
    UINT32 flags = 0;
    UINT32 max_dynamic_filters = 0;
};

struct ProviderContextRec {
    GUID key = {};
    bool has_name = false, has_desc = false;
    std::u16string name, desc;
    UINT32 flags = 0;
    bool has_provider = false;
    GUID provider_key = {};
    std::vector<uint8_t> provider_data;
    UINT32 type = FWPM_GENERAL_CONTEXT_;
    bool has_payload = false;
    std::vector<uint8_t> data_buffer;             /* FWPM_GENERAL_CONTEXT */
    std::vector<GUID> keying_mods;                /* FWPM_IPSEC_KEYING_CONTEXT */
    std::vector<ClassifyOptionRec> classify_opts; /* FWPM_CLASSIFY_OPTIONS_CONTEXT */
    IpsecTransportPolicyRec transport_policy;     /* *_QM_TRANSPORT_CONTEXT */
    IpsecTunnelPolicyRec tunnel_policy;           /* *_QM_TUNNEL_CONTEXT */
    IkePolicyRec ike_policy;                      /* *_MM_CONTEXT */
    UINT64 provider_context_id = 0;
    SecurityDescRec sd = default_security_desc();
    HANDLE owner_session = nullptr;
};

/* ---- Change Subscriptions ---- */
enum SubKind {
    SUB_CALLOUT,
    SUB_FILTER,
    SUB_PROVIDER,
    SUB_PROVIDER_CONTEXT,
    SUB_SUBLAYER,
};

struct SubTemplateRec {
    bool has_template = false;
    bool has_provider = false;
    GUID provider_key = {};
    bool has_layer = false;
    GUID layer_key = {};
    UINT32 filter_enum_type = 0;
    UINT32 filter_flags = 0;
    UINT32 action_mask = 0;
    bool has_callout = false;
    GUID callout_key = {};
    std::vector<ConditionRec> filter_conditions;
    bool has_pc_template = false;
    bool pc_tmpl_has_provider = false;
    GUID pc_tmpl_provider_key = {};
    UINT32 pc_tmpl_type = FWPM_PROVIDER_CONTEXT_TYPE_MAX_;
    UINT32 pc_type = FWPM_PROVIDER_CONTEXT_TYPE_MAX_;
};

struct FwpRefCount {
    std::atomic<uint32_t> n{1};
    FwpRefCount() = default;
    FwpRefCount(const FwpRefCount &) : n(1) {}
    FwpRefCount &operator=(const FwpRefCount &) { return *this; }
};
struct SubscriptionRec;
struct FwpSubPtr {
    SubscriptionRec *p = nullptr;
    FwpSubPtr() = default;
    FwpSubPtr(std::nullptr_t) {}
    explicit FwpSubPtr(SubscriptionRec *raw) : p(raw) {}
    inline FwpSubPtr(const FwpSubPtr &o);
    FwpSubPtr(FwpSubPtr &&o) noexcept : p(o.p) { o.p = nullptr; }
    inline ~FwpSubPtr();
    inline FwpSubPtr &operator=(const FwpSubPtr &o);
    inline FwpSubPtr &operator=(FwpSubPtr &&o) noexcept;
    inline void reset(SubscriptionRec *raw = nullptr);
    SubscriptionRec *get() const { return p; }
    SubscriptionRec *operator->() const { return p; }
    SubscriptionRec &operator*() const { return *p; }
    explicit operator bool() const { return p != nullptr; }
};
struct ActiveSubCb {
    FwpSubPtr sub;
    uint64_t fid;
    ActiveSubCb *next_retired = nullptr;
};

struct SubscriptionRec {
    FwpRefCount refs;
    HANDLE handle = nullptr;
    HANDLE engine = nullptr;
    GUID session_key = {};
    SubKind kind = SUB_FILTER;
    UINT32 flags = 0;
    SubTemplateRec tmpl;
    void *callback = nullptr;
    void *context = nullptr;
    bool unsubscribed = false;
    std::vector<ActiveSubCb *> active_cbs;
};
inline FwpSubPtr::FwpSubPtr(const FwpSubPtr &o) : p(o.p) { if (p) p->refs.n.fetch_add(1, std::memory_order_relaxed); }
inline FwpSubPtr::~FwpSubPtr() { reset(); }
inline FwpSubPtr &FwpSubPtr::operator=(const FwpSubPtr &o) { if (p != o.p) { if (o.p) o.p->refs.n.fetch_add(1, std::memory_order_relaxed); reset(o.p); } return *this; }
inline FwpSubPtr &FwpSubPtr::operator=(FwpSubPtr &&o) noexcept { if (this != &o) { SubscriptionRec *n = o.p; o.p = nullptr; reset(n); } return *this; }
inline void FwpSubPtr::reset(SubscriptionRec *raw) { SubscriptionRec *old = p; p = raw; if (old && old->refs.n.fetch_sub(1, std::memory_order_acq_rel) == 1) delete old; }

struct PendingChange {
    SubKind kind = SUB_FILTER;
    UINT32 change_type = FWPM_CHANGE_ADD_;
    GUID key = {};
    UINT32 id32 = 0;
    UINT64 id64 = 0;
    bool has_provider = false;
    GUID provider_key = {};
    GUID layer_key = {};
    UINT32 action_type = 0;
    GUID action_guid = {};
    UINT32 filter_flags = 0;
    UINT32 pc_type = FWPM_PROVIDER_CONTEXT_TYPE_MAX_;
};

struct DispatchedNotif {
    FwpSubPtr sub;
    PendingChange ch;
};

struct SessionRec {
    HANDLE handle = nullptr;
    GUID key = {};
    bool has_name = false, has_desc = false;
    std::u16string name, desc;
    UINT32 flags = 0;
    UINT32 txn_timeout = 0;
    DWORD pid = 0;
    bool in_txn = false;
    bool txn_read_only = false;
};

struct DbSnapshot {
    std::vector<ProviderRec> providers;
    std::vector<SubLayerRec> sublayers;
    std::vector<CalloutRec> callouts;
    std::vector<FilterRec> filters;
    std::vector<ProviderContextRec> provider_contexts;
};

enum EnumKind {
    ENUM_SUBLAYER,
    ENUM_FILTER,
    ENUM_PROVIDER,
    ENUM_LAYER,
    ENUM_CALLOUT,
    ENUM_SESSION,
    ENUM_PROVIDER_CONTEXT,
    ENUM_NET_EVENT,
    ENUM_IPSEC_SA_CONTEXT,
    ENUM_IPSEC_SA,
    ENUM_IKEEXT_SA,
};

struct EnumRec {
    EnumKind kind;
    HANDLE engine = nullptr;
    size_t pos = 0;
    std::vector<SubLayerRec> sublayers;
    std::vector<FilterRec> filters;
    std::vector<ProviderRec> providers;
    std::vector<LayerRec> layers;
    std::vector<CalloutRec> callouts;
    std::vector<SessionRec> sessions;
    std::vector<ProviderContextRec> provider_contexts;
};

bool matches_subscription(const SubscriptionRec &sub, const PendingChange &ch)
{
    if (sub.unsubscribed || sub.kind != ch.kind) return false;
    if (sub.flags != 0) {
        if (ch.change_type == FWPM_CHANGE_ADD_ && !(sub.flags & FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_ADD_)) return false;
        if (ch.change_type == FWPM_CHANGE_DELETE_ && !(sub.flags & FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_DELETE_)) return false;
    }
    if (!sub.tmpl.has_template) return true;
    switch (sub.kind) {
    case SUB_PROVIDER:
        return true;
    case SUB_SUBLAYER:
        if (sub.tmpl.has_provider && (!ch.has_provider || !(ch.provider_key == sub.tmpl.provider_key))) return false;
        return true;
    case SUB_CALLOUT:
        if (sub.tmpl.has_provider && (!ch.has_provider || !(ch.provider_key == sub.tmpl.provider_key))) return false;
        if (sub.tmpl.has_layer && !(ch.layer_key == sub.tmpl.layer_key)) return false;
        return true;
    case SUB_PROVIDER_CONTEXT:
        if (sub.tmpl.has_provider && (!ch.has_provider || !(ch.provider_key == sub.tmpl.provider_key))) return false;
        if (sub.tmpl.pc_type < FWPM_PROVIDER_CONTEXT_TYPE_MAX_ && ch.pc_type != sub.tmpl.pc_type) return false;
        return true;
    case SUB_FILTER:
        if ((ch.filter_flags & FWPM_FILTER_FLAG_DISABLED_) && !(sub.tmpl.filter_flags & FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED_))
            return false;
        if (sub.tmpl.has_provider && (!ch.has_provider || !(ch.provider_key == sub.tmpl.provider_key))) return false;
        if (sub.tmpl.has_layer && !(ch.layer_key == sub.tmpl.layer_key)) return false;
        if (sub.tmpl.action_mask && !(ch.action_type & sub.tmpl.action_mask)) return false;
        if (sub.tmpl.has_callout && (!(ch.action_type & FWP_ACTION_FLAG_CALLOUT_) || !(ch.action_guid == sub.tmpl.callout_key)))
            return false;
        return true;
    }
    return false;
}

PendingChange make_provider_change(UINT32 type, const ProviderRec &r)
{
    PendingChange c; c.kind = SUB_PROVIDER; c.change_type = type; c.key = r.key;
    return c;
}
PendingChange make_sublayer_change(UINT32 type, const SubLayerRec &r)
{
    PendingChange c; c.kind = SUB_SUBLAYER; c.change_type = type; c.key = r.key;
    c.has_provider = r.has_provider; c.provider_key = r.provider_key;
    return c;
}
PendingChange make_callout_change(UINT32 type, const CalloutRec &r)
{
    PendingChange c; c.kind = SUB_CALLOUT; c.change_type = type; c.key = r.key; c.id32 = r.callout_id;
    c.has_provider = r.has_provider; c.provider_key = r.provider_key; c.layer_key = r.applicable_layer;
    return c;
}
PendingChange make_filter_change(UINT32 type, const FilterRec &r)
{
    PendingChange c; c.kind = SUB_FILTER; c.change_type = type; c.key = r.key; c.id64 = r.filter_id;
    c.has_provider = r.has_provider; c.provider_key = r.provider_key; c.layer_key = r.layer_key;
    c.action_type = r.action_type; c.action_guid = r.action_guid; c.filter_flags = r.flags;
    return c;
}
PendingChange make_pc_change(UINT32 type, const ProviderContextRec &r)
{
    PendingChange c; c.kind = SUB_PROVIDER_CONTEXT; c.change_type = type; c.key = r.key; c.id64 = r.provider_context_id;
    c.has_provider = r.has_provider; c.provider_key = r.provider_key; c.pc_type = r.type;
    return c;
}

struct FwpEngine {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t sub_cv = PTHREAD_COND_INITIALIZER;
    ActiveSubCb *retired_cbs = nullptr;
    uintptr_t next_handle = 0x10000;
    uint64_t next_filter_id = 1;
    UINT32 next_callout_id = 1;
    uint64_t next_provider_context_id = 1;
    uint64_t guid_seq = 1;
    UINT32 engine_options[FWPM_ENGINE_OPTION_MAX_] = {};
    SecurityDescRec engine_sd = default_security_desc();
    SecurityDescRec net_events_sd = default_security_desc();
    std::unordered_map<HANDLE, SessionRec> sessions;
    /* Committed state lives in `db`. The one write transaction (`active_write_txn`) works on `txn_staging`, a copy
     * taken at FwpmTransactionBegin0: other sessions keep reading the committed `db` (no dirty reads), Commit
     * moves the staging copy into `db`, Abort simply drops it (`db` is never rolled back to a stale copy). */
    DbSnapshot txn_staging;
    std::vector<PendingChange> txn_pending_changes;
    HANDLE active_write_txn = nullptr;
    std::unordered_map<HANDLE, EnumRec> enums;
    std::unordered_map<HANDLE, FwpSubPtr> subs;
    DbSnapshot db;
    std::vector<LayerRec> layers;

    ~FwpEngine() { pthread_cond_destroy(&sub_cv); pthread_mutex_destroy(&lock); }

    FwpEngine()
    {
        auto try_set_u16 = [](std::u16string &dst, const char16_t *src) -> bool {
            size_t n = 0;
            while (src[n]) n++;
            if (!tt::try_str_reserve(dst, n)) return false;
            dst.assign(src, n);
            return true;
        };
        /* Built-in standard Windows WFP providers */
        auto add_provider = [&](const GUID &g, const char16_t *nm, const char16_t *ds, const char16_t *svc) {
            if (!tt::try_vec_grow(db.providers, db.providers.size() + 1u)) return;
            ProviderRec p;
            p.key = g; p.has_name = true;
            if (!try_set_u16(p.name, nm)) return;
            p.has_desc = true;
            if (!try_set_u16(p.desc, ds)) return;
            if (svc) { p.has_svc = true; if (!try_set_u16(p.service_name, svc)) return; }
            p.flags = FWPM_PROVIDER_FLAG_PERSISTENT_;
            p.builtin = true;
            db.providers.push_back(std::move(p));
        };
        static constexpr GUID kProvTcpIp = { 0x1bebc969, 0x61a5, 0x4732, { 0xa1, 0x77, 0x84, 0x7a, 0x08, 0x17, 0x86, 0x2a } };
        static constexpr GUID kProvMpsSvc = { 0xdecc16ca, 0x3f33, 0x4346, { 0xbe, 0x1e, 0x8f, 0xb4, 0xae, 0x0f, 0x3d, 0x62 } };
        add_provider(kProvTcpIp,  u"Microsoft Corporation", u"Microsoft TCP/IP WFP Provider", nullptr);
        add_provider(kProvMpsSvc, u"Microsoft Corporation", u"Windows Defender Firewall", u"mpssvc");

        /* Built-in universal sublayer */
        if (tt::try_vec_grow(db.sublayers, db.sublayers.size() + 1u)) {
            SubLayerRec univ;
            univ.key = FWPM_SUBLAYER_UNIVERSAL_GUID;
            univ.has_name = true;
            univ.has_desc = true;
            univ.weight = 0;
            univ.builtin = true;
            if (try_set_u16(univ.name, u"Universal") && try_set_u16(univ.desc, u"Universal sublayer"))
                db.sublayers.push_back(std::move(univ));
        }

        /* Built-in standard WFP layers */
        auto add_layer = [&](const GUID &g, UINT16 id, const char16_t *nm) {
            if (!tt::try_vec_grow(layers, layers.size() + 1u)) return;
            LayerRec l;
            l.key = g; l.layer_id = id;
            if (!try_set_u16(l.name, nm) || !try_set_u16(l.desc, nm)) return;
            layers.push_back(std::move(l));
        };
        add_layer(FWPM_LAYER_INBOUND_IPPACKET_V4_GUID,   0,  u"FWPM_LAYER_INBOUND_IPPACKET_V4");
        add_layer(FWPM_LAYER_OUTBOUND_IPPACKET_V4_GUID,  4,  u"FWPM_LAYER_OUTBOUND_IPPACKET_V4");
        add_layer(FWPM_LAYER_INBOUND_TRANSPORT_V4_GUID,  12, u"FWPM_LAYER_INBOUND_TRANSPORT_V4");
        add_layer(FWPM_LAYER_INBOUND_TRANSPORT_V6_GUID,  14, u"FWPM_LAYER_INBOUND_TRANSPORT_V6");
        add_layer(FWPM_LAYER_OUTBOUND_TRANSPORT_V4_GUID, 16, u"FWPM_LAYER_OUTBOUND_TRANSPORT_V4");
        add_layer(FWPM_LAYER_OUTBOUND_TRANSPORT_V6_GUID, 18, u"FWPM_LAYER_OUTBOUND_TRANSPORT_V6");
        add_layer(FWPM_LAYER_STREAM_V4_GUID,             20, u"FWPM_LAYER_STREAM_V4");
        add_layer(FWPM_LAYER_STREAM_V6_GUID,             22, u"FWPM_LAYER_STREAM_V6");
        add_layer(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4_G,  44, u"FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4");
        add_layer(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6_G,  46, u"FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6");
        add_layer(FWPM_LAYER_ALE_AUTH_CONNECT_V4_GUID,   48, u"FWPM_LAYER_ALE_AUTH_CONNECT_V4");
        add_layer(FWPM_LAYER_ALE_AUTH_CONNECT_V6_GUID,   50, u"FWPM_LAYER_ALE_AUTH_CONNECT_V6");
        add_layer(FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4_G,  52, u"FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4");
        add_layer(FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6_G,  54, u"FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6");
    }

    HANDLE alloc_handle_locked()
    {
        next_handle += 8;
        return (HANDLE)next_handle;
    }

    static DWORD invalid_engine_err(HANDLE h) { return h ? FWP_E_INVALID_PARAMETER_ : FWP_E_NULL_POINTER_; }
    SessionRec *find_session_locked(HANDLE h)
    {
        auto it = sessions.find(h);
        return it == sessions.end() ? nullptr : &it->second;
    }
    DWORD check_writable_locked(HANDLE h, SessionRec **out_s)
    {
        SessionRec *s = find_session_locked(h);
        if (!s) return invalid_engine_err(h);
        if (s->in_txn && s->txn_read_only) return FWP_E_INCOMPATIBLE_TXN_;
        if (active_write_txn && active_write_txn != h) return FWP_E_TXN_IN_PROGRESS_;
        *out_s = s;
        return 0;
    }
    /* the objects session h sees: its own uncommitted transaction, else the committed state */
    const DbSnapshot &read_db_locked(HANDLE h) const { return (active_write_txn && active_write_txn == h) ? txn_staging : db; }
    /* where session h's writes go (check_writable_locked has excluded other sessions' transactions) */
    DbSnapshot &write_db_locked(HANDLE h) { return (active_write_txn && active_write_txn == h) ? txn_staging : db; }

    void collect_notifs_locked(const PendingChange &ch, std::vector<DispatchedNotif> &out)
    {
        for (const auto &kv : subs) {
            const auto &sub = kv.second;
            if (matches_subscription(*sub, ch)) {
                if (!tt::try_vec_grow(out, out.size() + 1u)) break;
                out.push_back(DispatchedNotif{ sub, ch });
            }
        }
    }

    void record_change_locked(HANDLE h, const PendingChange &ch, std::vector<DispatchedNotif> &out)
    {
        if (active_write_txn && active_write_txn == h) {
            if (tt::try_vec_grow(txn_pending_changes, txn_pending_changes.size() + 1u))
                txn_pending_changes.push_back(ch);
        } else {
            collect_notifs_locked(ch, out);
        }
    }
};

/* Dynamic-session objects die with their session (FwpmEngineClose0), so an object owned by another lifetime
 * (another dynamic session, or no session = static/persistent) may not reference them. */
bool lifetime_ok(HANDLE referenced_owner, HANDLE new_owner)
{
    return !referenced_owner || referenced_owner == new_owner;
}

FwpEngine *g_fwp_engine = nullptr;

FwpEngine &engine()
{
    alignas(FwpEngine) static unsigned char storage[sizeof(FwpEngine)];
    static FwpEngine *e = []() {
        auto *p = new (storage) FwpEngine();
        __atomic_store_n(&g_fwp_engine, p, __ATOMIC_RELEASE);
        return p;
    }();
    return *e;
}

void drain_retired_cbs();
TT_RETIRE_DRAIN_HOOK(g_fwpuclnt_drain_hook, drain_retired_cbs)

void drain_retired_cbs()
{
    FwpEngine *eng = __atomic_load_n(&g_fwp_engine, __ATOMIC_ACQUIRE);
    if (!eng || __builtin_expect(!__atomic_load_n(&eng->retired_cbs, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_fwpuclnt_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, [](void *p) {
        auto *rem = static_cast<ActiveSubCb *>(p);
        FwpEngine *e = __atomic_load_n(&g_fwp_engine, __ATOMIC_ACQUIRE);
        if (!rem || !e) return;
        ActiveSubCb *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        {
            tt::PlainLock g(e->lock);
            tail->next_retired = e->retired_cbs;
            __atomic_store_n(&e->retired_cbs, rem, __ATOMIC_RELEASE);
        }
        tt_retire_drain_mark(&g_fwpuclnt_drain_hook);
    }, /*at_end=*/true);
    ActiveSubCb *retired = nullptr;
    {
        tt::SysvScopedLock g(eng->lock);
        retired = eng->retired_cbs;
        __atomic_store_n(&eng->retired_cbs, (ActiveSubCb *)nullptr, __ATOMIC_RELEASE);
        repush.held(retired);
    }
    while (retired) {
        ActiveSubCb *cur = retired;
        {
            tt::NoStop ns;
            retired = cur->next_retired;
            repush.held(retired);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush.end();
}

/* ---- Struct writers into ArenaWriter ---- */
void write_provider(ArenaWriter &aw, const ProviderRec &r, FWPM_PROVIDER0_W *out)
{
    if (out) { memset(out, 0, sizeof *out); out->providerKey = r.key; out->flags = r.flags; }
    WCHAR *nm = aw.put_str(r.has_name, r.name);
    WCHAR *ds = aw.put_str(r.has_desc, r.desc);
    UINT8 *pd = aw.put_bytes(r.provider_data);
    WCHAR *sv = aw.put_str(r.has_svc, r.service_name);
    if (out) {
        out->displayData.name = nm;
        out->displayData.description = ds;
        out->providerData.size = (UINT32)r.provider_data.size();
        out->providerData.data = pd;
        out->serviceName = sv;
    }
}

void write_sublayer(ArenaWriter &aw, const SubLayerRec &r, FWPM_SUBLAYER0_W *out)
{
    if (out) { memset(out, 0, sizeof *out); out->subLayerKey = r.key; out->flags = r.flags; out->weight = r.weight; }
    WCHAR *nm = aw.put_str(r.has_name, r.name);
    WCHAR *ds = aw.put_str(r.has_desc, r.desc);
    GUID *pk  = aw.put_guid(r.has_provider, r.provider_key);
    UINT8 *pd = aw.put_bytes(r.provider_data);
    if (out) {
        out->displayData.name = nm;
        out->displayData.description = ds;
        out->providerKey = pk;
        out->providerData.size = (UINT32)r.provider_data.size();
        out->providerData.data = pd;
    }
}

void write_callout(ArenaWriter &aw, const CalloutRec &r, FWPM_CALLOUT0_W *out)
{
    if (out) {
        memset(out, 0, sizeof *out);
        out->calloutKey = r.key;
        out->flags = r.flags;
        out->applicableLayer = r.applicable_layer;
        out->calloutId = r.callout_id;
    }
    WCHAR *nm = aw.put_str(r.has_name, r.name);
    WCHAR *ds = aw.put_str(r.has_desc, r.desc);
    GUID *pk  = aw.put_guid(r.has_provider, r.provider_key);
    UINT8 *pd = aw.put_bytes(r.provider_data);
    if (out) {
        out->displayData.name = nm;
        out->displayData.description = ds;
        out->providerKey = pk;
        out->providerData.size = (UINT32)r.provider_data.size();
        out->providerData.data = pd;
    }
}

void write_filter(ArenaWriter &aw, const FilterRec &r, FWPM_FILTER0_W *out)
{
    if (out) {
        memset(out, 0, sizeof *out);
        out->filterKey = r.key;
        out->flags = r.flags;
        out->layerKey = r.layer_key;
        out->subLayerKey = r.sublayer_key;
        out->numFilterConditions = (UINT32)r.conditions.size();
        out->action.type = r.action_type;
        out->action.calloutKey = r.action_guid;
        out->providerContextKey = r.provider_context_key;
        out->filterId = r.filter_id;
    }
    WCHAR *nm = aw.put_str(r.has_name, r.name);
    WCHAR *ds = aw.put_str(r.has_desc, r.desc);
    GUID *pk  = aw.put_guid(r.has_provider, r.provider_key);
    UINT8 *pd = aw.put_bytes(r.provider_data);
    if (out) {
        out->displayData.name = nm;
        out->displayData.description = ds;
        out->providerKey = pk;
        out->providerData.size = (UINT32)r.provider_data.size();
        out->providerData.data = pd;
    }
    write_simple_value(aw, r.weight, out ? &out->weight : nullptr);
    FWPM_FILTER_CONDITION0_W *conds = nullptr;
    if (!r.conditions.empty()) {
        conds = aw.alloc_arr<FWPM_FILTER_CONDITION0_W>(r.conditions.size());
        for (size_t i = 0; i < r.conditions.size(); i++) {
            if (conds) {
                memset(&conds[i], 0, sizeof conds[i]);
                conds[i].fieldKey = r.conditions[i].field_key;
                conds[i].matchType = r.conditions[i].match_type;
            }
            write_cond_value(aw, r.conditions[i].value, conds ? &conds[i].conditionValue : nullptr);
        }
    }
    if (out) out->filterCondition = conds;
    ValueRec ew;
    ew.type = FWP_UINT64_;
    ew.scalar = r.effective_weight;
    write_simple_value(aw, ew, out ? &out->effectiveWeight : nullptr);
}

void write_layer(ArenaWriter &aw, const LayerRec &r, FWPM_LAYER0_W *out)
{
    if (out) {
        memset(out, 0, sizeof *out);
        out->layerKey = r.key;
        out->flags = r.flags;
        out->defaultSubLayerKey = r.default_sublayer;
        out->layerId = r.layer_id;
    }
    WCHAR *nm = aw.put_str(true, r.name);
    WCHAR *ds = aw.put_str(true, r.desc);
    if (out) { out->displayData.name = nm; out->displayData.description = ds; }
}

void write_session(ArenaWriter &aw, const SessionRec &r, FWPM_SESSION0_W *out)
{
    if (out) {
        memset(out, 0, sizeof *out);
        out->sessionKey = r.key;
        out->flags = r.flags;
        out->txnWaitTimeoutInMSec = r.txn_timeout;
        out->processId = r.pid;
        out->kernelMode = FALSE;
    }
    WCHAR *nm = aw.put_str(r.has_name, r.name);
    WCHAR *ds = aw.put_str(r.has_desc, r.desc);
    if (out) { out->displayData.name = nm; out->displayData.description = ds; }
}

/* Packs rec into one FwpmFreeMemory0 block; *out_ptr is the caller's local (written to the program after the
 * engine lock is released). */
template <class Rec, class Out, class Writer>
DWORD marshal_single(const Rec &rec, Out **out_ptr, Writer &&writer)
{
    ArenaWriter measure;
    measure.alloc(sizeof(Out), 8);
    writer(measure, rec, nullptr);
    if (measure.overflow) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    void *mem = fwp_alloc(measure.pos);
    if (!mem) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    ArenaWriter w{ (uint8_t *)mem, 0, measure.pos };
    Out *obj = (Out *)w.alloc(sizeof(Out), 8);
    writer(w, rec, obj);
    if (w.overflow || !obj) { fwp_free(mem); return 8 /* ERROR_NOT_ENOUGH_MEMORY */; }
    *out_ptr = obj;
    return 0;
}

template <class Rec, class Out, class Writer>
DWORD marshal_enum_batch(const std::vector<Rec> &vec, size_t start, size_t count, Out ***entries_out, Writer &&writer)
{
    ArenaWriter measure;
    measure.alloc_arr<Out *>(count);
    for (size_t i = 0; i < count && !measure.overflow; i++) {
        measure.alloc(sizeof(Out), 8);
        writer(measure, vec[start + i], nullptr);
    }
    if (measure.overflow) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    void *mem = fwp_alloc(measure.pos);
    if (!mem) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    ArenaWriter w{ (uint8_t *)mem, 0, measure.pos };
    Out **arr = w.alloc_arr<Out *>(count);
    for (size_t i = 0; arr && i < count; i++) {
        Out *obj = (Out *)w.alloc(sizeof(Out), 8);
        arr[i] = obj;
        writer(w, vec[start + i], obj);
    }
    if (w.overflow || !arr) { fwp_free(mem); return 8 /* ERROR_NOT_ENOUGH_MEMORY */; }
    *entries_out = arr;
    return 0;
}

bool valid_action_type(UINT32 t)
{
    switch (t) {
    case FWP_ACTION_BLOCK_:
    case FWP_ACTION_PERMIT_:
    case FWP_ACTION_CALLOUT_TERMINATING_:
    case FWP_ACTION_CALLOUT_INSPECTION_:
    case FWP_ACTION_CALLOUT_UNKNOWN_:
    case FWP_ACTION_CONTINUE_:
    case FWP_ACTION_NONE_:
    case FWP_ACTION_NONE_NO_MATCH_:
        return true;
    default:
        return false;
    }
}

bool is_local_server_name(std::u16string_view sv)
{
    size_t pos = 0;
    while (pos < sv.size() && sv[pos] == u'\\') pos++;
    sv.remove_prefix(pos);
    if (sv.empty()) return true;
    if (tt_u16_ascii_ieq(sv, ".") || tt_u16_ascii_ieq(sv, "localhost") || tt_u16_ascii_ieq(sv, "127.0.0.1")) return true;
    typedef BOOL (WINAPI *gcn_t)(WCHAR *, DWORD *);
    auto gcn = FWP_API("kernel32", "GetComputerNameW", gcn_t);
    if (gcn) {
        WCHAR me[128]; DWORD n = 128;
        if (gcn(me, &n) && n < 128 &&
            tt_u16_ieq(sv, std::u16string_view(reinterpret_cast<const char16_t *>(me), n)))
            return true;
    }
    return false;
}

template <class VecFn>
DWORD generic_enum_next(HANDLE engineHandle, HANDLE enumHandle, EnumKind expected_kind,
                        UINT32 numEntriesRequested, void ***entries, UINT32 *numEntriesReturned, VecFn &&fn)
{
    if (DWORD e = probe_write_out(entries)) return e;
    if (DWORD e = probe_write_out(numEntriesReturned)) return e;
    *entries = nullptr;
    *numEntriesReturned = 0;
    void **batch = nullptr;
    UINT32 got = 0;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
        auto it = eng.enums.find(enumHandle);
        if (it == eng.enums.end() || it->second.engine != engineHandle || it->second.kind != expected_kind)
            return FWP_E_INVALID_ENUMERATOR_;
        if (DWORD err = fn(it->second, numEntriesRequested, &batch, &got)) return err;
    }
    /* program memory is written only after the engine lock is released (a fault there cannot leave it held) */
    if (!tt_poke(entries, batch) || !tt_poke(numEntriesReturned, got)) {
        if (batch) fwp_free(batch);
        return FWP_E_INVALID_PARAMETER_;
    }
    return 0;
}

DWORD generic_enum_destroy(HANDLE engineHandle, HANDLE enumHandle, EnumKind expected_kind)
{
    if (!enumHandle) return FWP_E_NULL_POINTER_;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
    auto it = eng.enums.find(enumHandle);
    if (it == eng.enums.end() || it->second.engine != engineHandle || it->second.kind != expected_kind)
        return FWP_E_INVALID_ENUMERATOR_;
    eng.enums.erase(it);
    return 0;
}

/* Looks up one object under the engine lock and packs it (find_and_marshal); the result is written to the
 * program's *out only after the lock is released. */
template <class Out, class Fn>
DWORD get_object(HANDLE engineHandle, Out **out, Fn &&find_and_marshal)
{
    if (DWORD e = probe_write_out(out)) return e;
    *out = nullptr;
    Out *res = nullptr;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
        if (DWORD err = find_and_marshal(eng, eng.read_db_locked(engineHandle), &res)) return err;
    }
    if (!tt_poke(out, res)) {
        if (res) fwp_free(res);
        return FWP_E_INVALID_PARAMETER_;
    }
    return 0;
}

/* Snapshots the objects session engineHandle sees (fill) into a new enumerator; *enumHandle is written after
 * the engine lock is released. */
template <class Fill>
DWORD create_enum(HANDLE engineHandle, EnumKind kind, HANDLE *enumHandle, Fill &&fill)
{
    if (DWORD e = probe_write_out(enumHandle)) return e;
    if (!tt_poke(enumHandle, (HANDLE)nullptr)) return FWP_E_INVALID_PARAMETER_;
    HANDLE h;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
        EnumRec er;
        er.kind = kind;
        er.engine = engineHandle;
        fill(eng, eng.read_db_locked(engineHandle), er);
        if (!tt::try_hash_insert_probe(eng.enums)) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
        h = eng.alloc_handle_locked();
        eng.enums.emplace(h, std::move(er));
    }
    if (!tt_poke(enumHandle, h)) {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        eng.enums.erase(h);
        return FWP_E_INVALID_PARAMETER_;
    }
    return 0;
}

const ProviderRec *find_provider(const DbSnapshot &db, const GUID &k)
{
    for (const auto &p : db.providers) if (p.key == k) return &p;
    return nullptr;
}

/* bytes a stored value holds (strings, blobs, range ends): bounds what one filter may make the engine copy */
size_t value_payload(const ValueRec &v)
{
    size_t n = v.bytes.size() + v.str.size() * sizeof(char16_t);
    for (const auto &e : v.range) n += value_payload(e);
    return n;
}

const ProviderContextRec *find_provider_context(const DbSnapshot &db, const GUID &k)
{
    for (const auto &pc : db.provider_contexts) if (pc.key == k) return &pc;
    return nullptr;
}

/* ---- Provider Context deep-copy & arena marshalling ---- */
DWORD copy_ipsec_proposals_in(UINT32 count, const IPSEC_PROPOSAL0_W *src, std::vector<IpsecProposalRec> &out)
{
    out.clear();
    if (count == 0) return 0;
    if (!src) return FWP_E_NULL_POINTER_;
    size_t arr_bytes = 0, rbytes = 0;
    if (__builtin_mul_overflow((size_t)count, sizeof(IPSEC_PROPOSAL0_W), &arr_bytes)) return FWP_E_INVALID_PARAMETER_;
    if (!tt_mem_readable(src, arr_bytes)) return FWP_E_INVALID_PARAMETER_;
    if (__builtin_mul_overflow((size_t)count, sizeof(IpsecProposalRec), &rbytes) || !tt::try_alloc_probe(rbytes))
        return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    out.reserve(count);
    for (UINT32 i = 0; i < count; i++) {
        IPSEC_PROPOSAL0_W p = {};
        memcpy(&p, src + i, sizeof p);
        if (p.pfsGroup >= IPSEC_PFS_MAX_) return FWP_E_INVALID_PARAMETER_;
        if (p.numSaTransforms > 0 && !p.saTransforms) return FWP_E_NULL_POINTER_;
        IpsecProposalRec pr;
        pr.lifetime = p.lifetime;
        pr.pfs_group = p.pfsGroup;
        if (p.numSaTransforms > 0) {
            size_t tbytes = 0, trbytes = 0;
            if (__builtin_mul_overflow((size_t)p.numSaTransforms, sizeof(IPSEC_SA_TRANSFORM0_W), &tbytes))
                return FWP_E_INVALID_PARAMETER_;
            if (!tt_mem_readable(p.saTransforms, tbytes)) return FWP_E_INVALID_PARAMETER_;
            if (__builtin_mul_overflow((size_t)p.numSaTransforms, sizeof(IpsecTransformRec), &trbytes) ||
                !tt::try_alloc_probe(trbytes))
                return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
            pr.transforms.reserve(p.numSaTransforms);
            for (UINT32 j = 0; j < p.numSaTransforms; j++) {
                IPSEC_SA_TRANSFORM0_W t = {};
                memcpy(&t, p.saTransforms + j, sizeof t);
                IpsecTransformRec tr;
                tr.type = t.ipsecTransformType;
                switch (t.ipsecTransformType) {
                case IPSEC_TRANSFORM_AH_:
                case IPSEC_TRANSFORM_ESP_AUTH_:
                case IPSEC_TRANSFORM_ESP_AUTH_FW_: {
                    IPSEC_AUTH_TRANSFORM0_W a = {};
                    if (DWORD e = probe_read_struct(t.ahTransform, a)) return e;
                    tr.auth_id = a.authTransformId;
                    if (a.cryptoModuleId) {
                        if (DWORD e = probe_read_struct(a.cryptoModuleId, tr.auth_mod)) return e;
                        tr.has_auth_mod = true;
                    }
                    break;
                }
                case IPSEC_TRANSFORM_ESP_CIPHER_: {
                    IPSEC_CIPHER_TRANSFORM0_W c = {};
                    if (DWORD e = probe_read_struct(t.espCipherTransform, c)) return e;
                    tr.cipher_id = c.cipherTransformId;
                    if (c.cryptoModuleId) {
                        if (DWORD e = probe_read_struct(c.cryptoModuleId, tr.cipher_mod)) return e;
                        tr.has_cipher_mod = true;
                    }
                    break;
                }
                case IPSEC_TRANSFORM_ESP_AUTH_AND_CIPHER_: {
                    IPSEC_AUTH_AND_CIPHER_TRANSFORM0_W ac = {};
                    if (DWORD e = probe_read_struct(t.espAuthAndCipherTransform, ac)) return e;
                    tr.auth_id = ac.authTransform.authTransformId;
                    if (ac.authTransform.cryptoModuleId) {
                        if (DWORD e = probe_read_struct(ac.authTransform.cryptoModuleId, tr.auth_mod)) return e;
                        tr.has_auth_mod = true;
                    }
                    tr.cipher_id = ac.cipherTransform.cipherTransformId;
                    if (ac.cipherTransform.cryptoModuleId) {
                        if (DWORD e = probe_read_struct(ac.cipherTransform.cryptoModuleId, tr.cipher_mod)) return e;
                        tr.has_cipher_mod = true;
                    }
                    break;
                }
                default:
                    return FWP_E_INVALID_PARAMETER_;
                }
                pr.transforms.push_back(std::move(tr));
            }
        }
        out.push_back(std::move(pr));
    }
    return 0;
}

IPSEC_PROPOSAL0_W *write_ipsec_proposals(ArenaWriter &aw, const std::vector<IpsecProposalRec> &props)
{
    if (props.empty()) return nullptr;
    IPSEC_PROPOSAL0_W *arr = aw.alloc_arr<IPSEC_PROPOSAL0_W>(props.size());
    for (size_t i = 0; i < props.size(); i++) {
        const auto &pr = props[i];
        IPSEC_SA_TRANSFORM0_W *tarr = pr.transforms.empty() ? nullptr : aw.alloc_arr<IPSEC_SA_TRANSFORM0_W>(pr.transforms.size());
        for (size_t j = 0; j < pr.transforms.size(); j++) {
            const auto &tr = pr.transforms[j];
            if (tarr) { memset(&tarr[j], 0, sizeof tarr[j]); tarr[j].ipsecTransformType = tr.type; }
            switch (tr.type) {
            case IPSEC_TRANSFORM_AH_:
            case IPSEC_TRANSFORM_ESP_AUTH_:
            case IPSEC_TRANSFORM_ESP_AUTH_FW_: {
                IPSEC_AUTH_TRANSFORM0_W *a = (IPSEC_AUTH_TRANSFORM0_W *)aw.alloc(sizeof *a, 8);
                GUID *cm = aw.put_guid(tr.has_auth_mod, tr.auth_mod);
                if (a) { a->authTransformId = tr.auth_id; a->cryptoModuleId = cm; }
                if (tarr) tarr[j].ahTransform = a;
                break;
            }
            case IPSEC_TRANSFORM_ESP_CIPHER_: {
                IPSEC_CIPHER_TRANSFORM0_W *c = (IPSEC_CIPHER_TRANSFORM0_W *)aw.alloc(sizeof *c, 8);
                GUID *cm = aw.put_guid(tr.has_cipher_mod, tr.cipher_mod);
                if (c) { c->cipherTransformId = tr.cipher_id; c->cryptoModuleId = cm; }
                if (tarr) tarr[j].espCipherTransform = c;
                break;
            }
            case IPSEC_TRANSFORM_ESP_AUTH_AND_CIPHER_: {
                IPSEC_AUTH_AND_CIPHER_TRANSFORM0_W *ac = (IPSEC_AUTH_AND_CIPHER_TRANSFORM0_W *)aw.alloc(sizeof *ac, 8);
                GUID *am = aw.put_guid(tr.has_auth_mod, tr.auth_mod);
                GUID *cm = aw.put_guid(tr.has_cipher_mod, tr.cipher_mod);
                if (ac) {
                    ac->authTransform.authTransformId = tr.auth_id;
                    ac->authTransform.cryptoModuleId = am;
                    ac->cipherTransform.cipherTransformId = tr.cipher_id;
                    ac->cipherTransform.cryptoModuleId = cm;
                }
                if (tarr) tarr[j].espAuthAndCipherTransform = ac;
                break;
            }
            default: break;
            }
        }
        if (arr) {
            arr[i].lifetime = pr.lifetime;
            arr[i].numSaTransforms = (UINT32)pr.transforms.size();
            arr[i].saTransforms = tarr;
            arr[i].pfsGroup = pr.pfs_group;
        }
    }
    return arr;
}

DWORD copy_provider_context_in(const FWPM_PROVIDER_CONTEXT0_W *src_ptr, const void *sd_ptr, ProviderContextRec &rec)
{
    FWPM_PROVIDER_CONTEXT0_W pc = {};
    if (DWORD e = probe_read_struct(src_ptr, pc)) return e;
    if (pc.flags & ~(FWPM_PROVIDER_CONTEXT_FLAG_PERSISTENT_ | FWPM_PROVIDER_CONTEXT_FLAG_DOWNLEVEL_))
        return FWP_E_INVALID_FLAGS_;

    rec = ProviderContextRec{};
    DWORD err = 0;
    if (!pc.displayData.name) return FWP_E_NULL_DISPLAY_NAME_;
    if (!probe_read_wstr(pc.displayData.name, rec.name, err)) return err;
    if (rec.name.empty()) return FWP_E_NULL_DISPLAY_NAME_;
    rec.has_name = true;
    if (pc.displayData.description) {
        if (!probe_read_wstr(pc.displayData.description, rec.desc, err)) return err;
        rec.has_desc = true;
    }
    rec.key = pc.providerContextKey;
    rec.flags = pc.flags;
    if (pc.providerKey) {
        if (DWORD e = probe_read_struct(pc.providerKey, rec.provider_key)) return e;
        rec.has_provider = true;
    }
    if (DWORD e = probe_read_bytes(pc.providerData.data, pc.providerData.size, rec.provider_data)) return e;
    if (DWORD e = read_sd_in(sd_ptr, rec.sd)) return e;
    rec.type = pc.type;

    switch (pc.type) {
    case FWPM_GENERAL_CONTEXT_:
        if (pc.dataBuffer) {
            FWP_BYTE_BLOB_W bl = {};
            if (DWORD e = probe_read_struct(pc.dataBuffer, bl)) return e;
            if (DWORD e = probe_read_bytes(bl.data, bl.size, rec.data_buffer)) return e;
            rec.has_payload = true;
        }
        return 0;
    case FWPM_IPSEC_KEYING_CONTEXT_: {
        IPSEC_KEYING_POLICY0_W kp = {};
        if (DWORD e = probe_read_struct(pc.keyingPolicy, kp)) return e;
        if (kp.numKeyMods > 0 && !kp.keyModKeys) return FWP_E_NULL_POINTER_;
        if (kp.numKeyMods > 0) {
            size_t gbytes = 0;
            if (__builtin_mul_overflow((size_t)kp.numKeyMods, sizeof(GUID), &gbytes)) return FWP_E_INVALID_PARAMETER_;
            if (!tt_mem_readable(kp.keyModKeys, gbytes)) return FWP_E_INVALID_PARAMETER_;
            if (!tt::try_alloc_probe(gbytes)) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
            rec.keying_mods.resize(kp.numKeyMods);
            memcpy(rec.keying_mods.data(), kp.keyModKeys, gbytes);
        }
        rec.has_payload = true;
        return 0;
    }
    case FWPM_CLASSIFY_OPTIONS_CONTEXT_: {
        FWPM_CLASSIFY_OPTIONS0_W co = {};
        if (DWORD e = probe_read_struct(pc.classifyOptions, co)) return e;
        if (co.numOptions > 0 && !co.options) return FWP_E_NULL_POINTER_;
        if (co.numOptions > 0) {
            size_t obytes = 0, rbytes = 0;
            if (__builtin_mul_overflow((size_t)co.numOptions, sizeof(FWPM_CLASSIFY_OPTION0_W), &obytes))
                return FWP_E_INVALID_PARAMETER_;
            if (!tt_mem_readable(co.options, obytes)) return FWP_E_INVALID_PARAMETER_;
            if (__builtin_mul_overflow((size_t)co.numOptions, sizeof(ClassifyOptionRec), &rbytes) ||
                !tt::try_alloc_probe(rbytes))
                return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
            rec.classify_opts.reserve(co.numOptions);
            for (UINT32 i = 0; i < co.numOptions; i++) {
                FWPM_CLASSIFY_OPTION0_W opt = {};
                memcpy(&opt, co.options + i, sizeof opt);
                ClassifyOptionRec cr;
                cr.type = opt.type;
                if (!copy_simple_value_in(opt.value, cr.value, err)) return err;
                rec.classify_opts.push_back(std::move(cr));
            }
        }
        rec.has_payload = true;
        return 0;
    }
    case FWPM_IPSEC_IKE_QM_TRANSPORT_CONTEXT_:
    case FWPM_IPSEC_AUTHIP_QM_TRANSPORT_CONTEXT_: {
        IPSEC_TRANSPORT_POLICY0_W tp = {};
        if (DWORD e = probe_read_struct(pc.ikeQmTransportPolicy, tp)) return e;
        if (tp.emPolicy) return FWP_E_EM_NOT_SUPPORTED_;
        if (DWORD e = copy_ipsec_proposals_in(tp.numIpsecProposals, tp.ipsecProposals, rec.transport_policy.proposals))
            return e;
        rec.transport_policy.flags = tp.flags;
        rec.transport_policy.nd_allow_clear_timeout = tp.ndAllowClearTimeoutSeconds;
        rec.transport_policy.idle_timeout = tp.saIdleTimeout;
        rec.has_payload = true;
        return 0;
    }
    case FWPM_IPSEC_IKE_QM_TUNNEL_CONTEXT_:
    case FWPM_IPSEC_AUTHIP_QM_TUNNEL_CONTEXT_:
    case FWPM_IPSEC_IKEV2_QM_TUNNEL_CONTEXT_: {
        IPSEC_TUNNEL_POLICY0_W tp = {};
        if (DWORD e = probe_read_struct(pc.ikeQmTunnelPolicy, tp)) return e;
        if (tp.emPolicy) return FWP_E_EM_NOT_SUPPORTED_;
        if (tp.tunnelEndpoints.ipVersion != FWP_IP_VERSION_V4_ && tp.tunnelEndpoints.ipVersion != FWP_IP_VERSION_V6_)
            return FWP_E_INVALID_PARAMETER_;
        if (DWORD e = copy_ipsec_proposals_in(tp.numIpsecProposals, tp.ipsecProposals, rec.tunnel_policy.proposals))
            return e;
        rec.tunnel_policy.flags = tp.flags;
        rec.tunnel_policy.endpoints = tp.tunnelEndpoints;
        rec.tunnel_policy.idle_timeout = tp.saIdleTimeout;
        rec.has_payload = true;
        return 0;
    }
    case FWPM_IPSEC_IKE_MM_CONTEXT_:
    case FWPM_IPSEC_AUTHIP_MM_CONTEXT_:
    case FWPM_IPSEC_IKEV2_MM_CONTEXT_: {
        IKEEXT_POLICY0_W mp = {};
        if (DWORD e = probe_read_struct(pc.ikeMmPolicy, mp)) return e;
        if (mp.numAuthenticationMethods > 0) {
            if (!mp.authenticationMethods) return FWP_E_NULL_POINTER_;
            return FWP_E_INCOMPATIBLE_AUTH_METHOD_;
        }
        if (mp.numIkeProposals > 0 && !mp.ikeProposals) return FWP_E_NULL_POINTER_;
        if (mp.numIkeProposals > 0) {
            size_t pbytes = 0;
            if (__builtin_mul_overflow((size_t)mp.numIkeProposals, sizeof(IKEEXT_PROPOSAL0_W), &pbytes))
                return FWP_E_INVALID_PARAMETER_;
            if (!tt_mem_readable(mp.ikeProposals, pbytes)) return FWP_E_INVALID_PARAMETER_;
            if (!tt::try_alloc_probe(pbytes)) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
            rec.ike_policy.proposals.resize(mp.numIkeProposals);
            memcpy(rec.ike_policy.proposals.data(), mp.ikeProposals, pbytes);
        }
        rec.ike_policy.soft_expiration_time = mp.softExpirationTime;
        rec.ike_policy.initiator_impersonation_type = mp.initiatorImpersonationType;
        rec.ike_policy.flags = mp.flags;
        rec.ike_policy.max_dynamic_filters = mp.maxDynamicFilters;
        rec.has_payload = true;
        return 0;
    }
    default:
        return FWP_E_INVALID_PARAMETER_;
    }
}

void write_provider_context(ArenaWriter &aw, const ProviderContextRec &r, FWPM_PROVIDER_CONTEXT0_W *out)
{
    if (out) {
        memset(out, 0, sizeof *out);
        out->providerContextKey = r.key;
        out->flags = r.flags;
        out->type = r.type;
        out->providerContextId = r.provider_context_id;
    }
    WCHAR *nm = aw.put_str(r.has_name, r.name);
    WCHAR *ds = aw.put_str(r.has_desc, r.desc);
    GUID *pk  = aw.put_guid(r.has_provider, r.provider_key);
    UINT8 *pd = aw.put_bytes(r.provider_data);
    if (out) {
        out->displayData.name = nm;
        out->displayData.description = ds;
        out->providerKey = pk;
        out->providerData.size = (UINT32)r.provider_data.size();
        out->providerData.data = pd;
    }
    if (!r.has_payload) return;
    switch (r.type) {
    case FWPM_GENERAL_CONTEXT_: {
        FWP_BYTE_BLOB_W *bl = (FWP_BYTE_BLOB_W *)aw.alloc(sizeof *bl, 8);
        UINT8 *d = aw.put_bytes(r.data_buffer);
        if (bl) { bl->size = (UINT32)r.data_buffer.size(); bl->data = d; }
        if (out) out->dataBuffer = bl;
        break;
    }
    case FWPM_IPSEC_KEYING_CONTEXT_: {
        IPSEC_KEYING_POLICY0_W *kp = (IPSEC_KEYING_POLICY0_W *)aw.alloc(sizeof *kp, 8);
        GUID *mods = r.keying_mods.empty() ? nullptr : aw.alloc_arr<GUID>(r.keying_mods.size());
        if (mods && !r.keying_mods.empty()) memcpy(mods, r.keying_mods.data(), r.keying_mods.size() * sizeof(GUID));
        if (kp) { kp->numKeyMods = (UINT32)r.keying_mods.size(); kp->keyModKeys = mods; }
        if (out) out->keyingPolicy = kp;
        break;
    }
    case FWPM_CLASSIFY_OPTIONS_CONTEXT_: {
        FWPM_CLASSIFY_OPTIONS0_W *co = (FWPM_CLASSIFY_OPTIONS0_W *)aw.alloc(sizeof *co, 8);
        FWPM_CLASSIFY_OPTION0_W *arr = r.classify_opts.empty() ? nullptr : aw.alloc_arr<FWPM_CLASSIFY_OPTION0_W>(r.classify_opts.size());
        for (size_t i = 0; i < r.classify_opts.size(); i++) {
            if (arr) arr[i].type = r.classify_opts[i].type;
            write_simple_value(aw, r.classify_opts[i].value, arr ? &arr[i].value : nullptr);
        }
        if (co) { co->numOptions = (UINT32)r.classify_opts.size(); co->options = arr; }
        if (out) out->classifyOptions = co;
        break;
    }
    case FWPM_IPSEC_IKE_QM_TRANSPORT_CONTEXT_:
    case FWPM_IPSEC_AUTHIP_QM_TRANSPORT_CONTEXT_: {
        IPSEC_TRANSPORT_POLICY0_W *tp = (IPSEC_TRANSPORT_POLICY0_W *)aw.alloc(sizeof *tp, 8);
        IPSEC_PROPOSAL0_W *props = write_ipsec_proposals(aw, r.transport_policy.proposals);
        if (tp) {
            memset(tp, 0, sizeof *tp);
            tp->numIpsecProposals = (UINT32)r.transport_policy.proposals.size();
            tp->ipsecProposals = props;
            tp->flags = r.transport_policy.flags;
            tp->ndAllowClearTimeoutSeconds = r.transport_policy.nd_allow_clear_timeout;
            tp->saIdleTimeout = r.transport_policy.idle_timeout;
        }
        if (out) out->ikeQmTransportPolicy = tp;
        break;
    }
    case FWPM_IPSEC_IKE_QM_TUNNEL_CONTEXT_:
    case FWPM_IPSEC_AUTHIP_QM_TUNNEL_CONTEXT_:
    case FWPM_IPSEC_IKEV2_QM_TUNNEL_CONTEXT_: {
        IPSEC_TUNNEL_POLICY0_W *tp = (IPSEC_TUNNEL_POLICY0_W *)aw.alloc(sizeof *tp, 8);
        IPSEC_PROPOSAL0_W *props = write_ipsec_proposals(aw, r.tunnel_policy.proposals);
        if (tp) {
            memset(tp, 0, sizeof *tp);
            tp->flags = r.tunnel_policy.flags;
            tp->numIpsecProposals = (UINT32)r.tunnel_policy.proposals.size();
            tp->ipsecProposals = props;
            tp->tunnelEndpoints = r.tunnel_policy.endpoints;
            tp->saIdleTimeout = r.tunnel_policy.idle_timeout;
        }
        if (out) out->ikeQmTunnelPolicy = tp;
        break;
    }
    case FWPM_IPSEC_IKE_MM_CONTEXT_:
    case FWPM_IPSEC_AUTHIP_MM_CONTEXT_:
    case FWPM_IPSEC_IKEV2_MM_CONTEXT_: {
        IKEEXT_POLICY0_W *mp = (IKEEXT_POLICY0_W *)aw.alloc(sizeof *mp, 8);
        IKEEXT_PROPOSAL0_W *props = r.ike_policy.proposals.empty() ? nullptr : aw.alloc_arr<IKEEXT_PROPOSAL0_W>(r.ike_policy.proposals.size());
        if (props && !r.ike_policy.proposals.empty())
            memcpy(props, r.ike_policy.proposals.data(), r.ike_policy.proposals.size() * sizeof(IKEEXT_PROPOSAL0_W));
        if (mp) {
            memset(mp, 0, sizeof *mp);
            mp->softExpirationTime = r.ike_policy.soft_expiration_time;
            mp->initiatorImpersonationType = r.ike_policy.initiator_impersonation_type;
            mp->numIkeProposals = (UINT32)r.ike_policy.proposals.size();
            mp->ikeProposals = props;
            mp->flags = r.ike_policy.flags;
            mp->maxDynamicFilters = r.ike_policy.max_dynamic_filters;
        }
        if (out) out->ikeMmPolicy = mp;
        break;
    }
    default: break;
    }
}

/* ---- IPsec SA Bundle ---- */
/* what is wrong with the bundle itself; nothing of it is kept, no association can exist */
DWORD check_sa_bundle(const IPSEC_SA_BUNDLE0_W *src_ptr)
{
    IPSEC_SA_BUNDLE0_W b = {};
    if (DWORD e = probe_read_struct(src_ptr, b)) return e;
    if (b.ipVersion != FWP_IP_VERSION_V4_ && b.ipVersion != FWP_IP_VERSION_V6_) return FWP_E_INVALID_PARAMETER_;
    if (b.pfsGroup >= IPSEC_PFS_MAX_) return FWP_E_INVALID_PARAMETER_;
    if (b.numSAs > 0 && !b.saList) return FWP_E_NULL_POINTER_;

    size_t payload = 0;
    auto add_payload = [&](size_t n) -> bool {
        size_t next = 0;
        if (__builtin_add_overflow(payload, n, &next)) return false;
        payload = next;
        return true;
    };
    auto name = [&](const WCHAR *w) -> DWORD {
        std::u16string text;
        DWORD err = 0;
        if (!w) return 0;
        if (!probe_read_wstr(w, text, err)) return err;
        return add_payload((text.size() + 1) * sizeof(WCHAR)) ? 0 : FWP_E_INVALID_PARAMETER_;
    };
    auto blob = [&](const auto &k) -> DWORD {
        std::vector<uint8_t> bytes;
        return add_payload(k.size) ? probe_read_bytes(k.data, k.size, bytes) : FWP_E_INVALID_PARAMETER_;
    };
    auto transform = [&](const GUID *module, const auto &k) -> DWORD {
        GUID g = {};
        if (module) if (DWORD e = probe_read_struct(module, g)) return e;
        return blob(k);
    };

    if (b.ipsecId) {
        IPSEC_ID0_W id = {};
        if (DWORD e = probe_read_struct(b.ipsecId, id)) return e;
        if (DWORD e = name(id.mmTargetName)) return e;
        if (DWORD e = name(id.emTargetName)) return e;
        if (id.numTokens > 0 && !id.tokens) return FWP_E_NULL_POINTER_;
        size_t tbytes = 0;
        if (__builtin_mul_overflow((size_t)id.numTokens, sizeof(IPSEC_TOKEN0_W), &tbytes))
            return FWP_E_INVALID_PARAMETER_;
        if (tbytes && (!add_payload(tbytes) || !tt_mem_readable(id.tokens, tbytes))) return FWP_E_INVALID_PARAMETER_;
    }
    if (b.keyModuleState) {
        IPSEC_KEYMODULE_STATE0_W kms = {};
        if (DWORD e = probe_read_struct(b.keyModuleState, kms)) return e;
        if (DWORD e = blob(kms.stateBlob)) return e;
    }
    size_t sbytes = 0;
    if (!tt::checked_mul((size_t)b.numSAs, sizeof(IPSEC_SA0_W), &sbytes)) return FWP_E_INVALID_PARAMETER_;
    if (sbytes && (!add_payload(sbytes) || !tt_mem_readable(b.saList, sbytes))) return FWP_E_INVALID_PARAMETER_;
    for (UINT32 i = 0; i < b.numSAs; i++) {
        IPSEC_SA0_W sa = {};
        memcpy(&sa, b.saList + i, sizeof sa);
        IPSEC_SA_AUTH_INFORMATION0_W ai = {};
        IPSEC_SA_CIPHER_INFORMATION0_W ci = {};
        switch (sa.saTransformType) {
        case IPSEC_TRANSFORM_AH_:
        case IPSEC_TRANSFORM_ESP_AUTH_:
        case IPSEC_TRANSFORM_ESP_AUTH_FW_:
            if (!sa.ahInformation) break;
            if (DWORD e = probe_read_struct(sa.ahInformation, ai)) return e;
            if (DWORD e = transform(ai.authTransform.cryptoModuleId, ai.authKey)) return e;
            break;
        case IPSEC_TRANSFORM_ESP_CIPHER_:
            if (!sa.espCipherInformation) break;
            if (DWORD e = probe_read_struct(sa.espCipherInformation, ci)) return e;
            if (DWORD e = transform(ci.cipherTransform.cryptoModuleId, ci.cipherKey)) return e;
            break;
        case IPSEC_TRANSFORM_ESP_AUTH_AND_CIPHER_: {
            if (!sa.espAuthAndCipherInformation) break;
            IPSEC_SA_AUTH_AND_CIPHER_INFORMATION0_W aci = {};
            if (DWORD e = probe_read_struct(sa.espAuthAndCipherInformation, aci)) return e;
            if (DWORD e = transform(aci.saCipherInformation.cipherTransform.cryptoModuleId, aci.saCipherInformation.cipherKey)) return e;
            if (DWORD e = transform(aci.saAuthInformation.authTransform.cryptoModuleId, aci.saAuthInformation.authKey)) return e;
            break;
        }
        default: return FWP_E_INVALID_PARAMETER_;
        }
    }
    return 0;
}

/* ---- Subscription callback dispatch, drain, and marshalling ---- */
void sub_cb_done_locked(FwpEngine &eng, ActiveSubCb *rec)
{
    auto &recs = rec->sub->active_cbs;
    for (auto it = recs.begin(); it != recs.end(); ++it) {
        if (*it == rec) { recs.erase(it); break; }
    }
    if (recs.empty() || rec->sub->unsubscribed) pthread_cond_broadcast(&eng.sub_cv);
}

void dispatch_notifs(std::vector<DispatchedNotif> &notifs)
{
    if (notifs.empty()) return;
    drain_retired_cbs();
    auto *q = new (std::nothrow) std::vector<DispatchedNotif>(std::move(notifs));
    if (!q) { notifs.clear(); return; }
    tt::UnwindUndo q_unwind(q, [](void *p) { delete static_cast<std::vector<DispatchedNotif> *>(p); });
    FwpEngine &eng = engine();
    uint64_t self = tt_fiber_id();
    for (auto &n : *q) {
        ActiveSubCb *rec = nullptr;
        void *cb = nullptr;
        void *ctx = nullptr;
        tt::UnwindUndo cb_unwind(nullptr, [](void *p) {
            if (!p) return;
            auto *r = static_cast<ActiveSubCb *>(p);
            tt::PlainLock g(engine().lock);
            sub_cb_done_locked(engine(), r);
            r->next_retired = engine().retired_cbs;
            __atomic_store_n(&engine().retired_cbs, r, __ATOMIC_RELEASE);
            tt_retire_drain_mark(&g_fwpuclnt_drain_hook);
        }, true);
        {
            tt::SysvScopedLock g(eng.lock);
            if (!n.sub->unsubscribed && n.sub->callback) {
                rec = new (std::nothrow) ActiveSubCb{ n.sub, self };
                if (rec) {
                    if (tt::try_vec_grow(n.sub->active_cbs, n.sub->active_cbs.size() + 1u)) {
                        n.sub->active_cbs.push_back(rec);
                        cb = n.sub->callback;
                        ctx = n.sub->context;
                        cb_unwind.held(rec);
                    } else {
                        delete rec;
                        rec = nullptr;
                    }
                }
            }
        }
        if (!rec) continue;
        if (tt_code_callable(cb)) {
            tt::AppCall app;
            switch (n.ch.kind) {
            case SUB_CALLOUT: {
                FWPM_CALLOUT_CHANGE0_W c = { n.ch.change_type, n.ch.key, n.ch.id32 };
                ((FWPM_CALLOUT_CHANGE_CALLBACK0_W)cb)(ctx, &c);
                break;
            }
            case SUB_FILTER: {
                FWPM_FILTER_CHANGE0_W c = { n.ch.change_type, n.ch.key, n.ch.id64 };
                ((FWPM_FILTER_CHANGE_CALLBACK0_W)cb)(ctx, &c);
                break;
            }
            case SUB_PROVIDER: {
                FWPM_PROVIDER_CHANGE0_W c = { n.ch.change_type, n.ch.key };
                ((FWPM_PROVIDER_CHANGE_CALLBACK0_W)cb)(ctx, &c);
                break;
            }
            case SUB_PROVIDER_CONTEXT: {
                FWPM_PROVIDER_CONTEXT_CHANGE0_W c = { n.ch.change_type, n.ch.key, n.ch.id64 };
                ((FWPM_PROVIDER_CONTEXT_CHANGE_CALLBACK0_W)cb)(ctx, &c);
                break;
            }
            case SUB_SUBLAYER: {
                FWPM_SUBLAYER_CHANGE0_W c = { n.ch.change_type, n.ch.key };
                ((FWPM_SUBLAYER_CHANGE_CALLBACK0_W)cb)(ctx, &c);
                break;
            }
            }
        }
        {
            tt::SysvScopedLock g(eng.lock);
            sub_cb_done_locked(eng, rec);
            cb_unwind.end();
        }
        delete rec;
    }
    q_unwind.end();
    delete q;
}

void drain_sub_locked(FwpEngine &eng, const FwpSubPtr &sub)
{
    uint64_t self = tt_fiber_id();
    for (;;) {
        if (tt_process_only_exiter()) break;
        bool busy = false;
        for (const ActiveSubCb *r : sub->active_cbs)
            if (r->fid != self) { busy = true; break; }
        if (!busy) break;
        tt_cond_wait_look(&eng.sub_cv, &eng.lock);
    }
}

void write_callout_sub(ArenaWriter &aw, const SubscriptionRec &r, FWPM_CALLOUT_SUBSCRIPTION0_W *out)
{
    if (out) { memset(out, 0, sizeof *out); out->flags = r.flags; out->sessionKey = r.session_key; }
    if (r.tmpl.has_template) {
        FWPM_CALLOUT_ENUM_TEMPLATE0_W *t = (FWPM_CALLOUT_ENUM_TEMPLATE0_W *)aw.alloc(sizeof *t, 8);
        GUID *pk = aw.put_guid(r.tmpl.has_provider, r.tmpl.provider_key);
        if (t) { memset(t, 0, sizeof *t); t->providerKey = pk; if (r.tmpl.has_layer) t->layerKey = r.tmpl.layer_key; }
        if (out) out->enumTemplate = t;
    }
}

void write_provider_sub(ArenaWriter &aw, const SubscriptionRec &r, FWPM_PROVIDER_SUBSCRIPTION0_W *out)
{
    if (out) { memset(out, 0, sizeof *out); out->flags = r.flags; out->sessionKey = r.session_key; }
    if (r.tmpl.has_template) {
        FWPM_PROVIDER_ENUM_TEMPLATE0_W *t = (FWPM_PROVIDER_ENUM_TEMPLATE0_W *)aw.alloc(sizeof *t, 8);
        if (t) t->reserved = 0;
        if (out) out->enumTemplate = t;
    }
}

void write_sublayer_sub(ArenaWriter &aw, const SubscriptionRec &r, FWPM_SUBLAYER_SUBSCRIPTION0_W *out)
{
    if (out) { memset(out, 0, sizeof *out); out->flags = r.flags; out->sessionKey = r.session_key; }
    if (r.tmpl.has_template) {
        FWPM_SUBLAYER_ENUM_TEMPLATE0_W *t = (FWPM_SUBLAYER_ENUM_TEMPLATE0_W *)aw.alloc(sizeof *t, 8);
        GUID *pk = aw.put_guid(r.tmpl.has_provider, r.tmpl.provider_key);
        if (t) t->providerKey = pk;
        if (out) out->enumTemplate = t;
    }
}

void write_pc_sub(ArenaWriter &aw, const SubscriptionRec &r, FWPM_PROVIDER_CONTEXT_SUBSCRIPTION0_W *out)
{
    if (out) { memset(out, 0, sizeof *out); out->flags = r.flags; out->sessionKey = r.session_key; }
    if (r.tmpl.has_template) {
        FWPM_PROVIDER_CONTEXT_ENUM_TEMPLATE0_W *t = (FWPM_PROVIDER_CONTEXT_ENUM_TEMPLATE0_W *)aw.alloc(sizeof *t, 8);
        GUID *pk = aw.put_guid(r.tmpl.has_provider, r.tmpl.provider_key);
        if (t) { t->providerKey = pk; t->providerContextType = r.tmpl.pc_type; }
        if (out) out->enumTemplate = t;
    }
}

void write_filter_sub(ArenaWriter &aw, const SubscriptionRec &r, FWPM_FILTER_SUBSCRIPTION0_W *out)
{
    if (out) { memset(out, 0, sizeof *out); out->flags = r.flags; out->sessionKey = r.session_key; }
    if (r.tmpl.has_template) {
        FWPM_FILTER_ENUM_TEMPLATE0_W *t = (FWPM_FILTER_ENUM_TEMPLATE0_W *)aw.alloc(sizeof *t, 8);
        GUID *pk = aw.put_guid(r.tmpl.has_provider, r.tmpl.provider_key);
        GUID *ck = aw.put_guid(r.tmpl.has_callout, r.tmpl.callout_key);
        FWPM_PROVIDER_CONTEXT_ENUM_TEMPLATE0_W *pct = nullptr;
        if (r.tmpl.has_pc_template) {
            pct = (FWPM_PROVIDER_CONTEXT_ENUM_TEMPLATE0_W *)aw.alloc(sizeof *pct, 8);
            GUID *pcpk = aw.put_guid(r.tmpl.pc_tmpl_has_provider, r.tmpl.pc_tmpl_provider_key);
            if (pct) { pct->providerKey = pcpk; pct->providerContextType = r.tmpl.pc_tmpl_type; }
        }
        FWPM_FILTER_CONDITION0_W *conds = r.tmpl.filter_conditions.empty() ? nullptr :
            aw.alloc_arr<FWPM_FILTER_CONDITION0_W>(r.tmpl.filter_conditions.size());
        for (size_t i = 0; i < r.tmpl.filter_conditions.size(); i++) {
            if (conds) {
                conds[i].fieldKey = r.tmpl.filter_conditions[i].field_key;
                conds[i].matchType = r.tmpl.filter_conditions[i].match_type;
            }
            write_cond_value(aw, r.tmpl.filter_conditions[i].value, conds ? &conds[i].conditionValue : nullptr);
        }
        if (t) {
            memset(t, 0, sizeof *t);
            t->providerKey = pk;
            if (r.tmpl.has_layer) t->layerKey = r.tmpl.layer_key;
            t->enumType = r.tmpl.filter_enum_type;
            t->flags = r.tmpl.filter_flags;
            t->providerContextTemplate = pct;
            t->numFilterConditions = (UINT32)r.tmpl.filter_conditions.size();
            t->filterCondition = conds;
            t->actionMask = r.tmpl.action_mask;
            t->calloutKey = ck;
        }
        if (out) out->enumTemplate = t;
    }
}

DWORD generic_subscribe(HANDLE engineHandle, SubKind kind, UINT32 flags, SubTemplateRec &&tmpl,
                        void *callback, void *context, HANDLE *changeHandle)
{
    if (DWORD e = probe_write_out(changeHandle)) return e;
    if (!tt_poke(changeHandle, (HANDLE)nullptr)) return FWP_E_INVALID_PARAMETER_;
    if (!callback) return FWP_E_NULL_POINTER_;
    if (!tt_code_callable(callback)) return FWP_E_INVALID_PARAMETER_;
    if (flags & ~(FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_ADD_ | FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_DELETE_))
        return FWP_E_INVALID_FLAGS_;

    FwpSubPtr sub(new (std::nothrow) SubscriptionRec());
    if (!sub) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    HANDLE h = nullptr;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        SessionRec *s = eng.find_session_locked(engineHandle);
        if (!s) return FwpEngine::invalid_engine_err(engineHandle);
        if (!tt::try_hash_insert_probe(eng.subs)) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
        h = eng.alloc_handle_locked();
        sub->handle = h;
        sub->engine = engineHandle;
        sub->session_key = s->key;
        sub->kind = kind;
        sub->flags = flags;
        sub->tmpl = std::move(tmpl);
        sub->callback = callback;
        sub->context = context;
        eng.subs.emplace(h, std::move(sub));
    }
    if (!tt_poke(changeHandle, h)) {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        auto it = eng.subs.find(h);
        if (it != eng.subs.end()) {
            FwpSubPtr drop_sub = it->second;
            drop_sub->unsubscribed = true;
            eng.subs.erase(it);
            drain_sub_locked(eng, drop_sub);
        }
        return FWP_E_INVALID_PARAMETER_;
    }
    return 0;
}

DWORD generic_unsubscribe(HANDLE engineHandle, HANDLE changeHandle, SubKind expected_kind)
{
    if (!changeHandle) return FWP_E_NULL_POINTER_;
    tt_undo_left();
    FwpEngine &eng = engine();
    tt::SysvScopedLock lk(eng.lock);
    if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
    auto it = eng.subs.find(changeHandle);
    if (it == eng.subs.end() || it->second->engine != engineHandle || it->second->kind != expected_kind)
        return FWP_E_NOT_FOUND_;
    FwpSubPtr sub = it->second;
    sub->unsubscribed = true;
    eng.subs.erase(it);
    drain_sub_locked(eng, sub);
    return 0;
}

template <class OutSub, class Writer>
DWORD generic_subscriptions_get(HANDLE engineHandle, SubKind kind, OutSub ***entries, UINT32 *numEntries, Writer &&writer)
{
    if (DWORD e = probe_write_out(entries)) return e;
    if (DWORD e = probe_write_out(numEntries)) return e;
    *entries = nullptr;
    *numEntries = 0;

    std::vector<FwpSubPtr> snap;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
        size_t n = 0;
        for (const auto &kv : eng.subs) {
            if (!kv.second->unsubscribed && kv.second->kind == kind) n++;
        }
        if (!tt::try_vec_grow(snap, n)) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
        for (const auto &kv : eng.subs) {
            if (!kv.second->unsubscribed && kv.second->kind == kind)
                snap.push_back(kv.second);
        }
    }
    if (snap.empty()) return 0;
    OutSub **arr = nullptr;
    if (DWORD err = marshal_enum_batch(snap, 0, snap.size(), &arr,
            [&](ArenaWriter &aw, const FwpSubPtr &sp, OutSub *out) { writer(aw, *sp, out); }))
        return err;
    *entries = arr;
    *numEntries = (UINT32)snap.size();
    return 0;
}

} // namespace

/* ------------------------------------------------------------------ exported WFP API */

extern "C" {

static WINAPI void tt_FwpmFreeMemory0(void **p)
{
    if (!p || !tt_mem_writable(p, sizeof(*p))) return;
    void *ptr = nullptr;
    if (!tt_peek_copy(&ptr, p, sizeof(ptr)) || !ptr) return;
    fwp_free(ptr);
    (void)tt_poke(p, (void *)nullptr);
}

static WINAPI DWORD tt_FwpmEngineOpen0(const WCHAR *serverName, UINT32 authnService, void *authIdentity,
                                       const FWPM_SESSION0_W *session, HANDLE *engineHandle)
{
    (void)authIdentity;
    if (DWORD err = probe_write_out(engineHandle)) return err;
    *engineHandle = nullptr;
    if (authnService != 0u && authnService != 9u && authnService != 10u && authnService != 16u && authnService != 0xFFFFFFFFu)
        return FWP_E_INVALID_PARAMETER_;
    if (serverName) {
        std::u16string sname;
        DWORD serr = 0;
        if (!probe_read_wstr(serverName, sname, serr)) return serr;
        if (!is_local_server_name(sname)) return RPC_S_SERVER_UNAVAILABLE_;
    }

    SessionRec sr;
    if (session) {
        FWPM_SESSION0_W sess{};
        if (DWORD err = probe_read_struct(session, sess)) return err;
        if (sess.flags & ~FWPM_SESSION_FLAG_DYNAMIC_) return FWP_E_INVALID_FLAGS_;
        sr.key = sess.sessionKey;
        sr.flags = sess.flags;
        sr.txn_timeout = sess.txnWaitTimeoutInMSec;
        if (sess.displayData.name) {
            DWORD serr = 0;
            if (!probe_read_wstr(sess.displayData.name, sr.name, serr)) return serr;
            sr.has_name = true;
        }
        if (sess.displayData.description) {
            DWORD serr = 0;
            if (!probe_read_wstr(sess.displayData.description, sr.desc, serr)) return serr;
            sr.has_desc = true;
        }
    }
    typedef DWORD (WINAPI *gcpid_t)(void);
    auto gcpid = FWP_API("kernel32", "GetCurrentProcessId", gcpid_t);
    sr.pid = gcpid ? gcpid() : 0;

    HANDLE h = nullptr;
    GUID my_key{};
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!tt::try_hash_insert_probe(eng.sessions)) return 8u /* ERROR_NOT_ENOUGH_MEMORY */;
        if (is_zero_guid(sr.key)) sr.key = gen_guid(eng.guid_seq++);
        my_key = sr.key;
        h = eng.alloc_handle_locked();
        sr.handle = h;
        eng.sessions.emplace(h, std::move(sr));
    }
    if (!tt_probe_poke_copy(engineHandle, &h, sizeof h)) {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        auto it = eng.sessions.find(h);
        if (it != eng.sessions.end() && memcmp(&it->second.key, &my_key, sizeof my_key) == 0)
            eng.sessions.erase(it);
        return FWP_E_INVALID_PARAMETER_;
    }
    return 0;
}

static WINAPI DWORD tt_FwpmEngineClose0(HANDLE engineHandle)
{
    if (!engineHandle) return 0;
    DbSnapshot dropped;   /* an uncommitted transaction's objects, freed after the lock is released */
    std::vector<DispatchedNotif> notifs;
    tt_undo_left();
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock lk(eng.lock);
        auto sit = eng.sessions.find(engineHandle);
        if (sit == eng.sessions.end()) return FWP_E_INVALID_PARAMETER_;
        bool is_dynamic = (sit->second.flags & FWPM_SESSION_FLAG_DYNAMIC_) != 0;

        /* An uncommitted write transaction of this session is aborted: its staging copy is dropped */
        if (eng.active_write_txn == engineHandle) {
            dropped = std::move(eng.txn_staging);
            eng.txn_staging = DbSnapshot{};
            eng.txn_pending_changes.clear();
            eng.active_write_txn = nullptr;
        }

        /* Destroy any open enumerators owned by this session */
        for (auto eit = eng.enums.begin(); eit != eng.enums.end(); ) {
            if (eit->second.engine == engineHandle) eit = eng.enums.erase(eit);
            else ++eit;
        }

        /* Mark subscriptions owned by this session unsubscribed first so matches_subscription skips them */
        for (auto &kv : eng.subs) {
            if (kv.second->engine == engineHandle) kv.second->unsubscribed = true;
        }
        eng.sessions.erase(sit);

        /* Dynamic session cleanup runs atomically under the same lock hold before draining subscriptions
         * (collect_notifs_locked does not register active_tids, so draining cannot AB-BA deadlock). */
        if (is_dynamic) {
            auto collect_and_erase = [&](DbSnapshot &db, bool notify) {
                auto erase_with_notif = [&](auto &vec, auto mk_change) {
                    auto it = std::remove_if(vec.begin(), vec.end(),
                        [&](const auto &x) {
                            if (x.owner_session != engineHandle) return false;
                            if (notify) eng.collect_notifs_locked(mk_change(FWPM_CHANGE_DELETE_, x), notifs);
                            return true;
                        });
                    vec.erase(it, vec.end());
                };
                erase_with_notif(db.filters, make_filter_change);
                erase_with_notif(db.callouts, make_callout_change);
                erase_with_notif(db.provider_contexts, make_pc_change);
                erase_with_notif(db.sublayers, make_sublayer_change);
                erase_with_notif(db.providers, make_provider_change);
            };
            collect_and_erase(eng.db, true);
            if (eng.active_write_txn) collect_and_erase(eng.txn_staging, false);
        }

        /* Drain and erase each session subscription using a single stack-local ref (zero heap alloc) */
        for (;;) {
            FwpSubPtr sub;
            for (auto sbit = eng.subs.begin(); sbit != eng.subs.end(); ++sbit) {
                if (sbit->second->engine == engineHandle) {
                    sub = std::move(sbit->second);
                    eng.subs.erase(sbit);
                    break;
                }
            }
            if (!sub) break;
            drain_sub_locked(eng, sub);
        }
    }
    dispatch_notifs(notifs);
    return 0;
}

static WINAPI DWORD tt_FwpmTransactionBegin0(HANDLE engineHandle, UINT32 flags)
{
    if (flags & ~FWPM_TXN_READ_ONLY_) return FWP_E_INVALID_FLAGS_;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    SessionRec *s = eng.find_session_locked(engineHandle);
    if (!s) return FwpEngine::invalid_engine_err(engineHandle);
    if (s->in_txn) return FWP_E_TXN_IN_PROGRESS_;
    if (!(flags & FWPM_TXN_READ_ONLY_) && eng.active_write_txn) return FWP_E_TXN_IN_PROGRESS_;
    s->in_txn = true;
    s->txn_read_only = (flags & FWPM_TXN_READ_ONLY_) != 0;
    if (!s->txn_read_only) {
        eng.txn_staging = eng.db;
        eng.txn_pending_changes.clear();
        eng.active_write_txn = engineHandle;
    }
    return 0;
}

static WINAPI DWORD tt_FwpmTransactionCommit0(HANDLE engineHandle)
{
    DbSnapshot old;   /* the replaced committed state, freed after the lock is released */
    std::vector<DispatchedNotif> notifs;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        SessionRec *s = eng.find_session_locked(engineHandle);
        if (!s) return FwpEngine::invalid_engine_err(engineHandle);
        if (!s->in_txn) return FWP_E_NO_TXN_IN_PROGRESS_;
        s->in_txn = false;
        s->txn_read_only = false;
        if (eng.active_write_txn == engineHandle) {
            old = std::move(eng.db);
            eng.db = std::move(eng.txn_staging);
            eng.txn_staging = DbSnapshot{};
            eng.active_write_txn = nullptr;
            for (const auto &ch : eng.txn_pending_changes) eng.collect_notifs_locked(ch, notifs);
            eng.txn_pending_changes.clear();
        }
    }
    dispatch_notifs(notifs);
    return 0;
}

static WINAPI DWORD tt_FwpmTransactionAbort0(HANDLE engineHandle)
{
    DbSnapshot dropped;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    SessionRec *s = eng.find_session_locked(engineHandle);
    if (!s) return FwpEngine::invalid_engine_err(engineHandle);
    if (!s->in_txn) return FWP_E_NO_TXN_IN_PROGRESS_;
    if (eng.active_write_txn == engineHandle) {
        dropped = std::move(eng.txn_staging);
        eng.txn_staging = DbSnapshot{};
        eng.txn_pending_changes.clear();
        eng.active_write_txn = nullptr;
    }
    s->in_txn = false;
    s->txn_read_only = false;
    return 0;
}

/* ---- Providers ---- */
static WINAPI DWORD tt_FwpmProviderAdd0(HANDLE engineHandle, const FWPM_PROVIDER0_W *provider, void *sd)
{
    FWPM_PROVIDER0_W own{};
    if (DWORD e = probe_read_struct(provider, own)) return e;
    provider = &own;
    if (!provider->displayData.name) return FWP_E_NULL_DISPLAY_NAME_;

    ProviderRec rec;
    DWORD serr = 0;
    if (!probe_read_wstr(provider->displayData.name, rec.name, serr)) return serr;
    if (rec.name.empty()) return FWP_E_NULL_DISPLAY_NAME_;
    rec.has_name = true;
    if (provider->displayData.description) {
        if (!probe_read_wstr(provider->displayData.description, rec.desc, serr)) return serr;
        rec.has_desc = true;
    }
    if (DWORD e = probe_read_bytes(provider->providerData.data, provider->providerData.size, rec.provider_data))
        return e;
    if (provider->serviceName) {
        if (!probe_read_wstr(provider->serviceName, rec.service_name, serr)) return serr;
        rec.has_svc = true;
    }
    if (DWORD err = read_sd_in(sd, rec.sd)) return err;
    rec.key = provider->providerKey;
    rec.flags = provider->flags;

    std::vector<DispatchedNotif> notifs;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        SessionRec *s = nullptr;
        if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
        if ((s->flags & FWPM_SESSION_FLAG_DYNAMIC_) && (rec.flags & FWPM_PROVIDER_FLAG_PERSISTENT_))
            return FWP_E_LIFETIME_MISMATCH_;
        DbSnapshot &db = eng.write_db_locked(engineHandle);
        if (is_zero_guid(rec.key)) rec.key = gen_guid(eng.guid_seq++);
        if (find_provider(db, rec.key)) return FWP_E_ALREADY_EXISTS_;
        if (s->flags & FWPM_SESSION_FLAG_DYNAMIC_) rec.owner_session = engineHandle;
        if (!tt::try_vec_grow(db.providers, db.providers.size() + 1u)) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
        PendingChange ch = make_provider_change(FWPM_CHANGE_ADD_, rec);
        db.providers.push_back(std::move(rec));
        eng.record_change_locked(engineHandle, ch, notifs);
    }
    dispatch_notifs(notifs);
    return 0;
}

static WINAPI DWORD tt_FwpmProviderDeleteByKey0(HANDLE engineHandle, const GUID *key)
{
    GUID k{};
    if (DWORD e = probe_read_struct(key, k)) return e;
    std::vector<DispatchedNotif> notifs;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        SessionRec *s = nullptr;
        if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
        DbSnapshot &db = eng.write_db_locked(engineHandle);
        for (const auto &sl : db.sublayers) if (sl.has_provider && sl.provider_key == k) return FWP_E_IN_USE_;
        for (const auto &f : db.filters) if (f.has_provider && f.provider_key == k) return FWP_E_IN_USE_;
        for (const auto &c : db.callouts) if (c.has_provider && c.provider_key == k) return FWP_E_IN_USE_;
        for (const auto &pc : db.provider_contexts) if (pc.has_provider && pc.provider_key == k) return FWP_E_IN_USE_;
        bool found = false;
        for (auto it = db.providers.begin(); it != db.providers.end(); ++it) {
            if (it->key == k) {
                if (it->builtin) return FWP_E_BUILTIN_OBJECT_;
                PendingChange ch = make_provider_change(FWPM_CHANGE_DELETE_, *it);
                db.providers.erase(it);
                eng.record_change_locked(engineHandle, ch, notifs);
                found = true;
                break;
            }
        }
        if (!found) return FWP_E_PROVIDER_NOT_FOUND_;
    }
    dispatch_notifs(notifs);
    return 0;
}

static WINAPI DWORD tt_FwpmProviderGetByKey0(HANDLE engineHandle, const GUID *key, FWPM_PROVIDER0_W **provider)
{
    if (DWORD e = probe_write_out(provider)) return e;
    *provider = nullptr;
    GUID k{};
    if (DWORD e = probe_read_struct(key, k)) return e;
    return get_object(engineHandle, provider, [&](FwpEngine &, const DbSnapshot &db, FWPM_PROVIDER0_W **res) -> DWORD {
        const ProviderRec *p = find_provider(db, k);
        return p ? marshal_single(*p, res, write_provider) : FWP_E_PROVIDER_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmProviderCreateEnumHandle0(HANDLE engineHandle, const FWPM_PROVIDER_ENUM_TEMPLATE0_W *tmpl, HANDLE *enumHandle)
{
    if (DWORD e = probe_write_out(enumHandle)) return e;
    *enumHandle = nullptr;
    if (tmpl) {
        FWPM_PROVIDER_ENUM_TEMPLATE0_W own{};
        if (DWORD e = probe_read_struct(tmpl, own)) return e;
    }
    return create_enum(engineHandle, ENUM_PROVIDER, enumHandle, [](FwpEngine &, const DbSnapshot &db, EnumRec &er) {
        er.providers = db.providers;
    });
}

static WINAPI DWORD tt_FwpmProviderEnum0(HANDLE engineHandle, HANDLE enumHandle, UINT32 numEntriesRequested,
                                         FWPM_PROVIDER0_W ***entries, UINT32 *numEntriesReturned)
{
    return generic_enum_next(engineHandle, enumHandle, ENUM_PROVIDER, numEntriesRequested, (void ***)entries, numEntriesReturned,
        [](EnumRec &er, UINT32 req, void ***out, UINT32 *got) -> DWORD {
            size_t rem = er.providers.size() - er.pos;
            size_t n = std::min<size_t>(req, rem);
            if (!n) return 0;
            DWORD err = marshal_enum_batch(er.providers, er.pos, n, (FWPM_PROVIDER0_W ***)out, write_provider);
            if (!err) { er.pos += n; *got = (UINT32)n; }
            return err;
        });
}

static WINAPI DWORD tt_FwpmProviderDestroyEnumHandle0(HANDLE engineHandle, HANDLE enumHandle)
{
    return generic_enum_destroy(engineHandle, enumHandle, ENUM_PROVIDER);
}

/* ---- SubLayers ---- */
static WINAPI DWORD tt_FwpmSubLayerAdd0(HANDLE engineHandle, const FWPM_SUBLAYER0_W *subLayer, void *sd)
{
    FWPM_SUBLAYER0_W own{};
    if (DWORD e = probe_read_struct(subLayer, own)) return e;
    subLayer = &own;
    if (!subLayer->displayData.name) return FWP_E_NULL_DISPLAY_NAME_;

    SubLayerRec rec;
    DWORD serr = 0;
    if (!probe_read_wstr(subLayer->displayData.name, rec.name, serr)) return serr;
    if (rec.name.empty()) return FWP_E_NULL_DISPLAY_NAME_;
    rec.has_name = true;
    if (subLayer->displayData.description) {
        if (!probe_read_wstr(subLayer->displayData.description, rec.desc, serr)) return serr;
        rec.has_desc = true;
    }
    if (DWORD e = probe_read_bytes(subLayer->providerData.data, subLayer->providerData.size, rec.provider_data))
        return e;
    if (subLayer->providerKey) {
        if (DWORD e = probe_read_struct(subLayer->providerKey, rec.provider_key)) return e;
        rec.has_provider = true;
    }
    if (DWORD err = read_sd_in(sd, rec.sd)) return err;
    rec.key = subLayer->subLayerKey;
    rec.flags = subLayer->flags;
    rec.weight = subLayer->weight;

    std::vector<DispatchedNotif> notifs;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        SessionRec *s = nullptr;
        if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
        if ((s->flags & FWPM_SESSION_FLAG_DYNAMIC_) && (rec.flags & FWPM_SUBLAYER_FLAG_PERSISTENT_))
            return FWP_E_LIFETIME_MISMATCH_;
        if (s->flags & FWPM_SESSION_FLAG_DYNAMIC_) rec.owner_session = engineHandle;
        DbSnapshot &db = eng.write_db_locked(engineHandle);
        if (rec.has_provider) {
            const ProviderRec *p = find_provider(db, rec.provider_key);
            if (!p) return FWP_E_PROVIDER_NOT_FOUND_;
            if (!lifetime_ok(p->owner_session, rec.owner_session)) return FWP_E_LIFETIME_MISMATCH_;
        }
        if (is_zero_guid(rec.key)) rec.key = gen_guid(eng.guid_seq++);
        for (const auto &sl : db.sublayers) if (sl.key == rec.key) return FWP_E_ALREADY_EXISTS_;
        if (!tt::try_vec_grow(db.sublayers, db.sublayers.size() + 1u)) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
        PendingChange ch = make_sublayer_change(FWPM_CHANGE_ADD_, rec);
        db.sublayers.push_back(std::move(rec));
        eng.record_change_locked(engineHandle, ch, notifs);
    }
    dispatch_notifs(notifs);
    return 0;
}

static WINAPI DWORD tt_FwpmSubLayerDeleteByKey0(HANDLE engineHandle, const GUID *key)
{
    GUID k{};
    if (DWORD e = probe_read_struct(key, k)) return e;
    std::vector<DispatchedNotif> notifs;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        SessionRec *s = nullptr;
        if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
        DbSnapshot &db = eng.write_db_locked(engineHandle);
        bool found = false;
        for (auto it = db.sublayers.begin(); it != db.sublayers.end(); ++it) {
            if (it->key == k) {
                /* a built-in sublayer is never deletable, whether or not filters use it */
                if (it->builtin) return FWP_E_BUILTIN_OBJECT_;
                for (const auto &f : db.filters) if (f.sublayer_key == k) return FWP_E_IN_USE_;
                PendingChange ch = make_sublayer_change(FWPM_CHANGE_DELETE_, *it);
                db.sublayers.erase(it);
                eng.record_change_locked(engineHandle, ch, notifs);
                found = true;
                break;
            }
        }
        if (!found) return FWP_E_SUBLAYER_NOT_FOUND_;
    }
    dispatch_notifs(notifs);
    return 0;
}

static WINAPI DWORD tt_FwpmSubLayerGetByKey0(HANDLE engineHandle, const GUID *key, FWPM_SUBLAYER0_W **subLayer)
{
    if (DWORD e = probe_write_out(subLayer)) return e;
    *subLayer = nullptr;
    GUID k{};
    if (DWORD e = probe_read_struct(key, k)) return e;
    return get_object(engineHandle, subLayer, [&](FwpEngine &, const DbSnapshot &db, FWPM_SUBLAYER0_W **res) -> DWORD {
        for (const auto &sl : db.sublayers)
            if (sl.key == k) return marshal_single(sl, res, write_sublayer);
        return FWP_E_SUBLAYER_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmSubLayerCreateEnumHandle0(HANDLE engineHandle, const FWPM_SUBLAYER_ENUM_TEMPLATE0_W *tmpl, HANDLE *enumHandle)
{
    if (DWORD e = probe_write_out(enumHandle)) return e;
    *enumHandle = nullptr;
    bool filt_prov = false;
    GUID prov = ZERO_GUID;
    if (tmpl) {
        FWPM_SUBLAYER_ENUM_TEMPLATE0_W own{};
        if (DWORD e = probe_read_struct(tmpl, own)) return e;
        if (own.providerKey) {
            if (DWORD e = probe_read_struct(own.providerKey, prov)) return e;
            filt_prov = true;
        }
    }
    return create_enum(engineHandle, ENUM_SUBLAYER, enumHandle, [&](FwpEngine &, const DbSnapshot &db, EnumRec &er) {
        for (const auto &sl : db.sublayers) {
            if (filt_prov && (!sl.has_provider || !(sl.provider_key == prov))) continue;
            er.sublayers.push_back(sl);
        }
    });
}

static WINAPI DWORD tt_FwpmSubLayerEnum0(HANDLE engineHandle, HANDLE enumHandle, UINT32 numEntriesRequested,
                                         FWPM_SUBLAYER0_W ***entries, UINT32 *numEntriesReturned)
{
    return generic_enum_next(engineHandle, enumHandle, ENUM_SUBLAYER, numEntriesRequested, (void ***)entries, numEntriesReturned,
        [](EnumRec &er, UINT32 req, void ***out, UINT32 *got) -> DWORD {
            size_t rem = er.sublayers.size() - er.pos;
            size_t n = std::min<size_t>(req, rem);
            if (!n) return 0;
            DWORD err = marshal_enum_batch(er.sublayers, er.pos, n, (FWPM_SUBLAYER0_W ***)out, write_sublayer);
            if (!err) { er.pos += n; *got = (UINT32)n; }
            return err;
        });
}

static WINAPI DWORD tt_FwpmSubLayerDestroyEnumHandle0(HANDLE engineHandle, HANDLE enumHandle)
{
    return generic_enum_destroy(engineHandle, enumHandle, ENUM_SUBLAYER);
}

/* ---- Callouts ---- */
static WINAPI DWORD tt_FwpmCalloutAdd0(HANDLE engineHandle, const FWPM_CALLOUT0_W *callout, void *sd, UINT32 *id)
{
    FWPM_CALLOUT0_W own{};
    if (DWORD e = probe_read_struct(callout, own)) return e;
    callout = &own;
    if (id) { if (DWORD e = probe_write_out(id)) return e; }
    if (!callout->displayData.name) return FWP_E_NULL_DISPLAY_NAME_;
    if (is_zero_guid(callout->applicableLayer)) return FWP_E_LAYER_NOT_FOUND_;

    CalloutRec rec;
    DWORD serr = 0;
    if (!probe_read_wstr(callout->displayData.name, rec.name, serr)) return serr;
    if (rec.name.empty()) return FWP_E_NULL_DISPLAY_NAME_;
    rec.has_name = true;
    if (callout->displayData.description) {
        if (!probe_read_wstr(callout->displayData.description, rec.desc, serr)) return serr;
        rec.has_desc = true;
    }
    if (DWORD e = probe_read_bytes(callout->providerData.data, callout->providerData.size, rec.provider_data))
        return e;
    if (callout->providerKey) {
        if (DWORD e = probe_read_struct(callout->providerKey, rec.provider_key)) return e;
        rec.has_provider = true;
    }
    if (DWORD err = read_sd_in(sd, rec.sd)) return err;
    rec.key = callout->calloutKey;
    rec.flags = callout->flags;
    rec.applicable_layer = callout->applicableLayer;

    UINT32 assigned;
    std::vector<DispatchedNotif> notifs;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        SessionRec *s = nullptr;
        if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
        if ((s->flags & FWPM_SESSION_FLAG_DYNAMIC_) && (rec.flags & FWPM_CALLOUT_FLAG_PERSISTENT_))
            return FWP_E_LIFETIME_MISMATCH_;
        if (s->flags & FWPM_SESSION_FLAG_DYNAMIC_) rec.owner_session = engineHandle;
        DbSnapshot &db = eng.write_db_locked(engineHandle);
        if (rec.has_provider) {
            const ProviderRec *p = find_provider(db, rec.provider_key);
            if (!p) return FWP_E_PROVIDER_NOT_FOUND_;
            if (!lifetime_ok(p->owner_session, rec.owner_session)) return FWP_E_LIFETIME_MISMATCH_;
        }
        if (is_zero_guid(rec.key)) rec.key = gen_guid(eng.guid_seq++);
        for (const auto &c : db.callouts) if (c.key == rec.key) return FWP_E_ALREADY_EXISTS_;
        if (!tt::try_vec_grow(db.callouts, db.callouts.size() + 1u)) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
        rec.callout_id = eng.next_callout_id++;
        assigned = rec.callout_id;
        PendingChange ch = make_callout_change(FWPM_CHANGE_ADD_, rec);
        db.callouts.push_back(std::move(rec));
        eng.record_change_locked(engineHandle, ch, notifs);
    }
    if (id) (void)tt_poke_copy(id, &assigned, sizeof(assigned));
    dispatch_notifs(notifs);
    return 0;
}

static WINAPI DWORD tt_FwpmCalloutDeleteById0(HANDLE engineHandle, UINT32 id)
{
    std::vector<DispatchedNotif> notifs;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        SessionRec *s = nullptr;
        if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
        DbSnapshot &db = eng.write_db_locked(engineHandle);
        bool found = false;
        for (auto it = db.callouts.begin(); it != db.callouts.end(); ++it) {
            if (it->callout_id == id) {
                for (const auto &f : db.filters)
                    if ((f.action_type & FWP_ACTION_FLAG_CALLOUT_) && f.action_guid == it->key) return FWP_E_IN_USE_;
                PendingChange ch = make_callout_change(FWPM_CHANGE_DELETE_, *it);
                db.callouts.erase(it);
                eng.record_change_locked(engineHandle, ch, notifs);
                found = true;
                break;
            }
        }
        if (!found) return FWP_E_CALLOUT_NOT_FOUND_;
    }
    dispatch_notifs(notifs);
    return 0;
}

static WINAPI DWORD tt_FwpmCalloutDeleteByKey0(HANDLE engineHandle, const GUID *key)
{
    GUID k{};
    if (DWORD e = probe_read_struct(key, k)) return e;
    std::vector<DispatchedNotif> notifs;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        SessionRec *s = nullptr;
        if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
        DbSnapshot &db = eng.write_db_locked(engineHandle);
        for (const auto &f : db.filters)
            if ((f.action_type & FWP_ACTION_FLAG_CALLOUT_) && f.action_guid == k) return FWP_E_IN_USE_;
        bool found = false;
        for (auto it = db.callouts.begin(); it != db.callouts.end(); ++it) {
            if (it->key == k) {
                PendingChange ch = make_callout_change(FWPM_CHANGE_DELETE_, *it);
                db.callouts.erase(it);
                eng.record_change_locked(engineHandle, ch, notifs);
                found = true;
                break;
            }
        }
        if (!found) return FWP_E_CALLOUT_NOT_FOUND_;
    }
    dispatch_notifs(notifs);
    return 0;
}

static WINAPI DWORD tt_FwpmCalloutGetById0(HANDLE engineHandle, UINT32 id, FWPM_CALLOUT0_W **callout)
{
    if (DWORD e = probe_write_out(callout)) return e;
    *callout = nullptr;
    return get_object(engineHandle, callout, [&](FwpEngine &, const DbSnapshot &db, FWPM_CALLOUT0_W **res) -> DWORD {
        for (const auto &c : db.callouts)
            if (c.callout_id == id) return marshal_single(c, res, write_callout);
        return FWP_E_CALLOUT_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmCalloutGetByKey0(HANDLE engineHandle, const GUID *key, FWPM_CALLOUT0_W **callout)
{
    if (DWORD e = probe_write_out(callout)) return e;
    *callout = nullptr;
    GUID k{};
    if (DWORD e = probe_read_struct(key, k)) return e;
    return get_object(engineHandle, callout, [&](FwpEngine &, const DbSnapshot &db, FWPM_CALLOUT0_W **res) -> DWORD {
        for (const auto &c : db.callouts)
            if (c.key == k) return marshal_single(c, res, write_callout);
        return FWP_E_CALLOUT_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmCalloutCreateEnumHandle0(HANDLE engineHandle, const FWPM_CALLOUT_ENUM_TEMPLATE0_W *tmpl, HANDLE *enumHandle)
{
    if (DWORD e = probe_write_out(enumHandle)) return e;
    *enumHandle = nullptr;
    bool filt_prov = false, filt_layer = false;
    GUID prov = ZERO_GUID, layer = ZERO_GUID;
    if (tmpl) {
        FWPM_CALLOUT_ENUM_TEMPLATE0_W own{};
        if (DWORD e = probe_read_struct(tmpl, own)) return e;
        if (own.providerKey) {
            if (DWORD e = probe_read_struct(own.providerKey, prov)) return e;
            filt_prov = true;
        }
        if (!is_zero_guid(own.layerKey)) { filt_layer = true; layer = own.layerKey; }
    }
    return create_enum(engineHandle, ENUM_CALLOUT, enumHandle, [&](FwpEngine &, const DbSnapshot &db, EnumRec &er) {
        for (const auto &c : db.callouts) {
            if (filt_prov && (!c.has_provider || !(c.provider_key == prov))) continue;
            if (filt_layer && !(c.applicable_layer == layer)) continue;
            er.callouts.push_back(c);
        }
    });
}

static WINAPI DWORD tt_FwpmCalloutEnum0(HANDLE engineHandle, HANDLE enumHandle, UINT32 numEntriesRequested,
                                        FWPM_CALLOUT0_W ***entries, UINT32 *numEntriesReturned)
{
    return generic_enum_next(engineHandle, enumHandle, ENUM_CALLOUT, numEntriesRequested, (void ***)entries, numEntriesReturned,
        [](EnumRec &er, UINT32 req, void ***out, UINT32 *got) -> DWORD {
            size_t rem = er.callouts.size() - er.pos;
            size_t n = std::min<size_t>(req, rem);
            if (!n) return 0;
            DWORD err = marshal_enum_batch(er.callouts, er.pos, n, (FWPM_CALLOUT0_W ***)out, write_callout);
            if (!err) { er.pos += n; *got = (UINT32)n; }
            return err;
        });
}

static WINAPI DWORD tt_FwpmCalloutDestroyEnumHandle0(HANDLE engineHandle, HANDLE enumHandle)
{
    return generic_enum_destroy(engineHandle, enumHandle, ENUM_CALLOUT);
}

/* Built-in IPsec and SILENT_DROP / Policy Silent Mode callouts recorded on Win11 26100 (run18 sweep246):
 * refused with ERROR_NOT_SUPPORTED per docs/DECISIONS.md (CLR-25). */
bool is_refused_builtin_callout(const GUID &g)
{
    static const GUID kRefused[] = {
        { 0x5132900du, 0x5e84u, 0x4b5fu, { 0x80, 0xe4, 0x01, 0x74, 0x1e, 0x81, 0xff, 0x10 } }, /* IPSEC_INBOUND_TRANSPORT_V4 */
        { 0x49d3ac92u, 0x2a6cu, 0x4dcfu, { 0x95, 0x5f, 0x1c, 0x3b, 0xe0, 0x09, 0xdd, 0x99 } }, /* IPSEC_INBOUND_TRANSPORT_V6 */
        { 0x4b46bf0au, 0x4523u, 0x4e57u, { 0xaa, 0x38, 0xa8, 0x79, 0x87, 0xc9, 0x10, 0xd9 } }, /* IPSEC_OUTBOUND_TRANSPORT_V4 */
        { 0x38d87722u, 0xad83u, 0x4f11u, { 0xa9, 0x1f, 0xdf, 0x0f, 0xb0, 0x77, 0x22, 0x5b } }, /* IPSEC_OUTBOUND_TRANSPORT_V6 */
        { 0x191a8a46u, 0x0bf8u, 0x46cfu, { 0xb0, 0x45, 0x4b, 0x45, 0xdf, 0xa6, 0xa3, 0x24 } }, /* IPSEC_INBOUND_TUNNEL_V4 */
        { 0x80c342e3u, 0x1e53u, 0x4d6fu, { 0x9b, 0x44, 0x03, 0xdf, 0x5a, 0xee, 0xe1, 0x54 } }, /* IPSEC_INBOUND_TUNNEL_V6 */
        { 0x70a4196cu, 0x835bu, 0x4fb0u, { 0x98, 0xe8, 0x07, 0x5f, 0x4d, 0x97, 0x7d, 0x46 } }, /* IPSEC_OUTBOUND_TUNNEL_V4 */
        { 0xf1835363u, 0xa6a5u, 0x4e62u, { 0xb1, 0x80, 0x23, 0xdb, 0x78, 0x9d, 0x8d, 0xa6 } }, /* IPSEC_OUTBOUND_TUNNEL_V6 */
        { 0x28829633u, 0xc4f0u, 0x4e66u, { 0x87, 0x3f, 0x84, 0x4d, 0xb2, 0xa8, 0x99, 0xc7 } }, /* IPSEC_FORWARD_INBOUND_TUNNEL_V4 */
        { 0xaf50bec2u, 0xc686u, 0x429au, { 0x88, 0x4d, 0xb7, 0x44, 0x43, 0xe7, 0xb0, 0xb4 } }, /* IPSEC_FORWARD_INBOUND_TUNNEL_V6 */
        { 0xfb532136u, 0x15cbu, 0x440bu, { 0x93, 0x7c, 0x17, 0x17, 0xca, 0x32, 0x0c, 0x40 } }, /* IPSEC_FORWARD_OUTBOUND_TUNNEL_V4 */
        { 0xdae640ccu, 0xe021u, 0x4beeu, { 0x9e, 0xb6, 0xa4, 0x8b, 0x27, 0x5c, 0x8c, 0x1d } }, /* IPSEC_FORWARD_OUTBOUND_TUNNEL_V6 */
        { 0x3df6e7deu, 0xfd20u, 0x48f2u, { 0x9f, 0x26, 0xf8, 0x54, 0x44, 0x4c, 0xba, 0x79 } }, /* IPSEC_INBOUND_TUNNEL_ALE_ACCEPT_V4 */
        { 0xa1e392d3u, 0x72acu, 0x47bbu, { 0x87, 0xa7, 0x01, 0x22, 0xc6, 0x94, 0x34, 0xab } }, /* IPSEC_INBOUND_TUNNEL_ALE_ACCEPT_V6 */
        { 0x7dff309bu, 0xba7du, 0x4abau, { 0x91, 0xaa, 0xae, 0x5c, 0x66, 0x40, 0xc9, 0x44 } }, /* IPSEC_INBOUND_INITIATE_SECURE_V4 */
        { 0xa9a0d6d9u, 0xc58cu, 0x474eu, { 0x8a, 0xeb, 0x3c, 0xfe, 0x99, 0xd6, 0xd5, 0x3d } }, /* IPSEC_INBOUND_INITIATE_SECURE_V6 */
        { 0x6ac141fcu, 0xf75du, 0x4203u, { 0xb9, 0xc8, 0x48, 0xe6, 0x14, 0x9c, 0x27, 0x12 } }, /* IPSEC_ALE_CONNECT_V4 */
        { 0x4c0dda05u, 0xe31fu, 0x4666u, { 0x90, 0xb0, 0xb3, 0xdf, 0xad, 0x34, 0x12, 0x9a } }, /* IPSEC_ALE_CONNECT_V6 */
        { 0x2fcb56ecu, 0xcd37u, 0x4b4fu, { 0xb1, 0x08, 0x62, 0xc2, 0xb1, 0x85, 0x0a, 0x0c } }, /* IPSEC_DOSP_FORWARD_V4 */
        { 0x6d08a342u, 0xdb9eu, 0x4fbeu, { 0x9e, 0xd2, 0x57, 0x37, 0x4c, 0xe8, 0x9f, 0x79 } }, /* IPSEC_DOSP_FORWARD_V6 */
        { 0xeda08606u, 0x2494u, 0x4d78u, { 0x89, 0xbc, 0x67, 0x83, 0x7c, 0x03, 0xb9, 0x69 } }, /* TRANSPORT_LAYER_V4_SILENT_DROP */
        { 0x8693cc74u, 0xa075u, 0x4156u, { 0xb4, 0x76, 0x92, 0x86, 0xee, 0xce, 0x81, 0x4e } }, /* TRANSPORT_LAYER_V6_SILENT_DROP */
        { 0x5fbfc31du, 0xa51cu, 0x44dcu, { 0xac, 0xb6, 0x06, 0x24, 0xa0, 0x30, 0xa7, 0x00 } }, /* POLICY_SILENT_MODE_ALE_CONNECT_V4 */
        { 0x5fbfc31du, 0xa51cu, 0x44dcu, { 0xac, 0xb6, 0x06, 0x24, 0xa0, 0x30, 0xa7, 0x01 } }, /* POLICY_SILENT_MODE_ALE_CONNECT_V6 */
        { 0x5fbfc31du, 0xa51cu, 0x44dcu, { 0xac, 0xb6, 0x06, 0x24, 0xa0, 0x30, 0xa7, 0x02 } }, /* POLICY_SILENT_MODE_ALE_RECV_ACCEPT_V4 */
        { 0x5fbfc31du, 0xa51cu, 0x44dcu, { 0xac, 0xb6, 0x06, 0x24, 0xa0, 0x30, 0xa7, 0x03 } }, /* POLICY_SILENT_MODE_ALE_RECV_ACCEPT_V6 */
    };
    for (const auto &k : kRefused) if (g == k) return true;
    return false;
}

/* ---- Filters ---- */
static WINAPI DWORD tt_FwpmFilterAdd0(HANDLE engineHandle, const FWPM_FILTER0_W *filter, void *sd, UINT64 *id)
{
    FWPM_FILTER0_W own{};
    if (DWORD e = probe_read_struct(filter, own)) return e;
    filter = &own;
    if (id) { if (DWORD e = probe_write_out(id)) return e; }
    if (!filter->displayData.name) return FWP_E_NULL_DISPLAY_NAME_;
    if (is_zero_guid(filter->layerKey)) return FWP_E_LAYER_NOT_FOUND_;
    if (!valid_action_type(filter->action.type)) return FWP_E_INVALID_ACTION_TYPE_;
    if ((filter->action.type & FWP_ACTION_FLAG_CALLOUT_) && is_zero_guid(filter->action.calloutKey))
        return FWP_E_CALLOUT_NOT_FOUND_;
    if (filter->numFilterConditions > 0 && !filter->filterCondition) return FWP_E_NULL_POINTER_;

    FilterRec rec;
    DWORD serr = 0;
    if (!probe_read_wstr(filter->displayData.name, rec.name, serr)) return serr;
    if (rec.name.empty()) return FWP_E_NULL_DISPLAY_NAME_;
    rec.has_name = true;
    if (filter->displayData.description) {
        if (!probe_read_wstr(filter->displayData.description, rec.desc, serr)) return serr;
        rec.has_desc = true;
    }
    if (DWORD e = probe_read_bytes(filter->providerData.data, filter->providerData.size, rec.provider_data))
        return e;
    if (filter->providerKey) {
        if (DWORD e = probe_read_struct(filter->providerKey, rec.provider_key)) return e;
        rec.has_provider = true;
    }
    if (DWORD sd_err = read_sd_in(sd, rec.sd)) return sd_err;
    rec.key = filter->filterKey;
    rec.flags = filter->flags;
    rec.layer_key = filter->layerKey;
    rec.sublayer_key = is_zero_guid(filter->subLayerKey) ? FWPM_SUBLAYER_UNIVERSAL_GUID : filter->subLayerKey;
    rec.action_type = filter->action.type;
    rec.action_guid = filter->action.calloutKey;
    rec.provider_context_key = filter->providerContextKey;

    /* Validate weight and compute effectiveWeight */
    DWORD err = 0;
    if (filter->weight.type == FWP_EMPTY_) {
        rec.weight.type = FWP_EMPTY_;
        rec.effective_weight = 0x0800000000000000ULL;
    } else if (filter->weight.type == FWP_UINT8_) {
        if (filter->weight.uint8 > 15) return FWP_E_INVALID_WEIGHT_;
        rec.weight.type = FWP_UINT8_;
        rec.weight.scalar = filter->weight.uint8;
        rec.effective_weight = ((UINT64)filter->weight.uint8 << 60) | 0x0800000000000000ULL;
    } else if (filter->weight.type == FWP_UINT64_) {
        UINT64 w = 0;
        if (DWORD e = probe_read_struct(filter->weight.uint64, w)) return e;
        rec.weight.type = FWP_UINT64_;
        rec.weight.scalar = w;
        rec.effective_weight = w;
    } else {
        return FWP_E_INVALID_WEIGHT_;
    }

    /* Snapshot the entire condition array once via tt_probe_peek_copy before parsing. */
    if (filter->numFilterConditions > 0) {
        size_t cbytes = 0, rbytes = 0;
        if (__builtin_mul_overflow((size_t)filter->numFilterConditions, sizeof(FWPM_FILTER_CONDITION0_W), &cbytes))
            return FWP_E_INVALID_PARAMETER_;
        if (!tt_mem_readable(filter->filterCondition, cbytes)) return FWP_E_INVALID_PARAMETER_;
        std::vector<FWPM_FILTER_CONDITION0_W> cond_snap;
        if (!tt::try_vec_grow(cond_snap, filter->numFilterConditions))
            return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
        cond_snap.resize(filter->numFilterConditions);
        if (!tt_probe_peek_copy(cond_snap.data(), filter->filterCondition, cbytes))
            return FWP_E_INVALID_PARAMETER_;
        if (__builtin_mul_overflow((size_t)filter->numFilterConditions, sizeof(ConditionRec), &rbytes) ||
            !tt::try_alloc_probe(rbytes))
            return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
        size_t payload = rec.provider_data.size();
        rec.conditions.reserve(filter->numFilterConditions);
        for (const FWPM_FILTER_CONDITION0_W &fc : cond_snap) {
            ConditionRec cr;
            cr.field_key = fc.fieldKey;
            cr.match_type = fc.matchType;
            if (cr.match_type >= 13u) return FWP_E_INVALID_PARAMETER_;
            if (!copy_cond_value_in(fc.conditionValue, cr.value, err)) return err;
            if (__builtin_add_overflow(payload, value_payload(cr.value), &payload))
                return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
            rec.conditions.push_back(std::move(cr));
        }
    }

    UINT64 assigned;
    std::vector<DispatchedNotif> notifs;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        SessionRec *s = nullptr;
        if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
        if ((s->flags & FWPM_SESSION_FLAG_DYNAMIC_) && (rec.flags & FWPM_FILTER_FLAG_PERSISTENT_))
            return FWP_E_LIFETIME_MISMATCH_;
        if (s->flags & FWPM_SESSION_FLAG_DYNAMIC_) rec.owner_session = engineHandle;
        DbSnapshot &db = eng.write_db_locked(engineHandle);
        if (rec.has_provider) {
            const ProviderRec *p = find_provider(db, rec.provider_key);
            if (!p) return FWP_E_PROVIDER_NOT_FOUND_;
            if (!lifetime_ok(p->owner_session, rec.owner_session)) return FWP_E_LIFETIME_MISMATCH_;
        }
        {
            const SubLayerRec *sl = nullptr;
            for (const auto &x : db.sublayers) if (x.key == rec.sublayer_key) { sl = &x; break; }
            if (!sl) return FWP_E_SUBLAYER_NOT_FOUND_;
            if (!lifetime_ok(sl->owner_session, rec.owner_session)) return FWP_E_LIFETIME_MISMATCH_;
        }
        if (rec.flags & FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT_) {
            const ProviderContextRec *pc = find_provider_context(db, rec.provider_context_key);
            if (!pc) return FWP_E_PROVIDER_CONTEXT_NOT_FOUND_;
            if (!lifetime_ok(pc->owner_session, rec.owner_session)) return FWP_E_LIFETIME_MISMATCH_;
        }
        const bool builtin_refused = (rec.action_type & FWP_ACTION_FLAG_CALLOUT_) && is_refused_builtin_callout(rec.action_guid);
        if ((rec.action_type & FWP_ACTION_FLAG_CALLOUT_) && !builtin_refused) {
            const CalloutRec *co = nullptr;
            for (const auto &c : db.callouts) if (c.key == rec.action_guid) { co = &c; break; }
            if (!co) return FWP_E_CALLOUT_NOT_FOUND_;   /* (q1440.action.*) */
            if (!lifetime_ok(co->owner_session, rec.owner_session)) return FWP_E_LIFETIME_MISMATCH_;
        }
        if (is_zero_guid(rec.key)) rec.key = gen_guid(eng.guid_seq++);
        for (const auto &f : db.filters) if (f.key == rec.key) return FWP_E_ALREADY_EXISTS_;
        /* never a promise that is not kept (see the top). Built-in IPsec/SILENT_DROP callouts and callouts that no
         * driver has registered with the filter engine block/encrypt on Windows (docs/DECISIONS.md CLR-25); permit
         * inspection or PERMIT_IF_CALLOUT_UNREGISTERED only for non-built-in callouts. */
        if (rec.action_type == FWP_ACTION_BLOCK_ || builtin_refused ||
            ((rec.action_type == FWP_ACTION_CALLOUT_TERMINATING_ || rec.action_type == FWP_ACTION_CALLOUT_UNKNOWN_) &&
             !(rec.flags & FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED_)))
            return ERROR_NOT_SUPPORTED;
        if (!tt::try_vec_grow(db.filters, db.filters.size() + 1u)) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
        rec.filter_id = eng.next_filter_id++;
        assigned = rec.filter_id;
        PendingChange ch = make_filter_change(FWPM_CHANGE_ADD_, rec);
        db.filters.push_back(std::move(rec));
        eng.record_change_locked(engineHandle, ch, notifs);
    }
    if (id) (void)tt_poke_copy(id, &assigned, sizeof(assigned));
    dispatch_notifs(notifs);
    return 0;
}

static WINAPI DWORD tt_FwpmFilterDeleteById0(HANDLE engineHandle, UINT64 id)
{
    std::vector<DispatchedNotif> notifs;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        SessionRec *s = nullptr;
        if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
        DbSnapshot &db = eng.write_db_locked(engineHandle);
        bool found = false;
        for (auto it = db.filters.begin(); it != db.filters.end(); ++it) {
            if (it->filter_id == id) {
                PendingChange ch = make_filter_change(FWPM_CHANGE_DELETE_, *it);
                db.filters.erase(it);
                eng.record_change_locked(engineHandle, ch, notifs);
                found = true;
                break;
            }
        }
        if (!found) return FWP_E_FILTER_NOT_FOUND_;
    }
    dispatch_notifs(notifs);
    return 0;
}

static WINAPI DWORD tt_FwpmFilterDeleteByKey0(HANDLE engineHandle, const GUID *key)
{
    GUID k{};
    if (DWORD e = probe_read_struct(key, k)) return e;
    std::vector<DispatchedNotif> notifs;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        SessionRec *s = nullptr;
        if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
        DbSnapshot &db = eng.write_db_locked(engineHandle);
        bool found = false;
        for (auto it = db.filters.begin(); it != db.filters.end(); ++it) {
            if (it->key == k) {
                PendingChange ch = make_filter_change(FWPM_CHANGE_DELETE_, *it);
                db.filters.erase(it);
                eng.record_change_locked(engineHandle, ch, notifs);
                found = true;
                break;
            }
        }
        if (!found) return FWP_E_FILTER_NOT_FOUND_;
    }
    dispatch_notifs(notifs);
    return 0;
}

static WINAPI DWORD tt_FwpmFilterGetById0(HANDLE engineHandle, UINT64 id, FWPM_FILTER0_W **filter)
{
    if (DWORD e = probe_write_out(filter)) return e;
    *filter = nullptr;
    return get_object(engineHandle, filter, [&](FwpEngine &, const DbSnapshot &db, FWPM_FILTER0_W **res) -> DWORD {
        for (const auto &f : db.filters)
            if (f.filter_id == id) return marshal_single(f, res, write_filter);
        return FWP_E_FILTER_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmFilterGetByKey0(HANDLE engineHandle, const GUID *key, FWPM_FILTER0_W **filter)
{
    if (DWORD e = probe_write_out(filter)) return e;
    *filter = nullptr;
    GUID k{};
    if (DWORD e = probe_read_struct(key, k)) return e;
    return get_object(engineHandle, filter, [&](FwpEngine &, const DbSnapshot &db, FWPM_FILTER0_W **res) -> DWORD {
        for (const auto &f : db.filters)
            if (f.key == k) return marshal_single(f, res, write_filter);
        return FWP_E_FILTER_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmFilterCreateEnumHandle0(HANDLE engineHandle, const FWPM_FILTER_ENUM_TEMPLATE0_W *tmpl, HANDLE *enumHandle)
{
    if (DWORD e = probe_write_out(enumHandle)) return e;
    *enumHandle = nullptr;
    bool filt_prov = false, filt_layer = false, filt_callout = false;
    GUID prov = ZERO_GUID, layer = ZERO_GUID, callout = ZERO_GUID;
    UINT32 action_mask = 0, flags = 0;
    if (tmpl) {
        FWPM_FILTER_ENUM_TEMPLATE0_W own{};
        if (DWORD e = probe_read_struct(tmpl, own)) return e;
        if (own.enumType >= 2u) return FWP_E_INVALID_PARAMETER_;
        if (own.numFilterConditions > 0 && !own.filterCondition) return FWP_E_NULL_POINTER_;
        if (own.providerKey) {
            if (DWORD e = probe_read_struct(own.providerKey, prov)) return e;
            filt_prov = true;
        }
        if (!is_zero_guid(own.layerKey)) { filt_layer = true; layer = own.layerKey; }
        action_mask = own.actionMask;
        if (own.calloutKey) {
            if (DWORD e = probe_read_struct(own.calloutKey, callout)) return e;
            filt_callout = true;
        }
        flags = own.flags;
    }

    return create_enum(engineHandle, ENUM_FILTER, enumHandle, [&](FwpEngine &, const DbSnapshot &db, EnumRec &er) {
        for (const auto &f : db.filters) {
            if ((f.flags & FWPM_FILTER_FLAG_DISABLED_) && !(flags & FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED_)) continue;
            if (filt_prov && (!f.has_provider || !(f.provider_key == prov))) continue;
            if (filt_layer && !(f.layer_key == layer)) continue;
            if (action_mask && !(f.action_type & action_mask)) continue;
            if (filt_callout && (!(f.action_type & FWP_ACTION_FLAG_CALLOUT_) || !(f.action_guid == callout))) continue;
            er.filters.push_back(f);
        }
        if (flags & FWP_FILTER_ENUM_FLAG_SORTED_) {
            std::stable_sort(er.filters.begin(), er.filters.end(),
                             [](const FilterRec &a, const FilterRec &b) { return a.effective_weight > b.effective_weight; });
        }
    });
}

static WINAPI DWORD tt_FwpmFilterEnum0(HANDLE engineHandle, HANDLE enumHandle, UINT32 numEntriesRequested,
                                       FWPM_FILTER0_W ***entries, UINT32 *numEntriesReturned)
{
    return generic_enum_next(engineHandle, enumHandle, ENUM_FILTER, numEntriesRequested, (void ***)entries, numEntriesReturned,
        [](EnumRec &er, UINT32 req, void ***out, UINT32 *got) -> DWORD {
            size_t rem = er.filters.size() - er.pos;
            size_t n = std::min<size_t>(req, rem);
            if (!n) return 0;
            DWORD err = marshal_enum_batch(er.filters, er.pos, n, (FWPM_FILTER0_W ***)out, write_filter);
            if (!err) { er.pos += n; *got = (UINT32)n; }
            return err;
        });
}

static WINAPI DWORD tt_FwpmFilterDestroyEnumHandle0(HANDLE engineHandle, HANDLE enumHandle)
{
    return generic_enum_destroy(engineHandle, enumHandle, ENUM_FILTER);
}

/* ---- Layers ---- */
static WINAPI DWORD tt_FwpmLayerGetByKey0(HANDLE engineHandle, const GUID *key, FWPM_LAYER0_W **layer)
{
    if (DWORD e = probe_write_out(layer)) return e;
    *layer = nullptr;
    GUID k{};
    if (DWORD e = probe_read_struct(key, k)) return e;
    return get_object(engineHandle, layer, [&](FwpEngine &eng, const DbSnapshot &, FWPM_LAYER0_W **res) -> DWORD {
        for (const auto &l : eng.layers)
            if (l.key == k) return marshal_single(l, res, write_layer);
        return FWP_E_LAYER_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmLayerGetById0(HANDLE engineHandle, UINT16 id, FWPM_LAYER0_W **layer)
{
    if (DWORD e = probe_write_out(layer)) return e;
    *layer = nullptr;
    return get_object(engineHandle, layer, [&](FwpEngine &eng, const DbSnapshot &, FWPM_LAYER0_W **res) -> DWORD {
        for (const auto &l : eng.layers)
            if (l.layer_id == id) return marshal_single(l, res, write_layer);
        return FWP_E_LAYER_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmLayerCreateEnumHandle0(HANDLE engineHandle, const FWPM_LAYER_ENUM_TEMPLATE0_W *tmpl, HANDLE *enumHandle)
{
    if (DWORD e = probe_write_out(enumHandle)) return e;
    *enumHandle = nullptr;
    if (tmpl) {
        FWPM_LAYER_ENUM_TEMPLATE0_W own{};
        if (DWORD e = probe_read_struct(tmpl, own)) return e;
    }
    return create_enum(engineHandle, ENUM_LAYER, enumHandle, [](FwpEngine &eng, const DbSnapshot &, EnumRec &er) {
        er.layers = eng.layers;
    });
}

static WINAPI DWORD tt_FwpmLayerEnum0(HANDLE engineHandle, HANDLE enumHandle, UINT32 numEntriesRequested,
                                      FWPM_LAYER0_W ***entries, UINT32 *numEntriesReturned)
{
    return generic_enum_next(engineHandle, enumHandle, ENUM_LAYER, numEntriesRequested, (void ***)entries, numEntriesReturned,
        [](EnumRec &er, UINT32 req, void ***out, UINT32 *got) -> DWORD {
            size_t rem = er.layers.size() - er.pos;
            size_t n = std::min<size_t>(req, rem);
            if (!n) return 0;
            DWORD err = marshal_enum_batch(er.layers, er.pos, n, (FWPM_LAYER0_W ***)out, write_layer);
            if (!err) { er.pos += n; *got = (UINT32)n; }
            return err;
        });
}

static WINAPI DWORD tt_FwpmLayerDestroyEnumHandle0(HANDLE engineHandle, HANDLE enumHandle)
{
    return generic_enum_destroy(engineHandle, enumHandle, ENUM_LAYER);
}

/* ---- Sessions ---- */
static WINAPI DWORD tt_FwpmSessionCreateEnumHandle0(HANDLE engineHandle, const FWPM_SESSION_ENUM_TEMPLATE0_W *tmpl, HANDLE *enumHandle)
{
    if (DWORD e = probe_write_out(enumHandle)) return e;
    *enumHandle = nullptr;
    if (tmpl) {
        FWPM_SESSION_ENUM_TEMPLATE0_W own{};
        if (DWORD e = probe_read_struct(tmpl, own)) return e;
    }
    return create_enum(engineHandle, ENUM_SESSION, enumHandle, [](FwpEngine &eng, const DbSnapshot &, EnumRec &er) {
        for (const auto &kv : eng.sessions) er.sessions.push_back(kv.second);
    });
}

static WINAPI DWORD tt_FwpmSessionEnum0(HANDLE engineHandle, HANDLE enumHandle, UINT32 numEntriesRequested,
                                        FWPM_SESSION0_W ***entries, UINT32 *numEntriesReturned)
{
    return generic_enum_next(engineHandle, enumHandle, ENUM_SESSION, numEntriesRequested, (void ***)entries, numEntriesReturned,
        [](EnumRec &er, UINT32 req, void ***out, UINT32 *got) -> DWORD {
            size_t rem = er.sessions.size() - er.pos;
            size_t n = std::min<size_t>(req, rem);
            if (!n) return 0;
            DWORD err = marshal_enum_batch(er.sessions, er.pos, n, (FWPM_SESSION0_W ***)out, write_session);
            if (!err) { er.pos += n; *got = (UINT32)n; }
            return err;
        });
}

static WINAPI DWORD tt_FwpmSessionDestroyEnumHandle0(HANDLE engineHandle, HANDLE enumHandle)
{
    return generic_enum_destroy(engineHandle, enumHandle, ENUM_SESSION);
}

/* ---- FwpmGetAppIdFromFileName0 ---- */
static WINAPI DWORD tt_FwpmGetAppIdFromFileName0(const WCHAR *fileName, FWP_BYTE_BLOB_W **appId)
{
    if (DWORD e = probe_write_out(appId)) return e;
    *appId = nullptr;
    std::u16string full;
    DWORD ferr = 0;
    if (!probe_read_wstr(fileName, full, ferr)) return ferr;
    if (full.empty()) return 3 /* ERROR_PATH_NOT_FOUND */;

    typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
    typedef DWORD (WINAPI *gle_t)(void);
    typedef DWORD (WINAPI *gfpn_t)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
    typedef DWORD (WINAPI *qdd_t)(const WCHAR *, WCHAR *, DWORD);

    auto gfa  = FWP_API("kernel32", "GetFileAttributesW", gfa_t);
    auto gle  = FWP_API("kernel32", "GetLastError", gle_t);
    auto gfpn = FWP_API("kernel32", "GetFullPathNameW", gfpn_t);
    auto qdd  = FWP_API("kernel32", "QueryDosDeviceW", qdd_t);

    if (gfa) {
        DWORD attr = gfa(fileName);
        if (attr == 0xFFFFFFFFu) {
            DWORD e = gle ? gle() : 2;
            return e ? e : 2 /* ERROR_FILE_NOT_FOUND */;
        }
        /* Windows opens the file (CreateFileW without FILE_FLAG_BACKUP_SEMANTICS): a directory is refused */
        if (attr & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) return 5 /* ERROR_ACCESS_DENIED */;
    }

    if (gfpn) {
        DWORD need = gfpn(fileName, 0, nullptr, nullptr);
        size_t alloc_chars = 0, alloc_bytes = 0;
        if (need > 0 && tt::checked_add((size_t)need, (size_t)1u, &alloc_chars) &&
            alloc_chars <= 0xFFFFFFFFu &&
            tt::checked_mul(alloc_chars, sizeof(WCHAR), &alloc_bytes)) {
            WCHAR stack_buf[512];
            WCHAR *gbuf = (alloc_chars <= 512u) ? stack_buf : (WCHAR *)tt_heap_alloc(alloc_bytes, false);
            if (gbuf) {
                DWORD got = gfpn(fileName, (DWORD)alloc_chars, gbuf, nullptr);
                if (got > 0 && got < (DWORD)alloc_chars && tt::try_str_reserve(full, got))
                    full.assign((const char16_t *)gbuf, got);
                if (gbuf != stack_buf) tt_heap_free(gbuf);
            }
        }
    }
    for (char16_t &c : full) if (c == '/') c = '\\';
    auto ieq_prefix = [&](const char16_t *pre) {
        size_t i = 0;
        for (; pre[i]; i++) {
            if (i >= full.size()) return false;
            char16_t c = full[i], p = pre[i];
            if (c >= 'a' && c <= 'z') c = (char16_t)(c - 32);
            if (c != p) return false;
        }
        return true;
    };
    /* \\?\UNC\server\share\x (and \\.\UNC\) is the extended form of \\server\share\x */
    bool unc = false;
    if (ieq_prefix(u"\\\\?\\UNC\\") || ieq_prefix(u"\\\\.\\UNC\\")) {
        full.erase(0, 8);
        unc = true;
    } else if (full.size() >= 4 && full[0] == '\\' && full[1] == '\\' && (full[2] == '?' || full[2] == '.') && full[3] == '\\') {
        full.erase(0, 4);
    } else if (full.size() >= 2 && full[0] == '\\' && full[1] == '\\') {
        full.erase(0, 2);
        unc = true;
    }

    std::u16string nt_path;
    if (unc) {
        nt_path = u"\\device\\mup\\";
        nt_path += full;
    } else if (full.size() >= 2 && full[1] == ':' && ((full[0] >= 'A' && full[0] <= 'Z') || (full[0] >= 'a' && full[0] <= 'z'))) {
        WCHAR drv[3] = { (WCHAR)(full[0] >= 'a' ? full[0] - 32 : full[0]), (WCHAR)':', 0 };
        WCHAR dev[256] = {};
        if (qdd && qdd(drv, dev, (DWORD)(sizeof dev / sizeof *dev)) > 0) {
            nt_path.assign((const char16_t *)dev, tt_wcslen(dev));
        } else {
            nt_path = u"\\device\\harddiskvolume1";
        }
        if (full.size() > 2) nt_path.append(full, 2, std::u16string::npos);
    } else {
        nt_path = full;
    }

    for (char16_t &c : nt_path) if (c >= 'A' && c <= 'Z') c = (char16_t)(c + 32);

    /* Pack FWP_BYTE_BLOB + NUL-terminated UTF-16LE bytes into a single FwpmFreeMemory0 block */
    if (nt_path.size() >= 0x7FFFFFFFu / sizeof(WCHAR)) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    size_t str_bytes = (nt_path.size() + 1) * sizeof(WCHAR);
    ArenaWriter measure;
    measure.alloc(sizeof(FWP_BYTE_BLOB_W), 8);
    measure.alloc(str_bytes, 8);
    if (measure.overflow) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    void *mem = fwp_alloc(measure.pos);
    if (!mem) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    ArenaWriter w{ (uint8_t *)mem, 0, measure.pos };
    FWP_BYTE_BLOB_W *blob = (FWP_BYTE_BLOB_W *)w.alloc(sizeof(FWP_BYTE_BLOB_W), 8);
    WCHAR *data = (WCHAR *)w.alloc(str_bytes, 8);
    if (!blob || !data) { fwp_free(mem); return 8 /* ERROR_NOT_ENOUGH_MEMORY */; }
    if (!nt_path.empty()) memcpy(data, nt_path.data(), nt_path.size() * sizeof(WCHAR));
    data[nt_path.size()] = 0;
    blob->size = (UINT32)str_bytes;
    blob->data = (UINT8 *)data;
    *appId = blob;
    return 0;
}

/* ---- Engine Options ---- */
static WINAPI DWORD tt_FwpmEngineGetOption0(HANDLE engineHandle, UINT32 option, FWP_VALUE0_W **value)
{
    if (DWORD e = probe_write_out(value)) return e;
    *value = nullptr;
    if (option >= FWPM_ENGINE_OPTION_MAX_) return FWP_E_INVALID_PARAMETER_;

    UINT32 cur = 0;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
        cur = eng.engine_options[option];
    }
    FWP_VALUE0_W *out = (FWP_VALUE0_W *)fwp_alloc(sizeof(FWP_VALUE0_W));
    if (!out) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    out->type = FWP_UINT32_;
    out->uint32 = cur;
    *value = out;
    return 0;
}

static WINAPI DWORD tt_FwpmEngineSetOption0(HANDLE engineHandle, UINT32 option, const FWP_VALUE0_W *newValue)
{
    FWP_VALUE0_W v = {};
    if (DWORD e = probe_read_struct(newValue, v)) return e;
    if (option >= FWPM_ENGINE_OPTION_MAX_) return FWP_E_INVALID_PARAMETER_;
    if (v.type != FWP_UINT32_) return FWP_E_TYPE_MISMATCH_;
    switch (option) {
    case FWPM_ENGINE_COLLECT_NET_EVENTS_:
    case FWPM_ENGINE_NAME_CACHE_:
    case FWPM_ENGINE_MONITOR_IPSEC_CONNECTIONS_:
        if (v.uint32 > 1u) return FWP_E_INVALID_PARAMETER_;
        break;
    case FWPM_ENGINE_PACKET_QUEUING_:
        if (v.uint32 > 3u) return FWP_E_INVALID_PARAMETER_;
        break;
    case FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS_:
        if (v.uint32 & ~0x3Fu) return FWP_E_INVALID_PARAMETER_;
        break;
    case FWPM_ENGINE_TXN_WATCHDOG_TIMEOUT_IN_MSEC_:
        break;
    default:
        return FWP_E_INVALID_PARAMETER_;
    }

    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    SessionRec *s = eng.find_session_locked(engineHandle);
    if (!s) return FwpEngine::invalid_engine_err(engineHandle);
    if (s->flags & FWPM_SESSION_FLAG_DYNAMIC_) return FWP_E_DYNAMIC_SESSION_IN_PROGRESS_;
    if (s->in_txn || eng.active_write_txn) return FWP_E_TXN_IN_PROGRESS_;
    eng.engine_options[option] = v.uint32;
    return 0;
}

/* ---- Security Descriptors (Engine, NetEvents, Callout, Filter, Layer, Provider, ProviderContext, SubLayer) ---- */
static WINAPI DWORD tt_FwpmEngineGetSecurityInfo0(HANDLE engineHandle, UINT32 securityInfo,
                                                  void **sidOwner, void **sidGroup, void **dacl, void **sacl, void **ppSD)
{
    if (DWORD e = validate_security_get_ptrs(sidOwner, sidGroup, dacl, sacl, ppSD)) return e;
    SecurityDescRec snap;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
        snap = eng.engine_sd;
    }
    SecurityInfoOut res;
    if (DWORD e = marshal_security_info(snap, securityInfo, res)) return e;
    write_security_get_out(res, sidOwner, sidGroup, dacl, sacl, ppSD);
    return 0;
}

static WINAPI DWORD tt_FwpmEngineSetSecurityInfo0(HANDLE engineHandle, UINT32 securityInfo,
                                                  const void *sidOwner, const void *sidGroup, const void *dacl, const void *sacl)
{
    SecurityInfoPatch patch;
    if (DWORD e = parse_security_info_patch(securityInfo, sidOwner, sidGroup, dacl, sacl, patch)) return e;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    SessionRec *s = eng.find_session_locked(engineHandle);
    if (!s) return FwpEngine::invalid_engine_err(engineHandle);
    if (s->in_txn || eng.active_write_txn) return FWP_E_TXN_IN_PROGRESS_;
    apply_security_info_patch(eng.engine_sd, patch);
    return 0;
}

static WINAPI DWORD tt_FwpmNetEventsGetSecurityInfo0(HANDLE engineHandle, UINT32 securityInfo,
                                                     void **sidOwner, void **sidGroup, void **dacl, void **sacl, void **ppSD)
{
    if (DWORD e = validate_security_get_ptrs(sidOwner, sidGroup, dacl, sacl, ppSD)) return e;
    SecurityDescRec snap;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
        snap = eng.net_events_sd;
    }
    SecurityInfoOut res;
    if (DWORD e = marshal_security_info(snap, securityInfo, res)) return e;
    write_security_get_out(res, sidOwner, sidGroup, dacl, sacl, ppSD);
    return 0;
}

static WINAPI DWORD tt_FwpmNetEventsSetSecurityInfo0(HANDLE engineHandle, UINT32 securityInfo,
                                                     const void *sidOwner, const void *sidGroup, const void *dacl, const void *sacl)
{
    SecurityInfoPatch patch;
    if (DWORD e = parse_security_info_patch(securityInfo, sidOwner, sidGroup, dacl, sacl, patch)) return e;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    SessionRec *s = eng.find_session_locked(engineHandle);
    if (!s) return FwpEngine::invalid_engine_err(engineHandle);
    if (s->in_txn || eng.active_write_txn) return FWP_E_TXN_IN_PROGRESS_;
    apply_security_info_patch(eng.net_events_sd, patch);
    return 0;
}

static WINAPI DWORD tt_FwpmCalloutGetSecurityInfoByKey0(HANDLE engineHandle, const GUID *key, UINT32 securityInfo,
                                                        void **sidOwner, void **sidGroup, void **dacl, void **sacl, void **ppSD)
{
    if (DWORD e = validate_security_get_ptrs(sidOwner, sidGroup, dacl, sacl, ppSD)) return e;
    GUID k = {};
    if (DWORD e = probe_read_struct(key, k)) return e;
    SecurityDescRec snap;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
        const DbSnapshot &db = eng.read_db_locked(engineHandle);
        bool found = false;
        for (const auto &c : db.callouts) if (c.key == k) { snap = c.sd; found = true; break; }
        if (!found) return FWP_E_CALLOUT_NOT_FOUND_;
    }
    SecurityInfoOut res;
    if (DWORD e = marshal_security_info(snap, securityInfo, res)) return e;
    write_security_get_out(res, sidOwner, sidGroup, dacl, sacl, ppSD);
    return 0;
}

static WINAPI DWORD tt_FwpmCalloutSetSecurityInfoByKey0(HANDLE engineHandle, const GUID *key, UINT32 securityInfo,
                                                        const void *sidOwner, const void *sidGroup, const void *dacl, const void *sacl)
{
    GUID k = {};
    if (DWORD e = probe_read_struct(key, k)) return e;
    SecurityInfoPatch patch;
    if (DWORD e = parse_security_info_patch(securityInfo, sidOwner, sidGroup, dacl, sacl, patch)) return e;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    SessionRec *s = nullptr;
    if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
    DbSnapshot &db = eng.write_db_locked(engineHandle);
    for (auto &c : db.callouts) if (c.key == k) { apply_security_info_patch(c.sd, patch); return 0; }
    return FWP_E_CALLOUT_NOT_FOUND_;
}

static WINAPI DWORD tt_FwpmFilterGetSecurityInfoByKey0(HANDLE engineHandle, const GUID *key, UINT32 securityInfo,
                                                       void **sidOwner, void **sidGroup, void **dacl, void **sacl, void **ppSD)
{
    if (DWORD e = validate_security_get_ptrs(sidOwner, sidGroup, dacl, sacl, ppSD)) return e;
    GUID k = {};
    if (DWORD e = probe_read_struct(key, k)) return e;
    SecurityDescRec snap;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
        const DbSnapshot &db = eng.read_db_locked(engineHandle);
        bool found = false;
        for (const auto &f : db.filters) if (f.key == k) { snap = f.sd; found = true; break; }
        if (!found) return FWP_E_FILTER_NOT_FOUND_;
    }
    SecurityInfoOut res;
    if (DWORD e = marshal_security_info(snap, securityInfo, res)) return e;
    write_security_get_out(res, sidOwner, sidGroup, dacl, sacl, ppSD);
    return 0;
}

static WINAPI DWORD tt_FwpmFilterSetSecurityInfoByKey0(HANDLE engineHandle, const GUID *key, UINT32 securityInfo,
                                                       const void *sidOwner, const void *sidGroup, const void *dacl, const void *sacl)
{
    GUID k = {};
    if (DWORD e = probe_read_struct(key, k)) return e;
    SecurityInfoPatch patch;
    if (DWORD e = parse_security_info_patch(securityInfo, sidOwner, sidGroup, dacl, sacl, patch)) return e;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    SessionRec *s = nullptr;
    if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
    DbSnapshot &db = eng.write_db_locked(engineHandle);
    for (auto &f : db.filters) if (f.key == k) { apply_security_info_patch(f.sd, patch); return 0; }
    return FWP_E_FILTER_NOT_FOUND_;
}

static WINAPI DWORD tt_FwpmLayerGetSecurityInfoByKey0(HANDLE engineHandle, const GUID *key, UINT32 securityInfo,
                                                      void **sidOwner, void **sidGroup, void **dacl, void **sacl, void **ppSD)
{
    if (DWORD e = validate_security_get_ptrs(sidOwner, sidGroup, dacl, sacl, ppSD)) return e;
    GUID k = {};
    if (DWORD e = probe_read_struct(key, k)) return e;
    SecurityDescRec snap;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
        bool found = false;
        for (const auto &l : eng.layers) if (l.key == k) { snap = l.sd; found = true; break; }
        if (!found) return FWP_E_LAYER_NOT_FOUND_;
    }
    SecurityInfoOut res;
    if (DWORD e = marshal_security_info(snap, securityInfo, res)) return e;
    write_security_get_out(res, sidOwner, sidGroup, dacl, sacl, ppSD);
    return 0;
}

static WINAPI DWORD tt_FwpmLayerSetSecurityInfoByKey0(HANDLE engineHandle, const GUID *key, UINT32 securityInfo,
                                                      const void *sidOwner, const void *sidGroup, const void *dacl, const void *sacl)
{
    GUID k = {};
    if (DWORD e = probe_read_struct(key, k)) return e;
    SecurityInfoPatch patch;
    if (DWORD e = parse_security_info_patch(securityInfo, sidOwner, sidGroup, dacl, sacl, patch)) return e;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    SessionRec *s = eng.find_session_locked(engineHandle);
    if (!s) return FwpEngine::invalid_engine_err(engineHandle);
    if (s->in_txn || eng.active_write_txn) return FWP_E_TXN_IN_PROGRESS_;
    for (auto &l : eng.layers) if (l.key == k) { apply_security_info_patch(l.sd, patch); return 0; }
    return FWP_E_LAYER_NOT_FOUND_;
}

static WINAPI DWORD tt_FwpmProviderGetSecurityInfoByKey0(HANDLE engineHandle, const GUID *key, UINT32 securityInfo,
                                                         void **sidOwner, void **sidGroup, void **dacl, void **sacl, void **ppSD)
{
    if (DWORD e = validate_security_get_ptrs(sidOwner, sidGroup, dacl, sacl, ppSD)) return e;
    GUID k = {};
    if (DWORD e = probe_read_struct(key, k)) return e;
    SecurityDescRec snap;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
        const DbSnapshot &db = eng.read_db_locked(engineHandle);
        bool found = false;
        for (const auto &p : db.providers) if (p.key == k) { snap = p.sd; found = true; break; }
        if (!found) return FWP_E_PROVIDER_NOT_FOUND_;
    }
    SecurityInfoOut res;
    if (DWORD e = marshal_security_info(snap, securityInfo, res)) return e;
    write_security_get_out(res, sidOwner, sidGroup, dacl, sacl, ppSD);
    return 0;
}

static WINAPI DWORD tt_FwpmProviderSetSecurityInfoByKey0(HANDLE engineHandle, const GUID *key, UINT32 securityInfo,
                                                         const void *sidOwner, const void *sidGroup, const void *dacl, const void *sacl)
{
    GUID k = {};
    if (DWORD e = probe_read_struct(key, k)) return e;
    SecurityInfoPatch patch;
    if (DWORD e = parse_security_info_patch(securityInfo, sidOwner, sidGroup, dacl, sacl, patch)) return e;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    SessionRec *s = nullptr;
    if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
    DbSnapshot &db = eng.write_db_locked(engineHandle);
    for (auto &p : db.providers) if (p.key == k) { apply_security_info_patch(p.sd, patch); return 0; }
    return FWP_E_PROVIDER_NOT_FOUND_;
}

static WINAPI DWORD tt_FwpmProviderContextGetSecurityInfoByKey0(HANDLE engineHandle, const GUID *key, UINT32 securityInfo,
                                                                void **sidOwner, void **sidGroup, void **dacl, void **sacl, void **ppSD)
{
    if (DWORD e = validate_security_get_ptrs(sidOwner, sidGroup, dacl, sacl, ppSD)) return e;
    GUID k = {};
    if (DWORD e = probe_read_struct(key, k)) return e;
    SecurityDescRec snap;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
        const DbSnapshot &db = eng.read_db_locked(engineHandle);
        bool found = false;
        for (const auto &pc : db.provider_contexts) if (pc.key == k) { snap = pc.sd; found = true; break; }
        if (!found) return FWP_E_PROVIDER_CONTEXT_NOT_FOUND_;
    }
    SecurityInfoOut res;
    if (DWORD e = marshal_security_info(snap, securityInfo, res)) return e;
    write_security_get_out(res, sidOwner, sidGroup, dacl, sacl, ppSD);
    return 0;
}

static WINAPI DWORD tt_FwpmProviderContextSetSecurityInfoByKey0(HANDLE engineHandle, const GUID *key, UINT32 securityInfo,
                                                                const void *sidOwner, const void *sidGroup, const void *dacl, const void *sacl)
{
    GUID k = {};
    if (DWORD e = probe_read_struct(key, k)) return e;
    SecurityInfoPatch patch;
    if (DWORD e = parse_security_info_patch(securityInfo, sidOwner, sidGroup, dacl, sacl, patch)) return e;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    SessionRec *s = nullptr;
    if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
    DbSnapshot &db = eng.write_db_locked(engineHandle);
    for (auto &pc : db.provider_contexts) if (pc.key == k) { apply_security_info_patch(pc.sd, patch); return 0; }
    return FWP_E_PROVIDER_CONTEXT_NOT_FOUND_;
}

static WINAPI DWORD tt_FwpmSubLayerGetSecurityInfoByKey0(HANDLE engineHandle, const GUID *key, UINT32 securityInfo,
                                                         void **sidOwner, void **sidGroup, void **dacl, void **sacl, void **ppSD)
{
    if (DWORD e = validate_security_get_ptrs(sidOwner, sidGroup, dacl, sacl, ppSD)) return e;
    GUID k = {};
    if (DWORD e = probe_read_struct(key, k)) return e;
    SecurityDescRec snap;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
        const DbSnapshot &db = eng.read_db_locked(engineHandle);
        bool found = false;
        for (const auto &sl : db.sublayers) if (sl.key == k) { snap = sl.sd; found = true; break; }
        if (!found) return FWP_E_SUBLAYER_NOT_FOUND_;
    }
    SecurityInfoOut res;
    if (DWORD e = marshal_security_info(snap, securityInfo, res)) return e;
    write_security_get_out(res, sidOwner, sidGroup, dacl, sacl, ppSD);
    return 0;
}

static WINAPI DWORD tt_FwpmSubLayerSetSecurityInfoByKey0(HANDLE engineHandle, const GUID *key, UINT32 securityInfo,
                                                         const void *sidOwner, const void *sidGroup, const void *dacl, const void *sacl)
{
    GUID k = {};
    if (DWORD e = probe_read_struct(key, k)) return e;
    SecurityInfoPatch patch;
    if (DWORD e = parse_security_info_patch(securityInfo, sidOwner, sidGroup, dacl, sacl, patch)) return e;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    SessionRec *s = nullptr;
    if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
    DbSnapshot &db = eng.write_db_locked(engineHandle);
    for (auto &sl : db.sublayers) if (sl.key == k) { apply_security_info_patch(sl.sd, patch); return 0; }
    return FWP_E_SUBLAYER_NOT_FOUND_;
}

/* ---- Provider Contexts ---- */
static WINAPI DWORD tt_FwpmProviderContextAdd0(HANDLE engineHandle, const FWPM_PROVIDER_CONTEXT0_W *providerContext,
                                               void *sd, UINT64 *id)
{
    if (id && !tt_mem_writable(id, sizeof(UINT64))) return FWP_E_INVALID_PARAMETER_;
    ProviderContextRec rec;
    if (DWORD err = copy_provider_context_in(providerContext, sd, rec)) return err;

    UINT64 assigned = 0;
    std::vector<DispatchedNotif> notifs;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        SessionRec *s = nullptr;
        if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
        if ((s->flags & FWPM_SESSION_FLAG_DYNAMIC_) && (rec.flags & FWPM_PROVIDER_CONTEXT_FLAG_PERSISTENT_))
            return FWP_E_LIFETIME_MISMATCH_;
        if (s->flags & FWPM_SESSION_FLAG_DYNAMIC_) rec.owner_session = engineHandle;
        DbSnapshot &db = eng.write_db_locked(engineHandle);
        if (rec.has_provider) {
            const ProviderRec *p = find_provider(db, rec.provider_key);
            if (!p) return FWP_E_PROVIDER_NOT_FOUND_;
            if (!lifetime_ok(p->owner_session, rec.owner_session)) return FWP_E_LIFETIME_MISMATCH_;
        }
        if (is_zero_guid(rec.key)) rec.key = gen_guid(eng.guid_seq++);
        if (find_provider_context(db, rec.key)) return FWP_E_ALREADY_EXISTS_;
        if (!tt::try_vec_grow(db.provider_contexts, db.provider_contexts.size() + 1u)) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
        rec.provider_context_id = eng.next_provider_context_id++;
        assigned = rec.provider_context_id;
        PendingChange ch = make_pc_change(FWPM_CHANGE_ADD_, rec);
        db.provider_contexts.push_back(std::move(rec));
        eng.record_change_locked(engineHandle, ch, notifs);
    }
    if (id) (void)tt_poke_copy(id, &assigned, sizeof(assigned));
    dispatch_notifs(notifs);
    return 0;
}

static WINAPI DWORD tt_FwpmProviderContextDeleteById0(HANDLE engineHandle, UINT64 id)
{
    std::vector<DispatchedNotif> notifs;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        SessionRec *s = nullptr;
        if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
        DbSnapshot &db = eng.write_db_locked(engineHandle);
        bool found = false;
        for (auto it = db.provider_contexts.begin(); it != db.provider_contexts.end(); ++it) {
            if (it->provider_context_id == id) {
                for (const auto &f : db.filters)
                    if ((f.flags & FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT_) && f.provider_context_key == it->key)
                        return FWP_E_IN_USE_;
                PendingChange ch = make_pc_change(FWPM_CHANGE_DELETE_, *it);
                db.provider_contexts.erase(it);
                eng.record_change_locked(engineHandle, ch, notifs);
                found = true;
                break;
            }
        }
        if (!found) return FWP_E_PROVIDER_CONTEXT_NOT_FOUND_;
    }
    dispatch_notifs(notifs);
    return 0;
}

static WINAPI DWORD tt_FwpmProviderContextDeleteByKey0(HANDLE engineHandle, const GUID *key)
{
    GUID k = {};
    if (DWORD e = probe_read_struct(key, k)) return e;
    std::vector<DispatchedNotif> notifs;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        SessionRec *s = nullptr;
        if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
        DbSnapshot &db = eng.write_db_locked(engineHandle);
        for (const auto &f : db.filters)
            if ((f.flags & FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT_) && f.provider_context_key == k)
                return FWP_E_IN_USE_;
        bool found = false;
        for (auto it = db.provider_contexts.begin(); it != db.provider_contexts.end(); ++it) {
            if (it->key == k) {
                PendingChange ch = make_pc_change(FWPM_CHANGE_DELETE_, *it);
                db.provider_contexts.erase(it);
                eng.record_change_locked(engineHandle, ch, notifs);
                found = true;
                break;
            }
        }
        if (!found) return FWP_E_PROVIDER_CONTEXT_NOT_FOUND_;
    }
    dispatch_notifs(notifs);
    return 0;
}

static WINAPI DWORD tt_FwpmProviderContextGetById0(HANDLE engineHandle, UINT64 id, FWPM_PROVIDER_CONTEXT0_W **providerContext)
{
    if (DWORD e = probe_write_out(providerContext)) return e;
    *providerContext = nullptr;
    return get_object(engineHandle, providerContext, [&](FwpEngine &, const DbSnapshot &db, FWPM_PROVIDER_CONTEXT0_W **res) -> DWORD {
        for (const auto &pc : db.provider_contexts)
            if (pc.provider_context_id == id) return marshal_single(pc, res, write_provider_context);
        return FWP_E_PROVIDER_CONTEXT_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmProviderContextGetByKey0(HANDLE engineHandle, const GUID *key, FWPM_PROVIDER_CONTEXT0_W **providerContext)
{
    if (DWORD e = probe_write_out(providerContext)) return e;
    *providerContext = nullptr;
    GUID k = {};
    if (DWORD e = probe_read_struct(key, k)) return e;
    return get_object(engineHandle, providerContext, [&](FwpEngine &, const DbSnapshot &db, FWPM_PROVIDER_CONTEXT0_W **res) -> DWORD {
        for (const auto &pc : db.provider_contexts)
            if (pc.key == k) return marshal_single(pc, res, write_provider_context);
        return FWP_E_PROVIDER_CONTEXT_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmProviderContextCreateEnumHandle0(HANDLE engineHandle,
                                                            const FWPM_PROVIDER_CONTEXT_ENUM_TEMPLATE0_W *tmpl,
                                                            HANDLE *enumHandle)
{
    if (DWORD e = probe_write_out(enumHandle)) return e;
    *enumHandle = nullptr;
    bool filt_prov = false;
    GUID prov = ZERO_GUID;
    UINT32 want_type = FWPM_PROVIDER_CONTEXT_TYPE_MAX_;
    if (tmpl) {
        FWPM_PROVIDER_CONTEXT_ENUM_TEMPLATE0_W t = {};
        if (DWORD e = probe_read_struct(tmpl, t)) return e;
        if (t.providerContextType > FWPM_PROVIDER_CONTEXT_TYPE_MAX_) return FWP_E_INVALID_PARAMETER_;
        want_type = t.providerContextType;
        if (t.providerKey) {
            if (DWORD e = probe_read_struct(t.providerKey, prov)) return e;
            filt_prov = true;
        }
    }
    return create_enum(engineHandle, ENUM_PROVIDER_CONTEXT, enumHandle, [&](FwpEngine &, const DbSnapshot &db, EnumRec &er) {
        for (const auto &pc : db.provider_contexts) {
            if (filt_prov && (!pc.has_provider || !(pc.provider_key == prov))) continue;
            if (want_type < FWPM_PROVIDER_CONTEXT_TYPE_MAX_ && pc.type != want_type) continue;
            er.provider_contexts.push_back(pc);
        }
    });
}

[[gnu::noinline]] static WINAPI DWORD tt_FwpmProviderContextEnum0(HANDLE engineHandle, HANDLE enumHandle, UINT32 numEntriesRequested,
                                                FWPM_PROVIDER_CONTEXT0_W ***entries, UINT32 *numEntriesReturned)
{
    if (DWORD e = probe_write_out(entries)) return e;
    if (DWORD e = probe_write_out(numEntriesReturned)) return e;
    return generic_enum_next(engineHandle, enumHandle, ENUM_PROVIDER_CONTEXT, numEntriesRequested,
        (void ***)entries, numEntriesReturned,
        [](EnumRec &er, UINT32 req, void ***out, UINT32 *got) -> DWORD {
            size_t rem = er.provider_contexts.size() - er.pos;
            size_t n = std::min<size_t>(req, rem);
            if (!n) return 0;
            DWORD err = marshal_enum_batch(er.provider_contexts, er.pos, n, (FWPM_PROVIDER_CONTEXT0_W ***)out, write_provider_context);
            if (!err) { er.pos += n; *got = (UINT32)n; }
            return err;
        });
}

static WINAPI DWORD tt_FwpmProviderContextDestroyEnumHandle0(HANDLE engineHandle, HANDLE enumHandle)
{
    return generic_enum_destroy(engineHandle, enumHandle, ENUM_PROVIDER_CONTEXT);
}

/* ---- Change Subscriptions ---- */
static WINAPI DWORD tt_FwpmCalloutSubscribeChanges0(HANDLE engineHandle, const FWPM_CALLOUT_SUBSCRIPTION0_W *subscription,
                                                    FWPM_CALLOUT_CHANGE_CALLBACK0_W callback, void *context, HANDLE *changeHandle)
{
    FWPM_CALLOUT_SUBSCRIPTION0_W s = {};
    if (DWORD e = probe_read_struct(subscription, s)) return e;
    SubTemplateRec tmpl;
    if (s.enumTemplate) {
        FWPM_CALLOUT_ENUM_TEMPLATE0_W t = {};
        if (DWORD e = probe_read_struct(s.enumTemplate, t)) return e;
        tmpl.has_template = true;
        if (t.providerKey) {
            if (DWORD e = probe_read_struct(t.providerKey, tmpl.provider_key)) return e;
            tmpl.has_provider = true;
        }
        if (!is_zero_guid(t.layerKey)) { tmpl.has_layer = true; tmpl.layer_key = t.layerKey; }
    }
    return generic_subscribe(engineHandle, SUB_CALLOUT, s.flags, std::move(tmpl), (void *)callback, context, changeHandle);
}

static WINAPI DWORD tt_FwpmCalloutUnsubscribeChanges0(HANDLE engineHandle, HANDLE changeHandle)
{
    return generic_unsubscribe(engineHandle, changeHandle, SUB_CALLOUT);
}

static WINAPI DWORD tt_FwpmCalloutSubscriptionsGet0(HANDLE engineHandle, FWPM_CALLOUT_SUBSCRIPTION0_W ***entries, UINT32 *numEntries)
{
    return generic_subscriptions_get(engineHandle, SUB_CALLOUT, entries, numEntries, write_callout_sub);
}

static WINAPI DWORD tt_FwpmFilterSubscribeChanges0(HANDLE engineHandle, const FWPM_FILTER_SUBSCRIPTION0_W *subscription,
                                                   FWPM_FILTER_CHANGE_CALLBACK0_W callback, void *context, HANDLE *changeHandle)
{
    FWPM_FILTER_SUBSCRIPTION0_W s = {};
    if (DWORD e = probe_read_struct(subscription, s)) return e;
    SubTemplateRec tmpl;
    if (s.enumTemplate) {
        FWPM_FILTER_ENUM_TEMPLATE0_W t = {};
        if (DWORD e = probe_read_struct(s.enumTemplate, t)) return e;
        if (t.enumType >= 2u) return FWP_E_INVALID_PARAMETER_;
        if (t.numFilterConditions > 0 && !t.filterCondition) return FWP_E_NULL_POINTER_;
        tmpl.has_template = true;
        tmpl.filter_enum_type = t.enumType;
        tmpl.filter_flags = t.flags;
        tmpl.action_mask = t.actionMask;
        if (t.providerKey) {
            if (DWORD e = probe_read_struct(t.providerKey, tmpl.provider_key)) return e;
            tmpl.has_provider = true;
        }
        if (!is_zero_guid(t.layerKey)) { tmpl.has_layer = true; tmpl.layer_key = t.layerKey; }
        if (t.calloutKey) {
            if (DWORD e = probe_read_struct(t.calloutKey, tmpl.callout_key)) return e;
            tmpl.has_callout = true;
        }
        if (t.providerContextTemplate) {
            FWPM_PROVIDER_CONTEXT_ENUM_TEMPLATE0_W pct = {};
            if (DWORD e = probe_read_struct((const FWPM_PROVIDER_CONTEXT_ENUM_TEMPLATE0_W *)t.providerContextTemplate, pct))
                return e;
            if (pct.providerContextType > FWPM_PROVIDER_CONTEXT_TYPE_MAX_) return FWP_E_INVALID_PARAMETER_;
            tmpl.has_pc_template = true;
            tmpl.pc_tmpl_type = pct.providerContextType;
            if (pct.providerKey) {
                if (DWORD e = probe_read_struct(pct.providerKey, tmpl.pc_tmpl_provider_key)) return e;
                tmpl.pc_tmpl_has_provider = true;
            }
        }
        if (t.numFilterConditions > 0) {
            size_t cbytes = 0, rbytes = 0;
            if (__builtin_mul_overflow((size_t)t.numFilterConditions, sizeof(FWPM_FILTER_CONDITION0_W), &cbytes))
                return FWP_E_INVALID_PARAMETER_;
            if (!tt_mem_readable(t.filterCondition, cbytes)) return FWP_E_INVALID_PARAMETER_;
            if (__builtin_mul_overflow((size_t)t.numFilterConditions, sizeof(ConditionRec), &rbytes) ||
                !tt::try_alloc_probe(rbytes))
                return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
            size_t payload = 0;
            tmpl.filter_conditions.reserve(t.numFilterConditions);
            for (UINT32 i = 0; i < t.numFilterConditions; i++) {
                FWPM_FILTER_CONDITION0_W fc = {};
                memcpy(&fc, t.filterCondition + i, sizeof fc);
                if (fc.matchType >= 13u) return FWP_E_INVALID_PARAMETER_;
                ConditionRec cr;
                cr.field_key = fc.fieldKey;
                cr.match_type = fc.matchType;
                DWORD err = 0;
                if (!copy_cond_value_in(fc.conditionValue, cr.value, err)) return err;
                if (__builtin_add_overflow(payload, value_payload(cr.value), &payload))
                    return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
                tmpl.filter_conditions.push_back(std::move(cr));
            }
        }
    }
    return generic_subscribe(engineHandle, SUB_FILTER, s.flags, std::move(tmpl), (void *)callback, context, changeHandle);
}

static WINAPI DWORD tt_FwpmFilterUnsubscribeChanges0(HANDLE engineHandle, HANDLE changeHandle)
{
    return generic_unsubscribe(engineHandle, changeHandle, SUB_FILTER);
}

static WINAPI DWORD tt_FwpmFilterSubscriptionsGet0(HANDLE engineHandle, FWPM_FILTER_SUBSCRIPTION0_W ***entries, UINT32 *numEntries)
{
    return generic_subscriptions_get(engineHandle, SUB_FILTER, entries, numEntries, write_filter_sub);
}

static WINAPI DWORD tt_FwpmProviderSubscribeChanges0(HANDLE engineHandle, const FWPM_PROVIDER_SUBSCRIPTION0_W *subscription,
                                                     FWPM_PROVIDER_CHANGE_CALLBACK0_W callback, void *context, HANDLE *changeHandle)
{
    FWPM_PROVIDER_SUBSCRIPTION0_W s = {};
    if (DWORD e = probe_read_struct(subscription, s)) return e;
    SubTemplateRec tmpl;
    if (s.enumTemplate) {
        FWPM_PROVIDER_ENUM_TEMPLATE0_W t = {};
        if (DWORD e = probe_read_struct(s.enumTemplate, t)) return e;
        tmpl.has_template = true;
    }
    return generic_subscribe(engineHandle, SUB_PROVIDER, s.flags, std::move(tmpl), (void *)callback, context, changeHandle);
}

static WINAPI DWORD tt_FwpmProviderUnsubscribeChanges0(HANDLE engineHandle, HANDLE changeHandle)
{
    return generic_unsubscribe(engineHandle, changeHandle, SUB_PROVIDER);
}

static WINAPI DWORD tt_FwpmProviderSubscriptionsGet0(HANDLE engineHandle, FWPM_PROVIDER_SUBSCRIPTION0_W ***entries, UINT32 *numEntries)
{
    return generic_subscriptions_get(engineHandle, SUB_PROVIDER, entries, numEntries, write_provider_sub);
}

static WINAPI DWORD tt_FwpmProviderContextSubscribeChanges0(HANDLE engineHandle,
                                                            const FWPM_PROVIDER_CONTEXT_SUBSCRIPTION0_W *subscription,
                                                            FWPM_PROVIDER_CONTEXT_CHANGE_CALLBACK0_W callback,
                                                            void *context, HANDLE *changeHandle)
{
    FWPM_PROVIDER_CONTEXT_SUBSCRIPTION0_W s = {};
    if (DWORD e = probe_read_struct(subscription, s)) return e;
    SubTemplateRec tmpl;
    if (s.enumTemplate) {
        FWPM_PROVIDER_CONTEXT_ENUM_TEMPLATE0_W t = {};
        if (DWORD e = probe_read_struct(s.enumTemplate, t)) return e;
        if (t.providerContextType > FWPM_PROVIDER_CONTEXT_TYPE_MAX_) return FWP_E_INVALID_PARAMETER_;
        tmpl.has_template = true;
        tmpl.pc_type = t.providerContextType;
        if (t.providerKey) {
            if (DWORD e = probe_read_struct(t.providerKey, tmpl.provider_key)) return e;
            tmpl.has_provider = true;
        }
    }
    return generic_subscribe(engineHandle, SUB_PROVIDER_CONTEXT, s.flags, std::move(tmpl), (void *)callback, context, changeHandle);
}

static WINAPI DWORD tt_FwpmProviderContextUnsubscribeChanges0(HANDLE engineHandle, HANDLE changeHandle)
{
    return generic_unsubscribe(engineHandle, changeHandle, SUB_PROVIDER_CONTEXT);
}

static WINAPI DWORD tt_FwpmProviderContextSubscriptionsGet0(HANDLE engineHandle,
                                                            FWPM_PROVIDER_CONTEXT_SUBSCRIPTION0_W ***entries,
                                                            UINT32 *numEntries)
{
    return generic_subscriptions_get(engineHandle, SUB_PROVIDER_CONTEXT, entries, numEntries, write_pc_sub);
}

static WINAPI DWORD tt_FwpmSubLayerSubscribeChanges0(HANDLE engineHandle, const FWPM_SUBLAYER_SUBSCRIPTION0_W *subscription,
                                                     FWPM_SUBLAYER_CHANGE_CALLBACK0_W callback, void *context, HANDLE *changeHandle)
{
    FWPM_SUBLAYER_SUBSCRIPTION0_W s = {};
    if (DWORD e = probe_read_struct(subscription, s)) return e;
    SubTemplateRec tmpl;
    if (s.enumTemplate) {
        FWPM_SUBLAYER_ENUM_TEMPLATE0_W t = {};
        if (DWORD e = probe_read_struct(s.enumTemplate, t)) return e;
        tmpl.has_template = true;
        if (t.providerKey) {
            if (DWORD e = probe_read_struct(t.providerKey, tmpl.provider_key)) return e;
            tmpl.has_provider = true;
        }
    }
    return generic_subscribe(engineHandle, SUB_SUBLAYER, s.flags, std::move(tmpl), (void *)callback, context, changeHandle);
}

static WINAPI DWORD tt_FwpmSubLayerUnsubscribeChanges0(HANDLE engineHandle, HANDLE changeHandle)
{
    return generic_unsubscribe(engineHandle, changeHandle, SUB_SUBLAYER);
}

static WINAPI DWORD tt_FwpmSubLayerSubscriptionsGet0(HANDLE engineHandle, FWPM_SUBLAYER_SUBSCRIPTION0_W ***entries, UINT32 *numEntries)
{
    return generic_subscriptions_get(engineHandle, SUB_SUBLAYER, entries, numEntries, write_sublayer_sub);
}

/* ---- NetEvent Enumeration ---- */
[[gnu::noinline]] static WINAPI DWORD tt_FwpmNetEventCreateEnumHandle0(HANDLE engineHandle, const FWPM_NET_EVENT_ENUM_TEMPLATE0_W *tmpl, HANDLE *enumHandle)
{
    if (DWORD e = probe_write_out(enumHandle)) return e;
    *enumHandle = nullptr;
    if (tmpl) {
        FWPM_NET_EVENT_ENUM_TEMPLATE0_W t = {};
        if (DWORD e = probe_read_struct(tmpl, t)) return e;
        if (t.numFilterConditions > 0 && !t.filterCondition) return FWP_E_NULL_POINTER_;
        if (t.numFilterConditions > 0) {
            size_t cbytes = 0;
            if (__builtin_mul_overflow((size_t)t.numFilterConditions, sizeof(FWPM_FILTER_CONDITION0_W), &cbytes))
                return FWP_E_INVALID_PARAMETER_;
            if (!tt_mem_readable(t.filterCondition, cbytes)) return FWP_E_INVALID_PARAMETER_;
            for (UINT32 i = 0; i < t.numFilterConditions; i++) {
                FWPM_FILTER_CONDITION0_W fc = {};
                memcpy(&fc, t.filterCondition + i, sizeof fc);
                if (fc.matchType >= 13u) return FWP_E_INVALID_PARAMETER_;
                ValueRec dummy;
                DWORD err = 0;
                if (!copy_cond_value_in(fc.conditionValue, dummy, err)) return err;
            }
        }
    }
    return create_enum(engineHandle, ENUM_NET_EVENT, enumHandle, [](FwpEngine &, const DbSnapshot &, EnumRec &) {
        /* Empty in-process net event log */
    });
}

static WINAPI DWORD tt_FwpmNetEventEnum0(HANDLE engineHandle, HANDLE enumHandle, UINT32 numEntriesRequested,
                                         void ***entries, UINT32 *numEntriesReturned)
{
    if (DWORD e = probe_write_out(entries)) return e;
    if (DWORD e = probe_write_out(numEntriesReturned)) return e;
    return generic_enum_next(engineHandle, enumHandle, ENUM_NET_EVENT, numEntriesRequested, entries, numEntriesReturned,
        [](EnumRec &, UINT32, void ***, UINT32 *) -> DWORD {
            return 0;
        });
}

static WINAPI DWORD tt_FwpmNetEventDestroyEnumHandle0(HANDLE engineHandle, HANDLE enumHandle)
{
    return generic_enum_destroy(engineHandle, enumHandle, ENUM_NET_EVENT);
}

/* ---- IPsec Tunnels ---- */
static WINAPI DWORD tt_FwpmIPsecTunnelAdd0(HANDLE engineHandle, UINT32 flags,
                                           const FWPM_PROVIDER_CONTEXT0_W *mainModePolicy,
                                           const FWPM_PROVIDER_CONTEXT0_W *tunnelPolicy,
                                           UINT32 numFilterConditions,
                                           const FWPM_FILTER_CONDITION0_W *filterConditions,
                                           void *sd)
{
    if (flags & ~(FWPM_TUNNEL_FLAG_POINT_TO_POINT_ | FWPM_TUNNEL_FLAG_ENABLE_VIRTUAL_IF_TUNNELING_ | FWPM_TUNNEL_FLAG_RESERVED0_))
        return FWP_E_INVALID_FLAGS_;
    if (numFilterConditions > 0 && !filterConditions) return FWP_E_NULL_POINTER_;

    ProviderContextRec tunnel_pc;
    if (DWORD err = copy_provider_context_in(tunnelPolicy, sd, tunnel_pc)) return err;
    if (tunnel_pc.type != FWPM_IPSEC_IKE_QM_TUNNEL_CONTEXT_ &&
        tunnel_pc.type != FWPM_IPSEC_AUTHIP_QM_TUNNEL_CONTEXT_ &&
        tunnel_pc.type != FWPM_IPSEC_IKEV2_QM_TUNNEL_CONTEXT_)
        return FWP_E_PROVIDER_CONTEXT_MISMATCH_;

    bool has_mm = (mainModePolicy != nullptr);
    ProviderContextRec mm_pc;
    if (has_mm) {
        if (DWORD err = copy_provider_context_in(mainModePolicy, sd, mm_pc)) return err;
        if (mm_pc.type != FWPM_IPSEC_IKE_MM_CONTEXT_ &&
            mm_pc.type != FWPM_IPSEC_AUTHIP_MM_CONTEXT_ &&
            mm_pc.type != FWPM_IPSEC_IKEV2_MM_CONTEXT_)
            return FWP_E_PROVIDER_CONTEXT_MISMATCH_;
    }

    if (numFilterConditions > 0) {
        size_t cbytes = 0;
        if (__builtin_mul_overflow((size_t)numFilterConditions, sizeof(FWPM_FILTER_CONDITION0_W), &cbytes))
            return FWP_E_INVALID_PARAMETER_;
        if (!tt_mem_readable(filterConditions, cbytes)) return FWP_E_INVALID_PARAMETER_;
        size_t payload = 0;
        for (UINT32 i = 0; i < numFilterConditions; i++) {
            FWPM_FILTER_CONDITION0_W fc = {};
            memcpy(&fc, filterConditions + i, sizeof fc);
            if (fc.matchType >= 13u) return FWP_E_INVALID_PARAMETER_;
            ValueRec value;
            DWORD err = 0;
            if (!copy_cond_value_in(fc.conditionValue, value, err)) return err;
            if (__builtin_add_overflow(payload, value_payload(value), &payload))
                return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
        }
    }

    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    SessionRec *s = nullptr;
    if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
    bool is_dyn = (s->flags & FWPM_SESSION_FLAG_DYNAMIC_) != 0;
    if (is_dyn && (tunnel_pc.flags & FWPM_PROVIDER_CONTEXT_FLAG_PERSISTENT_)) return FWP_E_LIFETIME_MISMATCH_;
    if (is_dyn && has_mm && (mm_pc.flags & FWPM_PROVIDER_CONTEXT_FLAG_PERSISTENT_)) return FWP_E_LIFETIME_MISMATCH_;
    HANDLE owner = is_dyn ? engineHandle : nullptr;
    const DbSnapshot &db = eng.read_db_locked(engineHandle);
    for (const ProviderContextRec *pc : { &tunnel_pc, &mm_pc }) {
        if (!pc->has_provider) continue;
        const ProviderRec *p = find_provider(db, pc->provider_key);
        if (!p) return FWP_E_PROVIDER_NOT_FOUND_;
        if (!lifetime_ok(p->owner_session, owner)) return FWP_E_LIFETIME_MISMATCH_;
    }
    if (find_provider_context(db, tunnel_pc.key)) return FWP_E_ALREADY_EXISTS_;
    if (has_mm && (find_provider_context(db, mm_pc.key) || (mm_pc.key == tunnel_pc.key && !is_zero_guid(mm_pc.key))))
        return FWP_E_ALREADY_EXISTS_;
    return ERROR_NOT_SUPPORTED;
}

static WINAPI DWORD tt_FwpmIPsecTunnelDeleteByKey0(HANDLE engineHandle, const GUID *key)
{
    GUID k = {};
    if (DWORD e = probe_read_struct(key, k)) return e;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    SessionRec *s = nullptr;
    if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
    return FWP_E_NOT_FOUND_;   /* (q1440.ipsec.FwpmIPsecTunnelDeleteByKey0.unknown) */
}

/* ---- FwpsOpenToken0 ---- */
static WINAPI DWORD tt_FwpsOpenToken0(HANDLE engineHandle, LUID_W modifiedId, DWORD desiredAccess, HANDLE *accessToken)
{
    if (DWORD e = probe_write_out(accessToken)) return e;
    *accessToken = nullptr;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
    }
    if (modifiedId.LowPart == 0 && modifiedId.HighPart == 0) return FWP_E_NOT_FOUND_;
    if (desiredAccess == 0) return ERROR_ACCESS_DENIED_;

    typedef BOOL (WINAPI *ott_t)(HANDLE, DWORD, BOOL, HANDLE *);
    typedef BOOL (WINAPI *opt_t)(HANDLE, DWORD, HANDLE *);
    typedef BOOL (WINAPI *gti_t)(HANDLE, DWORD, void *, DWORD, DWORD *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    typedef DWORD (WINAPI *gle_t)(void);
    auto pOpenThreadToken  = FWP_API("advapi32", "OpenThreadToken", ott_t);
    auto pOpenProcessToken = FWP_API("advapi32", "OpenProcessToken", opt_t);
    auto pGetTokenInfo     = FWP_API("advapi32", "GetTokenInformation", gti_t);
    auto pCloseHandle      = FWP_API("kernel32", "CloseHandle", ch_t);
    auto pGetLastError     = FWP_API("kernel32", "GetLastError", gle_t);
    if (!pOpenProcessToken || !pGetTokenInfo || !pCloseHandle) return FWP_E_NOT_FOUND_;

    auto check_and_open = [&](bool thread_tok) -> DWORD {
        HANDLE qtok = nullptr;
        BOOL ok = thread_tok
            ? (pOpenThreadToken && pOpenThreadToken((HANDLE)(intptr_t)-2, 0x0008 /* TOKEN_QUERY */, TRUE, &qtok))
            : pOpenProcessToken((HANDLE)(intptr_t)-1, 0x0008 /* TOKEN_QUERY */, &qtok);
        if (!ok || !qtok) return FWP_E_NOT_FOUND_;
        uint8_t stats[64] = {};
        DWORD ret_len = 0;
        BOOL got = pGetTokenInfo(qtok, 10 /* TokenStatistics */, stats, sizeof stats, &ret_len);
        pCloseHandle(qtok);
        if (!got || ret_len < 56) return FWP_E_NOT_FOUND_;
        LUID_W tok_mod = {};
        memcpy(&tok_mod, stats + 48, sizeof tok_mod);
        if (tok_mod.LowPart != modifiedId.LowPart || tok_mod.HighPart != modifiedId.HighPart)
            return FWP_E_NOT_FOUND_;
        HANDLE out_tok = nullptr;
        ok = thread_tok
            ? pOpenThreadToken((HANDLE)(intptr_t)-2, desiredAccess, TRUE, &out_tok)
            : pOpenProcessToken((HANDLE)(intptr_t)-1, desiredAccess, &out_tok);
        if (!ok || !out_tok) return pGetLastError ? pGetLastError() : ERROR_ACCESS_DENIED_;
        *accessToken = out_tok;
        return 0;
    };

    DWORD r = check_and_open(true);
    if (r == FWP_E_NOT_FOUND_) r = check_and_open(false);
    return r;
}

/* ---- IPsec Statistics & SA Contexts: none can exist ---- */
static WINAPI __attribute__((no_stack_protector)) DWORD tt_IPsecGetStatistics0(HANDLE engineHandle, IPSEC_STATISTICS0_W *ipsecStatistics)
{
    if (DWORD e = probe_write_out(ipsecStatistics)) return e;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
    }
    memset(ipsecStatistics, 0, sizeof *ipsecStatistics);
    return 0;
}

static WINAPI DWORD tt_IPsecSaContextCreate0(HANDLE engineHandle, const IPSEC_TRAFFIC0_W *outboundTraffic,
                                             UINT64 *inboundFilterId, UINT64 *id)
{
    IPSEC_TRAFFIC0_W tr = {};
    if (DWORD e = probe_read_struct(outboundTraffic, tr)) return e;
    if (DWORD e = probe_write_out(id)) return e;
    if (inboundFilterId && !tt_mem_writable(inboundFilterId, sizeof(UINT64))) return FWP_E_INVALID_PARAMETER_;
    if (tr.ipVersion != FWP_IP_VERSION_V4_ && tr.ipVersion != FWP_IP_VERSION_V6_) return FWP_E_INVALID_PARAMETER_;
    if (tr.trafficType >= IPSEC_TRAFFIC_TYPE_MAX_) return FWP_E_INVALID_PARAMETER_;

    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    SessionRec *s = eng.find_session_locked(engineHandle);
    if (!s) return FwpEngine::invalid_engine_err(engineHandle);
    if (s->in_txn) return FWP_E_TXN_IN_PROGRESS_;
    if (s->flags & FWPM_SESSION_FLAG_DYNAMIC_) return FWP_E_DYNAMIC_SESSION_IN_PROGRESS_;
    return ERROR_NOT_SUPPORTED;
}

/* IPsecSaContextCreate0 refuses, so every id is unknown */
static DWORD unknown_sa_context(HANDLE engineHandle)
{
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    SessionRec *s = eng.find_session_locked(engineHandle);
    if (!s) return FwpEngine::invalid_engine_err(engineHandle);
    return s->in_txn ? FWP_E_TXN_IN_PROGRESS_ : FWP_E_NOT_FOUND_;
}

static WINAPI DWORD tt_IPsecSaContextAddInbound0(HANDLE engineHandle, UINT64, const IPSEC_SA_BUNDLE0_W *inboundBundle)
{
    if (DWORD e = check_sa_bundle(inboundBundle)) return e;
    return unknown_sa_context(engineHandle);
}

static WINAPI DWORD tt_IPsecSaContextAddOutbound0(HANDLE engineHandle, UINT64 id, const IPSEC_SA_BUNDLE0_W *outboundBundle)
{
    return tt_IPsecSaContextAddInbound0(engineHandle, id, outboundBundle);
}

static WINAPI DWORD tt_IPsecSaContextDeleteById0(HANDLE engineHandle, UINT64)
{
    return unknown_sa_context(engineHandle);
}

static WINAPI DWORD tt_IPsecSaContextCreateEnumHandle0(HANDLE engineHandle,
                                                      const IPSEC_SA_CONTEXT_ENUM_TEMPLATE0_W *tmpl,
                                                      HANDLE *enumHandle)
{
    if (DWORD e = probe_write_out(enumHandle)) return e;
    *enumHandle = nullptr;
    ValueRec local_sub, remote_sub;
    if (tmpl) {
        IPSEC_SA_CONTEXT_ENUM_TEMPLATE0_W t = {};
        if (DWORD e = probe_read_struct(tmpl, t)) return e;
        DWORD err = 0;
        if (!copy_cond_value_in(t.localSubNet, local_sub, err)) return err;
        if (!copy_cond_value_in(t.remoteSubNet, remote_sub, err)) return err;
        auto valid_sub = [](UINT32 tp) {
            return tp == FWP_EMPTY_ || tp == FWP_UINT32_ || tp == FWP_V4_ADDR_MASK_ ||
                   tp == FWP_BYTE_ARRAY16_TYPE_ || tp == FWP_V6_ADDR_MASK_;
        };
        if (!valid_sub(local_sub.type) || !valid_sub(remote_sub.type)) return FWP_E_INVALID_PARAMETER_;
    }
    return create_enum(engineHandle, ENUM_IPSEC_SA_CONTEXT, enumHandle, [](FwpEngine &, const DbSnapshot &, EnumRec &) {});
}

static WINAPI DWORD tt_IPsecSaContextEnum0(HANDLE engineHandle, HANDLE enumHandle, UINT32 numEntriesRequested,
                                           IPSEC_SA_CONTEXT0_W ***entries, UINT32 *numEntriesReturned)
{
    if (DWORD e = probe_write_out(entries)) return e;
    if (DWORD e = probe_write_out(numEntriesReturned)) return e;
    return generic_enum_next(engineHandle, enumHandle, ENUM_IPSEC_SA_CONTEXT, numEntriesRequested,
        (void ***)entries, numEntriesReturned,
        [](EnumRec &, UINT32, void ***, UINT32 *) -> DWORD { return 0; });
}

static WINAPI DWORD tt_IPsecSaContextDestroyEnumHandle0(HANDLE engineHandle, HANDLE enumHandle)
{
    return generic_enum_destroy(engineHandle, enumHandle, ENUM_IPSEC_SA_CONTEXT);
}

static WINAPI DWORD tt_IPsecSaContextExpire0(HANDLE engineHandle, UINT64 id)
{
    return tt_IPsecSaContextDeleteById0(engineHandle, id);
}

static WINAPI DWORD tt_IPsecSaContextGetById0(HANDLE engineHandle, UINT64, IPSEC_SA_CONTEXT0_W **saContext)
{
    if (DWORD e = probe_write_out(saContext)) return e;
    *saContext = nullptr;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    return eng.find_session_locked(engineHandle) ? FWP_E_NOT_FOUND_ : FwpEngine::invalid_engine_err(engineHandle);
}

static WINAPI DWORD tt_IPsecSaContextGetSpi0(HANDLE engineHandle, UINT64, const void *getSpi, UINT32 *inboundSpi)
{
    if (!getSpi || !tt_mem_readable(getSpi, sizeof(UINT32) * 4)) return FWP_E_INVALID_PARAMETER_;
    if (DWORD e = probe_write_out(inboundSpi)) return e;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    return eng.find_session_locked(engineHandle) ? FWP_E_NOT_FOUND_ : FwpEngine::invalid_engine_err(engineHandle);
}

static WINAPI DWORD tt_IPsecSaCreateEnumHandle0(HANDLE engineHandle, const void *enumTemplate, HANDLE *enumHandle)
{
    if (DWORD e = probe_write_out(enumHandle)) return e;
    *enumHandle = nullptr;
    if (enumTemplate && !tt_mem_readable(enumTemplate, sizeof(UINT32))) return FWP_E_INVALID_PARAMETER_;
    return create_enum(engineHandle, ENUM_IPSEC_SA, enumHandle, [](FwpEngine &, const DbSnapshot &, EnumRec &) {});
}

static WINAPI DWORD tt_IPsecSaEnum0(HANDLE engineHandle, HANDLE enumHandle, UINT32 numEntriesRequested,
                                    void ***entries, UINT32 *numEntriesReturned)
{
    if (DWORD e = probe_write_out(entries)) return e;
    if (DWORD e = probe_write_out(numEntriesReturned)) return e;
    return generic_enum_next(engineHandle, enumHandle, ENUM_IPSEC_SA, numEntriesRequested,
        entries, numEntriesReturned,
        [](EnumRec &, UINT32, void ***, UINT32 *got) -> DWORD { *got = 0; return 0; });
}

static WINAPI DWORD tt_IPsecSaDestroyEnumHandle0(HANDLE engineHandle, HANDLE enumHandle)
{
    return generic_enum_destroy(engineHandle, enumHandle, ENUM_IPSEC_SA);
}

static WINAPI DWORD tt_IPsecSaDbGetSecurityInfo0(HANDLE engineHandle, UINT32 securityInfo,
                                                 void **sidOwner, void **sidGroup, void **dacl,
                                                 void **sacl, void **securityDescriptor)
{
    return tt_FwpmEngineGetSecurityInfo0(engineHandle, securityInfo, sidOwner, sidGroup, dacl, sacl, securityDescriptor);
}

static WINAPI DWORD tt_IPsecSaDbSetSecurityInfo0(HANDLE engineHandle, UINT32 securityInfo,
                                                 void *sidOwner, void *sidGroup, void *dacl, void *sacl)
{
    return tt_FwpmEngineSetSecurityInfo0(engineHandle, securityInfo, sidOwner, sidGroup, dacl, sacl);
}

static WINAPI DWORD tt_IPsecSaInitiateAsync0(HANDLE engineHandle, void *traffic, void *eventHandle, void *saContext)
{
    (void)eventHandle;
    if (saContext && !tt_mem_writable(saContext, sizeof(void *))) return FWP_E_INVALID_PARAMETER_;
    if (traffic && !tt_mem_readable(traffic, sizeof(UINT32))) return FWP_E_INVALID_PARAMETER_;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
    return ERROR_NOT_SUPPORTED;
}

static WINAPI DWORD tt_IPsecKeyModuleAdd0(HANDLE engineHandle, const void *keyModule, void *sd)
{
    (void)sd;
    if (!keyModule || !tt_mem_readable(keyModule, sizeof(GUID))) return FWP_E_INVALID_PARAMETER_;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
    return ERROR_NOT_SUPPORTED;
}

static WINAPI DWORD tt_IPsecKeyModuleDelete0(HANDLE engineHandle, const void *keyModuleId)
{
    if (!keyModuleId || !tt_mem_readable(keyModuleId, sizeof(GUID))) return FWP_E_INVALID_PARAMETER_;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
    return 0;
}

static WINAPI DWORD tt_IPsecKeyModuleCompleteAcquire0(HANDLE engineHandle, UINT64 acquireId, const void *saContext)
{
    (void)acquireId; (void)saContext;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
    return ERROR_NOT_SUPPORTED;
}

/* ---- IKEEXT APIs ---- */

static WINAPI DWORD tt_IkeextGetConfigParameters0(void *configParams)
{
    if (!configParams || !tt_mem_writable(configParams, sizeof(UINT32) * 4)) return FWP_E_INVALID_PARAMETER_;
    memset(configParams, 0, sizeof(UINT32) * 4);
    return 0;
}

static WINAPI DWORD tt_IkeextSetConfigParameters0(const void *configParams)
{
    if (!configParams || !tt_mem_readable(configParams, sizeof(UINT32) * 4)) return FWP_E_INVALID_PARAMETER_;
    return 0;
}

static WINAPI DWORD tt_IkeextGetStatistics0(HANDLE engineHandle, void *ikeextStatistics)
{
    /* IKEEXT_STATISTICS0 is 1116 bytes on both x64 and i386 (pinned against mingw fwpmu.h) */
    constexpr size_t IKEEXT_STATS_SZ = 1116;
    if (!ikeextStatistics || !tt_mem_writable(ikeextStatistics, IKEEXT_STATS_SZ)) return FWP_E_INVALID_PARAMETER_;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
    }
    memset(ikeextStatistics, 0, IKEEXT_STATS_SZ);
    return 0;
}

static WINAPI DWORD tt_IkeextSaCreateEnumHandle0(HANDLE engineHandle, const void *enumTemplate, HANDLE *enumHandle)
{
    if (DWORD e = probe_write_out(enumHandle)) return e;
    *enumHandle = nullptr;
    if (enumTemplate && !tt_mem_readable(enumTemplate, sizeof(UINT32))) return FWP_E_INVALID_PARAMETER_;
    return create_enum(engineHandle, ENUM_IKEEXT_SA, enumHandle, [](FwpEngine &, const DbSnapshot &, EnumRec &) {});
}

static WINAPI DWORD tt_IkeextSaEnum0(HANDLE engineHandle, HANDLE enumHandle, UINT32 numEntriesRequested,
                                     void ***entries, UINT32 *numEntriesReturned)
{
    if (DWORD e = probe_write_out(entries)) return e;
    if (DWORD e = probe_write_out(numEntriesReturned)) return e;
    return generic_enum_next(engineHandle, enumHandle, ENUM_IKEEXT_SA, numEntriesRequested,
        entries, numEntriesReturned,
        [](EnumRec &, UINT32, void ***, UINT32 *got) -> DWORD { *got = 0; return 0; });
}

static WINAPI DWORD tt_IkeextSaDestroyEnumHandle0(HANDLE engineHandle, HANDLE enumHandle)
{
    return generic_enum_destroy(engineHandle, enumHandle, ENUM_IKEEXT_SA);
}

static WINAPI DWORD tt_IkeextSaGetById0(HANDLE engineHandle, UINT64 id, void **sa)
{
    (void)id;
    if (DWORD e = probe_write_out(sa)) return e;
    *sa = nullptr;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
    return FWP_E_NOT_FOUND_;
}

static WINAPI DWORD tt_IkeextSaDeleteById0(HANDLE engineHandle, UINT64 id)
{
    (void)id;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
    return FWP_E_NOT_FOUND_;
}

static WINAPI DWORD tt_IkeextSaDbGetSecurityInfo0(HANDLE engineHandle, UINT32 securityInfo,
                                                  void **sidOwner, void **sidGroup, void **dacl,
                                                  void **sacl, void **securityDescriptor)
{
    return tt_FwpmEngineGetSecurityInfo0(engineHandle, securityInfo, sidOwner, sidGroup, dacl, sacl, securityDescriptor);
}

static WINAPI DWORD tt_IkeextSaDbSetSecurityInfo0(HANDLE engineHandle, UINT32 securityInfo,
                                                  void *sidOwner, void *sidGroup, void *dacl, void *sacl)
{
    return tt_FwpmEngineSetSecurityInfo0(engineHandle, securityInfo, sidOwner, sidGroup, dacl, sacl);
}

/* ---- FWPM / FWPS diagnostics, event provider, user-mode classify ---- */

static WINAPI DWORD tt_FwpmDiagnoseNetFailure0(HANDLE engineHandle, const void *failureInfo, void **result)
{
    if (result) {
        if (DWORD e = probe_write_out(result)) return e;
        *result = nullptr;
    }
    if (!failureInfo || !tt_mem_readable(failureInfo, sizeof(UINT32))) return FWP_E_INVALID_PARAMETER_;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
    return ERROR_NOT_SUPPORTED;
}

static WINAPI DWORD tt_FwpmEventProviderCreate0(const void *providerKey, HANDLE *providerHandle)
{
    if (!providerKey || !tt_mem_readable(providerKey, sizeof(GUID))) return FWP_E_INVALID_PARAMETER_;
    if (DWORD e = probe_write_out(providerHandle)) return e;
    static std::atomic<uintptr_t> ep_seq{ 0x46575001u };
    *providerHandle = (HANDLE)ep_seq.fetch_add(1, std::memory_order_relaxed);
    return 0;
}

static WINAPI DWORD tt_FwpmEventProviderDestroy0(HANDLE providerHandle)
{
    if (!providerHandle) return FWP_E_INVALID_PARAMETER_;
    return 0;
}

static WINAPI DWORD tt_FwpmEventProviderFireNetEvent0(HANDLE providerHandle, UINT32 eventType, const void *eventData, void *reserved)
{
    (void)eventType; (void)reserved;
    if (!providerHandle || !eventData || !tt_mem_readable(eventData, sizeof(UINT32))) return FWP_E_INVALID_PARAMETER_;
    return 0;
}

static WINAPI DWORD tt_FwpmEventProviderIsNetEventTypeEnabled0(HANDLE providerHandle, UINT32 eventType, BOOL *enabled)
{
    (void)eventType;
    if (!providerHandle || !enabled || !tt_mem_writable(enabled, sizeof(BOOL))) return FWP_E_INVALID_PARAMETER_;
    *enabled = FALSE;
    return 0;
}

static WINAPI DWORD tt_FwpmTraceRestoreDefaults0(void)
{
    return 0;
}

static WINAPI void tt_FwpsFreeMemory0(void **p)
{
    tt_FwpmFreeMemory0(p);
}

static WINAPI DWORD tt_FwpsClassifyUser0(HANDLE engineHandle, UINT16 layerId, const void *inValues,
                                         const void *inMetaValues, void *layerData, const void *classifyContext,
                                         void *classifyOut)
{
    (void)layerId; (void)inMetaValues; (void)layerData; (void)classifyContext;
    constexpr size_t FWPS_CLASSIFY_OUT0_SZ = 32; /* actionType(4)+pad(4)+outContext(8)+filterId(8)+rights(4)+flags(4) */
    if (!inValues || !tt_mem_readable(inValues, sizeof(UINT32)) ||
        !classifyOut || !tt_mem_writable(classifyOut, FWPS_CLASSIFY_OUT0_SZ))
        return FWP_E_INVALID_PARAMETER_;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
    }
    /* FWP_ACTION_PERMIT = 0x00001002 */
    memset(classifyOut, 0, FWPS_CLASSIFY_OUT0_SZ);
    UINT32 action = 0x00001002u;
    memcpy(classifyOut, &action, sizeof(action));
    return 0;
}

static WINAPI DWORD tt_FwpsAleExplicitCredentialsQuery0(HANDLE engineHandle, UINT32 flags, const void *query, void **creds)
{
    (void)flags; (void)query;
    if (DWORD e = probe_write_out(creds)) return e;
    *creds = nullptr;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    if (!eng.find_session_locked(engineHandle)) return FwpEngine::invalid_engine_err(engineHandle);
    return FWP_E_NOT_FOUND_;
}

static WINAPI DWORD tt_FwpsGetInProcReplicaOffset0(UINT32 *offset)
{
    if (!offset || !tt_mem_writable(offset, sizeof(UINT32))) return FWP_E_INVALID_PARAMETER_;
    *offset = 0;
    return 0;
}

struct FwpLayerReplicaObj {
    UINT32 magic;
    UINT16 layer_id;
    UINT16 flags;
    UINT32 filter_count;
};
struct FwpFilterListObj {
    UINT32 magic;
    UINT32 family;
    UINT32 flags;
    UINT32 count;
};
constexpr UINT32 FWP_REPLICA_MAGIC_     = 0x524C5057u;
constexpr UINT32 FWP_FILTER_LIST_MAGIC_ = 0x4C465057u;
static std::unordered_map<void *, UINT16> g_layer_replicas;
static std::unordered_map<void *, uint64_t> g_wfp_filter_lists;
static uint64_t g_wfp_filter_list_gen = 0;

static WINAPI DWORD tt_FwpsLayerCreateInProcReplica0(UINT16 layerId, void **replica)
{
    if (DWORD e = probe_write_out(replica)) return e;
    void *z = nullptr;
    if (!tt_probe_poke_copy(replica, &z, sizeof z)) return FWP_E_INVALID_PARAMETER_;
    FwpEngine &eng = engine();
    {
        tt::SysvScopedLock g(eng.lock);
        bool found = false;
        for (const auto &l : eng.layers) {
            if (l.layer_id == layerId) { found = true; break; }
        }
        if (!found) return FWP_E_LAYER_NOT_FOUND_;
    }
    auto *obj = (FwpLayerReplicaObj *)tt_heap_alloc(sizeof(FwpLayerReplicaObj), true);
    if (!obj) return 14u /* ERROR_OUTOFMEMORY */;
    bool ok = false;
    bool oom = false;
    {
        tt::SysvScopedLock g(eng.lock);
        GUID layer_key = {};
        for (const auto &l : eng.layers) {
            if (l.layer_id == layerId) { ok = true; layer_key = l.key; break; }
        }
        if (ok) {
            if (!tt::try_hash_insert_probe(g_layer_replicas)) {
                oom = true;
            } else {
                obj->magic = FWP_REPLICA_MAGIC_;
                obj->layer_id = layerId;
                obj->flags = 0;
                UINT32 cnt = 0;
                for (const auto &f : eng.db.filters) {
                    if (memcmp(&f.layer_key, &layer_key, sizeof(GUID)) == 0) cnt++;
                }
                obj->filter_count = cnt;
                g_layer_replicas[obj] = layerId;
            }
        }
    }
    if (oom) {
        tt_heap_free(obj);
        return 14u /* ERROR_OUTOFMEMORY */;
    }
    if (!ok) {
        tt_heap_free(obj);
        return FWP_E_LAYER_NOT_FOUND_;
    }
    void *pub = obj;
    if (!tt_probe_poke_copy(replica, &pub, sizeof pub)) {
        bool owned = false;
        {
            tt::SysvScopedLock g(eng.lock);
            auto it = g_layer_replicas.find(obj);
            if (it != g_layer_replicas.end() && it->second == layerId) {
                g_layer_replicas.erase(it);
                owned = true;
            }
        }
        if (owned) tt_heap_free(obj);
        return FWP_E_INVALID_PARAMETER_;
    }
    return 0;
}

static WINAPI DWORD tt_FwpsLayerReleaseInProcReplica0(UINT16 layerId, void *replica)
{
    if (!replica) return FWP_E_NULL_POINTER_;
    FwpEngine &eng = engine();
    {
        tt::SysvScopedLock g(eng.lock);
        auto it = g_layer_replicas.find(replica);
        if (it == g_layer_replicas.end() || it->second != layerId) return FWP_E_INVALID_PARAMETER_;
        g_layer_replicas.erase(it);
    }
    tt_heap_free(replica);
    return 0;
}

/* ---- Winsock Secure Socket Extensions (hosted by fwpuclnt.dll) ---- */

/* 'c' a connected stream socket, 's' another stream socket, 'd' a datagram socket, 0 no socket (with the error set) */
static char socket_kind(ULONG_PTR sock)
{
    using sockopt_t = int (WINAPI *)(ULONG_PTR, int, int, void *, int *);
    using peer_t = int (WINAPI *)(ULONG_PTR, void *, int *);
    static void *opt_slot, *peer_slot;
    const DWORD before = tt_get_last_error();
    int type = 0, len = sizeof type;
    if (((sockopt_t)tt_cached_builtin(&opt_slot, "ws2_32", "getsockopt"))(sock, 0xFFFF /* SOL_SOCKET */, 0x1008 /* SO_TYPE */, &type, &len)) return 0;
    alignas(8) BYTE peer[128];
    len = sizeof peer;
    const char kind = type != 1 /* SOCK_STREAM */ ? 'd' : ((peer_t)tt_cached_builtin(&peer_slot, "ws2_32", "getpeername"))(sock, peer, &len) ? 's' : 'c';
    tt_set_last_error(before);
    return kind;
}
static int socket_error(DWORD e) { tt_set_last_error(e); return -1; }

/* As Windows 11 26100 without any IPsec policy (q1440.sock.*): the default settings are taken, the traffic stays clear text also with
 * SOCKET_SETTINGS_GUARANTEE_ENCRYPTION, and WSAQuerySocketSecurity says so (flags 0) */
static WINAPI int tt_WSASetSocketSecurity(ULONG_PTR sock, const void *secSettings, ULONG secSettingsLen,
                                          void *overlapped, void *completionRoutine)
{
    (void)overlapped; (void)completionRoutine;   /* it is finished at once */
    struct { UINT32 protocol, flags; } settings = {};   /* SOCKET_SECURITY_SETTINGS */
    if (secSettings) {
        if (secSettingsLen < sizeof settings) return socket_error(10040 /* WSAEMSGSIZE */);
        if (!tt_peek_copy(&settings, secSettings, sizeof settings)) return socket_error(10014 /* WSAEFAULT */);
    }
    const char kind = socket_kind(sock);
    if (!kind) return -1;
    if (settings.protocol > 2 /* SOCKET_SECURITY_PROTOCOL_IPSEC2 */ || settings.flags & ~3u) return socket_error(10022 /* WSAEINVAL */);
    if (kind == 'c') return socket_error(10056 /* WSAEISCONN */);
    if (settings.protocol) /* IPsec by name, which there is not (docs/UNSUPPORTED.md); the short structure is recorded */
        return socket_error(secSettingsLen < 88 /* sizeof(SOCKET_SECURITY_SETTINGS_IPSEC) */ ? 10040 : 10045 /* WSAEOPNOTSUPP */);
    return 0;
}

static WINAPI int tt_WSAQuerySocketSecurity(ULONG_PTR sock, const void *tmpl, ULONG tmplLen,
                                            void *info, ULONG *infoLen, void *overlapped, void *completionRoutine)
{
    (void)overlapped; (void)completionRoutine;
    if (sock == (ULONG_PTR)-1) { tt_set_last_error(10038 /* WSAENOTSOCK */); return -1; }
    if (tmpl && tmplLen && !tt_mem_readable(tmpl, tmplLen)) {
        tt_set_last_error(10014 /* WSAEFAULT */);
        return -1;
    }
    if (!infoLen || !tt_mem_writable(infoLen, sizeof(ULONG))) {
        tt_set_last_error(10014 /* WSAEFAULT */);
        return -1;
    }
    if (socket_kind(sock) == 'd') { *infoLen = 0; return socket_error(10040 /* WSAEMSGSIZE */); }   /* (only streams have it) */
    constexpr ULONG MIN_INFO = 24; /* sizeof(SOCKET_SECURITY_QUERY_INFO) == 24 on both x64 and i386 */
    if (!info || *infoLen < MIN_INFO) {
        *infoLen = MIN_INFO;
        return socket_error(10040 /* WSAEMSGSIZE */);
    }
    if (!tt_mem_writable(info, MIN_INFO)) {
        tt_set_last_error(10014 /* WSAEFAULT */);
        return -1;
    }
    memset(info, 0, MIN_INFO);   /* shortcut: after a set call and connect Windows has protocol 2 here, with flags 0 all the same */
    *infoLen = MIN_INFO;
    return 0;
}

static WINAPI int tt_WSASetSocketPeerTargetName(ULONG_PTR sock, const void *peerTargetName, ULONG peerTargetNameLen,
                                                void *overlapped, void *completionRoutine)
{
    (void)overlapped; (void)completionRoutine;
    if (!peerTargetName || !peerTargetNameLen || !tt_mem_readable(peerTargetName, peerTargetNameLen)) {
        tt_set_last_error(10014 /* WSAEFAULT */);
        return -1;
    }
    const char kind = socket_kind(sock);
    if (!kind) return -1;
    return kind == 'd' ? 0 : socket_error(kind == 'c' ? 10056 /* WSAEISCONN */ : 10022 /* WSAEINVAL */);
}

static WINAPI int tt_WSADeleteSocketPeerTargetName(ULONG_PTR sock, const void *peerAddr, ULONG peerAddrLen,
                                                   void *overlapped, void *completionRoutine)
{
    (void)overlapped; (void)completionRoutine;
    if (sock == (ULONG_PTR)-1) { tt_set_last_error(10038 /* WSAENOTSOCK */); return -1; }
    if (peerAddr && peerAddrLen && !tt_mem_readable(peerAddr, peerAddrLen)) {
        tt_set_last_error(10014 /* WSAEFAULT */);
        return -1;
    }
    return 0;
}

static WINAPI int tt_WSAImpersonateSocketPeer(ULONG_PTR sock, const void *peerAddr, ULONG peerAddrLen)
{
    if (sock == (ULONG_PTR)-1) { tt_set_last_error(10038 /* WSAENOTSOCK */); return -1; }
    if (peerAddr && peerAddrLen && !tt_mem_readable(peerAddr, peerAddrLen)) {
        tt_set_last_error(10014 /* WSAEFAULT */);
        return -1;
    }
    return socket_error(10022 /* WSAEINVAL: no secured connection */);
}

static WINAPI int tt_WSARevertImpersonation(void)
{
    return 0;
}

/* ---- Internal WFP helper exports ---- */

static WINAPI void tt_WfpClearIpsecProposal(void *proposal)
{
    if (proposal && tt_mem_writable(proposal, sizeof(UINT32)))
        memset(proposal, 0, sizeof(UINT32));
}

static WINAPI DWORD tt_WfpFillIkeProposal(void *a1, void *a2, void *a3)
{
    if (!a1 || !a2 || !a3) return FWP_E_NULL_POINTER_;
    if (!tt_mem_readable(a1, sizeof(UINT32)) || !tt_mem_readable(a2, sizeof(UINT32)) ||
        !tt_mem_writable(a3, sizeof(IKEEXT_PROPOSAL0_W)))
        return FWP_E_INVALID_PARAMETER_;
    UINT32 cipher_hint = 0, lifetime_hint = 0;
    memcpy(&cipher_hint, a1, sizeof(cipher_hint));
    memcpy(&lifetime_hint, a2, sizeof(lifetime_hint));
    IKEEXT_PROPOSAL0_W prop = {};
    prop.cipherAlgorithm.algoIdentifier = cipher_hint ? cipher_hint : 3u /* IKEEXT_CIPHER_AES_256 */;
    prop.cipherAlgorithm.keyLen = 256u;
    prop.cipherAlgorithm.rounds = 0u;
    prop.integrityAlgorithm.algoIdentifier = 2u /* IKEEXT_INTEGRITY_SHA_256 */;
    prop.maxLifetimeSeconds = lifetime_hint ? lifetime_hint : 28800u;
    prop.dhGroup = 2u /* IKEEXT_DH_GROUP_2 */;
    prop.quickModeLimit = 0u;
    memcpy(a3, &prop, sizeof(prop));
    return 0;
}

static WINAPI DWORD tt_WfpFillIpsecProposal(void *a1, void *a2, void *a3)
{
    if (!a1 || !a2 || !a3) return FWP_E_NULL_POINTER_;
    if (!tt_mem_readable(a1, sizeof(UINT32)) || !tt_mem_readable(a2, sizeof(UINT32)) ||
        !tt_mem_writable(a3, sizeof(IPSEC_PROPOSAL0_W)))
        return FWP_E_INVALID_PARAMETER_;
    UINT32 life_hint = 0, pfs_hint = 0;
    memcpy(&life_hint, a1, sizeof(life_hint));
    memcpy(&pfs_hint, a2, sizeof(pfs_hint));
    IPSEC_PROPOSAL0_W prop = {};
    prop.lifetime.lifetimeSeconds = life_hint ? life_hint : 3600u;
    prop.lifetime.lifetimeKilobytes = 100000u;
    prop.lifetime.lifetimePackets = 0x7FFFFFFFu;
    prop.numSaTransforms = 0u;
    prop.saTransforms = nullptr;
    prop.pfsGroup = pfs_hint;
    memcpy(a3, &prop, sizeof(prop));
    return 0;
}

static WINAPI void tt_WfpFilterListDestroy(void *list)
{
    if (!list) return;
    FwpEngine &eng = engine();
    bool owned = false;
    {
        tt::SysvScopedLock g(eng.lock);
        auto it = g_wfp_filter_lists.find(list);
        if (it != g_wfp_filter_lists.end()) {
            g_wfp_filter_lists.erase(it);
            owned = true;
        }
    }
    if (owned) tt_heap_free(list);
}

static DWORD wfp_filter_list_create_impl(UINT32 family, void *a1, void *a2, void *a3, void *a4)
{
    if (!a1 || !a4) return FWP_E_NULL_POINTER_;
    if (!tt_mem_readable(a1, sizeof(UINT32))) return FWP_E_INVALID_PARAMETER_;
    if (a2 && !tt_mem_readable(a2, sizeof(UINT32))) return FWP_E_INVALID_PARAMETER_;
    if (a3 && !tt_mem_readable(a3, sizeof(UINT32))) return FWP_E_INVALID_PARAMETER_;
    if (!tt_mem_writable(a4, sizeof(void *))) return FWP_E_INVALID_PARAMETER_;
    void *nullp = nullptr;
    if (!tt_poke_copy(a4, &nullp, sizeof(nullp))) return FWP_E_INVALID_PARAMETER_;
    UINT32 flags = 0;
    if (!tt_peek_copy(&flags, a1, sizeof(flags))) return FWP_E_INVALID_PARAMETER_;
    auto *obj = (FwpFilterListObj *)tt_heap_alloc(sizeof(FwpFilterListObj), true);
    if (!obj) return 14u /* ERROR_OUTOFMEMORY */;
    obj->magic = FWP_FILTER_LIST_MAGIC_;
    obj->family = family;
    obj->flags = flags;
    obj->count = 0;
    uint64_t gen = 0;
    {
        FwpEngine &eng = engine();
        tt::SysvScopedLock g(eng.lock);
        if (!tt::try_hash_insert_probe(g_wfp_filter_lists)) {
            g.unlock();
            tt_heap_free(obj);
            return 14u /* ERROR_OUTOFMEMORY */;
        }
        gen = ++g_wfp_filter_list_gen;
        g_wfp_filter_lists.emplace(obj, gen);
    }
    if (!tt_poke_copy(a4, &obj, sizeof(obj))) {
        bool owned = false;
        {
            FwpEngine &eng = engine();
            tt::SysvScopedLock g(eng.lock);
            auto it = g_wfp_filter_lists.find(obj);
            if (it != g_wfp_filter_lists.end() && it->second == gen) {
                g_wfp_filter_lists.erase(it);
                owned = true;
            }
        }
        if (owned) tt_heap_free(obj);
        return FWP_E_INVALID_PARAMETER_;
    }
    return 0;
}

static WINAPI DWORD tt_WfpFilterListIpsecTransportV4Create(void *a1, void *a2, void *a3, void *a4)
{
    return wfp_filter_list_create_impl(2u /* AF_INET */, a1, a2, a3, a4);
}

static WINAPI DWORD tt_WfpFilterListIpsecTransportV6Create(void *a1, void *a2, void *a3, void *a4)
{
    return wfp_filter_list_create_impl(23u /* AF_INET6 */, a1, a2, a3, a4);
}

static WINAPI DWORD tt_WfpGetV4TransportSaSelectors(void *a1, void *a2, void *a3)
{
    if (!a1 || !a2 || !a3) return FWP_E_NULL_POINTER_;
    if (!tt_mem_writable(a2, sizeof(UINT32)) || !tt_mem_writable(a3, sizeof(void *)))
        return FWP_E_INVALID_PARAMETER_;
    UINT32 zero = 0;
    void *nullp = nullptr;
    memcpy(a2, &zero, sizeof(zero));
    memcpy(a3, &nullp, sizeof(nullp));
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    if (!eng.find_session_locked((HANDLE)a1)) return FWP_E_INVALID_PARAMETER_;
    return FWP_E_NOT_FOUND_;
}

static WINAPI DWORD tt_wfpdiagW(int argc, WCHAR **argv)
{
    if (argc < 0) return ERROR_INVALID_PARAMETER;
    if (argc > 0) {
        size_t ptr_bytes = 0;
        if (!argv || !tt::checked_mul((size_t)argc, sizeof(WCHAR *), &ptr_bytes) ||
            !tt_mem_readable(argv, ptr_bytes))
            return ERROR_INVALID_PARAMETER;
        for (int i = 0; i < argc; i++) {
            WCHAR *s = nullptr;
            if (!tt_peek_copy(&s, &argv[i], sizeof(s)) || !s || !tt_safe_cwcsnlen(s, SIZE_MAX, nullptr))
                return ERROR_INVALID_PARAMETER;
        }
    }
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    size_t total_objs = eng.db.providers.size() + eng.db.sublayers.size() +
                        eng.db.filters.size() + eng.db.callouts.size();
    (void)total_objs;
    return 0;
}

/* ================================================================== Win11 / Server 2025 fwpuclnt completion (145 exports) */

namespace {

[[gnu::noinline, gnu::no_stack_protector]] bool WINAPI wfp_has_session(HANDLE eng_h)
{
    if (!eng_h) return false;
    FwpEngine &eng = engine();
    tt::SysvScopedLock g(eng.lock);
    return eng.sessions.find(eng_h) != eng.sessions.end();
}

[[gnu::no_stack_protector]] DWORD WINAPI wfp_ext_session_err(HANDLE eng_h)
{
    return eng_h ? ERROR_INVALID_HANDLE : FWP_E_NULL_POINTER_;
}

pthread_mutex_t g_wfp_ext_mu = PTHREAD_MUTEX_INITIALIZER;
uintptr_t g_wfp_ext_next = 0x57460002u;
std::unordered_map<uintptr_t, uint32_t> g_wfp_ext_handles; /* id -> tag */

[[gnu::noinline]] HANDLE WINAPI wfp_ext_alloc(uint32_t tag)
{
    tt::SysvScopedLock g(g_wfp_ext_mu);
    if (!tt::try_hash_insert_probe(g_wfp_ext_handles)) return nullptr;
    uintptr_t id = (g_wfp_ext_next += 4u) | 2u;
    g_wfp_ext_handles.emplace(id, tag);
    return (HANDLE)id;
}

[[gnu::noinline]] bool WINAPI wfp_ext_free(HANDLE h, uint32_t tag)
{
    tt::SysvScopedLock g(g_wfp_ext_mu);
    auto it = g_wfp_ext_handles.find((uintptr_t)h);
    if (it == g_wfp_ext_handles.end() || (tag && it->second != tag)) return false;
    g_wfp_ext_handles.erase(it);
    return true;
}

[[gnu::noinline]] DWORD WINAPI wfp_ext_alloc_out(HANDLE *out, uint32_t tag)
{
    HANDLE h = wfp_ext_alloc(tag);
    if (!h) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    if (!tt_poke_copy(out, &h, sizeof(h))) {
        wfp_ext_free(h, tag);
        return FWP_E_NULL_POINTER_;
    }
    return 0;
}

[[gnu::noinline, gnu::no_stack_protector]] bool WINAPI wfp_ext_valid(HANDLE h, uint32_t tag)
{
    tt::ScopedLock g(g_wfp_ext_mu);
    auto it = g_wfp_ext_handles.find((uintptr_t)h);
    return it != g_wfp_ext_handles.end() && (!tag || it->second == tag);
}

[[gnu::noinline]] DWORD WINAPI wfp_enum_empty(HANDLE eng_h, HANDLE eh, uint32_t tag, void ***entries, UINT32 *num)
{
    if (!entries || !tt_mem_writable(entries, sizeof *entries) || !num || !tt_mem_writable(num, sizeof *num))
        return FWP_E_NULL_POINTER_;
    *entries = nullptr;
    *num = 0;
    if (!wfp_has_session(eng_h)) return eng_h ? ERROR_INVALID_HANDLE : FWP_E_NULL_POINTER_;
    if (!wfp_ext_valid(eh, tag)) return FWP_E_INVALID_ENUMERATOR_;
    return 0;
}

} // namespace

/* ---- 1. Fwpi* (15) ---- */
static WINAPI DWORD tt_FwpiExpandCriteria0(void *a1, void *a2, void *a3, void *a4, void *a5)
{ (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; return 0; }
static WINAPI void tt_FwpiFreeCriteria0(void *a1, void *a2) { (void)a1; (void)a2; }
static WINAPI DWORD tt_FwpiVpnTriggerAddAppSids(const WCHAR *a1, DWORD a2, const void *a3) { (void)a1; (void)a2; (void)a3; return 0; }
static WINAPI DWORD tt_FwpiVpnTriggerAddFilePaths(const WCHAR *a1, DWORD a2, const void *a3) { (void)a1; (void)a2; (void)a3; return 0; }
static WINAPI DWORD tt_FwpiVpnTriggerAddSecurityDescriptor(const WCHAR *a1, const void *a2) { (void)a1; (void)a2; return 0; }
static WINAPI DWORD tt_FwpiVpnTriggerConfigureParameters(const WCHAR *a1, const void *a2) { (void)a1; (void)a2; return 0; }
static WINAPI DWORD tt_FwpiVpnTriggerEventSubscribe0(void *a1, void *a2, void *a3, void *a4, HANDLE *sub)
{ (void)a1; (void)a2; (void)a3; (void)a4; if (!sub || !tt_mem_writable(sub, sizeof *sub)) return FWP_E_NULL_POINTER_; return wfp_ext_alloc_out(sub, 1); }
static WINAPI DWORD tt_FwpiVpnTriggerEventUnsubscribe0(HANDLE a1, HANDLE sub)
{ (void)a1; return wfp_ext_free(sub, 1) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_FwpiVpnTriggerInitializeNrptTriggering(void *a1, void *a2) { (void)a1; (void)a2; return 0; }
static WINAPI DWORD tt_FwpiVpnTriggerRemoveAppSids(const WCHAR *a1) { (void)a1; return 0; }
static WINAPI DWORD tt_FwpiVpnTriggerRemoveFilePaths(const WCHAR *a1) { (void)a1; return 0; }
static WINAPI DWORD tt_FwpiVpnTriggerRemoveSecurityDescriptor(const WCHAR *a1) { (void)a1; return 0; }
static WINAPI DWORD tt_FwpiVpnTriggerResetNrptTriggering(void *a1) { (void)a1; return 0; }
static WINAPI DWORD tt_FwpiVpnTriggerSetStateDisconnected(const WCHAR *a1, DWORD a2) { (void)a1; (void)a2; return 0; }
static WINAPI DWORD tt_FwpiVpnTriggerUninitializeNrptTriggering(void *a1) { (void)a1; return 0; }

/* ---- 2. FwpmConnection* / DynamicKeyword / Engine / EventProvider / Filter / OnlineId / S2S / Tunnel (25) ---- */
static WINAPI DWORD tt_FwpmConnectionCreateEnumHandle0(HANDLE eng, const void *tmpl, HANDLE *eh)
{
    (void)tmpl;
    if (!eh || !tt_mem_writable(eh, sizeof *eh)) return FWP_E_NULL_POINTER_;
    *eh = nullptr;
    {
        FwpEngine &e = engine();
        tt::SysvScopedLock g(e.lock);
        if (!e.find_session_locked(eng)) return FwpEngine::invalid_engine_err(eng);
        if (!e.engine_options[FWPM_ENGINE_MONITOR_IPSEC_CONNECTIONS_]) return FWP_E_CONNECTIONS_DISABLED_;
    }
    return wfp_ext_alloc_out(eh, 2);
}
static WINAPI DWORD tt_FwpmConnectionDestroyEnumHandle0(HANDLE eng, HANDLE eh)
{ if (!wfp_has_session(eng)) return eng ? ERROR_INVALID_HANDLE : FWP_E_NULL_POINTER_; return wfp_ext_free(eh, 2) ? 0 : FWP_E_INVALID_ENUMERATOR_; }
static WINAPI DWORD tt_FwpmConnectionEnum0(HANDLE eng, HANDLE eh, UINT32 req, void ***entries, UINT32 *num)
{ (void)req; return wfp_enum_empty(eng, eh, 2, entries, num); }
static WINAPI DWORD tt_FwpmConnectionGetById0(HANDLE eng, UINT64 id, void **out)
{ (void)id; if (!out || !tt_mem_writable(out, sizeof *out)) return FWP_E_NULL_POINTER_; *out = nullptr; return wfp_has_session(eng) ? FWP_E_NOT_FOUND_ : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwpmConnectionGetSecurityInfo0(HANDLE eng, UINT32 si, void **so, void **sg, void **dacl, void **sacl, void **sd)
{ return tt_FwpmEngineGetSecurityInfo0(eng, si, so, sg, dacl, sacl, sd); }
static WINAPI DWORD tt_FwpmConnectionSetSecurityInfo0(HANDLE eng, UINT32 si, void *so, void *sg, void *dacl, void *sacl)
{ (void)si; (void)so; (void)sg; (void)dacl; (void)sacl; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwpmConnectionSubscribe0(HANDLE eng, const void *sub, void *cb, void *ctx, HANDLE *out)
{ (void)sub; (void)cb; (void)ctx; if (!out || !tt_mem_writable(out, sizeof *out)) return FWP_E_NULL_POINTER_; *out = nullptr; if (!wfp_has_session(eng)) return wfp_ext_session_err(eng); return wfp_ext_alloc_out(out, 3); }
static WINAPI DWORD tt_FwpmConnectionUnsubscribe0(HANDLE eng, HANDLE sub)
{ if (!wfp_has_session(eng)) return wfp_ext_session_err(eng); return wfp_ext_free(sub, 3) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_FwpmConnectionPolicyAdd0(HANDLE eng, const void *pol, UINT32 ip_ver, UINT64 weight, UINT32 num_conds, const void *conds, void *sd)
{ (void)pol; (void)ip_ver; (void)weight; (void)num_conds; (void)conds; (void)sd; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwpmConnectionPolicyDeleteByKey0(HANDLE eng, const GUID *key)
{ (void)key; return wfp_has_session(eng) ? FWP_E_NOT_FOUND_ : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwpmDynamicKeywordSubscribe0(UINT32 flags, void *cb, void *ctx, HANDLE *sub)
{ (void)flags; (void)cb; (void)ctx; if (!sub || !tt_mem_writable(sub, sizeof *sub)) return FWP_E_NULL_POINTER_; return wfp_ext_alloc_out(sub, 4); }
static WINAPI DWORD tt_FwpmDynamicKeywordUnsubscribe0(HANDLE sub)
{ return wfp_ext_free(sub, 4) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_FwpmEngineSetOption1(HANDLE eng, UINT32 opt, const void *val, UINT32 flags)
{ (void)flags; return tt_FwpmEngineSetOption0(eng, opt, (const FWP_VALUE0_W *)val); }
static WINAPI DWORD tt_FwpmEventProviderFireNetEventEx0(HANDLE prov, const void *ev, const void *a3, UINT32 a4, void *a5)
{ (void)prov; (void)ev; (void)a3; (void)a4; (void)a5; return 0; }
static WINAPI DWORD tt_FwpmFilterCreatePreciseEnumHandle(HANDLE eng, const void *tmpl, HANDLE *eh)
{ return tt_FwpmFilterCreateEnumHandle0(eng, (const FWPM_FILTER_ENUM_TEMPLATE0_W *)tmpl, eh); }
static WINAPI DWORD tt_FwpmGetSidFromOnlineId0(const WCHAR *id, void **sid)
{ (void)id; if (!sid || !tt_mem_writable(sid, sizeof *sid)) return FWP_E_NULL_POINTER_; *sid = nullptr; return FWP_E_NOT_FOUND_; }
static WINAPI DWORD tt_FwpmIPsecS2STunnelAddConditions0(HANDLE eng, UINT64 id, UINT32 a3, const void *a4, UINT32 a5, const void *a6)
{ (void)id; (void)a3; (void)a4; (void)a5; (void)a6; return wfp_has_session(eng) ? ERROR_NOT_SUPPORTED : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwpmIPsecS2STunnelAddInterfaceToCompartment0(HANDLE eng, UINT32 comp, UINT64 *luid)
{ (void)comp; (void)luid; return wfp_has_session(eng) ? ERROR_NOT_SUPPORTED : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwpmIPsecS2STunnelGetInterfaceForCompartment0(HANDLE eng, UINT32 comp, UINT64 *luid)
{ (void)comp; if (luid && tt_mem_writable(luid, sizeof *luid)) *luid = 0; return wfp_has_session(eng) ? FWP_E_NOT_FOUND_ : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwpmIPsecS2STunnelRemoveConditions0(HANDLE eng, UINT64 id, UINT32 a3, const void *a4, UINT32 a5, const void *a6)
{ (void)id; (void)a3; (void)a4; (void)a5; (void)a6; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwpmIPsecS2STunnelRemoveInterfaceFromCompartment0(HANDLE eng, UINT32 comp)
{ (void)comp; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }
/* the later versions have another policy layout behind the same provider context, so only the common part is checked */
static WINAPI DWORD tt_FwpmIPsecTunnelAdd1(HANDLE eng, UINT32, const void *, const void *qm, UINT32 n, const void *conds, const GUID *, void *)
{
    FWPM_PROVIDER_CONTEXT0_W pc = {};
    if (n && !conds) return FWP_E_NULL_POINTER_;
    if (DWORD e = probe_read_struct((const FWPM_PROVIDER_CONTEXT0_W *)qm, pc)) return e;
    if (!pc.displayData.name) return FWP_E_NULL_DISPLAY_NAME_;
    FwpEngine &e = engine();
    tt::SysvScopedLock g(e.lock);
    SessionRec *s = nullptr;
    if (DWORD werr = e.check_writable_locked(eng, &s)) return werr;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_FwpmIPsecTunnelAdd2(HANDLE eng, UINT32 flags, const void *mm, const void *qm, UINT32 n, const void *conds, const GUID *key, void *sd)
{ return tt_FwpmIPsecTunnelAdd1(eng, flags, mm, qm, n, conds, key, sd); }
static WINAPI DWORD tt_FwpmIPsecTunnelAdd3(HANDLE eng, UINT32 flags, const void *mm, const void *qm, UINT32 n, const void *conds, const GUID *key, void *sd)
{ return tt_FwpmIPsecTunnelAdd1(eng, flags, mm, qm, n, conds, key, sd); }
static WINAPI DWORD tt_FwpmIPsecTunnelAddConditions0(HANDLE eng, UINT64 id, UINT32 n, const void *conds)
{ (void)id; (void)n; (void)conds; return wfp_has_session(eng) ? ERROR_NOT_SUPPORTED : wfp_ext_session_err(eng); }

/* ---- 3. FwpmNetEvent* / ProviderContext1..3 / SystemPorts / vSwitch (35) ---- */
static WINAPI DWORD tt_FwpmNetEventCreateEnumHandleEx(HANDLE eng, const void *tmpl, UINT32 flags, HANDLE *eh)
{ (void)flags; return tt_FwpmNetEventCreateEnumHandle0(eng, (const FWPM_NET_EVENT_ENUM_TEMPLATE0_W *)tmpl, eh); }
static WINAPI DWORD tt_FwpmNetEventEnum1(HANDLE eng, HANDLE eh, UINT32 req, void ***entries, UINT32 *num)
{ return tt_FwpmNetEventEnum0(eng, eh, req, entries, num); }
static WINAPI DWORD tt_FwpmNetEventEnum2(HANDLE eng, HANDLE eh, UINT32 req, void ***entries, UINT32 *num)
{ return tt_FwpmNetEventEnum0(eng, eh, req, entries, num); }
static WINAPI DWORD tt_FwpmNetEventEnum3(HANDLE eng, HANDLE eh, UINT32 req, void ***entries, UINT32 *num)
{ return tt_FwpmNetEventEnum0(eng, eh, req, entries, num); }
static WINAPI DWORD tt_FwpmNetEventEnum4(HANDLE eng, HANDLE eh, UINT32 req, void ***entries, UINT32 *num)
{ return tt_FwpmNetEventEnum0(eng, eh, req, entries, num); }
static WINAPI DWORD tt_FwpmNetEventEnum5(HANDLE eng, HANDLE eh, UINT32 req, void ***entries, UINT32 *num)
{ return tt_FwpmNetEventEnum0(eng, eh, req, entries, num); }
static WINAPI DWORD tt_FwpmNetEventSubscribe0(HANDLE eng, const void *sub, void *cb, void *ctx, HANDLE *out)
{ (void)sub; (void)cb; (void)ctx; if (!out || !tt_mem_writable(out, sizeof *out)) return FWP_E_NULL_POINTER_; *out = nullptr; if (!wfp_has_session(eng)) return wfp_ext_session_err(eng); return wfp_ext_alloc_out(out, 5); }
static WINAPI DWORD tt_FwpmNetEventSubscribe1(HANDLE eng, const void *sub, void *cb, void *ctx, HANDLE *out)
{ return tt_FwpmNetEventSubscribe0(eng, sub, cb, ctx, out); }
static WINAPI DWORD tt_FwpmNetEventSubscribe2(HANDLE eng, const void *sub, void *cb, void *ctx, HANDLE *out)
{ return tt_FwpmNetEventSubscribe0(eng, sub, cb, ctx, out); }
static WINAPI DWORD tt_FwpmNetEventSubscribe3(HANDLE eng, const void *sub, void *cb, void *ctx, HANDLE *out)
{ return tt_FwpmNetEventSubscribe0(eng, sub, cb, ctx, out); }
static WINAPI DWORD tt_FwpmNetEventSubscribe4(HANDLE eng, const void *sub, void *cb, void *ctx, HANDLE *out)
{ return tt_FwpmNetEventSubscribe0(eng, sub, cb, ctx, out); }
static WINAPI DWORD tt_FwpmNetEventSubscriptionsGet0(HANDLE eng, void ***entries, UINT32 *num)
{ if (!entries || !tt_mem_writable(entries, sizeof *entries) || !num || !tt_mem_writable(num, sizeof *num)) return FWP_E_NULL_POINTER_; *entries = nullptr; *num = 0; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwpmNetEventUnsubscribe0(HANDLE eng, HANDLE sub)
{ if (!wfp_has_session(eng)) return wfp_ext_session_err(eng); return wfp_ext_free(sub, 5) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_FwpmNetEventsLost0(HANDLE eng, UINT64 *lost)
{ if (lost && tt_mem_writable(lost, sizeof *lost)) *lost = 0; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwpmProcessNameResolutionEvent0(HANDLE eng, UINT32 flags, const void *a3, const void *a4)
{ (void)flags; (void)a3; (void)a4; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }

static WINAPI DWORD tt_FwpmProviderContextAdd1(HANDLE eng, const void *pc, void *sd, UINT64 *id)
{ return tt_FwpmProviderContextAdd0(eng, (const FWPM_PROVIDER_CONTEXT0_W *)pc, sd, id); }
static WINAPI DWORD tt_FwpmProviderContextAdd2(HANDLE eng, const void *pc, void *sd, UINT64 *id)
{ return tt_FwpmProviderContextAdd0(eng, (const FWPM_PROVIDER_CONTEXT0_W *)pc, sd, id); }
static WINAPI DWORD tt_FwpmProviderContextAdd3(HANDLE eng, const void *pc, void *sd, UINT64 *id)
{ return tt_FwpmProviderContextAdd0(eng, (const FWPM_PROVIDER_CONTEXT0_W *)pc, sd, id); }
static WINAPI DWORD tt_FwpmProviderContextEnum1(HANDLE eng, HANDLE eh, UINT32 req, void ***entries, UINT32 *num)
{ return tt_FwpmProviderContextEnum0(eng, eh, req, (FWPM_PROVIDER_CONTEXT0_W ***)entries, num); }
static WINAPI DWORD tt_FwpmProviderContextEnum2(HANDLE eng, HANDLE eh, UINT32 req, void ***entries, UINT32 *num)
{ return tt_FwpmProviderContextEnum0(eng, eh, req, (FWPM_PROVIDER_CONTEXT0_W ***)entries, num); }
static WINAPI DWORD tt_FwpmProviderContextEnum3(HANDLE eng, HANDLE eh, UINT32 req, void ***entries, UINT32 *num)
{ return tt_FwpmProviderContextEnum0(eng, eh, req, (FWPM_PROVIDER_CONTEXT0_W ***)entries, num); }
static WINAPI DWORD tt_FwpmProviderContextGetById1(HANDLE eng, UINT64 id, void **pc)
{ return tt_FwpmProviderContextGetById0(eng, id, (FWPM_PROVIDER_CONTEXT0_W **)pc); }
static WINAPI DWORD tt_FwpmProviderContextGetById2(HANDLE eng, UINT64 id, void **pc)
{ return tt_FwpmProviderContextGetById0(eng, id, (FWPM_PROVIDER_CONTEXT0_W **)pc); }
static WINAPI DWORD tt_FwpmProviderContextGetById3(HANDLE eng, UINT64 id, void **pc)
{ return tt_FwpmProviderContextGetById0(eng, id, (FWPM_PROVIDER_CONTEXT0_W **)pc); }
static WINAPI DWORD tt_FwpmProviderContextGetByKey1(HANDLE eng, const GUID *key, void **pc)
{ return tt_FwpmProviderContextGetByKey0(eng, key, (FWPM_PROVIDER_CONTEXT0_W **)pc); }
static WINAPI DWORD tt_FwpmProviderContextGetByKey2(HANDLE eng, const GUID *key, void **pc)
{ return tt_FwpmProviderContextGetByKey0(eng, key, (FWPM_PROVIDER_CONTEXT0_W **)pc); }
static WINAPI DWORD tt_FwpmProviderContextGetByKey3(HANDLE eng, const GUID *key, void **pc)
{ return tt_FwpmProviderContextGetByKey0(eng, key, (FWPM_PROVIDER_CONTEXT0_W **)pc); }

static WINAPI DWORD tt_FwpmSystemPortsGet0(HANDLE eng, void **ports)
{
    if (!ports || !tt_mem_writable(ports, sizeof *ports)) return FWP_E_NULL_POINTER_;
    *ports = nullptr;
    if (!wfp_has_session(eng)) return wfp_ext_session_err(eng);
    struct FwpmSysPorts0_ { UINT32 numTypes; void *types; };
    void *mem = fwp_alloc(sizeof(FwpmSysPorts0_));
    if (!mem) return ERROR_NOT_ENOUGH_MEMORY;
    memset(mem, 0, sizeof(FwpmSysPorts0_));
    *ports = mem;
    return 0;
}
static WINAPI DWORD tt_FwpmSystemPortsSubscribe0(HANDLE eng, void *r, void *cb, void *ctx, HANDLE *sub)
{ (void)r; (void)cb; (void)ctx; if (!sub || !tt_mem_writable(sub, sizeof *sub)) return FWP_E_NULL_POINTER_; *sub = nullptr; if (!wfp_has_session(eng)) return wfp_ext_session_err(eng); return wfp_ext_alloc_out(sub, 6); }
static WINAPI DWORD tt_FwpmSystemPortsUnsubscribe0(HANDLE eng, HANDLE sub)
{ if (!wfp_has_session(eng)) return wfp_ext_session_err(eng); return wfp_ext_free(sub, 6) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_FwpmvSwitchEventSubscribe0(HANDLE eng, const void *sub, void *cb, void *ctx, HANDLE *out)
{ (void)sub; (void)cb; (void)ctx; if (!out || !tt_mem_writable(out, sizeof *out)) return FWP_E_NULL_POINTER_; *out = nullptr; if (!wfp_has_session(eng)) return wfp_ext_session_err(eng); return wfp_ext_alloc_out(out, 7); }
static WINAPI DWORD tt_FwpmvSwitchEventUnsubscribe0(HANDLE eng, HANDLE sub)
{ if (!wfp_has_session(eng)) return wfp_ext_session_err(eng); return wfp_ext_free(sub, 7) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_FwpmvSwitchEventsGetSecurityInfo0(HANDLE eng, UINT32 si, void **so, void **sg, void **dacl, void **sacl, void **sd)
{ return tt_FwpmEngineGetSecurityInfo0(eng, si, so, sg, dacl, sacl, sd); }
static WINAPI DWORD tt_FwpmvSwitchEventsSetSecurityInfo0(HANDLE eng, UINT32 si, void *so, void *sg, void *dacl, void *sacl)
{ (void)si; (void)so; (void)sg; (void)dacl; (void)sacl; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }

/* ---- 4. Fwpp* / Fwps* / GetUnifiedTraceHandle (15) ---- */
static WINAPI DWORD tt_FwppConnectionGetByIPsecInfo(HANDLE eng, const void *a2, const void *a3, UINT32 a4, void **out)
{ (void)a2; (void)a3; (void)a4; if (out && tt_mem_writable(out, sizeof *out)) *out = nullptr; return wfp_has_session(eng) ? FWP_E_NOT_FOUND_ : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwppConnectionGetByS2STunnelId(HANDLE eng, UINT64 id, void **out)
{ (void)id; if (out && tt_mem_writable(out, sizeof *out)) *out = nullptr; return wfp_has_session(eng) ? FWP_E_NOT_FOUND_ : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwppConnectionGetS2STunnelId(HANDLE eng, UINT64 id, UINT64 *out)
{ (void)id; if (out && tt_mem_writable(out, sizeof *out)) *out = 0; return wfp_has_session(eng) ? FWP_E_NOT_FOUND_ : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwppGetMD5HashBytes(const BYTE *in, DWORD in_len, BYTE *out, DWORD out_len)
{
    if (!out || out_len < 16 || !tt_mem_writable(out, 16)) return ERROR_INVALID_PARAMETER;
    if (in_len && (!in || !tt_mem_readable(in, in_len))) return ERROR_INVALID_PARAMETER;
    memset(out, 0, 16);
    static void *s_fn;
    auto fn = (LONG (WINAPI *)(void *, void *, ULONG, BYTE *, ULONG, BYTE *, ULONG))tt_cached_builtin(&s_fn, "bcrypt", "BCryptHash");
    if (fn) {
        static void *s_oa;
        auto pOA = (LONG (WINAPI *)(void **, const WCHAR *, const WCHAR *, ULONG))tt_cached_builtin(&s_oa, "bcrypt", "BCryptOpenAlgorithmProvider");
        static void *s_ca;
        auto pCA = (LONG (WINAPI *)(void *, ULONG))tt_cached_builtin(&s_ca, "bcrypt", "BCryptCloseAlgorithmProvider");
        if (pOA && pCA) {
            void *alg = nullptr;
            static const WCHAR kMd5[] = { 'M','D','5',0 };
            if (pOA(&alg, kMd5, nullptr, 0) == 0 && alg) {
                fn(alg, nullptr, 0, (BYTE *)in, in_len, out, 16);
                pCA(alg, 0);
            }
        }
    }
    return 0;
}
static WINAPI DWORD tt_FwppIPsecSaContextCreate(HANDLE eng, const void *a2, const void *a3, UINT32 a4, UINT32 a5, void *a6, void *a7, UINT64 *id, void *a9)
{ (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a9; if (id && tt_mem_writable(id, sizeof *id)) *id = 0; return wfp_has_session(eng) ? ERROR_NOT_SUPPORTED : wfp_ext_session_err(eng); }

static WINAPI DWORD tt_FwpsAleEndpointCreateEnumHandle0(HANDLE eng, const void *tmpl, HANDLE *eh)
{ (void)tmpl; if (!eh || !tt_mem_writable(eh, sizeof *eh)) return FWP_E_NULL_POINTER_; *eh = nullptr; if (!wfp_has_session(eng)) return wfp_ext_session_err(eng); return wfp_ext_alloc_out(eh, 8); }
static WINAPI DWORD tt_FwpsAleEndpointDestroyEnumHandle0(HANDLE eng, HANDLE eh)
{ if (!wfp_has_session(eng)) return wfp_ext_session_err(eng); return wfp_ext_free(eh, 8) ? 0 : FWP_E_INVALID_ENUMERATOR_; }
static WINAPI DWORD tt_FwpsAleEndpointEnum0(HANDLE eng, HANDLE eh, UINT32 req, void ***entries, UINT32 *num)
{ (void)req; return wfp_enum_empty(eng, eh, 8, entries, num); }
static WINAPI DWORD tt_FwpsAleEndpointGetById0(HANDLE eng, UINT64 id, void **out)
{ (void)id; if (!out || !tt_mem_writable(out, sizeof *out)) return FWP_E_NULL_POINTER_; *out = nullptr; return wfp_has_session(eng) ? FWP_E_NOT_FOUND_ : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwpsAleEndpointGetSecurityInfo0(HANDLE eng, UINT32 si, void **so, void **sg, void **dacl, void **sacl, void **sd)
{ return tt_FwpmEngineGetSecurityInfo0(eng, si, so, sg, dacl, sacl, sd); }
static WINAPI DWORD tt_FwpsAleEndpointSetSecurityInfo0(HANDLE eng, UINT32 si, void *so, void *sg, void *dacl, void *sacl)
{ (void)si; (void)so; (void)sg; (void)dacl; (void)sacl; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwpsAleGetPortStatus0(HANDLE eng, UINT32 proto, UINT32 *status)
{ (void)proto; if (status && tt_mem_writable(status, sizeof *status)) *status = 0; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwpsQueryIPsecDosFWUsed0(HANDLE eng, UINT32 *used)
{ if (used && tt_mem_writable(used, sizeof *used)) *used = 0; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_FwpsQueryIPsecOffloadDone0(HANDLE eng, UINT32 *done)
{ if (done && tt_mem_writable(done, sizeof *done)) *done = 0; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }
static WINAPI ULONG64 tt_GetUnifiedTraceHandle(DWORD flags) { (void)flags; return 0; }

/* ---- 5. IPsec* / Ikeext* (37) ---- */
static WINAPI DWORD tt_IPsecDospGetSecurityInfo0(HANDLE eng, UINT32 si, void **so, void **sg, void **dacl, void **sacl, void **sd)
{ return tt_FwpmEngineGetSecurityInfo0(eng, si, so, sg, dacl, sacl, sd); }
static WINAPI DWORD tt_IPsecDospGetStatistics0(HANDLE eng, void **stats)
{ if (!stats || !tt_mem_writable(stats, sizeof *stats)) return FWP_E_NULL_POINTER_; *stats = nullptr; return wfp_has_session(eng) ? ERROR_NOT_SUPPORTED : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_IPsecDospSetSecurityInfo0(HANDLE eng, UINT32 si, void *so, void *sg, void *dacl, void *sacl)
{ (void)si; (void)so; (void)sg; (void)dacl; (void)sacl; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_IPsecDospStateCreateEnumHandle0(HANDLE eng, const void *tmpl, HANDLE *eh)
{ (void)tmpl; if (!eh || !tt_mem_writable(eh, sizeof *eh)) return FWP_E_NULL_POINTER_; *eh = nullptr; if (!wfp_has_session(eng)) return wfp_ext_session_err(eng); return wfp_ext_alloc_out(eh, 9); }
static WINAPI DWORD tt_IPsecDospStateDestroyEnumHandle0(HANDLE eng, HANDLE eh)
{ if (!wfp_has_session(eng)) return wfp_ext_session_err(eng); return wfp_ext_free(eh, 9) ? 0 : FWP_E_INVALID_ENUMERATOR_; }
static WINAPI DWORD tt_IPsecDospStateEnum0(HANDLE eng, HANDLE eh, UINT32 req, void ***entries, UINT32 *num)
{ (void)req; return wfp_enum_empty(eng, eh, 9, entries, num); }
static WINAPI DWORD tt_IPsecGetKeyFromDictator0(HANDLE eng, const void *a2, void *a3, void *a4)
{ (void)a2; (void)a3; (void)a4; return wfp_has_session(eng) ? ERROR_NOT_SUPPORTED : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_IPsecGetStatistics1(HANDLE eng, void *stats)
{
    constexpr size_t IPSEC_STATISTICS1_SZ = 216;
    if (!stats || !tt_mem_writable(stats, IPSEC_STATISTICS1_SZ)) return FWP_E_NULL_POINTER_;
    if (!wfp_has_session(eng)) return FwpEngine::invalid_engine_err(eng);
    memset(stats, 0, IPSEC_STATISTICS1_SZ);
    return 0;
}
static WINAPI DWORD tt_IPsecKeyDictationCheck0(HANDLE eng, const void *a2, const void *a3, UINT32 *a4)
{ (void)a2; (void)a3; if (a4 && tt_mem_writable(a4, sizeof *a4)) *a4 = 0; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_IPsecKeyManagerAddAndRegister0(HANDLE eng, const void *km, void *sd, HANDLE *out)
{ (void)km; (void)sd; if (!out || !tt_mem_writable(out, sizeof *out)) return FWP_E_NULL_POINTER_; return wfp_has_session(eng) ? ERROR_NOT_SUPPORTED : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_IPsecKeyManagerGetSecurityInfoByKey0(HANDLE eng, const GUID *key, UINT32 si, void **so, void **sg, void **dacl, void **sacl, void **sd)
{ (void)key; return tt_FwpmEngineGetSecurityInfo0(eng, si, so, sg, dacl, sacl, sd); }
static WINAPI DWORD tt_IPsecKeyManagerSetSecurityInfoByKey0(HANDLE eng, const GUID *key, UINT32 si, void *so, void *sg, void *dacl, void *sacl)
{ (void)key; (void)si; (void)so; (void)sg; (void)dacl; (void)sacl; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_IPsecKeyManagerUnregisterAndDelete0(HANDLE eng, HANDLE km)
{ (void)km; return wfp_has_session(eng) ? ERROR_INVALID_HANDLE : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_IPsecKeyManagersGet0(HANDLE eng, void ***entries, UINT32 *num)
{ if (!entries || !tt_mem_writable(entries, sizeof *entries) || !num || !tt_mem_writable(num, sizeof *num)) return FWP_E_NULL_POINTER_; *entries = nullptr; *num = 0; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_IPsecKeyModuleUpdateAcquire0(HANDLE eng, UINT64 id, const void *a3, UINT32 a4)
{ (void)id; (void)a3; (void)a4; return wfp_has_session(eng) ? ERROR_NOT_SUPPORTED : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_IPsecKeyNotification0(HANDLE eng, const void *a2, const void *a3)
{ (void)a2; (void)a3; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }

static WINAPI DWORD tt_IPsecSaContextAddInbound1(HANDLE eng, UINT64 id, const void *bundle)
{ return tt_IPsecSaContextAddInbound0(eng, id, (const IPSEC_SA_BUNDLE0_W *)bundle); }
static WINAPI DWORD tt_IPsecSaContextAddInboundAndTrackConnection(HANDLE eng, UINT64 id, const void *bundle, UINT32 a4, void *a5, void *a6)
{ (void)a4; (void)a5; (void)a6; return tt_IPsecSaContextAddInbound0(eng, id, (const IPSEC_SA_BUNDLE0_W *)bundle); }
static WINAPI DWORD tt_IPsecSaContextAddOutbound1(HANDLE eng, UINT64 id, const void *bundle)
{ return tt_IPsecSaContextAddOutbound0(eng, id, (const IPSEC_SA_BUNDLE0_W *)bundle); }
static WINAPI DWORD tt_IPsecSaContextAddOutboundAndTrackConnection(HANDLE eng, UINT64 id, const void *bundle, UINT32 a4, void *a5, void *a6)
{ (void)a4; (void)a5; (void)a6; return tt_IPsecSaContextAddOutbound0(eng, id, (const IPSEC_SA_BUNDLE0_W *)bundle); }
static WINAPI DWORD tt_IPsecSaContextCreate1(HANDLE eng, const void *tr, const void *virtual_if, UINT64 *in_flt, UINT64 *id)
{ if (virtual_if && !tt_mem_readable(virtual_if, 2 * sizeof(UINT64))) return FWP_E_INVALID_PARAMETER_; return tt_IPsecSaContextCreate0(eng, (const IPSEC_TRAFFIC0_W *)tr, in_flt, id); }
static WINAPI DWORD tt_IPsecSaContextEnum1(HANDLE eng, HANDLE eh, UINT32 req, void ***entries, UINT32 *num)
{
    (void)req;
    if (!entries || !tt_mem_writable(entries, sizeof *entries) || !num || !tt_mem_writable(num, sizeof *num))
        return FWP_E_NULL_POINTER_;
    *entries = nullptr;
    *num = 0;
    FwpEngine &e = engine();
    tt::SysvScopedLock g(e.lock);
    if (!e.find_session_locked(eng)) return FwpEngine::invalid_engine_err(eng);
    auto it = e.enums.find(eh);
    if (it == e.enums.end() || it->second.engine != eng || it->second.kind != ENUM_IPSEC_SA_CONTEXT)
        return FWP_E_INVALID_ENUMERATOR_;
    return 0;
}
static WINAPI DWORD tt_IPsecSaContextGetById1(HANDLE eng, UINT64 id, void **out)
{
    (void)id;
    if (!out || !tt_mem_writable(out, sizeof *out)) return FWP_E_NULL_POINTER_;
    *out = nullptr;
    return wfp_has_session(eng) ? FWP_E_NOT_FOUND_ : FwpEngine::invalid_engine_err(eng);
}
static WINAPI DWORD tt_IPsecSaContextGetSpi1(HANDLE eng, UINT64 id, const void *get_spi, UINT32 *spi)
{ return tt_IPsecSaContextGetSpi0(eng, id, get_spi, spi); }
static WINAPI DWORD tt_IPsecSaContextSetSpi0(HANDLE eng, UINT64 id, const void *get_spi, UINT32 spi)
{ (void)id; (void)get_spi; (void)spi; return wfp_has_session(eng) ? FWP_E_NOT_FOUND_ : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_IPsecSaContextSubscribe0(HANDLE eng, const void *sub, void *cb, void *ctx, HANDLE *out)
{ (void)sub; (void)cb; (void)ctx; if (!out || !tt_mem_writable(out, sizeof *out)) return FWP_E_NULL_POINTER_; *out = nullptr; if (!wfp_has_session(eng)) return wfp_ext_session_err(eng); return wfp_ext_alloc_out(out, 11); }
static WINAPI DWORD tt_IPsecSaContextSubscriptionsGet0(HANDLE eng, void ***entries, UINT32 *num)
{ if (!entries || !tt_mem_writable(entries, sizeof *entries) || !num || !tt_mem_writable(num, sizeof *num)) return FWP_E_NULL_POINTER_; *entries = nullptr; *num = 0; return wfp_has_session(eng) ? 0 : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_IPsecSaContextUnsubscribe0(HANDLE eng, HANDLE sub)
{ if (!wfp_has_session(eng)) return wfp_ext_session_err(eng); return wfp_ext_free(sub, 11) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_IPsecSaContextUpdate0(HANDLE eng, UINT64 id, const void *params)
{ (void)id; (void)params; return wfp_has_session(eng) ? FWP_E_NOT_FOUND_ : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_IPsecSaEnum1(HANDLE eng, HANDLE eh, UINT32 req, void ***entries, UINT32 *num)
{ return tt_IPsecSaEnum0(eng, eh, req, entries, num); }

static WINAPI DWORD tt_IkeextGetStatistics1(HANDLE eng, void *stats)
{
    constexpr size_t IKEEXT_STATISTICS1_SZ = 1660;
    if (!stats || !tt_mem_writable(stats, IKEEXT_STATISTICS1_SZ)) return FWP_E_NULL_POINTER_;
    if (!wfp_has_session(eng)) return FwpEngine::invalid_engine_err(eng);
    memset(stats, 0, IKEEXT_STATISTICS1_SZ);
    return 0;
}
static WINAPI DWORD tt_IkeextSaEnum1(HANDLE eng, HANDLE eh, UINT32 req, void ***entries, UINT32 *num)
{ return tt_IkeextSaEnum0(eng, eh, req, entries, num); }
static WINAPI DWORD tt_IkeextSaEnum2(HANDLE eng, HANDLE eh, UINT32 req, void ***entries, UINT32 *num)
{ return tt_IkeextSaEnum0(eng, eh, req, entries, num); }
static WINAPI DWORD tt_IkeextSaGetById1(HANDLE eng, UINT64 id, const GUID *sa_ctx, void **out)
{ (void)sa_ctx; return tt_IkeextSaGetById0(eng, id, out); }
static WINAPI DWORD tt_IkeextSaGetById2(HANDLE eng, UINT64 id, const GUID *sa_ctx, void **out)
{ (void)sa_ctx; return tt_IkeextSaGetById0(eng, id, out); }
static WINAPI DWORD tt_IkeextSaUpdateAdditionalAddressesByTunnelId0(HANDLE eng, UINT64 tid, UINT32 flags, const void *addrs, void *r5)
{ (void)tid; (void)flags; (void)addrs; (void)r5; return wfp_has_session(eng) ? ERROR_NOT_SUPPORTED : wfp_ext_session_err(eng); }
static WINAPI DWORD tt_IkeextSaUpdatePreferredAddressesByTunnelId0(HANDLE eng, UINT64 tid, UINT32 flags, const void *addrs, void *r5)
{ (void)tid; (void)flags; (void)addrs; (void)r5; return wfp_has_session(eng) ? ERROR_NOT_SUPPORTED : wfp_ext_session_err(eng); }

/* ---- 6. NamespaceCallout / WfpDP / WfpRIO* (18) ---- */
static WINAPI DWORD tt_NamespaceCallout(void *a1, void *a2, void *a3) { (void)a1; (void)a2; (void)a3; return 0; }
static WINAPI DWORD tt_WfpCreateDPConfigureHandle(HANDLE *h)
{ if (!h || !tt_mem_writable(h, sizeof *h)) return FWP_E_NULL_POINTER_; return wfp_ext_alloc_out(h, 12); }
static WINAPI DWORD tt_WfpCloseDPConfigureHandle(HANDLE h)
{ return wfp_ext_free(h, 12) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_WfpConfigureDPSecurityDescriptor(HANDLE h, UINT32 si, const void *sd)
{ (void)si; (void)sd; return wfp_ext_valid(h, 12) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_WfpRIOCreateChannel(void *a1, UINT32 a2, HANDLE *ch)
{ (void)a1; (void)a2; if (!ch || !tt_mem_writable(ch, sizeof *ch)) return FWP_E_NULL_POINTER_; return wfp_ext_alloc_out(ch, 13); }
static WINAPI DWORD tt_WfpRIOChannelClose(HANDLE ch)
{ return wfp_ext_free(ch, 13) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_WfpRIOCreateCompletionQueue(HANDLE ch, UINT32 sz, const void *notif, HANDLE *cq)
{ (void)sz; (void)notif; if (!cq || !tt_mem_writable(cq, sizeof *cq)) return FWP_E_NULL_POINTER_; *cq = nullptr; if (!wfp_ext_valid(ch, 13)) return ERROR_INVALID_HANDLE; return wfp_ext_alloc_out(cq, 14); }
static WINAPI DWORD tt_WfpRIOCloseCompletionQueue(HANDLE ch, HANDLE cq)
{ if (!wfp_ext_valid(ch, 13)) return ERROR_INVALID_HANDLE; return wfp_ext_free(cq, 14) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_WfpRIOCreateRequestQueue(HANDLE ch, UINT32 a2, UINT32 a3, UINT32 a4, UINT32 a5, HANDLE a6, HANDLE a7, void *a8, HANDLE *rq)
{ (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; if (!rq || !tt_mem_writable(rq, sizeof *rq)) return FWP_E_NULL_POINTER_; *rq = nullptr; if (!wfp_ext_valid(ch, 13)) return ERROR_INVALID_HANDLE; return wfp_ext_alloc_out(rq, 15); }
static WINAPI DWORD tt_WfpRIOCleanupRequestQueue(HANDLE ch, HANDLE rq)
{ if (!wfp_ext_valid(ch, 13)) return ERROR_INVALID_HANDLE; return wfp_ext_free(rq, 15) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_WfpRIORegisterBuffer(HANDLE ch, void *buf, UINT32 len, HANDLE *id)
{ (void)buf; (void)len; if (!id || !tt_mem_writable(id, sizeof *id)) return FWP_E_NULL_POINTER_; *id = nullptr; if (!wfp_ext_valid(ch, 13)) return ERROR_INVALID_HANDLE; return wfp_ext_alloc_out(id, 16); }
static WINAPI DWORD tt_WfpRIODeregisterBuffer(HANDLE ch, HANDLE id, UINT32 flags)
{ (void)flags; if (!wfp_ext_valid(ch, 13)) return ERROR_INVALID_HANDLE; return wfp_ext_free(id, 16) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_WFPRIODequeueCompletion(HANDLE cq, void *results, UINT32 max_res)
{ (void)cq; (void)results; (void)max_res; return 0; }
static WINAPI DWORD tt_WfpRIOIndicateActivityThreshold(HANDLE ch, UINT32 thresh) { (void)thresh; return wfp_ext_valid(ch, 13) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_WfpRIONotify(HANDLE ch, HANDLE cq) { (void)cq; return wfp_ext_valid(ch, 13) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_WfpRIOReceive(HANDLE rq, const void *a2, UINT32 a3, const void *a4, const void *a5, UINT32 a6, void *a7)
{ (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; return wfp_ext_valid(rq, 15) ? ERROR_NOT_SUPPORTED : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_WfpRIOSend(HANDLE rq, const void *a2, UINT32 a3, const void *a4, const void *a5, UINT32 a6, void *a7)
{ (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; return wfp_ext_valid(rq, 15) ? ERROR_NOT_SUPPORTED : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_WfpRIOResume(HANDLE ch) { return wfp_ext_valid(ch, 13) ? 0 : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_WfpRIOSuspend(HANDLE ch) { return wfp_ext_valid(ch, 13) ? 0 : ERROR_INVALID_HANDLE; }

} // extern "C"

TT_EXPORTS("fwpuclnt", fwpuclnt,
    /* Win11 / Server 2025 completion (145) */
    TT_X(FwpiExpandCriteria0), TT_X(FwpiFreeCriteria0),
    TT_X(FwpiVpnTriggerAddAppSids), TT_X(FwpiVpnTriggerAddFilePaths), TT_X(FwpiVpnTriggerAddSecurityDescriptor),
    TT_X(FwpiVpnTriggerConfigureParameters), TT_X(FwpiVpnTriggerEventSubscribe0), TT_X(FwpiVpnTriggerEventUnsubscribe0),
    TT_X(FwpiVpnTriggerInitializeNrptTriggering), TT_X(FwpiVpnTriggerRemoveAppSids), TT_X(FwpiVpnTriggerRemoveFilePaths),
    TT_X(FwpiVpnTriggerRemoveSecurityDescriptor), TT_X(FwpiVpnTriggerResetNrptTriggering),
    TT_X(FwpiVpnTriggerSetStateDisconnected), TT_X(FwpiVpnTriggerUninitializeNrptTriggering),
    TT_X(FwpmConnectionCreateEnumHandle0), TT_X(FwpmConnectionDestroyEnumHandle0), TT_X(FwpmConnectionEnum0),
    TT_X(FwpmConnectionGetById0), TT_X(FwpmConnectionGetSecurityInfo0), TT_X(FwpmConnectionSetSecurityInfo0),
    TT_X(FwpmConnectionSubscribe0), TT_X(FwpmConnectionUnsubscribe0),
    TT_X(FwpmConnectionPolicyAdd0), TT_X(FwpmConnectionPolicyDeleteByKey0),
    TT_X(FwpmDynamicKeywordSubscribe0), TT_X(FwpmDynamicKeywordUnsubscribe0),
    TT_X(FwpmEngineSetOption1), TT_X(FwpmEventProviderFireNetEventEx0),
    TT_X(FwpmFilterCreatePreciseEnumHandle), TT_X(FwpmGetSidFromOnlineId0),
    TT_X(FwpmIPsecS2STunnelAddConditions0), TT_X(FwpmIPsecS2STunnelAddInterfaceToCompartment0),
    TT_X(FwpmIPsecS2STunnelGetInterfaceForCompartment0), TT_X(FwpmIPsecS2STunnelRemoveConditions0),
    TT_X(FwpmIPsecS2STunnelRemoveInterfaceFromCompartment0),
    TT_X(FwpmIPsecTunnelAdd1), TT_X(FwpmIPsecTunnelAdd2), TT_X(FwpmIPsecTunnelAdd3), TT_X(FwpmIPsecTunnelAddConditions0),
    TT_X(FwpmNetEventCreateEnumHandleEx),
    TT_X(FwpmNetEventEnum1), TT_X(FwpmNetEventEnum2), TT_X(FwpmNetEventEnum3), TT_X(FwpmNetEventEnum4), TT_X(FwpmNetEventEnum5),
    TT_X(FwpmNetEventSubscribe0), TT_X(FwpmNetEventSubscribe1), TT_X(FwpmNetEventSubscribe2),
    TT_X(FwpmNetEventSubscribe3), TT_X(FwpmNetEventSubscribe4),
    TT_X(FwpmNetEventSubscriptionsGet0), TT_X(FwpmNetEventUnsubscribe0), TT_X(FwpmNetEventsLost0),
    TT_X(FwpmProcessNameResolutionEvent0),
    TT_X(FwpmProviderContextAdd1), TT_X(FwpmProviderContextAdd2), TT_X(FwpmProviderContextAdd3),
    TT_X(FwpmProviderContextEnum1), TT_X(FwpmProviderContextEnum2), TT_X(FwpmProviderContextEnum3),
    TT_X(FwpmProviderContextGetById1), TT_X(FwpmProviderContextGetById2), TT_X(FwpmProviderContextGetById3),
    TT_X(FwpmProviderContextGetByKey1), TT_X(FwpmProviderContextGetByKey2), TT_X(FwpmProviderContextGetByKey3),
    TT_X(FwpmSystemPortsGet0), TT_X(FwpmSystemPortsSubscribe0), TT_X(FwpmSystemPortsUnsubscribe0),
    TT_X(FwpmvSwitchEventSubscribe0), TT_X(FwpmvSwitchEventUnsubscribe0),
    TT_X(FwpmvSwitchEventsGetSecurityInfo0), TT_X(FwpmvSwitchEventsSetSecurityInfo0),
    TT_X(FwppConnectionGetByIPsecInfo), TT_X(FwppConnectionGetByS2STunnelId), TT_X(FwppConnectionGetS2STunnelId),
    TT_X(FwppGetMD5HashBytes), TT_X(FwppIPsecSaContextCreate),
    TT_X(FwpsAleEndpointCreateEnumHandle0), TT_X(FwpsAleEndpointDestroyEnumHandle0), TT_X(FwpsAleEndpointEnum0),
    TT_X(FwpsAleEndpointGetById0), TT_X(FwpsAleEndpointGetSecurityInfo0), TT_X(FwpsAleEndpointSetSecurityInfo0),
    TT_X(FwpsAleGetPortStatus0), TT_X(FwpsQueryIPsecDosFWUsed0), TT_X(FwpsQueryIPsecOffloadDone0),
    TT_X(GetUnifiedTraceHandle),
    TT_X(IPsecDospGetSecurityInfo0), TT_X(IPsecDospGetStatistics0), TT_X(IPsecDospSetSecurityInfo0),
    TT_X(IPsecDospStateCreateEnumHandle0), TT_X(IPsecDospStateDestroyEnumHandle0), TT_X(IPsecDospStateEnum0),
    TT_X(IPsecGetKeyFromDictator0), TT_X(IPsecGetStatistics1), TT_X(IPsecKeyDictationCheck0),
    TT_X(IPsecKeyManagerAddAndRegister0), TT_X(IPsecKeyManagerGetSecurityInfoByKey0),
    TT_X(IPsecKeyManagerSetSecurityInfoByKey0), TT_X(IPsecKeyManagerUnregisterAndDelete0),
    TT_X(IPsecKeyManagersGet0), TT_X(IPsecKeyModuleUpdateAcquire0), TT_X(IPsecKeyNotification0),
    TT_X(IPsecSaContextAddInbound1), TT_X(IPsecSaContextAddInboundAndTrackConnection),
    TT_X(IPsecSaContextAddOutbound1), TT_X(IPsecSaContextAddOutboundAndTrackConnection),
    TT_X(IPsecSaContextCreate1), TT_X(IPsecSaContextEnum1), TT_X(IPsecSaContextGetById1),
    TT_X(IPsecSaContextGetSpi1), TT_X(IPsecSaContextSetSpi0),
    TT_X(IPsecSaContextSubscribe0), TT_X(IPsecSaContextSubscriptionsGet0), TT_X(IPsecSaContextUnsubscribe0),
    TT_X(IPsecSaContextUpdate0), TT_X(IPsecSaEnum1),
    TT_X(IkeextGetStatistics1), TT_X(IkeextSaEnum1), TT_X(IkeextSaEnum2),
    TT_X(IkeextSaGetById1), TT_X(IkeextSaGetById2),
    TT_X(IkeextSaUpdateAdditionalAddressesByTunnelId0), TT_X(IkeextSaUpdatePreferredAddressesByTunnelId0),
    TT_X(NamespaceCallout), TT_X(WFPRIODequeueCompletion),
    TT_X(WfpCloseDPConfigureHandle), TT_X(WfpConfigureDPSecurityDescriptor), TT_X(WfpCreateDPConfigureHandle),
    TT_X(WfpRIOChannelClose), TT_X(WfpRIOCleanupRequestQueue), TT_X(WfpRIOCloseCompletionQueue),
    TT_X(WfpRIOCreateChannel), TT_X(WfpRIOCreateCompletionQueue), TT_X(WfpRIOCreateRequestQueue),
    TT_X(WfpRIODeregisterBuffer), TT_X(WfpRIOIndicateActivityThreshold), TT_X(WfpRIONotify),
    TT_X(WfpRIOReceive), TT_X(WfpRIORegisterBuffer), TT_X(WfpRIOResume), TT_X(WfpRIOSend), TT_X(WfpRIOSuspend),
    TT_X(FwpmEngineOpen0),
    TT_X(FwpmEngineClose0),
    TT_X(FwpmFreeMemory0),
    TT_X(FwpmEngineGetOption0),
    TT_X(FwpmEngineSetOption0),
    TT_X(FwpmEngineGetSecurityInfo0),
    TT_X(FwpmEngineSetSecurityInfo0),
    TT_X(FwpmNetEventsGetSecurityInfo0),
    TT_X(FwpmNetEventsSetSecurityInfo0),
    TT_X(FwpmTransactionBegin0),
    TT_X(FwpmTransactionCommit0),
    TT_X(FwpmTransactionAbort0),
    TT_X(FwpmSubLayerAdd0),
    TT_X(FwpmSubLayerDeleteByKey0),
    TT_X(FwpmSubLayerGetByKey0),
    TT_X(FwpmSubLayerCreateEnumHandle0),
    TT_X(FwpmSubLayerEnum0),
    TT_X(FwpmSubLayerDestroyEnumHandle0),
    TT_X(FwpmSubLayerGetSecurityInfoByKey0),
    TT_X(FwpmSubLayerSetSecurityInfoByKey0),
    TT_X(FwpmSubLayerSubscribeChanges0),
    TT_X(FwpmSubLayerUnsubscribeChanges0),
    TT_X(FwpmSubLayerSubscriptionsGet0),
    TT_X(FwpmFilterAdd0),
    TT_X(FwpmFilterDeleteById0),
    TT_X(FwpmFilterDeleteByKey0),
    TT_X(FwpmFilterGetById0),
    TT_X(FwpmFilterGetByKey0),
    TT_X(FwpmFilterCreateEnumHandle0),
    TT_X(FwpmFilterEnum0),
    TT_X(FwpmFilterDestroyEnumHandle0),
    TT_X(FwpmFilterGetSecurityInfoByKey0),
    TT_X(FwpmFilterSetSecurityInfoByKey0),
    TT_X(FwpmFilterSubscribeChanges0),
    TT_X(FwpmFilterUnsubscribeChanges0),
    TT_X(FwpmFilterSubscriptionsGet0),
    TT_X(FwpmProviderAdd0),
    TT_X(FwpmProviderDeleteByKey0),
    TT_X(FwpmProviderGetByKey0),
    TT_X(FwpmProviderCreateEnumHandle0),
    TT_X(FwpmProviderEnum0),
    TT_X(FwpmProviderDestroyEnumHandle0),
    TT_X(FwpmProviderGetSecurityInfoByKey0),
    TT_X(FwpmProviderSetSecurityInfoByKey0),
    TT_X(FwpmProviderSubscribeChanges0),
    TT_X(FwpmProviderUnsubscribeChanges0),
    TT_X(FwpmProviderSubscriptionsGet0),
    TT_X(FwpmProviderContextAdd0),
    TT_X(FwpmProviderContextDeleteById0),
    TT_X(FwpmProviderContextDeleteByKey0),
    TT_X(FwpmProviderContextGetById0),
    TT_X(FwpmProviderContextGetByKey0),
    TT_X(FwpmProviderContextCreateEnumHandle0),
    TT_X(FwpmProviderContextEnum0),
    TT_X(FwpmProviderContextDestroyEnumHandle0),
    TT_X(FwpmProviderContextGetSecurityInfoByKey0),
    TT_X(FwpmProviderContextSetSecurityInfoByKey0),
    TT_X(FwpmProviderContextSubscribeChanges0),
    TT_X(FwpmProviderContextUnsubscribeChanges0),
    TT_X(FwpmProviderContextSubscriptionsGet0),
    TT_X(FwpmLayerGetByKey0),
    TT_X(FwpmLayerGetById0),
    TT_X(FwpmLayerCreateEnumHandle0),
    TT_X(FwpmLayerEnum0),
    TT_X(FwpmLayerDestroyEnumHandle0),
    TT_X(FwpmLayerGetSecurityInfoByKey0),
    TT_X(FwpmLayerSetSecurityInfoByKey0),
    TT_X(FwpmCalloutAdd0),
    TT_X(FwpmCalloutDeleteById0),
    TT_X(FwpmCalloutDeleteByKey0),
    TT_X(FwpmCalloutGetById0),
    TT_X(FwpmCalloutGetByKey0),
    TT_X(FwpmCalloutCreateEnumHandle0),
    TT_X(FwpmCalloutEnum0),
    TT_X(FwpmCalloutDestroyEnumHandle0),
    TT_X(FwpmCalloutGetSecurityInfoByKey0),
    TT_X(FwpmCalloutSetSecurityInfoByKey0),
    TT_X(FwpmCalloutSubscribeChanges0),
    TT_X(FwpmCalloutUnsubscribeChanges0),
    TT_X(FwpmCalloutSubscriptionsGet0),
    TT_X(FwpmSessionCreateEnumHandle0),
    TT_X(FwpmSessionEnum0),
    TT_X(FwpmSessionDestroyEnumHandle0),
    TT_X(FwpmNetEventCreateEnumHandle0),
    TT_X(FwpmNetEventEnum0),
    TT_X(FwpmNetEventDestroyEnumHandle0),
    TT_X(FwpmIPsecTunnelAdd0),
    TT_X(FwpmIPsecTunnelDeleteByKey0),
    TT_X(FwpmDiagnoseNetFailure0),
    TT_X(FwpmEventProviderCreate0),
    TT_X(FwpmEventProviderDestroy0),
    TT_X(FwpmEventProviderFireNetEvent0),
    TT_X(FwpmEventProviderIsNetEventTypeEnabled0),
    TT_X(FwpmTraceRestoreDefaults0),
    TT_X(FwpsOpenToken0),
    TT_X(FwpsFreeMemory0),
    TT_X(FwpsClassifyUser0),
    TT_X(FwpsAleExplicitCredentialsQuery0),
    TT_X(FwpsGetInProcReplicaOffset0),
    TT_X(FwpsLayerCreateInProcReplica0),
    TT_X(FwpsLayerReleaseInProcReplica0),
    TT_X(IPsecGetStatistics0),
    TT_X(IPsecKeyModuleAdd0),
    TT_X(IPsecKeyModuleCompleteAcquire0),
    TT_X(IPsecKeyModuleDelete0),
    TT_X(IPsecSaContextCreate0),
    TT_X(IPsecSaContextAddInbound0),
    TT_X(IPsecSaContextAddOutbound0),
    TT_X(IPsecSaContextDeleteById0),
    TT_X(IPsecSaContextExpire0),
    TT_X(IPsecSaContextGetById0),
    TT_X(IPsecSaContextGetSpi0),
    TT_X(IPsecSaContextCreateEnumHandle0),
    TT_X(IPsecSaContextEnum0),
    TT_X(IPsecSaContextDestroyEnumHandle0),
    TT_X(IPsecSaCreateEnumHandle0),
    TT_X(IPsecSaEnum0),
    TT_X(IPsecSaDestroyEnumHandle0),
    TT_X(IPsecSaDbGetSecurityInfo0),
    TT_X(IPsecSaDbSetSecurityInfo0),
    TT_X(IPsecSaInitiateAsync0),
    TT_X(IkeextGetConfigParameters0),
    TT_X(IkeextSetConfigParameters0),
    TT_X(IkeextGetStatistics0),
    TT_X(IkeextSaCreateEnumHandle0),
    TT_X(IkeextSaEnum0),
    TT_X(IkeextSaDestroyEnumHandle0),
    TT_X(IkeextSaGetById0),
    TT_X(IkeextSaDeleteById0),
    TT_X(IkeextSaDbGetSecurityInfo0),
    TT_X(IkeextSaDbSetSecurityInfo0),
    TT_X(WSASetSocketSecurity),
    TT_X(WSAQuerySocketSecurity),
    TT_X(WSASetSocketPeerTargetName),
    TT_X(WSADeleteSocketPeerTargetName),
    TT_X(WSAImpersonateSocketPeer),
    TT_X(WSARevertImpersonation),
    TT_X(WfpClearIpsecProposal),
    TT_X(WfpFillIkeProposal),
    TT_X(WfpFillIpsecProposal),
    TT_X(WfpFilterListDestroy),
    TT_X(WfpFilterListIpsecTransportV4Create),
    TT_X(WfpFilterListIpsecTransportV6Create),
    TT_X(WfpGetV4TransportSaSelectors),
    TT_X(wfpdiagW),
    TT_X(FwpmGetAppIdFromFileName0))
