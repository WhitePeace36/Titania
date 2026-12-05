/*
 * Windows Filtering Platform (WFP) management API (fwpuclnt.dll): engine sessions, transactions,
 * dynamic-session auto-cleanup, providers, sublayers, built-in layers, callouts, filters,
 * enumerators, FwpmGetAppIdFromFileName0, and FwpmFreeMemory0.
 *
 * All WFP state is maintained strictly in-process (never touches Linux host firewall / netfilter).
 * Every structure returned to callers is packed into a single flat arena allocation so one
 * FwpmFreeMemory0() releases the entire deep graph cleanly and safely.
 */
#include "titania.h"
#include "com.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <algorithm>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using UINT8  = uint8_t;
using UINT16 = uint16_t;
using INT8   = int8_t;
using INT16  = int16_t;
using INT32  = int32_t;
using INT64  = int64_t;

namespace {

/* ---- WFP error codes (winerror.h) ---- */
constexpr DWORD FWP_E_CALLOUT_NOT_FOUND_      = 0x80320001u;
constexpr DWORD FWP_E_FILTER_NOT_FOUND_       = 0x80320003u;
constexpr DWORD FWP_E_LAYER_NOT_FOUND_        = 0x80320004u;
constexpr DWORD FWP_E_PROVIDER_NOT_FOUND_     = 0x80320005u;
constexpr DWORD FWP_E_SUBLAYER_NOT_FOUND_     = 0x80320007u;
constexpr DWORD FWP_E_NOT_FOUND_              = 0x80320008u;
constexpr DWORD FWP_E_ALREADY_EXISTS_         = 0x80320009u;
constexpr DWORD FWP_E_IN_USE_                 = 0x8032000Au;
constexpr DWORD FWP_E_NO_TXN_IN_PROGRESS_     = 0x8032000Du;
constexpr DWORD FWP_E_TXN_IN_PROGRESS_        = 0x8032000Eu;
constexpr DWORD FWP_E_INCOMPATIBLE_TXN_       = 0x80320011u;
constexpr DWORD FWP_E_LIFETIME_MISMATCH_      = 0x80320016u;
constexpr DWORD FWP_E_BUILTIN_OBJECT_         = 0x80320017u;
constexpr DWORD FWP_E_NULL_POINTER_           = 0x8032001Cu;
constexpr DWORD FWP_E_INVALID_ENUMERATOR_     = 0x8032001Du;
constexpr DWORD FWP_E_INVALID_FLAGS_          = 0x8032001Eu;
constexpr DWORD FWP_E_NULL_DISPLAY_NAME_      = 0x80320023u;
constexpr DWORD FWP_E_INVALID_ACTION_TYPE_    = 0x80320024u;
constexpr DWORD FWP_E_INVALID_WEIGHT_         = 0x80320025u;
constexpr DWORD FWP_E_INVALID_PARAMETER_      = 0x80320035u;
constexpr DWORD RPC_S_SERVER_UNAVAILABLE_     = 1722u;

/* ---- WFP flags & constants ---- */
constexpr UINT32 FWPM_SESSION_FLAG_DYNAMIC_      = 0x00000001u;
constexpr UINT32 FWPM_TXN_READ_ONLY_             = 0x00000001u;
constexpr UINT16 FWPM_SUBLAYER_FLAG_PERSISTENT_  = 0x0001u;
constexpr UINT32 FWPM_PROVIDER_FLAG_PERSISTENT_  = 0x00000001u;
constexpr UINT32 FWPM_CALLOUT_FLAG_PERSISTENT_   = 0x00010000u;
constexpr UINT32 FWPM_FILTER_FLAG_PERSISTENT_    = 0x00000001u;
constexpr UINT32 FWPM_FILTER_FLAG_DISABLED_      = 0x00000020u;
constexpr UINT32 FWPM_LAYER_FLAG_KERNEL_         = 0x00000001u;
constexpr UINT32 FWPM_LAYER_FLAG_BUILTIN_        = 0x00000002u;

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
        INT64 *int64;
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
        INT64 *int64;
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
    if (getrandom(&g, sizeof g, 0) != (ssize_t)sizeof g) {
        uint64_t a = seq * 0x9E3779B97F4A7C15ULL ^ 0x517CC1B727220A95ULL;
        uint64_t b = (seq + 1) * 0xBF58476D1CE4E5B9ULL;
        memcpy(&g, &a, 8);
        memcpy((uint8_t *)&g + 8, &b, 8);
    }
    g.d3 = (WORD)((g.d3 & 0x0FFFu) | 0x4000u);
    g.d4[0] = (BYTE)((g.d4[0] & 0x3Fu) | 0x80u);
    return g;
}

template <class F> F kapi(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }

/* ---- Flat arena allocator tracked for safe FwpmFreeMemory0 ---- */
struct AllocTracker {
    std::mutex lock;
    std::unordered_set<void *> live;
};

AllocTracker &alloc_tracker()
{
    static AllocTracker *t = new AllocTracker();
    return *t;
}

void *fwp_alloc(size_t sz)
{
    size_t actual = sz ? sz : 16;
    void *p = calloc(1, actual);
    if (!p) return nullptr;
    AllocTracker &t = alloc_tracker();
    std::lock_guard<std::mutex> g(t.lock);
    t.live.insert(p);
    return p;
}

void fwp_free(void *p)
{
    if (!p) return;
    bool owned = false;
    {
        AllocTracker &t = alloc_tracker();
        std::lock_guard<std::mutex> g(t.lock);
        auto it = t.live.find(p);
        if (it != t.live.end()) { t.live.erase(it); owned = true; }
    }
    if (owned) free(p);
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
        memcpy(&dst.scalar, src.uint64, 8);
        return true;
    case FWP_BYTE_ARRAY6_TYPE_:
        if (!src.byteArray6) { err = FWP_E_NULL_POINTER_; return false; }
        dst.bytes.assign(src.byteArray6->byteArray6, src.byteArray6->byteArray6 + 6);
        return true;
    case FWP_BYTE_ARRAY16_TYPE_:
        if (!src.byteArray16) { err = FWP_E_NULL_POINTER_; return false; }
        dst.bytes.assign(src.byteArray16->byteArray16, src.byteArray16->byteArray16 + 16);
        return true;
    case FWP_BYTE_BLOB_TYPE_:
    case FWP_SECURITY_DESCRIPTOR_TYPE_:
    case FWP_TOKEN_ACCESS_INFO_TYPE_: {
        const FWP_BYTE_BLOB_W *bl = src.byteBlob;
        if (!bl) { err = FWP_E_NULL_POINTER_; return false; }
        if (bl->size > 0 && !bl->data) { err = FWP_E_NULL_POINTER_; return false; }
        if (bl->size > 16 * 1024 * 1024) { err = FWP_E_INVALID_PARAMETER_; return false; }
        if (bl->size > 0) dst.bytes.assign(bl->data, bl->data + bl->size);
        return true;
    }
    case FWP_UNICODE_STRING_TYPE_:
        if (!src.unicodeString) { err = FWP_E_NULL_POINTER_; return false; }
        dst.has_str = true;
        dst.str.assign((const char16_t *)src.unicodeString, tt_wcslen(src.unicodeString));
        return true;
    case FWP_SID_: {
        if (!src.sid) { err = FWP_E_NULL_POINTER_; return false; }
        const uint8_t *s = (const uint8_t *)src.sid;
        if (s[0] != 1 || s[1] > 15) { err = FWP_E_INVALID_PARAMETER_; return false; }
        size_t sz = 8 + (size_t)s[1] * 4;
        dst.bytes.assign(s, s + sz);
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
        if (!src.v4AddrMask) { err = FWP_E_NULL_POINTER_; return false; }
        dst = ValueRec{};
        dst.type = FWP_V4_ADDR_MASK_;
        dst.bytes.resize(sizeof(FWP_V4_ADDR_AND_MASK_W));
        memcpy(dst.bytes.data(), src.v4AddrMask, sizeof(FWP_V4_ADDR_AND_MASK_W));
        return true;
    }
    if (src.type == FWP_V6_ADDR_MASK_) {
        if (!src.v6AddrMask) { err = FWP_E_NULL_POINTER_; return false; }
        if (src.v6AddrMask->prefixLength > 128) { err = FWP_E_INVALID_PARAMETER_; return false; }
        dst = ValueRec{};
        dst.type = FWP_V6_ADDR_MASK_;
        dst.bytes.resize(sizeof(FWP_V6_ADDR_AND_MASK_W));
        memcpy(dst.bytes.data(), src.v6AddrMask, sizeof(FWP_V6_ADDR_AND_MASK_W));
        return true;
    }
    if (src.type == FWP_RANGE_TYPE_) {
        if (!src.rangeValue) { err = FWP_E_NULL_POINTER_; return false; }
        ValueRec lo, hi;
        if (!copy_simple_value_in(src.rangeValue->valueLow, lo, err)) return false;
        if (!copy_simple_value_in(src.rangeValue->valueHigh, hi, err)) return false;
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
    HANDLE owner_session = nullptr;
};

struct LayerRec {
    GUID key = {};
    std::u16string name, desc;
    UINT32 flags = FWPM_LAYER_FLAG_KERNEL_ | FWPM_LAYER_FLAG_BUILTIN_;
    GUID default_sublayer = FWPM_SUBLAYER_UNIVERSAL_GUID;
    UINT16 layer_id = 0;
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
};

enum EnumKind {
    ENUM_SUBLAYER,
    ENUM_FILTER,
    ENUM_PROVIDER,
    ENUM_LAYER,
    ENUM_CALLOUT,
    ENUM_SESSION,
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
};

struct FwpEngine {
    std::mutex lock;
    uintptr_t next_handle = 0x10000;
    uint64_t next_filter_id = 1;
    UINT32 next_callout_id = 1;
    uint64_t guid_seq = 1;
    std::unordered_map<HANDLE, SessionRec> sessions;
    /* Committed state lives in `db`. The one write transaction (`active_write_txn`) works on `txn_staging`, a copy
     * taken at FwpmTransactionBegin0: other sessions keep reading the committed `db` (no dirty reads), Commit
     * moves the staging copy into `db`, Abort simply drops it (`db` is never rolled back to a stale copy). */
    DbSnapshot txn_staging;
    HANDLE active_write_txn = nullptr;
    std::unordered_map<HANDLE, EnumRec> enums;
    DbSnapshot db;
    std::vector<LayerRec> layers;

    FwpEngine()
    {
        /* Built-in universal sublayer */
        SubLayerRec univ;
        univ.key = FWPM_SUBLAYER_UNIVERSAL_GUID;
        univ.has_name = true;
        univ.name = u"Universal";
        univ.has_desc = true;
        univ.desc = u"Universal sublayer";
        univ.weight = 0;
        univ.builtin = true;
        db.sublayers.push_back(std::move(univ));

        /* Built-in standard WFP layers */
        auto add_layer = [&](const GUID &g, UINT16 id, const char16_t *nm) {
            LayerRec l;
            l.key = g; l.layer_id = id; l.name = nm; l.desc = nm;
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

    SessionRec *find_session_locked(HANDLE h)
    {
        auto it = sessions.find(h);
        return it == sessions.end() ? nullptr : &it->second;
    }
    DWORD check_writable_locked(HANDLE h, SessionRec **out_s)
    {
        SessionRec *s = find_session_locked(h);
        if (!s) return FWP_E_INVALID_PARAMETER_;
        if (s->in_txn && s->txn_read_only) return FWP_E_INCOMPATIBLE_TXN_;
        if (active_write_txn && active_write_txn != h) return FWP_E_TXN_IN_PROGRESS_;
        *out_s = s;
        return 0;
    }
    /* the objects session h sees: its own uncommitted transaction, else the committed state */
    const DbSnapshot &read_db_locked(HANDLE h) const { return (active_write_txn && active_write_txn == h) ? txn_staging : db; }
    /* where session h's writes go (check_writable_locked has excluded other sessions' transactions) */
    DbSnapshot &write_db_locked(HANDLE h) { return (active_write_txn && active_write_txn == h) ? txn_staging : db; }
};

/* Dynamic-session objects die with their session (FwpmEngineClose0), so an object owned by another lifetime
 * (another dynamic session, or no session = static/persistent) may not reference them. */
bool lifetime_ok(HANDLE referenced_owner, HANDLE new_owner)
{
    return !referenced_owner || referenced_owner == new_owner;
}

FwpEngine &engine()
{
    static FwpEngine *e = new FwpEngine();
    return *e;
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

bool is_local_server_name(const WCHAR *s)
{
    if (!s || !*s) return true;
    while (*s == '\\') s++;
    if (!*s) return true;
    auto eq_ci = [](const WCHAR *a, const char *b) -> bool {
        while (*a && *b) {
            unsigned ca = *a++, cb = (unsigned char)*b++;
            if (ca >= 'A' && ca <= 'Z') ca += 32;
            if (cb >= 'A' && cb <= 'Z') cb += 32;
            if (ca != cb) return false;
        }
        return *a == 0 && *b == 0;
    };
    if (eq_ci(s, ".") || eq_ci(s, "localhost") || eq_ci(s, "127.0.0.1")) return true;
    typedef BOOL (WINAPI *gcn_t)(WCHAR *, DWORD *);
    auto gcn = kapi<gcn_t>("kernel32", "GetComputerNameW");
    if (gcn) {
        WCHAR me[128]; DWORD n = 128;
        if (gcn(me, &n) && n < 128) {
            size_t slen = tt_wcslen(s);
            if (slen == n) {
                bool match = true;
                for (size_t i = 0; i < n; i++) {
                    WCHAR ca = s[i], cb = me[i];
                    if (ca >= 'A' && ca <= 'Z') ca = (WCHAR)(ca + 32);
                    if (cb >= 'A' && cb <= 'Z') cb = (WCHAR)(cb + 32);
                    if (ca != cb) { match = false; break; }
                }
                if (match) return true;
            }
        }
    }
    return false;
}

template <class VecFn>
DWORD generic_enum_next(HANDLE engineHandle, HANDLE enumHandle, EnumKind expected_kind,
                        UINT32 numEntriesRequested, void ***entries, UINT32 *numEntriesReturned, VecFn &&fn)
{
    if (!entries || !numEntriesReturned) return FWP_E_NULL_POINTER_;
    *entries = nullptr;
    *numEntriesReturned = 0;
    void **batch = nullptr;
    UINT32 got = 0;
    {
        FwpEngine &eng = engine();
        std::lock_guard<std::mutex> g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FWP_E_INVALID_PARAMETER_;
        auto it = eng.enums.find(enumHandle);
        if (it == eng.enums.end() || it->second.engine != engineHandle || it->second.kind != expected_kind)
            return FWP_E_INVALID_ENUMERATOR_;
        if (DWORD err = fn(it->second, numEntriesRequested, &batch, &got)) return err;
    }
    /* program memory is written only after the engine lock is released (a fault there cannot leave it held) */
    *entries = batch;
    *numEntriesReturned = got;
    return 0;
}

DWORD generic_enum_destroy(HANDLE engineHandle, HANDLE enumHandle, EnumKind expected_kind)
{
    if (!enumHandle) return FWP_E_NULL_POINTER_;
    FwpEngine &eng = engine();
    std::lock_guard<std::mutex> g(eng.lock);
    if (!eng.find_session_locked(engineHandle)) return FWP_E_INVALID_PARAMETER_;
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
    Out *res = nullptr;
    {
        FwpEngine &eng = engine();
        std::lock_guard<std::mutex> g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FWP_E_INVALID_PARAMETER_;
        if (DWORD err = find_and_marshal(eng, eng.read_db_locked(engineHandle), &res)) return err;
    }
    *out = res;
    return 0;
}

/* Snapshots the objects session engineHandle sees (fill) into a new enumerator; *enumHandle is written after
 * the engine lock is released. */
template <class Fill>
DWORD create_enum(HANDLE engineHandle, EnumKind kind, HANDLE *enumHandle, Fill &&fill)
{
    HANDLE h;
    {
        FwpEngine &eng = engine();
        std::lock_guard<std::mutex> g(eng.lock);
        if (!eng.find_session_locked(engineHandle)) return FWP_E_INVALID_PARAMETER_;
        EnumRec er;
        er.kind = kind;
        er.engine = engineHandle;
        fill(eng, eng.read_db_locked(engineHandle), er);
        h = eng.alloc_handle_locked();
        eng.enums.emplace(h, std::move(er));
    }
    *enumHandle = h;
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
constexpr size_t MAX_OBJECT_PAYLOAD = 16u * 1024 * 1024;

} // namespace

/* ------------------------------------------------------------------ exported WFP API */

extern "C" {

static WINAPI void tt_FwpmFreeMemory0(void **p)
{
    if (!p || !*p) return;
    fwp_free(*p);
    *p = nullptr;
}

static WINAPI DWORD tt_FwpmEngineOpen0(const WCHAR *serverName, UINT32 authnService, void *authIdentity,
                                       const FWPM_SESSION0_W *session, HANDLE *engineHandle)
{
    (void)authIdentity;
    if (!engineHandle) return FWP_E_NULL_POINTER_;
    *engineHandle = nullptr;
    if (authnService != 0u && authnService != 9u && authnService != 10u && authnService != 16u && authnService != 0xFFFFFFFFu)
        return FWP_E_INVALID_PARAMETER_;
    if (!is_local_server_name(serverName)) return RPC_S_SERVER_UNAVAILABLE_;

    SessionRec sr;
    if (session) {
        if (session->flags & ~FWPM_SESSION_FLAG_DYNAMIC_) return FWP_E_INVALID_FLAGS_;
        sr.key = session->sessionKey;
        sr.flags = session->flags;
        sr.txn_timeout = session->txnWaitTimeoutInMSec;
        if (session->displayData.name) {
            sr.has_name = true;
            sr.name.assign((const char16_t *)session->displayData.name, tt_wcslen(session->displayData.name));
        }
        if (session->displayData.description) {
            sr.has_desc = true;
            sr.desc.assign((const char16_t *)session->displayData.description, tt_wcslen(session->displayData.description));
        }
    }
    typedef DWORD (WINAPI *gcpid_t)(void);
    auto gcpid = kapi<gcpid_t>("kernel32", "GetCurrentProcessId");
    sr.pid = gcpid ? gcpid() : 0;

    HANDLE h;
    {
        FwpEngine &eng = engine();
        std::lock_guard<std::mutex> g(eng.lock);
        if (is_zero_guid(sr.key)) sr.key = gen_guid(eng.guid_seq++);
        h = eng.alloc_handle_locked();
        sr.handle = h;
        eng.sessions.emplace(h, std::move(sr));
    }
    *engineHandle = h;
    return 0;
}

static WINAPI DWORD tt_FwpmEngineClose0(HANDLE engineHandle)
{
    if (!engineHandle) return FWP_E_INVALID_PARAMETER_;
    DbSnapshot dropped;   /* an uncommitted transaction's objects, freed after the lock is released */
    FwpEngine &eng = engine();
    std::lock_guard<std::mutex> g(eng.lock);
    auto sit = eng.sessions.find(engineHandle);
    if (sit == eng.sessions.end()) return FWP_E_INVALID_PARAMETER_;

    /* An uncommitted write transaction of this session is aborted: its staging copy is dropped */
    if (eng.active_write_txn == engineHandle) {
        dropped = std::move(eng.txn_staging);
        eng.txn_staging = DbSnapshot{};
        eng.active_write_txn = nullptr;
    }

    /* Destroy any open enumerators owned by this session */
    for (auto eit = eng.enums.begin(); eit != eng.enums.end(); ) {
        if (eit->second.engine == engineHandle) eit = eng.enums.erase(eit);
        else ++eit;
    }

    /* Dynamic session cleanup: remove filters -> callouts -> sublayers -> providers, from the committed state and
     * from another session's open write transaction (else its Commit would bring them back). Nothing outside
     * this session can reference them (lifetime_ok at Add). */
    if (sit->second.flags & FWPM_SESSION_FLAG_DYNAMIC_) {
        auto erase_owned = [engineHandle](auto &vec) {
            vec.erase(std::remove_if(vec.begin(), vec.end(),
                      [engineHandle](const auto &x) { return x.owner_session == engineHandle; }),
                      vec.end());
        };
        auto erase_all = [&](DbSnapshot &db) {
            erase_owned(db.filters);
            erase_owned(db.callouts);
            erase_owned(db.sublayers);
            erase_owned(db.providers);
        };
        erase_all(eng.db);
        if (eng.active_write_txn) erase_all(eng.txn_staging);
    }

    eng.sessions.erase(sit);
    return 0;
}

static WINAPI DWORD tt_FwpmTransactionBegin0(HANDLE engineHandle, UINT32 flags)
{
    if (flags & ~FWPM_TXN_READ_ONLY_) return FWP_E_INVALID_FLAGS_;
    FwpEngine &eng = engine();
    std::lock_guard<std::mutex> g(eng.lock);
    SessionRec *s = eng.find_session_locked(engineHandle);
    if (!s) return FWP_E_INVALID_PARAMETER_;
    if (s->in_txn) return FWP_E_TXN_IN_PROGRESS_;
    if (!(flags & FWPM_TXN_READ_ONLY_) && eng.active_write_txn) return FWP_E_TXN_IN_PROGRESS_;
    s->in_txn = true;
    s->txn_read_only = (flags & FWPM_TXN_READ_ONLY_) != 0;
    if (!s->txn_read_only) {
        eng.txn_staging = eng.db;
        eng.active_write_txn = engineHandle;
    }
    return 0;
}

static WINAPI DWORD tt_FwpmTransactionCommit0(HANDLE engineHandle)
{
    DbSnapshot old;   /* the replaced committed state, freed after the lock is released */
    FwpEngine &eng = engine();
    std::lock_guard<std::mutex> g(eng.lock);
    SessionRec *s = eng.find_session_locked(engineHandle);
    if (!s) return FWP_E_INVALID_PARAMETER_;
    if (!s->in_txn) return FWP_E_NO_TXN_IN_PROGRESS_;
    s->in_txn = false;
    s->txn_read_only = false;
    if (eng.active_write_txn == engineHandle) {
        old = std::move(eng.db);
        eng.db = std::move(eng.txn_staging);
        eng.txn_staging = DbSnapshot{};
        eng.active_write_txn = nullptr;
    }
    return 0;
}

static WINAPI DWORD tt_FwpmTransactionAbort0(HANDLE engineHandle)
{
    DbSnapshot dropped;
    FwpEngine &eng = engine();
    std::lock_guard<std::mutex> g(eng.lock);
    SessionRec *s = eng.find_session_locked(engineHandle);
    if (!s) return FWP_E_INVALID_PARAMETER_;
    if (!s->in_txn) return FWP_E_NO_TXN_IN_PROGRESS_;
    if (eng.active_write_txn == engineHandle) {
        dropped = std::move(eng.txn_staging);
        eng.txn_staging = DbSnapshot{};
        eng.active_write_txn = nullptr;
    }
    s->in_txn = false;
    s->txn_read_only = false;
    return 0;
}

/* ---- Providers ---- */
static WINAPI DWORD tt_FwpmProviderAdd0(HANDLE engineHandle, const FWPM_PROVIDER0_W *provider, void *sd)
{
    (void)sd;
    if (!provider) return FWP_E_NULL_POINTER_;
    if (!provider->displayData.name || !provider->displayData.name[0]) return FWP_E_NULL_DISPLAY_NAME_;
    if (provider->providerData.size > 0 && !provider->providerData.data) return FWP_E_NULL_POINTER_;
    if (provider->providerData.size > MAX_OBJECT_PAYLOAD) return FWP_E_INVALID_PARAMETER_;

    ProviderRec rec;
    rec.key = provider->providerKey;
    rec.has_name = true;
    rec.name.assign((const char16_t *)provider->displayData.name, tt_wcslen(provider->displayData.name));
    if (provider->displayData.description) {
        rec.has_desc = true;
        rec.desc.assign((const char16_t *)provider->displayData.description, tt_wcslen(provider->displayData.description));
    }
    rec.flags = provider->flags;
    if (provider->providerData.size > 0)
        rec.provider_data.assign(provider->providerData.data, provider->providerData.data + provider->providerData.size);
    if (provider->serviceName) {
        rec.has_svc = true;
        rec.service_name.assign((const char16_t *)provider->serviceName, tt_wcslen(provider->serviceName));
    }

    FwpEngine &eng = engine();
    std::lock_guard<std::mutex> g(eng.lock);
    SessionRec *s = nullptr;
    if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
    if ((s->flags & FWPM_SESSION_FLAG_DYNAMIC_) && (rec.flags & FWPM_PROVIDER_FLAG_PERSISTENT_))
        return FWP_E_LIFETIME_MISMATCH_;
    DbSnapshot &db = eng.write_db_locked(engineHandle);
    if (is_zero_guid(rec.key)) rec.key = gen_guid(eng.guid_seq++);
    if (find_provider(db, rec.key)) return FWP_E_ALREADY_EXISTS_;
    if (s->flags & FWPM_SESSION_FLAG_DYNAMIC_) rec.owner_session = engineHandle;
    db.providers.push_back(std::move(rec));
    return 0;
}

static WINAPI DWORD tt_FwpmProviderDeleteByKey0(HANDLE engineHandle, const GUID *key)
{
    if (!key) return FWP_E_NULL_POINTER_;
    GUID k; memcpy(&k, key, sizeof k);
    FwpEngine &eng = engine();
    std::lock_guard<std::mutex> g(eng.lock);
    SessionRec *s = nullptr;
    if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
    DbSnapshot &db = eng.write_db_locked(engineHandle);
    for (const auto &sl : db.sublayers) if (sl.has_provider && sl.provider_key == k) return FWP_E_IN_USE_;
    for (const auto &f : db.filters) if (f.has_provider && f.provider_key == k) return FWP_E_IN_USE_;
    for (const auto &c : db.callouts) if (c.has_provider && c.provider_key == k) return FWP_E_IN_USE_;
    for (auto it = db.providers.begin(); it != db.providers.end(); ++it) {
        if (it->key == k) { db.providers.erase(it); return 0; }
    }
    return FWP_E_PROVIDER_NOT_FOUND_;
}

static WINAPI DWORD tt_FwpmProviderGetByKey0(HANDLE engineHandle, const GUID *key, FWPM_PROVIDER0_W **provider)
{
    if (!provider) return FWP_E_NULL_POINTER_;
    *provider = nullptr;
    if (!key) return FWP_E_NULL_POINTER_;
    GUID k; memcpy(&k, key, sizeof k);
    return get_object(engineHandle, provider, [&](FwpEngine &, const DbSnapshot &db, FWPM_PROVIDER0_W **res) -> DWORD {
        const ProviderRec *p = find_provider(db, k);
        return p ? marshal_single(*p, res, write_provider) : FWP_E_PROVIDER_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmProviderCreateEnumHandle0(HANDLE engineHandle, const FWPM_PROVIDER_ENUM_TEMPLATE0_W *tmpl, HANDLE *enumHandle)
{
    (void)tmpl;
    if (!enumHandle) return FWP_E_NULL_POINTER_;
    *enumHandle = nullptr;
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
    (void)sd;
    if (!subLayer) return FWP_E_NULL_POINTER_;
    if (!subLayer->displayData.name || !subLayer->displayData.name[0]) return FWP_E_NULL_DISPLAY_NAME_;
    if (subLayer->providerData.size > 0 && !subLayer->providerData.data) return FWP_E_NULL_POINTER_;
    if (subLayer->providerData.size > MAX_OBJECT_PAYLOAD) return FWP_E_INVALID_PARAMETER_;

    SubLayerRec rec;
    rec.key = subLayer->subLayerKey;
    rec.has_name = true;
    rec.name.assign((const char16_t *)subLayer->displayData.name, tt_wcslen(subLayer->displayData.name));
    if (subLayer->displayData.description) {
        rec.has_desc = true;
        rec.desc.assign((const char16_t *)subLayer->displayData.description, tt_wcslen(subLayer->displayData.description));
    }
    rec.flags = subLayer->flags;
    if (subLayer->providerKey) { rec.has_provider = true; memcpy(&rec.provider_key, subLayer->providerKey, sizeof(GUID)); }
    if (subLayer->providerData.size > 0)
        rec.provider_data.assign(subLayer->providerData.data, subLayer->providerData.data + subLayer->providerData.size);
    rec.weight = subLayer->weight;

    FwpEngine &eng = engine();
    std::lock_guard<std::mutex> g(eng.lock);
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
    db.sublayers.push_back(std::move(rec));
    return 0;
}

static WINAPI DWORD tt_FwpmSubLayerDeleteByKey0(HANDLE engineHandle, const GUID *key)
{
    if (!key) return FWP_E_NULL_POINTER_;
    GUID k; memcpy(&k, key, sizeof k);
    FwpEngine &eng = engine();
    std::lock_guard<std::mutex> g(eng.lock);
    SessionRec *s = nullptr;
    if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
    DbSnapshot &db = eng.write_db_locked(engineHandle);
    for (auto it = db.sublayers.begin(); it != db.sublayers.end(); ++it) {
        if (it->key == k) {
            /* a built-in sublayer is never deletable, whether or not filters use it */
            if (it->builtin) return FWP_E_BUILTIN_OBJECT_;
            for (const auto &f : db.filters) if (f.sublayer_key == k) return FWP_E_IN_USE_;
            db.sublayers.erase(it);
            return 0;
        }
    }
    return FWP_E_SUBLAYER_NOT_FOUND_;
}

static WINAPI DWORD tt_FwpmSubLayerGetByKey0(HANDLE engineHandle, const GUID *key, FWPM_SUBLAYER0_W **subLayer)
{
    if (!subLayer) return FWP_E_NULL_POINTER_;
    *subLayer = nullptr;
    if (!key) return FWP_E_NULL_POINTER_;
    GUID k; memcpy(&k, key, sizeof k);
    return get_object(engineHandle, subLayer, [&](FwpEngine &, const DbSnapshot &db, FWPM_SUBLAYER0_W **res) -> DWORD {
        for (const auto &sl : db.sublayers)
            if (sl.key == k) return marshal_single(sl, res, write_sublayer);
        return FWP_E_SUBLAYER_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmSubLayerCreateEnumHandle0(HANDLE engineHandle, const FWPM_SUBLAYER_ENUM_TEMPLATE0_W *tmpl, HANDLE *enumHandle)
{
    if (!enumHandle) return FWP_E_NULL_POINTER_;
    *enumHandle = nullptr;
    bool filt_prov = tmpl && tmpl->providerKey;
    GUID prov = ZERO_GUID;
    if (filt_prov) memcpy(&prov, tmpl->providerKey, sizeof prov);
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
    (void)sd;
    if (!callout) return FWP_E_NULL_POINTER_;
    if (!callout->displayData.name || !callout->displayData.name[0]) return FWP_E_NULL_DISPLAY_NAME_;
    if (is_zero_guid(callout->applicableLayer)) return FWP_E_LAYER_NOT_FOUND_;
    if (callout->providerData.size > 0 && !callout->providerData.data) return FWP_E_NULL_POINTER_;
    if (callout->providerData.size > MAX_OBJECT_PAYLOAD) return FWP_E_INVALID_PARAMETER_;

    CalloutRec rec;
    rec.key = callout->calloutKey;
    rec.has_name = true;
    rec.name.assign((const char16_t *)callout->displayData.name, tt_wcslen(callout->displayData.name));
    if (callout->displayData.description) {
        rec.has_desc = true;
        rec.desc.assign((const char16_t *)callout->displayData.description, tt_wcslen(callout->displayData.description));
    }
    rec.flags = callout->flags;
    if (callout->providerKey) { rec.has_provider = true; memcpy(&rec.provider_key, callout->providerKey, sizeof(GUID)); }
    if (callout->providerData.size > 0)
        rec.provider_data.assign(callout->providerData.data, callout->providerData.data + callout->providerData.size);
    rec.applicable_layer = callout->applicableLayer;

    UINT32 assigned;
    {
        FwpEngine &eng = engine();
        std::lock_guard<std::mutex> g(eng.lock);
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
        rec.callout_id = eng.next_callout_id++;
        assigned = rec.callout_id;
        db.callouts.push_back(std::move(rec));
    }
    if (id) memcpy(id, &assigned, sizeof assigned);
    return 0;
}

static WINAPI DWORD tt_FwpmCalloutDeleteById0(HANDLE engineHandle, UINT32 id)
{
    FwpEngine &eng = engine();
    std::lock_guard<std::mutex> g(eng.lock);
    SessionRec *s = nullptr;
    if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
    DbSnapshot &db = eng.write_db_locked(engineHandle);
    for (auto it = db.callouts.begin(); it != db.callouts.end(); ++it) {
        if (it->callout_id == id) {
            for (const auto &f : db.filters)
                if ((f.action_type & FWP_ACTION_FLAG_CALLOUT_) && f.action_guid == it->key) return FWP_E_IN_USE_;
            db.callouts.erase(it);
            return 0;
        }
    }
    return FWP_E_CALLOUT_NOT_FOUND_;
}

static WINAPI DWORD tt_FwpmCalloutDeleteByKey0(HANDLE engineHandle, const GUID *key)
{
    if (!key) return FWP_E_NULL_POINTER_;
    GUID k; memcpy(&k, key, sizeof k);
    FwpEngine &eng = engine();
    std::lock_guard<std::mutex> g(eng.lock);
    SessionRec *s = nullptr;
    if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
    DbSnapshot &db = eng.write_db_locked(engineHandle);
    for (const auto &f : db.filters)
        if ((f.action_type & FWP_ACTION_FLAG_CALLOUT_) && f.action_guid == k) return FWP_E_IN_USE_;
    for (auto it = db.callouts.begin(); it != db.callouts.end(); ++it) {
        if (it->key == k) { db.callouts.erase(it); return 0; }
    }
    return FWP_E_CALLOUT_NOT_FOUND_;
}

static WINAPI DWORD tt_FwpmCalloutGetById0(HANDLE engineHandle, UINT32 id, FWPM_CALLOUT0_W **callout)
{
    if (!callout) return FWP_E_NULL_POINTER_;
    *callout = nullptr;
    return get_object(engineHandle, callout, [&](FwpEngine &, const DbSnapshot &db, FWPM_CALLOUT0_W **res) -> DWORD {
        for (const auto &c : db.callouts)
            if (c.callout_id == id) return marshal_single(c, res, write_callout);
        return FWP_E_CALLOUT_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmCalloutGetByKey0(HANDLE engineHandle, const GUID *key, FWPM_CALLOUT0_W **callout)
{
    if (!callout) return FWP_E_NULL_POINTER_;
    *callout = nullptr;
    if (!key) return FWP_E_NULL_POINTER_;
    GUID k; memcpy(&k, key, sizeof k);
    return get_object(engineHandle, callout, [&](FwpEngine &, const DbSnapshot &db, FWPM_CALLOUT0_W **res) -> DWORD {
        for (const auto &c : db.callouts)
            if (c.key == k) return marshal_single(c, res, write_callout);
        return FWP_E_CALLOUT_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmCalloutCreateEnumHandle0(HANDLE engineHandle, const FWPM_CALLOUT_ENUM_TEMPLATE0_W *tmpl, HANDLE *enumHandle)
{
    if (!enumHandle) return FWP_E_NULL_POINTER_;
    *enumHandle = nullptr;
    bool filt_prov = tmpl && tmpl->providerKey;
    GUID prov = ZERO_GUID;
    if (filt_prov) memcpy(&prov, tmpl->providerKey, sizeof prov);
    bool filt_layer = tmpl && !is_zero_guid(tmpl->layerKey);
    GUID layer = filt_layer ? tmpl->layerKey : ZERO_GUID;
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

/* ---- Filters ---- */
static WINAPI DWORD tt_FwpmFilterAdd0(HANDLE engineHandle, const FWPM_FILTER0_W *filter, void *sd, UINT64 *id)
{
    (void)sd;
    if (!filter) return FWP_E_NULL_POINTER_;
    if (!filter->displayData.name || !filter->displayData.name[0]) return FWP_E_NULL_DISPLAY_NAME_;
    if (is_zero_guid(filter->layerKey)) return FWP_E_LAYER_NOT_FOUND_;
    if (!valid_action_type(filter->action.type)) return FWP_E_INVALID_ACTION_TYPE_;
    if ((filter->action.type & FWP_ACTION_FLAG_CALLOUT_) && is_zero_guid(filter->action.calloutKey))
        return FWP_E_CALLOUT_NOT_FOUND_;
    if (filter->numFilterConditions > 0 && !filter->filterCondition) return FWP_E_NULL_POINTER_;
    if (filter->numFilterConditions > 65536) return FWP_E_INVALID_PARAMETER_;
    if (filter->providerData.size > 0 && !filter->providerData.data) return FWP_E_NULL_POINTER_;
    if (filter->providerData.size > MAX_OBJECT_PAYLOAD) return FWP_E_INVALID_PARAMETER_;

    FilterRec rec;
    rec.key = filter->filterKey;
    rec.has_name = true;
    rec.name.assign((const char16_t *)filter->displayData.name, tt_wcslen(filter->displayData.name));
    if (filter->displayData.description) {
        rec.has_desc = true;
        rec.desc.assign((const char16_t *)filter->displayData.description, tt_wcslen(filter->displayData.description));
    }
    rec.flags = filter->flags;
    if (filter->providerKey) { rec.has_provider = true; memcpy(&rec.provider_key, filter->providerKey, sizeof(GUID)); }
    if (filter->providerData.size > 0)
        rec.provider_data.assign(filter->providerData.data, filter->providerData.data + filter->providerData.size);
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
        if (!filter->weight.uint64) return FWP_E_NULL_POINTER_;
        UINT64 w = 0;
        memcpy(&w, filter->weight.uint64, sizeof w);
        rec.weight.type = FWP_UINT64_;
        rec.weight.scalar = w;
        rec.effective_weight = w;
    } else {
        return FWP_E_INVALID_WEIGHT_;
    }

    /* Deep copy conditions. The total the filter makes the engine hold (its providerData plus every condition
     * value) has one budget, so a filter cannot pin 65536 x 16 MiB or overflow the size of one marshalled
     * FWPM_FILTER0 on i386. */
    size_t payload = rec.provider_data.size();
    rec.conditions.reserve(filter->numFilterConditions);
    for (UINT32 i = 0; i < filter->numFilterConditions; i++) {
        ConditionRec cr;
        cr.field_key = filter->filterCondition[i].fieldKey;
        cr.match_type = filter->filterCondition[i].matchType;
        if (cr.match_type >= 13u) return FWP_E_INVALID_PARAMETER_;
        if (!copy_cond_value_in(filter->filterCondition[i].conditionValue, cr.value, err)) return err;
        payload += value_payload(cr.value);
        if (payload > MAX_OBJECT_PAYLOAD) return FWP_E_INVALID_PARAMETER_;
        rec.conditions.push_back(std::move(cr));
    }

    UINT64 assigned;
    {
        FwpEngine &eng = engine();
        std::lock_guard<std::mutex> g(eng.lock);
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
        if (rec.action_type & FWP_ACTION_FLAG_CALLOUT_) {
            for (const auto &c : db.callouts)
                if (c.key == rec.action_guid && !lifetime_ok(c.owner_session, rec.owner_session)) return FWP_E_LIFETIME_MISMATCH_;
        }
        if (is_zero_guid(rec.key)) rec.key = gen_guid(eng.guid_seq++);
        for (const auto &f : db.filters) if (f.key == rec.key) return FWP_E_ALREADY_EXISTS_;
        rec.filter_id = eng.next_filter_id++;
        assigned = rec.filter_id;
        db.filters.push_back(std::move(rec));
    }
    if (id) memcpy(id, &assigned, sizeof assigned);
    return 0;
}

static WINAPI DWORD tt_FwpmFilterDeleteById0(HANDLE engineHandle, UINT64 id)
{
    FwpEngine &eng = engine();
    std::lock_guard<std::mutex> g(eng.lock);
    SessionRec *s = nullptr;
    if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
    DbSnapshot &db = eng.write_db_locked(engineHandle);
    for (auto it = db.filters.begin(); it != db.filters.end(); ++it) {
        if (it->filter_id == id) { db.filters.erase(it); return 0; }
    }
    return FWP_E_FILTER_NOT_FOUND_;
}

static WINAPI DWORD tt_FwpmFilterDeleteByKey0(HANDLE engineHandle, const GUID *key)
{
    if (!key) return FWP_E_NULL_POINTER_;
    GUID k; memcpy(&k, key, sizeof k);
    FwpEngine &eng = engine();
    std::lock_guard<std::mutex> g(eng.lock);
    SessionRec *s = nullptr;
    if (DWORD werr = eng.check_writable_locked(engineHandle, &s)) return werr;
    DbSnapshot &db = eng.write_db_locked(engineHandle);
    for (auto it = db.filters.begin(); it != db.filters.end(); ++it) {
        if (it->key == k) { db.filters.erase(it); return 0; }
    }
    return FWP_E_FILTER_NOT_FOUND_;
}

static WINAPI DWORD tt_FwpmFilterGetById0(HANDLE engineHandle, UINT64 id, FWPM_FILTER0_W **filter)
{
    if (!filter) return FWP_E_NULL_POINTER_;
    *filter = nullptr;
    return get_object(engineHandle, filter, [&](FwpEngine &, const DbSnapshot &db, FWPM_FILTER0_W **res) -> DWORD {
        for (const auto &f : db.filters)
            if (f.filter_id == id) return marshal_single(f, res, write_filter);
        return FWP_E_FILTER_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmFilterGetByKey0(HANDLE engineHandle, const GUID *key, FWPM_FILTER0_W **filter)
{
    if (!filter) return FWP_E_NULL_POINTER_;
    *filter = nullptr;
    if (!key) return FWP_E_NULL_POINTER_;
    GUID k; memcpy(&k, key, sizeof k);
    return get_object(engineHandle, filter, [&](FwpEngine &, const DbSnapshot &db, FWPM_FILTER0_W **res) -> DWORD {
        for (const auto &f : db.filters)
            if (f.key == k) return marshal_single(f, res, write_filter);
        return FWP_E_FILTER_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmFilterCreateEnumHandle0(HANDLE engineHandle, const FWPM_FILTER_ENUM_TEMPLATE0_W *tmpl, HANDLE *enumHandle)
{
    if (!enumHandle) return FWP_E_NULL_POINTER_;
    *enumHandle = nullptr;
    if (tmpl && tmpl->enumType >= 2u) return FWP_E_INVALID_PARAMETER_;
    if (tmpl && tmpl->numFilterConditions > 0 && !tmpl->filterCondition) return FWP_E_NULL_POINTER_;
    bool filt_prov = tmpl && tmpl->providerKey;
    GUID prov = ZERO_GUID;
    if (filt_prov) memcpy(&prov, tmpl->providerKey, sizeof prov);
    bool filt_layer = tmpl && !is_zero_guid(tmpl->layerKey);
    GUID layer = filt_layer ? tmpl->layerKey : ZERO_GUID;
    UINT32 action_mask = tmpl ? tmpl->actionMask : 0;
    bool filt_callout = tmpl && tmpl->calloutKey;
    GUID callout = ZERO_GUID;
    if (filt_callout) memcpy(&callout, tmpl->calloutKey, sizeof callout);
    UINT32 flags = tmpl ? tmpl->flags : 0;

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
    if (!layer) return FWP_E_NULL_POINTER_;
    *layer = nullptr;
    if (!key) return FWP_E_NULL_POINTER_;
    GUID k; memcpy(&k, key, sizeof k);
    return get_object(engineHandle, layer, [&](FwpEngine &eng, const DbSnapshot &, FWPM_LAYER0_W **res) -> DWORD {
        for (const auto &l : eng.layers)
            if (l.key == k) return marshal_single(l, res, write_layer);
        return FWP_E_LAYER_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmLayerGetById0(HANDLE engineHandle, UINT16 id, FWPM_LAYER0_W **layer)
{
    if (!layer) return FWP_E_NULL_POINTER_;
    *layer = nullptr;
    return get_object(engineHandle, layer, [&](FwpEngine &eng, const DbSnapshot &, FWPM_LAYER0_W **res) -> DWORD {
        for (const auto &l : eng.layers)
            if (l.layer_id == id) return marshal_single(l, res, write_layer);
        return FWP_E_LAYER_NOT_FOUND_;
    });
}

static WINAPI DWORD tt_FwpmLayerCreateEnumHandle0(HANDLE engineHandle, const FWPM_LAYER_ENUM_TEMPLATE0_W *tmpl, HANDLE *enumHandle)
{
    (void)tmpl;
    if (!enumHandle) return FWP_E_NULL_POINTER_;
    *enumHandle = nullptr;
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
    (void)tmpl;
    if (!enumHandle) return FWP_E_NULL_POINTER_;
    *enumHandle = nullptr;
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
    if (!appId) return FWP_E_NULL_POINTER_;
    *appId = nullptr;
    if (!fileName) return FWP_E_NULL_POINTER_;
    if (!fileName[0]) return 3 /* ERROR_PATH_NOT_FOUND */;

    typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
    typedef DWORD (WINAPI *gle_t)(void);
    typedef DWORD (WINAPI *gfpn_t)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
    typedef DWORD (WINAPI *qdd_t)(const WCHAR *, WCHAR *, DWORD);

    auto gfa  = kapi<gfa_t>("kernel32", "GetFileAttributesW");
    auto gle  = kapi<gle_t>("kernel32", "GetLastError");
    auto gfpn = kapi<gfpn_t>("kernel32", "GetFullPathNameW");
    auto qdd  = kapi<qdd_t>("kernel32", "QueryDosDeviceW");

    if (gfa) {
        DWORD attr = gfa(fileName);
        if (attr == 0xFFFFFFFFu) {
            DWORD e = gle ? gle() : 2;
            return e ? e : 2 /* ERROR_FILE_NOT_FOUND */;
        }
        /* Windows opens the file (CreateFileW without FILE_FLAG_BACKUP_SEMANTICS): a directory is refused */
        if (attr & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) return 5 /* ERROR_ACCESS_DENIED */;
    }

    std::u16string full((const char16_t *)fileName, tt_wcslen(fileName));
    if (gfpn) {
        DWORD need = gfpn(fileName, 0, nullptr, nullptr);
        if (need > 0 && need < 32768) {
            std::vector<WCHAR> buf(need + 1);
            DWORD got = gfpn(fileName, (DWORD)buf.size(), buf.data(), nullptr);
            if (got > 0 && got < buf.size()) full.assign((const char16_t *)buf.data(), got);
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

} // extern "C"

TT_EXPORTS("fwpuclnt", fwpuclnt,
    TT_X(FwpmEngineOpen0),
    TT_X(FwpmEngineClose0),
    TT_X(FwpmFreeMemory0),
    TT_X(FwpmTransactionBegin0),
    TT_X(FwpmTransactionCommit0),
    TT_X(FwpmTransactionAbort0),
    TT_X(FwpmSubLayerAdd0),
    TT_X(FwpmSubLayerDeleteByKey0),
    TT_X(FwpmSubLayerGetByKey0),
    TT_X(FwpmSubLayerCreateEnumHandle0),
    TT_X(FwpmSubLayerEnum0),
    TT_X(FwpmSubLayerDestroyEnumHandle0),
    TT_X(FwpmFilterAdd0),
    TT_X(FwpmFilterDeleteById0),
    TT_X(FwpmFilterDeleteByKey0),
    TT_X(FwpmFilterGetById0),
    TT_X(FwpmFilterGetByKey0),
    TT_X(FwpmFilterCreateEnumHandle0),
    TT_X(FwpmFilterEnum0),
    TT_X(FwpmFilterDestroyEnumHandle0),
    TT_X(FwpmProviderAdd0),
    TT_X(FwpmProviderDeleteByKey0),
    TT_X(FwpmProviderGetByKey0),
    TT_X(FwpmProviderCreateEnumHandle0),
    TT_X(FwpmProviderEnum0),
    TT_X(FwpmProviderDestroyEnumHandle0),
    TT_X(FwpmLayerGetByKey0),
    TT_X(FwpmLayerGetById0),
    TT_X(FwpmLayerCreateEnumHandle0),
    TT_X(FwpmLayerEnum0),
    TT_X(FwpmLayerDestroyEnumHandle0),
    TT_X(FwpmCalloutAdd0),
    TT_X(FwpmCalloutDeleteById0),
    TT_X(FwpmCalloutDeleteByKey0),
    TT_X(FwpmCalloutGetById0),
    TT_X(FwpmCalloutGetByKey0),
    TT_X(FwpmCalloutCreateEnumHandle0),
    TT_X(FwpmCalloutEnum0),
    TT_X(FwpmCalloutDestroyEnumHandle0),
    TT_X(FwpmSessionCreateEnumHandle0),
    TT_X(FwpmSessionEnum0),
    TT_X(FwpmSessionDestroyEnumHandle0),
    TT_X(FwpmGetAppIdFromFileName0))
