/*
 * Bluetooth & IrDA Control Panel Builtins (Topic 474):
 *   - bluetoothapis.dll : 100% Wine .spec coverage (SDP parser, radio/device enum, auth reg, GATT, Bthp* helpers)
 *   - bthprops.cpl      : 100% Wine .spec coverage (+ CPlApplet, shared Bluetooth* + SelectDevices/DisplayDeviceProperties)
 *   - irprops.cpl       : 100% Wine .spec coverage (+ CPlApplet, legacy Bluetooth* exports)
 */
#include "titania.h"
#include "util/bluez_dbus.h"
#include "util/code_ptr.h"
#include "util/endian.h"
#include "util/guest_copy.h"
#include "util/str_conv.h"
#include "util/sysv_lock.h"
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace {
using HRESULT = LONG;

constexpr DWORD ERR_FILE_NOT_FOUND_      = 2u;
constexpr DWORD ERR_INSUFFICIENT_BUFFER_ = 122u;
constexpr DWORD ERR_NO_MORE_ITEMS_       = 259u;
constexpr DWORD ERR_NOT_FOUND_           = 1168u;
constexpr DWORD ERR_CANCELLED_           = 1223u;
constexpr DWORD ERR_BAD_UNIT_            = 20u;
constexpr DWORD ERR_SERVICE_NOT_FOUND_   = 1243u;
constexpr DWORD ERR_REVISION_MISMATCH_   = 1306u;
constexpr DWORD ERR_NOT_SUPPORTED_       = 50u;
constexpr HRESULT HR_E_NOTIMPL_          = (HRESULT)0x80004001u;
constexpr HRESULT HR_E_INVALIDARG_       = (HRESULT)0x80070057u;

static void bth_raise_av(ULONG_PTR is_write, const void *addr)
{
    ULONG_PTR info[2] = { is_write, (ULONG_PTR)addr };
    tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
}
constexpr HRESULT HR_E_HANDLE_           = (HRESULT)0x80070006u;
constexpr HRESULT HR_E_POINTER_          = (HRESULT)0x80004003u;
constexpr HRESULT HR_CLASS_NOT_AVAIL_    = (HRESULT)0x80040111u;

/* ---- Windows-ABI Bluetooth Structures (verified against i686/x86_64 mingw headers) ---- */

struct BLUETOOTH_FIND_RADIO_PARAMS_ {
    DWORD dwSize;
};
static_assert(sizeof(BLUETOOTH_FIND_RADIO_PARAMS_) == 4);

struct alignas(8) BLUETOOTH_ADDRESS_ {
    union {
        uint64_t ullLong;
        BYTE     rgBytes[6];
    };
};
static_assert(sizeof(BLUETOOTH_ADDRESS_) == 8);

struct alignas(8) BLUETOOTH_RADIO_INFO_ {
    DWORD              dwSize;
    DWORD              pad0;
    BLUETOOTH_ADDRESS_ address;
    WCHAR              szName[248];
    ULONG              ulClassofDevice;
    USHORT             lmpSubversion;
    USHORT             manufacturer;
};
static_assert(sizeof(BLUETOOTH_RADIO_INFO_) == 520);
static_assert(offsetof(BLUETOOTH_RADIO_INFO_, address) == 8);

struct BLUETOOTH_DEVICE_SEARCH_PARAMS_ {
    DWORD  dwSize;
    BOOL   fReturnAuthenticated;
    BOOL   fReturnRemembered;
    BOOL   fReturnUnknown;
    BOOL   fReturnConnected;
    BOOL   fIssueInquiry;
    BYTE   cTimeoutMultiplier;
    HANDLE hRadio;
};
static_assert(sizeof(BLUETOOTH_DEVICE_SEARCH_PARAMS_) == (TT_64 ? 40 : 32));
static_assert(offsetof(BLUETOOTH_DEVICE_SEARCH_PARAMS_, hRadio) == (TT_64 ? 32 : 28));

struct SYSTEMTIME_BT_ {
    WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds;
};
static_assert(sizeof(SYSTEMTIME_BT_) == 16);

struct alignas(8) BLUETOOTH_DEVICE_INFO_ {
    DWORD              dwSize;
    DWORD              pad0;
    BLUETOOTH_ADDRESS_ Address;
    ULONG              ulClassofDevice;
    BOOL               fConnected;
    BOOL               fRemembered;
    BOOL               fAuthenticated;
    SYSTEMTIME_BT_     stLastSeen;
    SYSTEMTIME_BT_     stLastUsed;
    WCHAR              szName[248];
};
static_assert(sizeof(BLUETOOTH_DEVICE_INFO_) == 560);
static_assert(offsetof(BLUETOOTH_DEVICE_INFO_, Address) == 8);

struct GUID_BT_ {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
};
static_assert(sizeof(GUID_BT_) == 16);

enum : DWORD {
    SDP_TYPE_NIL_         = 0x00,
    SDP_TYPE_UINT_        = 0x01,
    SDP_TYPE_INT_         = 0x02,
    SDP_TYPE_UUID_        = 0x03,
    SDP_TYPE_STRING_      = 0x04,
    SDP_TYPE_BOOLEAN_     = 0x05,
    SDP_TYPE_SEQUENCE_    = 0x06,
    SDP_TYPE_ALTERNATIVE_ = 0x07,
    SDP_TYPE_URL_         = 0x08,
};

enum : DWORD {
    SDP_ST_NONE_    = 0x0000,
    SDP_ST_UINT8_   = 0x0010,
    SDP_ST_UINT16_  = 0x0110,
    SDP_ST_UINT32_  = 0x0210,
    SDP_ST_UINT64_  = 0x0310,
    SDP_ST_UINT128_ = 0x0410,
    SDP_ST_INT8_    = 0x0020,
    SDP_ST_INT16_   = 0x0120,
    SDP_ST_INT32_   = 0x0220,
    SDP_ST_INT64_   = 0x0320,
    SDP_ST_INT128_  = 0x0420,
    SDP_ST_UUID16_  = 0x0130,
    SDP_ST_UUID32_  = 0x0230,
    SDP_ST_UUID128_ = 0x0430,
};

struct alignas(8) SDP_ELEMENT_DATA_ {
    DWORD type;
    DWORD specificType;
    union {
        struct { uint64_t LowPart; int64_t  HighPart; } int128;
        int64_t  int64;
        int32_t  int32;
        int16_t  int16;
        int8_t   int8;
        struct { uint64_t LowPart; uint64_t HighPart; } uint128;
        uint64_t uint64;
        uint32_t uint32;
        uint16_t uint16;
        uint8_t  uint8;
        uint8_t  booleanVal;
        GUID_BT_ uuid128;
        uint32_t uuid32;
        uint16_t uuid16;
        struct { BYTE *value; ULONG length; } seq;
    } data;
};
static_assert(sizeof(SDP_ELEMENT_DATA_) == 24);
static_assert(offsetof(SDP_ELEMENT_DATA_, data) == 8);

struct SDP_STRING_TYPE_DATA_ {
    USHORT encoding;
    USHORT mibeNum;
    USHORT attributeID;
};

struct AuthRegEntry {
    void *callback = nullptr;
    void *param = nullptr;
    bool  ex = false;
};

enum class BthFindKind : uint8_t {
    Radio,
    Device,
    BrowseGroup,
    ClassId,
    ProfileDescriptor,
    ProtocolStack,
    ProtocolEntry,
    Service,
};

struct BthRadioFind {
    std::vector<tt_bt_adapter> adapters;
    size_t next_idx = 0;
};

struct BthDeviceFind {
    std::vector<tt_bt_device> devices;
    size_t next_idx = 0;
};

struct BthState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uintptr_t next_auth = 0xB7A0001u;
    uintptr_t next_find = 0xB7F0001u;
    bool discoverable = false;
    bool incoming = false;
    std::unordered_map<HANDLE, AuthRegEntry> auth_regs;
    std::unordered_map<HANDLE, BthFindKind> find_handles;
    std::unordered_map<HANDLE, BthRadioFind> radio_finds;
    std::unordered_map<HANDLE, BthDeviceFind> device_finds;
};
WINAPI __attribute__((noinline)) BthState &bth_state() { static BthState s; return s; }

static constexpr int BTH_RADIO_KIND_ = 0x42544852; /* "BTHR" */

static void bth_radio_destroy(void *p)
{
    delete static_cast<tt_bt_adapter *>(p);
}

static HANDLE bth_create_radio_handle(const tt_bt_adapter &adapter, tt::Ref *out_hold = nullptr)
{
    auto *copy = new (std::nothrow) tt_bt_adapter(adapter);
    if (!copy) return nullptr;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete copy; return nullptr; }
    o->u.custom.kind = BTH_RADIO_KIND_;
    o->u.custom.data = copy;
    o->u.custom.destroy = bth_radio_destroy;
    tt::Ref hold;
    if (out_hold && tt_object_try_ref(o))
        hold = tt::Ref(o);
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); return nullptr; }
    if (out_hold) *out_hold = std::move(hold);
    return h;
}

static bool bth_lookup_radio(HANDLE hRadio, tt_bt_adapter &out)
{
    if (!hRadio || hRadio == INVALID_HANDLE_VALUE) return false;
    tt::Ref o = tt::handle(hRadio, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != BTH_RADIO_KIND_ || !o->u.custom.data) return false;
    out = *static_cast<const tt_bt_adapter *>(o->u.custom.data);
    return true;
}

static void bth_fill_wstr(WCHAR *dst, size_t cap, const std::string &utf8)
{
    memset(dst, 0, cap * sizeof(WCHAR));
    if (utf8.empty() || cap <= 1) return;
    std::u16string u16 = tt_utf8_to_u16(utf8);
    size_t n = u16.size() < (cap - 1) ? u16.size() : (cap - 1);
    if (n) memcpy(dst, u16.data(), n * sizeof(WCHAR));
}

static void bth_fill_device_info(const tt_bt_device &dev, BLUETOOTH_DEVICE_INFO_ &out)
{
    memset(&out, 0, sizeof(out));
    out.dwSize = sizeof(out);
    out.Address.ullLong = dev.address;
    out.ulClassofDevice = dev.cod;
    out.fConnected = dev.connected ? TRUE : FALSE;
    out.fRemembered = (dev.paired || dev.trusted) ? TRUE : FALSE;
    out.fAuthenticated = dev.paired ? TRUE : FALSE;
    bth_fill_wstr(out.szName, 248, dev.name);
}

static BOOL bth_find_close_kind(HANDLE hFind, BthFindKind kind)
{
    if (!hFind) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    auto &st = bth_state();
    tt::SysvScopedLock lk(st.mu);
    if (kind == BthFindKind::Radio) {
        auto rit = st.radio_finds.find(hFind);
        if (rit != st.radio_finds.end()) {
            st.radio_finds.erase(rit);
            st.find_handles.erase(hFind);
            return TRUE;
        }
    } else if (kind == BthFindKind::Device) {
        auto dit = st.device_finds.find(hFind);
        if (dit != st.device_finds.end()) {
            st.device_finds.erase(dit);
            st.find_handles.erase(hFind);
            return TRUE;
        }
    }
    auto it = st.find_handles.find(hFind);
    if (it != st.find_handles.end() && it->second == kind) {
        st.find_handles.erase(it);
        return TRUE;
    }
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}

static HANDLE bth_find_first_sdp(const void *pSearchParams, void *pOut)
{
    uint32_t dwSize = 0;
    if (!pSearchParams || !tt_peek_u32(pSearchParams, &dwSize)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (dwSize < 24u || dwSize > 4096u) {
        tt_set_last_error(ERR_REVISION_MISMATCH_);
        return nullptr;
    }
    if (!tt_mem_readable(pSearchParams, dwSize) || !pOut || !tt_mem_writable(pOut, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    tt_set_last_error(ERR_NO_MORE_ITEMS_);
    return nullptr;
}

static BOOL bth_find_next_sdp(HANDLE hFind, void *pOut, BthFindKind kind)
{
    if (!hFind) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    bool valid = false;
    {
        auto &st = bth_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.find_handles.find(hFind);
        valid = (it != st.find_handles.end() && it->second == kind);
    }
    if (!valid) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!pOut || !tt_mem_writable(pOut, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERR_NO_MORE_ITEMS_);
    return FALSE;
}

static inline uint16_t read_be16(const BYTE *p) { return tt_rd16_be(p); }
static inline uint32_t read_be32(const BYTE *p) { return tt_rd32_be(p); }
static inline uint64_t read_be64(const BYTE *p) { return tt_rd64_be(p); }

/* Parse a single SDP data element; optionally returns total consumed bytes and header length. */
static DWORD parse_sdp_element(const BYTE *stream, ULONG stream_len, SDP_ELEMENT_DATA_ *out,
                               ULONG *consumed_out, ULONG *hdr_len_out = nullptr,
                               bool allow_truncated_container = false)
{
    if (!stream || stream_len == 0 || !out) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(stream, 1)) return ERROR_INVALID_PARAMETER;

    BYTE hdr = stream[0];
    DWORD type = (DWORD)(hdr >> 3);
    DWORD sdesc = (DWORD)(hdr & 0x07u);
    ULONG hdr_len = 1;
    ULONG payload_len = 0;

    if (type == SDP_TYPE_NIL_) {
        if (sdesc != 0) return ERROR_INVALID_PARAMETER;
        payload_len = 0;
    } else if (type == SDP_TYPE_UINT_ || type == SDP_TYPE_INT_) {
        if (sdesc > 4) return ERROR_INVALID_PARAMETER;
        payload_len = 1u << sdesc;
    } else if (type == SDP_TYPE_UUID_) {
        if (sdesc == 1) payload_len = 2;
        else if (sdesc == 2) payload_len = 4;
        else if (sdesc == 4) payload_len = 16;
        else return ERROR_INVALID_PARAMETER;
    } else if (type == SDP_TYPE_BOOLEAN_) {
        if (sdesc != 0) return ERROR_INVALID_PARAMETER;
        payload_len = 1;
    } else if (type == SDP_TYPE_STRING_ || type == SDP_TYPE_SEQUENCE_ ||
               type == SDP_TYPE_ALTERNATIVE_ || type == SDP_TYPE_URL_) {
        if (sdesc == 5) {
            if (stream_len < 2 || !tt_mem_readable(stream, 2)) return ERROR_INVALID_PARAMETER;
            hdr_len = 2;
            payload_len = stream[1];
        } else if (sdesc == 6) {
            if (stream_len < 3 || !tt_mem_readable(stream, 3)) return ERROR_INVALID_PARAMETER;
            hdr_len = 3;
            payload_len = read_be16(stream + 1);
        } else if (sdesc == 7) {
            if (stream_len < 5 || !tt_mem_readable(stream, 5)) return ERROR_INVALID_PARAMETER;
            hdr_len = 5;
            payload_len = read_be32(stream + 1);
        } else {
            return ERROR_INVALID_PARAMETER;
        }
    } else {
        return ERROR_INVALID_PARAMETER;
    }

    if (payload_len > stream_len - hdr_len) {
        if (allow_truncated_container &&
            (type == SDP_TYPE_SEQUENCE_ || type == SDP_TYPE_ALTERNATIVE_)) {
            /* Win11 BluetoothSdpGetElementData accepts truncated sequence/alternative headers; clamp to avoid OOB. */
            payload_len = stream_len - hdr_len;
        } else {
            return ERROR_INVALID_PARAMETER;
        }
    }
    ULONG total = hdr_len + payload_len;
    if (!tt_mem_readable(stream, total)) return ERROR_INVALID_PARAMETER;

    const BYTE *val = stream + hdr_len;
    SDP_ELEMENT_DATA_ d{};
    d.type = type;
    d.specificType = SDP_ST_NONE_;

    switch (type) {
    case SDP_TYPE_NIL_:
        break;
    case SDP_TYPE_UINT_:
        if (payload_len == 1)      { d.specificType = SDP_ST_UINT8_;   d.data.uint8 = val[0]; }
        else if (payload_len == 2) { d.specificType = SDP_ST_UINT16_;  d.data.uint16 = read_be16(val); }
        else if (payload_len == 4) { d.specificType = SDP_ST_UINT32_;  d.data.uint32 = read_be32(val); }
        else if (payload_len == 8) { d.specificType = SDP_ST_UINT64_;  d.data.uint64 = read_be64(val); }
        else if (payload_len == 16) {
            d.specificType = SDP_ST_UINT128_;
            d.data.uint128.HighPart = read_be64(val);
            d.data.uint128.LowPart  = read_be64(val + 8);
        }
        break;
    case SDP_TYPE_INT_:
        if (payload_len == 1)      { d.specificType = SDP_ST_INT8_;    d.data.int8 = (int8_t)val[0]; }
        else if (payload_len == 2) { d.specificType = SDP_ST_INT16_;   d.data.int16 = (int16_t)read_be16(val); }
        else if (payload_len == 4) { d.specificType = SDP_ST_INT32_;   d.data.int32 = (int32_t)read_be32(val); }
        else if (payload_len == 8) { d.specificType = SDP_ST_INT64_;   d.data.int64 = (int64_t)read_be64(val); }
        else if (payload_len == 16) {
            d.specificType = SDP_ST_INT128_;
            d.data.int128.HighPart = (int64_t)read_be64(val);
            d.data.int128.LowPart  = read_be64(val + 8);
        }
        break;
    case SDP_TYPE_UUID_:
        if (payload_len == 2)      { d.specificType = SDP_ST_UUID16_;  d.data.uuid16 = read_be16(val); }
        else if (payload_len == 4) { d.specificType = SDP_ST_UUID32_;  d.data.uuid32 = read_be32(val); }
        else if (payload_len == 16) {
            d.specificType = SDP_ST_UUID128_;
            d.data.uuid128.Data1 = read_be32(val);
            d.data.uuid128.Data2 = read_be16(val + 4);
            d.data.uuid128.Data3 = read_be16(val + 6);
            memcpy(d.data.uuid128.Data4, val + 8, 8);
        }
        break;
    case SDP_TYPE_BOOLEAN_:
        d.data.booleanVal = val[0] ? 1u : 0u;
        break;
    case SDP_TYPE_STRING_:
    case SDP_TYPE_URL_:
        d.data.seq.value = (BYTE *)val;
        d.data.seq.length = payload_len;
        break;
    case SDP_TYPE_SEQUENCE_:
    case SDP_TYPE_ALTERNATIVE_:
        d.data.seq.value = (BYTE *)stream;
        d.data.seq.length = total;
        break;
    default:
        return ERROR_INVALID_PARAMETER;
    }

    *out = d;
    if (consumed_out) *consumed_out = total;
    if (hdr_len_out) *hdr_len_out = hdr_len;
    return ERROR_SUCCESS;
}

/* ---- 1. Real SDP APIs ---- */

static WINAPI DWORD tt_BluetoothSdpGetElementData(const BYTE *pSdpStream, ULONG cbSdpStreamLength, SDP_ELEMENT_DATA_ *pData)
{
    if (!pSdpStream || cbSdpStreamLength == 0 || !pData || !tt_mem_writable(pData, sizeof(*pData)))
        return ERROR_INVALID_PARAMETER;
    return parse_sdp_element(pSdpStream, cbSdpStreamLength, pData, nullptr, nullptr, true);
}

static WINAPI DWORD tt_BluetoothSdpGetContainerElementData(const BYTE *pContainerStream, ULONG cbContainerLength,
                                                           uintptr_t *pElement, SDP_ELEMENT_DATA_ *pData)
{
    if (!pContainerStream || cbContainerLength == 0 || !pElement || !pData ||
        !tt_mem_writable(pElement, sizeof(*pElement)) || !tt_mem_writable(pData, sizeof(*pData)))
        return ERROR_INVALID_PARAMETER;

    SDP_ELEMENT_DATA_ outer{};
    ULONG outer_total = 0, outer_hdr = 0;
    DWORD outer_rc = parse_sdp_element(pContainerStream, cbContainerLength, &outer, &outer_total, &outer_hdr);
    if (outer_rc != ERROR_SUCCESS ||
        (outer.type != SDP_TYPE_SEQUENCE_ && outer.type != SDP_TYPE_ALTERNATIVE_))
        return ERROR_INVALID_PARAMETER;

    uintptr_t base_u = (uintptr_t)pContainerStream;
    if ((uintptr_t)outer_total > UINTPTR_MAX - base_u) return ERROR_INVALID_PARAMETER;
    uintptr_t cur_u = (*pElement == 0) ? (base_u + (uintptr_t)outer_hdr) : *pElement;
    if (cur_u < base_u + (uintptr_t)outer_hdr || cur_u - base_u > (uintptr_t)outer_total)
        return ERROR_INVALID_PARAMETER;
    ULONG off = (ULONG)(cur_u - base_u);
    if (off == outer_total) return ERR_NO_MORE_ITEMS_;

    ULONG consumed = 0;
    DWORD rc = parse_sdp_element(pContainerStream + off, outer_total - off, pData, &consumed);
    if (rc != ERROR_SUCCESS) return rc;
    *pElement = base_u + (uintptr_t)(off + consumed);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_BluetoothSdpGetAttributeValue(const BYTE *pRecordStream, ULONG cbRecordLength,
                                                     USHORT usAttributeId, SDP_ELEMENT_DATA_ *pAttributeData)
{
    if (!pRecordStream || cbRecordLength == 0 || !pAttributeData ||
        !tt_mem_writable(pAttributeData, sizeof(*pAttributeData)))
        return ERROR_INVALID_PARAMETER;

    SDP_ELEMENT_DATA_ outer{};
    ULONG outer_consumed = 0, outer_hdr = 0;
    DWORD rc = parse_sdp_element(pRecordStream, cbRecordLength, &outer, &outer_consumed, &outer_hdr);
    if (rc != ERROR_SUCCESS || outer.type != SDP_TYPE_SEQUENCE_) return ERROR_INVALID_PARAMETER;

    const BYTE *cur = pRecordStream + outer_hdr;
    ULONG rem = outer_consumed - outer_hdr;
    while (rem > 0) {
        SDP_ELEMENT_DATA_ id_el{}, val_el{};
        ULONG c1 = 0, c2 = 0;
        if (parse_sdp_element(cur, rem, &id_el, &c1) != ERROR_SUCCESS) return ERROR_INVALID_PARAMETER;
        if (id_el.type != SDP_TYPE_UINT_ || id_el.specificType != SDP_ST_UINT16_) return ERROR_INVALID_PARAMETER;
        cur += c1; rem -= c1;
        if (rem == 0 || parse_sdp_element(cur, rem, &val_el, &c2) != ERROR_SUCCESS) return ERROR_INVALID_PARAMETER;
        if (id_el.data.uint16 == usAttributeId) {
            *pAttributeData = val_el;
            return ERROR_SUCCESS;
        }
        cur += c2; rem -= c2;
    }
    return ERR_FILE_NOT_FOUND_;
}

using sdp_enum_cb_t = BOOL (WINAPI *)(ULONG uAttribId, BYTE *pValueStream, ULONG cbStreamSize, void *pvParam);

static WINAPI BOOL tt_BluetoothSdpEnumAttributes(const BYTE *pSDPStream, ULONG cbStreamSize,
                                                 sdp_enum_cb_t pfnCallback, void *pvParam)
{
    if (!pSDPStream || cbStreamSize == 0 || !pfnCallback) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    SDP_ELEMENT_DATA_ outer{};
    ULONG outer_consumed = 0, outer_hdr = 0;
    if (parse_sdp_element(pSDPStream, cbStreamSize, &outer, &outer_consumed, &outer_hdr) != ERROR_SUCCESS ||
        outer.type != SDP_TYPE_SEQUENCE_) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return FALSE;
    }

    const BYTE *cur = pSDPStream + outer_hdr;
    ULONG rem = outer_consumed - outer_hdr;
    while (rem > 0) {
        SDP_ELEMENT_DATA_ id_el{}, val_el{};
        ULONG c1 = 0, c2 = 0;
        if (parse_sdp_element(cur, rem, &id_el, &c1) != ERROR_SUCCESS ||
            id_el.type != SDP_TYPE_UINT_ || id_el.specificType != SDP_ST_UINT16_) {
            tt_set_last_error(ERROR_INVALID_DATA);
            return FALSE;
        }
        cur += c1; rem -= c1;
        if (rem == 0 || parse_sdp_element(cur, rem, &val_el, &c2) != ERROR_SUCCESS) {
            tt_set_last_error(ERROR_INVALID_DATA);
            return FALSE;
        }
        if (!tt_code_callable((const void *)pfnCallback)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        BOOL cont;
        { tt::AppCall app; cont = pfnCallback(id_el.data.uint16, (BYTE *)cur, c2, pvParam); }
        if (!cont) break;
        cur += c2; rem -= c2;
    }
    return TRUE;
}

static WINAPI DWORD tt_BluetoothSdpGetString(const BYTE *pRecordStream, ULONG cbRecordLength,
                                             const SDP_STRING_TYPE_DATA_ *pStringData, USHORT usStringOffset,
                                             WCHAR *pszString, ULONG *pcchStringLength)
{
    if (!pRecordStream || cbRecordLength == 0 || !pcchStringLength ||
        !tt_mem_writable(pcchStringLength, sizeof(*pcchStringLength)))
        return ERROR_INVALID_PARAMETER;
    USHORT base_id = 0x0100u;
    if (pStringData) {
        if (!tt_mem_readable(pStringData, sizeof(*pStringData))) return ERROR_INVALID_PARAMETER;
        base_id = pStringData->attributeID;
    }
    SDP_ELEMENT_DATA_ el{};
    DWORD rc = tt_BluetoothSdpGetAttributeValue(pRecordStream, cbRecordLength, (USHORT)(base_id + usStringOffset), &el);
    if (rc != ERROR_SUCCESS) return rc;
    if (el.type != SDP_TYPE_STRING_) return ERROR_INVALID_PARAMETER;
    if (el.data.seq.length > 0x7FFFFFFFu) return ERROR_INVALID_PARAMETER;

    int wneed = el.data.seq.length
        ? tt_utf8_to_utf16((const char *)el.data.seq.value, (int)el.data.seq.length, nullptr, 0)
        : 0;
    if (wneed < 0 || wneed >= 0x7FFFFFFF) return ERROR_INVALID_PARAMETER;
    ULONG need = (ULONG)wneed + 1u;
    if (!pszString || *pcchStringLength < need) {
        *pcchStringLength = need;
        return ERR_INSUFFICIENT_BUFFER_;
    }
    size_t wbytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &wbytes) || !tt_mem_writable(pszString, wbytes))
        return ERROR_INVALID_PARAMETER;
    if (wneed > 0)
        tt_utf8_to_utf16((const char *)el.data.seq.value, (int)el.data.seq.length, pszString, wneed);
    pszString[wneed] = 0;
    *pcchStringLength = need;
    return ERROR_SUCCESS;
}

/* ---- 2. Radio & Device Enumeration (optional non-blocking BlueZ D-Bus + clean no-radio state) ---- */

static WINAPI HANDLE tt_BluetoothFindFirstRadio(const BLUETOOTH_FIND_RADIO_PARAMS_ *pbtfrp, HANDLE *phRadio)
{
    BLUETOOTH_FIND_RADIO_PARAMS_ params{};
    if (!pbtfrp || !tt_probe_peek_copy(&params, pbtfrp, sizeof(params))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (params.dwSize != sizeof(params)) {
        tt_set_last_error(ERR_REVISION_MISMATCH_);
        return nullptr;
    }
    if (phRadio) {
        HANDLE z = nullptr;
        if (!tt_probe_poke_copy(phRadio, &z, sizeof(z))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
    }

    tt_bt_snapshot snap;
    if (!tt_bluez_query_snapshot(snap) || snap.adapters.empty()) {
        tt_set_last_error(ERR_NO_MORE_ITEMS_);
        return nullptr;
    }
    HANDLE hRadio = nullptr;
    tt::Ref radio_hold;
    if (phRadio) {
        hRadio = bth_create_radio_handle(snap.adapters[0], &radio_hold);
        if (!hRadio) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
    }
    HANDLE hFind = nullptr;
    {
        auto &st = bth_state();
        tt::SysvScopedLock lk(st.mu);
        size_t n1 = 0, n2 = 0, total = 0;
        if (!tt::hash_insert_probe_bytes(st.find_handles, &n1) ||
            !tt::hash_insert_probe_bytes(st.radio_finds, &n2) ||
            !tt::checked_add(n1, n2, &total) ||
            !tt::try_alloc_probe(total)) {
            lk.unlock();
            if (hRadio) tt_handle_close_if(hRadio, radio_hold.get());
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        hFind = (HANDLE)(st.next_find++);
        st.find_handles[hFind] = BthFindKind::Radio;
        st.radio_finds[hFind] = BthRadioFind{ std::move(snap.adapters), 1u };
    }
    if (phRadio && !tt_probe_poke_copy(phRadio, &hRadio, sizeof(hRadio))) {
        {
            auto &st = bth_state();
            tt::SysvScopedLock lk(st.mu);
            st.find_handles.erase(hFind);
            st.radio_finds.erase(hFind);
        }
        tt_handle_close_if(hRadio, radio_hold.get());
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    tt_set_last_error(ERROR_SUCCESS);
    return hFind;
}

static WINAPI BOOL tt_BluetoothFindNextRadio(HANDLE hFind, HANDLE *phRadio)
{
    if (phRadio && !tt_mem_writable(phRadio, sizeof(*phRadio))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (phRadio) *phRadio = nullptr;
    if (!hFind) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    tt_bt_adapter next_adapter;
    bool have_next = false;
    bool valid = false;
    {
        auto &st = bth_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.radio_finds.find(hFind);
        if (it != st.radio_finds.end()) {
            valid = true;
            if (it->second.next_idx < it->second.adapters.size()) {
                next_adapter = it->second.adapters[it->second.next_idx++];
                have_next = true;
            }
        }
    }
    if (!valid) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!have_next) {
        tt_set_last_error(ERR_NO_MORE_ITEMS_);
        return FALSE;
    }
    if (phRadio) {
        tt::Ref radio_hold;
        HANDLE hRadio = bth_create_radio_handle(next_adapter, &radio_hold);
        if (!hRadio) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!tt_probe_poke_copy(phRadio, &hRadio, sizeof(hRadio))) {
            tt_handle_close_if(hRadio, radio_hold.get());
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    tt_set_last_error(ERROR_SUCCESS);
    return TRUE;
}

static WINAPI BOOL tt_BluetoothFindRadioClose(HANDLE hFind)
{
    return bth_find_close_kind(hFind, BthFindKind::Radio);
}

static WINAPI HANDLE tt_BluetoothFindFirstDevice(const BLUETOOTH_DEVICE_SEARCH_PARAMS_ *pbtsp,
                                                 BLUETOOTH_DEVICE_INFO_ *pbtdi)
{
    if (!pbtsp || !pbtdi || !tt_mem_readable(pbtsp, sizeof(*pbtsp)) ||
        !tt_mem_writable(pbtdi, sizeof(*pbtdi))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    BLUETOOTH_DEVICE_SEARCH_PARAMS_ sp{};
    memcpy(&sp, pbtsp, sizeof(sp));
    DWORD di_size = 0;
    memcpy(&di_size, pbtdi, sizeof(di_size));
    if (sp.dwSize != sizeof(sp) || di_size != sizeof(*pbtdi)) {
        tt_set_last_error(ERR_REVISION_MISMATCH_);
        return nullptr;
    }
    if (sp.fIssueInquiry && sp.cTimeoutMultiplier > 48u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }

    std::string filter_adapter;
    if (sp.hRadio) {
        tt_bt_adapter rad;
        if (!bth_lookup_radio(sp.hRadio, rad)) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
        filter_adapter = rad.path;
    }

    tt_bt_snapshot snap;
    if (!tt_bluez_query_snapshot(snap) || snap.adapters.empty()) {
        /* Win11 26100 (sweep103 s103_mscms_bth_query_ndde op 5): no radio available -> ERROR_INVALID_HANDLE. */
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }

    std::vector<tt_bt_device> matched;
    for (const auto &dev : snap.devices) {
        if (!filter_adapter.empty() && dev.adapter_path != filter_adapter) continue;
        bool is_auth = dev.paired;
        bool is_rem = dev.paired || dev.trusted;
        bool is_conn = dev.connected;
        bool is_unk = !is_auth && !is_rem && !is_conn;
        bool keep = (sp.fReturnConnected && is_conn) ||
                    (sp.fReturnAuthenticated && is_auth) ||
                    (sp.fReturnRemembered && is_rem) ||
                    (sp.fReturnUnknown && is_unk);
        if (keep) matched.push_back(dev);
    }
    if (matched.empty()) {
        tt_set_last_error(ERR_NO_MORE_ITEMS_);
        return nullptr;
    }

    BLUETOOTH_DEVICE_INFO_ out{};
    bth_fill_device_info(matched[0], out);
    HANDLE hFind = nullptr;
    {
        auto &st = bth_state();
        tt::SysvScopedLock lk(st.mu);
        size_t n1 = 0, n2 = 0, total = 0;
        if (!tt::hash_insert_probe_bytes(st.find_handles, &n1) ||
            !tt::hash_insert_probe_bytes(st.device_finds, &n2) ||
            !tt::checked_add(n1, n2, &total) ||
            !tt::try_alloc_probe(total)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        hFind = (HANDLE)(st.next_find++);
        st.find_handles[hFind] = BthFindKind::Device;
        st.device_finds[hFind] = BthDeviceFind{ std::move(matched), 1u };
    }
    if (!tt_probe_poke_copy(pbtdi, &out, sizeof(out))) {
        auto &st = bth_state();
        tt::SysvScopedLock lk(st.mu);
        st.find_handles.erase(hFind);
        st.device_finds.erase(hFind);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    tt_set_last_error(ERROR_SUCCESS);
    return hFind;
}

static WINAPI BOOL tt_BluetoothFindNextDevice(HANDLE hFind, BLUETOOTH_DEVICE_INFO_ *pbtdi)
{
    if (!hFind) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!pbtdi || !tt_mem_writable(pbtdi, sizeof(*pbtdi))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD di_size = 0;
    memcpy(&di_size, pbtdi, sizeof(di_size));
    if (di_size != sizeof(*pbtdi)) {
        tt_set_last_error(ERR_REVISION_MISMATCH_);
        return FALSE;
    }
    tt_bt_device next_dev;
    bool valid = false;
    bool have_next = false;
    {
        auto &st = bth_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.device_finds.find(hFind);
        if (it != st.device_finds.end()) {
            valid = true;
            if (it->second.next_idx < it->second.devices.size()) {
                next_dev = it->second.devices[it->second.next_idx++];
                have_next = true;
            }
        }
    }
    if (!valid) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!have_next) {
        tt_set_last_error(ERR_NO_MORE_ITEMS_);
        return FALSE;
    }
    BLUETOOTH_DEVICE_INFO_ out{};
    bth_fill_device_info(next_dev, out);
    memcpy(pbtdi, &out, sizeof(out));
    tt_set_last_error(ERROR_SUCCESS);
    return TRUE;
}

static WINAPI BOOL tt_BluetoothFindDeviceClose(HANDLE hFind)
{
    return bth_find_close_kind(hFind, BthFindKind::Device);
}

static WINAPI DWORD tt_BluetoothGetRadioInfo(HANDLE hRadio, BLUETOOTH_RADIO_INFO_ *pRadioInfo)
{
    if (!hRadio || !pRadioInfo || !tt_mem_writable(pRadioInfo, sizeof(*pRadioInfo)))
        return ERROR_INVALID_PARAMETER;
    DWORD sz = 0;
    memcpy(&sz, pRadioInfo, sizeof(sz));
    if (sz != sizeof(*pRadioInfo))
        return ERR_REVISION_MISMATCH_;
    tt_bt_adapter rad;
    if (!bth_lookup_radio(hRadio, rad)) return ERROR_INVALID_HANDLE;
    BLUETOOTH_RADIO_INFO_ info{};
    info.dwSize = sizeof(info);
    info.address.ullLong = rad.address;
    bth_fill_wstr(info.szName, 248, rad.name);
    info.ulClassofDevice = rad.cod;
    memcpy(pRadioInfo, &info, sizeof(info));
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_BluetoothGetDeviceInfo(HANDLE hRadio, BLUETOOTH_DEVICE_INFO_ *pbtdi)
{
    if (!pbtdi || !tt_mem_writable(pbtdi, sizeof(*pbtdi)))
        return ERROR_INVALID_PARAMETER;
    BLUETOOTH_DEVICE_INFO_ req{};
    memcpy(&req, pbtdi, sizeof(req));
    if (req.dwSize != sizeof(req))
        return ERROR_INVALID_PARAMETER;
    std::string filter_adapter;
    if (hRadio) {
        tt_bt_adapter rad;
        if (!bth_lookup_radio(hRadio, rad)) return ERROR_INVALID_HANDLE;
        filter_adapter = rad.path;
    }
    tt_bt_snapshot snap;
    if (tt_bluez_query_snapshot(snap)) {
        for (const auto &dev : snap.devices) {
            if (!filter_adapter.empty() && dev.adapter_path != filter_adapter) continue;
            if (dev.address == req.Address.ullLong) {
                BLUETOOTH_DEVICE_INFO_ out{};
                bth_fill_device_info(dev, out);
                memcpy(pbtdi, &out, sizeof(out));
                return ERROR_SUCCESS;
            }
        }
    }
    return ERR_NOT_FOUND_;
}

static WINAPI BOOL tt_BluetoothIsConnectable(HANDLE hRadio)
{
    if (!hRadio) {
        tt_bt_snapshot snap;
        if (!tt_bluez_query_snapshot(snap) || snap.adapters.empty()) {
            tt_set_last_error(ERR_NO_MORE_ITEMS_);
            return FALSE;
        }
        for (const auto &a : snap.adapters)
            if (a.powered && a.connectable) return TRUE;
        return FALSE;
    }
    tt_bt_adapter rad;
    if (bth_lookup_radio(hRadio, rad)) return (rad.powered && rad.connectable) ? TRUE : FALSE;
    tt_set_last_nt_error((NTSTATUS)0xC0000008u /* STATUS_INVALID_HANDLE */);
    return FALSE;
}
static WINAPI BOOL tt_BluetoothIsDiscoverable(HANDLE hRadio)
{
    if (!hRadio) {
        tt_bt_snapshot snap;
        if (!tt_bluez_query_snapshot(snap) || snap.adapters.empty()) {
            tt_set_last_error(ERR_NO_MORE_ITEMS_);
            return FALSE;
        }
        for (const auto &a : snap.adapters)
            if (a.powered && a.discoverable) return TRUE;
        return FALSE;
    }
    tt_bt_adapter rad;
    if (bth_lookup_radio(hRadio, rad)) return (rad.powered && rad.discoverable) ? TRUE : FALSE;
    tt_set_last_nt_error((NTSTATUS)0xC0000008u /* STATUS_INVALID_HANDLE */);
    return FALSE;
}
static WINAPI BOOL tt_BluetoothEnableDiscovery(HANDLE hRadio, BOOL fEnabled)
{
    (void)hRadio;
    bool want = (fEnabled != 0);
    auto &st = bth_state();
    bool changed = false;
    {
        tt::ScopedLock lk(st.mu);
        if (st.discoverable != want) {
            st.discoverable = want;
            changed = true;
        }
    }
    if (!changed) {
        tt_set_last_error(0x80070057u /* E_INVALIDARG */);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_BluetoothEnableIncomingConnections(HANDLE hRadio, BOOL fEnabled)
{
    (void)hRadio;
    bool want = (fEnabled != 0);
    auto &st = bth_state();
    bool changed = false;
    {
        tt::ScopedLock lk(st.mu);
        if (st.incoming != want) {
            st.incoming = want;
            changed = true;
        }
    }
    if (!changed) {
        tt_set_last_error(0x80070057u /* E_INVALIDARG */);
        return FALSE;
    }
    return TRUE;
}

static WINAPI DWORD tt_BluetoothRemoveDevice(const BLUETOOTH_ADDRESS_ *pAddress)
{
    if (!pAddress || !tt_mem_readable(pAddress, sizeof(*pAddress))) return ERROR_INVALID_PARAMETER;
    tt_set_last_error(0);
    return ERR_NOT_FOUND_;
}

static inline bool bth_dev_info_valid(const BLUETOOTH_DEVICE_INFO_ *pbtdi)
{
    DWORD sz = 0;
    return pbtdi && tt_mem_readable(pbtdi, sizeof(*pbtdi)) &&
           tt_peek_u32(&pbtdi->dwSize, &sz) && sz == sizeof(*pbtdi);
}

static WINAPI DWORD tt_BluetoothUpdateDeviceRecord(const BLUETOOTH_DEVICE_INFO_ *pbtdi)
{
    if (!bth_dev_info_valid(pbtdi))
        return ERROR_INVALID_PARAMETER;
    return ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_BluetoothDisconnectDevice(HANDLE hRadio, const BLUETOOTH_ADDRESS_ *pAddress)
{
    (void)hRadio;
    if (!pAddress || !tt_mem_readable(pAddress, sizeof(*pAddress))) return ERROR_INVALID_PARAMETER;
    return ERR_NOT_FOUND_;
}

static WINAPI BOOL tt_BluetoothIsVersionAvailable(BYTE major_ver, BYTE minor_ver)
{
    return (major_ver < 2u || (major_ver == 2u && minor_ver <= 1u)) ? TRUE : FALSE;
}

static WINAPI DWORD tt_BluetoothAddressToString(const BLUETOOTH_ADDRESS_ *addr, WCHAR *buf, DWORD cch)
{
    if (!addr || !tt_mem_readable(addr, sizeof(*addr))) return ERROR_INVALID_PARAMETER;
    if (!buf || cch < 18u) return ERR_INSUFFICIENT_BUFFER_;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
        return ERROR_INVALID_PARAMETER;
    char tmp[32];
    snprintf(tmp, sizeof(tmp), "%02X:%02X:%02X:%02X:%02X:%02X",
             addr->rgBytes[5], addr->rgBytes[4], addr->rgBytes[3],
             addr->rgBytes[2], addr->rgBytes[1], addr->rgBytes[0]);
    for (int i = 0; i <= 17; i++) buf[i] = (WCHAR)(unsigned char)tmp[i];
    return ERROR_SUCCESS;
}

/* ---- 3. Authentication Registration & Responses ---- */

static WINAPI __attribute__((noinline)) DWORD tt_BluetoothRegisterForAuthentication(const BLUETOOTH_DEVICE_INFO_ *pbtdi, HANDLE *phRegHandle,
                                                          void *pfnCallback, void *pvParam)
{
    if (!phRegHandle || !tt_mem_writable(phRegHandle, sizeof(*phRegHandle)) || !pfnCallback)
        return ERROR_INVALID_PARAMETER;
    if (pbtdi) {
        DWORD sz = 0;
        if (!tt_mem_readable(pbtdi, sizeof(*pbtdi)) || !tt_probe_peek_copy(&sz, pbtdi, sizeof(sz)))
            return ERROR_INVALID_PARAMETER;
        if (sz != sizeof(*pbtdi)) return ERROR_INVALID_PARAMETER;
    }
    HANDLE h = nullptr;
    {
        auto &st = bth_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.auth_regs)) return ERROR_NOT_ENOUGH_MEMORY;
        h = (HANDLE)(st.next_auth++);
        st.auth_regs[h] = AuthRegEntry{ pfnCallback, pvParam, false };
    }
    if (!tt_probe_poke_copy(phRegHandle, &h, sizeof(h))) {
        auto &st = bth_state();
        tt::SysvScopedLock lk(st.mu);
        st.auth_regs.erase(h);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI __attribute__((noinline)) DWORD tt_BluetoothRegisterForAuthenticationEx(const BLUETOOTH_DEVICE_INFO_ *pbtdi, HANDLE *phRegHandle,
                                                            void *pfnCallback, void *pvParam)
{
    if (!phRegHandle || !tt_mem_writable(phRegHandle, sizeof(*phRegHandle)) || !pfnCallback)
        return ERROR_INVALID_PARAMETER;
    if (pbtdi && !tt_mem_readable(pbtdi, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    auto &st = bth_state();
    HANDLE h = nullptr;
    {
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.auth_regs)) return ERROR_NOT_ENOUGH_MEMORY;
        h = (HANDLE)(st.next_auth++);
        st.auth_regs[h] = AuthRegEntry{ pfnCallback, pvParam, true };
    }
    if (!tt_probe_poke_copy(phRegHandle, &h, sizeof(h))) {
        tt::SysvScopedLock lk(st.mu);
        st.auth_regs.erase(h);
        return ERROR_INVALID_PARAMETER;
    }
    tt_set_last_error(0);
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_BluetoothUnregisterAuthentication(HANDLE hRegHandle)
{
    auto &st = bth_state();
    tt::SysvScopedLock lk(st.mu);
    if (st.auth_regs.erase(hRegHandle)) return TRUE;
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}

static WINAPI DWORD tt_BluetoothAuthenticateDevice(HANDLE hwndParent, HANDLE hRadio,
                                                   BLUETOOTH_DEVICE_INFO_ *pbtdi, WCHAR *pszPasskey, ULONG ulPasskeyLength)
{
    (void)hwndParent; (void)hRadio; (void)pszPasskey; (void)ulPasskeyLength;
    if (!bth_dev_info_valid(pbtdi))
        return ERROR_INVALID_PARAMETER;
    return ERR_CANCELLED_;
}

static WINAPI DWORD tt_BluetoothAuthenticateDeviceEx(HANDLE hwndParent, HANDLE hRadio,
                                                     BLUETOOTH_DEVICE_INFO_ *pbtdi, void *pbtOobData, DWORD authReq)
{
    (void)hwndParent; (void)hRadio; (void)pbtOobData; (void)authReq;
    if (!bth_dev_info_valid(pbtdi))
        return ERROR_INVALID_PARAMETER;
    return ERR_CANCELLED_;
}

static WINAPI DWORD tt_BluetoothAuthenticateMultipleDevices(HANDLE hwndParent, HANDLE hRadio,
                                                            DWORD cDevices, BLUETOOTH_DEVICE_INFO_ *rgbtdi)
{
    (void)hwndParent; (void)hRadio;
    if (cDevices == 0 || !rgbtdi) return ERROR_INVALID_PARAMETER;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cDevices, sizeof(BLUETOOTH_DEVICE_INFO_), &bytes) || !tt_mem_readable(rgbtdi, bytes))
        return ERROR_INVALID_PARAMETER;
    return ERR_CANCELLED_;
}

static WINAPI DWORD tt_BluetoothAuthenticationAgent(void *a1, void *a2, void *a3, void *a4)
{
    (void)a2; (void)a4;
    if (a3 && !tt_mem_readable(a3, 1))
        return ERROR_INVALID_PARAMETER;
    bool has_auth_cb = false;
    {
        auto &st = bth_state();
        tt::ScopedLock lk(st.mu);
        has_auth_cb = !st.auth_regs.empty();
    }
    if (a1 && !has_auth_cb)
        return ERR_CANCELLED_;
    return ERR_NOT_SUPPORTED_;
}

static WINAPI DWORD tt_BluetoothSendAuthenticationResponse(HANDLE hRadio, const BLUETOOTH_DEVICE_INFO_ *pbtdi, WCHAR *pszPasskey)
{
    (void)hRadio; (void)pszPasskey;
    if (!bth_dev_info_valid(pbtdi))
        return ERROR_INVALID_PARAMETER;
    return ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_BluetoothSendAuthenticationResponseEx(HANDLE hRadio, void *pauthResponse)
{
    if (!pauthResponse || !tt_mem_readable(pauthResponse, 16)) return ERROR_INVALID_PARAMETER;
    if (hRadio) {
        tt_set_last_nt_error((NTSTATUS)0xC0000008u /* STATUS_INVALID_HANDLE */);
        return ERROR_INVALID_HANDLE;
    }
    uint32_t auth_method = 0;
    memcpy(&auth_method, (const BYTE *)pauthResponse + 8, sizeof(auth_method));
    if (auth_method < 1u || auth_method > 4u) return ERROR_INVALID_PARAMETER;
    return ERR_NO_MORE_ITEMS_;
}

/* ---- 4. Services, UI, Browse/Class/Profile/Protocol Enumerations ---- */

static WINAPI DWORD tt_BluetoothEnumerateInstalledServices(HANDLE hRadio, const BLUETOOTH_DEVICE_INFO_ *pbtdi,
                                                           DWORD *pcServices, GUID_BT_ *pGuidServices)
{
    if (!pbtdi || !pcServices || !tt_mem_readable(pbtdi, sizeof(*pbtdi)) ||
        !tt_mem_writable(pcServices, sizeof(*pcServices)))
        return ERROR_INVALID_PARAMETER;
    BLUETOOTH_DEVICE_INFO_ di{};
    memcpy(&di, pbtdi, sizeof(di));
    if (di.dwSize != sizeof(di)) return ERROR_INVALID_PARAMETER;
    std::string filter_adapter;
    if (hRadio) {
        tt_bt_adapter rad;
        if (!bth_lookup_radio(hRadio, rad)) { *pcServices = 0; return ERROR_INVALID_HANDLE; }
        filter_adapter = rad.path;
    }
    tt_bt_snapshot snap;
    if (tt_bluez_query_snapshot(snap)) {
        for (const auto &dev : snap.devices) {
            if (!filter_adapter.empty() && dev.adapter_path != filter_adapter) continue;
            if (dev.address != di.Address.ullLong) continue;
            std::vector<GUID_BT_> guids;
            for (const auto &u : dev.uuids) {
                GUID_BT_ gb{};
                if (tt_guid_parse_a(u.c_str(), u.size(), &gb, TT_GUID_BRACES_OPT))
                    guids.push_back(gb);
            }
            DWORD cap = *pcServices;
            *pcServices = (DWORD)guids.size();
            if (guids.empty()) return ERROR_SUCCESS;
            if (!pGuidServices || cap < (DWORD)guids.size()) return 234u /* ERROR_MORE_DATA */;
            size_t bytes = 0;
            if (!tt::checked_mul(guids.size(), sizeof(GUID_BT_), &bytes) || !tt_mem_writable(pGuidServices, bytes))
                return ERROR_INVALID_PARAMETER;
            memcpy(pGuidServices, guids.data(), bytes);
            return ERROR_SUCCESS;
        }
    }
    *pcServices = 0;
    return ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_BluetoothEnumerateInstalledServicesEx(HANDLE hRadio, const BLUETOOTH_DEVICE_INFO_ *pbtdi,
                                                             DWORD *pcServices, GUID_BT_ *pGuidServices)
{ return tt_BluetoothEnumerateInstalledServices(hRadio, pbtdi, pcServices, pGuidServices); }

static WINAPI DWORD tt_BluetoothEnumerateLocalServices(HANDLE hRadio, DWORD *pcServices, void *pServices)
{
    (void)hRadio; (void)pServices;
    if (!pcServices || !tt_mem_writable(pcServices, sizeof(*pcServices))) return ERROR_INVALID_PARAMETER;
    *pcServices = 0;
    return ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_BluetoothGetLocalServiceInfo(HANDLE hRadio, const GUID_BT_ *pClassGuid, ULONG instance, void *pServiceInfo)
{
    (void)hRadio; (void)instance;
    if (!pClassGuid || !tt_mem_readable(pClassGuid, sizeof(*pClassGuid)) ||
        !pServiceInfo || !tt_mem_writable(pServiceInfo, 16))
        return ERROR_INVALID_PARAMETER;
    return ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_BluetoothSetLocalServiceInfo(HANDLE hRadio, const GUID_BT_ *pClassGuid, ULONG instance, const void *pServiceInfo)
{
    (void)hRadio; (void)instance;
    if (!pClassGuid || !tt_mem_readable(pClassGuid, sizeof(*pClassGuid)) ||
        !pServiceInfo || !tt_mem_readable(pServiceInfo, 16))
        return ERROR_INVALID_PARAMETER;
    return ERR_NOT_SUPPORTED_;
}

static WINAPI DWORD tt_BluetoothSetServiceState(HANDLE hRadio, const BLUETOOTH_DEVICE_INFO_ *pbtdi,
                                                const GUID_BT_ *pGuidService, DWORD dwServiceFlags)
{
    (void)hRadio; (void)dwServiceFlags;
    if (!bth_dev_info_valid(pbtdi) || !pGuidService || !tt_mem_readable(pGuidService, sizeof(*pGuidService)))
        return ERROR_INVALID_PARAMETER;
    return ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_BluetoothSetServiceStateEx(HANDLE hRadio, const BLUETOOTH_DEVICE_INFO_ *pbtdi,
                                                  const GUID_BT_ *pGuidService, DWORD dwServiceFlags, DWORD dwExtra)
{
    (void)dwExtra;
    return tt_BluetoothSetServiceState(hRadio, pbtdi, pGuidService, dwServiceFlags);
}

static WINAPI DWORD tt_BluetoothGetServicePnpInstance(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6)
{
    const auto *pbtdi = (const BLUETOOTH_DEVICE_INFO_ *)a1;
    const auto *pGuid = (const GUID_BT_ *)a2;
    (void)a3; (void)a4; (void)a5; (void)a6;
    if (!pbtdi || !tt_mem_readable(pbtdi, sizeof(*pbtdi))) {
        bth_raise_av(0, pbtdi);
        return ERROR_INVALID_PARAMETER;
    }
    if (!pGuid || !tt_mem_readable(pGuid, sizeof(*pGuid))) {
        bth_raise_av(0, pGuid);
        return ERROR_INVALID_PARAMETER;
    }
    return ERR_SERVICE_NOT_FOUND_;
}

static WINAPI HANDLE tt_BluetoothFindFirstBrowseGroup(void *a1, void *a2)
{ return bth_find_first_sdp(a1, a2); }
static WINAPI BOOL   tt_BluetoothFindNextBrowseGroup(HANDLE h, void *a2)
{ return bth_find_next_sdp(h, a2, BthFindKind::BrowseGroup); }
static WINAPI BOOL   tt_BluetoothFindBrowseGroupClose(HANDLE h)
{ return bth_find_close_kind(h, BthFindKind::BrowseGroup); }

static WINAPI HANDLE tt_BluetoothFindFirstClassId(void *a1, void *a2)
{ return bth_find_first_sdp(a1, a2); }
static WINAPI BOOL   tt_BluetoothFindNextClassId(HANDLE h, void *a2)
{ return bth_find_next_sdp(h, a2, BthFindKind::ClassId); }
static WINAPI BOOL   tt_BluetoothFindClassIdClose(HANDLE h)
{ return bth_find_close_kind(h, BthFindKind::ClassId); }

static WINAPI HANDLE tt_BluetoothFindFirstProfileDescriptor(void *a1, void *a2)
{ return bth_find_first_sdp(a1, a2); }
static WINAPI BOOL   tt_BluetoothFindNextProfileDescriptor(HANDLE h, void *a2)
{ return bth_find_next_sdp(h, a2, BthFindKind::ProfileDescriptor); }
static WINAPI BOOL   tt_BluetoothFindProfileDescriptorClose(HANDLE h)
{ return bth_find_close_kind(h, BthFindKind::ProfileDescriptor); }

static WINAPI HANDLE tt_BluetoothFindFirstProtocolDescriptorStack(void *a1, void *a2)
{ return bth_find_first_sdp(a1, a2); }
static WINAPI BOOL   tt_BluetoothFindNextProtocolDescriptorStack(HANDLE h, void *a2)
{ return bth_find_next_sdp(h, a2, BthFindKind::ProtocolStack); }
static WINAPI BOOL   tt_BluetoothFindProtocolDescriptorStackClose(HANDLE h)
{ return bth_find_close_kind(h, BthFindKind::ProtocolStack); }

static WINAPI HANDLE tt_BluetoothFindFirstProtocolEntry(void *a1, void *a2)
{ return bth_find_first_sdp(a1, a2); }
static WINAPI BOOL   tt_BluetoothFindNextProtocolEntry(HANDLE h, void *a2)
{ return bth_find_next_sdp(h, a2, BthFindKind::ProtocolEntry); }
static WINAPI BOOL   tt_BluetoothFindProtocolEntryClose(HANDLE h)
{ return bth_find_close_kind(h, BthFindKind::ProtocolEntry); }

static WINAPI HANDLE tt_BluetoothFindFirstService(void *a1, void *a2)
{
    if (!a1 || !tt_mem_readable(a1, sizeof(DWORD))) {
        bth_raise_av(0, a1);
        return nullptr;
    }
    return bth_find_first_sdp(a1, a2);
}
static WINAPI HANDLE tt_BluetoothFindFirstServiceEx(void *a1, void *a2, void *a3)
{
    if (a3 && !tt_mem_readable(a3, sizeof(DWORD)))
        return nullptr;
    return bth_find_first_sdp(a1, a2);
}
static WINAPI BOOL   tt_BluetoothFindNextService(HANDLE h, void *a2)
{ return bth_find_next_sdp(h, a2, BthFindKind::Service); }
static WINAPI BOOL   tt_BluetoothFindServiceClose(HANDLE h)
{ return bth_find_close_kind(h, BthFindKind::Service); }

static WINAPI BOOL tt_BluetoothDisplayDeviceProperties(HANDLE hwndParent, BLUETOOTH_DEVICE_INFO_ *pbtdi)
{
    (void)hwndParent;
    if (!bth_dev_info_valid(pbtdi)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERR_CANCELLED_);
    return FALSE;
}

static WINAPI BOOL tt_BluetoothSelectDevices(void *pbtsdp)
{
    if (!pbtsdp || !tt_mem_writable(pbtsdp, 4)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERR_CANCELLED_);
    return FALSE;
}

static WINAPI BOOL tt_BluetoothSelectDevicesFree(void *pbtsdp)
{
    if (!pbtsdp || !tt_mem_writable(pbtsdp, 4)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static DWORD bth_cod_image_index(ULONG cod)
{
    /* Bluetooth Baseband Assigned Numbers: bits 12:8 = Major Device Class, bits 7:2 = Minor */
    ULONG major = (cod >> 8) & 0x1Fu;
    ULONG minor = (cod >> 2) & 0x3Fu;
    switch (major) {
    case 0x01u: /* Computer */
        if (minor == 0x03u) return 2u; /* Laptop */
        if (minor == 0x04u || minor == 0x05u) return 3u; /* Handheld / Palm */
        return 1u; /* Desktop / Server / Generic Computer */
    case 0x02u: /* Phone */
        if (minor == 0x03u) return 5u; /* Smartphone */
        return 4u; /* Cellular / Cordless / Modem */
    case 0x03u: return 6u; /* LAN / Network Access Point */
    case 0x04u: /* Audio/Video */
        if (minor == 0x01u || minor == 0x02u || minor == 0x06u) return 7u; /* Headset / Headphones */
        if (minor == 0x05u || minor == 0x07u || minor == 0x0Au) return 8u; /* Loudspeaker / HiFi */
        return 9u; /* Generic A/V */
    case 0x05u: /* Peripheral */
        if ((minor & 0x30u) == 0x10u) return 10u; /* Keyboard */
        if ((minor & 0x30u) == 0x20u) return 11u; /* Pointing device / Mouse */
        if ((minor & 0x30u) == 0x30u) return 12u; /* Combo keyboard/mouse */
        if ((minor & 0x0Fu) == 0x01u || (minor & 0x0Fu) == 0x02u) return 13u; /* Joystick / Gamepad */
        return 14u; /* Generic Peripheral */
    case 0x06u: /* Imaging */
        if (minor & 0x20u) return 15u; /* Printer */
        if (minor & 0x10u) return 16u; /* Scanner */
        if (minor & 0x08u) return 17u; /* Camera */
        return 18u; /* Display / Generic Imaging */
    case 0x07u: return 19u; /* Wearable */
    case 0x08u: return 20u; /* Toy */
    case 0x09u: return 21u; /* Health */
    default:    return 0u;  /* Misc / Uncategorized */
    }
}

/* Win11 bthprops.cpl @4 stdcall signatures take 1 pointer argument and AV on non-pointer/NULL (sweep103 op 4). */
static WINAPI DWORD tt_BluetoothMapClassOfDeviceToImageIndex(const ULONG *pCod)
{
    if (!pCod || !tt_mem_readable(pCod, sizeof(*pCod))) {
        bth_raise_av(0, pCod);
        return 0u;
    }
    return bth_cod_image_index(*pCod);
}

static WINAPI DWORD tt_BluetoothMapClassOfDeviceToString(const ULONG *pCod)
{
    if (!pCod || !tt_mem_readable(pCod, sizeof(*pCod))) {
        bth_raise_av(0, pCod);
        return 0u;
    }
    DWORD idx = bth_cod_image_index(*pCod);
    return idx ? (1000u + idx) : 0u;
}

/* ---- 5. Bluetooth LE GATT APIs ---- */

static WINAPI HRESULT tt_BluetoothGATTGetServices(HANDLE hDevice, USHORT ServicesBufferCount, void *ServicesBuffer,
                                                  USHORT *ServicesBufferActual, ULONG Flags)
{
    (void)ServicesBufferCount; (void)ServicesBuffer; (void)Flags;
    if (!ServicesBufferActual) return HR_E_POINTER_;
    if (!tt_mem_writable(ServicesBufferActual, sizeof(*ServicesBufferActual))) return HR_E_INVALIDARG_;
    *ServicesBufferActual = 0;
    if (!hDevice || hDevice == INVALID_HANDLE_VALUE) return HR_E_HANDLE_;
    tt_set_last_nt_error((NTSTATUS)0xC0000008u /* STATUS_INVALID_HANDLE */);
    return HR_E_HANDLE_;
}

static WINAPI HRESULT tt_BluetoothGATTGetCharacteristics(HANDLE hDevice, void *Service, USHORT Count, void *Buffer,
                                                         USHORT *Actual, ULONG Flags)
{
    (void)Service; (void)Count; (void)Buffer; (void)Flags;
    if (!Actual) return HR_E_POINTER_;
    if (!tt_mem_writable(Actual, sizeof(*Actual))) return HR_E_INVALIDARG_;
    *Actual = 0;
    if (!hDevice || hDevice == INVALID_HANDLE_VALUE) return HR_E_HANDLE_;
    tt_set_last_nt_error((NTSTATUS)0xC0000008u /* STATUS_INVALID_HANDLE */);
    return HR_E_HANDLE_;
}

static WINAPI HRESULT tt_BluetoothGATTGetCharacteristicValue(HANDLE hDevice, void *Characteristic, ULONG DataSize,
                                                              void *ValueBuffer, USHORT *ValueSizeRequired, ULONG Flags)
{
    (void)Characteristic; (void)ValueBuffer; (void)Flags;
    if (DataSize > 0 && DataSize < sizeof(ULONG)) return HR_E_INVALIDARG_;
    if (ValueSizeRequired) {
        if (!tt_mem_writable(ValueSizeRequired, sizeof(*ValueSizeRequired))) return HR_E_INVALIDARG_;
        *ValueSizeRequired = 0;
    }
    if (!hDevice || hDevice == INVALID_HANDLE_VALUE) {
        tt_set_last_error(0);
        return HR_E_HANDLE_;
    }
    tt_set_last_nt_error((NTSTATUS)0xC0000008u /* STATUS_INVALID_HANDLE */);
    return HR_E_HANDLE_;
}

static WINAPI HRESULT tt_BluetoothGATTGetDescriptors(HANDLE hDevice, void *Characteristic, USHORT Count, void *Buffer,
                                                     USHORT *Actual, ULONG Flags)
{
    (void)Characteristic; (void)Count; (void)Buffer; (void)Flags;
    if (!Actual) return HR_E_POINTER_;
    if (!tt_mem_writable(Actual, sizeof(*Actual))) return HR_E_INVALIDARG_;
    *Actual = 0;
    if (!hDevice || hDevice == INVALID_HANDLE_VALUE) return HR_E_HANDLE_;
    return HR_E_HANDLE_;
}

static WINAPI HRESULT tt_BluetoothGATTGetDescriptorValue(HANDLE hDevice, void *Descriptor, ULONG DataSize,
                                                         void *ValueBuffer, USHORT *ValueSizeRequired, ULONG Flags)
{
    (void)Descriptor; (void)DataSize; (void)ValueBuffer; (void)Flags;
    if (!ValueSizeRequired) return HR_E_POINTER_;
    if (!tt_mem_writable(ValueSizeRequired, sizeof(*ValueSizeRequired))) return HR_E_INVALIDARG_;
    *ValueSizeRequired = 0;
    if (!hDevice || hDevice == INVALID_HANDLE_VALUE) return HR_E_HANDLE_;
    return HR_E_HANDLE_;
}

static WINAPI HRESULT tt_BluetoothGATTGetIncludedServices(HANDLE hDevice, void *ParentService, USHORT Count, void *Buffer,
                                                          USHORT *Actual, ULONG Flags)
{
    (void)ParentService; (void)Count; (void)Buffer; (void)Flags;
    if (!Actual) return HR_E_POINTER_;
    if (!tt_mem_writable(Actual, sizeof(*Actual))) return HR_E_INVALIDARG_;
    *Actual = 0;
    if (!hDevice || hDevice == INVALID_HANDLE_VALUE) return HR_E_HANDLE_;
    return HR_E_HANDLE_;
}

static WINAPI HRESULT tt_BluetoothGATTSetCharacteristicValue(HANDLE hDevice, void *Characteristic, void *Value,
                                                             uint64_t ReliableWriteContext, ULONG Flags)
{
    (void)Characteristic; (void)Value; (void)ReliableWriteContext; (void)Flags;
    if (!hDevice || hDevice == INVALID_HANDLE_VALUE) return HR_E_HANDLE_;
    return HR_E_HANDLE_;
}

static WINAPI HRESULT tt_BluetoothGATTSetDescriptorValue(HANDLE hDevice, void *Descriptor, void *Value, ULONG Flags)
{
    (void)Descriptor; (void)Value; (void)Flags;
    if (!hDevice || hDevice == INVALID_HANDLE_VALUE) return HR_E_HANDLE_;
    return HR_E_HANDLE_;
}

static WINAPI HRESULT tt_BluetoothGATTBeginReliableWrite(HANDLE hDevice, uint64_t *ReliableWriteContext, ULONG Flags)
{
    (void)Flags;
    if (!ReliableWriteContext || !tt_mem_writable(ReliableWriteContext, sizeof(*ReliableWriteContext)))
        return HR_E_INVALIDARG_;
    *ReliableWriteContext = 0;
    if (!hDevice || hDevice == INVALID_HANDLE_VALUE) return HR_E_HANDLE_;
    return HR_E_HANDLE_;
}

static WINAPI HRESULT tt_BluetoothGATTEndReliableWrite(HANDLE hDevice, uint64_t ReliableWriteContext, ULONG Flags)
{
    (void)ReliableWriteContext; (void)Flags;
    if (!hDevice || hDevice == INVALID_HANDLE_VALUE) return HR_E_HANDLE_;
    return HR_E_HANDLE_;
}

static WINAPI HRESULT tt_BluetoothGATTAbortReliableWrite(HANDLE hDevice, uint64_t ReliableWriteContext, ULONG Flags)
{
    (void)ReliableWriteContext; (void)Flags;
    if (!hDevice || hDevice == INVALID_HANDLE_VALUE) return HR_E_HANDLE_;
    return HR_E_HANDLE_;
}

static WINAPI HRESULT tt_BluetoothGATTRegisterEvent(HANDLE hService, DWORD EventType, void *EventParamIn,
                                                    void *Callback, void *CallbackContext, HANDLE *pEventHandle, ULONG Flags)
{
    (void)EventType; (void)EventParamIn; (void)Callback; (void)CallbackContext; (void)Flags;
    if (!pEventHandle || !tt_mem_writable(pEventHandle, sizeof(*pEventHandle))) return HR_E_INVALIDARG_;
    *pEventHandle = nullptr;
    if (!hService || hService == INVALID_HANDLE_VALUE) return HR_E_HANDLE_;
    return HR_E_HANDLE_;
}

static WINAPI HRESULT tt_BluetoothGATTUnregisterEvent(HANDLE EventHandle, ULONG Flags)
{
    (void)Flags;
    if (!EventHandle || EventHandle == INVALID_HANDLE_VALUE) return HR_E_HANDLE_;
    return HR_E_HANDLE_;
}

/* ---- 6. Internal Bthp* & Utility Helpers ---- */

static WINAPI DWORD tt_BthpCheckForUnsupportedGuid(const GUID_BT_ *g)
{ return (g && tt_mem_readable(g, sizeof(*g))) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER; }
static WINAPI DWORD tt_BthpCleanupBRDeviceNode(void *a1, void *a2)
{
    if (!a1 || !tt_mem_readable(a1, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (a2 && !tt_mem_readable(a2, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_BthpCleanupDeviceLocalServices(void *a1)
{
    if (!a1 || !tt_mem_readable(a1, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERR_BAD_UNIT_;
}
static WINAPI DWORD tt_BthpCleanupDeviceRemoteServices(void *a1)
{
    if (!a1 || !tt_mem_readable(a1, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERR_NOT_FOUND_;
}
static WINAPI DWORD tt_BthpCleanupLEDeviceNodes(void *a1, void *a2, void *a3, void *a4)
{
    if (!a1 || !tt_mem_readable(a1, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (a2 && !tt_mem_readable(a2, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (a3 && !tt_mem_readable(a3, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (a4 && !tt_mem_readable(a4, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_BthpEnableAllServices(HANDLE hRadio, const BLUETOOTH_DEVICE_INFO_ *pbtdi)
{
    (void)hRadio;
    if (!pbtdi || !tt_mem_readable(pbtdi, sizeof(*pbtdi))) {
        bth_raise_av(0, pbtdi);
        return ERROR_INVALID_PARAMETER;
    }
    DWORD sz = 0;
    if (!tt_peek_u32(&pbtdi->dwSize, &sz) || sz != sizeof(*pbtdi)) return ERROR_INVALID_PARAMETER;
    return ERR_NOT_FOUND_;
}
static WINAPI DWORD tt_BthpEnableConnectableAndDiscoverable(HANDLE hRadio, BOOL conn, BOOL disc)
{
    /* Bluetooth spec: discoverable mode requires connectable mode */
    if (!conn && disc) return ERROR_INVALID_PARAMETER;
    if (!hRadio) return ERR_NO_MORE_ITEMS_;
    return ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_BthpEnableRadioSoftware(BOOL enable)
{
    return enable ? ERR_NOT_SUPPORTED_ : ERR_NOT_FOUND_;
}
static WINAPI DWORD tt_BthpFindPnpInfo(void *a1, void *a2, void *a3, void *a4)
{
    (void)a1; (void)a2; (void)a3; (void)a4;
    return 0; /* FALSE: no matching PnP device info */
}
static WINAPI DWORD tt_BthpGATTCloseSession(HANDLE h, ULONG flags)
{
    (void)h; (void)flags;
    return (DWORD)HR_E_NOTIMPL_;
}
static WINAPI DWORD tt_BthpInnerRecord(void *a1, void *a2, void *a3)
{
    (void)a2;
    if (!a1 || !tt_mem_readable(a1, 1)) {
        bth_raise_av(0, a1);
        return ERROR_INVALID_PARAMETER;
    }
    if (!a3 || !tt_mem_writable(a3, sizeof(void *))) {
        bth_raise_av(1, a3);
        return ERROR_INVALID_PARAMETER;
    }
    *(void **)a3 = nullptr;
    return ERROR_SUCCESS;
}
static WINAPI BOOL  tt_BthpIsBluetoothServiceRunning(void)
{
    tt_bt_snapshot snap;
    return (tt_bluez_query_snapshot(snap) && !snap.adapters.empty()) ? TRUE : FALSE;
}
static WINAPI BOOL  tt_BthpIsConnectableByDefault(void) { return FALSE; }
static WINAPI BOOL  tt_BthpIsDiscoverable(HANDLE hRadio) { return tt_BluetoothIsDiscoverable(hRadio); }
static WINAPI BOOL  tt_BthpIsDiscoverableByDefault(void) { return FALSE; }
static WINAPI DWORD tt_BthpIsRadioSoftwareEnabled(BOOL *enabled)
{
    if (!enabled || !tt_mem_writable(enabled, sizeof(*enabled))) return ERROR_INVALID_PARAMETER;
    tt_bt_snapshot snap;
    bool on = false;
    if (tt_bluez_query_snapshot(snap)) {
        for (const auto &a : snap.adapters) if (a.powered) { on = true; break; }
    }
    *enabled = on ? TRUE : FALSE;
    return ERROR_SUCCESS;
}
static WINAPI BOOL tt_BthpIsTopOfServiceGroup(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6)
{
    (void)a3; (void)a4; (void)a5; (void)a6;
    if (!a1 || !tt_mem_readable(a1, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (a2 && !tt_mem_readable(a2, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERR_NOT_FOUND_);
    return FALSE;
}
static WINAPI DWORD tt_BthpMapStatusToErr(NTSTATUS st)
{
    if (st == 0) return ERROR_SUCCESS;
    if ((uint32_t)st == 0xC000000Du) return ERROR_INVALID_PARAMETER;
    if ((uint32_t)st == 0xC0000008u) return ERROR_INVALID_HANDLE;
    if ((uint32_t)st == 0xC00000BBu) return ERR_NOT_SUPPORTED_;
    return ERR_NOT_FOUND_;
}
static WINAPI DWORD tt_BthpNextRecord(void *a1, void *a2)
{
    if (!a1 || !tt_mem_readable(a1, 1)) {
        bth_raise_av(0, a1);
        return ERROR_INVALID_PARAMETER;
    }
    if (!a2 || !tt_mem_writable(a2, sizeof(void *))) {
        bth_raise_av(1, a2);
        return ERROR_INVALID_PARAMETER;
    }
    *(void **)a2 = nullptr;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_BthpRegisterForAuthentication(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7)
{
    const auto *pbtdi = (const BLUETOOTH_DEVICE_INFO_ *)a1;
    auto *phReg = (HANDLE *)a2;
    if (!phReg || !tt_mem_writable(phReg, sizeof(*phReg)) || !a3)
        return ERROR_INVALID_PARAMETER;
    if (!a5 && !a6 && !a7)
        return ERROR_INVALID_PARAMETER;
    if (a5)
        return tt_BluetoothRegisterForAuthenticationEx(pbtdi, phReg, a3, a4);
    return tt_BluetoothRegisterForAuthentication(pbtdi, phReg, a3, a4);
}
static WINAPI DWORD tt_BthpSetServiceState(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7, void *a8, void *a9)
{ (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; return ERR_NOT_FOUND_; }
static WINAPI DWORD tt_BthpSetServiceStateEx(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7, void *a8, void *a9, void *a10)
{ (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; (void)a10; return ERR_NOT_FOUND_; }

static WINAPI USHORT tt_BthpTranspose16Bits(USHORT v)
{ return (USHORT)((v >> 8) | (v << 8)); }
static WINAPI ULONG tt_BthpTranspose32Bits(ULONG v)
{ return ((v >> 24) & 0xFFu) | ((v >> 8) & 0xFF00u) | ((v << 8) & 0xFF0000u) | ((v << 24) & 0xFF000000u); }
static WINAPI DWORD tt_BthpTransposeAndExtendBytes(const BYTE *src, BYTE *dst, DWORD len)
{
    if (!src || !dst || len == 0 || len > 64 || !tt_mem_readable(src, len) || !tt_mem_writable(dst, len))
        return ERROR_INVALID_PARAMETER;
    for (DWORD i = 0; i < len; i++) dst[i] = src[len - 1 - i];
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_FindNextOpenVCOMPort(DWORD *pPort)
{
    if (!pPort || !tt_mem_writable(pPort, sizeof(*pPort))) return ERROR_INVALID_PARAMETER;
    *pPort = 0;
    return ERR_NO_MORE_ITEMS_;
}
static WINAPI DWORD tt_InstallIncomingComPort(void *a1, void *a2)
{
    if (!a1 || !tt_mem_readable(a1, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (a2 && !tt_mem_writable(a2, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERR_NOT_SUPPORTED_;
}
static WINAPI BOOL  tt_ShouldForceAuthentication(const BLUETOOTH_DEVICE_INFO_ *pbtdi)
{
    DWORD sz = 0, auth = 0, cod = 0;
    if (!pbtdi || !tt_mem_readable(pbtdi, sizeof(*pbtdi)) ||
        !tt_peek_u32(&pbtdi->dwSize, &sz) || sz != sizeof(*pbtdi) ||
        !tt_peek_u32((const DWORD *)&pbtdi->fAuthenticated, &auth) ||
        !tt_peek_u32(&pbtdi->ulClassofDevice, &cod)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (auth) return FALSE;
    /* HID peripherals (Major Device Class 0x05) require forced authentication */
    DWORD major_class = (cod >> 8) & 0x1Fu;
    return major_class == 0x05u ? TRUE : FALSE;
}

static WINAPI HRESULT tt_bth_DllCanUnloadNow(void) { return 0 /* S_OK */; }
static WINAPI HRESULT tt_bth_DllGetClassObject(const void *rclsid, const void *riid, void **ppv)
{
    (void)rclsid; (void)riid;
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return HR_E_POINTER_;
    *ppv = nullptr;
    return HR_CLASS_NOT_AVAIL_;
}

static WINAPI LONG tt_bth_CPlApplet(HANDLE hwndCPl, UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    (void)hwndCPl; (void)lParam1; (void)lParam2;
    if (uMsg == 1u /* CPL_INIT */) return 1;
    if (uMsg == 2u /* CPL_GETCOUNT */) return 0;
    return 0;
}

} // anonymous namespace

TT_EXPORTS("bluetoothapis", bluetoothapis_api,
    TT_X(BluetoothAddressToString),
    TT_X(BluetoothAuthenticateDeviceEx),
    TT_X(BluetoothDisconnectDevice),
    TT_X(BluetoothEnableDiscovery),
    TT_X(BluetoothEnableIncomingConnections),
    TT_X(BluetoothEnumerateInstalledServices),
    TT_X(BluetoothEnumerateInstalledServicesEx),
    TT_X(BluetoothEnumerateLocalServices),
    TT_X(BluetoothFindBrowseGroupClose),
    TT_X(BluetoothFindClassIdClose),
    TT_X(BluetoothFindDeviceClose),
    TT_X(BluetoothFindFirstBrowseGroup),
    TT_X(BluetoothFindFirstClassId),
    TT_X(BluetoothFindFirstDevice),
    TT_X(BluetoothFindFirstProfileDescriptor),
    TT_X(BluetoothFindFirstProtocolDescriptorStack),
    TT_X(BluetoothFindFirstProtocolEntry),
    TT_X(BluetoothFindFirstRadio),
    TT_X(BluetoothFindFirstService),
    TT_X(BluetoothFindFirstServiceEx),
    TT_X(BluetoothFindNextBrowseGroup),
    TT_X(BluetoothFindNextClassId),
    TT_X(BluetoothFindNextDevice),
    TT_X(BluetoothFindNextProfileDescriptor),
    TT_X(BluetoothFindNextProtocolDescriptorStack),
    TT_X(BluetoothFindNextProtocolEntry),
    TT_X(BluetoothFindNextRadio),
    TT_X(BluetoothFindNextService),
    TT_X(BluetoothFindProfileDescriptorClose),
    TT_X(BluetoothFindProtocolDescriptorStackClose),
    TT_X(BluetoothFindProtocolEntryClose),
    TT_X(BluetoothFindRadioClose),
    TT_X(BluetoothFindServiceClose),
    TT_X(BluetoothGATTAbortReliableWrite),
    TT_X(BluetoothGATTBeginReliableWrite),
    TT_X(BluetoothGATTEndReliableWrite),
    TT_X(BluetoothGATTGetCharacteristicValue),
    TT_X(BluetoothGATTGetCharacteristics),
    TT_X(BluetoothGATTGetDescriptorValue),
    TT_X(BluetoothGATTGetDescriptors),
    TT_X(BluetoothGATTGetIncludedServices),
    TT_X(BluetoothGATTGetServices),
    TT_X(BluetoothGATTRegisterEvent),
    TT_X(BluetoothGATTSetCharacteristicValue),
    TT_X(BluetoothGATTSetDescriptorValue),
    TT_X(BluetoothGATTUnregisterEvent),
    TT_X(BluetoothGetDeviceInfo),
    TT_X(BluetoothGetLocalServiceInfo),
    TT_X(BluetoothGetRadioInfo),
    TT_X(BluetoothGetServicePnpInstance),
    TT_X(BluetoothIsConnectable),
    TT_X(BluetoothIsDiscoverable),
    TT_X(BluetoothIsVersionAvailable),
    TT_X(BluetoothRegisterForAuthentication),
    TT_X(BluetoothRegisterForAuthenticationEx),
    TT_X(BluetoothRemoveDevice),
    TT_X(BluetoothSdpEnumAttributes),
    TT_X(BluetoothSdpGetAttributeValue),
    TT_X(BluetoothSdpGetContainerElementData),
    TT_X(BluetoothSdpGetElementData),
    TT_X(BluetoothSdpGetString),
    TT_X(BluetoothSendAuthenticationResponse),
    TT_X(BluetoothSendAuthenticationResponseEx),
    TT_X(BluetoothSetLocalServiceInfo),
    TT_X(BluetoothSetServiceState),
    TT_X(BluetoothSetServiceStateEx),
    TT_X(BluetoothUnregisterAuthentication),
    TT_X(BluetoothUpdateDeviceRecord),
    TT_X(BthpCheckForUnsupportedGuid),
    TT_X(BthpCleanupBRDeviceNode),
    TT_X(BthpCleanupDeviceLocalServices),
    TT_X(BthpCleanupDeviceRemoteServices),
    TT_X(BthpCleanupLEDeviceNodes),
    TT_X(BthpEnableAllServices),
    TT_X(BthpEnableConnectableAndDiscoverable),
    TT_X(BthpEnableRadioSoftware),
    TT_X(BthpFindPnpInfo),
    TT_X(BthpGATTCloseSession),
    TT_X(BthpInnerRecord),
    TT_X(BthpIsBluetoothServiceRunning),
    TT_X(BthpIsConnectableByDefault),
    TT_X(BthpIsDiscoverable),
    TT_X(BthpIsDiscoverableByDefault),
    TT_X(BthpIsRadioSoftwareEnabled),
    TT_X(BthpIsTopOfServiceGroup),
    TT_X(BthpMapStatusToErr),
    TT_X(BthpNextRecord),
    TT_X(BthpRegisterForAuthentication),
    TT_X(BthpSetServiceState),
    TT_X(BthpSetServiceStateEx),
    TT_X(BthpTranspose16Bits),
    TT_X(BthpTranspose32Bits),
    TT_X(BthpTransposeAndExtendBytes),
    { "DllCanUnloadNow", (void *)tt_bth_DllCanUnloadNow },
    TT_X(FindNextOpenVCOMPort),
    TT_X(InstallIncomingComPort),
    TT_X(ShouldForceAuthentication)
)

TT_EXPORTS("bthprops.cpl", bthprops_cpl_api,
    TT_X(BluetoothAddressToString),
    TT_X(BluetoothAuthenticateDevice),
    TT_X(BluetoothAuthenticateDeviceEx),
    TT_X(BluetoothAuthenticateMultipleDevices),
    TT_X(BluetoothAuthenticationAgent),
    TT_X(BluetoothDisconnectDevice),
    TT_X(BluetoothDisplayDeviceProperties),
    TT_X(BluetoothEnableDiscovery),
    TT_X(BluetoothEnableIncomingConnections),
    TT_X(BluetoothEnumerateInstalledServices),
    TT_X(BluetoothEnumerateInstalledServicesEx),
    TT_X(BluetoothFindBrowseGroupClose),
    TT_X(BluetoothFindClassIdClose),
    TT_X(BluetoothFindDeviceClose),
    TT_X(BluetoothFindFirstBrowseGroup),
    TT_X(BluetoothFindFirstClassId),
    TT_X(BluetoothFindFirstDevice),
    TT_X(BluetoothFindFirstProfileDescriptor),
    TT_X(BluetoothFindFirstProtocolDescriptorStack),
    TT_X(BluetoothFindFirstProtocolEntry),
    TT_X(BluetoothFindFirstRadio),
    TT_X(BluetoothFindFirstService),
    TT_X(BluetoothFindFirstServiceEx),
    TT_X(BluetoothFindNextBrowseGroup),
    TT_X(BluetoothFindNextClassId),
    TT_X(BluetoothFindNextDevice),
    TT_X(BluetoothFindNextProfileDescriptor),
    TT_X(BluetoothFindNextProtocolDescriptorStack),
    TT_X(BluetoothFindNextProtocolEntry),
    TT_X(BluetoothFindNextRadio),
    TT_X(BluetoothFindNextService),
    TT_X(BluetoothFindProfileDescriptorClose),
    TT_X(BluetoothFindProtocolDescriptorStackClose),
    TT_X(BluetoothFindProtocolEntryClose),
    TT_X(BluetoothFindRadioClose),
    TT_X(BluetoothFindServiceClose),
    TT_X(BluetoothGetDeviceInfo),
    TT_X(BluetoothGetRadioInfo),
    TT_X(BluetoothIsConnectable),
    TT_X(BluetoothIsDiscoverable),
    TT_X(BluetoothIsVersionAvailable),
    TT_X(BluetoothMapClassOfDeviceToImageIndex),
    TT_X(BluetoothMapClassOfDeviceToString),
    TT_X(BluetoothRegisterForAuthentication),
    TT_X(BluetoothRegisterForAuthenticationEx),
    TT_X(BluetoothRemoveDevice),
    TT_X(BluetoothSdpEnumAttributes),
    TT_X(BluetoothSdpGetAttributeValue),
    TT_X(BluetoothSdpGetContainerElementData),
    TT_X(BluetoothSdpGetElementData),
    TT_X(BluetoothSdpGetString),
    TT_X(BluetoothSelectDevices),
    TT_X(BluetoothSelectDevicesFree),
    TT_X(BluetoothSendAuthenticationResponse),
    TT_X(BluetoothSendAuthenticationResponseEx),
    TT_X(BluetoothSetLocalServiceInfo),
    TT_X(BluetoothSetServiceState),
    TT_X(BluetoothUnregisterAuthentication),
    TT_X(BluetoothUpdateDeviceRecord),
    TT_X(BthpEnableAllServices),
    TT_X(BthpFindPnpInfo),
    TT_X(BthpMapStatusToErr),
    { "CPlApplet",        (void *)tt_bth_CPlApplet },
    { "DllCanUnloadNow",  (void *)tt_bth_DllCanUnloadNow },
    { "DllGetClassObject",(void *)tt_bth_DllGetClassObject }
)

TT_EXPORTS("irprops.cpl", irprops_cpl_api,
    TT_X(BluetoothAuthenticateDevice),
    TT_X(BluetoothAuthenticateMultipleDevices),
    TT_X(BluetoothAuthenticationAgent),
    TT_X(BluetoothDisconnectDevice),
    TT_X(BluetoothDisplayDeviceProperties),
    TT_X(BluetoothEnableDiscovery),
    TT_X(BluetoothEnableIncomingConnections),
    TT_X(BluetoothEnumerateInstalledServices),
    TT_X(BluetoothFindBrowseGroupClose),
    TT_X(BluetoothFindClassIdClose),
    TT_X(BluetoothFindDeviceClose),
    TT_X(BluetoothFindFirstBrowseGroup),
    TT_X(BluetoothFindFirstClassId),
    TT_X(BluetoothFindFirstDevice),
    TT_X(BluetoothFindFirstProfileDescriptor),
    TT_X(BluetoothFindFirstProtocolDescriptorStack),
    TT_X(BluetoothFindFirstProtocolEntry),
    TT_X(BluetoothFindFirstRadio),
    TT_X(BluetoothFindFirstService),
    TT_X(BluetoothFindNextBrowseGroup),
    TT_X(BluetoothFindNextClassId),
    TT_X(BluetoothFindNextDevice),
    TT_X(BluetoothFindNextProfileDescriptor),
    TT_X(BluetoothFindNextProtocolDescriptorStack),
    TT_X(BluetoothFindNextProtocolEntry),
    TT_X(BluetoothFindNextRadio),
    TT_X(BluetoothFindNextService),
    TT_X(BluetoothFindProfileDescriptorClose),
    TT_X(BluetoothFindProtocolDescriptorStackClose),
    TT_X(BluetoothFindProtocolEntryClose),
    TT_X(BluetoothFindRadioClose),
    TT_X(BluetoothFindServiceClose),
    TT_X(BluetoothGetDeviceInfo),
    TT_X(BluetoothGetRadioInfo),
    TT_X(BluetoothIsConnectable),
    TT_X(BluetoothIsDiscoverable),
    TT_X(BluetoothMapClassOfDeviceToImageIndex),
    TT_X(BluetoothMapClassOfDeviceToString),
    TT_X(BluetoothRegisterForAuthentication),
    TT_X(BluetoothRemoveDevice),
    TT_X(BluetoothSdpEnumAttributes),
    TT_X(BluetoothSdpGetAttributeValue),
    TT_X(BluetoothSdpGetContainerElementData),
    TT_X(BluetoothSdpGetElementData),
    TT_X(BluetoothSdpGetString),
    TT_X(BluetoothSelectDevices),
    TT_X(BluetoothSelectDevicesFree),
    TT_X(BluetoothSendAuthenticationResponse),
    TT_X(BluetoothSetServiceState),
    TT_X(BluetoothUnregisterAuthentication),
    TT_X(BluetoothUpdateDeviceRecord),
    { "CPlApplet", (void *)tt_bth_CPlApplet }
)
