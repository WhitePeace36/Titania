/* tdh.cpp: Trace Data Helper (tdh.dll) builtin.
 * Enumerates Titania's live ETW providers (src/etw.cpp), decodes string-only events, formats ETW event
 * properties (TdhFormatProperty), manages manifest paths, and creates/aggregates/cleans up payload filters. */
#include "titania.h"
#include "com.h"
#include "etw_int.h"
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <sys/stat.h>
#include <time.h>
#include <vector>

#ifndef ERROR_FILE_NOT_FOUND
#define ERROR_FILE_NOT_FOUND 2
#endif
#ifndef ERROR_INVALID_DATA
#define ERROR_INVALID_DATA 13
#endif
#ifndef ERROR_OUTOFMEMORY
#define ERROR_OUTOFMEMORY 14
#endif
#ifndef ERROR_INSUFFICIENT_BUFFER
#define ERROR_INSUFFICIENT_BUFFER 122
#endif
#ifndef ERROR_NOT_FOUND
#define ERROR_NOT_FOUND 1168
#endif
#ifndef ERROR_EVT_INVALID_EVENT_DATA
#define ERROR_EVT_INVALID_EVENT_DATA 15005
#endif

namespace {

/* ------------------------------------------------------------------ Windows ABI structs (tdh.h) */

struct tdh_event_descriptor {
    USHORT Id;
    UCHAR Version;
    UCHAR Channel;
    UCHAR Level;
    UCHAR Opcode;
    USHORT Task;
    alignas(8) ULONGLONG Keyword;
};
static_assert(sizeof(tdh_event_descriptor) == 16, "EVENT_DESCRIPTOR");

struct tdh_buffer_context {
    UCHAR ProcessorNumber;
    UCHAR Alignment;
    USHORT LoggerId;
};

struct tdh_event_header {
    USHORT Size;
    USHORT HeaderType;
    USHORT Flags;
    USHORT EventProperty;
    ULONG ThreadId;
    ULONG ProcessId;
    alignas(8) LONGLONG TimeStamp;
    GUID ProviderId;
    tdh_event_descriptor EventDescriptor;
    alignas(8) ULONG64 ProcessorTime;
    GUID ActivityId;
};
static_assert(sizeof(tdh_event_header) == 80 && alignof(tdh_event_header) == 8, "EVENT_HEADER");

struct tdh_event_record {
    tdh_event_header EventHeader;
    tdh_buffer_context BufferContext;
    USHORT ExtendedDataCount;
    USHORT UserDataLength;
    void *ExtendedData;
    void *UserData;
    void *UserContext;
};
static_assert(sizeof(tdh_event_record) == (TT_64 ? 112 : 104) && alignof(tdh_event_record) == 8, "EVENT_RECORD");

struct tdh_trace_provider_info {
    GUID ProviderGuid;
    ULONG SchemaSource;
    ULONG ProviderNameOffset;
};
static_assert(sizeof(tdh_trace_provider_info) == 24, "TRACE_PROVIDER_INFO");

struct tdh_provider_enumeration_info {
    ULONG NumberOfProviders;
    ULONG Padding;
    tdh_trace_provider_info TraceProviderInfoArray[1];
};
static_assert(sizeof(tdh_provider_enumeration_info) == 32 &&
              offsetof(tdh_provider_enumeration_info, TraceProviderInfoArray) == 8, "PROVIDER_ENUMERATION_INFO");

struct tdh_provider_field_info {
    ULONG NameOffset;
    ULONG DescriptionOffset;
    alignas(8) ULONGLONG Value;
};
static_assert(sizeof(tdh_provider_field_info) == 16 && offsetof(tdh_provider_field_info, Value) == 8, "PROVIDER_FIELD_INFO");

struct tdh_provider_field_infoarray {
    ULONG NumberOfElements;
    ULONG FieldType;
    tdh_provider_field_info FieldInfoArray[1];
};
static_assert(sizeof(tdh_provider_field_infoarray) == 24 &&
              offsetof(tdh_provider_field_infoarray, FieldInfoArray) == 8, "PROVIDER_FIELD_INFOARRAY");

struct tdh_event_property_info {
    ULONG Flags;
    ULONG NameOffset;
    USHORT InType;
    USHORT OutType;
    ULONG MapNameOffset;
    USHORT count;
    USHORT length;
    ULONG Reserved;
};
static_assert(sizeof(tdh_event_property_info) == 24, "EVENT_PROPERTY_INFO");

struct tdh_trace_event_info {
    GUID ProviderGuid;
    GUID EventGuid;
    tdh_event_descriptor EventDescriptor;
    ULONG DecodingSource;
    ULONG ProviderNameOffset;
    ULONG LevelNameOffset;
    ULONG ChannelNameOffset;
    ULONG KeywordsNameOffset;
    ULONG TaskNameOffset;
    ULONG OpcodeNameOffset;
    ULONG EventMessageOffset;
    ULONG ProviderMessageOffset;
    ULONG BinaryXMLOffset;
    ULONG BinaryXMLSize;
    ULONG ActivityIDNameOffset;
    ULONG RelatedActivityIDNameOffset;
    ULONG PropertyCount;
    ULONG TopLevelPropertyCount;
    ULONG Flags;
    tdh_event_property_info EventPropertyInfoArray[1];
};
static_assert(sizeof(tdh_trace_event_info) == 136 &&
              offsetof(tdh_trace_event_info, EventPropertyInfoArray) == 112, "TRACE_EVENT_INFO");

struct tdh_property_data_descriptor {
    alignas(8) ULONGLONG PropertyName;
    ULONG ArrayIndex;
    ULONG Reserved;
};
static_assert(sizeof(tdh_property_data_descriptor) == 16, "PROPERTY_DATA_DESCRIPTOR");

struct tdh_event_map_entry {
    ULONG OutputOffset;
    ULONG Value;
};
static_assert(sizeof(tdh_event_map_entry) == 8, "EVENT_MAP_ENTRY");

struct tdh_event_map_info {
    ULONG NameOffset;
    ULONG Flag;
    ULONG EntryCount;
    ULONG MapEntryValueType;
    tdh_event_map_entry MapEntryArray[1];
};
static_assert(sizeof(tdh_event_map_info) == 24, "EVENT_MAP_INFO");

struct tdh_context {
    alignas(8) ULONGLONG ParameterValue;
    ULONG ParameterType;
    ULONG ParameterSize;
};
static_assert(sizeof(tdh_context) == 16, "TDH_CONTEXT");

struct tdh_event_filter_descriptor {
    alignas(8) ULONGLONG Ptr;
    ULONG Size;
    ULONG Type;
};
static_assert(sizeof(tdh_event_filter_descriptor) == 16, "EVENT_FILTER_DESCRIPTOR");

struct tdh_payload_filter_predicate {
    WCHAR *FieldName;
    USHORT CompareOp;
    WCHAR *Value;
};

constexpr USHORT TDH_INTYPE_UNICODESTRING = 1;
constexpr USHORT TDH_INTYPE_ANSISTRING = 2;
constexpr USHORT TDH_INTYPE_INT8 = 3;
constexpr USHORT TDH_INTYPE_UINT8 = 4;
constexpr USHORT TDH_INTYPE_INT16 = 5;
constexpr USHORT TDH_INTYPE_UINT16 = 6;
constexpr USHORT TDH_INTYPE_INT32 = 7;
constexpr USHORT TDH_INTYPE_UINT32 = 8;
constexpr USHORT TDH_INTYPE_INT64 = 9;
constexpr USHORT TDH_INTYPE_UINT64 = 10;
constexpr USHORT TDH_INTYPE_FLOAT = 11;
constexpr USHORT TDH_INTYPE_DOUBLE = 12;
constexpr USHORT TDH_INTYPE_BOOLEAN = 13;
constexpr USHORT TDH_INTYPE_BINARY = 14;
constexpr USHORT TDH_INTYPE_GUID = 15;
constexpr USHORT TDH_INTYPE_POINTER = 16;
constexpr USHORT TDH_INTYPE_FILETIME = 17;
constexpr USHORT TDH_INTYPE_SYSTEMTIME = 18;
constexpr USHORT TDH_INTYPE_HEXINT32 = 20;
constexpr USHORT TDH_INTYPE_HEXINT64 = 21;
constexpr USHORT TDH_INTYPE_MANIFEST_COUNTEDSTRING = 22;
constexpr USHORT TDH_INTYPE_MANIFEST_COUNTEDANSISTRING = 23;
constexpr USHORT TDH_INTYPE_COUNTEDSTRING = 300;
constexpr USHORT TDH_INTYPE_COUNTEDANSISTRING = 301;
constexpr USHORT TDH_INTYPE_UNICODECHAR = 306;
constexpr USHORT TDH_INTYPE_ANSICHAR = 307;
constexpr USHORT TDH_INTYPE_SIZET = 308;

constexpr USHORT TDH_OUTTYPE_HEXINT8 = 16;
constexpr USHORT TDH_OUTTYPE_HEXINT16 = 17;
constexpr USHORT TDH_OUTTYPE_HEXINT32 = 18;
constexpr USHORT TDH_OUTTYPE_HEXINT64 = 19;
constexpr USHORT TDH_OUTTYPE_PORT = 22;
constexpr USHORT TDH_OUTTYPE_IPV4 = 23;
constexpr USHORT TDH_OUTTYPE_WIN32ERROR = 30;
constexpr USHORT TDH_OUTTYPE_NTSTATUS = 31;
constexpr USHORT TDH_OUTTYPE_HRESULT = 32;

constexpr ULONG EVENT_FILTER_TYPE_PAYLOAD = 0x80000100;
constexpr USHORT EVENT_HEADER_FLAG_STRING_ONLY = 0x0004;

/* ------------------------------------------------------------------ state & helpers */

pthread_mutex_t tdh_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<std::string> loaded_manifests;

struct SavedPredicate {
    std::string field;
    USHORT op;
    std::string value;
};
constexpr DWORD PAYLOAD_FILTER_MAGIC = 0x54444846; /* "FHDT" */
struct TdhPayloadFilter {
    DWORD magic;
    GUID provider;
    tdh_event_descriptor desc;
    BOOLEAN match_any;
    std::vector<SavedPredicate> preds;
};
std::vector<TdhPayloadFilter *> active_filters;
std::vector<void *> active_aggregates;

static std::string format_guid(const GUID &g)
{
    char buf[64];
    snprintf(buf, sizeof buf, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
             (unsigned)g.d1, (unsigned)g.d2, (unsigned)g.d3,
             g.d4[0], g.d4[1], g.d4[2], g.d4[3],
             g.d4[4], g.d4[5], g.d4[6], g.d4[7]);
    return buf;
}

static std::u16string utf8_to_u16(const std::string &s)
{
    tt::U16 w(s.c_str());
    if (!w.c_str()) return {};
    return std::u16string((const char16_t *)w.c_str());
}

static bool wcs_ieq_ascii(const WCHAR *w, const char *a)
{
    if (!w || !a) return false;
    while (*w && *a) {
        WCHAR cw = *w++;
        unsigned char ca = (unsigned char)*a++;
        if (cw >= 'A' && cw <= 'Z') cw += 32;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cw != ca) return false;
    }
    return *w == 0 && *a == 0;
}

static bool filter_valid_locked(const void *p)
{
    for (TdhPayloadFilter *f : active_filters)
        if (f == p && f->magic == PAYLOAD_FILTER_MAGIC) return true;
    return false;
}

static ULONG write_u16_out(const std::u16string &s, ULONG *buf_size, WCHAR *buf)
{
    ULONG need = (ULONG)((s.size() + 1) * sizeof(WCHAR));
    if (!buf || *buf_size < need) {
        *buf_size = need;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if (!s.empty()) memcpy(buf, s.data(), s.size() * sizeof(WCHAR));
    buf[s.size()] = 0;
    *buf_size = need;
    return ERROR_SUCCESS;
}

} /* anonymous namespace */

/* ------------------------------------------------------------------ TDH APIs */

static WINAPI ULONG tt_TdhEnumerateProviders(tdh_provider_enumeration_info *buf, ULONG *buf_size)
{
    if (!buf_size) return ERROR_INVALID_PARAMETER;
    if (*buf_size && !buf) return ERROR_INVALID_PARAMETER;

    std::vector<tt_etw_provider_info> provs = tt_etw_snapshot_providers();
    std::vector<std::u16string> names;
    names.reserve(provs.size());
    size_t hdr_sz = offsetof(tdh_provider_enumeration_info, TraceProviderInfoArray);
    size_t arr_sz = provs.size() * sizeof(tdh_trace_provider_info);
    size_t str_sz = 0;
    for (const auto &p : provs) {
        std::u16string wn = utf8_to_u16(p.name.empty() ? format_guid(p.guid) : p.name);
        str_sz += (wn.size() + 1) * sizeof(WCHAR);
        names.push_back(std::move(wn));
    }
    ULONG total = (ULONG)(hdr_sz + arr_sz + str_sz);
    if (!buf || *buf_size < total) {
        *buf_size = total;
        return ERROR_INSUFFICIENT_BUFFER;
    }

    BYTE *base = (BYTE *)buf;
    ULONG n = (ULONG)provs.size(), pad = 0;
    memcpy(base, &n, 4);
    memcpy(base + 4, &pad, 4);

    size_t str_off = hdr_sz + arr_sz;
    for (size_t i = 0; i < provs.size(); i++) {
        tdh_trace_provider_info info;
        info.ProviderGuid = provs[i].guid;
        info.SchemaSource = provs[i].classic ? 1 : 0;
        info.ProviderNameOffset = (ULONG)str_off;
        memcpy(base + hdr_sz + i * sizeof(info), &info, sizeof info);
        size_t nb = (names[i].size() + 1) * sizeof(WCHAR);
        memcpy(base + str_off, names[i].c_str(), nb);
        str_off += nb;
    }
    *buf_size = total;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhEnumerateProviderFieldInformation(GUID *guid, ULONG field_type,
                                                            tdh_provider_field_infoarray *buf, ULONG *buf_size)
{
    if (!guid || !buf_size || field_type >= 5) return ERROR_INVALID_PARAMETER;
    if (*buf_size && !buf) return ERROR_INVALID_PARAMETER;
    if (!tt_etw_find_provider(*guid, nullptr)) return ERROR_NOT_FOUND;

    ULONG hdr = (ULONG)offsetof(tdh_provider_field_infoarray, FieldInfoArray);
    if (!buf || *buf_size < hdr) {
        *buf_size = hdr;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    ULONG zero = 0;
    memcpy((BYTE *)buf, &zero, 4);
    memcpy((BYTE *)buf + 4, &field_type, 4);
    *buf_size = hdr;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhQueryProviderFieldInformation(GUID *guid, ULONGLONG field_val, ULONG field_type,
                                                        tdh_provider_field_infoarray *buf, ULONG *buf_size)
{
    (void)field_val;
    if (!guid || !buf_size || field_type >= 5) return ERROR_INVALID_PARAMETER;
    if (*buf_size && !buf) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhGetEventInformation(const tdh_event_record *ev, ULONG ctx_cnt, const tdh_context *ctx,
                                              tdh_trace_event_info *buf, ULONG *buf_size)
{
    if (!ev || !buf_size || (ctx_cnt && !ctx)) return ERROR_INVALID_PARAMETER;
    if (*buf_size && !buf) return ERROR_INVALID_PARAMETER;

    if (ev->EventHeader.Flags & EVENT_HEADER_FLAG_STRING_ONLY) {
        static const char16_t prop_name[] = u"String";
        tt_etw_provider_info pinfo;
        std::u16string prov_name = utf8_to_u16(
            tt_etw_find_provider(ev->EventHeader.ProviderId, &pinfo) && !pinfo.name.empty()
                ? pinfo.name : format_guid(ev->EventHeader.ProviderId));
        size_t hdr_sz = offsetof(tdh_trace_event_info, EventPropertyInfoArray);
        size_t props_sz = sizeof(tdh_event_property_info);
        size_t p_off = hdr_sz + props_sz;
        size_t pn_bytes = (prov_name.size() + 1) * sizeof(WCHAR);
        size_t fn_off = p_off + pn_bytes;
        size_t fn_bytes = sizeof(prop_name);
        ULONG total = (ULONG)(fn_off + fn_bytes);
        if (!buf || *buf_size < total) {
            *buf_size = total;
            return ERROR_INSUFFICIENT_BUFFER;
        }
        BYTE *base = (BYTE *)buf;
        memset(base, 0, total);
        tdh_trace_event_info tei = {};
        tei.ProviderGuid = ev->EventHeader.ProviderId;
        tei.EventDescriptor = ev->EventHeader.EventDescriptor;
        tei.DecodingSource = 0;   /* DecodingSourceXMLFile */
        tei.ProviderNameOffset = (ULONG)p_off;
        tei.PropertyCount = 1;
        tei.TopLevelPropertyCount = 1;
        tei.Flags = 1;            /* TEMPLATE_EVENT_DATA */
        memcpy(base, &tei, hdr_sz);

        tdh_event_property_info epi = {};
        epi.Flags = 0;
        epi.NameOffset = (ULONG)fn_off;
        epi.InType = TDH_INTYPE_UNICODESTRING;
        epi.OutType = 1;          /* TDH_OUTTYPE_STRING */
        epi.count = 1;
        memcpy(base + hdr_sz, &epi, sizeof epi);
        memcpy(base + p_off, prov_name.c_str(), pn_bytes);
        memcpy(base + fn_off, prop_name, fn_bytes);
        *buf_size = total;
        return ERROR_SUCCESS;
    }
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhGetEventMapInformation(const tdh_event_record *ev, WCHAR *map_name,
                                                 tdh_event_map_info *buf, ULONG *buf_size)
{
    if (!ev || !map_name || !*map_name || !buf_size) return ERROR_INVALID_PARAMETER;
    if (*buf_size && !buf) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhGetPropertySize(const tdh_event_record *ev, ULONG ctx_cnt, const tdh_context *ctx,
                                          ULONG prop_cnt, const tdh_property_data_descriptor *props, ULONG *out_size)
{
    if (!ev || (ctx_cnt && !ctx) || !prop_cnt || !props || !out_size) return ERROR_INVALID_PARAMETER;
    if ((ev->EventHeader.Flags & EVENT_HEADER_FLAG_STRING_ONLY) && prop_cnt == 1) {
        const WCHAR *pname = (const WCHAR *)(uintptr_t)props[0].PropertyName;
        if (wcs_ieq_ascii(pname, "String")) {
            *out_size = ev->UserDataLength;
            return ERROR_SUCCESS;
        }
    }
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhGetProperty(const tdh_event_record *ev, ULONG ctx_cnt, const tdh_context *ctx,
                                      ULONG prop_cnt, const tdh_property_data_descriptor *props,
                                      ULONG buf_size, BYTE *buf)
{
    if (!ev || (ctx_cnt && !ctx) || !prop_cnt || !props || !buf) return ERROR_INVALID_PARAMETER;
    if ((ev->EventHeader.Flags & EVENT_HEADER_FLAG_STRING_ONLY) && prop_cnt == 1) {
        const WCHAR *pname = (const WCHAR *)(uintptr_t)props[0].PropertyName;
        if (wcs_ieq_ascii(pname, "String")) {
            if (buf_size < ev->UserDataLength) return ERROR_INSUFFICIENT_BUFFER;
            if (ev->UserDataLength && ev->UserData) memcpy(buf, ev->UserData, ev->UserDataLength);
            return ERROR_SUCCESS;
        }
    }
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhFormatProperty(const tdh_trace_event_info *ev_info, const tdh_event_map_info *map_info,
                                         ULONG ptr_size, USHORT in_type, USHORT out_type, USHORT prop_len,
                                         USHORT user_data_len, const BYTE *user_data, ULONG *buf_size,
                                         WCHAR *buf, USHORT *consumed)
{
    (void)ev_info; (void)map_info;
    if (!buf_size || !consumed || (user_data_len && !user_data)) return ERROR_INVALID_PARAMETER;
    if (*buf_size && !buf) return ERROR_INVALID_PARAMETER;

    char tmp[128];
    std::u16string result;
    USHORT used = 0;

    switch (in_type) {
    case TDH_INTYPE_UNICODESTRING: {
        size_t max_bytes = prop_len && prop_len < user_data_len ? prop_len : user_data_len;
        size_t max_w = max_bytes / 2, len = 0;
        const char16_t *ws = (const char16_t *)user_data;
        while (len < max_w && ws[len]) len++;
        result.assign(ws, len);
        used = (USHORT)((len < max_w ? len + 1 : len) * 2);
        break;
    }
    case TDH_INTYPE_ANSISTRING: {
        size_t max_bytes = prop_len && prop_len < user_data_len ? prop_len : user_data_len;
        size_t len = 0;
        while (len < max_bytes && user_data[len]) len++;
        result = utf8_to_u16(std::string((const char *)user_data, len));
        used = (USHORT)(len < max_bytes ? len + 1 : len);
        break;
    }
    case TDH_INTYPE_MANIFEST_COUNTEDSTRING:
    case TDH_INTYPE_COUNTEDSTRING: {
        if (user_data_len < 2) return ERROR_EVT_INVALID_EVENT_DATA;
        USHORT bytes;
        memcpy(&bytes, user_data, 2);
        if (2u + bytes > user_data_len) return ERROR_EVT_INVALID_EVENT_DATA;
        result.assign((const char16_t *)(user_data + 2), bytes / 2);
        used = (USHORT)(2 + bytes);
        break;
    }
    case TDH_INTYPE_MANIFEST_COUNTEDANSISTRING:
    case TDH_INTYPE_COUNTEDANSISTRING: {
        if (user_data_len < 2) return ERROR_EVT_INVALID_EVENT_DATA;
        USHORT bytes;
        memcpy(&bytes, user_data, 2);
        if (2u + bytes > user_data_len) return ERROR_EVT_INVALID_EVENT_DATA;
        result = utf8_to_u16(std::string((const char *)(user_data + 2), bytes));
        used = (USHORT)(2 + bytes);
        break;
    }
    case TDH_INTYPE_INT8: {
        if (user_data_len < 1) return ERROR_EVT_INVALID_EVENT_DATA;
        int8_t v = (int8_t)user_data[0];
        if (out_type == TDH_OUTTYPE_HEXINT8) snprintf(tmp, sizeof tmp, "0x%x", (unsigned)(uint8_t)v);
        else snprintf(tmp, sizeof tmp, "%d", (int)v);
        result = utf8_to_u16(tmp);
        used = 1;
        break;
    }
    case TDH_INTYPE_UINT8: {
        if (user_data_len < 1) return ERROR_EVT_INVALID_EVENT_DATA;
        uint8_t v = user_data[0];
        if (out_type == TDH_OUTTYPE_HEXINT8) snprintf(tmp, sizeof tmp, "0x%x", (unsigned)v);
        else snprintf(tmp, sizeof tmp, "%u", (unsigned)v);
        result = utf8_to_u16(tmp);
        used = 1;
        break;
    }
    case TDH_INTYPE_INT16: {
        if (user_data_len < 2) return ERROR_EVT_INVALID_EVENT_DATA;
        int16_t v; memcpy(&v, user_data, 2);
        if (out_type == TDH_OUTTYPE_HEXINT16) snprintf(tmp, sizeof tmp, "0x%x", (unsigned)(uint16_t)v);
        else snprintf(tmp, sizeof tmp, "%d", (int)v);
        result = utf8_to_u16(tmp);
        used = 2;
        break;
    }
    case TDH_INTYPE_UINT16: {
        if (user_data_len < 2) return ERROR_EVT_INVALID_EVENT_DATA;
        uint16_t v; memcpy(&v, user_data, 2);
        if (out_type == TDH_OUTTYPE_PORT) v = (uint16_t)((v >> 8) | (v << 8));
        if (out_type == TDH_OUTTYPE_HEXINT16) snprintf(tmp, sizeof tmp, "0x%x", (unsigned)v);
        else snprintf(tmp, sizeof tmp, "%u", (unsigned)v);
        result = utf8_to_u16(tmp);
        used = 2;
        break;
    }
    case TDH_INTYPE_INT32: {
        if (user_data_len < 4) return ERROR_EVT_INVALID_EVENT_DATA;
        int32_t v; memcpy(&v, user_data, 4);
        if (out_type == TDH_OUTTYPE_HEXINT32 || out_type == TDH_OUTTYPE_HRESULT || out_type == TDH_OUTTYPE_NTSTATUS)
            snprintf(tmp, sizeof tmp, "0x%x", (unsigned)(uint32_t)v);
        else
            snprintf(tmp, sizeof tmp, "%" PRId32, v);
        result = utf8_to_u16(tmp);
        used = 4;
        break;
    }
    case TDH_INTYPE_UINT32:
    case TDH_INTYPE_HEXINT32: {
        if (user_data_len < 4) return ERROR_EVT_INVALID_EVENT_DATA;
        uint32_t v; memcpy(&v, user_data, 4);
        if (out_type == TDH_OUTTYPE_IPV4) {
            snprintf(tmp, sizeof tmp, "%u.%u.%u.%u", v & 0xFFu, (v >> 8) & 0xFFu, (v >> 16) & 0xFFu, (v >> 24) & 0xFFu);
        } else if (in_type == TDH_INTYPE_HEXINT32 || out_type == TDH_OUTTYPE_HEXINT32 ||
                   out_type == TDH_OUTTYPE_WIN32ERROR || out_type == TDH_OUTTYPE_NTSTATUS || out_type == TDH_OUTTYPE_HRESULT) {
            snprintf(tmp, sizeof tmp, "0x%" PRIx32, v);
        } else {
            snprintf(tmp, sizeof tmp, "%" PRIu32, v);
        }
        result = utf8_to_u16(tmp);
        used = 4;
        break;
    }
    case TDH_INTYPE_INT64: {
        if (user_data_len < 8) return ERROR_EVT_INVALID_EVENT_DATA;
        int64_t v; memcpy(&v, user_data, 8);
        if (out_type == TDH_OUTTYPE_HEXINT64) snprintf(tmp, sizeof tmp, "0x%" PRIx64, (uint64_t)v);
        else snprintf(tmp, sizeof tmp, "%" PRId64, v);
        result = utf8_to_u16(tmp);
        used = 8;
        break;
    }
    case TDH_INTYPE_UINT64:
    case TDH_INTYPE_HEXINT64: {
        if (user_data_len < 8) return ERROR_EVT_INVALID_EVENT_DATA;
        uint64_t v; memcpy(&v, user_data, 8);
        if (in_type == TDH_INTYPE_HEXINT64 || out_type == TDH_OUTTYPE_HEXINT64)
            snprintf(tmp, sizeof tmp, "0x%" PRIx64, v);
        else
            snprintf(tmp, sizeof tmp, "%" PRIu64, v);
        result = utf8_to_u16(tmp);
        used = 8;
        break;
    }
    case TDH_INTYPE_FLOAT: {
        if (user_data_len < 4) return ERROR_EVT_INVALID_EVENT_DATA;
        float v; memcpy(&v, user_data, 4);
        snprintf(tmp, sizeof tmp, "%g", (double)v);
        result = utf8_to_u16(tmp);
        used = 4;
        break;
    }
    case TDH_INTYPE_DOUBLE: {
        if (user_data_len < 8) return ERROR_EVT_INVALID_EVENT_DATA;
        double v; memcpy(&v, user_data, 8);
        snprintf(tmp, sizeof tmp, "%g", v);
        result = utf8_to_u16(tmp);
        used = 8;
        break;
    }
    case TDH_INTYPE_BOOLEAN: {
        USHORT need = prop_len == 1 ? 1 : 4;
        if (user_data_len < need) return ERROR_EVT_INVALID_EVENT_DATA;
        uint32_t v = 0;
        memcpy(&v, user_data, need);
        result = v ? u"true" : u"false";
        used = need;
        break;
    }
    case TDH_INTYPE_GUID: {
        if (user_data_len < 16) return ERROR_EVT_INVALID_EVENT_DATA;
        GUID g; memcpy(&g, user_data, 16);
        result = utf8_to_u16(format_guid(g));
        used = 16;
        break;
    }
    case TDH_INTYPE_POINTER:
    case TDH_INTYPE_SIZET: {
        USHORT need = (ptr_size == 4) ? 4 : 8;
        if (user_data_len < need) return ERROR_EVT_INVALID_EVENT_DATA;
        if (need == 4) {
            uint32_t v; memcpy(&v, user_data, 4);
            snprintf(tmp, sizeof tmp, "0x%" PRIx32, v);
        } else {
            uint64_t v; memcpy(&v, user_data, 8);
            snprintf(tmp, sizeof tmp, "0x%" PRIx64, v);
        }
        result = utf8_to_u16(tmp);
        used = need;
        break;
    }
    case TDH_INTYPE_BINARY: {
        USHORT len = prop_len ? prop_len : user_data_len;
        if (len > user_data_len) return ERROR_EVT_INVALID_EVENT_DATA;
        std::string hex = "0x";
        static const char hd[] = "0123456789ABCDEF";
        for (USHORT i = 0; i < len; i++) {
            hex.push_back(hd[user_data[i] >> 4]);
            hex.push_back(hd[user_data[i] & 0xF]);
        }
        result = utf8_to_u16(hex);
        used = len;
        break;
    }
    case TDH_INTYPE_FILETIME: {
        if (user_data_len < 8) return ERROR_EVT_INVALID_EVENT_DATA;
        uint64_t ft; memcpy(&ft, user_data, 8);
        if (ft >= 116444736000000000ULL) {
            time_t sec = (time_t)((ft - 116444736000000000ULL) / 10000000ULL);
            struct tm tm_utc;
            gmtime_r(&sec, &tm_utc);
            snprintf(tmp, sizeof tmp, "%04d-%02d-%02dT%02d:%02d:%02dZ",
                     tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                     tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
        } else {
            snprintf(tmp, sizeof tmp, "%" PRIu64, ft);
        }
        result = utf8_to_u16(tmp);
        used = 8;
        break;
    }
    case TDH_INTYPE_SYSTEMTIME: {
        if (user_data_len < 16) return ERROR_EVT_INVALID_EVENT_DATA;
        WORD st[8]; memcpy(st, user_data, 16);
        snprintf(tmp, sizeof tmp, "%04u-%02u-%02uT%02u:%02u:%02u.%03u",
                 st[0], st[1], st[3], st[4], st[5], st[6], st[7]);
        result = utf8_to_u16(tmp);
        used = 16;
        break;
    }
    case TDH_INTYPE_UNICODECHAR: {
        if (user_data_len < 2) return ERROR_EVT_INVALID_EVENT_DATA;
        char16_t ch; memcpy(&ch, user_data, 2);
        result.assign(1, ch);
        used = 2;
        break;
    }
    case TDH_INTYPE_ANSICHAR: {
        if (user_data_len < 1) return ERROR_EVT_INVALID_EVENT_DATA;
        result.assign(1, (char16_t)user_data[0]);
        used = 1;
        break;
    }
    default:
        return ERROR_INVALID_PARAMETER;
    }

    ULONG r = write_u16_out(result, buf_size, buf);
    *consumed = (r == ERROR_SUCCESS) ? used : 0;
    return r;
}

static WINAPI ULONG tt_TdhLoadManifest(WCHAR *manifest)
{
    if (!manifest || !*manifest) return ERROR_INVALID_PARAMETER;
    char *w8 = tt_w2u(manifest, -1);
    if (!w8) return ERROR_INVALID_PARAMETER;
    char *up = tt_win_to_unix(w8);
    std::string key(w8);
    free(w8);
    struct stat st;
    bool ok = up && !stat(up, &st) && S_ISREG(st.st_mode);
    free(up);
    if (!ok) return ERROR_FILE_NOT_FOUND;
    tt::ScopedLock lock(tdh_lock);
    loaded_manifests.push_back(std::move(key));
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhUnloadManifest(WCHAR *manifest)
{
    if (!manifest || !*manifest) return ERROR_INVALID_PARAMETER;
    char *w8 = tt_w2u(manifest, -1);
    if (!w8) return ERROR_INVALID_PARAMETER;
    std::string key(w8);
    free(w8);
    tt::ScopedLock lock(tdh_lock);
    for (auto it = loaded_manifests.begin(); it != loaded_manifests.end(); ++it) {
        if (!strcasecmp(it->c_str(), key.c_str())) {
            loaded_manifests.erase(it);
            return ERROR_SUCCESS;
        }
    }
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhLoadManifestFromBinary(WCHAR *binary)
{
    return tt_TdhLoadManifest(binary);
}

static WINAPI ULONG tt_TdhLoadManifestFromMemory(const void *data, ULONG cb)
{
    if (!data || !cb) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhCreatePayloadFilter(const GUID *provider, const tdh_event_descriptor *desc,
                                              BOOLEAN match_any, ULONG count,
                                              const tdh_payload_filter_predicate *preds, void **out_filter)
{
    if (!provider || !desc || !count || !preds || !out_filter) return ERROR_INVALID_PARAMETER;
    *out_filter = nullptr;
    std::vector<SavedPredicate> saved;
    saved.reserve(count);
    for (ULONG i = 0; i < count; i++) {
        if (!preds[i].FieldName || !*preds[i].FieldName || !preds[i].Value) return ERROR_INVALID_PARAMETER;
        char *fn = tt_w2u(preds[i].FieldName, -1);
        char *vl = tt_w2u(preds[i].Value, -1);
        SavedPredicate sp = { fn ? fn : "", preds[i].CompareOp, vl ? vl : "" };
        free(fn);
        free(vl);
        saved.push_back(std::move(sp));
    }
    TdhPayloadFilter *f = new TdhPayloadFilter();
    f->magic = PAYLOAD_FILTER_MAGIC;
    f->provider = *provider;
    memcpy(&f->desc, desc, sizeof f->desc);
    f->match_any = match_any;
    f->preds = std::move(saved);
    {
        tt::ScopedLock lock(tdh_lock);
        active_filters.push_back(f);
    }
    *out_filter = f;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhDeletePayloadFilter(void **filter)
{
    if (!filter || !*filter) return ERROR_INVALID_PARAMETER;
    tt::ScopedLock lock(tdh_lock);
    for (size_t i = 0; i < active_filters.size(); i++) {
        if (active_filters[i] == *filter) {
            TdhPayloadFilter *f = active_filters[i];
            active_filters.erase(active_filters.begin() + i);
            tt::kill_magic(f->magic);
            delete f;
            *filter = nullptr;
            return ERROR_SUCCESS;
        }
    }
    return ERROR_INVALID_PARAMETER;
}

static WINAPI ULONG tt_TdhAggregatePayloadFilters(ULONG count, void **filters, BOOLEAN *match_all_flags,
                                                  tdh_event_filter_descriptor *out_desc)
{
    (void)match_all_flags;
    if (!count || !filters || !out_desc) return ERROR_INVALID_PARAMETER;
    tt::ScopedLock lock(tdh_lock);
    GUID prov = {};
    for (ULONG i = 0; i < count; i++) {
        if (!filter_valid_locked(filters[i])) return ERROR_INVALID_PARAMETER;
        const TdhPayloadFilter *f = (const TdhPayloadFilter *)filters[i];
        if (i == 0) prov = f->provider;
        else if (!(f->provider == prov)) return ERROR_INVALID_PARAMETER;
    }
    /* Allocate a serialized aggregated payload filter header (EVENT_FILTER_HEADER = 24 bytes + count) */
    ULONG blob_sz = 24 + count * 16;
    BYTE *blob = (BYTE *)calloc(1, blob_sz);
    if (!blob) return ERROR_OUTOFMEMORY;
    memcpy(blob + 16, &blob_sz, 4);
    active_aggregates.push_back(blob);

    out_desc->Ptr = (ULONGLONG)(uintptr_t)blob;
    out_desc->Size = blob_sz;
    out_desc->Type = EVENT_FILTER_TYPE_PAYLOAD;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhCleanupPayloadEventFilterDescriptor(tdh_event_filter_descriptor *desc)
{
    if (!desc) return ERROR_INVALID_PARAMETER;
    void *ptr = (void *)(uintptr_t)desc->Ptr;
    if (ptr) {
        tt::ScopedLock lock(tdh_lock);
        for (size_t i = 0; i < active_aggregates.size(); i++) {
            if (active_aggregates[i] == ptr) {
                active_aggregates.erase(active_aggregates.begin() + i);
                free(ptr);
                break;
            }
        }
    }
    desc->Ptr = 0;
    desc->Size = 0;
    desc->Type = 0;
    return ERROR_SUCCESS;
}

TT_EXPORTS("tdh", tdh,
    TT_X(TdhEnumerateProviders),
    TT_X(TdhEnumerateProviderFieldInformation),
    TT_X(TdhQueryProviderFieldInformation),
    TT_X(TdhGetEventInformation),
    TT_X(TdhGetEventMapInformation),
    TT_X(TdhGetPropertySize),
    TT_X(TdhGetProperty),
    TT_X(TdhFormatProperty),
    TT_X(TdhLoadManifest),
    TT_X(TdhUnloadManifest),
    TT_X(TdhLoadManifestFromBinary),
    TT_X(TdhLoadManifestFromMemory),
    TT_X(TdhCreatePayloadFilter),
    TT_X(TdhDeletePayloadFilter),
    TT_X(TdhAggregatePayloadFilters),
    TT_X(TdhCleanupPayloadEventFilterDescriptor))
