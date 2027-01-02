/* tdh.cpp: Trace Data Helper (tdh.dll) builtin.
 * Enumerates Titania's live ETW providers (src/etw.cpp), decodes string-only events, formats ETW event
 * properties (TdhFormatProperty), manages manifest paths, and creates/aggregates/cleans up payload filters. */
#include "titania.h"
#define TT_CACHED_FN(dll, name) ({ \
    static void *slot_ = nullptr; \
    tt_cached_builtin(&slot_, "" dll, "" name); \
})
#include "util/filetime.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/guid.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include "com.h"
#include "etw_int.h"
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <sys/stat.h>
#include <time.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <new>

#ifndef ERROR_FILE_NOT_FOUND
#define ERROR_FILE_NOT_FOUND 2
#endif
#ifndef ERROR_PATH_NOT_FOUND
#define ERROR_PATH_NOT_FOUND 3
#endif
#ifndef ERROR_ACCESS_DENIED
#define ERROR_ACCESS_DENIED 5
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
#ifndef ERROR_BUFFER_OVERFLOW
#define ERROR_BUFFER_OVERFLOW 111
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
static_assert(sizeof(tdh_payload_filter_predicate) == (TT_64 ? 24 : 12), "PAYLOAD_FILTER_PREDICATE");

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

struct ManifestBlob {
    uint32_t refs = 1;
    std::vector<BYTE> data;
    void addref() { __atomic_add_fetch(&refs, 1u, __ATOMIC_RELAXED); }
    void release() { if (__atomic_sub_fetch(&refs, 1u, __ATOMIC_ACQ_REL) == 0) delete this; }
};

pthread_mutex_t tdh_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<std::string> loaded_manifests;
std::unordered_map<std::string, ManifestBlob *> mem_manifest_blobs;

struct WevtFieldEntry {
    ULONGLONG value = 0;
    std::u16string name;
    std::u16string desc;
};

static bool wevt_read_string(const BYTE *d, ULONG cb, ULONG off, std::u16string &out)
{
    out.clear();
    if (!off || off > cb || cb - off < 4) return false;
    ULONG sz = 0;
    memcpy(&sz, d + off, 4);
    if (sz < 4 || sz > cb - off) return false;
    ULONG nchars = (sz - 4) / 2;
    if (nchars) {
        out.resize(nchars);
        memcpy(out.data(), d + off + 4, (size_t)nchars * sizeof(char16_t));
        while (!out.empty() && out.back() == 0) out.pop_back();
    }
    return true;
}

static std::u16string wevt_format_msg(HMODULE hmod, DWORD msg_id)
{
    if (!hmod || msg_id == 0xFFFFFFFFu) return {};
    using fmt_msg_t = DWORD (WINAPI *)(DWORD, const void *, DWORD, DWORD, WCHAR *, DWORD, void *);
    auto pFmt = (fmt_msg_t)TT_CACHED_FN("kernel32", "FormatMessageW");
    if (!pFmt) return {};
    WCHAR *alloc = nullptr;
    /* FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS */
    DWORD n = pFmt(0x00000100u | 0x00000800u | 0x00000200u, hmod, msg_id, 0, (WCHAR *)&alloc, 0, nullptr);
    if (!n || !alloc) return {};
    std::u16string s((const char16_t *)alloc, n);
    if (auto pFree = (HANDLE (WINAPI *)(HANDLE))TT_CACHED_FN("kernel32", "LocalFree")) pFree(alloc);
    while (!s.empty() && (s.back() == u'\r' || s.back() == u'\n' || s.back() == 0)) s.pop_back();
    return s;
}

static bool wevt_parse_provider_fields(const BYTE *d, ULONG cb, const GUID &target, ULONG field_type,
                                       HMODULE msg_mod, std::vector<WevtFieldEntry> &out)
{
    if (!d || cb < 16 || memcmp(d, "CRIM", 4) != 0) return false;
    ULONG csz = 0, prov_n = 0;
    USHORT maj = 0;
    memcpy(&csz, d + 4, 4);
    memcpy(&maj, d + 8, 2);
    memcpy(&prov_n, d + 12, 4);
    if (maj != 3 || csz < 16 || csz > cb || prov_n > (csz - 16) / 20) return false;

    for (ULONG p = 0; p < prov_n; p++) {
        GUID pg{};
        ULONG wevt_off = 0;
        memcpy(&pg, d + 16 + p * 20, 16);
        memcpy(&wevt_off, d + 16 + p * 20 + 16, 4);
        if (memcmp(&pg, &target, sizeof(GUID)) != 0) continue;
        if (wevt_off < 16 + prov_n * 20 || wevt_off > csz - 20 || memcmp(d + wevt_off, "WEVT", 4) != 0)
            return true;
        ULONG wsz = 0, elem_n = 0;
        memcpy(&wsz, d + wevt_off + 4, 4);
        memcpy(&elem_n, d + wevt_off + 12, 4);
        if (wsz < 20 || wsz > csz - wevt_off || elem_n > (wsz - 20) / 8) return true;

        const char *want_sig = (field_type == 0) ? "KEYW" : (field_type == 1) ? "LEVL" : (field_type == 2) ? "CHAN" : nullptr;
        if (!want_sig) return true;

        for (ULONG e = 0; e < elem_n; e++) {
            ULONG eoff = 0;
            memcpy(&eoff, d + wevt_off + 20 + e * 8, 4);
            if (eoff < 16 || eoff > csz - 12 || memcmp(d + eoff, want_sig, 4) != 0) continue;
            ULONG esz = 0, cnt = 0;
            memcpy(&esz, d + eoff + 4, 4);
            memcpy(&cnt, d + eoff + 8, 4);
            if (esz < 12 || esz > csz - eoff) continue;

            if (field_type == 0 /* KEYW */) {
                if (cnt > (esz - 12) / 16) cnt = (esz - 12) / 16;
                for (ULONG k = 0; k < cnt; k++) {
                    const BYTE *ent = d + eoff + 12 + k * 16;
                    ULONGLONG val = 0;
                    ULONG msg_id = 0xFFFFFFFFu, name_off = 0;
                    memcpy(&val, ent, 8);
                    memcpy(&msg_id, ent + 8, 4);
                    memcpy(&name_off, ent + 12, 4);
                    WevtFieldEntry fe;
                    fe.value = val;
                    wevt_read_string(d, csz, name_off, fe.name);
                    fe.desc = wevt_format_msg(msg_mod, msg_id);
                    out.push_back(std::move(fe));
                }
            } else if (field_type == 1 /* LEVL */) {
                if (cnt > (esz - 12) / 12) cnt = (esz - 12) / 12;
                for (ULONG k = 0; k < cnt; k++) {
                    const BYTE *ent = d + eoff + 12 + k * 12;
                    ULONG val = 0, msg_id = 0xFFFFFFFFu, name_off = 0;
                    memcpy(&val, ent, 4);
                    memcpy(&msg_id, ent + 4, 4);
                    memcpy(&name_off, ent + 8, 4);
                    WevtFieldEntry fe;
                    fe.value = val;
                    wevt_read_string(d, csz, name_off, fe.name);
                    fe.desc = wevt_format_msg(msg_mod, msg_id);
                    out.push_back(std::move(fe));
                }
            } else if (field_type == 2 /* CHAN */) {
                if (cnt > (esz - 12) / 16) cnt = (esz - 12) / 16;
                for (ULONG k = 0; k < cnt; k++) {
                    const BYTE *ent = d + eoff + 12 + k * 16;
                    ULONG name_off = 0, val = 0, msg_id = 0xFFFFFFFFu;
                    memcpy(&name_off, ent + 4, 4);
                    memcpy(&val, ent + 8, 4);
                    memcpy(&msg_id, ent + 12, 4);
                    WevtFieldEntry fe;
                    fe.value = val;
                    wevt_read_string(d, csz, name_off, fe.name);
                    fe.desc = wevt_format_msg(msg_mod, msg_id);
                    out.push_back(std::move(fe));
                }
            }
        }
        return true;
    }
    return false;
}

static bool wevt_read_reg_path(HANDLE hkey, const char16_t *val_name, std::u16string &out)
{
    out.clear();
    using reg_q_t = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    auto pQuery = (reg_q_t)TT_CACHED_FN("advapi32", "RegQueryValueExW");
    if (!pQuery) return false;
    DWORD type = 0, cb = 0;
    if (pQuery(hkey, (const WCHAR *)val_name, nullptr, &type, nullptr, &cb) != 0 ||
        (type != 1u /* REG_SZ */ && type != 2u /* REG_EXPAND_SZ */) || cb < sizeof(WCHAR))
        return false;
    size_t buf_sz = 0;
    if (!tt::checked_add((size_t)cb, sizeof(WCHAR), &buf_sz))
        return false;
    std::vector<BYTE> buf;
    if (!tt::try_vec_grow(buf, buf_sz)) return false;
    buf.assign(buf_sz, 0);
    DWORD cb2 = cb;
    if (pQuery(hkey, (const WCHAR *)val_name, nullptr, &type, buf.data(), &cb2) != 0)
        return false;
    if (cb2 > cb) cb2 = cb;
    size_t nchars = cb2 / sizeof(WCHAR);
    std::u16string raw;
    if (!tt::try_str_reset_resize(raw, nchars)) return false;
    if (nchars) memcpy(&raw[0], buf.data(), nchars * sizeof(WCHAR));
    while (!raw.empty() && raw.back() == 0) raw.pop_back();
    if (raw.empty()) return false;
    if (type == 2u /* REG_EXPAND_SZ */) {
        using exp_t = DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD);
        if (auto pExp = (exp_t)TT_CACHED_FN("kernel32", "ExpandEnvironmentStringsW")) {
            DWORD need = pExp((const WCHAR *)raw.c_str(), nullptr, 0);
            if (need > 0) {
                std::u16string exp;
                if (tt::try_str_reset_resize(exp, need)) {
                    DWORD got = pExp((const WCHAR *)raw.c_str(), (WCHAR *)exp.data(), need);
                    if (got > 0 && got <= need) {
                        exp.resize(got);
                        while (!exp.empty() && exp.back() == 0) exp.pop_back();
                        out = std::move(exp);
                        return !out.empty();
                    }
                }
            }
        }
    }
    out = std::move(raw);
    return true;
}

static bool wevt_publisher_reg_paths(const GUID &guid, std::u16string &res_path, std::u16string &msg_path)
{
    res_path.clear();
    msg_path.clear();
    using reg_open_t  = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    using reg_close_t = LONG (WINAPI *)(HANDLE);
    auto pOpen  = (reg_open_t)TT_CACHED_FN("advapi32", "RegOpenKeyExW");
    auto pClose = (reg_close_t)TT_CACHED_FN("advapi32", "RegCloseKey");
    if (!pOpen || !pClose) return false;
    std::u16string key_path = u"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers\\" +
                              tt_utf8_to_u16(tt_guid_format_a(guid, true, true));
    HANDLE hkey = nullptr;
    if (pOpen((HANDLE)(uintptr_t)0x80000002u /* HKEY_LOCAL_MACHINE */, (const WCHAR *)key_path.c_str(),
              0, 0x20019u /* KEY_READ */, &hkey) != 0 || !hkey)
        return false;
    wevt_read_reg_path(hkey, u"ResourceFileName", res_path);
    wevt_read_reg_path(hkey, u"MessageFileName", msg_path);
    pClose(hkey);
    return true;
}

static bool tdh_collect_provider_fields(const GUID &guid, ULONG field_type, std::vector<WevtFieldEntry> &out)
{
    out.clear();
    /* 1. Check manifests loaded via TdhLoadManifestFromMemory (O(1) refcount snapshot under lock) */
    std::vector<ManifestBlob *> blobs;
    {
        tt::SysvScopedLock lock(tdh_lock);
        if (tt::try_vec_grow(blobs, mem_manifest_blobs.size())) {
            for (const auto &kv : mem_manifest_blobs) {
                kv.second->addref();
                blobs.push_back(kv.second);
            }
        }
    }
    bool found_mem = false;
    for (ManifestBlob *b : blobs) {
        if (!found_mem && wevt_parse_provider_fields(b->data.data(), (ULONG)b->data.size(), guid, field_type, nullptr, out))
            found_mem = true;
        b->release();
    }
    if (found_mem) return true;

    /* 2. Check HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Publishers\{guid} ResourceFileName */
    std::u16string res_path, msg_path;
    if (!wevt_publisher_reg_paths(guid, res_path, msg_path)) return false;
    if (res_path.empty()) return true;

    using load_ex_t  = HMODULE (WINAPI *)(const WCHAR *, HANDLE, DWORD);
    using free_lib_t = BOOL (WINAPI *)(HMODULE);
    using find_res_t = HANDLE (WINAPI *)(HMODULE, const WCHAR *, const WCHAR *);
    using load_res_t = HANDLE (WINAPI *)(HMODULE, HANDLE);
    using lock_res_t = void *(WINAPI *)(HANDLE);
    using size_res_t = DWORD (WINAPI *)(HMODULE, HANDLE);
    auto pLoadEx  = (load_ex_t)TT_CACHED_FN("kernel32", "LoadLibraryExW");
    auto pFreeLib = (free_lib_t)TT_CACHED_FN("kernel32", "FreeLibrary");
    auto pFindRes = (find_res_t)TT_CACHED_FN("kernel32", "FindResourceW");
    auto pLoadRes = (load_res_t)TT_CACHED_FN("kernel32", "LoadResource");
    auto pLockRes = (lock_res_t)TT_CACHED_FN("kernel32", "LockResource");
    auto pSizeRes = (size_res_t)TT_CACHED_FN("kernel32", "SizeofResource");
    if (!pLoadEx || !pFreeLib || !pFindRes || !pLoadRes || !pLockRes || !pSizeRes) return true;

    HMODULE hres = pLoadEx((const WCHAR *)res_path.c_str(), nullptr, 0x00000022u /* LOAD_LIBRARY_AS_DATAFILE | IMAGE_RESOURCE */);
    if (!hres) hres = pLoadEx((const WCHAR *)res_path.c_str(), nullptr, 0x00000002u /* LOAD_LIBRARY_AS_DATAFILE */);
    if (!hres) return true;

    HMODULE hmsg = nullptr;
    if (!msg_path.empty() && msg_path != res_path)
        hmsg = pLoadEx((const WCHAR *)msg_path.c_str(), nullptr, 0x00000002u);

    static const char16_t kWevtType[] = u"WEVT_TEMPLATE";
    HANDLE hrsrc = pFindRes(hres, (const WCHAR *)(uintptr_t)1, (const WCHAR *)kWevtType);
    if (hrsrc) {
        DWORD rsz = pSizeRes(hres, hrsrc);
        HANDLE hglob = pLoadRes(hres, hrsrc);
        const BYTE *rdata = hglob ? (const BYTE *)pLockRes(hglob) : nullptr;
        if (rdata && rsz >= 16)
            wevt_parse_provider_fields(rdata, rsz, guid, field_type, hmsg ? hmsg : hres, out);
    }
    if (hmsg) pFreeLib(hmsg);
    pFreeLib(hres);
    return true;
}

static ULONG write_field_infoarray(ULONG field_type, const std::vector<WevtFieldEntry> &fields,
                                   tdh_provider_field_infoarray *buf, ULONG sz, ULONG *buf_size)
{
    size_t hdr = offsetof(tdh_provider_field_infoarray, FieldInfoArray);
    size_t arr_sz = 0, str_sz = 0;
    if (!tt::checked_mul(fields.size(), sizeof(tdh_provider_field_info), &arr_sz))
        return ERROR_OUTOFMEMORY;
    for (const auto &f : fields) {
        if (!f.name.empty()) {
            size_t nb = 0;
            if (!tt::checked_mul(f.name.size() + 1, sizeof(WCHAR), &nb) || !tt::checked_add(str_sz, nb, &str_sz))
                return ERROR_OUTOFMEMORY;
        }
        if (!f.desc.empty()) {
            size_t db = 0;
            if (!tt::checked_mul(f.desc.size() + 1, sizeof(WCHAR), &db) || !tt::checked_add(str_sz, db, &str_sz))
                return ERROR_OUTOFMEMORY;
        }
    }
    size_t total_sz = 0;
    if (!tt::checked_add(hdr, arr_sz, &total_sz) || !tt::checked_add(total_sz, str_sz, &total_sz) || total_sz > UINT32_MAX)
        return ERROR_OUTOFMEMORY;
    ULONG need = (ULONG)total_sz;
    if (!buf || sz < need) {
        *buf_size = need;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    BYTE *base = (BYTE *)buf;
    ULONG n = (ULONG)fields.size();
    memcpy(base, &n, 4);
    memcpy(base + 4, &field_type, 4);
    size_t str_off = hdr + arr_sz;
    for (size_t i = 0; i < fields.size(); i++) {
        tdh_provider_field_info fi{};
        fi.Value = fields[i].value;
        if (!fields[i].name.empty()) {
            fi.NameOffset = (ULONG)str_off;
            size_t nb = (fields[i].name.size() + 1) * sizeof(WCHAR);
            memcpy(base + str_off, fields[i].name.c_str(), nb);
            str_off += nb;
        }
        if (!fields[i].desc.empty()) {
            fi.DescriptionOffset = (ULONG)str_off;
            size_t db = (fields[i].desc.size() + 1) * sizeof(WCHAR);
            memcpy(base + str_off, fields[i].desc.c_str(), db);
            str_off += db;
        }
        memcpy(base + hdr + i * sizeof(fi), &fi, sizeof(fi));
    }
    return ERROR_SUCCESS;   /* *buf_size stays the caller's (Win11) */
}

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
std::unordered_set<TdhPayloadFilter *> active_filters;
std::unordered_set<void *> active_aggregates;

struct TdhDecodingCtx {
    DWORD magic;
    std::unordered_map<DWORD, std::pair<uint64_t, DWORD>> params;
};
constexpr DWORD DECODING_CTX_MAGIC = 0x54444844u; /* "DHDT" */
std::unordered_set<TdhDecodingCtx *> active_decoding;

struct alignas(8) tdh_context_param {
    ULONGLONG ParameterValue;
    DWORD ParameterType;
    DWORD ParameterSize;
};
static_assert(sizeof(tdh_context_param) == 16, "TDH_CONTEXT ABI size");

static bool wcs_ieq_ascii(const WCHAR *w, const char *a)
{
    if (!w || !a) return false;
    for (size_t i = 0; ; i++) {
        if (!tt_mem_readable(w + i, sizeof(WCHAR))) return false;
        WCHAR cw = 0;
        memcpy(&cw, w + i, sizeof cw);
        unsigned char ca = (unsigned char)a[i];
        if (!cw || !ca) return cw == 0 && ca == 0;
        if (cw >= 'A' && cw <= 'Z') cw += 32;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cw != ca) return false;
    }
}

static bool decode_prop_name(const tdh_property_data_descriptor *props, const WCHAR *&out)
{
    tdh_property_data_descriptor pd;
    memcpy(&pd, props, sizeof pd);
    if (!pd.PropertyName) return false;
    if (!TT_64 && (pd.PropertyName >> 32) != 0) return false;
    const WCHAR *p = (const WCHAR *)(uintptr_t)pd.PropertyName;
    if (!tt_mem_readable(p, sizeof(WCHAR))) return false;
    out = p;
    return true;
}

static bool filter_valid_locked(const void *p)
{
    auto it = active_filters.find(const_cast<TdhPayloadFilter *>(static_cast<const TdhPayloadFilter *>(p)));
    return it != active_filters.end() && (*it)->magic == PAYLOAD_FILTER_MAGIC;
}

static ULONG write_u16_out(const std::u16string &s, ULONG cap, ULONG *buf_size, WCHAR *buf)
{
    ULONG need = (ULONG)((s.size() + 1) * sizeof(WCHAR));
    if (!buf || cap < need) {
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

struct tdh_builtin_prov {
    GUID guid;
    const char *name;
    bool classic;   /* a WMI MOF schema (DecodingSourceWbem) */
};

static const tdh_builtin_prov k_builtin_provs[] = {
    { { 0x22FB2CD6u, 0x0E7Bu, 0x422Bu, { 0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16 } }, "Microsoft-Windows-Kernel-Process" },
    { { 0xEDD08927u, 0x9CC4u, 0x4E65u, { 0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89 } }, "Microsoft-Windows-Kernel-File" },
    { { 0x70EB4F03u, 0xC1DEu, 0x4F73u, { 0xA0, 0x51, 0x33, 0xD1, 0x3D, 0x54, 0x13, 0xBD } }, "Microsoft-Windows-Kernel-Registry" },
    { { 0x7DD42A49u, 0x5329u, 0x4832u, { 0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88 } }, "Microsoft-Windows-Kernel-Network" },
    { { 0x54849625u, 0x5478u, 0x4994u, { 0xA5, 0xBA, 0x3E, 0x3B, 0x03, 0x28, 0xC3, 0x0D } }, "Microsoft-Windows-Security-Auditing" },
    { { 0x8C416C79u, 0xD49Bu, 0x4F01u, { 0xA4, 0x67, 0xE5, 0x6D, 0x3A, 0xA8, 0x23, 0x4C } }, "Microsoft-Windows-Win32k" },
    /* SystemTraceControlGuid: the kernel logger's MOF classes (MSNT_SystemTrace) */
    { { 0x9E814AADu, 0x3204u, 0x11D2u, { 0x9A, 0x82, 0x00, 0x60, 0x08, 0xA8, 0x69, 0x39 } }, "Windows Kernel Trace", true },
};

static bool tdh_find_provider(const GUID &guid, tt_etw_provider_info *out)
{
    if (tt_etw_find_provider(guid, out)) return true;
    for (const auto &bp : k_builtin_provs) {
        if (memcmp(&bp.guid, &guid, sizeof(GUID)) == 0) {
            if (out) *out = { bp.guid, bp.name, bp.classic };
            return true;
        }
    }
    {
        tt::SysvScopedLock lock(tdh_lock);
        for (const auto &kv : mem_manifest_blobs) {
            const auto &b = kv.second->data;
            if (b.size() < 16 || memcmp(b.data(), "CRIM", 4) != 0) continue;
            ULONG csz = 0, n = 0;
            memcpy(&csz, b.data() + 4, 4);
            memcpy(&n, b.data() + 12, 4);
            if (csz < 16 || csz > b.size() || n > (csz - 16) / 20) continue;
            for (ULONG i = 0; i < n; i++) {
                if (memcmp(b.data() + 16 + i * 20, &guid, sizeof(GUID)) == 0) {
                    if (out) *out = { guid, tt_guid_format_a(guid, true, true), false };
                    return true;
                }
            }
        }
    }
    std::u16string rpath, mpath;
    if (wevt_publisher_reg_paths(guid, rpath, mpath)) {
        if (out) *out = { guid, tt_guid_format_a(guid, true, true), false };
        return true;
    }
    return false;
}

/* PROVIDER_ENUMERATION_INFO of the known providers whose schema source is `source` (-1: all; DECODING_SOURCE:
 * 0 XML manifest, 1 WMI MOF, 2 WPP, 3 TraceLogging). buf_size: the caller's size; *required: what it takes. */
static ULONG enum_providers(int source, tdh_provider_enumeration_info *buf, ULONG buf_size, ULONG *required)
{
    std::vector<tt_etw_provider_info> all = tt_etw_snapshot_providers();
    for (const auto &bp : k_builtin_provs) {
        bool dup = false;
        for (const auto &p : all) {
            if (memcmp(&p.guid, &bp.guid, sizeof(GUID)) == 0) { dup = true; break; }
        }
        if (!dup) {
            if (!tt::try_vec_grow(all, all.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
            all.push_back({ bp.guid, bp.name, bp.classic });
        }
    }
    std::vector<tt_etw_provider_info> provs;
    for (auto &p : all) {
        if (source < 0 || source == (p.classic ? 1 : 0)) {
            if (!tt::try_vec_grow(provs, provs.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
            provs.push_back(std::move(p));
        }
    }
    std::vector<std::u16string> names;
    if (!tt::try_vec_grow(names, provs.size())) return ERROR_NOT_ENOUGH_MEMORY;
    size_t hdr_sz = offsetof(tdh_provider_enumeration_info, TraceProviderInfoArray);
    size_t arr_sz = 0;
    if (!tt::checked_mul(provs.size(), sizeof(tdh_trace_provider_info), &arr_sz)) return ERROR_NOT_ENOUGH_MEMORY;
    size_t str_sz = 0;
    for (const auto &p : provs) {
        std::u16string wn;
        const std::string src_s = p.name.empty() ? tt_guid_format_a(p.guid, true, true) : p.name;
        if (!tt_utf8_to_u16(src_s, wn)) return ERROR_NOT_ENOUGH_MEMORY;
        size_t nb = 0;
        if (!tt::checked_mul(wn.size() + 1u, sizeof(WCHAR), &nb) || !tt::checked_add(str_sz, nb, &str_sz))
            return ERROR_NOT_ENOUGH_MEMORY;
        names.push_back(std::move(wn));
    }
    size_t total_sz = 0;
    if (!tt::checked_add(hdr_sz, arr_sz, &total_sz) || !tt::checked_add(total_sz, str_sz, &total_sz) ||
        total_sz > UINT32_MAX)
        return ERROR_NOT_ENOUGH_MEMORY;
    ULONG total = (ULONG)total_sz;
    *required = total;
    if (!buf || buf_size < total) return ERROR_INSUFFICIENT_BUFFER;
    if (!tt_mem_writable(buf, total)) return ERROR_NOACCESS;

    tt::TryBuf out;
    if (!out.resize(total)) return ERROR_NOT_ENOUGH_MEMORY;
    BYTE *base = out.bytes();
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
        size_t nb = (names[i].size() + 1u) * sizeof(WCHAR);
        memcpy(base + str_off, names[i].c_str(), nb);
        str_off += nb;
    }
    if (!tt_probe_poke_copy(buf, out.data(), total)) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhEnumerateProviders(tdh_provider_enumeration_info *buf, ULONG *buf_size)
{
    ULONG size = 0, required = 0;
    if (!buf_size || !tt_probe_peek_copy(&size, buf_size, sizeof size)) return ERROR_INVALID_PARAMETER;
    if (size && !buf) return ERROR_INVALID_PARAMETER;
    ULONG r = enum_providers(-1, buf, size, &required);
    if ((r == ERROR_SUCCESS || r == ERROR_INSUFFICIENT_BUFFER) &&
        !tt_probe_poke_copy(buf_size, &required, sizeof required))
        return ERROR_NOACCESS;
    return r;
}

/* Windows 10 1709+: the providers of one decoding source; the buffer size goes in by value. Only the XML manifest and
 * WMI MOF sources are listed: WPP and TraceLogging are ERROR_INVALID_PARAMETER (Win11) */
static WINAPI ULONG tt_TdhEnumerateProvidersForDecodingSource(ULONG filter, tdh_provider_enumeration_info *buf,
                                                              ULONG buf_size, ULONG *buf_required)
{
    if (filter > 1 /* DecodingSourceWbem */ || !buf_required || !tt_mem_writable(buf_required, sizeof(ULONG)))
        return ERROR_INVALID_PARAMETER;
    if (buf_size && !buf) return ERROR_INVALID_PARAMETER;
    ULONG required = 0;
    ULONG r = enum_providers((int)filter, buf, buf_size, &required);
    if ((r == ERROR_SUCCESS || r == ERROR_INSUFFICIENT_BUFFER) &&
        !tt_probe_poke_copy(buf_required, &required, sizeof required))
        return ERROR_NOACCESS;
    return r;
}

static WINAPI ULONG tt_TdhEnumerateProviderFieldInformation(GUID *guid, ULONG field_type,
                                                            tdh_provider_field_infoarray *buf, ULONG *buf_size)
{
    if (!guid || !tt_mem_readable(guid, sizeof(*guid)) || !buf_size || !tt_mem_writable(buf_size, sizeof(*buf_size)))
        return ERROR_INVALID_PARAMETER;
    ULONG sz = 0;
    memcpy(&sz, buf_size, sizeof sz);
    if (sz && (!buf || !tt_mem_writable(buf, sz))) return ERROR_INVALID_PARAMETER;
    if (field_type >= 3) return ERROR_NOT_SUPPORTED;   /* tasks/opcodes/unknown are not enumerated (Win11) */
    GUID g{};
    memcpy(&g, guid, sizeof g);
    if (!tdh_find_provider(g, nullptr)) return ERROR_NOT_FOUND;

    std::vector<WevtFieldEntry> fields;
    tdh_collect_provider_fields(g, field_type, fields);
    return write_field_infoarray(field_type, fields, buf, sz, buf_size);
}

static WINAPI ULONG tt_TdhQueryProviderFieldInformation(GUID *guid, ULONGLONG field_val, ULONG field_type,
                                                        tdh_provider_field_infoarray *buf, ULONG *buf_size)
{
    if (!guid || !tt_mem_readable(guid, sizeof(*guid)) || !buf_size || !tt_mem_writable(buf_size, sizeof(*buf_size)) || field_type >= 5)
        return ERROR_INVALID_PARAMETER;
    ULONG sz = 0;
    memcpy(&sz, buf_size, sizeof sz);
    if (sz && (!buf || !tt_mem_writable(buf, sz))) return ERROR_INVALID_PARAMETER;
    GUID g{};
    memcpy(&g, guid, sizeof g);
    if (!tdh_find_provider(g, nullptr)) return ERROR_NOT_FOUND;

    std::vector<WevtFieldEntry> all, matched;
    tdh_collect_provider_fields(g, field_type, all);
    for (auto &f : all) {
        bool hit = (field_type == 0 /* Keyword */) ? ((f.value & field_val) != 0 || f.value == field_val) : (f.value == field_val);
        if (hit) matched.push_back(std::move(f));
    }
    if (matched.empty()) return ERROR_NOT_FOUND;
    return write_field_infoarray(field_type, matched, buf, sz, buf_size);
}

static WINAPI ULONG tt_TdhGetEventInformation(const tdh_event_record *ev, ULONG ctx_cnt, const tdh_context *ctx,
                                              tdh_trace_event_info *buf, ULONG *buf_size)
{
    if (!ev || !tt_mem_readable(ev, sizeof(*ev)) || !buf_size || !tt_mem_writable(buf_size, sizeof(*buf_size)))
        return ERROR_INVALID_PARAMETER;
    if (ctx_cnt && (!ctx || (size_t)ctx_cnt > SIZE_MAX / sizeof(*ctx) || !tt_mem_readable(ctx, (size_t)ctx_cnt * sizeof(*ctx))))
        return ERROR_INVALID_PARAMETER;
    ULONG sz = 0;
    memcpy(&sz, buf_size, sizeof sz);
    if (sz && (!buf || !tt_mem_writable(buf, sz))) return ERROR_INVALID_PARAMETER;

    tdh_event_record ev_snap{};
    memcpy(&ev_snap, ev, sizeof ev_snap);
    if (ev_snap.EventHeader.Flags & EVENT_HEADER_FLAG_STRING_ONLY) {
        static const char16_t prop_name[] = u"String";
        tt_etw_provider_info pinfo;
        std::u16string prov_name = tt_utf8_to_u16(
            tdh_find_provider(ev_snap.EventHeader.ProviderId, &pinfo) && !pinfo.name.empty()
                ? pinfo.name : tt_guid_format_a(ev_snap.EventHeader.ProviderId, true, true));
        size_t hdr_sz = offsetof(tdh_trace_event_info, EventPropertyInfoArray);
        size_t props_sz = sizeof(tdh_event_property_info);
        size_t p_off = hdr_sz + props_sz;
        size_t pn_bytes = (prov_name.size() + 1) * sizeof(WCHAR);
        size_t fn_off = p_off + pn_bytes;
        size_t fn_bytes = sizeof(prop_name);
        ULONG total = (ULONG)(fn_off + fn_bytes);
        if (!buf || sz < total) {
            *buf_size = total;
            return ERROR_INSUFFICIENT_BUFFER;
        }
        BYTE *base = (BYTE *)buf;
        memset(base, 0, total);
        tdh_trace_event_info tei = {};
        tei.ProviderGuid = ev_snap.EventHeader.ProviderId;
        tei.EventDescriptor = ev_snap.EventHeader.EventDescriptor;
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
    if (!ev || !tt_mem_readable(ev, sizeof(*ev)) || !map_name || !buf_size || !tt_mem_writable(buf_size, sizeof(*buf_size)))
        return ERROR_INVALID_PARAMETER;
    size_t mlen = 0;
    if (!tt_peek_len(map_name, &mlen) || !mlen) return ERROR_INVALID_PARAMETER;
    ULONG sz = 0;
    memcpy(&sz, buf_size, sizeof sz);
    if (sz && (!buf || !tt_mem_writable(buf, sz))) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhGetPropertySize(const tdh_event_record *ev, ULONG ctx_cnt, const tdh_context *ctx,
                                          ULONG prop_cnt, const tdh_property_data_descriptor *props, ULONG *out_size)
{
    if (!ev || (ctx_cnt && !ctx) || !prop_cnt || !props || !out_size) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(ev, sizeof(*ev)) || !tt_mem_readable(props, sizeof(*props)) ||
        !tt_mem_writable(out_size, sizeof(*out_size))) return ERROR_INVALID_PARAMETER;
    const WCHAR *pname = nullptr;
    if (!decode_prop_name(props, pname)) return ERROR_INVALID_PARAMETER;
    USHORT ev_flags = ev->EventHeader.Flags;
    USHORT ud_len = ev->UserDataLength;
    const void *ud = ev->UserData;
    if ((ev_flags & EVENT_HEADER_FLAG_STRING_ONLY) && prop_cnt == 1) {
        if (wcs_ieq_ascii(pname, "String")) {
            if (ud_len && !ud) return ERROR_EVT_INVALID_EVENT_DATA;
            *out_size = ud_len;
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
    if (!tt_mem_readable(ev, sizeof(*ev)) || !tt_mem_readable(props, sizeof(*props))) return ERROR_INVALID_PARAMETER;
    const WCHAR *pname = nullptr;
    if (!decode_prop_name(props, pname)) return ERROR_INVALID_PARAMETER;
    USHORT ev_flags = ev->EventHeader.Flags;
    USHORT ud_len = ev->UserDataLength;
    const void *ud = ev->UserData;
    if ((ev_flags & EVENT_HEADER_FLAG_STRING_ONLY) && prop_cnt == 1) {
        if (wcs_ieq_ascii(pname, "String")) {
            if (ud_len && (!ud || !tt_mem_readable(ud, ud_len)))
                return ERROR_EVT_INVALID_EVENT_DATA;
            if (buf_size < ud_len) return ERROR_INSUFFICIENT_BUFFER;
            if (ud_len) {
                if (!tt_mem_writable(buf, ud_len)) return ERROR_INVALID_PARAMETER;
                memcpy(buf, ud, ud_len);
            }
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
    if (!buf_size || !tt_mem_writable(buf_size, sizeof(*buf_size)) ||
        !consumed || !tt_mem_writable(consumed, sizeof(*consumed)))
        return ERROR_INVALID_PARAMETER;
    if (user_data_len && (!user_data || !tt_mem_readable(user_data, user_data_len)))
        return ERROR_INVALID_PARAMETER;
    ULONG cap = 0;
    memcpy(&cap, buf_size, sizeof cap);
    if (cap && (!buf || !tt_mem_writable(buf, cap))) return ERROR_INVALID_PARAMETER;

    char tmp[128];
    std::u16string result;
    USHORT used = 0;

    switch (in_type) {
    case TDH_INTYPE_UNICODESTRING: {
        if (prop_len) {
            size_t req_bytes = (size_t)prop_len * 2u;
            if (req_bytes > user_data_len) { *consumed = 0; return ERROR_BUFFER_OVERFLOW; }
            size_t len = 0;
            while (len < prop_len) {
                char16_t ch = 0;
                memcpy(&ch, user_data + len * 2, 2);
                if (!ch) break;
                result.push_back(ch);
                len++;
            }
            used = (USHORT)req_bytes;
        } else if (user_data_len > 0) {
            size_t max_w = user_data_len / 2, len = 0;
            while (len < max_w) {
                char16_t ch = 0;
                memcpy(&ch, user_data + len * 2, 2);
                if (!ch) break;
                result.push_back(ch);
                len++;
            }
            used = (USHORT)((len < max_w ? len + 1 : len) * 2);
        }
        break;
    }
    case TDH_INTYPE_ANSISTRING: {
        if (prop_len > user_data_len) { *consumed = 0; return ERROR_BUFFER_OVERFLOW; }
        size_t max_bytes = prop_len ? prop_len : user_data_len;
        if (max_bytes == 0) {
            used = 0;
            break;
        }
        size_t len = 0;
        while (len < max_bytes && user_data[len]) len++;
        result = tt_acp_to_u16((const char *)user_data, len);
        used = (USHORT)(prop_len ? prop_len : (len < max_bytes ? len + 1 : len));
        break;
    }
    case TDH_INTYPE_MANIFEST_COUNTEDSTRING:
    case TDH_INTYPE_COUNTEDSTRING: {
        if (user_data_len < 2) return ERROR_EVT_INVALID_EVENT_DATA;
        USHORT bytes;
        memcpy(&bytes, user_data, 2);
        if (2u + bytes > user_data_len) return ERROR_EVT_INVALID_EVENT_DATA;
        size_t nw = bytes / 2;
        result.resize(nw);
        if (nw) memcpy(result.data(), user_data + 2, nw * 2);
        used = (USHORT)(2 + bytes);
        break;
    }
    case TDH_INTYPE_MANIFEST_COUNTEDANSISTRING:
    case TDH_INTYPE_COUNTEDANSISTRING: {
        if (user_data_len < 2) return ERROR_EVT_INVALID_EVENT_DATA;
        USHORT bytes;
        memcpy(&bytes, user_data, 2);
        if (2u + bytes > user_data_len) return ERROR_EVT_INVALID_EVENT_DATA;
        result = tt_acp_to_u16((const char *)(user_data + 2), bytes);
        used = (USHORT)(2 + bytes);
        break;
    }
    case TDH_INTYPE_INT8: {
        if (user_data_len < 1) return ERROR_EVT_INVALID_EVENT_DATA;
        int8_t v = (int8_t)user_data[0];
        if (out_type == TDH_OUTTYPE_HEXINT8) snprintf(tmp, sizeof tmp, "0x%X", (unsigned)(uint8_t)v);
        else snprintf(tmp, sizeof tmp, "%d", (int)v);
        result = tt_utf8_to_u16(tmp);
        used = 1;
        break;
    }
    case TDH_INTYPE_UINT8: {
        if (user_data_len < 1) return ERROR_EVT_INVALID_EVENT_DATA;
        uint8_t v = user_data[0];
        if (out_type == TDH_OUTTYPE_HEXINT8) snprintf(tmp, sizeof tmp, "0x%X", (unsigned)v);
        else snprintf(tmp, sizeof tmp, "%u", (unsigned)v);
        result = tt_utf8_to_u16(tmp);
        used = 1;
        break;
    }
    case TDH_INTYPE_INT16: {
        if (user_data_len < 2) return ERROR_EVT_INVALID_EVENT_DATA;
        int16_t v; memcpy(&v, user_data, 2);
        if (out_type == TDH_OUTTYPE_HEXINT16) snprintf(tmp, sizeof tmp, "0x%X", (unsigned)(uint16_t)v);
        else snprintf(tmp, sizeof tmp, "%d", (int)v);
        result = tt_utf8_to_u16(tmp);
        used = 2;
        break;
    }
    case TDH_INTYPE_UINT16: {
        if (user_data_len < 2) return ERROR_EVT_INVALID_EVENT_DATA;
        uint16_t v; memcpy(&v, user_data, 2);
        if (out_type == TDH_OUTTYPE_PORT) v = (uint16_t)((v >> 8) | (v << 8));
        if (out_type == TDH_OUTTYPE_HEXINT16) snprintf(tmp, sizeof tmp, "0x%X", (unsigned)v);
        else snprintf(tmp, sizeof tmp, "%u", (unsigned)v);
        result = tt_utf8_to_u16(tmp);
        used = 2;
        break;
    }
    case TDH_INTYPE_INT32: {
        if (user_data_len < 4) return ERROR_EVT_INVALID_EVENT_DATA;
        int32_t v; memcpy(&v, user_data, 4);
        if (out_type == TDH_OUTTYPE_HEXINT32 || out_type == TDH_OUTTYPE_HRESULT || out_type == TDH_OUTTYPE_NTSTATUS)
            snprintf(tmp, sizeof tmp, "0x%X", (unsigned)(uint32_t)v);
        else
            snprintf(tmp, sizeof tmp, "%" PRId32, v);
        result = tt_utf8_to_u16(tmp);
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
            snprintf(tmp, sizeof tmp, "0x%" PRIX32, v);
        } else {
            snprintf(tmp, sizeof tmp, "%" PRIu32, v);
        }
        result = tt_utf8_to_u16(tmp);
        used = 4;
        break;
    }
    case TDH_INTYPE_INT64: {
        if (user_data_len < 8) return ERROR_EVT_INVALID_EVENT_DATA;
        int64_t v; memcpy(&v, user_data, 8);
        if (out_type == TDH_OUTTYPE_HEXINT64) snprintf(tmp, sizeof tmp, "0x%" PRIX64, (uint64_t)v);
        else snprintf(tmp, sizeof tmp, "%" PRId64, v);
        result = tt_utf8_to_u16(tmp);
        used = 8;
        break;
    }
    case TDH_INTYPE_UINT64:
    case TDH_INTYPE_HEXINT64: {
        if (user_data_len < 8) return ERROR_EVT_INVALID_EVENT_DATA;
        uint64_t v; memcpy(&v, user_data, 8);
        if (in_type == TDH_INTYPE_HEXINT64 || out_type == TDH_OUTTYPE_HEXINT64)
            snprintf(tmp, sizeof tmp, "0x%" PRIX64, v);
        else
            snprintf(tmp, sizeof tmp, "%" PRIu64, v);
        result = tt_utf8_to_u16(tmp);
        used = 8;
        break;
    }
    case TDH_INTYPE_FLOAT: {
        if (user_data_len < 4) return ERROR_EVT_INVALID_EVENT_DATA;
        float v; memcpy(&v, user_data, 4);
        snprintf(tmp, sizeof tmp, "%g", (double)v);
        result = tt_utf8_to_u16(tmp);
        used = 4;
        break;
    }
    case TDH_INTYPE_DOUBLE: {
        if (user_data_len < 8) return ERROR_EVT_INVALID_EVENT_DATA;
        double v; memcpy(&v, user_data, 8);
        snprintf(tmp, sizeof tmp, "%g", v);
        result = tt_utf8_to_u16(tmp);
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
        result = tt_utf8_to_u16(tt_guid_format_a(g, true, true));
        used = 16;
        break;
    }
    case TDH_INTYPE_POINTER:
    case TDH_INTYPE_SIZET: {
        if (ptr_size != 4 && ptr_size != 8) return ERROR_INVALID_PARAMETER;
        USHORT need = (USHORT)ptr_size;
        if (user_data_len < need) return ERROR_EVT_INVALID_EVENT_DATA;
        if (need == 4) {
            uint32_t v; memcpy(&v, user_data, 4);
            snprintf(tmp, sizeof tmp, "0x%" PRIx32, v);
        } else {
            uint64_t v; memcpy(&v, user_data, 8);
            snprintf(tmp, sizeof tmp, "0x%" PRIx64, v);
        }
        result = tt_utf8_to_u16(tmp);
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
        result = tt_utf8_to_u16(hex);
        used = len;
        break;
    }
    case TDH_INTYPE_FILETIME: {
        if (user_data_len < 8) return ERROR_EVT_INVALID_EVENT_DATA;
        uint64_t ft; memcpy(&ft, user_data, 8);
        /* Full 1601..60056 UTC formatting via int64_t tt_civil_from_days (no pre-1970 or i386 time_t cutoff). */
        uint64_t total_sec_1601 = ft / static_cast<uint64_t>(TT_FT_TICKS_PER_SEC);
        int64_t days_1970 = static_cast<int64_t>(total_sec_1601 / 86400ULL) - (TT_FT_EPOCH_SEC / 86400LL);
        uint64_t rem = total_sec_1601 % 86400ULL;
        int hour = (int)(rem / 3600ULL);
        int min = (int)((rem % 3600ULL) / 60ULL);
        int sec = (int)(rem % 60ULL);
        int64_t y = 0;
        int month = 0, day = 0;
        tt_civil_from_days(days_1970, &y, &month, &day);
        snprintf(tmp, sizeof tmp, "%04" PRId64 "-%02d-%02dT%02d:%02d:%02dZ",
                 y, month, day, hour, min, sec);
        result = tt_utf8_to_u16(tmp);
        used = 8;
        break;
    }
    case TDH_INTYPE_SYSTEMTIME: {
        if (user_data_len < 16) return ERROR_EVT_INVALID_EVENT_DATA;
        WORD st[8]; memcpy(st, user_data, 16);
        snprintf(tmp, sizeof tmp, "%04u-%02u-%02uT%02u:%02u:%02u.%03u",
                 st[0], st[1], st[3], st[4], st[5], st[6], st[7]);
        result = tt_utf8_to_u16(tmp);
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
        result = tt_acp_to_u16((const char *)user_data, 1);
        used = 1;
        break;
    }
    default:
        return ERROR_INVALID_PARAMETER;
    }

    ULONG r = write_u16_out(result, cap, buf_size, buf);
    *consumed = (r == ERROR_SUCCESS) ? used : 0;
    return r;
}

extern DWORD tt_path_error(const char *unix_path, int e);   /* file.cpp */

static WINAPI ULONG tt_TdhLoadManifest(WCHAR *manifest)
{
    std::u16string mstr;
    bool oom = false;
    if (!manifest || !tt_peek_guest_wstr(manifest, mstr, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (mstr.empty() || mstr.size() > 0x7FFFFFFFu) return ERROR_INVALID_PARAMETER;
    char *w8 = tt_w2u((const WCHAR *)mstr.data(), (int)mstr.size());
    if (!w8) return ERROR_INVALID_PARAMETER;
    char *up = tt_win_to_unix(w8);
    std::string key;
    size_t klen = strlen(w8);
    bool key_ok = tt::try_str_reset_resize(key, klen);
    if (key_ok && klen) memcpy(&key[0], w8, klen);
    free(w8);
    if (!key_ok) { free(up); return ERROR_NOT_ENOUGH_MEMORY; }
    if (!up) return ERROR_PATH_NOT_FOUND;
    struct stat st;
    if (stat(up, &st) != 0) {
        ULONG err = tt_path_error(up, errno);
        free(up);
        return err;
    }
    free(up);
    if (!S_ISREG(st.st_mode)) return ERROR_ACCESS_DENIED;
    tt::SysvScopedLock lock(tdh_lock);
    for (const std::string &existing : loaded_manifests) {
        if (!strcasecmp(existing.c_str(), key.c_str())) return ERROR_SUCCESS;
    }
    if (!tt::try_vec_grow(loaded_manifests, loaded_manifests.size() + 1)) return ERROR_NOT_ENOUGH_MEMORY;
    loaded_manifests.push_back(std::move(key));
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhUnloadManifest(WCHAR *manifest)
{
    std::u16string mstr;
    bool oom = false;
    if (!manifest || !tt_peek_guest_wstr(manifest, mstr, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (mstr.empty() || mstr.size() > 0x7FFFFFFFu) return ERROR_INVALID_PARAMETER;
    char *w8 = tt_w2u((const WCHAR *)mstr.data(), (int)mstr.size());
    if (!w8) return ERROR_INVALID_PARAMETER;
    std::string key;
    size_t klen = strlen(w8);
    bool key_ok = tt::try_str_reset_resize(key, klen);
    if (key_ok && klen) memcpy(&key[0], w8, klen);
    free(w8);
    if (!key_ok) return ERROR_NOT_ENOUGH_MEMORY;
    tt::SysvScopedLock lock(tdh_lock);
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

/* a manifest loaded from memory is known by its bytes (the caller may free or reuse the buffer in between) */
static bool memory_manifest_key(const void *data, ULONG cb, std::string &key)
{
    if (!data || !cb || !tt_mem_readable(data, cb)) return false;
    uint64_t h = tt_fnv1a_64(data, cb);
    char buf[48];
    snprintf(buf, sizeof buf, "\x01mem:%016llx:%lu", (unsigned long long)h, (unsigned long)cb);
    key = buf;
    return true;
}

/* a binary manifest (the WEVT_TEMPLATE resource): "CRIM", its size, versions, the provider count, then { GUID, offset }
 * per provider, each offset at a "WEVT" block inside it. data: cb readable bytes (memory_manifest_key checked) */
static bool crim_valid(const BYTE *d, ULONG cb)
{
    ULONG size, n;
    USHORT maj = 0;
    if (cb < 16 || memcmp(d, "CRIM", 4)) return false;
    memcpy(&size, d + 4, 4);
    memcpy(&maj, d + 8, 2);
    memcpy(&n, d + 12, 4);
    if (maj != 3 || size < 16 || size > cb || n > (size - 16) / 20) return false;
    for (ULONG i = 0; i < n; i++) {
        ULONG off, wsz;
        memcpy(&off, d + 16 + i * 20 + 16, 4);
        if (off < 16 + n * 20 || off > size - 8 || memcmp(d + off, "WEVT", 4)) return false;
        memcpy(&wsz, d + off + 4, 4);
        if (wsz < 8 || wsz > size - off) return false;
    }
    return true;
}

/* Win11 takes only binary manifests (XML text or a broken one: ERROR_XML_PARSE_ERROR) */
static WINAPI ULONG tt_TdhLoadManifestFromMemory(const void *data, ULONG cb)
{
    if (!data || !cb || !tt_mem_readable(data, cb)) return ERROR_INVALID_PARAMETER;
    ManifestBlob *mb = new (std::nothrow) ManifestBlob();
    if (!mb) return ERROR_OUTOFMEMORY;
    if (!tt::try_vec_grow(mb->data, cb)) { mb->release(); return ERROR_OUTOFMEMORY; }
    mb->data.resize(cb);
    if (!tt_peek_copy(mb->data.data(), data, cb)) { mb->release(); return ERROR_INVALID_PARAMETER; }
    std::string key;
    if (!memory_manifest_key(mb->data.data(), cb, key)) { mb->release(); return ERROR_INVALID_PARAMETER; }
    if (!crim_valid(mb->data.data(), cb)) { mb->release(); return 1465 /* ERROR_XML_PARSE_ERROR */; }
    std::string key_copy;
    if (!tt::try_str_reserve(key_copy, key.size())) { mb->release(); return ERROR_OUTOFMEMORY; }
    key_copy = key;
    bool dup = false, oom = false;
    {
        tt::SysvScopedLock lock(tdh_lock);
        for (const std::string &existing : loaded_manifests)
            if (existing == key) { dup = true; break; }
        if (!dup) {
            if (!tt::try_vec_grow(loaded_manifests, loaded_manifests.size() + 1) ||
                !tt::try_hash_insert_probe(mem_manifest_blobs)) {
                oom = true;
            } else {
                mem_manifest_blobs.emplace(std::move(key_copy), mb);
                loaded_manifests.push_back(std::move(key));
            }
        }
    }
    if (oom) { mb->release(); return ERROR_OUTOFMEMORY; }
    if (dup) mb->release();
    return ERROR_SUCCESS;
}

/* a broken binary manifest is ERROR_XML_PARSE_ERROR; anything else unloads what it loaded, if anything (Win11: an
 * XML text never loaded is ERROR_SUCCESS) */
static WINAPI ULONG tt_TdhUnloadManifestFromMemory(const void *data, ULONG cb)
{
    std::string key;
    if (!memory_manifest_key(data, cb, key)) return ERROR_INVALID_PARAMETER;
    if (cb >= 4 && !memcmp(data, "CRIM", 4) && !crim_valid((const BYTE *)data, cb)) return 1465 /* ERROR_XML_PARSE_ERROR */;
    ManifestBlob *drop = nullptr;
    {
        tt::SysvScopedLock lock(tdh_lock);
        auto mit = mem_manifest_blobs.find(key);
        if (mit != mem_manifest_blobs.end()) {
            drop = mit->second;
            mem_manifest_blobs.erase(mit);
        }
        for (auto it = loaded_manifests.begin(); it != loaded_manifests.end(); ++it) {
            if (*it == key) { loaded_manifests.erase(it); break; }
        }
    }
    if (drop) drop->release();
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhCreatePayloadFilter(const GUID *provider, const tdh_event_descriptor *desc,
                                              BOOLEAN match_any, ULONG count,
                                              const tdh_payload_filter_predicate *preds, void **out_filter)
{
    constexpr ULONG MAX_PAYLOAD_PREDICATES = 8;
    GUID prov_snap{};
    tdh_event_descriptor desc_snap{};
    if (!provider || !tt_peek_copy(&prov_snap, provider, sizeof prov_snap) ||
        !desc || !tt_peek_copy(&desc_snap, desc, sizeof desc_snap) ||
        !count || count > MAX_PAYLOAD_PREDICATES ||
        !preds || !tt_mem_readable(preds, (size_t)count * sizeof(*preds)) ||
        !out_filter || !tt_mem_writable(out_filter, sizeof(*out_filter)))
        return ERROR_INVALID_PARAMETER;
    if (!tt_poke(out_filter, (void *)nullptr)) return ERROR_INVALID_PARAMETER;
    std::vector<SavedPredicate> saved;
    if (!tt::try_vec_grow(saved, count)) return ERROR_NOT_ENOUGH_MEMORY;
    for (ULONG i = 0; i < count; i++) {
        tdh_payload_filter_predicate pred{};
        if (!tt_peek_copy(&pred, &preds[i], sizeof pred)) return ERROR_INVALID_PARAMETER;
        std::u16string fn_w, vl_w;
        bool fn_oom = false, vl_oom = false;
        if (!pred.FieldName || !tt_peek_guest_wstr(pred.FieldName, fn_w, false, &fn_oom) || fn_w.empty() || fn_w.size() > 0x7FFFFFFFu)
            return fn_oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
        if (!pred.Value || !tt_peek_guest_wstr(pred.Value, vl_w, false, &vl_oom) || vl_w.size() > 0x7FFFFFFFu)
            return vl_oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
        SavedPredicate sp = { {}, pred.CompareOp, {} };
        if (!tt_u16_to_utf8(fn_w, sp.field) || !tt_u16_to_utf8(vl_w, sp.value))
            return ERROR_NOT_ENOUGH_MEMORY;
        saved.push_back(std::move(sp));
    }
    TdhPayloadFilter *f = new (std::nothrow) TdhPayloadFilter();
    if (!f) return ERROR_NOT_ENOUGH_MEMORY;
    f->magic = PAYLOAD_FILTER_MAGIC;
    f->provider = prov_snap;
    f->desc = desc_snap;
    f->match_any = match_any;
    f->preds = std::move(saved);
    bool inserted = false;
    {
        tt::SysvScopedLock lock(tdh_lock);
        if (tt::try_hash_insert_probe(active_filters)) {
            active_filters.insert(f);
            inserted = true;
        }
    }
    if (!inserted) {
        tt::kill_magic(f->magic);
        delete f;
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (!tt_poke(out_filter, (void *)f)) {
        bool owned = false;
        {
            tt::SysvScopedLock lock(tdh_lock);
            if (active_filters.erase(f)) {
                tt::kill_magic(f->magic);
                owned = true;
            }
        }
        if (owned) delete f;
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhDeletePayloadFilter(void **filter)
{
    if (!filter || !tt_mem_writable(filter, sizeof *filter)) return ERROR_INVALID_PARAMETER;
    void *target = *filter;
    if (!target) return ERROR_INVALID_PARAMETER;
    TdhPayloadFilter *dead = nullptr;
    {
        tt::SysvScopedLock lock(tdh_lock);
        auto it = active_filters.find(static_cast<TdhPayloadFilter *>(target));
        if (it != active_filters.end()) {
            dead = *it;
            active_filters.erase(it);
            tt::kill_magic(dead->magic);
        }
    }
    if (!dead) return ERROR_INVALID_PARAMETER;
    delete dead;
    *filter = nullptr;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhAggregatePayloadFilters(ULONG count, void **filters, BOOLEAN *match_all_flags,
                                                  tdh_event_filter_descriptor *out_desc)
{
    (void)match_all_flags;
    size_t filters_bytes = 0;
    if (!count || !filters || !out_desc || !tt::checked_mul((size_t)count, sizeof(void *), &filters_bytes))
        return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(filters, filters_bytes) || !tt_mem_writable(out_desc, sizeof *out_desc))
        return ERROR_INVALID_PARAMETER;
    uint64_t sz64 = 24ull + (uint64_t)count * 16ull;
    if (sz64 > 0x7FFFFFFFu) return ERROR_INVALID_PARAMETER;
    if (!tt::try_alloc_probe(filters_bytes)) return ERROR_OUTOFMEMORY;
    std::vector<void *> fps(count);
    if (!tt_peek_copy(fps.data(), filters, filters_bytes)) return ERROR_INVALID_PARAMETER;
    ULONG blob_sz = (ULONG)sz64;

    tdh_event_filter_descriptor d = {};
    BYTE *blob = nullptr;
    {
        tt::SysvScopedLock lock(tdh_lock);
        GUID prov = {};
        for (ULONG i = 0; i < count; i++) {
            void *fp = fps[i];
            if (!filter_valid_locked(fp)) return ERROR_INVALID_PARAMETER;
            const TdhPayloadFilter *f = (const TdhPayloadFilter *)fp;
            if (i == 0) prov = f->provider;
            else if (!(f->provider == prov)) return ERROR_INVALID_PARAMETER;
        }
        /* Allocate a serialized aggregated payload filter header (EVENT_FILTER_HEADER = 24 bytes + count) */
        blob = (BYTE *)calloc(1, blob_sz);
        if (!blob) return ERROR_OUTOFMEMORY;
        memcpy(blob + 16, &blob_sz, 4);
        if (!tt::try_hash_insert_probe(active_aggregates)) {
            free(blob);
            return ERROR_OUTOFMEMORY;
        }
        active_aggregates.insert(blob);

        d.Ptr = (ULONGLONG)(uintptr_t)blob;
        d.Size = blob_sz;
        d.Type = EVENT_FILTER_TYPE_PAYLOAD;
    }
    if (!tt_poke_copy(out_desc, &d, sizeof d)) {
        bool owned = false;
        {
            tt::SysvScopedLock lock(tdh_lock);
            owned = active_aggregates.erase(blob) != 0;
        }
        if (owned) free(blob);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhCleanupPayloadEventFilterDescriptor(tdh_event_filter_descriptor *desc)
{
    if (!desc || !tt_mem_writable(desc, sizeof(*desc))) return ERROR_INVALID_PARAMETER;
    void *ptr = (void *)(uintptr_t)desc->Ptr;
    bool owned = false;
    if (ptr) {
        tt::SysvScopedLock lock(tdh_lock);
        owned = active_aggregates.erase(ptr) != 0;
    }
    if (owned) free(ptr);
    desc->Ptr = 0;
    desc->Size = 0;
    desc->Type = 0;
    return ERROR_SUCCESS;
}

static bool decoding_valid_locked(HANDLE h)
{
    auto it = active_decoding.find(static_cast<TdhDecodingCtx *>(h));
    return it != active_decoding.end() && (*it)->magic == DECODING_CTX_MAGIC;
}

static WINAPI ULONG tt_TdhOpenDecodingHandle(HANDLE *handle)
{
    if (!handle || !tt_poke(handle, (HANDLE)nullptr)) return ERROR_INVALID_PARAMETER;
    TdhDecodingCtx *ctx = new (std::nothrow) TdhDecodingCtx();
    if (!ctx) return ERROR_NOT_ENOUGH_MEMORY;
    ctx->magic = DECODING_CTX_MAGIC;
    bool inserted = false;
    {
        tt::SysvScopedLock lock(tdh_lock);
        if (tt::try_hash_insert_probe(active_decoding)) {
            active_decoding.insert(ctx);
            inserted = true;
        }
    }
    if (!inserted) {
        tt::kill_magic(ctx->magic);
        delete ctx;
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (!tt_poke(handle, (HANDLE)ctx)) {
        bool owned = false;
        {
            tt::SysvScopedLock lock(tdh_lock);
            if (active_decoding.erase(ctx)) {
                tt::kill_magic(ctx->magic);
                owned = true;
            }
        }
        if (owned) delete ctx;
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhCloseDecodingHandle(HANDLE handle)
{
    if (!handle) return ERROR_INVALID_HANDLE;
    TdhDecodingCtx *dead = nullptr;
    {
        tt::SysvScopedLock lock(tdh_lock);
        auto it = active_decoding.find(static_cast<TdhDecodingCtx *>(handle));
        if (it != active_decoding.end()) {
            dead = *it;
            active_decoding.erase(it);
            tt::kill_magic(dead->magic);
        }
    }
    if (!dead) return ERROR_INVALID_HANDLE;
    delete dead;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhSetDecodingParameter(HANDLE handle, const tdh_context_param *ctx_param)
{
    if (!handle || !ctx_param || !tt_mem_readable(ctx_param, sizeof(*ctx_param))) return ERROR_INVALID_PARAMETER;
    tdh_context_param p{};
    memcpy(&p, ctx_param, sizeof(p));
    tt::SysvScopedLock lock(tdh_lock);
    if (!decoding_valid_locked(handle)) return ERROR_INVALID_HANDLE;
    auto *ctx = (TdhDecodingCtx *)handle;
    auto it = ctx->params.find(p.ParameterType);
    if (it != ctx->params.end()) {
        it->second = { p.ParameterValue, p.ParameterSize };
    } else {
        if (!tt::try_hash_insert_probe(ctx->params)) return ERROR_NOT_ENOUGH_MEMORY;
        ctx->params.emplace(p.ParameterType, std::make_pair(p.ParameterValue, p.ParameterSize));
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhGetDecodingParameter(HANDLE handle, tdh_context_param *ctx_param)
{
    if (!handle || !ctx_param || !tt_mem_writable(ctx_param, sizeof(*ctx_param))) return ERROR_INVALID_PARAMETER;
    tdh_context_param p{};
    if (!tt_peek_copy(&p, ctx_param, sizeof(p))) return ERROR_NOACCESS;
    {
        tt::SysvScopedLock lock(tdh_lock);
        if (!decoding_valid_locked(handle)) return ERROR_INVALID_HANDLE;
        auto *ctx = (TdhDecodingCtx *)handle;
        auto it = ctx->params.find(p.ParameterType);
        if (it == ctx->params.end()) return ERROR_NOT_FOUND;
        p.ParameterValue = it->second.first;
        p.ParameterSize = it->second.second;
    }
    if (!tt_poke_copy(ctx_param, &p, sizeof(p))) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhEnumerateManifestProviderEvents(const GUID *provider_guid, void *buffer, ULONG *buffer_size)
{
    if (!provider_guid || !tt_mem_readable(provider_guid, sizeof(*provider_guid)) ||
        !buffer_size || !tt_mem_writable(buffer_size, sizeof(*buffer_size)))
        return ERROR_INVALID_PARAMETER;
    if (*buffer_size > 0 && (!buffer || !tt_mem_writable(buffer, *buffer_size))) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhEnumerateProviderFilters(const GUID *guid, ULONG tdh_ctx_count, const void *tdh_ctx,
                                                  ULONG *filter_count, void **buffer, ULONG *buffer_size)
{
    if (!guid || !tt_mem_readable(guid, sizeof(*guid)) ||
        !filter_count || !tt_mem_writable(filter_count, sizeof(*filter_count)) ||
        !buffer_size || !tt_mem_writable(buffer_size, sizeof(*buffer_size)))
        return ERROR_INVALID_PARAMETER;
    if (tdh_ctx_count > 0 && (!tdh_ctx || !tt_mem_readable(tdh_ctx, sizeof(tdh_context_param))))
        return ERROR_INVALID_PARAMETER;
    if (buffer) {
        if (!tt_mem_writable(buffer, sizeof(*buffer))) return ERROR_INVALID_PARAMETER;
        *buffer = nullptr;
    }
    *filter_count = 0;
    *buffer_size = 0;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhGetManifestEventInformation(const GUID *provider_guid, const tdh_event_descriptor *event_desc,
                                                     void *buffer, ULONG *buffer_size)
{
    if (!provider_guid || !tt_mem_readable(provider_guid, sizeof(*provider_guid)) ||
        !event_desc || !tt_mem_readable(event_desc, sizeof(*event_desc)) ||
        !buffer_size || !tt_mem_writable(buffer_size, sizeof(*buffer_size)))
        return ERROR_INVALID_PARAMETER;
    if (*buffer_size > 0 && (!buffer || !tt_mem_writable(buffer, *buffer_size))) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhGetWppMessage(HANDLE handle, const void *event_record, ULONG *buffer_size, BYTE *buffer)
{
    if (!handle || !event_record || !tt_mem_readable(event_record, sizeof(DWORD)) ||
        !buffer_size || !tt_mem_writable(buffer_size, sizeof(*buffer_size)))
        return ERROR_INVALID_PARAMETER;
    if (*buffer_size > 0 && (!buffer || !tt_mem_writable(buffer, *buffer_size))) return ERROR_INVALID_PARAMETER;
    tt::ScopedLock lock(tdh_lock);
    if (!decoding_valid_locked(handle)) return ERROR_INVALID_HANDLE;
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhGetWppProperty(HANDLE handle, const void *event_record, const WCHAR *prop_name,
                                         ULONG *buffer_size, BYTE *buffer)
{
    if (!handle || !event_record || !tt_mem_readable(event_record, sizeof(DWORD)) ||
        !prop_name || !buffer_size || !tt_mem_writable(buffer_size, sizeof(*buffer_size)))
        return ERROR_INVALID_PARAMETER;
    size_t n = 0;
    if (!tt_peek_len(prop_name, &n) || !n) return ERROR_INVALID_PARAMETER;
    if (*buffer_size > 0 && (!buffer || !tt_mem_writable(buffer, *buffer_size))) return ERROR_INVALID_PARAMETER;
    tt::ScopedLock lock(tdh_lock);
    if (!decoding_valid_locked(handle)) return ERROR_INVALID_HANDLE;
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhApplyPayloadFilter(const void *filter, const void *event_record, ULONG event_data_count,
                                             const void *event_data, ULONG flags, BOOLEAN *event_match, ULONG *match_count)
{
    (void)event_data_count; (void)event_data; (void)flags;
    if (!filter || !tt_mem_readable(filter, sizeof(DWORD)) ||
        !event_record || !tt_mem_readable(event_record, sizeof(DWORD)) ||
        !event_match || !tt_mem_writable(event_match, sizeof(*event_match)))
        return ERROR_INVALID_PARAMETER;
    if (match_count && !tt_mem_writable(match_count, sizeof(*match_count))) return ERROR_INVALID_PARAMETER;
    *event_match = FALSE;
    if (match_count) *match_count = 0;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhValidatePayloadFilter(const void *filter, ULONG filter_size, ULONG flags)
{
    (void)flags;
    if (!filter || filter_size < 16u || !tt_mem_readable(filter, filter_size)) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TdhGetPropertyOffsetAndSize(const void *event, ULONG tdh_ctx_count, const void *tdh_ctx,
                                                   ULONG prop_count, const tdh_property_data_descriptor *props,
                                                   ULONG *prop_offset)
{
    if (!event || !tt_mem_readable(event, sizeof(DWORD)) || !prop_count || !props ||
        !tt_mem_readable(props, sizeof(*props)) || !prop_offset || !tt_mem_writable(prop_offset, sizeof(*prop_offset)))
        return ERROR_INVALID_PARAMETER;
    if (tdh_ctx_count > 0 && (!tdh_ctx || !tt_mem_readable(tdh_ctx, sizeof(tdh_context_param))))
        return ERROR_INVALID_PARAMETER;
    *prop_offset = 0;
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhGetAllEventsInformation(const void *event, ULONG tdh_ctx_count, const void *tdh_ctx,
                                                  ULONG *event_count, void *buffer, ULONG *buffer_size)
{
    if (!event || !tt_mem_readable(event, sizeof(DWORD)) ||
        !event_count || !tt_mem_writable(event_count, sizeof(*event_count)) ||
        !buffer_size || !tt_mem_writable(buffer_size, sizeof(*buffer_size)))
        return ERROR_INVALID_PARAMETER;
    if (tdh_ctx_count > 0 && (!tdh_ctx || !tt_mem_readable(tdh_ctx, sizeof(tdh_context_param))))
        return ERROR_INVALID_PARAMETER;
    if (*buffer_size > 0 && (!buffer || !tt_mem_writable(buffer, *buffer_size))) return ERROR_INVALID_PARAMETER;
    *event_count = 0;
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhEnumerateRemoteWBEMProviders(const WCHAR *machine_name, void *buffer, ULONG *buffer_size)
{
    if (!buffer_size || !tt_mem_writable(buffer_size, sizeof(*buffer_size))) return ERROR_INVALID_PARAMETER;
    if (machine_name) {
        size_t n = 0;
        if (!tt_peek_len(machine_name, &n)) return ERROR_INVALID_PARAMETER;
    }
    if (*buffer_size > 0 && (!buffer || !tt_mem_writable(buffer, *buffer_size))) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhEnumerateRemoteWBEMProviderFieldInformation(const WCHAR *machine_name, const GUID *guid,
                                                                      DWORD field_type, void *buffer, ULONG *buffer_size)
{
    (void)field_type;
    if (!guid || !tt_mem_readable(guid, sizeof(*guid)) ||
        !buffer_size || !tt_mem_writable(buffer_size, sizeof(*buffer_size)))
        return ERROR_INVALID_PARAMETER;
    if (machine_name) {
        size_t n = 0;
        if (!tt_peek_len(machine_name, &n)) return ERROR_INVALID_PARAMETER;
    }
    if (*buffer_size > 0 && (!buffer || !tt_mem_writable(buffer, *buffer_size))) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhQueryRemoteWBEMProviderFieldInformation(const WCHAR *machine_name, const GUID *guid,
                                                                  ULONGLONG field_value, DWORD field_type,
                                                                  void *buffer, ULONG *buffer_size)
{
    (void)field_value; (void)field_type;
    if (!guid || !tt_mem_readable(guid, sizeof(*guid)) ||
        !buffer_size || !tt_mem_writable(buffer_size, sizeof(*buffer_size)))
        return ERROR_INVALID_PARAMETER;
    if (machine_name) {
        size_t n = 0;
        if (!tt_peek_len(machine_name, &n)) return ERROR_INVALID_PARAMETER;
    }
    if (*buffer_size > 0 && (!buffer || !tt_mem_writable(buffer, *buffer_size))) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhpFindMatchClassFromWBEM(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7)
{
    (void)a2; (void)a3; (void)a4; (void)a5;
    if (!a1 || !tt_mem_readable(a1, sizeof(GUID))) return ERROR_INVALID_PARAMETER;
    if (a6 && !tt_mem_writable(a6, sizeof(void *))) return ERROR_INVALID_PARAMETER;
    if (a7 && !tt_mem_writable(a7, sizeof(ULONG))) return ERROR_INVALID_PARAMETER;
    if (a6) {
        void *nullp = nullptr;
        memcpy(a6, &nullp, sizeof(nullp));
    }
    if (a7) {
        ULONG zero = 0;
        memcpy(a7, &zero, sizeof(zero));
    }
    GUID prov = {};
    memcpy(&prov, a1, sizeof(prov));
    tt_etw_provider_info pinfo;
    (void)tt_etw_find_provider(prov, &pinfo);
    return ERROR_NOT_FOUND;
}

static WINAPI ULONG tt_TdhpGetBestTraceEventInfoWBEM(void *a1, void *a2, void *a3)
{
    if (!a1 || !tt_mem_readable(a1, sizeof(tdh_event_record)) ||
        !a3 || !tt_mem_writable(a3, sizeof(ULONG)))
        return ERROR_INVALID_PARAMETER;
    ULONG sz = 0;
    memcpy(&sz, a3, sizeof(sz));
    if (sz > 0 && (!a2 || !tt_mem_writable(a2, sz))) return ERROR_INVALID_PARAMETER;
    return tt_TdhGetEventInformation((const tdh_event_record *)a1, 0, nullptr,
                                     (tdh_trace_event_info *)a2, (ULONG *)a3);
}

static WINAPI ULONG tt_TdhpGetEventMapInfoWBEM(void *a1, void *a2, void *a3, void *a4)
{
    if (!a1 || !tt_mem_readable(a1, sizeof(tdh_event_record)) ||
        !a2 || !a4 || !tt_mem_writable(a4, sizeof(ULONG)))
        return ERROR_INVALID_PARAMETER;
    size_t mlen = 0;
    if (!tt_peek_len((const WCHAR *)a2, &mlen) || mlen == 0)
        return ERROR_INVALID_PARAMETER;
    ULONG sz = 0;
    memcpy(&sz, a4, sizeof(sz));
    if (sz > 0 && (!a3 || !tt_mem_writable(a3, sz))) return ERROR_INVALID_PARAMETER;
    return tt_TdhGetEventMapInformation((const tdh_event_record *)a1, (WCHAR *)a2,
                                        (tdh_event_map_info *)a3, (ULONG *)a4);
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
    TT_X(TdhLoadManifestFromMemory), TT_X(TdhUnloadManifestFromMemory), TT_X(TdhEnumerateProvidersForDecodingSource),
    TT_X(TdhCreatePayloadFilter),
    TT_X(TdhDeletePayloadFilter),
    TT_X(TdhAggregatePayloadFilters),
    TT_X(TdhCleanupPayloadEventFilterDescriptor),
    TT_X(TdhApplyPayloadFilter),
    TT_X(TdhCloseDecodingHandle),
    TT_X(TdhEnumerateManifestProviderEvents),
    TT_X(TdhEnumerateProviderFilters),
    TT_X(TdhEnumerateRemoteWBEMProviderFieldInformation),
    TT_X(TdhEnumerateRemoteWBEMProviders),
    TT_X(TdhGetAllEventsInformation),
    TT_X(TdhGetDecodingParameter),
    TT_X(TdhGetManifestEventInformation),
    TT_X(TdhGetPropertyOffsetAndSize),
    TT_X(TdhGetWppMessage),
    TT_X(TdhGetWppProperty),
    TT_X(TdhOpenDecodingHandle),
    TT_X(TdhQueryRemoteWBEMProviderFieldInformation),
    TT_X(TdhSetDecodingParameter),
    TT_X(TdhValidatePayloadFilter),
    TT_X(TdhpFindMatchClassFromWBEM),
    TT_X(TdhpGetBestTraceEventInfoWBEM),
    TT_X(TdhpGetEventMapInfoWBEM))
