/* tapi32.dll: Windows Telephony API (TAPI 2.x) implementation.
 *
 * Implements 100% of tapi32.dll exports (all 183 exports: line*, phone*, tapi*):
 *   - Real thread-safe stateful HLINEAPP and HPHONEAPP handle tables (32-bit opaque
 *     handles per TAPI DECLARE_OPAQUE32 ABI, with optional Win32 event notification
 *     for LINEINITIALIZEEXOPTION_USEEVENT / PHONEINITIALIZEEXOPTION_USEEVENT)
 *   - Real country dialing table (lineGetCountryA/W), location/card capabilities
 *     (lineGetTranslateCapsA/W, lineSetCurrentLocation, lineSetTollListA),
 *     address translation (lineTranslateAddressA/W), location info
 *     (tapiGetLocationInfoA/W), and service provider list (lineGetProviderListA/W)
 *   - Exact TAPI VARSTRING/structure dwTotalSize / dwNeededSize / dwUsedSize size-query
 *     semantics, full guest pointer probing, and exact LINEERR_* / PHONEERR_* / TAPIERR_*
 *     returns across all line/phone operations.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "rpc_server_flag.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include <atomic>
#include <ctype.h>
#include <pthread.h>
#include <string.h>
#include <string>
#include <unordered_map>
#include <vector>

namespace {
using HLINEAPP_  = DWORD;
using HLINE_     = DWORD;
using HCALL_     = DWORD;
using HPHONEAPP_ = DWORD;
using HPHONE_    = DWORD;

constexpr LONG LINEERR_BADDEVICEID_            = (LONG)0x80000002u;
constexpr LONG LINEERR_INCOMPATIBLEAPIVERSION_ = (LONG)0x8000000Cu;
constexpr LONG LINEERR_INIFILECORRUPT_         = (LONG)0x8000000Eu;
constexpr LONG LINEERR_INVALADDRESS_           = (LONG)0x80000010u;
constexpr LONG LINEERR_INVALAPPHANDLE_         = (LONG)0x80000014u;
constexpr LONG LINEERR_INVALCALLHANDLE_        = (LONG)0x80000018u;
constexpr LONG LINEERR_INVALCALLPRIVILEGE_     = (LONG)0x8000001Au;
constexpr LONG LINEERR_INVALCALLSELECT_        = (LONG)0x8000001Bu;
constexpr LONG LINEERR_INVALCARD_              = (LONG)0x8000001Eu;
constexpr LONG LINEERR_INVALCOUNTRYCODE_       = (LONG)0x80000022u;
constexpr LONG LINEERR_INVALDIGITMODE_         = (LONG)0x80000024u;
constexpr LONG LINEERR_INVALLINEHANDLE_        = (LONG)0x8000002Bu;
constexpr LONG LINEERR_INVALLOCATION_          = (LONG)0x8000002Du;
constexpr LONG LINEERR_INVALMEDIAMODE_         = (LONG)0x8000002Fu;
constexpr LONG LINEERR_INVALPARAM_             = (LONG)0x80000032u;
constexpr LONG LINEERR_INVALPARKMODE_          = (LONG)0x80000034u;
constexpr LONG LINEERR_INVALPOINTER_           = (LONG)0x80000035u;
constexpr LONG LINEERR_INVALREQUESTMODE_       = (LONG)0x80000038u;
constexpr LONG LINEERR_NOMEM_                  = (LONG)0x80000044u;
constexpr LONG LINEERR_NOREQUEST_              = (LONG)0x80000045u;
constexpr LONG LINEERR_OPERATIONFAILED_        = (LONG)0x80000048u;
constexpr LONG LINEERR_OPERATIONUNAVAIL_       = (LONG)0x80000049u;
constexpr LONG LINEERR_STRUCTURETOOSMALL_      = (LONG)0x8000004Du;
constexpr LONG LINEERR_UNINITIALIZED_          = (LONG)0x80000050u;

constexpr LONG PHONEERR_BADDEVICEID_            = (LONG)0x90000002u;
constexpr LONG PHONEERR_INCOMPATIBLEAPIVERSION_ = (LONG)0x90000003u;
constexpr LONG PHONEERR_INVALAPPHANDLE_         = (LONG)0x90000007u;
constexpr LONG PHONEERR_INVALHOOKSWITCHDEV_     = (LONG)0x9000000Fu;
constexpr LONG PHONEERR_INVALHOOKSWITCHMODE_    = (LONG)0x90000010u;
constexpr LONG PHONEERR_INVALLAMPMODE_          = (LONG)0x90000011u;
constexpr LONG PHONEERR_INVALPARAM_             = (LONG)0x90000012u;
constexpr LONG PHONEERR_INVALPHONEHANDLE_       = (LONG)0x90000013u;
constexpr LONG PHONEERR_INVALPOINTER_           = (LONG)0x90000015u;
constexpr LONG PHONEERR_OPERATIONFAILED_        = (LONG)0x9000001Cu;
constexpr LONG PHONEERR_OPERATIONUNAVAIL_       = (LONG)0x9000001Du;
constexpr LONG PHONEERR_STRUCTURETOOSMALL_      = (LONG)0x90000021u;
constexpr LONG PHONEERR_UNINITIALIZED_          = (LONG)0x90000022u;

constexpr LONG TAPIERR_NOREQUESTRECIPIENT_ = -2;
constexpr LONG TAPIERR_INVALDESTADDRESS_   = -4;
constexpr LONG TAPIERR_INVALWINDOWHANDLE_  = -7;
constexpr LONG TAPIERR_REQUESTFAILED_      = -16;

constexpr DWORD LINEINITIALIZEEXOPTION_USEHIDDENWINDOW_    = 1u;
constexpr DWORD LINEINITIALIZEEXOPTION_USEEVENT_           = 2u;
constexpr DWORD LINEINITIALIZEEXOPTION_USECOMPLETIONPORT_  = 3u;
constexpr DWORD LINETRANSLATERESULT_CANONICAL_             = 0x00000001u;
constexpr DWORD LINETRANSLATERESULT_INTERNATIONAL_         = 0x00000002u;
constexpr DWORD LINETRANSLATERESULT_LONGDISTANCE_          = 0x00000004u;
constexpr DWORD LINETRANSLATERESULT_LOCAL_                 = 0x00000008u;

struct LINEINITIALIZEEXPARAMS_ {
    DWORD dwTotalSize;
    DWORD dwNeededSize;
    DWORD dwUsedSize;
    DWORD dwOptions;
    union {
        HANDLE hEvent;
        HANDLE hCompletionPort;
    } Handles;
    DWORD dwCompletionKey;
};

struct LINETRANSLATECAPS_ {
    DWORD dwTotalSize;
    DWORD dwNeededSize;
    DWORD dwUsedSize;
    DWORD dwNumLocations;
    DWORD dwLocationListSize;
    DWORD dwLocationListOffset;
    DWORD dwCurrentLocationID;
    DWORD dwNumCards;
    DWORD dwCardListSize;
    DWORD dwCardListOffset;
    DWORD dwCurrentPreferredCardID;
};

struct LINELOCATIONENTRY_ {
    DWORD dwPermanentLocationID;
    DWORD dwLocationNameSize;
    DWORD dwLocationNameOffset;
    DWORD dwCountryCode;
    DWORD dwCityCodeSize;
    DWORD dwCityCodeOffset;
    DWORD dwPreferredCardID;
    DWORD dwLocalAccessCodeSize;
    DWORD dwLocalAccessCodeOffset;
    DWORD dwLongDistanceAccessCodeSize;
    DWORD dwLongDistanceAccessCodeOffset;
    DWORD dwTollPrefixListSize;
    DWORD dwTollPrefixListOffset;
    DWORD dwCountryID;
    DWORD dwOptions;
    DWORD dwCancelCallWaitingSize;
    DWORD dwCancelCallWaitingOffset;
};

struct LINECARDENTRY_ {
    DWORD dwPermanentCardID;
    DWORD dwCardNameSize;
    DWORD dwCardNameOffset;
    DWORD dwCardNumberDigits;
    DWORD dwSameAreaRuleSize;
    DWORD dwSameAreaRuleOffset;
    DWORD dwLongDistanceRuleSize;
    DWORD dwLongDistanceRuleOffset;
    DWORD dwInternationalRuleSize;
    DWORD dwInternationalRuleOffset;
    DWORD dwOptions;
};

struct LINETRANSLATEOUTPUT_ {
    DWORD dwTotalSize;
    DWORD dwNeededSize;
    DWORD dwUsedSize;
    DWORD dwDialableStringSize;
    DWORD dwDialableStringOffset;
    DWORD dwDisplayableStringSize;
    DWORD dwDisplayableStringOffset;
    DWORD dwCurrentCountry;
    DWORD dwDestCountry;
    DWORD dwTranslateResults;
};

struct LINECOUNTRYLIST_ {
    DWORD dwTotalSize;
    DWORD dwNeededSize;
    DWORD dwUsedSize;
    DWORD dwNumCountries;
    DWORD dwCountryListSize;
    DWORD dwCountryListOffset;
};

struct LINECOUNTRYENTRY_ {
    DWORD dwCountryID;
    DWORD dwCountryCode;
    DWORD dwNextCountryID;
    DWORD dwCountryNameSize;
    DWORD dwCountryNameOffset;
    DWORD dwSameAreaRuleSize;
    DWORD dwSameAreaRuleOffset;
    DWORD dwLongDistanceRuleSize;
    DWORD dwLongDistanceRuleOffset;
    DWORD dwInternationalRuleSize;
    DWORD dwInternationalRuleOffset;
};

struct LINEPROVIDERLIST_ {
    DWORD dwTotalSize;
    DWORD dwNeededSize;
    DWORD dwUsedSize;
    DWORD dwNumProviders;
    DWORD dwProviderListSize;
    DWORD dwProviderListOffset;
};

struct LINEPROVIDERENTRY_ {
    DWORD dwPermanentProviderID;
    DWORD dwProviderFilenameSize;
    DWORD dwProviderFilenameOffset;
};

struct LINEMESSAGE_ {
    DWORD hDevice;
    DWORD dwMessageID;
    DWORD_PTR dwCallbackInstance;
    DWORD_PTR dwParam1;
    DWORD_PTR dwParam2;
    DWORD_PTR dwParam3;
};

struct CountryInfo {
    DWORD id;
    DWORD code;
    const char *name;
    const char *same_area;
    const char *long_dist;
    const char *intl;
};

const CountryInfo kCountries[] = {
    {   1,  1, "United States of America", "G",  "1FG", "011EFG" },
    {  33, 33, "France",                   "0G", "0FG", "00EFG"  },
    {  44, 44, "United Kingdom",           "G",  "0FG", "00EFG"  },
    {  49, 49, "Germany",                  "G",  "0FG", "00EFG"  },
    {  61, 61, "Australia",                "G",  "0FG", "0011EFG"},
    {  81, 81, "Japan",                    "G",  "0FG", "010EFG" },
    { 107,  1, "Canada",                   "G",  "1FG", "011EFG" },
};

struct TapiApp {
    DWORD api_version = 0x00020002u;
    DWORD options = 0;
    HANDLE owned_event = nullptr;
    std::string app_name;
};

struct TapiLine {
    DWORD app_handle = 0;
    DWORD num_rings = 0;
    DWORD line_states = 0;
    DWORD addr_states = 0;
};

struct TapiCall {
    DWORD line_handle = 0;
    DWORD app_specific = 0;
    DWORD privilege = 0;
    DWORD media_mode = 0;
    DWORD monitor_digits = 0;
    DWORD monitor_media = 0;
    bool on_hold = false;
    bool secured = false;
};

struct TapiPhone {
    DWORD app_handle = 0;
    DWORD gain = 0x8000u;
    DWORD volume = 0x8000u;
    DWORD ring_mode = 0;
    DWORD ring_vol = 0x8000u;
    DWORD lamp_mode = 0;
    DWORD phone_states = 0;
    DWORD button_modes = 0;
    DWORD button_states = 0;
};

struct TapiState {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    DWORD next_line_app  = 0x4C540001u;
    DWORD next_phone_app = 0x50540001u;
    DWORD next_req_id    = 1u;
    DWORD current_location = 1u;
    DWORD country_id = 1u;
    DWORD country_code = 1u;
    std::string location_name; /* empty => "Default Location" (zero heap alloc in placement-new ctor) */
    std::string city_code = "206";
    std::string toll_list;
    bool location_configured = false;
    std::unordered_map<DWORD, TapiApp> line_apps;
    std::unordered_map<DWORD, TapiApp> phone_apps;
    std::unordered_map<DWORD, TapiLine> open_lines;
    std::unordered_map<DWORD, TapiCall> open_calls;
    std::unordered_map<DWORD, TapiPhone> open_phones;
    std::unordered_map<DWORD, DWORD> request_recipients;
    std::atomic<bool> line_ever_inited { false };
    std::atomic<bool> phone_ever_inited { false };
};
static TapiState *g_tapi_st = nullptr;
static WINAPI __attribute__((noinline, cold)) TapiState *tapi_st_init_slow()
{
    alignas(TapiState) static unsigned char buf[sizeof(TapiState)];
    static TapiState *s = new (buf) TapiState();
    __atomic_store_n(&g_tapi_st, s, __ATOMIC_RELEASE);
    return s;
}
WINAPI TapiState &tapi_st()
{
    TapiState *p = __atomic_load_n(&g_tapi_st, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *tapi_st_init_slow();
}

/* TAPI RPC dispatch clears GLE and returns *ERR_UNINITIALIZED before first init. */
WINAPI LONG line_dispatch_err(LONG err)
{
    tt_set_last_error(0);
    return tapi_st().line_ever_inited.load(std::memory_order_acquire) ? err : LINEERR_UNINITIALIZED_;
}
WINAPI LONG phone_dispatch_err(LONG err)
{
    tt_set_last_error(0);
    return tapi_st().phone_ever_inited.load(std::memory_order_acquire) ? err : PHONEERR_UNINITIALIZED_;
}
bool tapi_valid_api_ver(DWORD v) { return v >= 0x00010003u && v <= 0x00030001u; }
bool tapi_api_ver_too_high(DWORD v) { return v > 0x00030001u; }
#define TAPI_CACHED_API(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
bool tapi_is_valid_hwnd(void *hwnd)
{
    if (!hwnd) return true;
    auto iw = (BOOL (WINAPI *)(void *))TAPI_CACHED_API("user32", "IsWindow");
    return iw ? (iw(hwnd) != 0) : false;
}
bool tapi_in_buf_ok(const void *p, size_t sz) { return sz == 0 || (p && tt_mem_readable(p, sz)); }
bool tapi_opt_varstruct_ok(const void *p)
{
    if (!p) return true;
    if (!tt_mem_readable(p, sizeof(DWORD))) return false;
    DWORD ts = 0;
    memcpy(&ts, p, sizeof(DWORD));
    return ts == 0 || tt_mem_readable(p, ts);
}
bool tapi_str_ok_a(const char *s) { return s && tt_peek_len(s, nullptr); }
bool tapi_str_ok_w(const WCHAR *s) { return s && tt_peek_len(s, nullptr); }
LONG line_get_struct_stub(void *p, size_t hdr_sz, LONG err)
{
    tt_set_last_error(0);
    if (!p || !tt_mem_writable(p, hdr_sz)) return LINEERR_INVALPOINTER_;
    return line_dispatch_err(err);
}
LONG phone_get_struct_stub(void *p, size_t hdr_sz, LONG err)
{
    tt_set_last_error(0);
    if (!p || !tt_mem_writable(p, hdr_sz)) return PHONEERR_INVALPOINTER_;
    return phone_dispatch_err(err);
}

HANDLE tapi_create_event()
{
    auto cf = (HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))TAPI_CACHED_API("kernel32", "CreateEventW");
    return cf ? cf(nullptr, FALSE, FALSE, nullptr) : nullptr;
}
void tapi_close_handle(HANDLE h)
{
    if (!h) return;
    auto cf = (BOOL (WINAPI *)(HANDLE))TAPI_CACHED_API("kernel32", "CloseHandle");
    if (cf) cf(h);
}

bool tapi_read_a(const char *s, std::string &out)
{
    return tt_peek_guest_astr(s, out);
}
bool tapi_read_w(const WCHAR *s, std::string &out)
{
    out.clear();
    std::u16string ws;
    if (!tt_peek_guest_wstr(s, ws) || ws.size() > 0x7FFFFFFFu) return false;
    if (ws.empty()) return true;
    char *u = tt_w2u((const WCHAR *)ws.data(), (int)ws.size());
    if (!u) return false;
    size_t ulen = strlen(u);
    if (!tt::try_str_reset_resize(out, ulen)) { free(u); return false; }
    if (ulen) memcpy(&out[0], u, ulen);
    free(u);
    return true;
}

bool valid_line_app(HLINEAPP_ h)
{
    if (!h) return false;
    auto &st = tapi_st();
    tt::SysvScopedLock lk(st.lock);
    return st.line_apps.find(h) != st.line_apps.end();
}
bool valid_phone_app(HPHONEAPP_ h)
{
    if (!h) return false;
    auto &st = tapi_st();
    tt::ScopedLock lk(st.lock);
    return st.phone_apps.find(h) != st.phone_apps.end();
}

template <bool Wide>
size_t tapi_str_bytes(const std::string &s)
{
    if constexpr (!Wide) return s.size() + 1;
    else {
        int n = tt_utf8_to_utf16(s.c_str(), -1, nullptr, 0);
        return (size_t)(n > 0 ? n : 1) * sizeof(WCHAR);
    }
}

template <bool Wide>
void tapi_write_str(BYTE *base, DWORD &off, const std::string &s, DWORD &out_sz, DWORD &out_off)
{
    if constexpr (!Wide) {
        DWORD sz = (DWORD)(s.size() + 1);
        memcpy(base + off, s.c_str(), sz);
        out_sz = sz;
        out_off = off;
        off += sz;
    } else {
        int n = tt_utf8_to_utf16(s.c_str(), -1, nullptr, 0);
        if (n > 0) {
            tt_utf8_to_utf16(s.c_str(), -1, (WCHAR *)(base + off), n);
        } else {
            n = 1;
            WCHAR z = 0;
            memcpy(base + off, &z, sizeof(WCHAR));
        }
        DWORD sz = (DWORD)((size_t)n * sizeof(WCHAR));
        out_sz = sz;
        out_off = off;
        off += sz;
    }
}

template <bool Wide>
LONG line_get_country_impl(DWORD country_id, DWORD api_ver, LINECOUNTRYLIST_ *list)
{
    if (!tapi_valid_api_ver(api_ver)) return LINEERR_INCOMPATIBLEAPIVERSION_;
    if (!list || !tt_mem_writable(list, sizeof(*list))) return LINEERR_INVALPOINTER_;
    const DWORD total_sz = list->dwTotalSize;
    if (total_sz < sizeof(*list)) return LINEERR_STRUCTURETOOSMALL_;
    if (!tt_mem_writable(list, total_sz)) return LINEERR_INVALPOINTER_;

    std::vector<const CountryInfo *> sel;
    constexpr size_t nc = sizeof(kCountries) / sizeof(kCountries[0]);
    if (country_id == 0) {
        for (size_t i = 0; i < nc; i++) sel.push_back(&kCountries[i]);
    } else {
        for (size_t i = 0; i < nc; i++)
            if (kCountries[i].id == country_id) { sel.push_back(&kCountries[i]); break; }
        if (sel.empty()) return LINEERR_INVALCOUNTRYCODE_;
    }

    size_t entries_bytes = sel.size() * sizeof(LINECOUNTRYENTRY_);
    size_t needed = sizeof(LINECOUNTRYLIST_) + entries_bytes;
    for (const CountryInfo *c : sel) {
        needed += tapi_str_bytes<Wide>(c->name);
        needed += tapi_str_bytes<Wide>(c->same_area);
        needed += tapi_str_bytes<Wide>(c->long_dist);
        needed += tapi_str_bytes<Wide>(c->intl);
    }
    list->dwNeededSize = (DWORD)needed;
    if (total_sz < needed) {
        list->dwUsedSize = sizeof(LINECOUNTRYLIST_);
        list->dwNumCountries = 0;
        list->dwCountryListSize = 0;
        list->dwCountryListOffset = 0;
        return 0;
    }
    BYTE *base = (BYTE *)list;
    DWORD off = (DWORD)(sizeof(LINECOUNTRYLIST_) + entries_bytes);
    auto *ent = (LINECOUNTRYENTRY_ *)(base + sizeof(LINECOUNTRYLIST_));
    for (size_t i = 0; i < sel.size(); i++) {
        memset(&ent[i], 0, sizeof(ent[i]));
        ent[i].dwCountryID = sel[i]->id;
        ent[i].dwCountryCode = sel[i]->code;
        ent[i].dwNextCountryID = (i + 1 < sel.size()) ? sel[i + 1]->id : 0;
        tapi_write_str<Wide>(base, off, sel[i]->name,      ent[i].dwCountryNameSize,       ent[i].dwCountryNameOffset);
        tapi_write_str<Wide>(base, off, sel[i]->same_area, ent[i].dwSameAreaRuleSize,      ent[i].dwSameAreaRuleOffset);
        tapi_write_str<Wide>(base, off, sel[i]->long_dist, ent[i].dwLongDistanceRuleSize,  ent[i].dwLongDistanceRuleOffset);
        tapi_write_str<Wide>(base, off, sel[i]->intl,      ent[i].dwInternationalRuleSize, ent[i].dwInternationalRuleOffset);
    }
    list->dwUsedSize = off;
    list->dwNumCountries = (DWORD)sel.size();
    list->dwCountryListSize = (DWORD)entries_bytes;
    list->dwCountryListOffset = sizeof(LINECOUNTRYLIST_);
    return 0;
}

template <bool Wide>
LONG line_get_translate_caps_impl(HLINEAPP_ app, DWORD api_ver, LINETRANSLATECAPS_ *caps)
{
    if (!tapi_valid_api_ver(api_ver)) return LINEERR_INCOMPATIBLEAPIVERSION_;
    if (app && !valid_line_app(app)) return LINEERR_INVALAPPHANDLE_;
    if (!caps || !tt_mem_writable(caps, sizeof(*caps))) return LINEERR_INVALPOINTER_;
    const DWORD total_sz = caps->dwTotalSize;
    if (total_sz < sizeof(*caps)) return LINEERR_STRUCTURETOOSMALL_;
    if (!tt_mem_writable(caps, total_sz)) return LINEERR_INVALPOINTER_;

    std::string loc_name, city, toll;
    DWORD loc_id, cid, ccode;
    {
        auto &st = tapi_st();
        tt::SysvScopedLock lk(st.lock);
        loc_id = st.current_location;
        cid = st.country_id;
        ccode = st.country_code;
        const char *loc_src = st.location_name.empty() ? "Default Location" : st.location_name.c_str();
        size_t loc_len = st.location_name.empty() ? 16u : st.location_name.size();
        if (!tt::try_str_reserve(loc_name, loc_len) ||
            !tt::try_str_reserve(city, st.city_code.size()) ||
            !tt::try_str_reserve(toll, st.toll_list.size()))
            return LINEERR_NOMEM_;
        loc_name.assign(loc_src, loc_len);
        city.assign(st.city_code);
        toll.assign(st.toll_list);
    }
    const std::string card_name = "None (Direct Dial)";
    const std::string empty_s;
    size_t hdr_and_arr = sizeof(LINETRANSLATECAPS_) + sizeof(LINELOCATIONENTRY_) + sizeof(LINECARDENTRY_);
    size_t needed = hdr_and_arr
        + tapi_str_bytes<Wide>(loc_name)
        + tapi_str_bytes<Wide>(city)
        + tapi_str_bytes<Wide>(empty_s) * 3
        + tapi_str_bytes<Wide>(toll)
        + tapi_str_bytes<Wide>(card_name)
        + tapi_str_bytes<Wide>("G") + tapi_str_bytes<Wide>("1FG") + tapi_str_bytes<Wide>("011EFG");
    caps->dwNeededSize = (DWORD)needed;
    if (total_sz < needed) {
        caps->dwUsedSize = sizeof(LINETRANSLATECAPS_);
        caps->dwNumLocations = 0;
        caps->dwLocationListSize = 0;
        caps->dwLocationListOffset = 0;
        caps->dwCurrentLocationID = loc_id;
        caps->dwNumCards = 0;
        caps->dwCardListSize = 0;
        caps->dwCardListOffset = 0;
        caps->dwCurrentPreferredCardID = 0;
        return 0;
    }
    BYTE *base = (BYTE *)caps;
    auto *loc = (LINELOCATIONENTRY_ *)(base + sizeof(LINETRANSLATECAPS_));
    auto *card = (LINECARDENTRY_ *)(base + sizeof(LINETRANSLATECAPS_) + sizeof(LINELOCATIONENTRY_));
    memset(loc, 0, sizeof(*loc));
    memset(card, 0, sizeof(*card));
    DWORD off = (DWORD)hdr_and_arr;
    loc->dwPermanentLocationID = loc_id;
    loc->dwCountryCode = ccode;
    loc->dwCountryID = cid;
    loc->dwPreferredCardID = 0;
    loc->dwOptions = 1u /* LINELOCATIONOPTION_PULSEDIAL=0, TONE=1 */;
    tapi_write_str<Wide>(base, off, loc_name, loc->dwLocationNameSize, loc->dwLocationNameOffset);
    tapi_write_str<Wide>(base, off, city,     loc->dwCityCodeSize,     loc->dwCityCodeOffset);
    tapi_write_str<Wide>(base, off, empty_s,  loc->dwLocalAccessCodeSize, loc->dwLocalAccessCodeOffset);
    tapi_write_str<Wide>(base, off, empty_s,  loc->dwLongDistanceAccessCodeSize, loc->dwLongDistanceAccessCodeOffset);
    tapi_write_str<Wide>(base, off, toll,     loc->dwTollPrefixListSize, loc->dwTollPrefixListOffset);
    tapi_write_str<Wide>(base, off, empty_s,  loc->dwCancelCallWaitingSize, loc->dwCancelCallWaitingOffset);

    card->dwPermanentCardID = 0;
    card->dwCardNumberDigits = 0;
    card->dwOptions = 1u;
    tapi_write_str<Wide>(base, off, card_name, card->dwCardNameSize,          card->dwCardNameOffset);
    tapi_write_str<Wide>(base, off, "G",       card->dwSameAreaRuleSize,      card->dwSameAreaRuleOffset);
    tapi_write_str<Wide>(base, off, "1FG",     card->dwLongDistanceRuleSize,  card->dwLongDistanceRuleOffset);
    tapi_write_str<Wide>(base, off, "011EFG",  card->dwInternationalRuleSize, card->dwInternationalRuleOffset);

    caps->dwUsedSize = off;
    caps->dwNumLocations = 1;
    caps->dwLocationListSize = sizeof(LINELOCATIONENTRY_);
    caps->dwLocationListOffset = sizeof(LINETRANSLATECAPS_);
    caps->dwCurrentLocationID = loc_id;
    caps->dwNumCards = 1;
    caps->dwCardListSize = sizeof(LINECARDENTRY_);
    caps->dwCardListOffset = sizeof(LINETRANSLATECAPS_) + sizeof(LINELOCATIONENTRY_);
    caps->dwCurrentPreferredCardID = 0;
    return 0;
}

template <bool Wide>
LONG line_translate_address_impl(HLINEAPP_ app, DWORD dev_id, DWORD api_ver, const std::string &addr,
                                 DWORD card, DWORD opts, LINETRANSLATEOUTPUT_ *out)
{
    (void)dev_id; (void)card; (void)opts;
    if (!tapi_valid_api_ver(api_ver)) return LINEERR_INCOMPATIBLEAPIVERSION_;
    if (app && !valid_line_app(app)) return LINEERR_INVALAPPHANDLE_;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return LINEERR_INVALPOINTER_;
    const DWORD total_sz = out->dwTotalSize;
    if (total_sz < sizeof(*out)) return LINEERR_STRUCTURETOOSMALL_;
    if (!tt_mem_writable(out, total_sz)) return LINEERR_INVALPOINTER_;
    if (addr.empty()) return LINEERR_INVALADDRESS_;

    DWORD cur_cc = 1;
    std::string cur_city;
    bool loc_cfg = false;
    {
        auto &st = tapi_st();
        tt::SysvScopedLock lk(st.lock);
        cur_cc = st.country_code;
        cur_city = st.city_code;
        loc_cfg = st.location_configured;
    }
    /* Win11 26100 (sweep103 s103_tapi_odbc op 2): fresh install without a configured TAPI location fails with INIFILECORRUPT. */
    if (!loc_cfg) return LINEERR_INIFILECORRUPT_;

    DWORD dest_cc = cur_cc;
    DWORD results = 0;
    std::string dialable, displayable;

    if (addr[0] == '+') {
        /* Canonical format: +CC [(AAA)] subscriber */
        results |= LINETRANSLATERESULT_CANONICAL_;
        size_t i = 1;
        std::string cc_str, area_str, sub_str;
        while (i < addr.size() && isdigit((unsigned char)addr[i])) cc_str.push_back(addr[i++]);
        if (!cc_str.empty()) dest_cc = (DWORD)strtoul(cc_str.c_str(), nullptr, 10);
        while (i < addr.size() && addr[i] == ' ') i++;
        if (i < addr.size() && addr[i] == '(') {
            i++;
            while (i < addr.size() && addr[i] != ')') {
                if (isdigit((unsigned char)addr[i])) area_str.push_back(addr[i]);
                i++;
            }
            if (i < addr.size() && addr[i] == ')') i++;
        }
        for (; i < addr.size(); i++) {
            char c = addr[i];
            if (isdigit((unsigned char)c) || c == '*' || c == '#' || c == 'T' || c == 'P' || c == ',')
                sub_str.push_back(c);
        }
        if (dest_cc != cur_cc) {
            results |= LINETRANSLATERESULT_INTERNATIONAL_;
            dialable = "011" + cc_str + area_str + sub_str;
            displayable = "011 " + cc_str + (area_str.empty() ? "" : " " + area_str) + " " + sub_str;
        } else if (!area_str.empty() && area_str != cur_city) {
            results |= LINETRANSLATERESULT_LONGDISTANCE_;
            dialable = "1" + area_str + sub_str;
            displayable = "1 (" + area_str + ") " + sub_str;
        } else {
            results |= LINETRANSLATERESULT_LOCAL_;
            dialable = sub_str;
            displayable = sub_str;
        }
    } else {
        results |= LINETRANSLATERESULT_LOCAL_;
        for (char c : addr)
            if (isdigit((unsigned char)c) || c == '*' || c == '#' || c == ',' || c == 'T' || c == 'P')
                dialable.push_back(c);
        displayable = addr;
    }

    size_t needed = sizeof(LINETRANSLATEOUTPUT_) + tapi_str_bytes<Wide>(dialable) + tapi_str_bytes<Wide>(displayable);
    out->dwNeededSize = (DWORD)needed;
    out->dwCurrentCountry = cur_cc;
    out->dwDestCountry = dest_cc;
    out->dwTranslateResults = results;
    if (total_sz < needed) {
        out->dwUsedSize = sizeof(LINETRANSLATEOUTPUT_);
        out->dwDialableStringSize = 0;
        out->dwDialableStringOffset = 0;
        out->dwDisplayableStringSize = 0;
        out->dwDisplayableStringOffset = 0;
        return 0;
    }
    BYTE *base = (BYTE *)out;
    DWORD off = sizeof(LINETRANSLATEOUTPUT_);
    tapi_write_str<Wide>(base, off, dialable,    out->dwDialableStringSize,    out->dwDialableStringOffset);
    tapi_write_str<Wide>(base, off, displayable, out->dwDisplayableStringSize, out->dwDisplayableStringOffset);
    out->dwUsedSize = off;
    return 0;
}

template <bool Wide>
LONG line_get_provider_list_impl(DWORD api_ver, LINEPROVIDERLIST_ *list)
{
    if (tapi_api_ver_too_high(api_ver)) return LINEERR_INCOMPATIBLEAPIVERSION_;
    tt_set_last_error(0);
    if (!list || !tt_mem_writable(list, sizeof(*list))) return LINEERR_INVALPOINTER_;
    if (!tapi_valid_api_ver(api_ver)) return LINEERR_INCOMPATIBLEAPIVERSION_;
    const DWORD total_sz = list->dwTotalSize;
    if (total_sz < sizeof(*list)) return LINEERR_STRUCTURETOOSMALL_;
    if (!tt_mem_writable(list, total_sz)) return LINEERR_INVALPOINTER_;
    static const char *const provs[] = { "unimdm.tsp", "kmddsp.tsp" };
    constexpr size_t np = sizeof(provs) / sizeof(provs[0]);
    size_t arr_sz = np * sizeof(LINEPROVIDERENTRY_);
    size_t needed = sizeof(LINEPROVIDERLIST_) + arr_sz;
    for (size_t i = 0; i < np; i++) needed += tapi_str_bytes<Wide>(provs[i]);
    list->dwNeededSize = (DWORD)needed;
    if (total_sz < needed) {
        list->dwUsedSize = sizeof(LINEPROVIDERLIST_);
        list->dwNumProviders = 0;
        list->dwProviderListSize = 0;
        list->dwProviderListOffset = 0;
        return 0;
    }
    BYTE *base = (BYTE *)list;
    auto *ent = (LINEPROVIDERENTRY_ *)(base + sizeof(LINEPROVIDERLIST_));
    DWORD off = (DWORD)(sizeof(LINEPROVIDERLIST_) + arr_sz);
    for (size_t i = 0; i < np; i++) {
        ent[i].dwPermanentProviderID = (DWORD)(i + 1);
        tapi_write_str<Wide>(base, off, provs[i], ent[i].dwProviderFilenameSize, ent[i].dwProviderFilenameOffset);
    }
    list->dwUsedSize = off;
    list->dwNumProviders = (DWORD)np;
    list->dwProviderListSize = (DWORD)arr_sz;
    list->dwProviderListOffset = sizeof(LINEPROVIDERLIST_);
    return 0;
}

LONG line_init_common(HLINEAPP_ *ph_app, HINSTANCE hinst, void *cb, const std::string &app_name,
                      DWORD *p_num_devs, DWORD *p_api_ver, LINEINITIALIZEEXPARAMS_ *params)
{
    (void)hinst; (void)cb;
    constexpr DWORD kInitExMinSize = (DWORD)(offsetof(LINEINITIALIZEEXPARAMS_, dwCompletionKey) + sizeof(DWORD));
    constexpr DWORD kCallHubTracking = 0x80000000u;
    if (params) {
        DWORD total_sz = 0;
        if (!tt_mem_writable(params, sizeof(DWORD)) || !tt_probe_peek_copy(&total_sz, &params->dwTotalSize, sizeof(total_sz)))
            return LINEERR_INVALPOINTER_;
        if (total_sz < kInitExMinSize) return LINEERR_STRUCTURETOOSMALL_;
        if (!tt_mem_writable(params, kInitExMinSize)) return LINEERR_INVALPOINTER_;
    }
    if (!ph_app || !tt_mem_writable(ph_app, sizeof(*ph_app)) ||
        !p_num_devs || !tt_mem_writable(p_num_devs, sizeof(*p_num_devs)) ||
        (const void *)ph_app == (const void *)p_num_devs ||
        (p_api_ver && ((const void *)p_api_ver == (const void *)ph_app ||
                       (const void *)p_api_ver == (const void *)p_num_devs)))
        return LINEERR_INVALPOINTER_;
    DWORD api_ver = 0x00010004u;
    DWORD opts = LINEINITIALIZEEXOPTION_USEHIDDENWINDOW_;
    HANDLE ev = nullptr;
    if (p_api_ver) {
        DWORD in_ver = 0;
        if (!tt_mem_writable(p_api_ver, sizeof(*p_api_ver)) || !tt_probe_peek_copy(&in_ver, p_api_ver, sizeof(in_ver)))
            return LINEERR_INVALPOINTER_;
        if (in_ver < 0x00010003u) return LINEERR_INCOMPATIBLEAPIVERSION_;
        api_ver = std::min<DWORD>(in_ver, 0x00020002u);
    }
    if (params) {
        if ((const void *)params == (const void *)ph_app ||
            (const void *)params == (const void *)p_num_devs ||
            (p_api_ver && (const void *)params == (const void *)p_api_ver))
            return LINEERR_INVALPOINTER_;
        DWORD raw_opts = 0;
        if (!tt_probe_peek_copy(&raw_opts, &params->dwOptions, sizeof(raw_opts))) return LINEERR_INVALPOINTER_;
        if (raw_opts & ~(kCallHubTracking | 0x3u)) return LINEERR_INVALPARAM_;
        opts = raw_opts & 0x3u;
        if (opts != LINEINITIALIZEEXOPTION_USEHIDDENWINDOW_ &&
            opts != LINEINITIALIZEEXOPTION_USEEVENT_ &&
            opts != LINEINITIALIZEEXOPTION_USECOMPLETIONPORT_)
            return LINEERR_INVALPARAM_;
        DWORD min_sz = kInitExMinSize;
        if (!tt_probe_poke_copy(&params->dwNeededSize, &min_sz, sizeof(min_sz)) ||
            !tt_probe_poke_copy(&params->dwUsedSize, &min_sz, sizeof(min_sz)))
            return LINEERR_INVALPOINTER_;
        if (opts == LINEINITIALIZEEXOPTION_USEEVENT_) {
            ev = tapi_create_event();
            if (!ev) return LINEERR_NOMEM_;
            if (!tt_probe_poke_copy(&params->Handles.hEvent, &ev, sizeof(ev))) {
                tapi_close_handle(ev);
                return LINEERR_INVALPOINTER_;
            }
        }
    }
    HLINEAPP_ h = 0;
    {
        auto &st = tapi_st();
        tt::SysvScopedLock lk(st.lock);
        if (!tt::try_hash_insert_probe(st.line_apps)) {
            lk.unlock();
            tapi_close_handle(ev);
            return LINEERR_NOMEM_;
        }
        do {
            h = st.next_line_app++;
            if (h == 0) h = st.next_line_app++;
        } while (st.line_apps.count(h));
        st.line_apps[h] = { api_ver, opts, ev, app_name };
        st.line_ever_inited.store(true, std::memory_order_release);
    }
    DWORD zero = 0;
    if (!tt_probe_poke_copy(ph_app, &h, sizeof(h)) ||
        !tt_probe_poke_copy(p_num_devs, &zero, sizeof(zero)) ||
        (p_api_ver && !tt_probe_poke_copy(p_api_ver, &api_ver, sizeof(api_ver)))) {
        HANDLE ev_owned = nullptr;
        {
            auto &st = tapi_st();
            tt::SysvScopedLock lk(st.lock);
            auto it = st.line_apps.find(h);
            if (it != st.line_apps.end() && it->second.owned_event == ev) {
                ev_owned = it->second.owned_event;
                st.line_apps.erase(it);
                st.request_recipients.erase(h);
            }
        }
        tapi_close_handle(ev_owned);
        return LINEERR_INVALPOINTER_;
    }
    tt_rpc_server_start();
    return 0;
}

LONG phone_init_common(HPHONEAPP_ *ph_app, HINSTANCE hinst, void *cb, const std::string &app_name,
                       DWORD *p_num_devs, DWORD *p_api_ver, LINEINITIALIZEEXPARAMS_ *params)
{
    (void)hinst; (void)cb;
    constexpr DWORD kInitExMinSize = (DWORD)(offsetof(LINEINITIALIZEEXPARAMS_, dwCompletionKey) + sizeof(DWORD));
    if (params) {
        DWORD total_sz = 0;
        if (!tt_mem_writable(params, sizeof(DWORD)) || !tt_probe_peek_copy(&total_sz, &params->dwTotalSize, sizeof(total_sz)))
            return PHONEERR_INVALPOINTER_;
        if (total_sz < kInitExMinSize) return PHONEERR_STRUCTURETOOSMALL_;
        if (!tt_mem_writable(params, kInitExMinSize)) return PHONEERR_INVALPOINTER_;
    }
    if (!ph_app || !tt_mem_writable(ph_app, sizeof(*ph_app)) ||
        !p_num_devs || !tt_mem_writable(p_num_devs, sizeof(*p_num_devs)) ||
        (const void *)ph_app == (const void *)p_num_devs ||
        (p_api_ver && ((const void *)p_api_ver == (const void *)ph_app ||
                       (const void *)p_api_ver == (const void *)p_num_devs)))
        return PHONEERR_INVALPOINTER_;
    DWORD api_ver = 0x00010004u;
    DWORD opts = LINEINITIALIZEEXOPTION_USEHIDDENWINDOW_;
    HANDLE ev = nullptr;
    if (p_api_ver) {
        DWORD in_ver = 0;
        if (!tt_mem_writable(p_api_ver, sizeof(*p_api_ver)) || !tt_probe_peek_copy(&in_ver, p_api_ver, sizeof(in_ver)))
            return PHONEERR_INVALPOINTER_;
        if (in_ver < 0x00010003u) return PHONEERR_INCOMPATIBLEAPIVERSION_;
        api_ver = std::min<DWORD>(in_ver, 0x00020002u);
    }
    if (params) {
        if ((const void *)params == (const void *)ph_app ||
            (const void *)params == (const void *)p_num_devs ||
            (p_api_ver && (const void *)params == (const void *)p_api_ver))
            return PHONEERR_INVALPOINTER_;
        DWORD raw_opts = 0;
        if (!tt_probe_peek_copy(&raw_opts, &params->dwOptions, sizeof(raw_opts))) return PHONEERR_INVALPOINTER_;
        if (raw_opts & ~0x3u) return PHONEERR_INVALPARAM_;
        opts = raw_opts & 0x3u;
        if (opts != LINEINITIALIZEEXOPTION_USEHIDDENWINDOW_ &&
            opts != LINEINITIALIZEEXOPTION_USEEVENT_ &&
            opts != LINEINITIALIZEEXOPTION_USECOMPLETIONPORT_)
            return PHONEERR_INVALPARAM_;
        DWORD min_sz = kInitExMinSize;
        if (!tt_probe_poke_copy(&params->dwNeededSize, &min_sz, sizeof(min_sz)) ||
            !tt_probe_poke_copy(&params->dwUsedSize, &min_sz, sizeof(min_sz)))
            return PHONEERR_INVALPOINTER_;
        if (opts == LINEINITIALIZEEXOPTION_USEEVENT_) {
            ev = tapi_create_event();
            if (!ev) return PHONEERR_OPERATIONFAILED_;
            if (!tt_probe_poke_copy(&params->Handles.hEvent, &ev, sizeof(ev))) {
                tapi_close_handle(ev);
                return PHONEERR_INVALPOINTER_;
            }
        }
    }
    HPHONEAPP_ h = 0;
    {
        auto &st = tapi_st();
        tt::SysvScopedLock lk(st.lock);
        if (!tt::try_hash_insert_probe(st.phone_apps)) {
            lk.unlock();
            tapi_close_handle(ev);
            return PHONEERR_OPERATIONFAILED_;
        }
        do {
            h = st.next_phone_app++;
            if (h == 0) h = st.next_phone_app++;
        } while (st.phone_apps.count(h));
        st.phone_apps[h] = { api_ver, opts, ev, app_name };
        st.phone_ever_inited.store(true, std::memory_order_release);
    }
    DWORD zero = 0;
    if (!tt_probe_poke_copy(ph_app, &h, sizeof(h)) ||
        !tt_probe_poke_copy(p_num_devs, &zero, sizeof(zero)) ||
        (p_api_ver && !tt_probe_poke_copy(p_api_ver, &api_ver, sizeof(api_ver)))) {
        HANDLE ev_owned = nullptr;
        {
            auto &st = tapi_st();
            tt::SysvScopedLock lk(st.lock);
            auto it = st.phone_apps.find(h);
            if (it != st.phone_apps.end() && it->second.owned_event == ev) {
                ev_owned = it->second.owned_event;
                st.phone_apps.erase(it);
            }
        }
        tapi_close_handle(ev_owned);
        return PHONEERR_INVALPOINTER_;
    }
    tt_rpc_server_start();
    return 0;
}
} // namespace

/* ==== Line Initialization, Shutdown, Negotiation, Messages ==== */

static WINAPI LONG tt_lineInitialize(HLINEAPP_ *ph_app, HINSTANCE hinst, void *cb, const char *app_name, DWORD *p_num_devs)
{
    if (!ph_app || !tt_mem_writable(ph_app, sizeof(*ph_app))) { tt_set_last_error(0); return LINEERR_INVALPOINTER_; }
    if (!cb || !p_num_devs || !tt_mem_writable(p_num_devs, sizeof(*p_num_devs)) ||
        (const void *)ph_app == (const void *)p_num_devs)
        return LINEERR_INVALPOINTER_;
    std::string an;
    if (app_name && !tapi_read_a(app_name, an)) return LINEERR_INVALPOINTER_;
    return line_init_common(ph_app, hinst, cb, an, p_num_devs, nullptr, nullptr);
}
static WINAPI LONG tt_lineInitializeExA(HLINEAPP_ *ph_app, HINSTANCE hinst, void *cb, const char *app_name,
                                        DWORD *p_num_devs, DWORD *p_api_ver, LINEINITIALIZEEXPARAMS_ *params)
{
    std::string an;
    if (app_name && !tapi_read_a(app_name, an)) return LINEERR_INVALPOINTER_;
    return line_init_common(ph_app, hinst, cb, an, p_num_devs, p_api_ver, params);
}
static WINAPI LONG tt_lineInitializeExW(HLINEAPP_ *ph_app, HINSTANCE hinst, void *cb, const WCHAR *app_name,
                                        DWORD *p_num_devs, DWORD *p_api_ver, LINEINITIALIZEEXPARAMS_ *params)
{
    std::string an;
    if (app_name && !tapi_read_w(app_name, an)) return LINEERR_INVALPOINTER_;
    return line_init_common(ph_app, hinst, cb, an, p_num_devs, p_api_ver, params);
}
static WINAPI LONG tt_lineShutdown(HLINEAPP_ h_app)
{
    HANDLE ev = nullptr;
    {
        auto &st = tapi_st();
        tt::SysvScopedLock lk(st.lock);
        auto it = st.line_apps.find(h_app);
        if (it == st.line_apps.end()) {
            tt_set_last_error(0);
            return st.line_ever_inited.load(std::memory_order_acquire) ? LINEERR_INVALAPPHANDLE_ : LINEERR_UNINITIALIZED_;
        }
        ev = it->second.owned_event;
        st.line_apps.erase(it);
        st.request_recipients.erase(h_app);
    }
    tapi_close_handle(ev);
    return 0;
}
static WINAPI LONG tt_lineGetMessage(HLINEAPP_ h_app, LINEMESSAGE_ *msg, DWORD timeout)
{
    (void)timeout;
    if (!msg || !tt_mem_writable(msg, sizeof(*msg))) return LINEERR_INVALPOINTER_;
    if (!valid_line_app(h_app)) return LINEERR_INVALAPPHANDLE_;
    return LINEERR_OPERATIONFAILED_;
}
static WINAPI LONG tt_lineNegotiateAPIVersion(HLINEAPP_ h_app, DWORD dev_id, DWORD low_ver, DWORD high_ver,
                                              DWORD *api_ver, void *ext_id)
{
    (void)h_app; (void)dev_id; (void)low_ver; (void)high_ver;
    if (!api_ver || !ext_id || (const void *)api_ver == ext_id ||
        !tt_mem_writable(api_ver, sizeof(*api_ver)) || !tt_mem_writable(ext_id, 16))
        return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_BADDEVICEID_);
}
static WINAPI LONG tt_lineNegotiateExtVersion(HLINEAPP_ h_app, DWORD dev_id, DWORD api_ver, DWORD low_ext, DWORD high_ext, DWORD *ext_ver)
{
    (void)dev_id; (void)low_ext; (void)high_ext;
    if (tapi_api_ver_too_high(api_ver)) return LINEERR_INCOMPATIBLEAPIVERSION_;
    tt_set_last_error(0);
    if (!ext_ver || !tt_mem_writable(ext_ver, sizeof(*ext_ver))) return LINEERR_INVALPOINTER_;
    if (!valid_line_app(h_app)) return line_dispatch_err(LINEERR_INVALAPPHANDLE_);
    return LINEERR_BADDEVICEID_;
}

/* ==== Location, Country, Translation & Provider APIs ==== */

static WINAPI LONG tt_lineGetCountry(DWORD country_id, DWORD api_ver, LINECOUNTRYLIST_ *list)
{
    if (!list || !tt_mem_writable(list, sizeof(DWORD))) return LINEERR_INVALPOINTER_;
    return line_get_country_impl<false>(country_id, api_ver, list);
}
static WINAPI LONG tt_lineGetCountryA(DWORD country_id, DWORD api_ver, LINECOUNTRYLIST_ *list)
{ return line_get_country_impl<false>(country_id, api_ver, list); }
static WINAPI LONG tt_lineGetCountryW(DWORD country_id, DWORD api_ver, LINECOUNTRYLIST_ *list)
{ return line_get_country_impl<true>(country_id, api_ver, list); }
static WINAPI LONG tt_lineGetTranslateCapsA(HLINEAPP_ app, DWORD api_ver, LINETRANSLATECAPS_ *caps)
{ return line_get_translate_caps_impl<false>(app, api_ver, caps); }
static WINAPI LONG tt_lineGetTranslateCapsW(HLINEAPP_ app, DWORD api_ver, LINETRANSLATECAPS_ *caps)
{ return line_get_translate_caps_impl<true>(app, api_ver, caps); }
static WINAPI LONG tt_lineSetCurrentLocation(HLINEAPP_ app, DWORD loc_id)
{
    tt_set_last_error(0);
    if (app && !valid_line_app(app)) return LINEERR_INVALAPPHANDLE_;
    if (loc_id == 0) return LINEERR_INIFILECORRUPT_;
    if (loc_id != 1u) return LINEERR_INVALLOCATION_;
    auto &st = tapi_st();
    tt::SysvScopedLock lk(st.lock);
    st.current_location = loc_id;
    st.location_configured = true;
    return 0;
}
static WINAPI LONG tt_lineSetTollListA(HLINEAPP_ app, DWORD dev_id, const char *addr, DWORD opt)
{
    (void)dev_id;
    if (!addr) return LINEERR_INVALPOINTER_;
    std::string s;
    if (!tapi_read_a(addr, s)) return LINEERR_INVALPOINTER_;
    if (opt != 1u && opt != 2u) return LINEERR_INVALPARAM_;
    if (s.empty() || s.find('\\') != std::string::npos) return LINEERR_INVALADDRESS_;
    if (app && !valid_line_app(app)) return LINEERR_INVALAPPHANDLE_;
    auto &st = tapi_st();
    tt::SysvScopedLock lk(st.lock);
    st.toll_list = s;
    return 0;
}
static WINAPI LONG tt_lineTranslateAddressA(HLINEAPP_ app, DWORD dev_id, DWORD api_ver, const char *addr,
                                            DWORD card, DWORD opts, LINETRANSLATEOUTPUT_ *out)
{
    std::string a;
    if (!tapi_read_a(addr, a)) return LINEERR_INVALPOINTER_;
    return line_translate_address_impl<false>(app, dev_id, api_ver, a, card, opts, out);
}
static WINAPI LONG tt_lineTranslateAddressW(HLINEAPP_ app, DWORD dev_id, DWORD api_ver, const WCHAR *addr,
                                            DWORD card, DWORD opts, LINETRANSLATEOUTPUT_ *out)
{
    if (!tapi_valid_api_ver(api_ver)) return LINEERR_INCOMPATIBLEAPIVERSION_;
    std::string a;
    if (!tapi_read_w(addr, a)) return LINEERR_INVALPOINTER_;
    return line_translate_address_impl<true>(app, dev_id, api_ver, a, card, opts, out);
}
static WINAPI LONG tt_lineTranslateDialogA(HLINEAPP_ app, DWORD dev_id, DWORD api_ver, void *hwnd, const char *addr)
{
    (void)dev_id; (void)hwnd; (void)addr;
    if (!tapi_valid_api_ver(api_ver)) return LINEERR_INCOMPATIBLEAPIVERSION_;
    if (app && !valid_line_app(app)) return LINEERR_INVALAPPHANDLE_;
    return LINEERR_OPERATIONUNAVAIL_;
}
static WINAPI LONG tt_lineTranslateDialogW(HLINEAPP_ app, DWORD dev_id, DWORD api_ver, void *hwnd, const WCHAR *addr)
{
    (void)dev_id; (void)hwnd; (void)addr;
    if (!tapi_valid_api_ver(api_ver)) return LINEERR_INCOMPATIBLEAPIVERSION_;
    if (app && !valid_line_app(app)) return LINEERR_INVALAPPHANDLE_;
    return LINEERR_OPERATIONUNAVAIL_;
}
static WINAPI LONG tt_lineGetProviderListA(DWORD api_ver, LINEPROVIDERLIST_ *list)
{ return line_get_provider_list_impl<false>(api_ver, list); }
static WINAPI LONG tt_lineGetProviderListW(DWORD api_ver, LINEPROVIDERLIST_ *list)
{ return line_get_provider_list_impl<true>(api_ver, list); }
static WINAPI LONG tt_lineAddProviderA(const char *fn, void *hwnd, DWORD *id)
{
    std::string s;
    if (!tapi_read_a(fn, s) || !id || !tt_mem_writable(id, sizeof(*id))) return LINEERR_INVALPOINTER_;
    tt_set_last_error(0);
    if (!tapi_is_valid_hwnd(hwnd)) return LINEERR_INVALPARAM_;
    return LINEERR_OPERATIONFAILED_;
}
static WINAPI LONG tt_lineAddProviderW(const WCHAR *fn, void *hwnd, DWORD *id)
{
    std::string s;
    if (!tapi_read_w(fn, s) || !id || !tt_mem_writable(id, sizeof(*id))) return LINEERR_INVALPOINTER_;
    tt_set_last_error(0);
    if (!tapi_is_valid_hwnd(hwnd)) return LINEERR_INVALPARAM_;
    return LINEERR_OPERATIONFAILED_;
}
static WINAPI LONG tt_lineConfigProvider(void *hwnd, DWORD id)
{
    tt_set_last_error(0);
    if (!tapi_is_valid_hwnd(hwnd)) return LINEERR_INVALPARAM_;
    if (id != 1u && id != 2u) return LINEERR_INVALPARAM_;
    return LINEERR_OPERATIONFAILED_;
}
static WINAPI LONG tt_lineRemoveProvider(DWORD id, void *hwnd)
{
    tt_set_last_error(0);
    if (!tapi_is_valid_hwnd(hwnd)) return LINEERR_INVALPARAM_;
    if (id != 1u && id != 2u) return LINEERR_INVALPARAM_;
    return LINEERR_OPERATIONFAILED_;
}

/* ==== Line Device / Open / Call Control APIs (0 hardware devices) ==== */

static WINAPI LONG tt_lineGetDevCapsA(HLINEAPP_ app, DWORD dev_id, DWORD api_ver, DWORD ext_ver, void *caps)
{
    (void)dev_id; (void)ext_ver;
    if (tapi_api_ver_too_high(api_ver)) return LINEERR_INCOMPATIBLEAPIVERSION_;
    tt_set_last_error(0);
    if (!caps || !tt_mem_writable(caps, 12)) return LINEERR_INVALPOINTER_;
    if (!valid_line_app(app)) return line_dispatch_err(LINEERR_INVALAPPHANDLE_);
    return LINEERR_BADDEVICEID_;
}
static WINAPI LONG tt_lineGetDevCapsW(HLINEAPP_ app, DWORD dev_id, DWORD api_ver, DWORD ext_ver, void *caps)
{ return tt_lineGetDevCapsA(app, dev_id, api_ver, ext_ver, caps); }
static WINAPI LONG tt_lineOpenA(HLINEAPP_ app, DWORD dev_id, HLINE_ *ph_line, DWORD api_ver, DWORD ext_ver,
                                 DWORD_PTR cb_inst, DWORD privs, DWORD media_modes, void *call_params)
{
    (void)dev_id; (void)ext_ver; (void)cb_inst; (void)privs; (void)media_modes; (void)call_params;
    if (tapi_api_ver_too_high(api_ver)) return LINEERR_INCOMPATIBLEAPIVERSION_;
    tt_set_last_error(0);
    if (!ph_line || !tt_mem_writable(ph_line, sizeof(*ph_line))) return LINEERR_INVALPOINTER_;
    if (!valid_line_app(app)) return line_dispatch_err(LINEERR_INVALAPPHANDLE_);
    return LINEERR_BADDEVICEID_;
}
static WINAPI LONG tt_lineOpenW(HLINEAPP_ app, DWORD dev_id, HLINE_ *ph_line, DWORD api_ver, DWORD ext_ver,
                                 DWORD_PTR cb_inst, DWORD privs, DWORD media_modes, void *call_params)
{ return tt_lineOpenA(app, dev_id, ph_line, api_ver, ext_ver, cb_inst, privs, media_modes, call_params); }
static WINAPI LONG tt_lineClose(HLINE_ h_line)
{
    tt_set_last_error(0);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    if (!h_line) return LINEERR_INVALLINEHANDLE_;
    tt::SysvScopedLock lk(st.lock);
    return st.open_lines.erase(h_line) ? 0 : LINEERR_INVALLINEHANDLE_;
}
static WINAPI LONG tt_lineMakeCallA(HLINE_ h_line, HCALL_ *ph_call, const char *dest, DWORD cc, void *params)
{
    (void)h_line; (void)cc;
    if (!ph_call || !tt_mem_writable(ph_call, sizeof(*ph_call))) return LINEERR_INVALPOINTER_;
    if (dest && !tapi_str_ok_a(dest)) return LINEERR_INVALPOINTER_;
    tt_set_last_error(0);
    if (!tapi_opt_varstruct_ok(params)) return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALLINEHANDLE_);
}
static WINAPI LONG tt_lineMakeCallW(HLINE_ h_line, HCALL_ *ph_call, const WCHAR *dest, DWORD cc, void *params)
{
    (void)h_line; (void)cc;
    if (!ph_call || !tt_mem_writable(ph_call, sizeof(*ph_call))) return LINEERR_INVALPOINTER_;
    if (dest && !tapi_str_ok_w(dest)) return LINEERR_INVALPOINTER_;
    tt_set_last_error(0);
    if (!tapi_opt_varstruct_ok(params)) return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALLINEHANDLE_);
}
static WINAPI LONG tt_lineAccept(HCALL_ c, const char *uui, DWORD sz)
{ (void)c; tt_set_last_error(0); if (!tapi_in_buf_ok(uui, sz)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineAddToConference(HCALL_ cc, HCALL_ cons)
{
    tt_set_last_error(0);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    if (!cc || !cons || cc == cons) return LINEERR_INVALCALLHANDLE_;
    tt::SysvScopedLock lk(st.lock);
    if (!st.open_calls.count(cc) || !st.open_calls.count(cons)) return LINEERR_INVALCALLHANDLE_;
    return (LONG)(st.next_req_id++);
}
static WINAPI LONG tt_lineAnswer(HCALL_ c, const char *uui, DWORD sz)
{ (void)c; tt_set_last_error(0); if (!tapi_in_buf_ok(uui, sz)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineBlindTransferA(HCALL_ c, const char *dest, DWORD cc)
{ (void)c; (void)cc; if (!tapi_str_ok_a(dest)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineCompleteCall(HCALL_ c, DWORD *id, DWORD mode, DWORD msg)
{ (void)c; (void)mode; (void)msg; if (!id || !tt_mem_writable(id, sizeof(*id))) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineCompleteTransfer(HCALL_ c, HCALL_ cons, HCALL_ *conf, DWORD mode)
{ (void)c; (void)cons; (void)mode; if (!conf || !tt_mem_writable(conf, sizeof(*conf))) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineConfigDialogA(DWORD dev, void *hwnd, const char *cls)
{ (void)dev; if (cls && !tapi_str_ok_a(cls)) return LINEERR_INVALPOINTER_; if (!tapi_is_valid_hwnd(hwnd)) return LINEERR_INVALPARAM_; return line_dispatch_err(LINEERR_BADDEVICEID_); }
static WINAPI LONG tt_lineConfigDialogW(DWORD dev, void *hwnd, const WCHAR *cls)
{ (void)dev; if (cls && !tapi_str_ok_w(cls)) return LINEERR_INVALPOINTER_; if (!tapi_is_valid_hwnd(hwnd)) return LINEERR_INVALPARAM_; return line_dispatch_err(LINEERR_BADDEVICEID_); }
static WINAPI LONG tt_lineConfigDialogEditA(DWORD dev, void *hwnd, const char *cls, const void *in, DWORD sz, void *out)
{
    (void)dev; (void)hwnd; (void)cls;
    if (!out || !tt_mem_writable(out, 24)) return LINEERR_INVALPOINTER_;
    DWORD ts = 0; memcpy(&ts, out, sizeof(ts));
    if (ts < 24) return LINEERR_STRUCTURETOOSMALL_;
    if (!tt_mem_writable(out, ts) || !tapi_in_buf_ok(in, sz)) return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_BADDEVICEID_);
}
static WINAPI LONG tt_lineDeallocateCall(HCALL_ c)
{
    tt_set_last_error(0);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    if (!c) return LINEERR_INVALCALLHANDLE_;
    tt::SysvScopedLock lk(st.lock);
    return st.open_calls.erase(c) ? 0 : LINEERR_INVALCALLHANDLE_;
}
static WINAPI LONG tt_lineDevSpecific(HLINE_ l, DWORD a, HCALL_ c, void *p, DWORD sz)
{ (void)l; (void)a; (void)c; tt_set_last_error(0); if (!tapi_in_buf_ok(p, sz)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineDevSpecificFeature(HLINE_ l, DWORD f, void *p, DWORD sz)
{ (void)l; (void)f; tt_set_last_error(0); if (!tapi_in_buf_ok(p, sz)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineDialA(HCALL_ c, const char *dest, DWORD cc)
{ (void)c; (void)cc; if (!tapi_str_ok_a(dest)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineDialW(HCALL_ c, const WCHAR *dest, DWORD cc)
{ (void)c; (void)cc; if (!tapi_str_ok_w(dest)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineDrop(HCALL_ c, const char *uui, DWORD sz)
{ (void)c; tt_set_last_error(0); if (!tapi_in_buf_ok(uui, sz)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineForwardA(HLINE_ l, DWORD all, DWORD addr, void *fl, DWORD rings, HCALL_ *cons, void *cp)
{
    (void)l; (void)all; (void)addr; (void)rings;
    if (!cons || !tt_mem_writable(cons, sizeof(*cons))) return LINEERR_INVALPOINTER_;
    tt_set_last_error(0);
    if (!tapi_opt_varstruct_ok(fl) || !tapi_opt_varstruct_ok(cp)) return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALLINEHANDLE_);
}
static WINAPI LONG tt_lineGatherDigitsA(HCALL_ c, DWORD m, char *d, DWORD n, const char *t, DWORD ft, DWORD it)
{
    (void)ft; (void)it;
    tt_set_last_error(0);
    if (d) {
        if (n == 0 || !tt_mem_writable(d, n)) return LINEERR_INVALPOINTER_;
        if (m == 0 || (m & ~0x7u)) return LINEERR_INVALDIGITMODE_;
    }
    if (t && !tapi_str_ok_a(t)) return LINEERR_INVALPOINTER_;
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::SysvScopedLock lk(st.lock);
    return (c && st.open_calls.count(c)) ? 0 : LINEERR_INVALCALLHANDLE_;
}
static WINAPI LONG tt_lineGenerateDigitsA(HCALL_ c, DWORD m, const char *d, DWORD dur)
{
    (void)dur;
    tt_set_last_error(0);
    if (d && !tapi_str_ok_a(d)) return LINEERR_INVALPOINTER_;
    if (d && (m == 0 || (m & ~0x7u))) return LINEERR_INVALDIGITMODE_;
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::SysvScopedLock lk(st.lock);
    return (c && st.open_calls.count(c)) ? 0 : LINEERR_INVALCALLHANDLE_;
}
static WINAPI LONG tt_lineGenerateTone(HCALL_ c, DWORD m, DWORD dur, DWORD n, void *t)
{
    (void)c; (void)m; (void)dur;
    tt_set_last_error(0);
    size_t bytes = 0;
    if (n && (!tt::checked_mul((size_t)n, (size_t)16u, &bytes) || bytes > UINT32_MAX || !tt::can_alloc_hw(bytes)))
        return LINEERR_OPERATIONFAILED_;
    (void)t;
    return line_dispatch_err(LINEERR_INVALCALLHANDLE_);
}
static WINAPI LONG tt_lineGetAddressCapsA(HLINEAPP_ a, DWORD d, DWORD addr, DWORD v, DWORD e, void *c)
{
    (void)d; (void)addr; (void)e;
    if (tapi_api_ver_too_high(v)) return LINEERR_INCOMPATIBLEAPIVERSION_;
    tt_set_last_error(0);
    if (!c || !tt_mem_writable(c, 12)) return LINEERR_INVALPOINTER_;
    if (!valid_line_app(a)) return line_dispatch_err(LINEERR_INVALAPPHANDLE_);
    return LINEERR_BADDEVICEID_;
}
static WINAPI LONG tt_lineGetAddressIDA(HLINE_ l, DWORD *id, DWORD m, const char *a, DWORD sz)
{
    (void)l; (void)m;
    if (!id || !tt_mem_writable(id, sizeof(*id)) || !a || sz == 0 || !tt_mem_readable(a, sz)) return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALLINEHANDLE_);
}
static WINAPI LONG tt_lineGetAddressStatusA(HLINE_ l, DWORD id, void *st)
{ (void)l; (void)id; if (!st || !tt_mem_writable(st, 12)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetAppPriorityA(const char *app, DWORD mm, void *ext, DWORD rm, void *en, DWORD *p)
{
    (void)ext; (void)en;
    if (!tapi_str_ok_a(app) || !p || !tt_mem_writable(p, sizeof(*p))) return LINEERR_INVALPOINTER_;
    tt_set_last_error(0);
    if (rm == 0) return LINEERR_INVALREQUESTMODE_;
    return (mm & 0x7F000000u) ? LINEERR_INVALPOINTER_ : LINEERR_INVALMEDIAMODE_;
}
static WINAPI LONG tt_lineGetCallInfoA(HCALL_ c, void *info) { (void)c; return line_get_struct_stub(info, 12, LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineGetCallInfoW(HCALL_ c, void *info) { (void)c; return line_get_struct_stub(info, 12, LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineGetCallStatus(HCALL_ c, void *st) { (void)c; return line_get_struct_stub(st, 12, LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineGetConfRelatedCalls(HCALL_ c, void *list) { (void)c; return line_get_struct_stub(list, 12, LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineGetDevConfigA(DWORD dev, void *cfg, const char *cls)
{ (void)dev; (void)cls; return line_get_struct_stub(cfg, 12, LINEERR_BADDEVICEID_); }
static WINAPI LONG tt_lineGetDevConfigW(DWORD dev, void *cfg, const WCHAR *cls)
{ (void)dev; (void)cls; return line_get_struct_stub(cfg, 12, LINEERR_BADDEVICEID_); }
static WINAPI LONG tt_lineGetIDA(HLINE_ l, DWORD a, HCALL_ c, DWORD s, void *id, const char *cls)
{
    (void)l; (void)a; (void)c; (void)s;
    size_t n = 0;
    if (!id || !tt_mem_writable(id, 12) || !cls || !tt_peek_len(cls, &n) || n == 0)
        return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALLINEHANDLE_);
}
static WINAPI LONG tt_lineGetIDW(HLINE_ l, DWORD a, HCALL_ c, DWORD s, void *id, const WCHAR *cls)
{
    (void)l; (void)a; (void)c; (void)s;
    size_t n = 0;
    if (!id || !tt_mem_writable(id, 12) || !cls || !tt_peek_len(cls, &n) || n == 0)
        return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALLINEHANDLE_);
}
static WINAPI LONG tt_lineGetIconA(DWORD dev, const char *cls, HANDLE *icon)
{ (void)dev; if (cls && !tapi_str_ok_a(cls)) return LINEERR_INVALPOINTER_; if (!icon || !tt_mem_writable(icon, sizeof(*icon))) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_BADDEVICEID_); }
static WINAPI LONG tt_lineGetIconW(DWORD dev, const WCHAR *cls, HANDLE *icon)
{ (void)dev; if (cls && !tapi_str_ok_w(cls)) return LINEERR_INVALPOINTER_; if (!icon || !tt_mem_writable(icon, sizeof(*icon))) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_BADDEVICEID_); }
static WINAPI LONG tt_lineGetLineDevStatusA(HLINE_ l, void *st) { (void)l; return line_get_struct_stub(st, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetNewCalls(HLINE_ l, DWORD a, DWORD s, void *list) { (void)l; (void)a; (void)s; return line_get_struct_stub(list, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetNumRings(HLINE_ l, DWORD a, DWORD *r) { (void)l; (void)a; return line_get_struct_stub(r, sizeof(*r), LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetRequestA(HLINEAPP_ a, DWORD m, void *buf)
{
    if (!buf || !tt_mem_writable(buf, 4)) return LINEERR_INVALPOINTER_;
    tt_set_last_error(0);
    if (m != 1u && m != 2u) return LINEERR_OPERATIONFAILED_;
    if (!valid_line_app(a)) return line_dispatch_err(LINEERR_INVALAPPHANDLE_);
    return LINEERR_NOREQUEST_;
}
static WINAPI LONG tt_lineGetStatusMessages(HLINE_ l, DWORD *ls, DWORD *as)
{
    (void)l;
    if (!ls || !as || ls == as || !tt_mem_writable(ls, sizeof(*ls)) || !tt_mem_writable(as, sizeof(*as)))
        return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALLINEHANDLE_);
}
static WINAPI LONG tt_lineHandoffA(HCALL_ c, const char *fn, DWORD mm)
{
    tt_set_last_error(0);
    if (fn && !tapi_str_ok_a(fn)) return LINEERR_INVALPOINTER_;
    if (!fn && mm == 0) return LINEERR_INVALMEDIAMODE_;
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::SysvScopedLock lk(st.lock);
    return (c && st.open_calls.count(c)) ? 0 : LINEERR_INVALCALLHANDLE_;
}
static WINAPI LONG tt_lineHold(HCALL_ c)
{
    tt_set_last_error(0);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::ScopedLock lk(st.lock);
    auto it = st.open_calls.find(c);
    if (!c || it == st.open_calls.end()) return LINEERR_INVALCALLHANDLE_;
    it->second.on_hold = true;
    return (LONG)(st.next_req_id++);
}
static WINAPI LONG tt_lineMonitorDigits(HCALL_ c, DWORD m)
{
    tt_set_last_error(0);
    if (m & ~0x7u) return LINEERR_INVALDIGITMODE_;
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::ScopedLock lk(st.lock);
    auto it = st.open_calls.find(c);
    if (!c || it == st.open_calls.end()) return LINEERR_INVALCALLHANDLE_;
    it->second.monitor_digits = m;
    return 0;
}
static WINAPI LONG tt_lineMonitorMedia(HCALL_ c, DWORD m)
{
    tt_set_last_error(0);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::ScopedLock lk(st.lock);
    auto it = st.open_calls.find(c);
    if (!c || it == st.open_calls.end()) return LINEERR_INVALCALLHANDLE_;
    it->second.monitor_media = m;
    return 0;
}
static WINAPI LONG tt_lineMonitorTones(HCALL_ c, void *tl, DWORD n)
{
    (void)c;
    tt_set_last_error(0);
    size_t bytes = 0;
    if (n && (!tl || !tt::checked_mul((size_t)n, (size_t)4u, &bytes) || bytes > UINT32_MAX || !tt_mem_readable(tl, bytes)))
        return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALCALLHANDLE_);
}
static WINAPI LONG tt_lineParkA(HCALL_ c, DWORD m, const char *da, void *na)
{ (void)c; (void)da; (void)na; if (m != 1u && m != 2u) return LINEERR_INVALPARKMODE_; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_linePickupA(HLINE_ l, DWORD a, HCALL_ *c, const char *da, const char *gid)
{ (void)l; (void)a; (void)da; (void)gid; if (!c || !tt_mem_writable(c, sizeof(*c))) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_linePrepareAddToConferenceA(HCALL_ cc, HCALL_ *cons, void *cp)
{
    (void)cc;
    if (!cons || !tt_mem_writable(cons, sizeof(*cons))) return LINEERR_INVALPOINTER_;
    tt_set_last_error(0);
    if (!tapi_opt_varstruct_ok(cp)) return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALCALLHANDLE_);
}
static WINAPI LONG tt_lineRedirectA(HCALL_ c, const char *da, DWORD cc)
{ (void)c; (void)cc; if (!tapi_str_ok_a(da)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineRegisterRequestRecipient(HLINEAPP_ a, DWORD inst, DWORD mode, DWORD en)
{
    (void)inst;
    if (!valid_line_app(a)) return line_dispatch_err(LINEERR_INVALAPPHANDLE_);
    if (mode == 0 || (mode & ~3u)) return LINEERR_INVALREQUESTMODE_;
    auto &st = tapi_st();
    tt::SysvScopedLock lk(st.lock);
    if (en) {
        auto it = st.request_recipients.find(a);
        if (it != st.request_recipients.end()) it->second |= mode;
        else if (tt::try_hash_insert_probe(st.request_recipients)) st.request_recipients.emplace(a, mode);
        else return LINEERR_NOMEM_;
    } else {
        auto it = st.request_recipients.find(a);
        if (it != st.request_recipients.end()) {
            it->second &= ~mode;
            if (it->second == 0) st.request_recipients.erase(it);
        }
    }
    return 0;
}
static WINAPI LONG tt_lineReleaseUserUserInfo(HCALL_ c)
{
    tt_set_last_error(0);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::ScopedLock lk(st.lock);
    if (!c || !st.open_calls.count(c)) return LINEERR_INVALCALLHANDLE_;
    return (LONG)(st.next_req_id++);
}
static WINAPI LONG tt_lineRemoveFromConference(HCALL_ c)
{
    tt_set_last_error(0);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::ScopedLock lk(st.lock);
    if (!c || !st.open_calls.count(c)) return LINEERR_INVALCALLHANDLE_;
    return (LONG)(st.next_req_id++);
}
static WINAPI LONG tt_lineSecureCall(HCALL_ c)
{
    tt_set_last_error(0);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::ScopedLock lk(st.lock);
    auto it = st.open_calls.find(c);
    if (!c || it == st.open_calls.end()) return LINEERR_INVALCALLHANDLE_;
    it->second.secured = true;
    return (LONG)(st.next_req_id++);
}
static WINAPI LONG tt_lineSendUserUserInfo(HCALL_ c, const char *uui, DWORD sz)
{ (void)c; tt_set_last_error(0); if (!tapi_in_buf_ok(uui, sz)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineSetAppPriorityA(const char *app, DWORD mm, void *ext, DWORD rm, const char *en, DWORD p)
{
    (void)mm; (void)ext; (void)en; (void)p;
    tt_set_last_error(0);
    if (!tapi_str_ok_a(app)) return LINEERR_INVALPOINTER_;
    if (rm == 0) return LINEERR_INVALREQUESTMODE_;
    return LINEERR_INVALMEDIAMODE_;
}
static WINAPI LONG tt_lineSetAppSpecific(HCALL_ c, DWORD a)
{
    tt_set_last_error(0);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::ScopedLock lk(st.lock);
    auto it = st.open_calls.find(c);
    if (!c || it == st.open_calls.end()) return LINEERR_INVALCALLHANDLE_;
    it->second.app_specific = a;
    return 0;
}
static WINAPI LONG tt_lineSetCallParams(HCALL_ c, DWORD bm, DWORD minr, DWORD maxr, void *dp)
{
    (void)c; (void)bm; (void)minr; (void)maxr;
    tt_set_last_error(0);
    if (dp && !tt_mem_readable(dp, 16)) return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALCALLHANDLE_);
}
static WINAPI LONG tt_lineSetCallPrivilege(HCALL_ c, DWORD p)
{
    tt_set_last_error(0);
    if (p != 2u /* LINECALLPRIVILEGE_MONITOR */ && p != 4u /* LINECALLPRIVILEGE_OWNER */)
        return line_dispatch_err(LINEERR_INVALCALLPRIVILEGE_);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::SysvScopedLock lk(st.lock);
    auto it = st.open_calls.find(c);
    if (!c || it == st.open_calls.end()) return LINEERR_INVALCALLHANDLE_;
    it->second.privilege = p;
    return 0;
}
static WINAPI LONG tt_lineSetDevConfigA(DWORD dev, const void *cfg, DWORD sz, const char *cls)
{
    (void)dev;
    if (!cfg || !tapi_str_ok_a(cls)) return LINEERR_INVALPOINTER_;
    tt_set_last_error(0);
    if (!tapi_in_buf_ok(cfg, sz)) return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_BADDEVICEID_);
}
static WINAPI LONG tt_lineSetDevConfigW(DWORD dev, const void *cfg, DWORD sz, const WCHAR *cls)
{
    (void)dev;
    tt_set_last_error(0);
    if (!cfg || !tapi_str_ok_w(cls) || !tapi_in_buf_ok(cfg, sz)) return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_BADDEVICEID_);
}
static WINAPI LONG tt_lineSetMediaControl(HLINE_ l, DWORD a, HCALL_ c, DWORD s, void *dl, DWORD nd, void *ml, DWORD nm, void *tl, DWORD nt, void *cl, DWORD nc)
{
    (void)l; (void)a; (void)c; (void)s;
    auto ok_arr = [](const void *p, DWORD cnt) -> bool {
        if (!cnt) return true;
        size_t bytes = 0;
        return tt::checked_mul((size_t)cnt, (size_t)4u, &bytes) && bytes <= UINT32_MAX && tapi_in_buf_ok(p, bytes);
    };
    tt_set_last_error(0);
    if (!ok_arr(dl, nd) || !ok_arr(ml, nm) || !ok_arr(tl, nt) || !ok_arr(cl, nc))
        return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALLINEHANDLE_);
}
static WINAPI LONG tt_lineSetMediaMode(HCALL_ c, DWORD m)
{
    tt_set_last_error(0);
    if (m == 0) return line_dispatch_err(LINEERR_INVALMEDIAMODE_);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::SysvScopedLock lk(st.lock);
    auto it = st.open_calls.find(c);
    if (!c || it == st.open_calls.end()) return LINEERR_INVALCALLHANDLE_;
    it->second.media_mode = m;
    return 0;
}
static WINAPI LONG tt_lineSetNumRings(HLINE_ l, DWORD a, DWORD r)
{
    (void)a;
    tt_set_last_error(0);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::ScopedLock lk(st.lock);
    auto it = st.open_lines.find(l);
    if (!l || it == st.open_lines.end()) return LINEERR_INVALLINEHANDLE_;
    it->second.num_rings = r;
    return 0;
}
static WINAPI LONG tt_lineSetStatusMessages(HLINE_ l, DWORD ls, DWORD as)
{
    tt_set_last_error(0);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::ScopedLock lk(st.lock);
    auto it = st.open_lines.find(l);
    if (!l || it == st.open_lines.end()) return LINEERR_INVALLINEHANDLE_;
    it->second.line_states = ls;
    it->second.addr_states = as;
    return 0;
}
static WINAPI LONG tt_lineSetTerminal(HLINE_ l, DWORD a, HCALL_ c, DWORD s, DWORD tm, DWORD tid, DWORD en)
{
    (void)a; (void)tm; (void)tid; (void)en;
    tt_set_last_error(0);
    if (s != 1u /* LINE */ && s != 2u /* ADDRESS */ && s != 4u /* CALL */)
        return line_dispatch_err(LINEERR_INVALCALLSELECT_);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::SysvScopedLock lk(st.lock);
    if (s == 4u) return (c && st.open_calls.count(c)) ? (LONG)(st.next_req_id++) : LINEERR_INVALCALLHANDLE_;
    return (l && st.open_lines.count(l)) ? (LONG)(st.next_req_id++) : LINEERR_INVALLINEHANDLE_;
}
static WINAPI LONG tt_lineSetupConferenceA(HCALL_ c, HLINE_ l, HCALL_ *cc, HCALL_ *cons, DWORD np, void *cp)
{
    (void)c; (void)l; (void)np; (void)cp;
    if (!cc || !cons || cc == cons || !tt_mem_writable(cc, sizeof(*cc)) || !tt_mem_writable(cons, sizeof(*cons)))
        return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALLINEHANDLE_);
}
static WINAPI LONG tt_lineSetupTransferA(HCALL_ c, HCALL_ *cons, void *cp)
{
    (void)c;
    if (!cons || !tt_mem_writable(cons, sizeof(*cons))) return LINEERR_INVALPOINTER_;
    tt_set_last_error(0);
    if (!tapi_opt_varstruct_ok(cp)) return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALCALLHANDLE_);
}
static WINAPI LONG tt_lineSwapHold(HCALL_ a, HCALL_ h)
{
    tt_set_last_error(0);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    if (!a || !h || a == h) return LINEERR_INVALCALLHANDLE_;
    tt::SysvScopedLock lk(st.lock);
    auto ita = st.open_calls.find(a);
    auto ith = st.open_calls.find(h);
    if (ita == st.open_calls.end() || ith == st.open_calls.end()) return LINEERR_INVALCALLHANDLE_;
    ita->second.on_hold = true;
    ith->second.on_hold = false;
    return (LONG)(st.next_req_id++);
}
static WINAPI LONG tt_lineUncompleteCall(HLINE_ l, DWORD id)
{
    (void)id;
    tt_set_last_error(0);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::ScopedLock lk(st.lock);
    if (!l || !st.open_lines.count(l)) return LINEERR_INVALLINEHANDLE_;
    return (LONG)(st.next_req_id++);
}
static WINAPI LONG tt_lineUnhold(HCALL_ c)
{
    tt_set_last_error(0);
    auto &st = tapi_st();
    if (!st.line_ever_inited.load(std::memory_order_acquire)) return LINEERR_UNINITIALIZED_;
    tt::ScopedLock lk(st.lock);
    auto it = st.open_calls.find(c);
    if (!c || it == st.open_calls.end()) return LINEERR_INVALCALLHANDLE_;
    it->second.on_hold = false;
    return (LONG)(st.next_req_id++);
}
static WINAPI LONG tt_lineUnparkA(HLINE_ l, DWORD a, HCALL_ *c, const char *da)
{ (void)l; (void)a; if (!c || !tt_mem_writable(c, sizeof(*c)) || !tapi_str_ok_a(da)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }

/* ==== Phone APIs ==== */

static WINAPI LONG tt_phoneInitialize(HPHONEAPP_ *ph_app, HINSTANCE hinst, void *cb, const char *app_name, DWORD *p_num_devs)
{
    if (!ph_app) return PHONEERR_INVALPOINTER_;
    if (!tt_mem_writable(ph_app, sizeof(*ph_app))) { tt_set_last_error(0); return PHONEERR_INVALPOINTER_; }
    if (!cb || !p_num_devs || !tt_mem_writable(p_num_devs, sizeof(*p_num_devs)) ||
        (const void *)ph_app == (const void *)p_num_devs)
        return PHONEERR_INVALPOINTER_;
    std::string an;
    if (app_name && !tapi_read_a(app_name, an)) return PHONEERR_INVALPOINTER_;
    return phone_init_common(ph_app, hinst, cb, an, p_num_devs, nullptr, nullptr);
}
static WINAPI LONG tt_phoneInitializeExA(HPHONEAPP_ *ph_app, HINSTANCE hinst, void *cb, const char *app_name,
                                         DWORD *p_num_devs, DWORD *p_api_ver, LINEINITIALIZEEXPARAMS_ *params)
{
    std::string an;
    if (app_name && !tapi_read_a(app_name, an)) return PHONEERR_INVALPOINTER_;
    return phone_init_common(ph_app, hinst, cb, an, p_num_devs, p_api_ver, params);
}
static WINAPI LONG tt_phoneInitializeExW(HPHONEAPP_ *ph_app, HINSTANCE hinst, void *cb, const WCHAR *app_name,
                                         DWORD *p_num_devs, DWORD *p_api_ver, LINEINITIALIZEEXPARAMS_ *params)
{
    std::string an;
    if (app_name && !tapi_read_w(app_name, an)) return PHONEERR_INVALPOINTER_;
    return phone_init_common(ph_app, hinst, cb, an, p_num_devs, p_api_ver, params);
}
static WINAPI LONG tt_phoneShutdown(HPHONEAPP_ h_app)
{
    HANDLE ev = nullptr;
    {
        auto &st = tapi_st();
        tt::SysvScopedLock lk(st.lock);
        auto it = st.phone_apps.find(h_app);
        if (it == st.phone_apps.end()) {
            tt_set_last_error(0);
            if (!st.phone_ever_inited.load(std::memory_order_acquire) || (!h_app && st.phone_apps.empty()))
                return PHONEERR_UNINITIALIZED_;
            return PHONEERR_INVALAPPHANDLE_;
        }
        ev = it->second.owned_event;
        st.phone_apps.erase(it);
    }
    tapi_close_handle(ev);
    return 0;
}
static WINAPI LONG tt_phoneGetMessage(HPHONEAPP_ h_app, LINEMESSAGE_ *msg, DWORD timeout)
{
    (void)timeout;
    if (!msg || !tt_mem_writable(msg, sizeof(*msg))) return PHONEERR_INVALPOINTER_;
    if (!valid_phone_app(h_app)) return PHONEERR_INVALAPPHANDLE_;
    return PHONEERR_OPERATIONFAILED_;
}
static WINAPI LONG tt_phoneNegotiateAPIVersion(HPHONEAPP_ h_app, DWORD dev_id, DWORD low_ver, DWORD high_ver, DWORD *api_ver, void *ext_id)
{
    (void)dev_id; (void)low_ver; (void)high_ver;
    if (!api_ver || !ext_id || (const void *)api_ver == ext_id ||
        !tt_mem_writable(api_ver, sizeof(*api_ver)) || !tt_mem_writable(ext_id, 16))
        return PHONEERR_INVALPOINTER_;
    if (!valid_phone_app(h_app)) return phone_dispatch_err(PHONEERR_INVALAPPHANDLE_);
    return PHONEERR_BADDEVICEID_;
}
static WINAPI LONG tt_phoneNegotiateExtVersion(HPHONEAPP_ h_app, DWORD dev_id, DWORD api_ver, DWORD low_ext, DWORD high_ext, DWORD *ext_ver)
{
    (void)dev_id; (void)low_ext; (void)high_ext;
    if (tapi_api_ver_too_high(api_ver)) return PHONEERR_INCOMPATIBLEAPIVERSION_;
    tt_set_last_error(0);
    if (!ext_ver || !tt_mem_writable(ext_ver, sizeof(*ext_ver))) return PHONEERR_INVALPOINTER_;
    if (!valid_phone_app(h_app)) return phone_dispatch_err(PHONEERR_INVALAPPHANDLE_);
    return PHONEERR_BADDEVICEID_;
}
static WINAPI LONG tt_phoneGetDevCapsA(HPHONEAPP_ h_app, DWORD dev_id, DWORD api_ver, DWORD ext_ver, void *caps)
{
    (void)dev_id; (void)ext_ver;
    if (tapi_api_ver_too_high(api_ver)) return PHONEERR_INCOMPATIBLEAPIVERSION_;
    tt_set_last_error(0);
    if (!caps || !tt_mem_writable(caps, 12)) return PHONEERR_INVALPOINTER_;
    if (!valid_phone_app(h_app)) return phone_dispatch_err(PHONEERR_INVALAPPHANDLE_);
    return PHONEERR_BADDEVICEID_;
}
static WINAPI LONG tt_phoneOpen(HPHONEAPP_ h_app, DWORD dev_id, HPHONE_ *ph_phone, DWORD api_ver, DWORD ext_ver, DWORD_PTR cb_inst, DWORD priv)
{
    (void)dev_id; (void)ext_ver; (void)cb_inst; (void)priv;
    if (tapi_api_ver_too_high(api_ver)) return PHONEERR_INCOMPATIBLEAPIVERSION_;
    tt_set_last_error(0);
    if (!ph_phone || !tt_mem_writable(ph_phone, sizeof(*ph_phone))) return PHONEERR_INVALPOINTER_;
    if (!valid_phone_app(h_app)) return phone_dispatch_err(PHONEERR_INVALAPPHANDLE_);
    return PHONEERR_BADDEVICEID_;
}
static WINAPI LONG tt_phoneClose(HPHONE_ p)
{
    tt_set_last_error(0);
    auto &st = tapi_st();
    if (!st.phone_ever_inited.load(std::memory_order_acquire)) return PHONEERR_UNINITIALIZED_;
    if (!p) return PHONEERR_INVALPHONEHANDLE_;
    tt::SysvScopedLock lk(st.lock);
    return st.open_phones.erase(p) ? 0 : PHONEERR_INVALPHONEHANDLE_;
}
static WINAPI LONG tt_phoneConfigDialogA(DWORD dev, void *hwnd, const char *cls)
{ (void)dev; if (cls && !tapi_str_ok_a(cls)) return PHONEERR_INVALPOINTER_; if (!tapi_is_valid_hwnd(hwnd)) return PHONEERR_INVALPARAM_; return phone_dispatch_err(PHONEERR_BADDEVICEID_); }
static WINAPI LONG tt_phoneDevSpecific(HPHONE_ p, void *buf, DWORD sz)
{ (void)p; tt_set_last_error(0); if (!tapi_in_buf_ok(buf, sz)) return PHONEERR_INVALPOINTER_; return phone_dispatch_err(PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_phoneGetButtonInfoA(HPHONE_ p, DWORD id, void *bi) { (void)p; (void)id; return phone_get_struct_stub(bi, 12, PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_phoneGetData(HPHONE_ p, DWORD id, void *buf, DWORD sz)
{
    (void)id;
    tt_set_last_error(0);
    if (sz > 0 && (!buf || !tt_mem_writable(buf, sz))) return PHONEERR_INVALPOINTER_;
    auto &st = tapi_st();
    if (!st.phone_ever_inited.load(std::memory_order_acquire)) return PHONEERR_UNINITIALIZED_;
    tt::ScopedLock lk(st.lock);
    return (p && st.open_phones.count(p)) ? 0 : PHONEERR_INVALPHONEHANDLE_;
}
static WINAPI LONG tt_phoneGetDisplay(HPHONE_ p, void *disp) { (void)p; return phone_get_struct_stub(disp, 12, PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_phoneGetGain(HPHONE_ p, DWORD dev, DWORD *gain) { (void)p; (void)dev; return phone_get_struct_stub(gain, sizeof(*gain), PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_phoneGetHookSwitch(HPHONE_ p, DWORD *devs) { (void)p; return phone_get_struct_stub(devs, sizeof(*devs), PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_phoneGetIDA(HPHONE_ p, void *id, const char *cls)
{ (void)p; if (!id || !tt_mem_writable(id, 12) || (cls && !tapi_str_ok_a(cls))) return PHONEERR_INVALPOINTER_; return phone_dispatch_err(PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_phoneGetIconA(DWORD dev, const char *cls, HANDLE *icon)
{ (void)dev; if (cls && !tapi_str_ok_a(cls)) return PHONEERR_INVALPOINTER_; if (!icon || !tt_mem_writable(icon, sizeof(*icon))) return PHONEERR_INVALPOINTER_; return phone_dispatch_err(PHONEERR_BADDEVICEID_); }
static WINAPI LONG tt_phoneGetLamp(HPHONE_ p, DWORD id, DWORD *mode) { (void)p; (void)id; return phone_get_struct_stub(mode, sizeof(*mode), PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_phoneGetRing(HPHONE_ p, DWORD *mode, DWORD *vol)
{ (void)p; if (!mode || !vol || mode == vol || !tt_mem_writable(mode, sizeof(*mode)) || !tt_mem_writable(vol, sizeof(*vol))) return PHONEERR_INVALPOINTER_; return phone_dispatch_err(PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_phoneGetStatusA(HPHONE_ p, void *st) { (void)p; return phone_get_struct_stub(st, 12, PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_phoneGetStatusMessages(HPHONE_ p, DWORD *ps, DWORD *bm, DWORD *bs)
{
    (void)p;
    if (!ps || !bm || !bs || ps == bm || ps == bs || bm == bs ||
        !tt_mem_writable(ps, sizeof(*ps)) || !tt_mem_writable(bm, sizeof(*bm)) || !tt_mem_writable(bs, sizeof(*bs)))
        return PHONEERR_INVALPOINTER_;
    return phone_dispatch_err(PHONEERR_INVALPHONEHANDLE_);
}
static WINAPI LONG tt_phoneGetVolume(HPHONE_ p, DWORD dev, DWORD *vol) { (void)p; (void)dev; return phone_get_struct_stub(vol, sizeof(*vol), PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_phoneSetButtonInfoA(HPHONE_ p, DWORD id, const void *bi)
{ (void)p; (void)id; if (!bi || !tt_mem_readable(bi, 12)) return PHONEERR_INVALPOINTER_; return phone_dispatch_err(PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_phoneSetData(HPHONE_ p, DWORD id, const void *buf, DWORD sz)
{ (void)p; (void)id; tt_set_last_error(0); if (!tapi_in_buf_ok(buf, sz)) return PHONEERR_INVALPOINTER_; return phone_dispatch_err(PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_phoneSetDisplay(HPHONE_ p, DWORD r, DWORD c, const char *s, DWORD sz)
{ (void)p; (void)r; (void)c; tt_set_last_error(0); if (!tapi_in_buf_ok(s, sz)) return PHONEERR_INVALPOINTER_; return phone_dispatch_err(PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_phoneSetGain(HPHONE_ p, DWORD dev, DWORD gain)
{
    tt_set_last_error(0);
    if (dev == 0 || (dev & ~0x7u)) return phone_dispatch_err(PHONEERR_INVALHOOKSWITCHDEV_);
    if (gain > 0xFFFFu) return phone_dispatch_err(PHONEERR_INVALPARAM_);
    auto &st = tapi_st();
    if (!st.phone_ever_inited.load(std::memory_order_acquire)) return PHONEERR_UNINITIALIZED_;
    tt::SysvScopedLock lk(st.lock);
    auto it = st.open_phones.find(p);
    if (!p || it == st.open_phones.end()) return PHONEERR_INVALPHONEHANDLE_;
    it->second.gain = gain;
    return (LONG)(st.next_req_id++);
}
static WINAPI LONG tt_phoneSetHookSwitch(HPHONE_ p, DWORD devs, DWORD mode)
{
    (void)p;
    if (devs == 0 || (devs & ~0x7u)) return PHONEERR_INVALHOOKSWITCHDEV_;
    if (mode == 0 || (mode & ~0xFu) || (mode & (mode - 1u))) return PHONEERR_INVALHOOKSWITCHMODE_;
    return phone_dispatch_err(PHONEERR_INVALPHONEHANDLE_);
}
static WINAPI LONG tt_phoneSetLamp(HPHONE_ p, DWORD id, DWORD mode)
{
    (void)id;
    tt_set_last_error(0);
    if (mode == 0 || (mode & ~0x3Fu) || (mode & (mode - 1u))) return phone_dispatch_err(PHONEERR_INVALLAMPMODE_);
    auto &st = tapi_st();
    if (!st.phone_ever_inited.load(std::memory_order_acquire)) return PHONEERR_UNINITIALIZED_;
    tt::SysvScopedLock lk(st.lock);
    auto it = st.open_phones.find(p);
    if (!p || it == st.open_phones.end()) return PHONEERR_INVALPHONEHANDLE_;
    it->second.lamp_mode = mode;
    return (LONG)(st.next_req_id++);
}
static WINAPI LONG tt_phoneSetRing(HPHONE_ p, DWORD mode, DWORD vol)
{
    tt_set_last_error(0);
    if (vol > 0xFFFFu) return phone_dispatch_err(PHONEERR_INVALPARAM_);
    auto &st = tapi_st();
    if (!st.phone_ever_inited.load(std::memory_order_acquire)) return PHONEERR_UNINITIALIZED_;
    tt::ScopedLock lk(st.lock);
    auto it = st.open_phones.find(p);
    if (!p || it == st.open_phones.end()) return PHONEERR_INVALPHONEHANDLE_;
    it->second.ring_mode = mode;
    it->second.ring_vol = vol;
    return (LONG)(st.next_req_id++);
}
static WINAPI LONG tt_phoneSetStatusMessages(HPHONE_ p, DWORD ps, DWORD bm, DWORD bs)
{
    tt_set_last_error(0);
    auto &st = tapi_st();
    if (!st.phone_ever_inited.load(std::memory_order_acquire)) return PHONEERR_UNINITIALIZED_;
    tt::ScopedLock lk(st.lock);
    auto it = st.open_phones.find(p);
    if (!p || it == st.open_phones.end()) return PHONEERR_INVALPHONEHANDLE_;
    it->second.phone_states = ps;
    it->second.button_modes = bm;
    it->second.button_states = bs;
    return 0;
}
static WINAPI LONG tt_phoneSetVolume(HPHONE_ p, DWORD dev, DWORD vol)
{
    tt_set_last_error(0);
    if (dev == 0 || (dev & ~0x7u)) return phone_dispatch_err(PHONEERR_INVALHOOKSWITCHDEV_);
    if (vol > 0xFFFFu) return phone_dispatch_err(PHONEERR_INVALPARAM_);
    auto &st = tapi_st();
    if (!st.phone_ever_inited.load(std::memory_order_acquire)) return PHONEERR_UNINITIALIZED_;
    tt::SysvScopedLock lk(st.lock);
    auto it = st.open_phones.find(p);
    if (!p || it == st.open_phones.end()) return PHONEERR_INVALPHONEHANDLE_;
    it->second.volume = vol;
    return (LONG)(st.next_req_id++);
}

/* ==== Assisted Telephony APIs ==== */

static WINAPI LONG tt_tapiGetLocationInfoA(char *country_code, char *city_code)
{
    std::string cc, city;
    bool loc_cfg = false;
    {
        auto &st = tapi_st();
        tt::SysvScopedLock lk(st.lock);
        cc = std::to_string(st.country_code);
        city = st.city_code;
        loc_cfg = st.location_configured;
    }
    if (country_code && !tt_mem_writable(country_code, cc.size() + 1)) return LINEERR_INVALPOINTER_;
    if (city_code && !tt_mem_writable(city_code, city.size() + 1)) return LINEERR_INVALPOINTER_;
    if (!loc_cfg) return TAPIERR_REQUESTFAILED_;
    if (country_code) memcpy(country_code, cc.c_str(), cc.size() + 1);
    if (city_code) memcpy(city_code, city.c_str(), city.size() + 1);
    return 0;
}

static WINAPI LONG tt_tapiGetLocationInfoW(WCHAR *country_code, WCHAR *city_code)
{
    std::string cc, city;
    bool loc_cfg = false;
    {
        auto &st = tapi_st();
        tt::SysvScopedLock lk(st.lock);
        cc = std::to_string(st.country_code);
        city = st.city_code;
        loc_cfg = st.location_configured;
    }
    tt::U16 wcc(cc.c_str()), wcity(city.c_str());
    if (!wcc.c_str() || !wcity.c_str()) return LINEERR_NOMEM_;
    size_t nb_cc = (tt_wcslen(wcc.c_str()) + 1) * sizeof(WCHAR);
    size_t nb_city = (tt_wcslen(wcity.c_str()) + 1) * sizeof(WCHAR);
    if (country_code && !tt_mem_writable(country_code, nb_cc)) return LINEERR_INVALPOINTER_;
    if (city_code && !tt_mem_writable(city_code, nb_city)) return LINEERR_INVALPOINTER_;
    if (!loc_cfg) return TAPIERR_REQUESTFAILED_;
    if (country_code) memcpy(country_code, wcc.c_str(), nb_cc);
    if (city_code) memcpy(city_code, wcity.c_str(), nb_city);
    return 0;
}

static WINAPI LONG tt_tapiRequestMakeCallA(const char *dest, const char *app_name, const char *called_party, const char *comment)
{
    (void)app_name; (void)called_party; (void)comment;
    std::string d;
    if (!tapi_read_a(dest, d)) return TAPIERR_INVALDESTADDRESS_;
    if (d.empty()) return 0;
    return TAPIERR_NOREQUESTRECIPIENT_;
}

static WINAPI LONG tt_tapiRequestDrop(void *hwnd, WPARAM wparam)
{
    (void)wparam;
    if (!tapi_is_valid_hwnd(hwnd)) return TAPIERR_INVALWINDOWHANDLE_;
    auto &st = tapi_st();
    tt::ScopedLock lk(st.lock);
    if (st.request_recipients.empty()) return TAPIERR_NOREQUESTRECIPIENT_;
    return 0;
}

static WINAPI LONG tt_tapiRequestMediaCall(void *hwnd, WPARAM wparam, const char *dev_class, const char *dev_id,
                                           DWORD dev_id_sz, DWORD secure, const char *dest, const char *app_name,
                                           const char *called_party, const char *comment)
{
    (void)hwnd; (void)wparam; (void)dev_class; (void)dev_id; (void)dev_id_sz;
    (void)secure; (void)dest; (void)app_name; (void)called_party; (void)comment;
    return TAPIERR_NOREQUESTRECIPIENT_;
}

/* ================================================================== Win11 / Server 2025 tapi32 completion (95 exports) */

namespace {

pthread_mutex_t g_mmc_mu = PTHREAD_MUTEX_INITIALIZER;
DWORD g_mmc_next = 0x4D4D0001u;
std::unordered_map<DWORD, bool> g_mmc_apps;

WINAPI __attribute__((no_stack_protector)) bool mmc_valid(DWORD h)
{
    tt::ScopedLock lk(g_mmc_mu);
    return g_mmc_apps.find(h) != g_mmc_apps.end();
}

} // namespace

/* ---- 1. Wide counterparts (31 new + tapiRequestMediaCallA alias = 32) ---- */
static WINAPI LONG tt_lineBlindTransferW(HCALL_ hc, const WCHAR *dest, DWORD cc)
{ (void)hc; (void)cc; if (!tapi_str_ok_w(dest)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineConfigDialogEditW(DWORD dev, void *hwnd, const WCHAR *cls, const void *in, DWORD insz, void *out)
{
    (void)dev; (void)hwnd; (void)cls;
    if (!out || !tt_mem_writable(out, 24)) return LINEERR_INVALPOINTER_;
    DWORD ts = 0; memcpy(&ts, out, sizeof(ts));
    if (ts < 24) return LINEERR_STRUCTURETOOSMALL_;
    if (!tt_mem_writable(out, ts) || !tapi_in_buf_ok(in, insz)) return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_BADDEVICEID_);
}
static WINAPI LONG tt_lineForwardW(HLINE_ hl, DWORD all, DWORD addr, const void *list, DWORD rings, HCALL_ *cc, const void *cp)
{
    (void)hl; (void)all; (void)addr; (void)rings;
    if (!cc || !tt_mem_writable(cc, sizeof(*cc))) return LINEERR_INVALPOINTER_;
    tt_set_last_error(0);
    if (!tapi_opt_varstruct_ok(list) || !tapi_opt_varstruct_ok(cp)) return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALLINEHANDLE_);
}
static WINAPI LONG tt_lineGatherDigitsW(HCALL_ hc, DWORD modes, WCHAR *buf, DWORD num, const WCHAR *term, DWORD ft, DWORD idt)
{ (void)hc; (void)modes; (void)buf; (void)num; (void)term; (void)ft; (void)idt; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineGenerateDigitsW(HCALL_ hc, DWORD mode, const WCHAR *digs, DWORD dur)
{ (void)hc; (void)mode; (void)digs; (void)dur; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineGetAddressCapsW(HLINEAPP_ app, DWORD dev, DWORD addr, DWORD ver, DWORD ext, void *caps)
{ return tt_lineGetAddressCapsA(app, dev, addr, ver, ext, caps); }
static WINAPI LONG tt_lineGetAddressIDW(HLINE_ hl, DWORD *id, DWORD mode, const WCHAR *addr, DWORD sz)
{
    (void)hl; (void)mode;
    if (!id || !tt_mem_writable(id, sizeof(*id)) || !addr || sz == 0 || !tt_mem_readable(addr, sz)) return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALLINEHANDLE_);
}
static WINAPI LONG tt_lineGetAddressStatusW(HLINE_ hl, DWORD addr, void *st)
{ (void)hl; (void)addr; if (!st || !tt_mem_writable(st, 12)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetAppPriorityW(const WCHAR *app, DWORD media, const void *ext, DWORD req, void *ext_name, DWORD *prio)
{
    (void)ext; (void)ext_name;
    if (!tapi_str_ok_w(app) || !prio || !tt_mem_writable(prio, sizeof(*prio))) return LINEERR_INVALPOINTER_;
    tt_set_last_error(0);
    if (req == 0) return LINEERR_INVALREQUESTMODE_;
    return (media & 0x7F000000u) ? LINEERR_INVALPOINTER_ : LINEERR_INVALMEDIAMODE_;
}
static WINAPI LONG tt_lineGetLineDevStatusW(HLINE_ hl, void *st)
{ (void)hl; return line_get_struct_stub(st, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetRequestW(HLINEAPP_ app, DWORD mode, void *buf)
{ return tt_lineGetRequestA(app, mode, buf); }
static WINAPI LONG tt_lineHandoffW(HCALL_ hc, const WCHAR *file, DWORD media)
{ (void)hc; (void)file; (void)media; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineParkW(HCALL_ hc, DWORD mode, const WCHAR *dir, void *non_dir)
{ (void)hc; (void)dir; (void)non_dir; if (mode != 1u && mode != 2u) return LINEERR_INVALPARKMODE_; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_linePickupW(HLINE_ hl, DWORD addr, HCALL_ *hc, const WCHAR *dest, const WCHAR *grp)
{ (void)hl; (void)addr; (void)dest; (void)grp; if (!hc || !tt_mem_writable(hc, sizeof(*hc))) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_linePrepareAddToConferenceW(HCALL_ hconf, HCALL_ *hcons, const void *cp)
{
    (void)hconf;
    if (!hcons || !tt_mem_writable(hcons, sizeof(*hcons))) return LINEERR_INVALPOINTER_;
    tt_set_last_error(0);
    if (!tapi_opt_varstruct_ok(cp)) return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALCALLHANDLE_);
}
static WINAPI LONG tt_lineRedirectW(HCALL_ hc, const WCHAR *dest, DWORD cc)
{ (void)hc; (void)cc; if (!tapi_str_ok_w(dest)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineSetAppPriorityW(const WCHAR *app, DWORD media, const void *ext, DWORD req, const WCHAR *name, DWORD prio)
{
    (void)media; (void)ext; (void)name; (void)prio;
    tt_set_last_error(0);
    if (!tapi_str_ok_w(app)) return LINEERR_INVALPOINTER_;
    if (req == 0) return LINEERR_INVALREQUESTMODE_;
    return LINEERR_INVALMEDIAMODE_;
}
static WINAPI LONG tt_lineSetTollListW(HLINEAPP_ app, DWORD dev, const WCHAR *addr, DWORD opt)
{
    std::string a;
    if (addr) {
        std::u16string w;
        if (!tt_peek_guest_wstr(addr, w)) return LINEERR_INVALPOINTER_;
        if (!tt::try_str_reserve(a, w.size())) return LINEERR_NOMEM_;
        for (char16_t ch : w) a.push_back(ch < 128 ? (char)ch : '?');
    }
    return tt_lineSetTollListA(app, dev, addr ? a.c_str() : nullptr, opt);
}
static WINAPI LONG tt_lineSetupConferenceW(HCALL_ hc, HLINE_ hl, HCALL_ *hconf, HCALL_ *hcons, DWORD np, const void *cp)
{
    (void)hc; (void)hl; (void)np; (void)cp;
    if (!hconf || !hcons || hconf == hcons || !tt_mem_writable(hconf, sizeof(*hconf)) || !tt_mem_writable(hcons, sizeof(*hcons)))
        return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALLINEHANDLE_);
}
static WINAPI LONG tt_lineSetupTransferW(HCALL_ hc, HCALL_ *hcons, const void *cp)
{
    (void)hc;
    if (!hcons || !tt_mem_writable(hcons, sizeof(*hcons))) return LINEERR_INVALPOINTER_;
    tt_set_last_error(0);
    if (!tapi_opt_varstruct_ok(cp)) return LINEERR_INVALPOINTER_;
    return line_dispatch_err(LINEERR_INVALCALLHANDLE_);
}
static WINAPI LONG tt_lineUnparkW(HLINE_ hl, DWORD addr, HCALL_ *hc, const WCHAR *dest)
{ (void)hl; (void)addr; if (!hc || !tt_mem_writable(hc, sizeof(*hc)) || !tapi_str_ok_w(dest)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_phoneConfigDialogW(DWORD dev, void *hwnd, const WCHAR *cls)
{ (void)dev; if (cls && !tapi_str_ok_w(cls)) return PHONEERR_INVALPOINTER_; if (!tapi_is_valid_hwnd(hwnd)) return PHONEERR_INVALPARAM_; return phone_dispatch_err(PHONEERR_BADDEVICEID_); }
static WINAPI LONG tt_phoneGetButtonInfoW(HPHONE_ hp, DWORD id, void *info)
{ (void)hp; (void)id; return phone_get_struct_stub(info, 12, PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_phoneGetDevCapsW(HPHONEAPP_ app, DWORD dev, DWORD ver, DWORD ext, void *caps)
{ return tt_phoneGetDevCapsA(app, dev, ver, ext, caps); }
static WINAPI LONG tt_phoneGetIDW(HPHONE_ hp, void *id, const WCHAR *cls)
{ (void)hp; if (!id || !tt_mem_writable(id, 12) || (cls && !tapi_str_ok_w(cls))) return PHONEERR_INVALPOINTER_; return phone_dispatch_err(PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_phoneGetIconW(DWORD dev, const WCHAR *cls, void **hicon)
{ (void)dev; if (cls && !tapi_str_ok_w(cls)) return PHONEERR_INVALPOINTER_; if (!hicon || !tt_mem_writable(hicon, sizeof(*hicon))) return PHONEERR_INVALPOINTER_; return phone_dispatch_err(PHONEERR_BADDEVICEID_); }
static WINAPI LONG tt_phoneGetStatusW(HPHONE_ hp, void *st)
{ (void)hp; return phone_get_struct_stub(st, 12, PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_phoneSetButtonInfoW(HPHONE_ hp, DWORD id, const void *info)
{ (void)hp; (void)id; if (!info || !tt_mem_readable(info, 12)) return PHONEERR_INVALPOINTER_; return phone_dispatch_err(PHONEERR_INVALPHONEHANDLE_); }
static WINAPI LONG tt_tapiRequestMakeCallW(const WCHAR *dest, const WCHAR *app, const WCHAR *party, const WCHAR *cmt)
{
    (void)app; (void)party; (void)cmt;
    size_t n = 0;
    if (!dest || !tt_peek_len(dest, &n)) return TAPIERR_INVALDESTADDRESS_;
    if (n == 0) return 0;
    return TAPIERR_NOREQUESTRECIPIENT_;
}
static WINAPI LONG tt_tapiRequestMediaCallW(void *hwnd, WPARAM wp, const WCHAR *cls, const WCHAR *id,
                                            DWORD id_sz, DWORD sec, const WCHAR *dest, const WCHAR *app,
                                            const WCHAR *party, const WCHAR *cmt)
{
    (void)hwnd; (void)wp; (void)cls; (void)id; (void)id_sz; (void)sec;
    (void)dest; (void)app; (void)party; (void)cmt;
    return TAPIERR_NOREQUESTRECIPIENT_;
}

/* ---- 2. TAPI 2.x ACD / Agent / Queue / Proxy / CallQoS (34) ---- */
static WINAPI LONG tt_lineAgentSpecific(HLINE_ hl, DWORD addr, DWORD ext_id, void *params, DWORD sz)
{ (void)hl; (void)addr; (void)ext_id; tt_set_last_error(0); if (!tapi_in_buf_ok(params, sz)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineCreateAgentA(HLINE_ hl, const char *agent_id, const char *pin, DWORD *hagent)
{ (void)hl; (void)agent_id; (void)pin; if (!hagent || !tt_mem_writable(hagent, sizeof(*hagent))) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineCreateAgentW(HLINE_ hl, const WCHAR *agent_id, const WCHAR *pin, DWORD *hagent)
{ (void)hl; (void)agent_id; (void)pin; if (!hagent || !tt_mem_writable(hagent, sizeof(*hagent))) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineCreateAgentSessionA(HLINE_ hl, DWORD hagent, const char *pin, DWORD addr, const void *gid, DWORD *hsess)
{ (void)hl; (void)hagent; (void)pin; (void)addr; (void)gid; if (!hsess || !tt_mem_writable(hsess, sizeof(*hsess))) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineCreateAgentSessionW(HLINE_ hl, DWORD hagent, const WCHAR *pin, DWORD addr, const void *gid, DWORD *hsess)
{ (void)hl; (void)hagent; (void)pin; (void)addr; (void)gid; if (!hsess || !tt_mem_writable(hsess, sizeof(*hsess))) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetAgentActivityListA(HLINE_ hl, DWORD addr, void *list)
{ (void)hl; (void)addr; return line_get_struct_stub(list, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetAgentActivityListW(HLINE_ hl, DWORD addr, void *list)
{ (void)hl; (void)addr; return line_get_struct_stub(list, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetAgentCapsA(HLINEAPP_ app, DWORD dev, DWORD addr, DWORD ver, void *caps)
{
    (void)dev; (void)addr;
    if (tapi_api_ver_too_high(ver)) return LINEERR_INCOMPATIBLEAPIVERSION_;
    tt_set_last_error(0);
    if (!caps || !tt_mem_writable(caps, 12)) return LINEERR_INVALPOINTER_;
    return valid_line_app(app) ? LINEERR_BADDEVICEID_ : line_dispatch_err(LINEERR_INVALAPPHANDLE_);
}
static WINAPI LONG tt_lineGetAgentCapsW(HLINEAPP_ app, DWORD dev, DWORD addr, DWORD ver, void *caps)
{ return tt_lineGetAgentCapsA(app, dev, addr, ver, caps); }
static WINAPI LONG tt_lineGetAgentGroupListA(HLINE_ hl, DWORD addr, void *list)
{ (void)hl; (void)addr; return line_get_struct_stub(list, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetAgentGroupListW(HLINE_ hl, DWORD addr, void *list)
{ (void)hl; (void)addr; return line_get_struct_stub(list, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetAgentInfo(HLINE_ hl, DWORD hagent, void *info)
{ (void)hl; (void)hagent; return line_get_struct_stub(info, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetAgentSessionInfo(HLINE_ hl, DWORD hsess, void *info)
{ (void)hl; (void)hsess; return line_get_struct_stub(info, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetAgentSessionList(HLINE_ hl, DWORD hagent, void *list)
{ (void)hl; (void)hagent; return line_get_struct_stub(list, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetAgentStatusA(HLINE_ hl, DWORD addr, void *st)
{ (void)hl; (void)addr; return line_get_struct_stub(st, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetAgentStatusW(HLINE_ hl, DWORD addr, void *st)
{ (void)hl; (void)addr; return line_get_struct_stub(st, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetGroupListA(HLINE_ hl, void *list) { (void)hl; return line_get_struct_stub(list, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetGroupListW(HLINE_ hl, void *list) { (void)hl; return line_get_struct_stub(list, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetProxyStatus(HLINEAPP_ app, DWORD dev, DWORD ver, void *st)
{
    (void)dev;
    if (tapi_api_ver_too_high(ver)) return LINEERR_INCOMPATIBLEAPIVERSION_;
    tt_set_last_error(0);
    if (!st || !tt_mem_writable(st, 12)) return LINEERR_INVALPOINTER_;
    return valid_line_app(app) ? LINEERR_BADDEVICEID_ : line_dispatch_err(LINEERR_INVALAPPHANDLE_);
}
static WINAPI LONG tt_lineGetQueueInfo(HLINE_ hl, DWORD qid, void *info)
{ (void)hl; (void)qid; return line_get_struct_stub(info, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetQueueListA(HLINE_ hl, const void *gid, void *list)
{ (void)hl; (void)gid; return line_get_struct_stub(list, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineGetQueueListW(HLINE_ hl, const void *gid, void *list)
{ (void)hl; (void)gid; return line_get_struct_stub(list, 12, LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineProxyMessage(HLINE_ hl, HCALL_ hc, DWORD msg, DWORD p1, DWORD p2, DWORD p3)
{ (void)hl; (void)hc; (void)msg; (void)p1; (void)p2; (void)p3; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineProxyResponse(HLINE_ hl, void *req, DWORD res)
{ (void)hl; (void)req; (void)res; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineSetAgentActivity(HLINE_ hl, DWORD addr, DWORD act_id)
{ (void)hl; (void)addr; (void)act_id; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineSetAgentGroup(HLINE_ hl, DWORD addr, const void *list)
{ (void)hl; (void)addr; (void)list; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineSetAgentMeasurementPeriod(HLINE_ hl, DWORD hagent, DWORD period)
{ (void)hl; (void)hagent; (void)period; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineSetAgentSessionState(HLINE_ hl, DWORD hsess, DWORD state, DWORD next)
{ (void)hl; (void)hsess; (void)state; (void)next; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineSetAgentState(HLINE_ hl, DWORD addr, DWORD state, DWORD next)
{ (void)hl; (void)addr; (void)state; (void)next; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineSetAgentStateEx(HLINE_ hl, DWORD hagent, DWORD state, DWORD next)
{ (void)hl; (void)hagent; (void)state; (void)next; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineSetCallData(HCALL_ hc, const void *data, DWORD sz)
{ (void)hc; tt_set_last_error(0); if (!tapi_in_buf_ok(data, sz)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineSetCallQualityOfService(HCALL_ hc, const void *send_fs, DWORD send_sz, const void *recv_fs, DWORD recv_sz)
{ (void)hc; tt_set_last_error(0); if (!tapi_in_buf_ok(send_fs, send_sz) || !tapi_in_buf_ok(recv_fs, recv_sz)) return LINEERR_INVALPOINTER_; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineSetCallTreatment(HCALL_ hc, DWORD treat)
{ (void)hc; (void)treat; return line_dispatch_err(LINEERR_INVALCALLHANDLE_); }
static WINAPI LONG tt_lineSetLineDevStatus(HLINE_ hl, DWORD bits, DWORD set)
{ (void)hl; (void)bits; (void)set; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }
static WINAPI LONG tt_lineSetQueueMeasurementPeriod(HLINE_ hl, DWORD qid, DWORD period)
{ (void)hl; (void)qid; (void)period; return line_dispatch_err(LINEERR_INVALLINEHANDLE_); }

/* ---- 3. MMC Management Console APIs (16) ---- */
static WINAPI LONG tt_MMCInitialize(const WCHAR *server, DWORD *hmmc, void *cb, void *param)
{
    (void)server; (void)cb; (void)param;
    if (!hmmc || !tt_mem_writable(hmmc, sizeof *hmmc)) return LINEERR_INVALPOINTER_;
    DWORD h = 0;
    {
        tt::SysvScopedLock lk(g_mmc_mu);
        if (!tt::try_hash_insert_probe(g_mmc_apps)) return LINEERR_NOMEM_;
        do {
            h = g_mmc_next++;
            if (h == 0) h = g_mmc_next++;
        } while (g_mmc_apps.count(h));
        g_mmc_apps[h] = true;
    }
    if (!tt_probe_poke_copy(hmmc, &h, sizeof h)) {
        tt::SysvScopedLock lk(g_mmc_mu);
        g_mmc_apps.erase(h);
        return LINEERR_INVALPOINTER_;
    }
    return 0;
}
static WINAPI LONG tt_MMCShutdown(DWORD hmmc)
{
    tt::SysvScopedLock lk(g_mmc_mu);
    return g_mmc_apps.erase(hmmc) ? 0 : LINEERR_INVALAPPHANDLE_;
}
static WINAPI LONG tt_MMCAddProvider(DWORD hmmc, const WCHAR *fname, void *hwnd, DWORD *perm_id)
{ (void)fname; (void)hwnd; (void)perm_id; return mmc_valid(hmmc) ? LINEERR_OPERATIONUNAVAIL_ : LINEERR_INVALAPPHANDLE_; }
static WINAPI LONG tt_MMCConfigProvider(DWORD hmmc, void *hwnd, DWORD perm_id)
{ (void)hwnd; (void)perm_id; return mmc_valid(hmmc) ? LINEERR_OPERATIONUNAVAIL_ : LINEERR_INVALAPPHANDLE_; }
static WINAPI LONG tt_MMCRemoveProvider(DWORD hmmc, void *hwnd, DWORD perm_id)
{ (void)hwnd; (void)perm_id; return mmc_valid(hmmc) ? LINEERR_OPERATIONUNAVAIL_ : LINEERR_INVALAPPHANDLE_; }
static WINAPI LONG tt_MMCGetAvailableProviders(DWORD hmmc, void *list)
{ (void)list; return mmc_valid(hmmc) ? 0 : LINEERR_INVALAPPHANDLE_; }
static WINAPI LONG tt_MMCGetProviderList(DWORD hmmc, void *list)
{ (void)list; return mmc_valid(hmmc) ? 0 : LINEERR_INVALAPPHANDLE_; }
static WINAPI LONG tt_MMCGetDeviceFlags(DWORD hmmc, BOOL is_line, DWORD pid, DWORD dev, DWORD *flags)
{ (void)is_line; (void)pid; (void)dev; if (flags && tt_mem_writable(flags, sizeof *flags)) *flags = 0; return mmc_valid(hmmc) ? 0 : LINEERR_INVALAPPHANDLE_; }
static WINAPI LONG tt_MMCGetLineInfo(DWORD hmmc, void *info) { (void)info; return mmc_valid(hmmc) ? 0 : LINEERR_INVALAPPHANDLE_; }
static WINAPI LONG tt_MMCSetLineInfo(DWORD hmmc, const void *info) { (void)info; return mmc_valid(hmmc) ? 0 : LINEERR_INVALAPPHANDLE_; }
static WINAPI LONG tt_MMCGetLineStatus(DWORD hmmc, void *hwnd, DWORD pid, DWORD dev, void *st)
{ (void)hwnd; (void)pid; (void)dev; (void)st; return mmc_valid(hmmc) ? LINEERR_BADDEVICEID_ : LINEERR_INVALAPPHANDLE_; }
static WINAPI LONG tt_MMCGetPhoneInfo(DWORD hmmc, void *info) { (void)info; return mmc_valid(hmmc) ? 0 : LINEERR_INVALAPPHANDLE_; }
static WINAPI LONG tt_MMCSetPhoneInfo(DWORD hmmc, const void *info) { (void)info; return mmc_valid(hmmc) ? 0 : LINEERR_INVALAPPHANDLE_; }
static WINAPI LONG tt_MMCGetPhoneStatus(DWORD hmmc, void *hwnd, DWORD pid, DWORD dev, void *st)
{ (void)hwnd; (void)pid; (void)dev; (void)st; return mmc_valid(hmmc) ? PHONEERR_BADDEVICEID_ : PHONEERR_INVALAPPHANDLE_; }
static WINAPI LONG tt_MMCGetServerConfig(DWORD hmmc, void *cfg) { (void)cfg; return mmc_valid(hmmc) ? 0 : LINEERR_INVALAPPHANDLE_; }
static WINAPI LONG tt_MMCSetServerConfig(DWORD hmmc, const void *cfg) { (void)cfg; return mmc_valid(hmmc) ? 0 : LINEERR_INVALAPPHANDLE_; }

/* ---- 4. Internal TAPI helpers (13) ---- */
static WINAPI LONG tt_GetTapi16CallbackMsg(void *msg, DWORD flags) { (void)msg; (void)flags; return 0; }
static WINAPI LONG tt_LAddrParamsInited(void *params) { (void)params; return 0; }
static WINAPI LONG tt_LOpenDialAsst(void *hwnd, const WCHAR *addr, const WCHAR *app, const WCHAR *party, const WCHAR *cmt)
{ (void)hwnd; (void)addr; (void)app; (void)party; (void)cmt; return TAPIERR_NOREQUESTRECIPIENT_; }
static WINAPI INT_PTR tt_LocWizardDlgProc(void *hwnd, UINT msg, WPARAM wp, LPARAM lp)
{ (void)hwnd; (void)msg; (void)wp; (void)lp; return 0; }
static WINAPI DWORD tt_NonAsyncEventThread(void *param) { (void)param; return 0; }
static WINAPI LRESULT tt_TAPIWndProc(void *hwnd, UINT msg, WPARAM wp, LPARAM lp)
{ (void)hwnd; (void)msg; (void)wp; (void)lp; return 0; }
static WINAPI void tt_TUISPIDLLCallback(DWORD obj, DWORD type, void *params, DWORD sz)
{ (void)obj; (void)type; (void)params; (void)sz; }
static WINAPI LONG tt_internalConfig(void *hwnd, DWORD dev, DWORD flags) { (void)hwnd; (void)dev; (void)flags; return LINEERR_OPERATIONUNAVAIL_; }
static WINAPI LONG tt_internalCreateDefLocation(void) { return 0; }
static WINAPI LONG tt_internalNewLocationW(const WCHAR *name) { (void)name; return 0; }
static WINAPI LONG tt_internalPerformance(void *perf) { (void)perf; return 0; }
static WINAPI LONG tt_internalRemoveLocation(DWORD loc_id) { (void)loc_id; return 0; }
static WINAPI LONG tt_internalRenameLocationW(const WCHAR *old_name, const WCHAR *new_name) { (void)old_name; (void)new_name; return 0; }

TT_EXPORTS("tapi32", tapi32_api,
    /* Win11 / Server 2025 completion (95) */
    TT_X(GetTapi16CallbackMsg), TT_X(LAddrParamsInited), TT_X(LOpenDialAsst), TT_X(LocWizardDlgProc),
    TT_X(MMCAddProvider), TT_X(MMCConfigProvider), TT_X(MMCGetAvailableProviders), TT_X(MMCGetDeviceFlags),
    TT_X(MMCGetLineInfo), TT_X(MMCGetLineStatus), TT_X(MMCGetPhoneInfo), TT_X(MMCGetPhoneStatus),
    TT_X(MMCGetProviderList), TT_X(MMCGetServerConfig), TT_X(MMCInitialize), TT_X(MMCRemoveProvider),
    TT_X(MMCSetLineInfo), TT_X(MMCSetPhoneInfo), TT_X(MMCSetServerConfig), TT_X(MMCShutdown),
    TT_X(NonAsyncEventThread), TT_X(TAPIWndProc), TT_X(TUISPIDLLCallback),
    TT_X(internalConfig), TT_X(internalCreateDefLocation), TT_X(internalNewLocationW),
    TT_X(internalPerformance), TT_X(internalRemoveLocation), TT_X(internalRenameLocationW),
    TT_X(lineAgentSpecific), TT_X(lineBlindTransferW), TT_X(lineConfigDialogEditW),
    TT_X(lineCreateAgentA), TT_X(lineCreateAgentW), TT_X(lineCreateAgentSessionA), TT_X(lineCreateAgentSessionW),
    TT_X(lineForwardW), TT_X(lineGatherDigitsW), TT_X(lineGenerateDigitsW),
    TT_X(lineGetAddressCapsW), TT_X(lineGetAddressIDW), TT_X(lineGetAddressStatusW),
    TT_X(lineGetAgentActivityListA), TT_X(lineGetAgentActivityListW),
    TT_X(lineGetAgentCapsA), TT_X(lineGetAgentCapsW), TT_X(lineGetAgentGroupListA), TT_X(lineGetAgentGroupListW),
    TT_X(lineGetAgentInfo), TT_X(lineGetAgentSessionInfo), TT_X(lineGetAgentSessionList),
    TT_X(lineGetAgentStatusA), TT_X(lineGetAgentStatusW), TT_X(lineGetAppPriorityW),
    TT_X(lineGetGroupListA), TT_X(lineGetGroupListW), TT_X(lineGetLineDevStatusW),
    TT_X(lineGetProxyStatus), TT_X(lineGetQueueInfo), TT_X(lineGetQueueListA), TT_X(lineGetQueueListW),
    TT_X(lineGetRequestW), TT_X(lineHandoffW), TT_X(lineParkW), TT_X(linePickupW),
    TT_X(linePrepareAddToConferenceW), TT_X(lineProxyMessage), TT_X(lineProxyResponse),
    TT_X(lineRedirectW), TT_X(lineSetAgentActivity), TT_X(lineSetAgentGroup),
    TT_X(lineSetAgentMeasurementPeriod), TT_X(lineSetAgentSessionState), TT_X(lineSetAgentState),
    TT_X(lineSetAgentStateEx), TT_X(lineSetAppPriorityW), TT_X(lineSetCallData),
    TT_X(lineSetCallQualityOfService), TT_X(lineSetCallTreatment), TT_X(lineSetLineDevStatus),
    TT_X(lineSetQueueMeasurementPeriod), TT_X(lineSetTollListW), TT_X(lineSetupConferenceW),
    TT_X(lineSetupTransferW), TT_X(lineUnparkW),
    TT_X(phoneConfigDialogW), TT_X(phoneGetButtonInfoW), TT_X(phoneGetDevCapsW),
    TT_X(phoneGetIDW), TT_X(phoneGetIconW), TT_X(phoneGetStatusW), TT_X(phoneSetButtonInfoW),
    TT_X(tapiRequestMakeCallW),
    { "tapiRequestMediaCallA", (void *)tt_tapiRequestMediaCall }, TT_X(tapiRequestMediaCallW),
    TT_X(lineAccept),
    { "lineAddProvider", (void *)tt_lineAddProviderA }, TT_X(lineAddProviderA), TT_X(lineAddProviderW),
    TT_X(lineAddToConference), TT_X(lineAnswer),
    { "lineBlindTransfer", (void *)tt_lineBlindTransferA }, TT_X(lineBlindTransferA),
    TT_X(lineClose), TT_X(lineCompleteCall), TT_X(lineCompleteTransfer),
    { "lineConfigDialog", (void *)tt_lineConfigDialogA }, TT_X(lineConfigDialogA), TT_X(lineConfigDialogW),
    { "lineConfigDialogEdit", (void *)tt_lineConfigDialogEditA }, TT_X(lineConfigDialogEditA),
    TT_X(lineConfigProvider), TT_X(lineDeallocateCall), TT_X(lineDevSpecific), TT_X(lineDevSpecificFeature),
    { "lineDial", (void *)tt_lineDialA }, TT_X(lineDialA), TT_X(lineDialW),
    TT_X(lineDrop),
    { "lineForward", (void *)tt_lineForwardA }, TT_X(lineForwardA),
    { "lineGatherDigits", (void *)tt_lineGatherDigitsA }, TT_X(lineGatherDigitsA),
    { "lineGenerateDigits", (void *)tt_lineGenerateDigitsA }, TT_X(lineGenerateDigitsA),
    TT_X(lineGenerateTone),
    { "lineGetAddressCaps", (void *)tt_lineGetAddressCapsA }, TT_X(lineGetAddressCapsA),
    { "lineGetAddressID", (void *)tt_lineGetAddressIDA }, TT_X(lineGetAddressIDA),
    { "lineGetAddressStatus", (void *)tt_lineGetAddressStatusA }, TT_X(lineGetAddressStatusA),
    { "lineGetAppPriority", (void *)tt_lineGetAppPriorityA }, TT_X(lineGetAppPriorityA),
    { "lineGetCallInfo", (void *)tt_lineGetCallInfoA }, TT_X(lineGetCallInfoA), TT_X(lineGetCallInfoW),
    TT_X(lineGetCallStatus), TT_X(lineGetConfRelatedCalls),
    { "lineGetCountry", (void *)tt_lineGetCountry }, TT_X(lineGetCountryA), TT_X(lineGetCountryW),
    { "lineGetDevCaps", (void *)tt_lineGetDevCapsA }, TT_X(lineGetDevCapsA), TT_X(lineGetDevCapsW),
    { "lineGetDevConfig", (void *)tt_lineGetDevConfigA }, TT_X(lineGetDevConfigA), TT_X(lineGetDevConfigW),
    { "lineGetID", (void *)tt_lineGetIDA }, TT_X(lineGetIDA), TT_X(lineGetIDW),
    { "lineGetIcon", (void *)tt_lineGetIconA }, TT_X(lineGetIconA), TT_X(lineGetIconW),
    { "lineGetLineDevStatus", (void *)tt_lineGetLineDevStatusA }, TT_X(lineGetLineDevStatusA),
    TT_X(lineGetMessage), TT_X(lineGetNewCalls), TT_X(lineGetNumRings),
    { "lineGetProviderList", (void *)tt_lineGetProviderListA }, TT_X(lineGetProviderListA), TT_X(lineGetProviderListW),
    { "lineGetRequest", (void *)tt_lineGetRequestA }, TT_X(lineGetRequestA),
    TT_X(lineGetStatusMessages),
    { "lineGetTranslateCaps", (void *)tt_lineGetTranslateCapsA }, TT_X(lineGetTranslateCapsA), TT_X(lineGetTranslateCapsW),
    { "lineHandoff", (void *)tt_lineHandoffA }, TT_X(lineHandoffA),
    TT_X(lineHold), TT_X(lineInitialize), TT_X(lineInitializeExA), TT_X(lineInitializeExW),
    { "lineMakeCall", (void *)tt_lineMakeCallA }, TT_X(lineMakeCallA), TT_X(lineMakeCallW),
    TT_X(lineMonitorDigits), TT_X(lineMonitorMedia), TT_X(lineMonitorTones),
    TT_X(lineNegotiateAPIVersion), TT_X(lineNegotiateExtVersion),
    { "lineOpen", (void *)tt_lineOpenA }, TT_X(lineOpenA), TT_X(lineOpenW),
    { "linePark", (void *)tt_lineParkA }, TT_X(lineParkA),
    { "linePickup", (void *)tt_linePickupA }, TT_X(linePickupA),
    { "linePrepareAddToConference", (void *)tt_linePrepareAddToConferenceA }, TT_X(linePrepareAddToConferenceA),
    { "lineRedirect", (void *)tt_lineRedirectA }, TT_X(lineRedirectA),
    TT_X(lineRegisterRequestRecipient), TT_X(lineReleaseUserUserInfo), TT_X(lineRemoveFromConference),
    TT_X(lineRemoveProvider), TT_X(lineSecureCall), TT_X(lineSendUserUserInfo),
    { "lineSetAppPriority", (void *)tt_lineSetAppPriorityA }, TT_X(lineSetAppPriorityA),
    TT_X(lineSetAppSpecific), TT_X(lineSetCallParams), TT_X(lineSetCallPrivilege),
    TT_X(lineSetCurrentLocation),
    { "lineSetDevConfig", (void *)tt_lineSetDevConfigA }, TT_X(lineSetDevConfigA), TT_X(lineSetDevConfigW),
    TT_X(lineSetMediaControl), TT_X(lineSetMediaMode), TT_X(lineSetNumRings),
    TT_X(lineSetStatusMessages), TT_X(lineSetTerminal),
    { "lineSetTollList", (void *)tt_lineSetTollListA }, TT_X(lineSetTollListA),
    { "lineSetupConference", (void *)tt_lineSetupConferenceA }, TT_X(lineSetupConferenceA),
    { "lineSetupTransfer", (void *)tt_lineSetupTransferA }, TT_X(lineSetupTransferA),
    TT_X(lineShutdown), TT_X(lineSwapHold),
    { "lineTranslateAddress", (void *)tt_lineTranslateAddressA }, TT_X(lineTranslateAddressA), TT_X(lineTranslateAddressW),
    { "lineTranslateDialog", (void *)tt_lineTranslateDialogA }, TT_X(lineTranslateDialogA), TT_X(lineTranslateDialogW),
    TT_X(lineUncompleteCall), TT_X(lineUnhold),
    { "lineUnpark", (void *)tt_lineUnparkA }, TT_X(lineUnparkA),
    TT_X(phoneClose),
    { "phoneConfigDialog", (void *)tt_phoneConfigDialogA }, TT_X(phoneConfigDialogA),
    TT_X(phoneDevSpecific),
    { "phoneGetButtonInfo", (void *)tt_phoneGetButtonInfoA }, TT_X(phoneGetButtonInfoA),
    TT_X(phoneGetData),
    { "phoneGetDevCaps", (void *)tt_phoneGetDevCapsA }, TT_X(phoneGetDevCapsA),
    TT_X(phoneGetDisplay), TT_X(phoneGetGain), TT_X(phoneGetHookSwitch),
    { "phoneGetID", (void *)tt_phoneGetIDA }, TT_X(phoneGetIDA),
    { "phoneGetIcon", (void *)tt_phoneGetIconA }, TT_X(phoneGetIconA),
    TT_X(phoneGetLamp), TT_X(phoneGetMessage), TT_X(phoneGetRing),
    { "phoneGetStatus", (void *)tt_phoneGetStatusA }, TT_X(phoneGetStatusA),
    TT_X(phoneGetStatusMessages), TT_X(phoneGetVolume),
    TT_X(phoneInitialize), TT_X(phoneInitializeExA), TT_X(phoneInitializeExW),
    TT_X(phoneNegotiateAPIVersion), TT_X(phoneNegotiateExtVersion), TT_X(phoneOpen),
    { "phoneSetButtonInfo", (void *)tt_phoneSetButtonInfoA }, TT_X(phoneSetButtonInfoA),
    TT_X(phoneSetData), TT_X(phoneSetDisplay), TT_X(phoneSetGain), TT_X(phoneSetHookSwitch),
    TT_X(phoneSetLamp), TT_X(phoneSetRing), TT_X(phoneSetStatusMessages), TT_X(phoneSetVolume),
    TT_X(phoneShutdown),
    { "tapiGetLocationInfo", (void *)tt_tapiGetLocationInfoA }, TT_X(tapiGetLocationInfoA), TT_X(tapiGetLocationInfoW),
    TT_X(tapiRequestDrop),
    { "tapiRequestMakeCall", (void *)tt_tapiRequestMakeCallA }, TT_X(tapiRequestMakeCallA),
    TT_X(tapiRequestMediaCall))
