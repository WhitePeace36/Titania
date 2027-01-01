#pragma once
/* Internal shared helpers between src/netapi32.cpp and src/netapi32_ext.cpp. */

#include "titania.h"
#include <cstring>
#include <string>
#include <vector>

namespace tt_netapi {

using LPDWORD = DWORD *;
using LPBYTE  = BYTE *;
using PULONG  = ULONG *;

/* LAN Manager / NetAPI status codes */
enum : DWORD {
    NERR_Success_             = 0,
    NERR_BASE_                = 2100,
    NERR_NetNotStarted_       = 2102,
    NERR_UnknownServer_       = 2103,
    NERR_UnknownDevDir_       = 2116,
    NERR_RedirectedPath_      = 2117,
    NERR_DuplicateShare_      = 2118,
    NERR_BufTooSmall_         = 2123,
    NERR_ItemNotFound_        = 2141,
    NERR_CfgCompNotFound_     = 2146,
    NERR_CfgParamNotFound_    = 2147,
    NERR_ServiceNotInstalled_ = 2184,
    NERR_BadServiceName_      = 2185,
    NERR_ServiceCtlTimeout_   = 2186,
    NERR_ServiceNotCtrl_      = 2184,
    NERR_BadUsername_         = 2202,
    NERR_GroupNotFound_       = 2220,
    NERR_UserNotFound_        = 2221,
    NERR_GroupExists_         = 2223,
    NERR_UserExists_          = 2224,
    NERR_UserInGroup_         = 2236,
    NERR_UserNotInGroup_      = 2237,
    NERR_PasswordTooShort_    = 2245,
    NERR_UseNotFound_         = 2250,
    NERR_NameNotFound_        = 2273,
    NERR_AlreadyForwarded_    = 2274,
    NERR_DuplicateName_       = 2276,
    NERR_DeleteLater_         = 2277,
    NERR_NetNameNotFound_     = 2310,
    NERR_DeviceNotShared_     = 2311,
    NERR_ClientNameNotFound_  = 2312,
    NERR_FileIdNotFound_      = 2314,
    NERR_InvalidComputer_     = 2351,
    NERR_DCNotFound_          = 2453,
    NERR_DfsNoSuchVolume_     = 2662,
    NERR_DfsVolumeAlreadyExists_ = 2663,
    NERR_DfsNoSuchShare_      = 2665,
    NERR_DfsNotALeafVolume_   = 2666,
    NERR_DfsInternalError_    = 2690,
    NERR_SetupAlreadyJoined_  = 2691,
    NERR_SetupNotJoined_      = 2692,
    NERR_SetupDomainController_ = 2693,
    APE_AT_ID_NOT_FOUND_      = 3806,

    ERR_BAD_NETPATH_          = 53,
    ERR_DUP_NAME_             = 52,
    ERR_BAD_NET_NAME_         = 67,
    ERR_ALREADY_ASSIGNED_     = 85,
    ERR_INVALID_PASSWORD_     = 86,
    ERR_INVALID_LEVEL_        = 124,
    ERR_NOT_FOUND_            = 1168,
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
constexpr size_t NCBNAMSZ_ = 16;

struct NCB_;
typedef void (WINAPI *ncb_post_t)(NCB_ *);

struct NCB_ {
    UCHAR      ncb_command;
    UCHAR      ncb_retcode;
    UCHAR      ncb_lsn;
    UCHAR      ncb_num;
    LPBYTE     ncb_buffer;
    WORD       ncb_length;
    UCHAR      ncb_callname[NCBNAMSZ_];
    UCHAR      ncb_name[NCBNAMSZ_];
    UCHAR      ncb_rto;
    UCHAR      ncb_sto;
    ncb_post_t ncb_post;
    UCHAR      ncb_lana_num;
    UCHAR      ncb_cmd_cplt;
#if TT_64
    UCHAR      ncb_reserve[18];
#else
    UCHAR      ncb_reserve[10];
#endif
    HANDLE     ncb_event;
};
static_assert(sizeof(NCB_) == (TT_64 ? 96 : 64));

/* Overflow-safe single-buffer flat allocator (NetApiBufferFree-compatible). */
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
inline size_t fit_prefix_count(size_t count, size_t elem_sz, DWORD prefmaxlen, ReserveFn &&reserve_one, FlatBuf &fb_out)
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

/* Shared string & probing helpers (defined in src/netapi32.cpp) */
std::u16string u8_to_u16(const std::string &s);
std::string u16_to_u8(const std::u16string &s);
std::u16string upper_u16(const std::u16string &s);
bool ieq_u16(const std::u16string &a, const std::u16string &b);
bool iless_u16(const std::u16string &a, const std::u16string &b);
bool read_guest_wstr(LPCWSTR p, std::u16string &out, size_t max_chars = SIZE_MAX);
bool read_guest_astr(LPCSTR p, std::string &out, size_t max_chars = SIZE_MAX);
bool probe_guest_wstr(LPCWSTR p, size_t max_chars = SIZE_MAX);
std::u16string local_computer_u16();
std::u16string local_user_u16();
DWORD WINAPI check_local_server(LPCWSTR server);
inline bool is_local_server(LPCWSTR server, DWORD *err_out = nullptr)
{
    if (!server) return true;
    DWORD err = check_local_server(server);
    if (!err) return true;
    if (err_out) *err_out = err;
    return false;
}
bool valid_account_name(const std::u16string &s, size_t max_len);

/* Join / computer-name state accessors (thread-safe, backed by NetState in src/netapi32.cpp) */
void get_join_info(std::u16string &name_out, int &status_out);
void set_join_info(const std::u16string &name, int status);
std::u16string get_primary_computer_name();
void set_primary_computer_name(const std::u16string &name);
std::vector<std::u16string> get_alternate_computer_names();
DWORD add_alternate_computer_name(const std::u16string &name);
DWORD remove_alternate_computer_name(const std::u16string &name);

/* Shared NetApiBuffer & core delegates (defined in src/netapi32.cpp) */
DWORD buf_alloc(DWORD byte_count, LPVOID *buffer);
DWORD buf_free(LPVOID buffer);
DWORD WINAPI server_enum_ex(LPCWSTR servername, DWORD level, LPBYTE *bufptr, DWORD prefmaxlen,
    LPDWORD entriesread, LPDWORD totalentries, DWORD servertype, LPCWSTR domain, LPCWSTR first_name);
UCHAR netbios_call(void *pncb);
DWORD netbios_api_status(DWORD nb_status);   /* NetpNetBiosStatusToApiStatus */
bool  WINAPI dc_ctx_valid(HANDLE ctx);       /* a live DsGetDcOpen context */
void  dc_ctx_close(HANDLE ctx);

/* Shared implementations defined in src/netapi32_ext.cpp, referenced by srvcli/netapi32/netutils */
DWORD name_validate_impl(LPCWSTR name, DWORD name_type, DWORD flags);
DWORD name_canonicalize_impl(LPCWSTR name, LPWSTR outbuf, DWORD outbuf_len, DWORD name_type, DWORD flags);
LONG  name_compare_impl(LPCWSTR name1, LPCWSTR name2, DWORD name_type, DWORD flags);
DWORD path_type_impl(LPCWSTR path, LPDWORD path_type, DWORD flags);
DWORD path_canonicalize_impl(LPCWSTR path, LPWSTR outbuf, DWORD outbuf_len, LPCWSTR prefix, LPDWORD path_type, DWORD flags);
LONG  path_compare_impl(LPCWSTR path1, LPCWSTR path2, DWORD path_type, DWORD flags);
DWORD list_canonicalize_impl(LPCWSTR list, LPCWSTR delimiters, LPWSTR outbuf, DWORD outbuf_len,
    LPDWORD outcount, LPDWORD pathtypes, DWORD pathtypes_len, DWORD flags);
LPCWSTR list_traverse_impl(LPCWSTR *list_ptr, DWORD flags);

} // namespace tt_netapi
