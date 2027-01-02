/*
 * netapi32_ext.cpp: Complete Windows-parity surface for netutils.dll (22/22),
 * wkscli.dll (23/23), and netapi32.dll (300/300 Wine .spec + Windows forwarders).
 *
 * Implements:
 *   - netutils: NetRemoteComputerSupports, NetpIs*NameValid, NetpIsRemote,
 *     NetpwName*, NetpwPath*, NetpwList* (real Windows canonicalization/validation)
 *   - wkscli: NetJoinDomain, NetUnjoinDomain, NetRenameMachineInDomain,
 *     NetValidateName, NetGetJoinableOUs, NetAdd/Remove/Enumerate/SetPrimaryComputerName
 *   - netapi32: DFS (NetDfs*), Config (NetConfig*), Audit/ErrorLog/Alert,
 *     Messaging (NetMessage*), Legacy Services (NetService*), DS/ForestTrust/Subnet,
 *     Netlogon/Browser control, Netp* utilities, and exact-ABI NetRepl/NetRpl/I_Net/NlBinding/Rx*
 */
#include "titania.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/host_clock.h"
#include "util/peek_len.h"
#include "util/str_conv.h"
#include "util/time64.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/sysv_lock.h"
#include "netapi32_internal.h"
#include <algorithm>
#include <cctype>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <vector>

using namespace tt_netapi;

extern int tt_dbg_vsnprintf(char *buf, size_t size, const char *fmt, const void *args);

#define NET_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

namespace {

/* ============================================================================
 * 1. Windows Path & Name Validation / Canonicalization (netutils + netapi32 + srvcli)
 * ============================================================================ */

/* Path ITYPE_* constants (icanon.h) */
constexpr DWORD ITYPE_UNC_               = 0x1000u;
constexpr DWORD ITYPE_UNC_COMPNAME_      = 0x1010u;
constexpr DWORD ITYPE_UNC_WC_            = 0x1040u;
constexpr DWORD ITYPE_UNC_SYS_SEM_       = 0x1100u;
constexpr DWORD ITYPE_UNC_SYS_SHMEM_     = 0x1200u;
constexpr DWORD ITYPE_UNC_SYS_MSLOT_     = 0x1300u;
constexpr DWORD ITYPE_UNC_SYS_PIPE_      = 0x1400u;
constexpr DWORD ITYPE_PATH_RELND_        = 0x2000u;
constexpr DWORD ITYPE_PATH_ABSND_        = 0x2002u;
constexpr DWORD ITYPE_PATH_RELD_         = 0x2004u;
constexpr DWORD ITYPE_PATH_ABSD_         = 0x2006u;
constexpr DWORD ITYPE_DEVICE_DISK_       = 0x4000u;
constexpr DWORD ITYPE_DEVICE_LPT_        = 0x4010u;
constexpr DWORD ITYPE_DEVICE_COM_        = 0x4020u;
constexpr DWORD ITYPE_DEVICE_CON_        = 0x4040u;
constexpr DWORD ITYPE_DEVICE_NUL_        = 0x4050u;
constexpr DWORD ITYPE_WILD_              = 0x0040u;

constexpr DWORD INNL_NO_WILDCARDS_       = 0x0001u;
constexpr DWORD INNL_LM2X_COMPATIBLE_    = 0x80000000u;
constexpr DWORD INLC_INFLAGS_CANONICALIZE_ = 0x00000001u;

/* Remote computer supports flags (lmremutl.h) */
constexpr DWORD SUPPORTS_REMOTE_ADMIN_PROTOCOL_ = 0x00000002u;
constexpr DWORD SUPPORTS_RPC_                   = 0x00000004u;
constexpr DWORD SUPPORTS_SAM_PROTOCOL_          = 0x00000008u;
constexpr DWORD SUPPORTS_UNICODE_               = 0x00000010u;
constexpr DWORD SUPPORTS_LOCAL_                 = 0x00000020u;
constexpr DWORD SUPPORTS_ALL_LOCAL_ = SUPPORTS_REMOTE_ADMIN_PROTOCOL_ | SUPPORTS_RPC_ |
                                      SUPPORTS_SAM_PROTOCOL_ | SUPPORTS_UNICODE_ | SUPPORTS_LOCAL_;

static __attribute__((always_inline)) inline DWORD publish_ext_buf(LPBYTE *bufptr, LPBYTE base,
    LPDWORD count1 = nullptr, DWORD v1 = 0, LPDWORD count2 = nullptr, DWORD v2 = 0,
    DWORD ok_ret = NERR_Success_)
{
    bool ok = true;
    if (count1 && !tt_poke_copy(count1, &v1, sizeof(v1))) ok = false;
    if (ok && count2 && !tt_poke_copy(count2, &v2, sizeof(v2))) ok = false;
    if (ok && !tt_poke_copy(bufptr, &base, sizeof(base))) ok = false;
    if (!ok) {
        if (base) buf_free(base);
        LPBYTE nil = nullptr;
        DWORD zero = 0;
        (void)tt_poke_copy(bufptr, &nil, sizeof(nil));
        if (count1) (void)tt_poke_copy(count1, &zero, sizeof(zero));
        if (count2) (void)tt_poke_copy(count2, &zero, sizeof(zero));
        return ERROR_NOACCESS;
    }
    return ok_ret;
}

static bool has_illegal_net_chars(const std::u16string &s, bool allow_wildcards, bool allow_spaces)
{
    for (char16_t c : s) {
        if (c < 0x20u) return true;
        if (c == '/' || c == '\\' || c == '[' || c == ']' || c == '"' ||
            c == ':' || c == ';' || c == '|' || c == '<' || c == '>' ||
            c == '+' || c == '=' || c == ',')
            return true;
        if (!allow_wildcards && (c == '*' || c == '?')) return true;
        if (!allow_spaces && c == ' ') return true;
    }
    return false;
}

static bool has_illegal_path_chars(const std::u16string &s)
{
    for (char16_t c : s) {
        if (c < 0x20u) return true;
        if (c == '"' || c == '<' || c == '>' || c == '|') return true;
    }
    return false;
}

static bool is_ascii_alpha(char16_t c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static bool is_ascii_digit(char16_t c)
{
    return c >= '0' && c <= '9';
}

static DWORD classify_path_type(const std::u16string &raw, bool *valid_out = nullptr)
{
    if (valid_out) *valid_out = false;
    if (raw.empty()) return 0;

    std::u16string p = raw;
    bool has_wild = false;
    for (char16_t &c : p) {
        if (c == '/') c = '\\';
        if (c == '*' || c == '?') has_wild = true;
    }

    /* Device names: C:, LPT1..LPT9, COM1..COM9, CON, NUL */
    if (p.size() == 2 && is_ascii_alpha(p[0]) && p[1] == ':') {
        if (valid_out) *valid_out = true;
        return ITYPE_DEVICE_DISK_;
    }
    std::u16string up = upper_u16(p);
    if (up == u"CON" || up == u"CON:") { if (valid_out) *valid_out = true; return ITYPE_DEVICE_CON_; }
    if (up == u"NUL" || up == u"NUL:") { if (valid_out) *valid_out = true; return ITYPE_DEVICE_NUL_; }
    if ((up.size() == 4 || (up.size() == 5 && up[4] == ':')) &&
        up.compare(0, 3, u"LPT") == 0 && up[3] >= '1' && up[3] <= '9') {
        if (valid_out) *valid_out = true;
        return ITYPE_DEVICE_LPT_;
    }
    if ((up.size() == 4 || (up.size() == 5 && up[4] == ':')) &&
        up.compare(0, 3, u"COM") == 0 && up[3] >= '1' && up[3] <= '9') {
        if (valid_out) *valid_out = true;
        return ITYPE_DEVICE_COM_;
    }

    /* UNC path: \\server or \\server\share... */
    if (p.size() >= 2 && p[0] == '\\' && p[1] == '\\') {
        if (p.size() == 2 || p[2] == '\\') return 0;
        size_t slash = p.find(u'\\', 2);
        if (slash == std::u16string::npos) {
            std::u16string comp = p.substr(2);
            if (comp.empty() || comp.size() > 255 || has_illegal_net_chars(comp, false, false))
                return 0;
            if (valid_out) *valid_out = true;
            return ITYPE_UNC_COMPNAME_;
        }
        std::u16string comp = p.substr(2, slash - 2);
        if (comp.empty() || comp.size() > 255 || has_illegal_net_chars(comp, false, false))
            return 0;
        size_t rest_start = slash + 1;
        if (rest_start >= p.size()) return 0;
        size_t next_slash = p.find(u'\\', rest_start);
        std::u16string share = (next_slash == std::u16string::npos)
            ? p.substr(rest_start)
            : p.substr(rest_start, next_slash - rest_start);
        if (share.empty() || has_illegal_path_chars(share) || share.find(u':') != std::u16string::npos)
            return 0;
        std::u16string ushare = upper_u16(share);
        DWORD base_type = ITYPE_UNC_;
        if (ushare == u"PIPE") base_type = ITYPE_UNC_SYS_PIPE_;
        else if (ushare == u"MAILSLOT") base_type = ITYPE_UNC_SYS_MSLOT_;
        else if (ushare == u"SEM") base_type = ITYPE_UNC_SYS_SEM_;
        else if (ushare == u"SHAREMEM") base_type = ITYPE_UNC_SYS_SHMEM_;
        if (next_slash != std::u16string::npos) {
            /* Win11 NetpwPathType sets ITYPE_UNC | ITYPE_PATH_RELND (0x3000) while validating subpath */
            std::u16string sub = p.substr(next_slash + 1);
            if (has_illegal_path_chars(sub) || sub.find(u':') != std::u16string::npos)
                return base_type | ITYPE_PATH_RELND_;
        }
        if (valid_out) *valid_out = true;
        return has_wild ? (base_type | ITYPE_UNC_WC_) : base_type;
    }

    /* Drive-prefixed paths: X:\... or X:... */
    if (p.size() >= 2 && is_ascii_alpha(p[0]) && p[1] == ':') {
        DWORD base_type = (p.size() >= 3 && p[2] == '\\') ? ITYPE_PATH_ABSD_ : ITYPE_PATH_RELD_;
        std::u16string rest = p.substr(2);
        if (has_illegal_path_chars(rest) || rest.find(u':') != std::u16string::npos)
            return base_type;
        if (valid_out) *valid_out = true;
        return has_wild ? (base_type | ITYPE_WILD_) : base_type;
    }

    /* Root-relative path: \... */
    if (p[0] == '\\') {
        if (has_illegal_path_chars(p) || p.find(u':') != std::u16string::npos)
            return ITYPE_PATH_ABSND_;
        if (valid_out) *valid_out = true;
        return has_wild ? (ITYPE_PATH_ABSND_ | ITYPE_WILD_) : ITYPE_PATH_ABSND_;
    }

    /* Relative path: classify as ITYPE_PATH_RELND once the first token is valid */
    size_t tok_end = 0;
    while (tok_end < p.size() && p[tok_end] != '\\' && p[tok_end] != ':') tok_end++;
    if (tok_end == 0 || has_illegal_path_chars(p.substr(0, tok_end)))
        return 0;
    if (tok_end < p.size()) {
        std::u16string rest = p.substr(tok_end);
        if (has_illegal_path_chars(rest) || rest.find(u':') != std::u16string::npos)
            return ITYPE_PATH_RELND_;
    }
    if (valid_out) *valid_out = true;
    return has_wild ? (ITYPE_PATH_RELND_ | ITYPE_WILD_) : ITYPE_PATH_RELND_;
}

static bool canonicalize_path_string(const std::u16string &raw, std::u16string &out)
{
    out.clear();
    if (raw.empty() || has_illegal_path_chars(raw)) return false;

    std::u16string p = raw;
    for (char16_t &c : p) if (c == '/') c = '\\';

    std::u16string root;
    size_t idx = 0;
    bool is_abs = false;

    if (p.size() >= 2 && p[0] == '\\' && p[1] == '\\') {
        size_t slash = p.find(u'\\', 2);
        if (slash == std::u16string::npos) {
            std::u16string comp = p.substr(2);
            if (comp.empty() || has_illegal_net_chars(comp, false, false)) return false;
            out = u"\\\\" + comp;
            return true;
        }
        size_t slash2 = p.find(u'\\', slash + 1);
        if (slash2 == std::u16string::npos) {
            root = p;
            idx = p.size();
        } else {
            root = p.substr(0, slash2);
            idx = slash2 + 1;
        }
        is_abs = true;
    } else if (p.size() >= 2 && is_ascii_alpha(p[0]) && p[1] == ':') {
        char16_t drv = (p[0] >= 'a' && p[0] <= 'z') ? (char16_t)(p[0] - 'a' + 'A') : p[0];
        root.push_back(drv);
        root.push_back(u':');
        if (p.size() >= 3 && p[2] == '\\') {
            root.push_back(u'\\');
            idx = 3;
            is_abs = true;
        } else {
            idx = 2;
        }
    } else if (p[0] == '\\') {
        root = u"\\";
        idx = 1;
        is_abs = true;
    }

    std::vector<std::u16string> segs;
    while (idx < p.size()) {
        while (idx < p.size() && p[idx] == '\\') idx++;
        if (idx >= p.size()) break;
        size_t next = p.find(u'\\', idx);
        std::u16string seg = (next == std::u16string::npos) ? p.substr(idx) : p.substr(idx, next - idx);
        idx = (next == std::u16string::npos) ? p.size() : next + 1;
        if (seg == u".") continue;
        if (seg == u"..") {
            if (!segs.empty() && segs.back() != u"..") {
                segs.pop_back();
            } else if (is_abs) {
                return false; /* cannot traverse above root */
            } else {
                segs.push_back(seg);
            }
            continue;
        }
        segs.push_back(std::move(seg));
    }

    out = root;
    bool need_sep = !out.empty() && out.back() != '\\' && out.back() != ':';
    for (size_t i = 0; i < segs.size(); i++) {
        if (need_sep || i > 0) out.push_back(u'\\');
        out += segs[i];
        need_sep = false;
    }
    if (out.empty()) out = u".";
    return true;
}

} // anonymous namespace

namespace tt_netapi {

DWORD name_validate_impl(LPCWSTR name, DWORD name_type, DWORD flags)
{
    if (!name) return ERROR_INVALID_PARAMETER;
    std::u16string s;
    if (!read_guest_wstr(name, s)) return ERROR_NOACCESS;
    if (s.empty()) return ERROR_INVALID_NAME;

    size_t max_len = 256;
    bool strict_chars = true;
    bool allow_spaces = false;
    bool allow_wild = (flags & INNL_NO_WILDCARDS_) == 0;
    switch (name_type) {
    case 1:  max_len = 20;  allow_spaces = true;  break; /* NAMETYPE_USER */
    case 2:  max_len = 127; strict_chars = false; break; /* NAMETYPE_PASSWORD */
    case 3:  max_len = 20;  allow_spaces = true;  break; /* NAMETYPE_GROUP */
    case 4:  max_len = 15;  allow_wild = false;   break; /* NAMETYPE_COMPUTER */
    case 5:  max_len = 16;  break;                       /* NAMETYPE_EVENT */
    case 6:  max_len = 15;  allow_wild = false;   break; /* NAMETYPE_DOMAIN */
    case 7:  max_len = 80;  allow_spaces = true;  break; /* NAMETYPE_SERVICE */
    case 8:  max_len = 15;  break;                       /* NAMETYPE_NET */
    case 9:  max_len = 80;  allow_spaces = true;  break; /* NAMETYPE_SHARE */
    case 10: max_len = 15;  break;                       /* NAMETYPE_MESSAGE */
    case 11: max_len = 15;  break;                       /* NAMETYPE_MESSAGEDEST */
    case 12: max_len = 8;   strict_chars = false; break; /* NAMETYPE_SHAREPASSWORD */
    case 13: max_len = 15;  allow_wild = false;   break; /* NAMETYPE_WORKGROUP */
    default: return ERROR_INVALID_PARAMETER;
    }
    if (s.size() > max_len) return ERROR_INVALID_NAME;
    if (strict_chars) {
        if (has_illegal_net_chars(s, allow_wild, allow_spaces)) return ERROR_INVALID_NAME;
        /* Trailing dots/spaces invalid for computer/domain/workgroup/user names */
        if ((name_type == 1 || name_type == 3 || name_type == 4 || name_type == 6 || name_type == 13) &&
            (s.back() == ' ' || s.back() == '.'))
            return ERROR_INVALID_NAME;
    }
    return NERR_Success_;
}

DWORD name_canonicalize_impl(LPCWSTR name, LPWSTR outbuf, DWORD outbuf_len, DWORD name_type, DWORD flags)
{
    if (!name || !outbuf) return ERROR_INVALID_PARAMETER;
    DWORD vr = name_validate_impl(name, name_type, flags);
    if (vr != NERR_Success_) return vr;
    std::u16string s;
    if (!read_guest_wstr(name, s)) return ERROR_NOACCESS;
    /* Uppercase unless password or LM2X_COMPATIBLE cleared for case-preserving types */
    if (name_type != 2 && name_type != 12) {
        if ((flags & INNL_LM2X_COMPATIBLE_) || name_type == 4 || name_type == 6 || name_type == 13)
            s = upper_u16(s);
    }
    size_t chars = 0, need = 0;
    if (!tt::checked_add(s.size(), (size_t)1, &chars) ||
        !tt::checked_mul(chars, sizeof(WCHAR), &need))
        return ERROR_INVALID_PARAMETER;
    if (outbuf_len < need) return NERR_BufTooSmall_;
    if (!tt_mem_writable(outbuf, need)) return ERROR_NOACCESS;
    if (!s.empty()) memcpy(outbuf, s.data(), s.size() * sizeof(WCHAR));
    outbuf[s.size()] = 0;
    return NERR_Success_;
}

LONG name_compare_impl(LPCWSTR name1, LPCWSTR name2, DWORD name_type, DWORD flags)
{
    (void)flags;
    if (!name1 || !name2) return (LONG)ERROR_INVALID_PARAMETER;
    std::u16string s1, s2;
    if (!read_guest_wstr(name1, s1) || !read_guest_wstr(name2, s2))
        return (LONG)ERROR_NOACCESS;
    if (name_type == 2 || name_type == 12) {
        if (s1 == s2) return 0;
        return (s1 < s2) ? -1 : 1;
    }
    if (ieq_u16(s1, s2)) return 0;
    return iless_u16(s1, s2) ? -1 : 1;
}

DWORD path_type_impl(LPCWSTR path, LPDWORD path_type, DWORD flags)
{
    (void)flags;
    if (!path || !path_type) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(path_type, sizeof(DWORD))) return ERROR_NOACCESS;
    *path_type = 0;
    std::u16string p;
    if (!read_guest_wstr(path, p)) return ERROR_NOACCESS;
    bool ok = false;
    DWORD pt = classify_path_type(p, &ok);
    *path_type = pt;
    if (!ok) return ERROR_INVALID_NAME;
    return NERR_Success_;
}

DWORD path_canonicalize_impl(LPCWSTR path, LPWSTR outbuf, DWORD outbuf_len, LPCWSTR prefix, LPDWORD path_type, DWORD flags)
{
    (void)flags;
    if (!path || !outbuf || !path_type) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(path_type, sizeof(DWORD))) return ERROR_NOACCESS;
    std::u16string p, pre;
    if (!read_guest_wstr(path, p) || !read_guest_wstr(prefix, pre))
        return ERROR_NOACCESS;
    if (p.empty()) return ERROR_INVALID_NAME;
    std::u16string combined;
    auto is_sep = [](char16_t c) { return c == '\\' || c == '/'; };
    bool p_unc = p.size() >= 2 && is_sep(p[0]) && is_sep(p[1]);
    bool p_drive = p.size() >= 2 && is_ascii_alpha(p[0]) && p[1] == ':';
    bool p_root_rel = !p_unc && is_sep(p[0]);
    if (pre.empty() || p_unc || (p_drive && p.size() >= 3 && is_sep(p[2]))) {
        combined = p;
    } else if (p_drive) {
        /* Drive-relative (e.g. "C:foo"): combine only when prefix is on the same drive. */
        if (pre.size() >= 2 && is_ascii_alpha(pre[0]) && pre[1] == ':' &&
            ((pre[0] & ~0x20) == (p[0] & ~0x20)))
            combined = pre + u"\\" + p.substr(2);
        else
            combined = p;
    } else if (p_root_rel) {
        if (pre.size() >= 2 && is_ascii_alpha(pre[0]) && pre[1] == ':') {
            combined = pre.substr(0, 2) + p;
        } else if (pre.size() >= 2 && is_sep(pre[0]) && is_sep(pre[1])) {
            std::u16string pn = pre;
            for (char16_t &c : pn) if (c == '/') c = '\\';
            size_t s1 = pn.find(u'\\', 2);
            size_t s2 = (s1 != std::u16string::npos) ? pn.find(u'\\', s1 + 1) : std::u16string::npos;
            std::u16string unc_root = (s1 == std::u16string::npos) ? pn
                                    : (s2 == std::u16string::npos ? pn : pn.substr(0, s2));
            combined = unc_root + p;
        } else {
            combined = p;
        }
    } else {
        combined = pre + u"\\" + p;
    }
    std::u16string canon;
    if (!canonicalize_path_string(combined, canon)) return ERROR_INVALID_NAME;
    bool ok = false;
    DWORD pt = classify_path_type(canon, &ok);
    if (!ok) return ERROR_INVALID_NAME;

    size_t chars = 0, need = 0;
    if (!tt::checked_add(canon.size(), (size_t)1, &chars) ||
        !tt::checked_mul(chars, sizeof(WCHAR), &need))
        return ERROR_INVALID_PARAMETER;
    if (outbuf_len < need) return NERR_BufTooSmall_;
    if (!tt_mem_writable(outbuf, need)) return ERROR_NOACCESS;
    memcpy(outbuf, canon.data(), canon.size() * sizeof(WCHAR));
    outbuf[canon.size()] = 0;
    *path_type = pt;
    return NERR_Success_;
}

LONG path_compare_impl(LPCWSTR path1, LPCWSTR path2, DWORD path_type, DWORD flags)
{
    (void)path_type; (void)flags;
    if (!path1 || !path2) return (LONG)ERROR_INVALID_PARAMETER;
    std::u16string s1, s2, c1, c2;
    if (!read_guest_wstr(path1, s1) || !read_guest_wstr(path2, s2))
        return (LONG)ERROR_NOACCESS;
    if (!canonicalize_path_string(s1, c1)) c1 = s1;
    if (!canonicalize_path_string(s2, c2)) c2 = s2;
    if (ieq_u16(c1, c2)) return 0;
    return iless_u16(c1, c2) ? -1 : 1;
}

DWORD list_canonicalize_impl(LPCWSTR list, LPCWSTR delimiters, LPWSTR outbuf, DWORD outbuf_len,
    LPDWORD outcount, LPDWORD pathtypes, DWORD pathtypes_len, DWORD flags)
{
    if (!list || !outbuf || !outcount) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(outcount, sizeof(DWORD))) return ERROR_NOACCESS;
    *outcount = 0;
    if (pathtypes && pathtypes_len > 0) {
        size_t pt_bytes = 0;
        if (!tt::checked_mul((size_t)pathtypes_len, sizeof(DWORD), &pt_bytes))
            return ERROR_INVALID_PARAMETER;
        if (!tt_mem_writable(pathtypes, pt_bytes)) return ERROR_NOACCESS;
    }
    std::u16string src, delims;
    if (!read_guest_wstr(list, src) || !read_guest_wstr(delimiters, delims))
        return ERROR_NOACCESS;
    if (delims.empty()) delims = u" ,;\t";

    auto is_delim = [&](char16_t c) {
        return delims.find(c) != std::u16string::npos;
    };

    std::vector<std::u16string> items;
    std::vector<DWORD> types;
    size_t i = 0;
    while (i < src.size()) {
        while (i < src.size() && is_delim(src[i])) i++;
        if (i >= src.size()) break;
        size_t start = i;
        while (i < src.size() && !is_delim(src[i])) i++;
        std::u16string tok = src.substr(start, i - start);
        if (flags & INLC_INFLAGS_CANONICALIZE_) {
            std::u16string canon;
            if (!canonicalize_path_string(tok, canon)) return ERROR_INVALID_NAME;
            tok = std::move(canon);
        }
        bool ok = false;
        DWORD pt = classify_path_type(tok, &ok);
        items.push_back(std::move(tok));
        types.push_back(ok ? pt : 0);
    }

    /* Output as double-NUL-terminated array (or space-separated if bit 0x10 set) */
    bool null_sep = (flags & 0x00000010u) == 0;
    std::u16string out;
    for (size_t k = 0; k < items.size(); k++) {
        out += items[k];
        if (null_sep) out.push_back(0);
        else if (k + 1 < items.size()) out.push_back(u' ');
    }
    out.push_back(0);
    if (null_sep && items.empty()) out.push_back(0);

    size_t need = 0;
    if (!tt::checked_mul(out.size(), sizeof(WCHAR), &need))
        return ERROR_INVALID_PARAMETER;
    if (outbuf_len < need) return NERR_BufTooSmall_;
    if (!tt_mem_writable(outbuf, need)) return ERROR_NOACCESS;
    memcpy(outbuf, out.data(), need);

    if (pathtypes && pathtypes_len > 0) {
        DWORD ncopy = (DWORD)std::min((size_t)pathtypes_len, types.size());
        for (DWORD k = 0; k < ncopy; k++) pathtypes[k] = types[k];
    }
    *outcount = (DWORD)items.size();
    return NERR_Success_;
}

static bool safe_wcslen_unbounded(LPCWSTR p, size_t *out)
{
    size_t total = 0;
    for (;;) {
        size_t chunk = 0;
        if (!tt_safe_wcsnlen(p + total, 4096, &chunk)) return false;
        if (__builtin_add_overflow(total, chunk, &total)) return false;
        if (chunk < 4096) { *out = total; return true; }
    }
}

LPCWSTR list_traverse_impl(LPCWSTR *list_ptr, DWORD flags)
{
    (void)flags;
    if (!list_ptr || !tt_mem_writable(list_ptr, sizeof(LPCWSTR))) return nullptr;
    LPCWSTR cur = *list_ptr;
    if (!cur) return nullptr;
    size_t len = 0;
    if (!safe_wcslen_unbounded(cur, &len)) return nullptr;
    if (len == 0) return nullptr;
    *list_ptr = cur + len + 1;
    return cur;
}

} // namespace tt_netapi

namespace {

/* ---- netutils.dll exported functions ---- */

static WINAPI DWORD tt_NetRemoteComputerSupports(LPCWSTR unc_server, DWORD options_wanted, LPDWORD options_supported)
{
    if (!options_supported) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(options_supported, sizeof(DWORD))) return ERROR_NOACCESS;
    *options_supported = 0;
    if (options_wanted == 0) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(unc_server, &err)) return err;
    *options_supported = options_wanted & SUPPORTS_ALL_LOCAL_;
    return NERR_Success_;
}

static WINAPI BOOL tt_NetpIsComputerNameValid(LPCWSTR name)
{
    return name_validate_impl(name, 4 /* NAMETYPE_COMPUTER */, INNL_NO_WILDCARDS_) == NERR_Success_ ? TRUE : FALSE;
}

static WINAPI BOOL tt_NetpIsDomainNameValid(LPCWSTR name)
{
    return name_validate_impl(name, 6 /* NAMETYPE_DOMAIN */, INNL_NO_WILDCARDS_) == NERR_Success_ ? TRUE : FALSE;
}

static WINAPI BOOL tt_NetpIsGroupNameValid(LPCWSTR name)
{
    return name_validate_impl(name, 3 /* NAMETYPE_GROUP */, INNL_NO_WILDCARDS_) == NERR_Success_ ? TRUE : FALSE;
}

static WINAPI BOOL tt_NetpIsShareNameValid(LPCWSTR name)
{
    return name_validate_impl(name, 9 /* NAMETYPE_SHARE */, INNL_NO_WILDCARDS_) == NERR_Success_ ? TRUE : FALSE;
}

static WINAPI BOOL tt_NetpIsUserNameValid(LPCWSTR name)
{
    return name_validate_impl(name, 1 /* NAMETYPE_USER */, INNL_NO_WILDCARDS_) == NERR_Success_ ? TRUE : FALSE;
}

static WINAPI BOOL tt_NetpIsUncComputerNameValid(LPCWSTR name)
{
    if (!name) return FALSE;
    std::u16string s;
    if (!read_guest_wstr(name, s)) return FALSE;
    if (s.size() < 3 || s[0] != '\\' || s[1] != '\\') return FALSE;
    return name_validate_impl(reinterpret_cast<LPCWSTR>(s.c_str() + 2), 4, INNL_NO_WILDCARDS_) == NERR_Success_ ? TRUE : FALSE;
}

static WINAPI BOOL tt_NetpIsRemoteNameValid(LPCWSTR name)
{
    if (!name) return FALSE;
    std::u16string s;
    if (!read_guest_wstr(name, s)) return FALSE;
    bool ok = false;
    DWORD pt = classify_path_type(s, &ok);
    return (ok && (pt & 0xF000u) == ITYPE_UNC_ && pt != ITYPE_UNC_COMPNAME_) ? TRUE : FALSE;
}

static WINAPI DWORD tt_NetpIsRemote(LPWSTR computer_name, LPDWORD local_or_remote,
    LPWSTR canon_name, DWORD max_len, DWORD flags)
{
    (void)flags;
    if (!local_or_remote) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(local_or_remote, sizeof(DWORD))) return ERROR_NOACCESS;
    *local_or_remote = 1; /* ISLOCAL */
    std::u16string cname;
    if (computer_name) {
        if (!read_guest_wstr(computer_name, cname)) return ERROR_NOACCESS;
    }
    bool local = true;
    std::u16string stripped = cname;
    if (stripped.size() >= 2 && stripped[0] == '\\' && stripped[1] == '\\')
        stripped.erase(0, 2);
    if (stripped.empty() || stripped == u"." || ieq_u16(stripped, u"localhost") ||
        ieq_u16(stripped, get_primary_computer_name()) || ieq_u16(stripped, local_computer_u16())) {
        local = true;
        stripped = get_primary_computer_name();
    } else {
        if (has_illegal_net_chars(stripped, false, false) || stripped.size() > 255)
            return NERR_InvalidComputer_;
        local = false;
    }
    *local_or_remote = local ? 1u /* ISLOCAL */ : 2u /* ISREMOTE */;
    if (canon_name) {
        std::u16string out = u"\\\\" + upper_u16(stripped);
        size_t chars = 0, need = 0;
        if (!tt::checked_add(out.size(), (size_t)1, &chars) ||
            !tt::checked_mul(chars, sizeof(WCHAR), &need))
            return ERROR_INVALID_PARAMETER;
        if (max_len < chars) return NERR_BufTooSmall_;
        if (!tt_mem_writable(canon_name, need)) return ERROR_NOACCESS;
        memcpy(canon_name, out.data(), out.size() * sizeof(WCHAR));
        canon_name[out.size()] = 0;
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetpwNameValidate(LPCWSTR name, DWORD name_type, DWORD flags)
{
    return name_validate_impl(name, name_type, flags);
}

static WINAPI DWORD tt_NetpwNameCanonicalize(LPCWSTR name, LPWSTR outbuf, DWORD outbuf_len, DWORD name_type, DWORD flags)
{
    return name_canonicalize_impl(name, outbuf, outbuf_len, name_type, flags);
}

static WINAPI LONG tt_NetpwNameCompare(LPCWSTR name1, LPCWSTR name2, DWORD name_type, DWORD flags)
{
    return name_compare_impl(name1, name2, name_type, flags);
}

static WINAPI DWORD tt_NetpwPathType(LPCWSTR path, LPDWORD path_type, DWORD flags)
{
    return path_type_impl(path, path_type, flags);
}

static WINAPI DWORD tt_NetpwPathCanonicalize(LPCWSTR path, LPWSTR outbuf, DWORD outbuf_len,
    LPCWSTR prefix, LPDWORD path_type, DWORD flags)
{
    return path_canonicalize_impl(path, outbuf, outbuf_len, prefix, path_type, flags);
}

static WINAPI LONG tt_NetpwPathCompare(LPCWSTR path1, LPCWSTR path2, DWORD path_type, DWORD flags)
{
    return path_compare_impl(path1, path2, path_type, flags);
}

static WINAPI DWORD tt_NetpwListCanonicalize(LPCWSTR list, LPCWSTR delimiters, LPWSTR outbuf, DWORD outbuf_len,
    LPDWORD outcount, LPDWORD pathtypes, DWORD pathtypes_len, DWORD flags)
{
    return list_canonicalize_impl(list, delimiters, outbuf, outbuf_len, outcount, pathtypes, pathtypes_len, flags);
}

static WINAPI LPCWSTR tt_NetpwListTraverse(LPCWSTR reserved, LPCWSTR *list_ptr, DWORD flags)
{
    (void)reserved;
    return list_traverse_impl(list_ptr, flags);
}

/* Server-prefixed I_Net* canonicalization wrappers */
static WINAPI DWORD tt_I_NetNameCanonicalize(LPCWSTR server, LPCWSTR name, LPWSTR outbuf, DWORD outbuf_len,
    DWORD name_type, DWORD flags)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    return name_canonicalize_impl(name, outbuf, outbuf_len, name_type, flags);
}

static WINAPI DWORD tt_I_NetPathType(LPCWSTR server, LPCWSTR path, LPDWORD path_type, DWORD flags)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    return path_type_impl(path, path_type, flags);
}

static WINAPI DWORD tt_I_NetPathCanonicalize(LPCWSTR server, LPCWSTR path, LPWSTR outbuf, DWORD outbuf_len,
    LPCWSTR prefix, LPDWORD path_type, DWORD flags)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    return path_canonicalize_impl(path, outbuf, outbuf_len, prefix, path_type, flags);
}

static WINAPI LONG tt_I_NetPathCompare(LPCWSTR server, LPCWSTR path1, LPCWSTR path2, DWORD path_type, DWORD flags)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return (LONG)err;
    return path_compare_impl(path1, path2, path_type, flags);
}

static WINAPI DWORD tt_I_NetListCanonicalize(LPCWSTR server, LPCWSTR list, LPCWSTR delimiters, LPWSTR outbuf,
    DWORD outbuf_len, LPDWORD outcount, LPDWORD pathtypes, DWORD pathtypes_len, DWORD flags)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    return list_canonicalize_impl(list, delimiters, outbuf, outbuf_len, outcount, pathtypes, pathtypes_len, flags);
}

static WINAPI LPCWSTR tt_I_NetListTraverse(LPCWSTR server, LPCWSTR *list_ptr, DWORD flags)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return nullptr;
    return list_traverse_impl(list_ptr, flags);
}

/* ============================================================================
 * 2. wkscli.dll Join, Domain & Computer Name Management (also forwarded by netapi32)
 * ============================================================================ */

constexpr DWORD NETSETUP_JOIN_DOMAIN_ = 0x00000001u;

static bool valid_dns_hostname(const std::u16string &s)
{
    if (s.empty() || s.size() > 253) return false;
    size_t label_len = 0;
    for (size_t i = 0; i < s.size(); i++) {
        char16_t c = s[i];
        if (c == '.') {
            if (label_len == 0 || label_len > 63 || s[i - 1] == '-') return false;
            label_len = 0;
        } else if (is_ascii_alpha(c) || is_ascii_digit(c) || c == '-') {
            if (label_len == 0 && c == '-') return false;
            label_len++;
        } else {
            return false;
        }
    }
    return label_len > 0 && label_len <= 63 && s.back() != '-';
}

static WINAPI DWORD tt_NetJoinDomain(LPCWSTR server, LPCWSTR domain, LPCWSTR account_ou,
    LPCWSTR account, LPCWSTR password, DWORD join_options)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (!domain) return ERROR_INVALID_PARAMETER;
    std::u16string dom, ou, acct, pw;
    if (!read_guest_wstr(domain, dom) ||
        !read_guest_wstr(account_ou, ou) ||
        !read_guest_wstr(account, acct) ||
        !read_guest_wstr(password, pw))
        return ERROR_NOACCESS;
    if (!pw.empty()) explicit_bzero(&pw[0], pw.size() * sizeof(char16_t));
    if (dom.empty()) return ERROR_INVALID_PARAMETER;

    if (join_options & NETSETUP_JOIN_DOMAIN_) {
        /* Standalone workstation: no AD domain controller reachable */
        return ERR_NO_SUCH_DOMAIN_;
    }
    if (name_validate_impl(domain, 13 /* NAMETYPE_WORKGROUP */, INNL_NO_WILDCARDS_) != NERR_Success_)
        return ERROR_INVALID_NAME;
    set_join_info(upper_u16(dom), 2 /* NetSetupWorkgroupName */);
    return NERR_Success_;
}

static WINAPI DWORD tt_NetUnjoinDomain(LPCWSTR server, LPCWSTR account, LPCWSTR password, DWORD unjoin_options)
{
    (void)unjoin_options;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string acct, pw;
    if (!read_guest_wstr(account, acct) || !read_guest_wstr(password, pw))
        return ERROR_NOACCESS;
    if (!pw.empty()) explicit_bzero(&pw[0], pw.size() * sizeof(char16_t));
    std::u16string jname;
    int jstatus = 2;
    get_join_info(jname, jstatus);
    if (jstatus != 3 /* NetSetupDomainName */)
        return NERR_SetupNotJoined_;
    set_join_info(u"WORKGROUP", 2);
    return NERR_Success_;
}

static WINAPI DWORD tt_NetRenameMachineInDomain(LPCWSTR server, LPCWSTR new_machine_name,
    LPCWSTR account, LPCWSTR password, DWORD rename_options)
{
    (void)rename_options;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (!new_machine_name) return ERROR_INVALID_PARAMETER;
    std::u16string nm, acct, pw;
    if (!read_guest_wstr(new_machine_name, nm) ||
        !read_guest_wstr(account, acct) ||
        !read_guest_wstr(password, pw))
        return ERROR_NOACCESS;
    if (!pw.empty()) explicit_bzero(&pw[0], pw.size() * sizeof(char16_t));
    if (name_validate_impl(new_machine_name, 4, INNL_NO_WILDCARDS_) != NERR_Success_)
        return ERROR_INVALID_NAME;
    std::u16string jname;
    int jstatus = 2;
    get_join_info(jname, jstatus);
    if (jstatus != 3) return NERR_SetupNotJoined_;
    set_primary_computer_name(upper_u16(nm));
    return NERR_Success_;
}

static WINAPI DWORD tt_NetValidateName(LPCWSTR server, LPCWSTR name, LPCWSTR account, LPCWSTR password, DWORD name_type)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (!name) return 1780u /* RPC_X_NULL_REF_POINTER */;
    std::u16string nm, acct, pw;
    if (!read_guest_wstr(name, nm) ||
        !read_guest_wstr(account, acct) ||
        !read_guest_wstr(password, pw))
        return ERROR_NOACCESS;
    if (!pw.empty()) explicit_bzero(&pw[0], pw.size() * sizeof(char16_t));

    auto dns_validate = [&](int fmt) -> DWORD {
        if (nm.empty()) return ERROR_INVALID_NAME;
        typedef LONG (WINAPI *dns_val_t)(const WCHAR *, int);
        static void *fn_s;
        dns_val_t fn = (dns_val_t)tt_cached_builtin(&fn_s, "dnsapi", "DnsValidateName_W");
        if (fn) return (DWORD)fn((const WCHAR *)nm.c_str(), fmt);
        return valid_dns_hostname(nm) ? (DWORD)NERR_Success_ : (DWORD)ERROR_INVALID_NAME;
    };

    switch (name_type) {
    case 1: /* NetSetupMachine */
        if (nm.empty() || name_validate_impl((LPCWSTR)nm.c_str(), 4, INNL_NO_WILDCARDS_) != NERR_Success_)
            return 2351u /* NERR_InvalidComputer */;
        if (ieq_u16(nm, get_primary_computer_name())) return ERR_DUP_NAME_;
        return NERR_Success_;
    case 2: /* NetSetupWorkgroup */
        if (nm.empty() || name_validate_impl((LPCWSTR)nm.c_str(), 13, INNL_NO_WILDCARDS_) != NERR_Success_)
            return 2695u /* NERR_InvalidWorkgroupName */;
        return NERR_Success_;
    case 3: /* NetSetupDomain */ {
        DWORD drc = dns_validate(0 /* DnsNameDomain */);
        if (drc != NERR_Success_ && drc != 9556u /* DNS_ERROR_NON_RFC_NAME */)
            return drc;
        return ERR_NO_SUCH_DOMAIN_;
    }
    case 4: /* NetSetupNonExistentDomain */ {
        DWORD drc = dns_validate(0 /* DnsNameDomain */);
        if (drc != NERR_Success_ && drc != 9556u /* DNS_ERROR_NON_RFC_NAME */)
            return drc;
        return NERR_Success_;
    }
    case 5: /* NetSetupDnsMachine */ {
        DWORD drc = dns_validate(2 /* DnsNameHostnameFull */);
        if (drc != NERR_Success_) return drc;
        return NERR_Success_;
    }
    default:
        return ERROR_INVALID_PARAMETER;
    }
}

static WINAPI DWORD tt_NetGetJoinableOUs(LPCWSTR server, LPCWSTR domain, LPCWSTR account, LPCWSTR password,
    LPDWORD ou_count, LPWSTR **ous)
{
    if (!ou_count || !ous) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(ou_count, sizeof(DWORD)) || !tt_mem_writable(ous, sizeof(LPWSTR *)))
        return ERROR_NOACCESS;
    *ou_count = 0;
    *ous = nullptr;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (!domain) return ERROR_INVALID_PARAMETER;
    std::u16string dom, acct, pw;
    if (!read_guest_wstr(domain, dom) ||
        !read_guest_wstr(account, acct) ||
        !read_guest_wstr(password, pw))
        return ERROR_NOACCESS;
    if (!pw.empty()) explicit_bzero(&pw[0], pw.size() * sizeof(char16_t));
    if (dom.empty()) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_NetAddAlternateComputerName(LPCWSTR server, LPCWSTR alternate_name,
    LPCWSTR domain_account, LPCWSTR domain_account_password, ULONG reserved)
{
    if (reserved != 0 || !alternate_name) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string alt, acct, pw;
    if (!read_guest_wstr(alternate_name, alt) ||
        !read_guest_wstr(domain_account, acct) ||
        !read_guest_wstr(domain_account_password, pw))
        return ERROR_NOACCESS;
    if (!pw.empty()) explicit_bzero(&pw[0], pw.size() * sizeof(char16_t));
    if (!valid_dns_hostname(alt) && name_validate_impl(alternate_name, 4, INNL_NO_WILDCARDS_) != NERR_Success_)
        return ERROR_INVALID_NAME;
    return add_alternate_computer_name(alt);
}

static WINAPI DWORD tt_NetRemoveAlternateComputerName(LPCWSTR server, LPCWSTR alternate_name,
    LPCWSTR domain_account, LPCWSTR domain_account_password, ULONG reserved)
{
    if (reserved != 0 || !alternate_name) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string alt, acct, pw;
    if (!read_guest_wstr(alternate_name, alt) ||
        !read_guest_wstr(domain_account, acct) ||
        !read_guest_wstr(domain_account_password, pw))
        return ERROR_NOACCESS;
    if (!pw.empty()) explicit_bzero(&pw[0], pw.size() * sizeof(char16_t));
    if (alt.empty()) return ERROR_INVALID_PARAMETER;
    return remove_alternate_computer_name(alt);
}

static WINAPI DWORD tt_NetEnumerateComputerNames(LPCWSTR server, DWORD name_type, ULONG reserved,
    LPDWORD entry_count, LPWSTR **computer_names)
{
    if (!entry_count || !computer_names) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(entry_count, sizeof(DWORD)) ||
        !tt_mem_writable(computer_names, sizeof(LPWSTR *)))
        return ERROR_NOACCESS;
    *entry_count = 0;
    *computer_names = nullptr;
    if (reserved != 0) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;

    std::vector<std::u16string> names;
    if (name_type == 0 /* NetPrimaryComputerName */) {
        names.push_back(get_primary_computer_name());
    } else if (name_type == 1 /* NetAlternateComputerNames */) {
        names = get_alternate_computer_names();
    } else if (name_type == 2 /* NetAllComputerNames */) {
        names.push_back(get_primary_computer_name());
        auto alts = get_alternate_computer_names();
        for (auto &a : alts) names.push_back(std::move(a));
    } else {
        return ERROR_INVALID_PARAMETER;
    }

    if (names.empty()) return NERR_Success_;
    FlatBuf fb;
    size_t ptr_bytes = 0;
    if (!tt::checked_mul(names.size(), sizeof(LPWSTR), &ptr_bytes))
        return ERROR_NOT_ENOUGH_MEMORY;
    fb.reserve_bytes(ptr_bytes, 8);
    for (const auto &n : names) fb.reserve_str(n);
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    auto *arr = (LPWSTR *)fb.take_bytes(ptr_bytes, 8);
    for (size_t i = 0; i < names.size(); i++) arr[i] = fb.put_str(names[i]);
    *computer_names = arr;
    *entry_count = (DWORD)names.size();
    return NERR_Success_;
}

static WINAPI DWORD tt_NetSetPrimaryComputerName(LPCWSTR server, LPCWSTR primary_name,
    LPCWSTR domain_account, LPCWSTR domain_account_password, ULONG reserved)
{
    if (reserved != 0 || !primary_name) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string pn, acct, pw;
    if (!read_guest_wstr(primary_name, pn) ||
        !read_guest_wstr(domain_account, acct) ||
        !read_guest_wstr(domain_account_password, pw))
        return ERROR_NOACCESS;
    if (!pw.empty()) explicit_bzero(&pw[0], pw.size() * sizeof(char16_t));
    if (!valid_dns_hostname(pn) && name_validate_impl(primary_name, 4, INNL_NO_WILDCARDS_) != NERR_Success_)
        return ERROR_INVALID_NAME;
    set_primary_computer_name(pn);
    return NERR_Success_;
}

/* ============================================================================
 * 3. Stateful DFS, Config, Audit, ErrorLog, Message, Services & NetpConfig Store
 * ============================================================================ */

struct DfsStorageRec {
    std::u16string server;
    std::u16string share;
    DWORD state = 2; /* DFS_STORAGE_STATE_ONLINE */
};

struct DfsEntryRec {
    std::u16string entry_path;
    std::u16string comment;
    DWORD state = 1; /* DFS_VOLUME_STATE_OK */
    DWORD timeout = 300;
    std::vector<DfsStorageRec> storages;
};

struct AuditRec {
    DWORD type = 0;
    DWORD time = 0;
    std::u16string service;
    std::vector<BYTE> data;
};

struct ErrLogRec {
    DWORD code = 0;
    DWORD time = 0;
    std::u16string component;
    std::vector<BYTE> data;
    std::vector<std::u16string> strings;
};

struct NetExtState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    bool msg_init = false;
    std::vector<DfsEntryRec> dfs_entries;
    std::map<std::u16string, std::map<std::u16string, std::u16string>> config;
    std::vector<std::shared_ptr<const AuditRec>> audits;
    std::vector<std::shared_ptr<const ErrLogRec>> errlogs;
    std::vector<std::u16string> msg_names;
    DWORD next_cfg_handle = 1;
    std::map<uintptr_t, std::u16string> cfg_handles;

    bool ensure_msg_init_locked()
    {
        if (msg_init) return true;
        std::u16string comp = get_primary_computer_name();
        std::u16string u = local_user_u16();
        bool add_u = !u.empty() && !ieq_u16(u, comp);
        if (!tt::try_vec_grow(msg_names, msg_names.size() + (add_u ? 2u : 1u))) return false;
        msg_names.push_back(std::move(comp));
        if (add_u) msg_names.push_back(std::move(u));
        msg_init = true;
        return true;
    }

    DfsEntryRec *find_dfs_locked(const std::u16string &path)
    {
        for (auto &e : dfs_entries)
            if (ieq_u16(e.entry_path, path)) return &e;
        return nullptr;
    }
};

static NetExtState *g_ext_state = nullptr;
static WINAPI __attribute__((noinline, cold)) NetExtState *ext_state_init_slow()
{
    alignas(NetExtState) static unsigned char buf[sizeof(NetExtState)];
    static NetExtState *s = new (buf) NetExtState();
    __atomic_store_n(&g_ext_state, s, __ATOMIC_RELEASE);
    return s;
}
static NetExtState &ext_state()
{
    NetExtState *p = __atomic_load_n(&g_ext_state, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *ext_state_init_slow();
}

struct NET_GUID_ { BYTE b[16]; };
constexpr DWORD ERR_GEN_FAILURE_ = 31u;

/* ---- DFS (lmdfs.h) ---- */

struct DFS_STORAGE_INFO_ {
    ULONG  State;
    LPWSTR ServerName;
    LPWSTR ShareName;
};

struct DFS_INFO_1_ {
    LPWSTR EntryPath;
};

struct DFS_INFO_2_ {
    LPWSTR EntryPath;
    LPWSTR Comment;
    DWORD  State;
    DWORD  NumberOfStorages;
};

struct DFS_INFO_3_ {
    LPWSTR EntryPath;
    LPWSTR Comment;
    DWORD  State;
    DWORD  NumberOfStorages;
    DFS_STORAGE_INFO_ *Storage;
};

struct DFS_INFO_4_ {
    LPWSTR EntryPath;
    LPWSTR Comment;
    DWORD  State;
    ULONG  Timeout;
    NET_GUID_ Guid;
    DWORD  NumberOfStorages;
    DFS_STORAGE_INFO_ *Storage;
};

struct DFS_INFO_100_ { LPWSTR Comment; };
struct DFS_INFO_101_ { DWORD State; };
struct DFS_INFO_102_ { ULONG Timeout; };
struct DFS_INFO_200_ { LPWSTR FtDfsName; };
struct DFS_INFO_300_ { DWORD Flags; LPWSTR DfsName; };

static DWORD pack_dfs_entries(const std::vector<DfsEntryRec> &list, DWORD level, DWORD prefmaxlen,
    LPBYTE *bufptr, LPDWORD entries_read)
{
    size_t elem_sz = 0;
    switch (level) {
    case 1:   elem_sz = sizeof(DFS_INFO_1_); break;
    case 2:   elem_sz = sizeof(DFS_INFO_2_); break;
    case 3:   elem_sz = sizeof(DFS_INFO_3_); break;
    case 4:   elem_sz = sizeof(DFS_INFO_4_); break;
    case 200: elem_sz = sizeof(DFS_INFO_200_); break;
    case 300: elem_sz = sizeof(DFS_INFO_300_); break;
    default:  return ERR_INVALID_LEVEL_;
    }
    if (list.empty()) {
        *bufptr = nullptr;
        if (entries_read) *entries_read = 0;
        return NERR_Success_;
    }
    FlatBuf fb;
    size_t take = fit_prefix_count(list.size(), elem_sz, prefmaxlen,
        [&](FlatBuf &f, size_t i) {
            const auto &e = list[i];
            f.reserve_str(e.entry_path);
            if (level == 2 || level == 3 || level == 4) f.reserve_str(e.comment);
            if ((level == 3 || level == 4) && !e.storages.empty()) {
                size_t sb = 0;
                if (!tt::checked_mul(e.storages.size(), sizeof(DFS_STORAGE_INFO_), &sb)) {
                    f.overflow = true;
                    return;
                }
                f.reserve_bytes(sb, 8);
                for (const auto &st : e.storages) {
                    f.reserve_str(st.server);
                    f.reserve_str(st.share);
                }
            }
        }, fb);
    if (take == 0) {
        if (fb.overflow) return ERROR_NOT_ENOUGH_MEMORY;
        if (entries_read) *entries_read = 0;
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    size_t arr_bytes = take * elem_sz;
    BYTE *arr = fb.take_bytes(arr_bytes, 8);
    for (size_t i = 0; i < take; i++) {
        const auto &e = list[i];
        BYTE *ep = arr + i * elem_sz;
        if (level == 1) {
            ((DFS_INFO_1_ *)ep)->EntryPath = fb.put_str(e.entry_path);
        } else if (level == 2) {
            auto *d = (DFS_INFO_2_ *)ep;
            d->EntryPath = fb.put_str(e.entry_path);
            d->Comment = fb.put_str(e.comment);
            d->State = e.state;
            d->NumberOfStorages = (DWORD)e.storages.size();
        } else if (level == 3 || level == 4) {
            DFS_STORAGE_INFO_ *sarr = nullptr;
            if (!e.storages.empty()) {
                sarr = (DFS_STORAGE_INFO_ *)fb.take_bytes(e.storages.size() * sizeof(DFS_STORAGE_INFO_), 8);
                for (size_t k = 0; k < e.storages.size(); k++) {
                    sarr[k].State = e.storages[k].state;
                    sarr[k].ServerName = fb.put_str(e.storages[k].server);
                    sarr[k].ShareName  = fb.put_str(e.storages[k].share);
                }
            }
            if (level == 3) {
                auto *d = (DFS_INFO_3_ *)ep;
                d->EntryPath = fb.put_str(e.entry_path);
                d->Comment = fb.put_str(e.comment);
                d->State = e.state;
                d->NumberOfStorages = (DWORD)e.storages.size();
                d->Storage = sarr;
            } else {
                auto *d = (DFS_INFO_4_ *)ep;
                d->EntryPath = fb.put_str(e.entry_path);
                d->Comment = fb.put_str(e.comment);
                d->State = e.state;
                d->Timeout = e.timeout;
                memset(&d->Guid, 0, sizeof(d->Guid));
                d->NumberOfStorages = (DWORD)e.storages.size();
                d->Storage = sarr;
            }
        } else if (level == 200) {
            ((DFS_INFO_200_ *)ep)->FtDfsName = fb.put_str(e.entry_path);
        } else {
            ((DFS_INFO_300_ *)ep)->Flags = 1;
            ((DFS_INFO_300_ *)ep)->DfsName = fb.put_str(e.entry_path);
        }
    }
    return publish_ext_buf(bufptr, fb.base, entries_read, (DWORD)take, nullptr, 0,
        (take < list.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_);
}

static WINAPI DWORD tt_NetDfsAdd(LPWSTR dfs_entry_path, LPWSTR server_name, LPWSTR share_name,
    LPWSTR comment, DWORD flags)
{
    if (!dfs_entry_path || !server_name || !share_name) return ERROR_INVALID_PARAMETER;
    std::u16string path, srv, shr, cmt;
    if (!read_guest_wstr(dfs_entry_path, path) ||
        !read_guest_wstr(server_name, srv) ||
        !read_guest_wstr(share_name, shr) ||
        !read_guest_wstr(comment, cmt))
        return ERROR_NOACCESS;
    if (path.empty() || srv.empty() || shr.empty()) return ERROR_INVALID_PARAMETER;

    auto &es = ext_state();
    tt::SysvScopedLock lk(es.mu);
    DfsEntryRec *existing = es.find_dfs_locked(path);
    if (existing) {
        if (flags & 1u /* DFS_ADD_VOLUME */) return ERROR_FILE_EXISTS;
        for (const auto &s : existing->storages)
            if (ieq_u16(s.server, srv) && ieq_u16(s.share, shr)) return ERROR_ALREADY_EXISTS;
        if (!tt::try_vec_grow(existing->storages, existing->storages.size() + 1u))
            return ERROR_NOT_ENOUGH_MEMORY;
        existing->storages.push_back({ std::move(srv), std::move(shr), 2 });
        return NERR_Success_;
    }
    DfsEntryRec rec;
    rec.entry_path = std::move(path);
    rec.comment = std::move(cmt);
    if (!tt::try_vec_grow(rec.storages, 1u) ||
        !tt::try_vec_grow(es.dfs_entries, es.dfs_entries.size() + 1u))
        return ERROR_NOT_ENOUGH_MEMORY;
    rec.storages.push_back({ std::move(srv), std::move(shr), 2 });
    es.dfs_entries.push_back(std::move(rec));
    return NERR_Success_;
}

static WINAPI DWORD tt_NetDfsEnum(LPWSTR dfs_name, DWORD level, DWORD prefmaxlen,
    LPBYTE *buffer, LPDWORD entries_read, LPDWORD resume_handle)
{
    if (!buffer || !entries_read) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(buffer, sizeof(LPBYTE)) || !tt_mem_writable(entries_read, sizeof(DWORD)))
        return ERROR_NOACCESS;
    if (resume_handle && !tt_mem_writable(resume_handle, sizeof(DWORD))) return ERROR_NOACCESS;
    *buffer = nullptr;
    *entries_read = 0;
    std::u16string root;
    if (!read_guest_wstr(dfs_name, root)) return ERROR_NOACCESS;
    if (level != 1 && level != 2 && level != 3 && level != 4 && level != 200 && level != 300)
        return ERR_INVALID_LEVEL_;

    DWORD start = resume_handle ? *resume_handle : 0;
    std::vector<DfsEntryRec> snap;
    bool oom = false;
    {
        auto &es = ext_state();
        tt::SysvScopedLock lk(es.mu);
        for (const auto &e : es.dfs_entries) {
            bool match = root.empty();
            if (!match && e.entry_path.size() >= root.size()) {
                match = true;
                for (size_t i = 0; i < root.size(); i++) {
                    char16_t a = e.entry_path[i], b = root[i];
                    if (a >= 'A' && a <= 'Z') a = (char16_t)(a + 32);
                    if (b >= 'A' && b <= 'Z') b = (char16_t)(b + 32);
                    if (a != b) { match = false; break; }
                }
            }
            if (match) {
                DfsEntryRec cp;
                cp.state = e.state;
                cp.timeout = e.timeout;
                if (!tt::try_str_reserve(cp.entry_path, e.entry_path.size()) ||
                    !tt::try_str_reserve(cp.comment, e.comment.size()) ||
                    !tt::try_vec_grow(cp.storages, e.storages.size())) { oom = true; break; }
                cp.entry_path.assign(e.entry_path);
                cp.comment.assign(e.comment);
                for (const auto &st : e.storages) {
                    DfsStorageRec sc;
                    sc.state = st.state;
                    if (!tt::try_str_reserve(sc.server, st.server.size()) ||
                        !tt::try_str_reserve(sc.share, st.share.size())) { oom = true; break; }
                    sc.server.assign(st.server);
                    sc.share.assign(st.share);
                    cp.storages.push_back(std::move(sc));
                }
                if (oom || !tt::try_vec_grow(snap, snap.size() + 1u)) { oom = true; break; }
                snap.push_back(std::move(cp));
            }
        }
    }
    if (oom) return ERROR_NOT_ENOUGH_MEMORY;
    if (start >= snap.size()) {
        if (resume_handle) *resume_handle = 0;
        return (start > 0 || snap.empty()) ? (DWORD)ERROR_NO_MORE_ITEMS : (DWORD)NERR_Success_;
    }
    std::vector<DfsEntryRec> page(snap.begin() + start, snap.end());
    DWORD got = 0;
    DWORD r = pack_dfs_entries(page, level, prefmaxlen, buffer, &got);
    *entries_read = got;
    if (r == NERR_Success_ || r == ERROR_MORE_DATA) {
        if (resume_handle) *resume_handle = start + got;
    }
    return r;
}

static WINAPI DWORD tt_NetDfsGetInfo(LPWSTR dfs_entry_path, LPWSTR server_name, LPWSTR share_name,
    DWORD level, LPBYTE *buffer)
{
    if (!dfs_entry_path || !buffer) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(buffer, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *buffer = nullptr;
    std::u16string path, srv, shr;
    if (!read_guest_wstr(dfs_entry_path, path) ||
        !read_guest_wstr(server_name, srv) ||
        !read_guest_wstr(share_name, shr))
        return ERROR_NOACCESS;
    if (level != 1 && level != 2 && level != 3 && level != 4 && level != 100)
        return ERR_INVALID_LEVEL_;

    DfsEntryRec copy;
    {
        auto &es = ext_state();
        tt::SysvScopedLock lk(es.mu);
        DfsEntryRec *e = es.find_dfs_locked(path);
        if (!e) return ERR_NOT_FOUND_;
        copy = *e;
    }
    if (level == 100) {
        FlatBuf fb;
        fb.reserve_bytes(sizeof(DFS_INFO_100_), 8);
        fb.reserve_str(copy.comment);
        if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
        auto *d = (DFS_INFO_100_ *)fb.take_bytes(sizeof(DFS_INFO_100_), 8);
        d->Comment = fb.put_str(copy.comment);
        if (!tt_poke_copy(buffer, &fb.base, sizeof(fb.base))) { buf_free(fb.base); return ERROR_NOACCESS; }
        return NERR_Success_;
    }
    std::vector<DfsEntryRec> one = { std::move(copy) };
    return pack_dfs_entries(one, level, MAX_PREFERRED_LEN_, buffer, nullptr);
}

static WINAPI DWORD tt_NetDfsSetInfo(LPWSTR dfs_entry_path, LPWSTR server_name, LPWSTR share_name,
    DWORD level, LPBYTE buffer)
{
    if (!dfs_entry_path || !buffer) return ERROR_INVALID_PARAMETER;
    std::u16string path, srv, shr;
    if (!read_guest_wstr(dfs_entry_path, path) ||
        !read_guest_wstr(server_name, srv) ||
        !read_guest_wstr(share_name, shr))
        return ERROR_NOACCESS;

    DWORD parse_err = NERR_Success_;
    std::u16string cmt;
    DWORD st_val = 0, timeout_val = 0;
    if (level == 100) {
        if (!tt_mem_readable(buffer, sizeof(DFS_INFO_100_)) ||
            !read_guest_wstr(((const DFS_INFO_100_ *)buffer)->Comment, cmt, 1024))
            parse_err = ERROR_NOACCESS;
    } else if (level == 101) {
        if (!tt_mem_readable(buffer, sizeof(DFS_INFO_101_))) parse_err = ERROR_NOACCESS;
        else st_val = ((const DFS_INFO_101_ *)buffer)->State;
    } else if (level == 102) {
        if (!tt_mem_readable(buffer, sizeof(DFS_INFO_102_))) parse_err = ERROR_NOACCESS;
        else timeout_val = ((const DFS_INFO_102_ *)buffer)->Timeout;
    } else {
        parse_err = ERR_INVALID_LEVEL_;
    }

    auto &es = ext_state();
    tt::SysvScopedLock lk(es.mu);
    DfsEntryRec *e = es.find_dfs_locked(path);
    if (!e) return ERR_NOT_FOUND_;
    if (parse_err != NERR_Success_) return parse_err;
    if (level == 100) {
        e->comment = std::move(cmt);
        return NERR_Success_;
    }
    if (level == 101) {
        if (!srv.empty() && !shr.empty()) {
            for (auto &s : e->storages)
                if (ieq_u16(s.server, srv) && ieq_u16(s.share, shr)) { s.state = st_val; return NERR_Success_; }
            return ERR_NOT_FOUND_;
        }
        e->state = st_val;
        return NERR_Success_;
    }
    e->timeout = timeout_val;
    return NERR_Success_;
}

static WINAPI DWORD tt_NetDfsRemove(LPWSTR dfs_entry_path, LPWSTR server_name, LPWSTR share_name)
{
    if (!dfs_entry_path) return ERROR_INVALID_PARAMETER;
    std::u16string path, srv, shr;
    if (!read_guest_wstr(dfs_entry_path, path) ||
        !read_guest_wstr(server_name, srv) ||
        !read_guest_wstr(share_name, shr))
        return ERROR_NOACCESS;

    auto &es = ext_state();
    tt::SysvScopedLock lk(es.mu);
    for (auto it = es.dfs_entries.begin(); it != es.dfs_entries.end(); ++it) {
        if (!ieq_u16(it->entry_path, path)) continue;
        if (!srv.empty() || !shr.empty()) {
            bool found = false;
            for (auto sit = it->storages.begin(); sit != it->storages.end(); ++sit) {
                if ((srv.empty() || ieq_u16(sit->server, srv)) &&
                    (shr.empty() || ieq_u16(sit->share, shr))) {
                    it->storages.erase(sit);
                    found = true;
                    break;
                }
            }
            if (!found) return ERR_NOT_FOUND_;
            if (it->storages.empty()) es.dfs_entries.erase(it);
            return NERR_Success_;
        }
        es.dfs_entries.erase(it);
        return NERR_Success_;
    }
    return ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_NetDfsRename(LPWSTR path, LPWSTR new_path)
{
    if (!path || !new_path) return ERROR_INVALID_PARAMETER;
    std::u16string oldp, newp;
    if (!read_guest_wstr(path, oldp) || !read_guest_wstr(new_path, newp))
        return ERROR_NOACCESS;
    if (oldp.empty() || newp.empty()) return ERROR_INVALID_PARAMETER;
    auto &es = ext_state();
    tt::SysvScopedLock lk(es.mu);
    DfsEntryRec *e = es.find_dfs_locked(oldp);
    if (!e) return ERR_NOT_FOUND_;
    if (!ieq_u16(oldp, newp) && es.find_dfs_locked(newp)) return ERROR_ALREADY_EXISTS;
    e->entry_path = std::move(newp);
    return NERR_Success_;
}

static WINAPI DWORD tt_NetDfsMove(LPWSTR dfs_entry_path, LPWSTR dfs_new_entry_path, ULONG flags)
{
    if (!dfs_entry_path || !dfs_new_entry_path) return ERROR_INVALID_PARAMETER;
    std::u16string oldp, newp;
    if (!read_guest_wstr(dfs_entry_path, oldp) || !read_guest_wstr(dfs_new_entry_path, newp))
        return ERROR_NOACCESS;
    if (oldp.empty() || newp.empty()) return ERROR_INVALID_PARAMETER;
    auto &es = ext_state();
    tt::SysvScopedLock lk(es.mu);
    DfsEntryRec *e = es.find_dfs_locked(oldp);
    if (!e) return ERR_NOT_FOUND_;
    if (!ieq_u16(oldp, newp)) {
        for (auto it = es.dfs_entries.begin(); it != es.dfs_entries.end(); ++it) {
            if (ieq_u16(it->entry_path, newp)) {
                if (!(flags & 1u /* DFS_MOVE_FLAG_REPLACE_IF_EXISTS */)) return ERROR_ALREADY_EXISTS;
                es.dfs_entries.erase(it);
                e = es.find_dfs_locked(oldp);
                break;
            }
        }
    }
    e->entry_path = std::move(newp);
    return NERR_Success_;
}

static WINAPI DWORD tt_NetDfsManagerGetConfigInfo(LPWSTR server, LPWSTR local_volume, LPWSTR share,
    NET_GUID_ *id, LPBYTE *buffer, DWORD *size, DWORD flags)
{
    (void)flags;
    if (buffer && !tt_mem_writable(buffer, sizeof(LPBYTE))) return ERROR_NOACCESS;
    if (size && !tt_mem_writable(size, sizeof(DWORD))) return ERROR_NOACCESS;
    if (buffer) *buffer = nullptr;
    if (size) *size = 0;
    if (id && !tt_mem_readable(id, sizeof(NET_GUID_))) return ERROR_NOACCESS;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string tmp;
    if (!read_guest_wstr(local_volume, tmp) || !read_guest_wstr(share, tmp))
        return ERROR_NOACCESS;
    return ERR_NOT_FOUND_;
}

/* ---- Config (lmconfig.h) ---- */

struct CONFIG_INFO_0_ {
    LPWSTR cfgi0_key;
    LPWSTR cfgi0_data;
};

static WINAPI DWORD tt_NetConfigSet(LPCWSTR server, LPCWSTR reserved1, LPCWSTR component,
    DWORD level, DWORD reserved2, LPBYTE buf, DWORD reserved3)
{
    if (reserved1 || reserved2 || reserved3) return ERROR_INVALID_PARAMETER;
    if (!component || !buf) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (level != 0) return ERR_INVALID_LEVEL_;
    if (!tt_mem_readable(buf, sizeof(CONFIG_INFO_0_))) return ERROR_NOACCESS;
    std::u16string comp, key, val;
    const auto *ci = (const CONFIG_INFO_0_ *)buf;
    if (!read_guest_wstr(component, comp) ||
        !read_guest_wstr(ci->cfgi0_key, key) ||
        !read_guest_wstr(ci->cfgi0_data, val))
        return ERROR_NOACCESS;
    if (comp.empty() || key.empty()) return ERROR_INVALID_PARAMETER;

    std::u16string ucomp = upper_u16(comp), ukey = upper_u16(key);
    auto &es = ext_state();
    tt::SysvScopedLock lk(es.mu);
    auto cit = es.config.find(ucomp);
    if (cit == es.config.end()) {
        size_t n1 = sizeof(decltype(es.config)::value_type) + sizeof(void *) * 4u + 64u;
        size_t n2 = sizeof(decltype(cit->second)::value_type) + sizeof(void *) * 4u + 64u;
        if (!tt::try_alloc_probe(n1 + n2)) return ERROR_NOT_ENOUGH_MEMORY;
        cit = es.config.emplace(std::move(ucomp), std::map<std::u16string, std::u16string>{}).first;
        cit->second.emplace(std::move(ukey), std::move(val));
    } else {
        auto kit = cit->second.find(ukey);
        if (kit != cit->second.end()) {
            kit->second = std::move(val);
        } else {
            size_t n2 = sizeof(decltype(cit->second)::value_type) + sizeof(void *) * 4u + 64u;
            if (!tt::try_alloc_probe(n2)) return ERROR_NOT_ENOUGH_MEMORY;
            cit->second.emplace(std::move(ukey), std::move(val));
        }
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetConfigGet(LPCWSTR server, LPCWSTR component, LPCWSTR parameter, LPBYTE *bufptr)
{
    if (!component || !parameter || !bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string comp, param;
    if (!read_guest_wstr(component, comp) || !read_guest_wstr(parameter, param))
        return ERROR_NOACCESS;
    std::u16string ucomp = upper_u16(comp), uparam = upper_u16(param);
    std::u16string val;
    {
        auto &es = ext_state();
        tt::SysvScopedLock lk(es.mu);
        auto cit = es.config.find(ucomp);
        if (cit == es.config.end()) return NERR_CfgCompNotFound_;
        auto pit = cit->second.find(uparam);
        if (pit == cit->second.end()) return NERR_CfgParamNotFound_;
        if (!tt::try_str_reserve(val, pit->second.size())) return ERROR_NOT_ENOUGH_MEMORY;
        val = pit->second;
    }
    size_t chars = 0, bytes = 0;
    if (!tt::checked_add(val.size(), (size_t)1, &chars) ||
        !tt::checked_mul(chars, sizeof(WCHAR), &bytes))
        return ERROR_NOT_ENOUGH_MEMORY;
    LPVOID p = nullptr;
    DWORD r = buf_alloc((DWORD)bytes, &p);
    if (r != NERR_Success_) return r;
    if (!val.empty()) memcpy(p, val.data(), val.size() * sizeof(WCHAR));
    static_cast<WCHAR *>(p)[val.size()] = 0;
    LPBYTE outp = static_cast<LPBYTE>(p);
    if (!tt_poke_copy(bufptr, &outp, sizeof(outp))) { buf_free(p); return ERROR_NOACCESS; }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetConfigGetAll(LPCWSTR server, LPCWSTR component, LPBYTE *bufptr)
{
    if (!component || !bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string comp;
    if (!read_guest_wstr(component, comp)) return ERROR_NOACCESS;

    std::u16string comp_u = upper_u16(comp);
    std::u16string multi;
    {
        auto &es = ext_state();
        tt::SysvScopedLock lk(es.mu);
        auto cit = es.config.find(comp_u);
        if (cit == es.config.end()) return NERR_CfgCompNotFound_;
        size_t total = 2u; /* trailing NUL(s) */
        for (const auto &kv : cit->second) {
            if (!tt::checked_add(total, kv.first.size(), &total) ||
                !tt::checked_add(total, (size_t)2u, &total) ||
                !tt::checked_add(total, kv.second.size(), &total))
                return ERROR_NOT_ENOUGH_MEMORY;
        }
        if (!tt::try_str_reserve(multi, total)) return ERROR_NOT_ENOUGH_MEMORY;
        for (const auto &kv : cit->second) {
            multi += kv.first;
            multi.push_back(u'=');
            multi += kv.second;
            multi.push_back(0);
        }
    }
    multi.push_back(0);
    if (multi.size() == 1) multi.push_back(0);
    size_t bytes = 0;
    if (!tt::checked_mul(multi.size(), sizeof(WCHAR), &bytes) || bytes > 0xFFFFFFFFu)
        return ERROR_NOT_ENOUGH_MEMORY;
    LPVOID p = nullptr;
    DWORD r = buf_alloc((DWORD)bytes, &p);
    if (r != NERR_Success_) return r;
    memcpy(p, multi.data(), bytes);
    LPBYTE outp = static_cast<LPBYTE>(p);
    if (!tt_poke_copy(bufptr, &outp, sizeof(outp))) { buf_free(p); return ERROR_NOACCESS; }
    return NERR_Success_;
}

/* ---- Alerts, Audit & ErrorLog (lmalert.h, lmaudit.h, lmerrlog.h) ---- */

struct HLOG_ {
    DWORD time;
    DWORD last_flags;
    DWORD offset;
    DWORD rec_offset;
};

struct AUDIT_ENTRY_ {
    DWORD ae_len;
    DWORD ae_reserved;
    DWORD ae_time;
    DWORD ae_type;
    DWORD ae_data_offset;
    DWORD ae_data_size;
};

struct ERROR_LOG_ {
    DWORD el_len;
    DWORD el_reserved;
    DWORD el_time;
    DWORD el_error;
    LPWSTR el_name;
    LPWSTR el_text;
    LPBYTE el_data;
    DWORD el_data_size;
    DWORD el_nstrings;
};

static WINAPI DWORD tt_NetAlertRaise(LPCWSTR alert_event_name, LPVOID buffer, DWORD buffer_size)
{
    if (!alert_event_name || !buffer || buffer_size < 16) return ERROR_INVALID_PARAMETER;
    std::u16string ev;
    if (!read_guest_wstr(alert_event_name, ev)) return ERROR_NOACCESS;
    if (ev.empty()) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(buffer, buffer_size)) return ERROR_NOACCESS;
    return NERR_Success_;
}

static WINAPI DWORD tt_NetAlertRaiseEx(LPCWSTR alert_event_name, LPVOID variable_info,
    DWORD variable_info_size, LPCWSTR service_name)
{
    if (!alert_event_name || !service_name) return ERROR_INVALID_PARAMETER;
    std::u16string ev, svc;
    if (!read_guest_wstr(alert_event_name, ev) || !read_guest_wstr(service_name, svc))
        return ERROR_NOACCESS;
    if (ev.empty() || svc.empty()) return ERROR_INVALID_PARAMETER;
    if (variable_info_size > 0) {
        if (!variable_info) return ERROR_INVALID_PARAMETER;
        if (!tt_mem_readable(variable_info, variable_info_size)) return ERROR_NOACCESS;
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetAuditWrite(DWORD type, LPBYTE buf, DWORD numbytes, LPCWSTR service, LPBYTE reserved)
{
    if (reserved != nullptr) return ERROR_INVALID_PARAMETER;
    if (numbytes > 0 && !buf) return ERROR_INVALID_PARAMETER;
    if (numbytes > 0 && !tt_mem_readable(buf, numbytes)) return ERROR_NOACCESS;
    std::u16string svc;
    if (!read_guest_wstr(service, svc)) return ERROR_NOACCESS;

    auto rec = tt::try_make_shared<AuditRec>();
    if (!rec) return ERROR_NOT_ENOUGH_MEMORY;
    rec->type = type;
    rec->time = (DWORD)time(nullptr);
    rec->service = std::move(svc);
    if (numbytes > 0) {
        if (!tt::try_alloc_probe(numbytes)) return ERROR_NOT_ENOUGH_MEMORY;
        rec->data.resize(numbytes);
        if (!tt_peek_copy(rec->data.data(), buf, numbytes)) return ERROR_NOACCESS;
    }

    auto &es = ext_state();
    tt::SysvScopedLock lk(es.mu);
    if (!tt::try_vec_grow(es.audits, es.audits.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    es.audits.push_back(std::move(rec));
    return NERR_Success_;
}

static WINAPI DWORD tt_NetAuditRead(LPCWSTR server, LPCWSTR service, HLOG_ *auditloghandle,
    DWORD offset, LPDWORD reserved1, DWORD reserved2, DWORD offsetflag,
    LPBYTE *bufptr, DWORD prefmaxlen, LPDWORD bytesread, LPDWORD totalavailable)
{
    (void)offset; (void)offsetflag;
    if (reserved1 || reserved2) return ERROR_INVALID_PARAMETER;
    if (!auditloghandle || !bufptr || !bytesread || !totalavailable) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(auditloghandle, sizeof(HLOG_)) ||
        !tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(bytesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalavailable, sizeof(DWORD)))
        return ERROR_NOACCESS;
    *bufptr = nullptr;
    *bytesread = 0;
    *totalavailable = 0;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string svc;
    if (!read_guest_wstr(service, svc)) return ERROR_NOACCESS;

    std::vector<std::shared_ptr<const AuditRec>> snap;
    {
        auto &es = ext_state();
        tt::SysvScopedLock lk(es.mu);
        if (!es.audits.empty()) {
            size_t snap_bytes = 0;
            if (!tt::checked_mul(es.audits.size(), sizeof(std::shared_ptr<const AuditRec>), &snap_bytes) ||
                !tt::try_alloc_probe(snap_bytes))
                return ERROR_NOT_ENOUGH_MEMORY;
            snap.reserve(es.audits.size());
            for (const auto &r : es.audits) snap.push_back(r);
        }
    }
    if (snap.empty()) return NERR_Success_;

    size_t max_take = (prefmaxlen == MAX_PREFERRED_LEN_) ? (size_t)0xFFFFFFFFu : (size_t)prefmaxlen;
    size_t total_bytes = 0;
    size_t take = 0;
    for (size_t i = 0; i < snap.size(); i++) {
        size_t entry_sz = 0;
        if (!tt::checked_add(sizeof(AUDIT_ENTRY_), snap[i]->data.size(), &entry_sz) ||
            !tt::checked_add(entry_sz, sizeof(DWORD), &entry_sz) ||
            entry_sz > 0xFFFFFFFFu)
            return ERROR_NOT_ENOUGH_MEMORY;
        size_t next_total = 0;
        if (!tt::checked_add(total_bytes, entry_sz, &next_total)) {
            if (take == 0) return ERROR_NOT_ENOUGH_MEMORY;
            break;
        }
        if (next_total <= max_take) {
            total_bytes = next_total;
            take = i + 1;
        } else {
            break;
        }
    }
    size_t all_bytes = total_bytes;
    for (size_t i = take; i < snap.size(); i++) {
        size_t entry_sz = 0;
        if (!tt::checked_add(sizeof(AUDIT_ENTRY_), snap[i]->data.size(), &entry_sz) ||
            !tt::checked_add(entry_sz, sizeof(DWORD), &entry_sz) ||
            !tt::checked_add(all_bytes, entry_sz, &all_bytes)) {
            all_bytes = 0xFFFFFFFFu;
            break;
        }
    }
    *totalavailable = all_bytes > 0xFFFFFFFFu ? 0xFFFFFFFFu : (DWORD)all_bytes;
    if (take == 0) return (prefmaxlen == MAX_PREFERRED_LEN_) ? (DWORD)ERROR_NOT_ENOUGH_MEMORY : (DWORD)NERR_BufTooSmall_;

    LPVOID raw = nullptr;
    DWORD ar = buf_alloc((DWORD)total_bytes, &raw);
    if (ar != NERR_Success_) return ar;
    BYTE *p = (BYTE *)raw;
    for (size_t i = 0; i < take; i++) {
        DWORD entry_sz = (DWORD)(sizeof(AUDIT_ENTRY_) + snap[i]->data.size() + sizeof(DWORD));
        auto *ae = (AUDIT_ENTRY_ *)p;
        ae->ae_len = entry_sz;
        ae->ae_reserved = 0;
        ae->ae_time = snap[i]->time;
        ae->ae_type = snap[i]->type;
        ae->ae_data_offset = (DWORD)sizeof(AUDIT_ENTRY_);
        ae->ae_data_size = (DWORD)snap[i]->data.size();
        if (!snap[i]->data.empty())
            memcpy(p + sizeof(AUDIT_ENTRY_), snap[i]->data.data(), snap[i]->data.size());
        memcpy(p + entry_sz - sizeof(DWORD), &entry_sz, sizeof(DWORD));
        p += entry_sz;
    }
    *bufptr = (LPBYTE)raw;
    *bytesread = (DWORD)total_bytes;
    return (take < snap.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_;
}

static WINAPI DWORD tt_NetAuditClear(LPCWSTR server, LPCWSTR backupfile, LPCWSTR service)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string bf, svc;
    if (!read_guest_wstr(backupfile, bf) || !read_guest_wstr(service, svc))
        return ERROR_NOACCESS;
    auto &es = ext_state();
    tt::SysvScopedLock lk(es.mu);
    es.audits.clear();
    return NERR_Success_;
}

static WINAPI DWORD tt_NetErrorLogWrite(LPBYTE reserved1, DWORD code, LPCWSTR component,
    LPBYTE buffer, DWORD numbytes, LPBYTE msgbuf, DWORD strcount, LPBYTE reserved2)
{
    if (reserved1 || reserved2) return ERROR_INVALID_PARAMETER;
    if (!component) return ERROR_INVALID_PARAMETER;
    std::u16string comp;
    if (!read_guest_wstr(component, comp)) return ERROR_NOACCESS;
    if (numbytes > 0 && (!buffer || !tt_mem_readable(buffer, numbytes)))
        return buffer ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;

    auto rec = tt::try_make_shared<ErrLogRec>();
    if (!rec) return ERROR_NOT_ENOUGH_MEMORY;
    rec->code = code;
    rec->time = (DWORD)time(nullptr);
    rec->component = std::move(comp);
    if (numbytes > 0) {
        if (!tt::try_alloc_probe(numbytes)) return ERROR_NOT_ENOUGH_MEMORY;
        rec->data.resize(numbytes);
        if (!tt_peek_copy(rec->data.data(), buffer, numbytes)) return ERROR_NOACCESS;
    }
    if (strcount > 0) {
        if (!msgbuf) return ERROR_INVALID_PARAMETER;
        size_t vec_bytes = 0;
        if (!tt::checked_mul((size_t)strcount, sizeof(std::u16string), &vec_bytes) ||
            !tt::try_alloc_probe(vec_bytes))
            return ERROR_NOT_ENOUGH_MEMORY;
        rec->strings.reserve(strcount);
        const WCHAR *cur = reinterpret_cast<const WCHAR *>(msgbuf);
        for (DWORD i = 0; i < strcount; i++) {
            size_t slen = 0, sbytes = 0;
            if (!tt_peek_len(cur, &slen)) return ERROR_NOACCESS;
            std::u16string s;
            if (slen > 0) {
                if (!tt::checked_mul(slen, sizeof(char16_t), &sbytes) ||
                    !tt::try_str_reset_resize(s, slen))
                    return ERROR_NOT_ENOUGH_MEMORY;
                if (!tt_peek_copy(s.data(), cur, sbytes)) return ERROR_NOACCESS;
            }
            cur += slen + 1;
            rec->strings.push_back(std::move(s));
        }
    }

    auto &es = ext_state();
    tt::SysvScopedLock lk(es.mu);
    if (!tt::try_vec_grow(es.errlogs, es.errlogs.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    es.errlogs.push_back(std::move(rec));
    return NERR_Success_;
}

static WINAPI DWORD tt_NetErrorLogRead(LPCWSTR server, LPWSTR reserved1, HLOG_ *errloghandle,
    DWORD offset, LPDWORD reserved2, DWORD reserved3, DWORD offsetflag,
    LPBYTE *bufptr, DWORD prefmaxlen, LPDWORD bytesread, LPDWORD totalbytes)
{
    (void)offset; (void)offsetflag;
    if (reserved1 || reserved2 || reserved3) return ERROR_INVALID_PARAMETER;
    if (!errloghandle || !bufptr || !bytesread || !totalbytes) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(errloghandle, sizeof(HLOG_)) ||
        !tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(bytesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalbytes, sizeof(DWORD)))
        return ERROR_NOACCESS;
    *bufptr = nullptr;
    *bytesread = 0;
    *totalbytes = 0;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;

    std::vector<std::shared_ptr<const ErrLogRec>> snap;
    {
        auto &es = ext_state();
        tt::SysvScopedLock lk(es.mu);
        if (!es.errlogs.empty()) {
            size_t snap_bytes = 0;
            if (!tt::checked_mul(es.errlogs.size(), sizeof(std::shared_ptr<const ErrLogRec>), &snap_bytes) ||
                !tt::try_alloc_probe(snap_bytes))
                return ERROR_NOT_ENOUGH_MEMORY;
            snap.reserve(es.errlogs.size());
            for (const auto &r : es.errlogs) snap.push_back(r);
        }
    }
    if (snap.empty()) return NERR_Success_;

    auto joined_text_bytes = [](const ErrLogRec &r, size_t *out) -> bool {
        size_t chars = 1; /* trailing NUL */
        for (const auto &s : r.strings) {
            if (!tt::checked_add(chars, s.size(), &chars) ||
                !tt::checked_add(chars, (size_t)1, &chars))
                return false;
        }
        return tt::checked_mul(chars, sizeof(WCHAR), out);
    };
    auto reserve_errlog = [&](FlatBuf &f, size_t i) {
        f.reserve_str(snap[i]->component);
        size_t tb = 0;
        if (!joined_text_bytes(*snap[i], &tb)) { f.overflow = true; return; }
        f.reserve_bytes(tb, 2);
        f.reserve_blob(snap[i]->data.size());
    };
    FlatBuf all_fb;
    fit_prefix_count(snap.size(), sizeof(ERROR_LOG_), MAX_PREFERRED_LEN_, reserve_errlog, all_fb);
    DWORD total_all = (all_fb.overflow || all_fb.total > 0xFFFFFFFFu) ? 0xFFFFFFFFu : (DWORD)all_fb.total;

    FlatBuf fb;
    size_t take = 0;
    if (prefmaxlen == MAX_PREFERRED_LEN_) {
        if (!all_fb.overflow && all_fb.total <= 0xFFFFFFFFu) {
            fb = all_fb;
            take = snap.size();
        } else {
            take = fit_prefix_count(snap.size(), sizeof(ERROR_LOG_), 0xFFFFFFFEu, reserve_errlog, fb);
        }
    } else {
        take = fit_prefix_count(snap.size(), sizeof(ERROR_LOG_), prefmaxlen, reserve_errlog, fb);
    }
    if (take == 0) {
        if (fb.overflow || prefmaxlen == MAX_PREFERRED_LEN_) return ERROR_NOT_ENOUGH_MEMORY;
        *totalbytes = total_all;
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    auto *arr = (ERROR_LOG_ *)fb.take_bytes(take * sizeof(ERROR_LOG_), 8);
    for (size_t i = 0; i < take; i++) {
        const ErrLogRec &r = *snap[i];
        arr[i].el_len = (DWORD)sizeof(ERROR_LOG_);
        arr[i].el_reserved = 0;
        arr[i].el_time = r.time;
        arr[i].el_error = r.code;
        arr[i].el_name = fb.put_str(r.component);
        size_t tb = 0;
        joined_text_bytes(r, &tb);
        WCHAR *txt = reinterpret_cast<WCHAR *>(fb.take_bytes(tb, 2));
        arr[i].el_text = txt;
        if (txt) {
            WCHAR *wp = txt;
            for (const auto &s : r.strings) {
                if (!s.empty()) { memcpy(wp, s.data(), s.size() * sizeof(WCHAR)); wp += s.size(); }
                *wp++ = 0;
            }
            *wp = 0;
        }
        arr[i].el_data = r.data.empty() ? nullptr : fb.put_blob(r.data.data(), r.data.size());
        arr[i].el_data_size = (DWORD)r.data.size();
        arr[i].el_nstrings = (DWORD)r.strings.size();
    }
    return publish_ext_buf(bufptr, fb.base, bytesread, (DWORD)fb.total, totalbytes, total_all,
        (take < snap.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_);
}

static WINAPI DWORD tt_NetErrorLogClear(LPCWSTR server, LPCWSTR backupfile, LPBYTE reserved)
{
    if (reserved != nullptr) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string bf;
    if (!read_guest_wstr(backupfile, bf)) return ERROR_NOACCESS;
    auto &es = ext_state();
    tt::SysvScopedLock lk(es.mu);
    es.errlogs.clear();
    return NERR_Success_;
}

/* ---- Messenger APIs (lmmsg.h) ---- */

struct MSG_INFO_0_ { LPWSTR msgi0_name; };
struct MSG_INFO_1_ { LPWSTR msgi1_name; DWORD msgi1_forward_flag; LPWSTR msgi1_forward; };

static WINAPI DWORD tt_NetMessageNameAdd(LPCWSTR servername, LPCWSTR msgname)
{
    if (!msgname) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string nm;
    if (!read_guest_wstr(msgname, nm)) return ERROR_NOACCESS;
    if (nm.empty() || nm.size() > 15) return ERROR_INVALID_NAME;

    std::u16string up = upper_u16(nm);
    auto &es = ext_state();
    tt::SysvScopedLock lk(es.mu);
    if (!es.ensure_msg_init_locked()) return ERROR_NOT_ENOUGH_MEMORY;
    for (const auto &m : es.msg_names)
        if (ieq_u16(m, up)) return NERR_DuplicateName_;
    if (!tt::try_vec_grow(es.msg_names, es.msg_names.size() + 1u))
        return ERROR_NOT_ENOUGH_MEMORY;
    es.msg_names.push_back(std::move(up));
    return NERR_Success_;
}

static WINAPI DWORD tt_NetMessageNameDel(LPCWSTR servername, LPCWSTR msgname)
{
    if (!msgname) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string nm;
    if (!read_guest_wstr(msgname, nm)) return ERROR_NOACCESS;
    if (nm.empty()) return NERR_NameNotFound_;

    auto &es = ext_state();
    tt::SysvScopedLock lk(es.mu);
    if (!es.ensure_msg_init_locked()) return ERROR_NOT_ENOUGH_MEMORY;
    for (auto it = es.msg_names.begin(); it != es.msg_names.end(); ++it) {
        if (ieq_u16(*it, nm)) {
            es.msg_names.erase(it);
            return NERR_Success_;
        }
    }
    return NERR_NameNotFound_;
}

static WINAPI DWORD tt_NetMessageNameEnum(LPCWSTR servername, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resume_handle)
{
    if (!bufptr || !entriesread || !totalentries) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resume_handle && !tt_mem_writable(resume_handle, sizeof(DWORD))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    *entriesread = 0;
    *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level != 0 && level != 1) return ERR_INVALID_LEVEL_;

    DWORD start = resume_handle ? *resume_handle : 0;
    std::vector<std::u16string> snap;
    bool oom = false;
    {
        auto &es = ext_state();
        tt::SysvScopedLock lk(es.mu);
        if (!es.ensure_msg_init_locked()) {
            oom = true;
        } else if (start < es.msg_names.size()) {
            size_t cnt = es.msg_names.size() - start;
            if (!tt::try_vec_grow(snap, cnt)) {
                oom = true;
            } else {
                for (size_t i = start; i < es.msg_names.size(); i++) {
                    std::u16string cp;
                    if (!tt::try_str_reserve(cp, es.msg_names[i].size())) { oom = true; break; }
                    cp.assign(es.msg_names[i]);
                    snap.push_back(std::move(cp));
                }
            }
        }
    }
    if (oom) return ERROR_NOT_ENOUGH_MEMORY;
    if (snap.empty()) {
        if (resume_handle) *resume_handle = 0;
        return NERR_Success_;
    }
    size_t elem_sz = (level == 0) ? sizeof(MSG_INFO_0_) : sizeof(MSG_INFO_1_);
    std::u16string empty;
    FlatBuf fb;
    size_t take = fit_prefix_count(snap.size(), elem_sz, prefmaxlen,
        [&](FlatBuf &f, size_t i) {
            f.reserve_str(snap[i]);
            if (level == 1) f.reserve_str(empty);
        }, fb);
    if (take == 0) {
        if (fb.overflow) return ERROR_NOT_ENOUGH_MEMORY;
        *totalentries = (DWORD)snap.size();
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    BYTE *arr = fb.take_bytes(take * elem_sz, 8);
    for (size_t i = 0; i < take; i++) {
        if (level == 0) {
            ((MSG_INFO_0_ *)arr)[i].msgi0_name = fb.put_str(snap[i]);
        } else {
            ((MSG_INFO_1_ *)arr)[i].msgi1_name = fb.put_str(snap[i]);
            ((MSG_INFO_1_ *)arr)[i].msgi1_forward_flag = 0;
            ((MSG_INFO_1_ *)arr)[i].msgi1_forward = fb.put_str(empty);
        }
    }
    DWORD ret = (take < snap.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_;
    DWORD pr = publish_ext_buf(bufptr, fb.base, entriesread, (DWORD)take, totalentries, (DWORD)snap.size(), ret);
    if (pr == ret && resume_handle) {
        DWORD rh = (take < snap.size()) ? (start + (DWORD)take) : 0u;
        if (!tt_poke_copy(resume_handle, &rh, sizeof(rh))) {
            LPBYTE nil = nullptr;
            DWORD zero = 0;
            buf_free(fb.base);
            (void)tt_poke_copy(bufptr, &nil, sizeof(nil));
            (void)tt_poke_copy(entriesread, &zero, sizeof(zero));
            (void)tt_poke_copy(totalentries, &zero, sizeof(zero));
            return ERROR_NOACCESS;
        }
    }
    return pr;
}

static WINAPI DWORD tt_NetMessageNameGetInfo(LPCWSTR servername, LPCWSTR msgname, DWORD level, LPBYTE *bufptr)
{
    if (!msgname || !bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level != 0 && level != 1) return ERR_INVALID_LEVEL_;
    std::u16string nm, found;
    if (!read_guest_wstr(msgname, nm)) return ERROR_NOACCESS;
    {
        auto &es = ext_state();
        tt::SysvScopedLock lk(es.mu);
        if (!es.ensure_msg_init_locked()) return ERROR_NOT_ENOUGH_MEMORY;
        bool ok = false;
        for (const auto &m : es.msg_names) {
            if (ieq_u16(m, nm)) {
                if (!tt::try_str_reserve(found, m.size())) return ERROR_NOT_ENOUGH_MEMORY;
                found.assign(m);
                ok = true;
                break;
            }
        }
        if (!ok) return NERR_NameNotFound_;
    }
    std::u16string empty;
    FlatBuf fb;
    if (level == 0) {
        fb.reserve_bytes(sizeof(MSG_INFO_0_), 8);
        fb.reserve_str(found);
        if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
        auto *m0 = (MSG_INFO_0_ *)fb.take_bytes(sizeof(MSG_INFO_0_), 8);
        m0->msgi0_name = fb.put_str(found);
    } else {
        fb.reserve_bytes(sizeof(MSG_INFO_1_), 8);
        fb.reserve_str(found);
        fb.reserve_str(empty);
        if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
        auto *m1 = (MSG_INFO_1_ *)fb.take_bytes(sizeof(MSG_INFO_1_), 8);
        m1->msgi1_name = fb.put_str(found);
        m1->msgi1_forward_flag = 0;
        m1->msgi1_forward = fb.put_str(empty);
    }
    if (!tt_poke_copy(bufptr, &fb.base, sizeof(fb.base))) { buf_free(fb.base); return ERROR_NOACCESS; }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetMessageBufferSend(LPCWSTR servername, LPCWSTR msgname, LPCWSTR fromname,
    LPBYTE buf, DWORD buflen)
{
    if (!msgname) return ERROR_INVALID_PARAMETER;
    if (buflen > 0 && !buf) return ERROR_INVALID_PARAMETER;
    if (buflen > 0 && !tt_mem_readable(buf, buflen)) return ERROR_NOACCESS;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string to, from;
    if (!read_guest_wstr(msgname, to) || !read_guest_wstr(fromname, from))
        return ERROR_NOACCESS;
    if (to.empty()) return ERROR_INVALID_PARAMETER;
    auto &es = ext_state();
    tt::SysvScopedLock lk(es.mu);
    if (!es.ensure_msg_init_locked()) return ERROR_NOT_ENOUGH_MEMORY;
    for (const auto &m : es.msg_names)
        if (ieq_u16(m, to)) return NERR_Success_;
    return NERR_NameNotFound_;
}

/* ---- Legacy LAN Manager Services (lmsvc.h) ---- */

struct SERVICE_INFO_0_ { LPWSTR svci0_name; };
struct SERVICE_INFO_1_ { LPWSTR svci1_name; DWORD svci1_status; DWORD svci1_code; DWORD svci1_pid; };
struct SERVICE_INFO_2_ {
    LPWSTR svci2_name;
    DWORD  svci2_status;
    DWORD  svci2_code;
    DWORD  svci2_pid;
    LPWSTR svci2_text;
    DWORD  svci2_specific_error;
    LPWSTR svci2_display_name;
};

struct LmServiceDesc { const char16_t *name; const char16_t *display; };
static const LmServiceDesc k_lm_services[] = {
    { u"LanmanWorkstation", u"Workstation" },
    { u"LanmanServer",      u"Server" },
    { u"Netlogon",          u"Netlogon" },
    { u"Browser",           u"Computer Browser" },
};

static DWORD pack_service_list(const std::vector<LmServiceDesc> &list, DWORD level, DWORD prefmaxlen,
    LPBYTE *bufptr, LPDWORD entriesread, LPDWORD totalentries)
{
    size_t elem_sz = (level == 0) ? sizeof(SERVICE_INFO_0_)
                   : (level == 1) ? sizeof(SERVICE_INFO_1_)
                   : (level == 2) ? sizeof(SERVICE_INFO_2_) : 0;
    if (!elem_sz) return ERR_INVALID_LEVEL_;
    if (list.empty()) {
        *bufptr = nullptr;
        if (entriesread) *entriesread = 0;
        if (totalentries) *totalentries = 0;
        return NERR_Success_;
    }
    std::u16string empty;
    FlatBuf fb;
    size_t take = fit_prefix_count(list.size(), elem_sz, prefmaxlen,
        [&](FlatBuf &f, size_t i) {
            f.reserve_str(list[i].name);
            if (level == 2) { f.reserve_str(empty); f.reserve_str(list[i].display); }
        }, fb);
    if (take == 0) {
        if (fb.overflow) return ERROR_NOT_ENOUGH_MEMORY;
        if (totalentries) *totalentries = (DWORD)list.size();
        return NERR_BufTooSmall_;
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    BYTE *arr = fb.take_bytes(take * elem_sz, 8);
    for (size_t i = 0; i < take; i++) {
        BYTE *ep = arr + i * elem_sz;
        if (level == 0) {
            ((SERVICE_INFO_0_ *)ep)->svci0_name = fb.put_str(list[i].name);
        } else if (level == 1) {
            auto *s = (SERVICE_INFO_1_ *)ep;
            s->svci1_name = fb.put_str(list[i].name);
            s->svci1_status = 0x0001u /* SERVICE_INSTALLED */ | 0x0000u /* SERVICE_ACTIVE */;
            s->svci1_code = 0;
            s->svci1_pid = 4;
        } else {
            auto *s = (SERVICE_INFO_2_ *)ep;
            s->svci2_name = fb.put_str(list[i].name);
            s->svci2_status = 0x0001u;
            s->svci2_code = 0;
            s->svci2_pid = 4;
            s->svci2_text = fb.put_str(empty);
            s->svci2_specific_error = 0;
            s->svci2_display_name = fb.put_str(list[i].display);
        }
    }
    return publish_ext_buf(bufptr, fb.base, entriesread, (DWORD)take, totalentries, (DWORD)list.size(),
        (take < list.size()) ? (DWORD)ERROR_MORE_DATA : (DWORD)NERR_Success_);
}

static WINAPI DWORD tt_NetServiceEnum(LPCWSTR servername, DWORD level, LPBYTE *bufptr,
    DWORD prefmaxlen, LPDWORD entriesread, LPDWORD totalentries, LPDWORD resume_handle)
{
    if (!bufptr || !entriesread || !totalentries) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entriesread, sizeof(DWORD)) ||
        !tt_mem_writable(totalentries, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resume_handle && !tt_mem_writable(resume_handle, sizeof(DWORD))) return ERROR_NOACCESS;
    *bufptr = nullptr; *entriesread = 0; *totalentries = 0;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level > 2) return ERR_INVALID_LEVEL_;
    DWORD start = resume_handle ? *resume_handle : 0;
    std::vector<LmServiceDesc> list;
    for (size_t i = start; i < sizeof(k_lm_services) / sizeof(k_lm_services[0]); i++)
        list.push_back(k_lm_services[i]);
    DWORD r = pack_service_list(list, level, prefmaxlen, bufptr, entriesread, totalentries);
    if (resume_handle) {
        if (r == ERROR_MORE_DATA) *resume_handle = start + *entriesread;
        else if (r == NERR_Success_) *resume_handle = 0;
    }
    return r;
}

static WINAPI DWORD tt_NetServiceGetInfo(LPCWSTR servername, LPCWSTR service, DWORD level, LPBYTE *bufptr)
{
    if (!service || !bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    if (level > 2) return ERR_INVALID_LEVEL_;
    std::u16string svc;
    if (!read_guest_wstr(service, svc)) return ERROR_NOACCESS;
    for (const auto &d : k_lm_services) {
        if (ieq_u16(svc, d.name) || ieq_u16(svc, d.display)) {
            std::vector<LmServiceDesc> one = { d };
            return pack_service_list(one, level, MAX_PREFERRED_LEN_, bufptr, nullptr, nullptr);
        }
    }
    return NERR_ServiceNotInstalled_;
}

static WINAPI DWORD tt_NetServiceControl(LPCWSTR servername, LPCWSTR service, DWORD opcode, DWORD arg, LPBYTE *bufptr)
{
    (void)opcode; (void)arg;
    if (!service || !bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string svc;
    if (!read_guest_wstr(service, svc)) return ERROR_NOACCESS;
    for (const auto &d : k_lm_services) {
        if (ieq_u16(svc, d.name) || ieq_u16(svc, d.display)) {
            std::vector<LmServiceDesc> one = { d };
            return pack_service_list(one, 2, MAX_PREFERRED_LEN_, bufptr, nullptr, nullptr);
        }
    }
    return NERR_ServiceNotInstalled_;
}

static WINAPI DWORD tt_NetServiceInstall(LPCWSTR servername, LPCWSTR service, DWORD argc, LPCWSTR *argv, LPBYTE *bufptr)
{
    (void)argc; (void)argv;
    if (!service || !bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    DWORD err = 0;
    if (!is_local_server(servername, &err)) return err;
    std::u16string svc;
    if (!read_guest_wstr(service, svc)) return ERROR_NOACCESS;
    return NERR_BadServiceName_;
}

/* ============================================================================
 * 4. Directory Services, Forest Trust, Netlogon & Browser APIs
 * ============================================================================ */

struct LSA_UNICODE_STRING_ {
    USHORT Length;
    USHORT MaximumLength;
    LPWSTR Buffer;
};

struct LSA_FOREST_TRUST_BINARY_DATA_ {
    ULONG Length;
    LPBYTE Buffer;
};

struct LSA_FOREST_TRUST_DOMAIN_INFO_ {
    void *Sid;
    LSA_UNICODE_STRING_ DnsName;
    LSA_UNICODE_STRING_ NetbiosName;
};

struct alignas(8) LSA_FOREST_TRUST_RECORD_ {
    ULONG Flags;
    ULONG ForestTrustType;
    int64_t Time;
    union {
        LSA_UNICODE_STRING_ TopLevelName;
        LSA_FOREST_TRUST_DOMAIN_INFO_ DomainInfo;
        LSA_FOREST_TRUST_BINARY_DATA_ Data;
    } ForestTrustData;
};

struct LSA_FOREST_TRUST_INFORMATION_ {
    ULONG RecordCount;
    LSA_FOREST_TRUST_RECORD_ **Entries;
};

static DWORD ds_validate_subnet_u16(const std::u16string &s)
{
    size_t slash = s.find(u'/');
    if (slash == std::u16string::npos || slash == 0 || slash + 1 >= s.size())
        return ERROR_INVALID_NAME;
    std::u16string addr = s.substr(0, slash);
    std::u16string pfx  = s.substr(slash + 1);
    if (pfx.size() > 3) return ERROR_INVALID_NAME;
    DWORD bits = 0;
    for (char16_t c : pfx) {
        if (!is_ascii_digit(c)) return ERROR_INVALID_NAME;
        bits = bits * 10 + (DWORD)(c - '0');
    }
    /* IPv4 CIDR: a.b.c.d/0..32 */
    if (addr.find(u':') == std::u16string::npos) {
        if (bits > 32) return ERROR_INVALID_NAME;
        int octets = 0;
        size_t i = 0;
        while (i < addr.size()) {
            if (octets >= 4) return ERROR_INVALID_NAME;
            size_t dot = addr.find(u'.', i);
            std::u16string part = (dot == std::u16string::npos) ? addr.substr(i) : addr.substr(i, dot - i);
            if (part.empty() || part.size() > 3) return ERROR_INVALID_NAME;
            DWORD v = 0;
            for (char16_t c : part) {
                if (!is_ascii_digit(c)) return ERROR_INVALID_NAME;
                v = v * 10 + (DWORD)(c - '0');
            }
            if (v > 255) return ERROR_INVALID_NAME;
            octets++;
            if (dot == std::u16string::npos) break;
            if (dot + 1 >= addr.size()) return ERROR_INVALID_NAME;
            i = dot + 1;
        }
        return (octets == 4) ? (DWORD)NERR_Success_ : (DWORD)ERROR_INVALID_NAME;
    }
    /* IPv6 CIDR: hex + colons / 0..128 */
    if (bits > 128) return ERROR_INVALID_NAME;
    for (char16_t c : addr) {
        bool ok = is_ascii_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':' || c == '.';
        if (!ok) return ERROR_INVALID_NAME;
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_DsValidateSubnetName(LPCWSTR subnet_name)
{
    if (!subnet_name) return ERROR_INVALID_NAME;
    std::u16string s;
    if (!read_guest_wstr(subnet_name, s)) return ERROR_NOACCESS;
    return ds_validate_subnet_u16(s);
}

static WINAPI DWORD tt_DsGetForestTrustInformationW(LPCWSTR server_name, LPCWSTR trusted_domain_name,
    DWORD flags, LSA_FOREST_TRUST_INFORMATION_ **forest_trust_info)
{
    (void)flags;
    if (!forest_trust_info) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(forest_trust_info, sizeof(LSA_FOREST_TRUST_INFORMATION_ *)))
        return ERROR_NOACCESS;
    *forest_trust_info = nullptr;
    DWORD err = 0;
    if (!is_local_server(server_name, &err)) return err;
    std::u16string dom;
    if (!read_guest_wstr(trusted_domain_name, dom)) return ERROR_NOACCESS;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsMergeForestTrustInformationW(LPCWSTR domain_name,
    LSA_FOREST_TRUST_INFORMATION_ *new_fti, LSA_FOREST_TRUST_INFORMATION_ *old_fti,
    LSA_FOREST_TRUST_INFORMATION_ **merged_fti)
{
    if (!domain_name || !new_fti || !merged_fti) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(merged_fti, sizeof(LSA_FOREST_TRUST_INFORMATION_ *)) ||
        !tt_poke(merged_fti, (LSA_FOREST_TRUST_INFORMATION_ *)nullptr))
        return ERROR_NOACCESS;
    std::u16string dom;
    if (!read_guest_wstr(domain_name, dom)) return ERROR_NOACCESS;
    if (dom.empty()) return ERROR_INVALID_PARAMETER;

    LSA_FOREST_TRUST_INFORMATION_ new_hdr{}, old_hdr{};
    if (!tt_mem_readable(new_fti, sizeof(new_hdr)) || !tt_peek_copy(&new_hdr, new_fti, sizeof(new_hdr)))
        return ERROR_NOACCESS;
    if (old_fti && (!tt_mem_readable(old_fti, sizeof(old_hdr)) || !tt_peek_copy(&old_hdr, old_fti, sizeof(old_hdr))))
        return ERROR_NOACCESS;

    ULONG ncount = new_hdr.RecordCount;
    ULONG ocount = old_fti ? old_hdr.RecordCount : 0;
    size_t total = 0;
    if (!tt::checked_add((size_t)ncount, (size_t)ocount, &total))
        return ERROR_INVALID_PARAMETER;
    std::vector<LSA_FOREST_TRUST_RECORD_ *> new_ptrs, old_ptrs;
    if (ncount > 0) {
        size_t b = 0;
        if (!new_hdr.Entries || !tt::checked_mul((size_t)ncount, sizeof(LSA_FOREST_TRUST_RECORD_ *), &b) ||
            !tt_mem_readable(new_hdr.Entries, b))
            return new_hdr.Entries ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
        if (!tt::try_vec_grow(new_ptrs, ncount)) return ERROR_NOT_ENOUGH_MEMORY;
        new_ptrs.resize(ncount);
        if (!tt_peek_copy(new_ptrs.data(), new_hdr.Entries, b)) return ERROR_NOACCESS;
    }
    if (ocount > 0) {
        size_t b = 0;
        if (!old_hdr.Entries || !tt::checked_mul((size_t)ocount, sizeof(LSA_FOREST_TRUST_RECORD_ *), &b) ||
            !tt_mem_readable(old_hdr.Entries, b))
            return old_hdr.Entries ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
        if (!tt::try_vec_grow(old_ptrs, ocount)) return ERROR_NOT_ENOUGH_MEMORY;
        old_ptrs.resize(ocount);
        if (!tt_peek_copy(old_ptrs.data(), old_hdr.Entries, b)) return ERROR_NOACCESS;
    }

    struct RecCopy {
        ULONG flags = 0;
        ULONG type = 0;
        int64_t time = 0;
        std::u16string tln;
        std::vector<BYTE> sid;
        std::u16string dns_name;
        std::u16string netbios_name;
        std::vector<BYTE> bin_data;
    };
    size_t total_payload = 0;
    auto charge_payload = [&](size_t bytes) -> bool {
        size_t next = 0;
        if (!tt::checked_add(total_payload, bytes, &next))
            return false;
        total_payload = next;
        return true;
    };
    auto read_lsa_ustr = [&](const LSA_UNICODE_STRING_ &us, std::u16string &out) -> DWORD {
        out.clear();
        if (us.Length == 0) return NERR_Success_;
        if ((us.Length & 1u) != 0 || us.Length > 65532u) return ERROR_INVALID_PARAMETER;
        if (!us.Buffer) return ERROR_INVALID_PARAMETER;
        if (!tt_mem_readable(us.Buffer, us.Length)) return ERROR_NOACCESS;
        if (!charge_payload(us.Length)) return ERROR_NOT_ENOUGH_MEMORY;
        size_t wlen = us.Length / sizeof(WCHAR);
        if (!tt::try_str_reset_resize(out, wlen)) return ERROR_NOT_ENOUGH_MEMORY;
        if (!tt_peek_copy(&out[0], us.Buffer, us.Length)) { out.clear(); return ERROR_NOACCESS; }
        return NERR_Success_;
    };
    std::vector<RecCopy> recs;
    auto collect = [&](const std::vector<LSA_FOREST_TRUST_RECORD_ *> &ptrs) -> DWORD {
        for (LSA_FOREST_TRUST_RECORD_ *r : ptrs) {
            if (!r) return ERROR_INVALID_PARAMETER;
            LSA_FOREST_TRUST_RECORD_ rec{};
            if (!tt_mem_readable(r, sizeof(rec)) || !tt_peek_copy(&rec, r, sizeof(rec)))
                return ERROR_NOACCESS;
            RecCopy c;
            c.flags = rec.Flags;
            c.type  = rec.ForestTrustType;
            c.time  = rec.Time;
            if (c.type == 0 || c.type == 1) {
                DWORD sr = read_lsa_ustr(rec.ForestTrustData.TopLevelName, c.tln);
                if (sr != NERR_Success_) return sr;
            } else if (c.type == 2) {
                const auto &di = rec.ForestTrustData.DomainInfo;
                if (di.Sid) {
                    BYTE sid_hdr[8];
                    if (!tt_mem_readable(di.Sid, 8) || !tt_peek_copy(sid_hdr, di.Sid, 8)) return ERROR_NOACCESS;
                    if (sid_hdr[0] != 1 || sid_hdr[1] > 15) return ERROR_INVALID_PARAMETER;
                    size_t slen = 8u + 4u * (size_t)sid_hdr[1];
                    if (!tt_mem_readable(di.Sid, slen)) return ERROR_NOACCESS;
                    if (!charge_payload(slen) || !tt::try_vec_grow(c.sid, slen)) return ERROR_NOT_ENOUGH_MEMORY;
                    c.sid.resize(slen);
                    if (!tt_peek_copy(c.sid.data(), di.Sid, slen)) return ERROR_NOACCESS;
                    if (c.sid[0] != 1 || c.sid[1] != sid_hdr[1]) return ERROR_INVALID_PARAMETER;
                }
                DWORD sr = read_lsa_ustr(di.DnsName, c.dns_name);
                if (sr != NERR_Success_) return sr;
                sr = read_lsa_ustr(di.NetbiosName, c.netbios_name);
                if (sr != NERR_Success_) return sr;
            } else {
                const auto &bd = rec.ForestTrustData.Data;
                if (bd.Length > 0) {
                    if (!bd.Buffer) return ERROR_INVALID_PARAMETER;
                    if (!tt_mem_readable(bd.Buffer, bd.Length)) return ERROR_NOACCESS;
                    if (!charge_payload(bd.Length) || !tt::try_vec_grow(c.bin_data, bd.Length)) return ERROR_NOT_ENOUGH_MEMORY;
                    c.bin_data.resize(bd.Length);
                    if (!tt_peek_copy(c.bin_data.data(), bd.Buffer, bd.Length)) return ERROR_NOACCESS;
                }
            }
            bool dup = false;
            for (const auto &e : recs) {
                if (e.type != c.type) continue;
                if (c.type == 0 || c.type == 1) {
                    if (ieq_u16(e.tln, c.tln)) { dup = true; break; }
                } else if (c.type == 2) {
                    if (e.sid == c.sid && ieq_u16(e.dns_name, c.dns_name) && ieq_u16(e.netbios_name, c.netbios_name)) {
                        dup = true; break;
                    }
                } else {
                    if (e.bin_data == c.bin_data) { dup = true; break; }
                }
            }
            if (!dup) {
                if (!tt::try_vec_grow(recs, recs.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
                recs.push_back(std::move(c));
            }
        }
        return NERR_Success_;
    };
    DWORD cr = collect(new_ptrs);
    if (cr != NERR_Success_) return cr;
    cr = collect(old_ptrs);
    if (cr != NERR_Success_) return cr;

    FlatBuf fb;
    fb.reserve_bytes(sizeof(LSA_FOREST_TRUST_INFORMATION_), 8);
    if (!recs.empty()) {
        size_t ptr_b = 0, rec_b = 0;
        if (!tt::checked_mul(recs.size(), sizeof(LSA_FOREST_TRUST_RECORD_ *), &ptr_b) ||
            !tt::checked_mul(recs.size(), sizeof(LSA_FOREST_TRUST_RECORD_), &rec_b))
            return ERROR_NOT_ENOUGH_MEMORY;
        fb.reserve_bytes(ptr_b, 8);
        fb.reserve_bytes(rec_b, 8);
        for (const auto &r : recs) {
            if (r.type == 0 || r.type == 1) {
                if (!r.tln.empty()) fb.reserve_str(r.tln);
            } else if (r.type == 2) {
                if (!r.sid.empty()) fb.reserve_blob(r.sid.size());
                if (!r.dns_name.empty()) fb.reserve_str(r.dns_name);
                if (!r.netbios_name.empty()) fb.reserve_str(r.netbios_name);
            } else {
                if (!r.bin_data.empty()) fb.reserve_blob(r.bin_data.size());
            }
        }
    }
    if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
    auto *out = (LSA_FOREST_TRUST_INFORMATION_ *)fb.take_bytes(sizeof(LSA_FOREST_TRUST_INFORMATION_), 8);
    out->RecordCount = (ULONG)recs.size();
    out->Entries = nullptr;
    if (!recs.empty()) {
        out->Entries = (LSA_FOREST_TRUST_RECORD_ **)fb.take_bytes(recs.size() * sizeof(LSA_FOREST_TRUST_RECORD_ *), 8);
        auto *pool = (LSA_FOREST_TRUST_RECORD_ *)fb.take_bytes(recs.size() * sizeof(LSA_FOREST_TRUST_RECORD_), 8);
        auto put_lsa_ustr = [&](LSA_UNICODE_STRING_ &dst, const std::u16string &s) {
            if (s.empty()) { dst.Buffer = nullptr; dst.Length = 0; dst.MaximumLength = 0; return; }
            dst.Buffer = fb.put_str(s);
            dst.Length = (USHORT)(s.size() * sizeof(WCHAR));
            dst.MaximumLength = (USHORT)((s.size() + 1) * sizeof(WCHAR));
        };
        for (size_t i = 0; i < recs.size(); i++) {
            out->Entries[i] = &pool[i];
            pool[i].Flags = recs[i].flags;
            pool[i].ForestTrustType = recs[i].type;
            pool[i].Time = recs[i].time;
            if (recs[i].type == 0 || recs[i].type == 1) {
                put_lsa_ustr(pool[i].ForestTrustData.TopLevelName, recs[i].tln);
            } else if (recs[i].type == 2) {
                pool[i].ForestTrustData.DomainInfo.Sid = recs[i].sid.empty()
                    ? nullptr : fb.put_blob(recs[i].sid.data(), recs[i].sid.size());
                put_lsa_ustr(pool[i].ForestTrustData.DomainInfo.DnsName, recs[i].dns_name);
                put_lsa_ustr(pool[i].ForestTrustData.DomainInfo.NetbiosName, recs[i].netbios_name);
            } else {
                pool[i].ForestTrustData.Data.Length = (ULONG)recs[i].bin_data.size();
                pool[i].ForestTrustData.Data.Buffer = recs[i].bin_data.empty()
                    ? nullptr : fb.put_blob(recs[i].bin_data.data(), recs[i].bin_data.size());
            }
        }
    }
    if (!tt_poke(merged_fti, out)) {
        tt_heap_free(out);
        return ERROR_NOACCESS;
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_DsAddressToSiteNames(LPCWSTR computer_name, DWORD entry_count,
    void *socket_addresses, LPWSTR **site_names)
{
    if (!site_names) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(site_names, sizeof(LPWSTR *))) return ERROR_NOACCESS;
    *site_names = nullptr;
    DWORD err = 0;
    if (!is_local_server(computer_name, &err)) return err;
    if (entry_count == 0 || !socket_addresses) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(socket_addresses, sizeof(void *))) return ERROR_NOACCESS;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsAddressToSiteNamesEx(LPCWSTR computer_name, DWORD entry_count,
    void *socket_addresses, LPWSTR **site_names, LPWSTR **subnet_names)
{
    if (!site_names || !subnet_names) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(site_names, sizeof(LPWSTR *)) ||
        !tt_mem_writable(subnet_names, sizeof(LPWSTR *))) return ERROR_NOACCESS;
    *site_names = nullptr;
    *subnet_names = nullptr;
    DWORD err = 0;
    if (!is_local_server(computer_name, &err)) return err;
    if (entry_count == 0 || !socket_addresses) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(socket_addresses, sizeof(void *))) return ERROR_NOACCESS;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsDeregisterDnsHostRecords(LPWSTR server_name, LPWSTR dns_domain_name,
    NET_GUID_ *domain_guid, NET_GUID_ *dsa_guid, LPWSTR dns_host_name)
{
    DWORD err = 0;
    if (!is_local_server(server_name, &err)) return err;
    std::u16string tmp;
    if (!read_guest_wstr(dns_domain_name, tmp) || !read_guest_wstr(dns_host_name, tmp))
        return ERROR_NOACCESS;
    if (domain_guid && !tt_mem_readable(domain_guid, sizeof(NET_GUID_))) return ERROR_NOACCESS;
    if (dsa_guid && !tt_mem_readable(dsa_guid, sizeof(NET_GUID_))) return ERROR_NOACCESS;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsGetDcSiteCoverage(LPCWSTR server_name, PULONG entry_count, LPWSTR **site_names)
{
    if (!entry_count || !site_names) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(entry_count, sizeof(ULONG)) || !tt_mem_writable(site_names, sizeof(LPWSTR *)))
        return ERROR_NOACCESS;
    *entry_count = 0;
    *site_names = nullptr;
    DWORD err = 0;
    if (!is_local_server(server_name, &err)) return err;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsGetDcNext(HANDLE ctx, PULONG sock_addr_count, void **sock_addrs, LPWSTR *dns_host_name)
{
    if (sock_addr_count && !tt_mem_writable(sock_addr_count, sizeof(ULONG))) return ERROR_NOACCESS;
    if (sock_addrs && !tt_mem_writable(sock_addrs, sizeof(void *))) return ERROR_NOACCESS;
    if (dns_host_name && !tt_mem_writable(dns_host_name, sizeof(LPWSTR))) return ERROR_NOACCESS;
    if (sock_addr_count) *sock_addr_count = 0;
    if (sock_addrs) *sock_addrs = nullptr;
    if (dns_host_name) *dns_host_name = nullptr;
    if (!dc_ctx_valid(ctx)) return ERROR_INVALID_HANDLE;
    return ERROR_NO_MORE_ITEMS;   /* not domain-joined: the DC list is empty */
}

static WINAPI void tt_DsGetDcClose(HANDLE ctx)
{
    dc_ctx_close(ctx);
}

static WINAPI LONG tt_NetEnumerateTrustedDomains(LPWSTR server_name, LPWSTR *domain_names)
{
    if (!domain_names) return (LONG)0xC000000Du; /* STATUS_INVALID_PARAMETER */
    if (!tt_mem_writable(domain_names, sizeof(LPWSTR))) return (LONG)0xC0000005u; /* STATUS_ACCESS_VIOLATION */
    *domain_names = nullptr;
    DWORD err = 0;
    if (!is_local_server(server_name, &err)) return (LONG)0xC00000B5u;
    LPVOID p = nullptr;
    if (buf_alloc(sizeof(WCHAR) * 2, &p) != NERR_Success_) return (LONG)0xC0000017u; /* STATUS_NO_MEMORY */
    static_cast<WCHAR *>(p)[0] = 0;
    static_cast<WCHAR *>(p)[1] = 0;
    *domain_names = static_cast<LPWSTR>(p);
    return 0; /* STATUS_SUCCESS */
}

/* ---- Netlogon & Browser Control ---- */

struct NETLOGON_INFO_1_ {
    DWORD netlog1_flags;
    DWORD netlog1_pdc_connection_status;
};
struct NETLOGON_INFO_2_ {
    DWORD netlog2_flags;
    DWORD netlog2_pdc_connection_status;
    LPWSTR netlog2_trusted_dc_name;
    DWORD netlog2_tc_connection_status;
};
struct NETLOGON_INFO_3_ {
    DWORD netlog3_flags;
    DWORD netlog3_logon_attempts;
    DWORD netlog3_reserved1;
    DWORD netlog3_reserved2;
    DWORD netlog3_reserved3;
    DWORD netlog3_reserved4;
    DWORD netlog3_reserved5;
};
struct NETLOGON_INFO_4_ {
    LPWSTR netlog4_trusted_dc_name;
    LPWSTR netlog4_trusted_domain_name;
};

static WINAPI DWORD tt_I_NetLogonControl2(LPCWSTR server_name, DWORD function_code, DWORD query_level,
    LPBYTE data, LPBYTE *buffer)
{
    (void)function_code; (void)data;
    if (!buffer) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(buffer, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *buffer = nullptr;
    DWORD err = 0;
    if (!is_local_server(server_name, &err)) return err;

    std::u16string empty;
    std::u16string jname;
    int jstatus = 2;
    get_join_info(jname, jstatus);

    FlatBuf fb;
    if (query_level == 1) {
        fb.reserve_bytes(sizeof(NETLOGON_INFO_1_), 8);
        if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
        auto *n = (NETLOGON_INFO_1_ *)fb.take_bytes(sizeof(NETLOGON_INFO_1_), 8);
        n->netlog1_flags = 0;
        n->netlog1_pdc_connection_status = ERR_NO_LOGON_SERVERS_;
    } else if (query_level == 2) {
        fb.reserve_bytes(sizeof(NETLOGON_INFO_2_), 8);
        fb.reserve_str(empty);
        if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
        auto *n = (NETLOGON_INFO_2_ *)fb.take_bytes(sizeof(NETLOGON_INFO_2_), 8);
        n->netlog2_flags = 0;
        n->netlog2_pdc_connection_status = ERR_NO_LOGON_SERVERS_;
        n->netlog2_trusted_dc_name = fb.put_str(empty);
        n->netlog2_tc_connection_status = ERR_NO_LOGON_SERVERS_;
    } else if (query_level == 3) {
        fb.reserve_bytes(sizeof(NETLOGON_INFO_3_), 8);
        if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
        auto *n = (NETLOGON_INFO_3_ *)fb.take_bytes(sizeof(NETLOGON_INFO_3_), 8);
        memset(n, 0, sizeof(*n));
    } else if (query_level == 4) {
        fb.reserve_bytes(sizeof(NETLOGON_INFO_4_), 8);
        fb.reserve_str(empty);
        fb.reserve_str(jname);
        if (!fb.alloc()) return ERROR_NOT_ENOUGH_MEMORY;
        auto *n = (NETLOGON_INFO_4_ *)fb.take_bytes(sizeof(NETLOGON_INFO_4_), 8);
        n->netlog4_trusted_dc_name = fb.put_str(empty);
        n->netlog4_trusted_domain_name = fb.put_str(jname);
    } else {
        return ERR_INVALID_LEVEL_;
    }
    return publish_ext_buf(buffer, fb.base);
}

static WINAPI DWORD tt_I_NetLogonControl(LPCWSTR server_name, DWORD function_code, DWORD query_level, LPBYTE *buffer)
{
    return tt_I_NetLogonControl2(server_name, function_code, query_level, nullptr, buffer);
}

struct alignas(8) BROWSER_STATISTICS_ {
    int64_t StatisticsStartTime;
    int64_t NumberOfServerAnnouncements;
    int64_t NumberOfDomainAnnouncements;
    ULONG NumberOfElectionPackets;
    ULONG NumberOfMailslotWrites;
    ULONG NumberOfGetBrowserServerListRequests;
    ULONG NumberOfServerEnumerations;
    ULONG NumberOfDomainEnumerations;
    ULONG NumberOfOtherEnumerations;
    ULONG NumberOfMissedServerAnnouncements;
    ULONG NumberOfMissedMailslotDatagrams;
    ULONG NumberOfMissedGetBrowserServerListRequests;
    ULONG NumberOfFailedServerAnnounceAllocations;
    ULONG NumberOfFailedMailslotAllocations;
    ULONG NumberOfFailedMailslotReceives;
    ULONG NumberOfFailedMailslotWrites;
    ULONG NumberOfFailedMailslotOpens;
    ULONG NumberOfDuplicateMasterAnnouncements;
    ULONG _pad_align;
    int64_t NumberOfIllegalDatagrams;
};

static WINAPI DWORD tt_I_BrowserQueryStatistics(LPCWSTR server_name, LPBYTE *statistics)
{
    if (!statistics) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(statistics, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *statistics = nullptr;
    DWORD err = 0;
    if (!is_local_server(server_name, &err)) return err;
    LPVOID p = nullptr;
    DWORD r = buf_alloc((DWORD)sizeof(BROWSER_STATISTICS_), &p);
    if (r != NERR_Success_) return r;
    *statistics = (LPBYTE)p;
    return NERR_Success_;
}

static WINAPI DWORD tt_NetBrowserStatisticsGet(LPCWSTR server_name, DWORD level, LPBYTE *bufptr)
{
    if (!bufptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE))) return ERROR_NOACCESS;
    *bufptr = nullptr;
    if (level != 100 && level != 101) return ERR_INVALID_LEVEL_;
    return tt_I_BrowserQueryStatistics(server_name, bufptr);
}

static WINAPI DWORD tt_I_BrowserResetStatistics(LPCWSTR server_name)
{
    DWORD err = 0;
    if (!is_local_server(server_name, &err)) return err;
    return NERR_Success_;
}

static WINAPI DWORD tt_I_BrowserResetNetlogonState(LPCWSTR server_name)
{
    DWORD err = 0;
    if (!is_local_server(server_name, &err)) return err;
    return NERR_Success_;
}

static WINAPI DWORD tt_I_BrowserQueryOtherDomains(LPCWSTR server_name, LPBYTE *bufptr,
    LPDWORD entries_read, LPDWORD total_entries)
{
    if (!bufptr || !entries_read || !total_entries) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufptr, sizeof(LPBYTE)) ||
        !tt_mem_writable(entries_read, sizeof(DWORD)) ||
        !tt_mem_writable(total_entries, sizeof(DWORD))) return ERROR_NOACCESS;
    *bufptr = nullptr; *entries_read = 0; *total_entries = 0;
    DWORD err = 0;
    if (!is_local_server(server_name, &err)) return err;
    return NERR_Success_;
}

static WINAPI DWORD tt_I_BrowserServerEnum(LPCWSTR server_name, LPCWSTR transport, LPCWSTR client_name,
    DWORD level, LPBYTE *bufptr, DWORD prefmaxlen, LPDWORD entries_read, LPDWORD total_entries,
    DWORD server_type, LPCWSTR domain, LPDWORD resume_handle)
{
    (void)transport; (void)client_name;
    if (resume_handle && !tt_mem_writable(resume_handle, sizeof(DWORD))) return ERROR_NOACCESS;
    if (resume_handle) *resume_handle = 0;
    return server_enum_ex(server_name, level, bufptr, prefmaxlen, entries_read, total_entries, server_type, domain, nullptr);
}

static WINAPI DWORD tt_I_BrowserDebugCall(LPCWSTR server_name, DWORD debug_function, DWORD optional_value)
{
    (void)debug_function; (void)optional_value;
    DWORD err = 0;
    if (!is_local_server(server_name, &err)) return err;
    return ERROR_NOT_SUPPORTED;
}

static WINAPI DWORD tt_I_BrowserDebugTrace(LPCWSTR server_name, LPSTR buffer)
{
    (void)buffer;
    DWORD err = 0;
    if (!is_local_server(server_name, &err)) return err;
    return ERROR_NOT_SUPPORTED;
}

/* ============================================================================
 * 5. Netp* Utility Functions (exact verified Windows i386 ABIs)
 * ============================================================================ */

static WINAPI LPSTR tt_NetpAllocStrFromStr(LPCSTR in_str)
{
    if (!in_str) return nullptr;
    std::string s;
    if (!read_guest_astr(in_str, s)) return nullptr;
    size_t bytes = 0;
    if (!tt::checked_add(s.size(), (size_t)1, &bytes) || bytes > UINT32_MAX) return nullptr;
    LPVOID p = nullptr;
    if (buf_alloc((DWORD)bytes, &p) != NERR_Success_) return nullptr;
    memcpy(p, s.data(), s.size());
    static_cast<char *>(p)[s.size()] = 0;
    return static_cast<LPSTR>(p);
}

static WINAPI LPSTR tt_NetpAllocStrFromWStr(LPCWSTR in_wstr)
{
    if (!in_wstr) return nullptr;
    std::u16string w;
    if (!read_guest_wstr(in_wstr, w)) return nullptr;
    std::string acp = tt_u16_to_acp(w);
    size_t bytes = 0;
    if (!tt::checked_add(acp.size(), (size_t)1, &bytes) || bytes > UINT32_MAX) return nullptr;
    LPVOID p = nullptr;
    if (buf_alloc((DWORD)bytes, &p) != NERR_Success_) return nullptr;
    memcpy(p, acp.data(), acp.size());
    static_cast<char *>(p)[acp.size()] = 0;
    return static_cast<LPSTR>(p);
}

static WINAPI LPWSTR tt_NetpAllocWStrFromStr(LPCSTR in_str)
{
    if (!in_str) return nullptr;
    std::string s;
    if (!read_guest_astr(in_str, s)) return nullptr;
    std::u16string w = tt_acp_to_u16(s);
    size_t chars = 0, bytes = 0;
    if (!tt::checked_add(w.size(), (size_t)1, &chars) ||
        !tt::checked_mul(chars, sizeof(WCHAR), &bytes) || bytes > UINT32_MAX)
        return nullptr;
    LPVOID p = nullptr;
    if (buf_alloc((DWORD)bytes, &p) != NERR_Success_) return nullptr;
    if (!w.empty()) memcpy(p, w.data(), w.size() * sizeof(WCHAR));
    static_cast<WCHAR *>(p)[w.size()] = 0;
    return static_cast<LPWSTR>(p);
}

static WINAPI LPWSTR tt_NetpAllocWStrFromWStr(LPCWSTR in_wstr)
{
    if (!in_wstr) return nullptr;
    std::u16string w;
    if (!read_guest_wstr(in_wstr, w)) return nullptr;
    size_t chars = 0, bytes = 0;
    if (!tt::checked_add(w.size(), (size_t)1, &chars) ||
        !tt::checked_mul(chars, sizeof(WCHAR), &bytes) || bytes > UINT32_MAX)
        return nullptr;
    LPVOID p = nullptr;
    if (buf_alloc((DWORD)bytes, &p) != NERR_Success_) return nullptr;
    if (!w.empty()) memcpy(p, w.data(), w.size() * sizeof(WCHAR));
    static_cast<WCHAR *>(p)[w.size()] = 0;
    return static_cast<LPWSTR>(p);
}

static WINAPI LPWSTR tt_NetpAllocTStrFromString(const LSA_UNICODE_STRING_ *us)
{
    LSA_UNICODE_STRING_ snap{};
    if (!us || !tt_peek_copy(&snap, us, sizeof(snap))) return nullptr;
    size_t nchars = snap.Length / sizeof(WCHAR);
    size_t src_bytes = nchars * sizeof(WCHAR);
    if (nchars > 0 && (!snap.Buffer || !tt_mem_readable(snap.Buffer, src_bytes)))
        return nullptr;
    size_t bytes = (nchars + 1) * sizeof(WCHAR);
    LPVOID p = nullptr;
    if (buf_alloc((DWORD)bytes, &p) != NERR_Success_) return nullptr;
    if (nchars > 0 && !tt_peek_copy(p, snap.Buffer, src_bytes)) {
        buf_free(p);
        return nullptr;
    }
    static_cast<WCHAR *>(p)[nchars] = 0;
    return static_cast<LPWSTR>(p);
}

static WINAPI LONG tt_NetpApiStatusToNtStatus(DWORD api_status)
{
    switch (api_status) {
    case 0:                    return 0;                       /* STATUS_SUCCESS */
    case ERROR_ACCESS_DENIED:  return (LONG)0xC0000022u;       /* STATUS_ACCESS_DENIED */
    case ERROR_INVALID_HANDLE: return (LONG)0xC0000008u;       /* STATUS_INVALID_HANDLE */
    case ERROR_NOT_ENOUGH_MEMORY: return (LONG)0xC0000017u;    /* STATUS_NO_MEMORY */
    case ERROR_INVALID_PARAMETER: return (LONG)0xC000000Du;    /* STATUS_INVALID_PARAMETER */
    case ERROR_INSUFFICIENT_BUFFER:
    case NERR_BufTooSmall_:    return (LONG)0xC0000023u;       /* STATUS_BUFFER_TOO_SMALL */
    case ERROR_NOT_SUPPORTED:  return (LONG)0xC00000BBu;       /* STATUS_NOT_SUPPORTED */
    case ERROR_MORE_DATA:      return (LONG)0x80000005u;       /* STATUS_BUFFER_OVERFLOW */
    case NERR_UserNotFound_:   return (LONG)0xC0000064u;       /* STATUS_NO_SUCH_USER */
    case NERR_GroupNotFound_:  return (LONG)0xC0000066u;       /* STATUS_NO_SUCH_GROUP */
    case ERR_NO_SUCH_DOMAIN_:  return (LONG)0xC00000DFu;       /* STATUS_NO_SUCH_DOMAIN */
    default:                   return (LONG)0xC0000001u;       /* STATUS_UNSUCCESSFUL */
    }
}

static WINAPI DWORD tt_NetpNtStatusToApiStatus(LONG nt_status)
{
    switch ((ULONG)nt_status) {
    case 0x00000000u: return NERR_Success_;
    case 0xC0000022u: return ERROR_ACCESS_DENIED;
    case 0xC0000008u: return ERROR_INVALID_HANDLE;
    case 0xC0000017u: return ERROR_NOT_ENOUGH_MEMORY;
    case 0xC000000Du: return ERROR_INVALID_PARAMETER;
    case 0xC0000023u: return NERR_BufTooSmall_;
    case 0xC00000BBu: return ERROR_NOT_SUPPORTED;
    case 0x80000005u: return ERROR_MORE_DATA;
    case 0xC0000064u: return NERR_UserNotFound_;
    case 0xC0000066u: return NERR_GroupNotFound_;
    case 0xC00000DFu: return ERR_NO_SUCH_DOMAIN_;
    case 0xC0000034u: return ERROR_FILE_NOT_FOUND;
    case 0xC0000005u: return ERROR_NOACCESS;
    default:          /* Windows maps the rest like RtlNtStatusToDosError */
        return tt_ntstatus_to_dos_error((NTSTATUS)nt_status);
    }
}

static WINAPI DWORD tt_NetpGetDomainName(LPWSTR *domain_name_ptr)
{
    if (!domain_name_ptr) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(domain_name_ptr, sizeof(LPWSTR))) return ERROR_NOACCESS;
    *domain_name_ptr = nullptr;
    std::u16string jname;
    int jstatus = 2;
    get_join_info(jname, jstatus);
    size_t chars = 0, bytes = 0;
    if (!tt::checked_add(jname.size(), (size_t)1, &chars) ||
        !tt::checked_mul(chars, sizeof(WCHAR), &bytes))
        return ERROR_NOT_ENOUGH_MEMORY;
    LPVOID p = nullptr;
    DWORD r = buf_alloc((DWORD)bytes, &p);
    if (r != NERR_Success_) return r;
    if (!jname.empty()) memcpy(p, jname.data(), jname.size() * sizeof(WCHAR));
    static_cast<WCHAR *>(p)[jname.size()] = 0;
    *domain_name_ptr = static_cast<LPWSTR>(p);
    return NERR_Success_;
}

static WINAPI LONG tt_NetpLocalTimeZoneOffset(void)
{
    tt_host_time ht = tt_host_clock(CLOCK_REALTIME);
    /* Windows NetpLocalTimeZoneOffset returns seconds WEST of UTC */
    return (LONG)(-tt_local_offset(ht.sec));
}

static WINAPI BOOL tt_NetpCopyStringToBuffer(LPCWSTR string, DWORD char_count, LPBYTE fixed_end,
    LPWSTR *end_of_var_data, LPWSTR *var_data_ptr)
{
    if (!end_of_var_data || !var_data_ptr) return FALSE;
    if (!tt_mem_writable(end_of_var_data, sizeof(LPWSTR)) ||
        !tt_mem_writable(var_data_ptr, sizeof(LPWSTR)))
        return FALSE;
    size_t need_chars = 0, need_bytes = 0;
    if (!tt::checked_add((size_t)char_count, (size_t)1, &need_chars) ||
        !tt::checked_mul(need_chars, sizeof(WCHAR), &need_bytes))
        return FALSE;
    if (char_count > 0 && (!string || !tt_mem_readable(string, (size_t)char_count * sizeof(WCHAR))))
        return FALSE;
    uintptr_t cur_addr = reinterpret_cast<uintptr_t>(*end_of_var_data);
    uintptr_t fix_addr = reinterpret_cast<uintptr_t>(fixed_end);
    if (cur_addr < fix_addr || (cur_addr - fix_addr) < need_bytes) return FALSE;
    LPWSTR dst = reinterpret_cast<LPWSTR>(cur_addr - need_bytes);
    if (!tt_mem_writable(dst, need_bytes)) return FALSE;
    if (char_count > 0) memcpy(dst, string, (size_t)char_count * sizeof(WCHAR));
    dst[char_count] = 0;
    *end_of_var_data = dst;
    *var_data_ptr = dst;
    return TRUE;
}

static WINAPI BOOL tt_NetpPackString(LPWSTR *string_ptr, LPBYTE fixed_end, LPWSTR *end_of_var_data)
{
    if (!string_ptr || !tt_mem_writable(string_ptr, sizeof(LPWSTR))) return FALSE;
    LPCWSTR s = *string_ptr;
    if (!s) return TRUE;
    size_t len = 0;
    if (!safe_wcslen_unbounded(s, &len) || len > 0xFFFFFFFFu) return FALSE;
    return tt_NetpCopyStringToBuffer(s, (DWORD)len, fixed_end, end_of_var_data, string_ptr);
}

static WINAPI DWORD tt_NetpTStrArrayEntryCount(LPCWSTR array)
{
    if (!array) return 0;
    DWORD count = 0;
    LPCWSTR cur = array;
    while (count < 0xFFFFFFFFu) {
        size_t len = 0;
        if (!safe_wcslen_unbounded(cur, &len)) break;
        if (len == 0) break;
        count++;
        cur += len + 1;
    }
    return count;
}

static WINAPI DWORD tt_NetpStringToNetBiosName(LPSTR nb_name, LPCWSTR src_str, DWORD pad, DWORD type)
{
    (void)type;
    if (!nb_name || !src_str) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(nb_name, 16)) return ERROR_NOACCESS;
    std::u16string w;
    if (!read_guest_wstr(src_str, w)) return ERROR_NOACCESS;
    std::string acp = tt_u16_to_acp(upper_u16(w));
    memset(nb_name, pad ? (int)(pad & 0xFF) : ' ', 15);
    size_t n = std::min<size_t>(acp.size(), 15);
    if (n > 0) memcpy(nb_name, acp.data(), n);
    nb_name[15] = (char)(type & 0xFF);
    return NERR_Success_;
}

static WINAPI void tt_NetpLogonPutUnicodeString(LPWSTR str, DWORD max_len, LPBYTE *where)
{
    if (!where || !tt_mem_writable(where, sizeof(LPBYTE))) return;
    size_t cap = (max_len == 0 || max_len > 32768u) ? 32768u : (size_t)max_len;
    std::u16string w;
    if (!str || !read_guest_wstr(str, w, cap)) return;
    size_t chars = 0, bytes = 0;
    if (!tt::checked_add(w.size(), (size_t)1, &chars) ||
        !tt::checked_mul(chars, sizeof(WCHAR), &bytes))
        return;
    LPBYTE dst = *where;
    if (!dst || !tt_mem_writable(dst, bytes)) return;
    if (!w.empty()) memcpy(dst, w.data(), w.size() * sizeof(WCHAR));
    reinterpret_cast<WCHAR *>(dst)[w.size()] = 0;
    *where = dst + bytes;
}

static WINAPI DWORD tt_NetpAllocConfigName(LPCWSTR database_name, LPCWSTR service_name,
    LPCWSTR area_under_service, LPWSTR *full_config_name)
{
    if (!service_name || !full_config_name) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(full_config_name, sizeof(LPWSTR))) return ERROR_NOACCESS;
    *full_config_name = nullptr;
    std::u16string db, svc, area;
    if (!read_guest_wstr(database_name, db) ||
        !read_guest_wstr(service_name, svc) ||
        !read_guest_wstr(area_under_service, area))
        return ERROR_NOACCESS;
    std::u16string path = u"System\\CurrentControlSet\\Services\\" + svc + u"\\";
    path += area.empty() ? u"Parameters" : area;
    size_t bytes = (path.size() + 1) * sizeof(WCHAR);
    LPVOID p = nullptr;
    DWORD r = buf_alloc((DWORD)bytes, &p);
    if (r != NERR_Success_) return r;
    memcpy(p, path.data(), path.size() * sizeof(WCHAR));
    static_cast<WCHAR *>(p)[path.size()] = 0;
    *full_config_name = static_cast<LPWSTR>(p);
    return NERR_Success_;
}

/* Netp*ConfigData backed by ext_state().config */
static WINAPI DWORD tt_NetpOpenConfigData(LPVOID *config_handle, LPCWSTR unc_server, LPCWSTR section_name, BOOL read_only)
{
    (void)read_only;
    if (!config_handle || !section_name) return ERROR_INVALID_PARAMETER;
    LPVOID zh = nullptr;
    if (!tt_probe_poke_copy(config_handle, &zh, sizeof zh)) return ERROR_NOACCESS;
    DWORD err = 0;
    if (!is_local_server(unc_server, &err)) return err;
    std::u16string sec;
    if (!read_guest_wstr(section_name, sec)) return ERROR_NOACCESS;
    if (sec.empty()) return ERROR_INVALID_PARAMETER;
    std::u16string sec_up = upper_u16(sec);
    uintptr_t h = 0;
    {
        auto &es = ext_state();
        tt::SysvScopedLock lk(es.mu);
        if (!tt::try_alloc_probe(sizeof(decltype(es.cfg_handles)::value_type) + sizeof(void *) * 4u + 64u)) return ERROR_NOT_ENOUGH_MEMORY;
        h = (uintptr_t)(0x4E430000u + es.next_cfg_handle++);
        es.cfg_handles.emplace(h, std::move(sec_up));
    }
    LPVOID out_h = (LPVOID)h;
    if (!tt_probe_poke_copy(config_handle, &out_h, sizeof out_h)) {
        auto &es = ext_state();
        tt::SysvScopedLock lk(es.mu);
        es.cfg_handles.erase(h);
        return ERROR_NOACCESS;
    }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetpCloseConfigData(LPVOID config_handle)
{
    if (!config_handle) return ERROR_INVALID_HANDLE;
    auto &es = ext_state();
    tt::SysvScopedLock lk(es.mu);
    if (!es.cfg_handles.erase((uintptr_t)config_handle)) return ERROR_INVALID_HANDLE;
    return NERR_Success_;
}

static WINAPI DWORD tt_NetpGetConfigValue(LPVOID config_handle, LPCWSTR keyword, LPWSTR *value_buf)
{
    if (!config_handle || !keyword || !value_buf) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(value_buf, sizeof(LPWSTR))) return ERROR_NOACCESS;
    *value_buf = nullptr;
    std::u16string kw;
    if (!read_guest_wstr(keyword, kw)) return ERROR_NOACCESS;
    std::u16string ukw = upper_u16(kw);
    std::u16string val;
    {
        auto &es = ext_state();
        tt::SysvScopedLock lk(es.mu);
        auto hit = es.cfg_handles.find((uintptr_t)config_handle);
        if (hit == es.cfg_handles.end()) return ERROR_INVALID_HANDLE;
        auto cit = es.config.find(hit->second);
        if (cit == es.config.end()) return NERR_CfgParamNotFound_;
        auto pit = cit->second.find(ukw);
        if (pit == cit->second.end()) return NERR_CfgParamNotFound_;
        if (!tt::try_str_reset_resize(val, pit->second.size()))
            return ERROR_NOT_ENOUGH_MEMORY;
        if (!pit->second.empty())
            memcpy(val.data(), pit->second.data(), pit->second.size() * sizeof(char16_t));
    }
    size_t bytes = (val.size() + 1) * sizeof(WCHAR);
    LPVOID p = nullptr;
    DWORD r = buf_alloc((DWORD)bytes, &p);
    if (r != NERR_Success_) return r;
    if (!val.empty()) memcpy(p, val.data(), val.size() * sizeof(WCHAR));
    static_cast<WCHAR *>(p)[val.size()] = 0;
    LPWSTR outp = static_cast<LPWSTR>(p);
    if (!tt_poke_copy(value_buf, &outp, sizeof(outp))) { buf_free(p); return ERROR_NOACCESS; }
    return NERR_Success_;
}

static WINAPI DWORD tt_NetpGetConfigDword(LPVOID config_handle, LPCWSTR keyword, DWORD default_val, LPDWORD value_out)
{
    if (!value_out || !tt_mem_writable(value_out, sizeof(DWORD)))
        return value_out ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    *value_out = default_val;
    LPWSTR s = nullptr;
    DWORD r = tt_NetpGetConfigValue(config_handle, keyword, &s);
    if (r != NERR_Success_) return (r == NERR_CfgParamNotFound_) ? (DWORD)NERR_Success_ : r;
    std::u16string w;
    if (read_guest_wstr(s, w)) {
        std::string u8 = u16_to_u8(w);
        *value_out = (DWORD)strtoul(u8.c_str(), nullptr, 0);
    }
    (void)buf_free(s);
    return NERR_Success_;
}

static WINAPI DWORD tt_NetpGetConfigBool(LPVOID config_handle, LPCWSTR keyword, BOOL default_val, BOOL *value_out)
{
    if (!value_out || !tt_mem_writable(value_out, sizeof(BOOL)))
        return value_out ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    DWORD d = default_val ? 1u : 0u;
    DWORD r = tt_NetpGetConfigDword(config_handle, keyword, d, &d);
    if (r == NERR_Success_) *value_out = d ? TRUE : FALSE;
    return r;
}

static WINAPI DWORD tt_NetpGetConfigTStrArray(LPVOID config_handle, LPCWSTR keyword, LPWSTR *value_buf)
{
    if (!config_handle || !keyword || !value_buf) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(value_buf, sizeof(LPWSTR))) return ERROR_NOACCESS;
    *value_buf = nullptr;
    std::u16string kw;
    if (!read_guest_wstr(keyword, kw)) return ERROR_NOACCESS;
    std::u16string ukw = upper_u16(kw);
    std::u16string val;
    {
        auto &es = ext_state();
        tt::SysvScopedLock lk(es.mu);
        auto hit = es.cfg_handles.find((uintptr_t)config_handle);
        if (hit == es.cfg_handles.end()) return ERROR_INVALID_HANDLE;
        auto cit = es.config.find(hit->second);
        if (cit == es.config.end()) return NERR_CfgParamNotFound_;
        auto pit = cit->second.find(ukw);
        if (pit == cit->second.end()) return NERR_CfgParamNotFound_;
        if (!tt::try_str_reset_resize(val, pit->second.size()))
            return ERROR_NOT_ENOUGH_MEMORY;
        if (!pit->second.empty())
            memcpy(val.data(), pit->second.data(), pit->second.size() * sizeof(char16_t));
    }
    /* Ensure double-NUL termination while preserving embedded NULs of multi-SZ arrays. */
    size_t extra = 0;
    if (val.empty()) extra = 2;
    else if (val.back() != 0) extra = 2;
    else if (val.size() < 2 || val[val.size() - 2] != 0) extra = 1;
    size_t total_chars = 0, bytes = 0;
    if (!tt::checked_add(val.size(), extra, &total_chars) ||
        !tt::checked_mul(total_chars, sizeof(WCHAR), &bytes) || bytes > 0xFFFFFFFFu)
        return ERROR_NOT_ENOUGH_MEMORY;
    LPVOID p = nullptr;
    DWORD r = buf_alloc((DWORD)bytes, &p);
    if (r != NERR_Success_) return r;
    if (!val.empty()) memcpy(p, val.data(), val.size() * sizeof(WCHAR));
    for (size_t i = 0; i < extra; i++) static_cast<WCHAR *>(p)[val.size() + i] = 0;
    LPWSTR out_p = static_cast<LPWSTR>(p);
    if (!tt_poke(value_buf, out_p)) {
        buf_free(p);
        return 998 /* ERROR_NOACCESS */;
    }
    return NERR_Success_;
}

static bool netp_config_set_locked(std::map<std::u16string, std::map<std::u16string, std::u16string>> &cfg,
                                   const std::u16string &sec, std::u16string ukw, std::u16string val)
{
    using Inner = std::map<std::u16string, std::u16string>;
    constexpr size_t kInnerNode = sizeof(Inner::value_type) + 64u;
    auto cit = cfg.find(sec);
    if (cit == cfg.end()) {
        size_t sec_bytes = 0, need = 0;
        if (__builtin_add_overflow(sec.size(), (size_t)1u, &sec_bytes) ||
            __builtin_mul_overflow(sec_bytes, sizeof(char16_t), &sec_bytes) ||
            __builtin_add_overflow(sizeof(std::pair<const std::u16string, Inner>) + 64u + kInnerNode, sec_bytes, &need) ||
            !tt::try_alloc_probe(need))
            return false;
        cit = cfg.emplace(sec, Inner{}).first;
        cit->second.emplace(std::move(ukw), std::move(val));
        return true;
    }
    auto pit = cit->second.find(ukw);
    if (pit != cit->second.end()) {
        pit->second = std::move(val);
        return true;
    }
    if (!tt::try_alloc_probe(kInnerNode)) return false;
    cit->second.emplace(std::move(ukw), std::move(val));
    return true;
}

static WINAPI DWORD tt_NetpSetConfigDword(LPVOID config_handle, LPCWSTR keyword, DWORD value)
{
    if (!config_handle || !keyword) return ERROR_INVALID_PARAMETER;
    std::u16string kw;
    if (!read_guest_wstr(keyword, kw)) return ERROR_NOACCESS;
    std::u16string ukw = upper_u16(kw);
    std::u16string vstr = u8_to_u16(std::to_string(value));
    auto &es = ext_state();
    tt::SysvScopedLock lk(es.mu);
    auto hit = es.cfg_handles.find((uintptr_t)config_handle);
    if (hit == es.cfg_handles.end()) return ERROR_INVALID_HANDLE;
    return netp_config_set_locked(es.config, hit->second, std::move(ukw), std::move(vstr))
        ? (DWORD)NERR_Success_ : (DWORD)ERROR_NOT_ENOUGH_MEMORY;
}

static WINAPI DWORD tt_NetpSetConfigBool(LPVOID config_handle, LPCWSTR keyword, BOOL value)
{
    return tt_NetpSetConfigDword(config_handle, keyword, value ? 1u : 0u);
}

static WINAPI DWORD tt_NetpSetConfigTStrArray(LPVOID config_handle, LPCWSTR keyword, LPCWSTR array)
{
    if (!config_handle || !keyword) return ERROR_INVALID_PARAMETER;
    std::u16string kw, val;
    if (!read_guest_wstr(keyword, kw)) return ERROR_NOACCESS;
    if (array) {
        LPCWSTR cur = array;
        for (;;) {
            size_t len = 0;
            if (!tt_peek_len(cur, &len)) return ERROR_NOACCESS;
            if (len == 0) break;
            size_t old_sz = val.size(), next_sz = 0, copy_bytes = 0;
            if (!tt::checked_add(old_sz, len, &next_sz) ||
                !tt::checked_add(next_sz, (size_t)2, &next_sz) ||
                !tt::checked_mul(len, sizeof(char16_t), &copy_bytes))
                return ERROR_NOT_ENOUGH_MEMORY;
            if (next_sz > val.capacity()) {
                size_t grow = (val.capacity() && val.capacity() <= SIZE_MAX / 2)
                    ? std::max(next_sz, val.capacity() * 2) : next_sz;
                if (!tt::try_str_reserve(val, grow) && !tt::try_str_reserve(val, next_sz))
                    return ERROR_NOT_ENOUGH_MEMORY;
            }
            val.resize(old_sz + len + 1);
            if (!tt_peek_copy(val.data() + old_sz, cur, copy_bytes)) return ERROR_NOACCESS;
            val[old_sz + len] = 0;
            cur += len + 1;
        }
        if (val.size() + 1 > val.capacity() && !tt::try_str_reserve(val, val.size() + 1))
            return ERROR_NOT_ENOUGH_MEMORY;
        val.push_back(0);
    }
    std::u16string ukw = upper_u16(kw);
    auto &es = ext_state();
    tt::SysvScopedLock lk(es.mu);
    auto hit = es.cfg_handles.find((uintptr_t)config_handle);
    if (hit == es.cfg_handles.end()) return ERROR_INVALID_HANDLE;
    return netp_config_set_locked(es.config, hit->second, std::move(ukw), std::move(val))
        ? (DWORD)NERR_Success_ : (DWORD)ERROR_NOT_ENOUGH_MEMORY;
}

/* NetpNetBios* helpers (use shared NCB_ with exact x64=96 / i386=64 layout) */
static WINAPI DWORD tt_NetpNetBiosReset(DWORD lana_num)
{
    NCB_ ncb{};
    ncb.ncb_command = 0x32; /* NCBRESET */
    ncb.ncb_lana_num = (UCHAR)(lana_num & 0xFF);
    return netbios_api_status(netbios_call(&ncb));
}

static WINAPI DWORD tt_NetpNetBiosAddName(LPSTR name, DWORD lana_num, UCHAR *name_num_out)
{
    if (!name || !tt_mem_readable(name, 16)) return name ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    if (name_num_out && !tt_mem_writable(name_num_out, sizeof(UCHAR))) return ERROR_NOACCESS;
    NCB_ ncb{};
    ncb.ncb_command = 0x30; /* NCBADDNAME */
    ncb.ncb_lana_num = (UCHAR)(lana_num & 0xFF);
    memcpy(ncb.ncb_name, name, 16);
    UCHAR rc = netbios_call(&ncb);
    if (rc == 0 && name_num_out) *name_num_out = ncb.ncb_num;
    return netbios_api_status(rc);
}

static WINAPI DWORD tt_NetpNetBiosDelName(LPSTR name, DWORD lana_num)
{
    if (!name || !tt_mem_readable(name, 16)) return name ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    NCB_ ncb{};
    ncb.ncb_command = 0x31; /* NCBDELNAME */
    ncb.ncb_lana_num = (UCHAR)(lana_num & 0xFF);
    memcpy(ncb.ncb_name, name, 16);
    return netbios_api_status(netbios_call(&ncb));
}

static WINAPI DWORD tt_NetpNetBiosGetAdapterNumbers(LPVOID lana_enum, DWORD buf_len)
{
    if (!lana_enum || buf_len < 256) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(lana_enum, 256)) return ERROR_NOACCESS;
    NCB_ ncb{};
    ncb.ncb_command = 0x37; /* NCBENUM */
    ncb.ncb_buffer = (LPBYTE)lana_enum;
    ncb.ncb_length = 256;
    return netbios_api_status(netbios_call(&ncb));
}

static WINAPI DWORD tt_NetpNetBiosCall(DWORD lana_num, LPSTR name, LPSTR call_name, UCHAR *lsn_out)
{
    if (lsn_out && !tt_mem_writable(lsn_out, sizeof(UCHAR))) return ERROR_NOACCESS;
    if (name && !tt_mem_readable(name, 16)) return ERROR_NOACCESS;
    if (call_name && !tt_mem_readable(call_name, 16)) return ERROR_NOACCESS;
    if (lsn_out) *lsn_out = 0;
    NCB_ ncb{};
    ncb.ncb_command = 0x10; /* NCBCALL */
    ncb.ncb_lana_num = (UCHAR)(lana_num & 0xFF);
    if (name) memcpy(ncb.ncb_name, name, 16);
    if (call_name) memcpy(ncb.ncb_callname, call_name, 16);
    UCHAR rc = netbios_call(&ncb);
    if (rc == 0 && lsn_out) *lsn_out = ncb.ncb_lsn;
    return netbios_api_status(rc);
}

/* one session command on (lana, lsn) through Netbios, as Windows' helpers do */
static DWORD netbios_session_cmd(UCHAR cmd, DWORD lana_num, DWORD lsn, LPSTR buf, DWORD len, DWORD *done)
{
    NCB_ ncb{};
    ncb.ncb_command = cmd;
    ncb.ncb_lana_num = (UCHAR)(lana_num & 0xFF);
    ncb.ncb_lsn = (UCHAR)(lsn & 0xFF);
    ncb.ncb_buffer = (LPBYTE)buf;
    ncb.ncb_length = (WORD)len;
    UCHAR rc = netbios_call(&ncb);
    if (done) *done = rc == 0 ? ncb.ncb_length : 0;
    return netbios_api_status(rc);
}

static WINAPI DWORD tt_NetpNetBiosHangup(DWORD lana_num, DWORD lsn)
{
    return netbios_session_cmd(0x12 /* NCBHANGUP */, lana_num, lsn, nullptr, 0, nullptr);
}

static WINAPI DWORD tt_NetpNetBiosSend(DWORD lana_num, DWORD lsn, LPSTR buf, DWORD len)
{
    if (len > 0xFFFF) return ERROR_INVALID_PARAMETER;   /* ncb_length is a WORD */
    if (len > 0 && (!buf || !tt_mem_readable(buf, len))) return buf ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    return netbios_session_cmd(0x14 /* NCBSEND */, lana_num, lsn, buf, len, nullptr);
}

static WINAPI DWORD tt_NetpNetBiosReceive(DWORD lana_num, DWORD lsn, LPSTR buf, DWORD len, DWORD flags, LPDWORD received)
{
    (void)flags;
    if (received && !tt_mem_writable(received, sizeof(DWORD))) return ERROR_NOACCESS;
    if (received) *received = 0;
    if (len > 0xFFFF) return ERROR_INVALID_PARAMETER;
    if (len > 0 && (!buf || !tt_mem_writable(buf, len))) return buf ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    return netbios_session_cmd(0x15 /* NCBRECV */, lana_num, lsn, buf, len, received);
}

/* Netp security/privilege/debug helpers */

/* Checks the token of the client the caller impersonates (NtOpenThreadToken as self): without one,
 * ERROR_NO_TOKEN; an access check that fails to grant is ERROR_ACCESS_DENIED */
static WINAPI DWORD tt_NetpAccessCheck(LPVOID sd, DWORD desired_access, LPVOID generic_mapping)
{
    static void *s_open, *s_check, *s_close;
    auto open_tok = (LONG (WINAPI *)(HANDLE, DWORD, BOOLEAN, HANDLE *))tt_cached_builtin(&s_open, "ntdll", "NtOpenThreadToken");
    auto check = (LONG (WINAPI *)(LPVOID, HANDLE, DWORD, LPVOID, LPVOID, ULONG *, DWORD *, LONG *))
        tt_cached_builtin(&s_check, "ntdll", "NtAccessCheck");
    auto close_h = (LONG (WINAPI *)(HANDLE))tt_cached_builtin(&s_close, "ntdll", "NtClose");
    if (!open_tok || !check || !close_h) return ERR_GEN_FAILURE_;
    struct NetpAcScratch {
        HANDLE tok;
        alignas(8) BYTE privs[512];
        ULONG priv_len;
        DWORD granted;
        LONG access_status;
    };
    tt::GuestScratch<NetpAcScratch> sc;
    if (!sc) return ERROR_NOT_ENOUGH_MEMORY;
    LONG st = open_tok((HANDLE)(LONG_PTR)-2 /* NtCurrentThread */, 0x0008 /* TOKEN_QUERY */, TRUE, &sc->tok);
    if (st < 0) return tt_NetpNtStatusToApiStatus(st);
    sc->priv_len = sizeof sc->privs;
    st = check(sd, sc->tok, desired_access, generic_mapping, sc->privs, &sc->priv_len, &sc->granted, &sc->access_status);
    close_h(sc->tok);
    if (st < 0) return tt_NetpNtStatusToApiStatus(st);
    return sc->access_status < 0 ? (DWORD)ERROR_ACCESS_DENIED : (DWORD)NERR_Success_;
}

/* An RPC server routine: impersonates the RPC client for NtAccessCheckAndAuditAlarm and reverts; outside an
 * RPC call RpcImpersonateClient's error (RPC_S_NO_CALL_ACTIVE) is the answer */
static WINAPI DWORD tt_NetpAccessCheckAndAudit(LPCWSTR subsystem, LPCWSTR object_type, LPVOID sd,
    DWORD desired_access, LPVOID generic_mapping)
{
    std::u16string sub, type;
    if (!read_guest_wstr(subsystem, sub, 0x7FFE) || !read_guest_wstr(object_type, type, 0x7FFE)) return ERROR_NOACCESS;
    static void *s_imp, *s_rev, *s_check;
    auto imp = (LONG (WINAPI *)(void *))tt_cached_builtin(&s_imp, "rpcrt4", "RpcImpersonateClient");
    auto rev = (LONG (WINAPI *)(void))tt_cached_builtin(&s_rev, "rpcrt4", "RpcRevertToSelf");
    auto check = (LONG (WINAPI *)(const LSA_UNICODE_STRING_ *, HANDLE, const LSA_UNICODE_STRING_ *, const LSA_UNICODE_STRING_ *,
                                  LPVOID, DWORD, LPVOID, BOOLEAN, DWORD *, LONG *, BOOLEAN *))
        tt_cached_builtin(&s_check, "ntdll", "NtAccessCheckAndAuditAlarm");
    if (!imp || !rev || !check) return ERR_GEN_FAILURE_;
    LONG rpc = imp(nullptr);
    if (rpc != 0) return (DWORD)rpc;
    struct AuditScratch {
        LSA_UNICODE_STRING_ usub, utype, uname;
        DWORD granted;
        LONG access_status;
        BOOLEAN on_close;
    };
    const size_t sub_bytes = sub.size() * sizeof(WCHAR);
    const size_t type_bytes = type.size() * sizeof(WCHAR);
    auto *raw = (BYTE *)tt_heap_alloc(sizeof(AuditScratch) + sub_bytes + type_bytes + 2 * sizeof(WCHAR), true);
    if (!raw) { rev(); return ERROR_NOT_ENOUGH_MEMORY; }
    auto *sc = (AuditScratch *)raw;
    WCHAR *sub_buf = (WCHAR *)(raw + sizeof(AuditScratch));
    WCHAR *type_buf = sub_buf + sub.size() + 1;
    if (sub_bytes) memcpy(sub_buf, sub.data(), sub_bytes);
    if (type_bytes) memcpy(type_buf, type.data(), type_bytes);
    sc->usub = { (USHORT)sub_bytes, (USHORT)sub_bytes, sub_buf };
    sc->utype = { (USHORT)type_bytes, (USHORT)type_bytes, type_buf };
    sc->uname = { 0, 0, nullptr };
    LONG st = check(&sc->usub, nullptr, &sc->utype, &sc->uname, sd, desired_access, generic_mapping, FALSE,
                    &sc->granted, &sc->access_status, &sc->on_close);
    LONG access_status = sc->access_status;
    tt_heap_free(raw);
    rev();
    if (st < 0) return tt_NetpNtStatusToApiStatus(st);
    return access_status < 0 ? tt_NetpNtStatusToApiStatus(access_status) : (DWORD)NERR_Success_;
}

static WINAPI LONG tt_NetpCreateSecurityObject(LPVOID ace_data, DWORD ace_count, LPVOID owner_sid,
    LPVOID group_sid, LPVOID generic_mapping, LPVOID *new_sd)
{
    (void)ace_data; (void)ace_count; (void)owner_sid; (void)group_sid; (void)generic_mapping;
    if (!new_sd || !tt_mem_writable(new_sd, sizeof(LPVOID))) return (LONG)0xC000000Du;
    *new_sd = nullptr;
    return (LONG)0xC00000BBu; /* STATUS_NOT_SUPPORTED */
}

static WINAPI DWORD tt_NetpGetFileSecurity(LPCWSTR filename, DWORD req_info, LPVOID *sd_out, LPDWORD sd_len)
{
    if (sd_out && !tt_mem_writable(sd_out, sizeof(LPVOID))) return ERROR_NOACCESS;
    if (sd_len && !tt_mem_writable(sd_len, sizeof(DWORD))) return ERROR_NOACCESS;
    if (sd_out) *sd_out = nullptr;
    if (sd_len) *sd_len = 0;
    (void)req_info;
    std::u16string fn;
    if (!filename || !read_guest_wstr(filename, fn)) return filename ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    return ERROR_NOT_SUPPORTED;
}

static WINAPI DWORD tt_NetpSetFileSecurity(LPCWSTR filename, DWORD sec_info, LPVOID sd)
{
    (void)sec_info; (void)sd;
    std::u16string fn;
    if (!filename || !read_guest_wstr(filename, fn)) return filename ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    return ERROR_NOT_SUPPORTED;
}

static WINAPI DWORD tt_NetpGetPrivilege(DWORD num_privs, LPDWORD privs)
{
    if (num_privs > 0) {
        size_t bytes = 0;
        if (!privs || !tt::checked_mul((size_t)num_privs, sizeof(DWORD), &bytes))
            return ERROR_INVALID_PARAMETER;
        if (!tt_mem_readable(privs, bytes)) return ERROR_NOACCESS;
    }
    return NERR_Success_;
}

static WINAPI void tt_NetpReleasePrivilege(void) {}

static WINAPI DWORD tt_NetpSmbCheck(LPBYTE buf, DWORD size, UCHAR cmd, UCHAR wct, LPCSTR bcc_desc)
{
    (void)cmd; (void)wct; (void)bcc_desc;
    if (!buf || size < 32 || !tt_mem_readable(buf, 32)) return ERROR_INVALID_PARAMETER;
    return NERR_Success_;
}

static void netp_output_debug(const char *s)
{
    if (!s || !*s) return;
    using ods_t = void (WINAPI *)(LPCSTR);
    auto fn = (ods_t)NET_CACHED_BUILTIN("kernel32", "OutputDebugStringA");
    if (fn) fn(s);
}

static WINAPI void tt_NetpAssertFailed(LPCSTR expr, LPCSTR file, DWORD line, LPCSTR msg)
{
    std::string e_str, f_str, m_str;
    if (expr && !read_guest_astr(expr, e_str)) e_str = "<invalid>";
    if (file && !read_guest_astr(file, f_str)) f_str = "<invalid>";
    if (msg  && !read_guest_astr(msg,  m_str)) m_str = "<invalid>";
    char buf[512];
    snprintf(buf, sizeof(buf), "NetpAssertFailed: %s (%s:%lu) %s\n",
             e_str.c_str(), f_str.c_str(), (unsigned long)line, m_str.c_str());
    netp_output_debug(buf);
}

static WINAPI void tt_NetpDbgDisplayServerInfo(DWORD level, LPVOID info)
{
    if (!info) return;
    /* All SERVER_INFO_100..503 start with { DWORD sv*_platform_id; LPWSTR sv*_name; } */
    struct SERVER_INFO_100_HDR_ { DWORD platform_id; LPWSTR name; };
    if (level != 100u && level != 101u && level != 102u && level != 402u &&
        level != 403u && level != 502u && level != 503u)
        return;
    if (!tt_mem_readable(info, sizeof(SERVER_INFO_100_HDR_))) return;
    SERVER_INFO_100_HDR_ hdr{};
    memcpy(&hdr, info, sizeof(hdr));
    std::u16string wname;
    std::string aname = (hdr.name && read_guest_wstr(hdr.name, wname)) ? u16_to_u8(wname) : "<null>";
    char buf[384];
    snprintf(buf, sizeof(buf), "SERVER_INFO_%lu: platform=%lu name=%s\n",
             (unsigned long)level, (unsigned long)hdr.platform_id, aname.c_str());
    netp_output_debug(buf);
}

static CDECL void tt_NetpDbgPrint(LPCSTR fmt, ...)
{
    std::string f_str;
    if (!fmt || !read_guest_astr(fmt, f_str) || f_str.empty()) return;
    char buf[512] = {};
    tt_va_list ap;
    tt_va_start(ap, fmt);
    int r = tt_dbg_vsnprintf(buf, sizeof(buf), f_str.c_str(), (const void *)ap);
    tt_va_end(ap);
    if (r == -3) return;
    buf[sizeof(buf) - 1] = '\0';
    netp_output_debug(buf);
}

static WINAPI void tt_NetpHexDump(LPBYTE start, DWORD length)
{
    if (!start || length == 0) return;
    char line[128];
    BYTE chunk[16];
    for (DWORD off = 0; off < length; ) {
        DWORD n = (length - off < 16u) ? (length - off) : 16u;
        if (!tt_peek_copy(chunk, start + off, n)) return;
        int pos = snprintf(line, sizeof(line), "%04lx:", (unsigned long)off);
        for (DWORD i = 0; i < n && pos > 0 && (size_t)pos < sizeof(line) - 4; i++)
            pos += snprintf(line + pos, sizeof(line) - (size_t)pos, " %02x", (unsigned)chunk[i]);
        if (pos > 0 && (size_t)pos < sizeof(line) - 2) {
            line[pos++] = '\n';
            line[pos] = '\0';
        }
        netp_output_debug(line);
        if (length - off <= 16u) break;
        off += 16u;
    }
}

/* ============================================================================
 * 6. Internal I_Net*, NlBinding*, Legacy NetRepl*, NetRpl*, RxNet & RxRemoteApi
 *    (exact verified i386 stdcall @N and cdecl ABIs, clean probing & status returns)
 * ============================================================================ */

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static void netapi_raise_av(ULONG_PTR is_write, const void *addr)
{
    ULONG_PTR info[2] = { is_write, (ULONG_PTR)addr };
    tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
}

constexpr LONG ST_INVALID_PARAM_           = (LONG)0xC000000Du; /* STATUS_INVALID_PARAMETER */
constexpr LONG ST_ACCESS_VIOLATION_        = (LONG)0xC0000005u; /* STATUS_ACCESS_VIOLATION */
constexpr LONG ST_NO_LOGON_SERVERS_        = (LONG)0xC000005Eu; /* STATUS_NO_LOGON_SERVERS */
constexpr LONG ST_NOT_SUPPORTED_           = (LONG)0xC00000BBu; /* STATUS_NOT_SUPPORTED */
constexpr LONG ST_RPC_SERVER_UNAVAILABLE_  = (LONG)0xC0020017u; /* RPC_NT_SERVER_UNAVAILABLE */
constexpr LONG ST_RPC_INVALID_BOUND_       = (LONG)0xC0020023u; /* RPC_NT_INVALID_BOUND */
constexpr LONG ST_RPC_NULL_REF_POINTER_    = (LONG)0xC0030009u; /* RPC_NT_NULL_REF_POINTER */
constexpr DWORD ERR_RPC_SERVER_UNAVAILABLE_ = 1722u;            /* RPC_S_SERVER_UNAVAILABLE */

/* Internal I_Net* database/sync/auth/logon/DFS helpers */
static WINAPI LONG tt_I_NetAccountDeltas(LPCWSTR p1, LPCWSTR p2, LPVOID p3, LPVOID p4, DWORD p5, DWORD p6,
    DWORD p7, DWORD p8, DWORD p9, LPVOID p10, LPVOID p11, LPVOID p12)
{ (void)p1;(void)p2;(void)p3;(void)p4;(void)p5;(void)p6;(void)p7;(void)p8;(void)p9;(void)p10;(void)p11;(void)p12; return ST_NOT_SUPPORTED_; }
static WINAPI LONG tt_I_NetAccountSync(LPCWSTR p1, LPCWSTR p2, LPVOID p3, LPVOID p4, DWORD p5, DWORD p6,
    DWORD p7, DWORD p8, DWORD p9, LPVOID p10, LPVOID p11, LPVOID p12)
{ (void)p1;(void)p2;(void)p3;(void)p4;(void)p5;(void)p6;(void)p7;(void)p8;(void)p9;(void)p10;(void)p11;(void)p12; return ST_NOT_SUPPORTED_; }
static WINAPI LONG tt_I_NetDatabaseDeltas(LPCWSTR p1, LPCWSTR p2, LPVOID p3, LPVOID p4, DWORD p5, DWORD p6, DWORD p7, LPVOID p8)
{ (void)p1;(void)p2;(void)p3;(void)p4;(void)p5;(void)p6;(void)p7;(void)p8; return ST_NOT_SUPPORTED_; }
static WINAPI LONG tt_I_NetDatabaseRedo(LPCWSTR primary_name, LPCWSTR computer_name, LPVOID authenticator,
    LPVOID return_authenticator, LPVOID change_log_entry, DWORD change_log_entry_size, LPVOID return_buffer)
{
    (void)primary_name; (void)computer_name; (void)authenticator;
    (void)return_authenticator; (void)change_log_entry; (void)change_log_entry_size; (void)return_buffer;
    /* Win11 logoncli.dll returns STATUS_NOT_SUPPORTED directly without touching out-params */
    return ST_NOT_SUPPORTED_;
}
static WINAPI LONG tt_I_NetDatabaseSync(LPCWSTR p1, LPCWSTR p2, LPVOID p3, LPVOID p4, DWORD p5, DWORD p6, DWORD p7, LPVOID p8)
{ (void)p1;(void)p2;(void)p3;(void)p4;(void)p5;(void)p6;(void)p7;(void)p8; return ST_NOT_SUPPORTED_; }
static WINAPI LONG tt_I_NetDatabaseSync2(LPCWSTR p1, LPCWSTR p2, LPVOID p3, LPVOID p4, DWORD p5, DWORD p6, DWORD p7, DWORD p8, LPVOID p9)
{ (void)p1;(void)p2;(void)p3;(void)p4;(void)p5;(void)p6;(void)p7;(void)p8;(void)p9; return ST_NOT_SUPPORTED_; }

static DWORD dfs_validate_common(LPCWSTR server, LPVOID uid_guid, LPCWSTR prefix)
{
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    if (!uid_guid || !tt_mem_readable(uid_guid, 16)) return uid_guid ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER;
    if (!prefix) return ERROR_INVALID_PARAMETER;
    std::u16string pfx;
    if (!read_guest_wstr(prefix, pfx)) return ERROR_NOACCESS;
    if (pfx.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_SUPPORTED;
}

static WINAPI DWORD tt_I_NetDfsCreateExitPoint(LPCWSTR server, LPVOID uid_guid, LPCWSTR prefix,
    DWORD type, DWORD short_prefix_len, LPVOID short_prefix)
{
    (void)type;
    if (short_prefix && short_prefix_len) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)short_prefix_len, sizeof(WCHAR), &bytes) ||
            !tt_mem_writable(short_prefix, bytes))
            return ERROR_NOACCESS;
    }
    return dfs_validate_common(server, uid_guid, prefix);
}
static WINAPI DWORD tt_I_NetDfsCreateLocalPartition(LPCWSTR server, LPCWSTR share_name, LPVOID entry_uid,
    LPCWSTR entry_prefix, LPCWSTR short_name, LPVOID relation_info, DWORD force)
{
    (void)force;
    std::u16string tmp;
    if (!share_name) return ERROR_INVALID_PARAMETER;
    if (!read_guest_wstr(share_name, tmp)) return ERROR_NOACCESS;
    if (tmp.empty()) return ERROR_INVALID_PARAMETER;
    if (short_name && !read_guest_wstr(short_name, tmp)) return ERROR_NOACCESS;
    if (relation_info && !tt_mem_readable(relation_info, sizeof(DWORD))) return ERROR_NOACCESS;
    return dfs_validate_common(server, entry_uid, entry_prefix);
}
static WINAPI DWORD tt_I_NetDfsDeleteExitPoint(LPCWSTR server, LPVOID uid_guid, LPCWSTR prefix, DWORD type)
{
    (void)type;
    return dfs_validate_common(server, uid_guid, prefix);
}
static WINAPI DWORD tt_I_NetDfsDeleteLocalPartition(LPCWSTR server, LPVOID uid_guid, LPCWSTR prefix)
{
    return dfs_validate_common(server, uid_guid, prefix);
}
static WINAPI DWORD tt_I_NetDfsFixLocalVolume(LPCWSTR p1, LPCWSTR p2, DWORD p3, DWORD p4, LPCWSTR p5, LPVOID p6, LPCWSTR p7, LPVOID p8, DWORD p9)
{ (void)p1;(void)p2;(void)p3;(void)p4;(void)p5;(void)p6;(void)p7;(void)p8;(void)p9; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_I_NetDfsIsThisADomainName(LPCWSTR name)
{
    if (!name) return ERROR_INVALID_PARAMETER;
    std::u16string s;
    if (!read_guest_wstr(name, s)) return ERROR_NOACCESS;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_I_NetDfsModifyPrefix(LPCWSTR server, LPVOID uid_guid, LPCWSTR prefix)
{
    return dfs_validate_common(server, uid_guid, prefix);
}
static WINAPI DWORD tt_I_NetDfsSetLocalVolumeState(LPCWSTR server, LPVOID uid_guid, LPCWSTR prefix, DWORD state)
{
    if (state == 0) return ERROR_INVALID_PARAMETER;
    return dfs_validate_common(server, uid_guid, prefix);
}
static WINAPI DWORD tt_I_NetDfsSetServerInfo(LPCWSTR server, LPVOID uid_guid, LPCWSTR prefix)
{
    return dfs_validate_common(server, uid_guid, prefix);
}

static WINAPI DWORD tt_I_NetGetDCList(LPCWSTR server, LPCWSTR domain, LPDWORD dc_count, LPVOID *dc_list)
{
    if (dc_count && !tt_mem_writable(dc_count, sizeof(DWORD))) return ERROR_NOACCESS;
    if (dc_list && !tt_mem_writable(dc_list, sizeof(LPVOID))) return ERROR_NOACCESS;
    if (dc_count) *dc_count = 0;
    if (dc_list) *dc_list = nullptr;
    DWORD err = 0;
    if (!is_local_server(server, &err)) return err;
    std::u16string dom;
    if (!read_guest_wstr(domain, dom)) return ERROR_NOACCESS;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI LONG tt_I_NetLogonSamLogoff(LPCWSTR logon_server, LPCWSTR computer_name, LPVOID authenticator,
    LPVOID return_authenticator, DWORD logon_level, LPVOID logon_info)
{
    (void)logon_server; (void)authenticator; (void)return_authenticator; (void)logon_level; (void)logon_info;
#ifdef __i386__
    if (!computer_name) return ST_RPC_INVALID_BOUND_;
#else
    (void)computer_name;
#endif
    return ST_RPC_SERVER_UNAVAILABLE_;
}
static WINAPI LONG tt_I_NetLogonSamLogon(LPCWSTR p1, LPCWSTR p2, LPVOID p3, LPVOID p4, DWORD p5, LPVOID p6, DWORD p7, LPVOID p8, LPVOID p9)
{ (void)p1;(void)p2;(void)p3;(void)p4;(void)p5;(void)p6;(void)p7;(void)p8;(void)p9; return ST_NO_LOGON_SERVERS_; }
static WINAPI DWORD tt_I_NetLogonUasLogoff(LPCWSTR server_name, LPCWSTR user_name, LPVOID workstation_name)
{
    (void)server_name; (void)user_name; (void)workstation_name;
    return ERR_RPC_SERVER_UNAVAILABLE_;
}
static WINAPI DWORD tt_I_NetLogonUasLogon(LPCWSTR server_name, LPCWSTR user_name, LPVOID buffer_out)
{
    (void)server_name; (void)user_name;
    /* Win11 logoncli!I_NetLogonUasLogon initializes *Buffer = NULL before RPC bind */
    if (!buffer_out || !tt_mem_writable(buffer_out, sizeof(LPVOID))) {
        netapi_raise_av(1, buffer_out);
        return ERROR_NOACCESS;
    }
    *(LPVOID *)buffer_out = nullptr;
    return ERR_RPC_SERVER_UNAVAILABLE_;
}
static WINAPI LONG tt_I_NetServerAuthenticate(LPCWSTR primary_name, LPCWSTR account_name, DWORD account_type,
    LPCWSTR computer_name, LPVOID client_cred, LPVOID server_cred)
{
    (void)primary_name; (void)account_name; (void)account_type;
    (void)computer_name; (void)client_cred; (void)server_cred;
    return ST_RPC_SERVER_UNAVAILABLE_;
}
static WINAPI LONG tt_I_NetServerAuthenticate2(LPCWSTR primary_name, LPCWSTR account_name, DWORD account_type,
    LPCWSTR computer_name, LPVOID client_cred, LPVOID server_cred, LPDWORD negotiate_flags)
{
    (void)primary_name; (void)account_name; (void)account_type;
    (void)computer_name; (void)client_cred; (void)server_cred;
#ifdef __i386__
    if (!negotiate_flags) return ST_RPC_NULL_REF_POINTER_;
#else
    (void)negotiate_flags;
#endif
    return ST_RPC_SERVER_UNAVAILABLE_;
}
static WINAPI LONG tt_I_NetServerPasswordSet(LPCWSTR primary_name, LPCWSTR account_name, DWORD account_type,
    LPCWSTR computer_name, LPVOID authenticator, LPVOID return_authenticator, LPVOID uas_new_pwd)
{
    (void)primary_name; (void)account_name; (void)account_type;
    (void)computer_name; (void)authenticator; (void)return_authenticator; (void)uas_new_pwd;
    return ST_RPC_SERVER_UNAVAILABLE_;
}
static WINAPI LONG tt_I_NetServerReqChallenge(LPCWSTR primary_name, LPCWSTR computer_name,
    LPVOID client_challenge, LPVOID server_challenge)
{
    (void)primary_name; (void)computer_name; (void)client_challenge; (void)server_challenge;
    return ST_RPC_SERVER_UNAVAILABLE_;
}

/* NlBinding* cache helpers */
static WINAPI DWORD tt_NlBindingAddServerToCache(LPCWSTR server, DWORD flags)
{ (void)flags; std::u16string s; if (!server || !read_guest_wstr(server, s)) return server ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER; return NERR_Success_; }
static WINAPI DWORD tt_NlBindingRemoveServerFromCache(LPCWSTR server, DWORD flags)
{ (void)flags; std::u16string s; if (!server || !read_guest_wstr(server, s)) return server ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER; return NERR_Success_; }
static WINAPI DWORD tt_NlBindingSetAuthInfo(LPCWSTR server, LPCWSTR domain, DWORD auth_level, DWORD auth_svc, LPVOID creds)
{ (void)auth_level;(void)auth_svc;(void)creds; std::u16string s; if (!read_guest_wstr(server, s) || !read_guest_wstr(domain, s)) return ERROR_NOACCESS; return NERR_Success_; }

/* Legacy Directory Replicator (NetRepl*, 15 exports) */
static WINAPI DWORD tt_NetReplGetInfo(LPCWSTR s, DWORD l, LPBYTE *b)
{ if (b && tt_mem_writable(b, sizeof(LPBYTE))) *b = nullptr; DWORD e = 0; if (!is_local_server(s, &e)) return e; (void)l; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetReplSetInfo(LPCWSTR s, DWORD l, LPBYTE b, LPDWORD pe)
{ if (pe && tt_mem_writable(pe, sizeof(DWORD))) *pe = 0; DWORD e = 0; if (!is_local_server(s, &e)) return e; (void)l;(void)b; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetReplExportDirAdd(LPCWSTR s, DWORD l, LPBYTE b, LPDWORD pe)
{ if (pe && tt_mem_writable(pe, sizeof(DWORD))) *pe = 0; DWORD e = 0; if (!is_local_server(s, &e)) return e; (void)l;(void)b; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetReplExportDirDel(LPCWSTR s, LPCWSTR d)
{ DWORD e = 0; if (!is_local_server(s, &e)) return e; (void)d; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetReplExportDirEnum(LPCWSTR s, DWORD l, LPBYTE *b, DWORD pm, LPDWORD er, LPDWORD te, LPDWORD rh)
{ if (b && tt_mem_writable(b, sizeof(LPBYTE))) *b = nullptr; if (er && tt_mem_writable(er, 4)) *er = 0; if (te && tt_mem_writable(te, 4)) *te = 0; if (rh && tt_mem_writable(rh, 4)) *rh = 0; DWORD e = 0; if (!is_local_server(s, &e)) return e; (void)l;(void)pm; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetReplExportDirGetInfo(LPCWSTR s, LPCWSTR d, DWORD l, LPBYTE *b)
{ if (b && tt_mem_writable(b, sizeof(LPBYTE))) *b = nullptr; DWORD e = 0; if (!is_local_server(s, &e)) return e; (void)d;(void)l; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetReplExportDirLock(LPCWSTR s, LPCWSTR d)
{ DWORD e = 0; if (!is_local_server(s, &e)) return e; (void)d; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetReplExportDirSetInfo(LPCWSTR s, LPCWSTR d, DWORD l, LPBYTE b, LPDWORD pe)
{ if (pe && tt_mem_writable(pe, sizeof(DWORD))) *pe = 0; DWORD e = 0; if (!is_local_server(s, &e)) return e; (void)d;(void)l;(void)b; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetReplExportDirUnlock(LPCWSTR s, LPCWSTR d, DWORD f)
{ DWORD e = 0; if (!is_local_server(s, &e)) return e; (void)d;(void)f; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetReplImportDirAdd(LPCWSTR s, DWORD l, LPBYTE b, LPDWORD pe)
{ if (pe && tt_mem_writable(pe, sizeof(DWORD))) *pe = 0; DWORD e = 0; if (!is_local_server(s, &e)) return e; (void)l;(void)b; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetReplImportDirDel(LPCWSTR s, LPCWSTR d)
{ DWORD e = 0; if (!is_local_server(s, &e)) return e; (void)d; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetReplImportDirEnum(LPCWSTR s, DWORD l, LPBYTE *b, DWORD pm, LPDWORD er, LPDWORD te, LPDWORD rh)
{ if (b && tt_mem_writable(b, sizeof(LPBYTE))) *b = nullptr; if (er && tt_mem_writable(er, 4)) *er = 0; if (te && tt_mem_writable(te, 4)) *te = 0; if (rh && tt_mem_writable(rh, 4)) *rh = 0; DWORD e = 0; if (!is_local_server(s, &e)) return e; (void)l;(void)pm; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetReplImportDirGetInfo(LPCWSTR s, LPCWSTR d, DWORD l, LPBYTE *b)
{ if (b && tt_mem_writable(b, sizeof(LPBYTE))) *b = nullptr; DWORD e = 0; if (!is_local_server(s, &e)) return e; (void)d;(void)l; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetReplImportDirLock(LPCWSTR s, LPCWSTR d)
{ DWORD e = 0; if (!is_local_server(s, &e)) return e; (void)d; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetReplImportDirUnlock(LPCWSTR s, LPCWSTR d, DWORD f)
{ DWORD e = 0; if (!is_local_server(s, &e)) return e; (void)d;(void)f; return NERR_ServiceNotInstalled_; }

/* Legacy Remoteboot Service (NetRpl*, 29 exports — exact verified @N arities).
 * The NT4 Remoteboot (RPL) service is removed on Win11; validate handles and required strings
 * before reporting ERROR_INVALID_HANDLE / ERROR_INVALID_PARAMETER / NERR_ServiceNotInstalled. */
static DWORD rpl_validate_req(LPVOID h, LPCWSTR s1, LPCWSTR s2 = nullptr, LPCWSTR s3 = nullptr, LPCWSTR s4 = nullptr)
{
    if (!h) return ERROR_INVALID_HANDLE;
    std::u16string tmp;
    if (s1 && !read_guest_wstr(s1, tmp)) return ERROR_NOACCESS;
    if (s2 && !read_guest_wstr(s2, tmp)) return ERROR_NOACCESS;
    if (s3 && !read_guest_wstr(s3, tmp)) return ERROR_NOACCESS;
    if (s4 && !read_guest_wstr(s4, tmp)) return ERROR_NOACCESS;
    return NERR_ServiceNotInstalled_;
}

static WINAPI DWORD tt_NetRplOpen(LPCWSTR s, LPVOID *h)
{ if (h && tt_mem_writable(h, sizeof(LPVOID))) *h = nullptr; DWORD e = 0; if (!is_local_server(s, &e)) return e; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplClose(LPVOID h)
{
    if (!h) return ERROR_INVALID_HANDLE;
    /* No NetRplOpen handle can be active without the RPL service */
    return ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_NetRplGetInfo(LPVOID h, DWORD l, LPBYTE *b) { if (b && tt_mem_writable(b, sizeof(LPBYTE))) *b = nullptr; (void)h;(void)l; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplSetInfo(LPVOID h, DWORD l, LPBYTE b, LPDWORD pe) { if (pe && tt_mem_writable(pe, 4)) *pe = 0; (void)h;(void)l;(void)b; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplSetSecurity(LPVOID h, LPCWSTR n, DWORD rid, DWORD f)
{
    (void)rid; (void)f;
    return rpl_validate_req(h, n);
}
static WINAPI DWORD tt_NetRplAdapterAdd(LPVOID h, DWORD l, LPBYTE b, LPDWORD pe) { if (pe && tt_mem_writable(pe, 4)) *pe = 0; (void)h;(void)l;(void)b; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplAdapterDel(LPVOID h, LPCWSTR n)
{
    if (!n) return ERROR_INVALID_PARAMETER;
    return rpl_validate_req(h, n);
}
static WINAPI DWORD tt_NetRplAdapterEnum(LPVOID h, DWORD l, LPBYTE *b, DWORD pm, LPDWORD er, LPDWORD te, LPDWORD rh) { if (b && tt_mem_writable(b, sizeof(LPBYTE))) *b = nullptr; if (er && tt_mem_writable(er, 4)) *er = 0; if (te && tt_mem_writable(te, 4)) *te = 0; if (rh && tt_mem_writable(rh, 4)) *rh = 0; (void)h;(void)l;(void)pm; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplBootAdd(LPVOID h, DWORD l, LPBYTE b, LPDWORD pe) { if (pe && tt_mem_writable(pe, 4)) *pe = 0; (void)h;(void)l;(void)b; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplBootDel(LPVOID h, LPCWSTR n, LPCWSTR v)
{
    if (!n || !v) return ERROR_INVALID_PARAMETER;
    return rpl_validate_req(h, n, v);
}
static WINAPI DWORD tt_NetRplBootEnum(LPVOID h, DWORD l, LPBYTE *b, DWORD pm, LPDWORD er, LPDWORD te, LPDWORD rh) { if (b && tt_mem_writable(b, sizeof(LPBYTE))) *b = nullptr; if (er && tt_mem_writable(er, 4)) *er = 0; if (te && tt_mem_writable(te, 4)) *te = 0; if (rh && tt_mem_writable(rh, 4)) *rh = 0; (void)h;(void)l;(void)pm; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplConfigAdd(LPVOID h, DWORD l, LPBYTE b, LPDWORD pe) { if (pe && tt_mem_writable(pe, 4)) *pe = 0; (void)h;(void)l;(void)b; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplConfigDel(LPVOID h, LPCWSTR n)
{
    if (!n) return ERROR_INVALID_PARAMETER;
    return rpl_validate_req(h, n);
}
static WINAPI DWORD tt_NetRplConfigEnum(LPVOID h, LPCWSTR a, DWORD l, LPBYTE *b, DWORD pm, LPDWORD er, LPDWORD te, LPDWORD rh) { if (b && tt_mem_writable(b, sizeof(LPBYTE))) *b = nullptr; if (er && tt_mem_writable(er, 4)) *er = 0; if (te && tt_mem_writable(te, 4)) *te = 0; if (rh && tt_mem_writable(rh, 4)) *rh = 0; (void)h;(void)a;(void)l;(void)pm; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplProfileAdd(LPVOID h, DWORD l, LPBYTE b, LPDWORD pe) { if (pe && tt_mem_writable(pe, 4)) *pe = 0; (void)h;(void)l;(void)b; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplProfileClone(LPVOID h, LPCWSTR src, LPCWSTR dst, LPCWSTR cmt)
{
    if (!src || !dst) return ERROR_INVALID_PARAMETER;
    return rpl_validate_req(h, src, dst, cmt);
}
static WINAPI DWORD tt_NetRplProfileDel(LPVOID h, LPCWSTR n)
{
    if (!n) return ERROR_INVALID_PARAMETER;
    return rpl_validate_req(h, n);
}
static WINAPI DWORD tt_NetRplProfileEnum(LPVOID h, LPCWSTR a, DWORD l, LPBYTE *b, DWORD pm, LPDWORD er, LPDWORD te, LPDWORD rh) { if (b && tt_mem_writable(b, sizeof(LPBYTE))) *b = nullptr; if (er && tt_mem_writable(er, 4)) *er = 0; if (te && tt_mem_writable(te, 4)) *te = 0; if (rh && tt_mem_writable(rh, 4)) *rh = 0; (void)h;(void)a;(void)l;(void)pm; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplProfileGetInfo(LPVOID h, LPCWSTR n, DWORD l, LPBYTE *b) { if (b && tt_mem_writable(b, sizeof(LPBYTE))) *b = nullptr; (void)h;(void)n;(void)l; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplProfileSetInfo(LPVOID h, LPCWSTR n, DWORD l, LPBYTE b, LPDWORD pe) { if (pe && tt_mem_writable(pe, 4)) *pe = 0; (void)h;(void)n;(void)l;(void)b; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplVendorAdd(LPVOID h, DWORD l, LPBYTE b, LPDWORD pe) { if (pe && tt_mem_writable(pe, 4)) *pe = 0; (void)h;(void)l;(void)b; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplVendorDel(LPVOID h, LPCWSTR n)
{
    if (!n) return ERROR_INVALID_PARAMETER;
    return rpl_validate_req(h, n);
}
static WINAPI DWORD tt_NetRplVendorEnum(LPVOID h, DWORD l, LPBYTE *b, DWORD pm, LPDWORD er, LPDWORD te, LPDWORD rh) { if (b && tt_mem_writable(b, sizeof(LPBYTE))) *b = nullptr; if (er && tt_mem_writable(er, 4)) *er = 0; if (te && tt_mem_writable(te, 4)) *te = 0; if (rh && tt_mem_writable(rh, 4)) *rh = 0; (void)h;(void)l;(void)pm; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplWkstaAdd(LPVOID h, DWORD l, LPBYTE b, LPDWORD pe) { if (pe && tt_mem_writable(pe, 4)) *pe = 0; (void)h;(void)l;(void)b; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplWkstaClone(LPVOID h, LPCWSTR src, LPCWSTR dst, LPCWSTR cmt, LPCWSTR a, DWORD f)
{
    (void)f;
    if (!src || !dst) return ERROR_INVALID_PARAMETER;
    return rpl_validate_req(h, src, dst, cmt, a);
}
static WINAPI DWORD tt_NetRplWkstaDel(LPVOID h, LPCWSTR n)
{
    if (!n) return ERROR_INVALID_PARAMETER;
    return rpl_validate_req(h, n);
}
static WINAPI DWORD tt_NetRplWkstaEnum(LPVOID h, LPCWSTR p, DWORD l, LPBYTE *b, DWORD pm, LPDWORD er, LPDWORD te, LPDWORD rh) { if (b && tt_mem_writable(b, sizeof(LPBYTE))) *b = nullptr; if (er && tt_mem_writable(er, 4)) *er = 0; if (te && tt_mem_writable(te, 4)) *te = 0; if (rh && tt_mem_writable(rh, 4)) *rh = 0; (void)h;(void)p;(void)l;(void)pm; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplWkstaGetInfo(LPVOID h, LPCWSTR n, DWORD l, LPBYTE *b) { if (b && tt_mem_writable(b, sizeof(LPBYTE))) *b = nullptr; (void)h;(void)n;(void)l; return NERR_ServiceNotInstalled_; }
static WINAPI DWORD tt_NetRplWkstaSetInfo(LPVOID h, LPCWSTR n, DWORD l, LPBYTE b, LPDWORD pe) { if (pe && tt_mem_writable(pe, 4)) *pe = 0; (void)h;(void)n;(void)l;(void)b; return NERR_ServiceNotInstalled_; }

/* Legacy Downlevel Remote Admin Protocol (Rx*, 9 exports) */
static WINAPI DWORD tt_RxNetAccessAdd(LPCWSTR s, DWORD l, LPBYTE b, LPDWORD pe)
{ if (pe && tt_mem_writable(pe, 4)) *pe = 0; (void)s;(void)l;(void)b; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RxNetAccessDel(LPCWSTR s, LPCWSTR r)
{ (void)s; (void)r; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RxNetAccessEnum(LPCWSTR s, LPCWSTR bp, DWORD rec, DWORD l, LPBYTE *b, DWORD pm, LPDWORD er, LPDWORD te, LPDWORD rh)
{ if (b && tt_mem_writable(b, sizeof(LPBYTE))) *b = nullptr; if (er && tt_mem_writable(er, 4)) *er = 0; if (te && tt_mem_writable(te, 4)) *te = 0; if (rh && tt_mem_writable(rh, 4)) *rh = 0; (void)s;(void)bp;(void)rec;(void)l;(void)pm; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RxNetAccessGetInfo(LPCWSTR s, LPCWSTR r, DWORD l, LPBYTE *b)
{ if (b && tt_mem_writable(b, sizeof(LPBYTE))) *b = nullptr; (void)s;(void)r;(void)l; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RxNetAccessGetUserPerms(LPCWSTR s, LPCWSTR u, LPCWSTR r, LPDWORD perms)
{ if (perms && tt_mem_writable(perms, 4)) *perms = 0; (void)s;(void)u;(void)r; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RxNetAccessSetInfo(LPCWSTR s, LPCWSTR r, DWORD l, LPBYTE b, LPDWORD pe)
{ if (pe && tt_mem_writable(pe, 4)) *pe = 0; (void)s;(void)r;(void)l;(void)b; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_RxNetServerEnum(LPCWSTR s, LPCWSTR t, DWORD l, LPBYTE *b, DWORD pm, LPDWORD er, LPDWORD te, DWORD st, LPCWSTR d, LPCWSTR fn)
{ (void)t; return server_enum_ex(s, l, b, pm, er, te, st, d, fn); }
static WINAPI DWORD tt_RxNetUserPasswordSet(LPCWSTR s, LPCWSTR u, LPCWSTR op, LPCWSTR np)
{ (void)s; (void)u; (void)op; (void)np; return ERROR_NOT_SUPPORTED; }
static CDECL DWORD tt_RxRemoteApi(DWORD api_num, LPCWSTR unc_server, LPCSTR parm_desc,
    LPCSTR data_desc16, LPCSTR data_desc32, LPCSTR data_desc_smb,
    LPCSTR aux_desc16, LPCSTR aux_desc32, LPCSTR aux_desc_smb, DWORD flags, ...)
{
    (void)api_num; (void)unc_server; (void)parm_desc;
    (void)data_desc16; (void)data_desc32; (void)data_desc_smb;
    (void)aux_desc16; (void)aux_desc32; (void)aux_desc_smb; (void)flags;
    return ERROR_NOT_SUPPORTED;
}

/* ---- Win10/11/26100 netapi32.dll 100% completion (85 exports) ---- */

/* WebDAV client (Dav*) */
static WINAPI DWORD tt_DavAddConnection(HANDLE *conn_out, LPCWSTR remote_name, LPCWSTR user_name,
                                        LPCWSTR password, BYTE *client_cert, DWORD cert_size)
{
    if (conn_out && tt_mem_writable(conn_out, sizeof(HANDLE))) *conn_out = nullptr;
    if (!conn_out || !tt_mem_writable(conn_out, sizeof(HANDLE)) || !remote_name) return ERROR_INVALID_PARAMETER;
    std::u16string tmp;
    if (!read_guest_wstr(remote_name, tmp) || tmp.empty()) return ERROR_INVALID_PARAMETER;
    if (user_name && !read_guest_wstr(user_name, tmp)) return ERROR_NOACCESS;
    if (password && !read_guest_wstr(password, tmp)) return ERROR_NOACCESS;
    if (cert_size && (!client_cert || !tt_mem_readable(client_cert, cert_size))) return ERROR_NOACCESS;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_DavDeleteConnection(HANDLE conn) { return conn ? ERROR_INVALID_HANDLE : ERROR_INVALID_PARAMETER; }
static WINAPI DWORD tt_DavFlushFile(HANDLE hFile) { return hFile ? ERROR_SUCCESS : ERROR_INVALID_HANDLE; }
static WINAPI DWORD tt_DavGetExtendedError(HANDLE hFile, DWORD *ext_err, LPWSTR err_str, DWORD *cch_size)
{
    (void)hFile;
    if (!ext_err || !cch_size || !tt_mem_writable(ext_err, sizeof(DWORD)) || !tt_mem_writable(cch_size, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    *ext_err = 0;
    if (err_str && *cch_size > 0 && tt_mem_writable(err_str, sizeof(WCHAR))) err_str[0] = 0;
    *cch_size = 0;
    return ERROR_SUCCESS;
}

/* DS A/W wrappers delegating to existing implementations */
static bool read_guest_astr(const char *s, std::string &out, size_t max_len = SIZE_MAX) { return tt_read_guest_astr(s, out, max_len, true); }
static WINAPI DWORD tt_DsAddressToSiteNamesA(const char *comp, DWORD cnt, void *addrs, char ***sites)
{
    if (!sites) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(sites, sizeof(char **))) return ERROR_NOACCESS;
    *sites = nullptr;
    std::string cs;
    if (comp && !read_guest_astr(comp, cs)) return ERROR_NOACCESS;
    if (cnt == 0 || !addrs) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(addrs, sizeof(void *))) return ERROR_NOACCESS;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsAddressToSiteNamesExA(const char *comp, DWORD cnt, void *addrs, char ***sites, char ***subnets)
{
    if (!sites || !subnets) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(sites, sizeof(char **)) || !tt_mem_writable(subnets, sizeof(char **))) return ERROR_NOACCESS;
    *sites = nullptr; *subnets = nullptr;
    std::string cs;
    if (comp && !read_guest_astr(comp, cs)) return ERROR_NOACCESS;
    if (cnt == 0 || !addrs) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(addrs, sizeof(void *))) return ERROR_NOACCESS;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsDeregisterDnsHostRecordsA(char *srv, char *dom, NET_GUID_ *dg, NET_GUID_ *dsag, char *host)
{
    std::string tmp;
    if ((srv && !read_guest_astr(srv, tmp)) || (dom && !read_guest_astr(dom, tmp)) ||
        (host && !read_guest_astr(host, tmp))) return ERROR_NOACCESS;
    if (dg && !tt_mem_readable(dg, sizeof(NET_GUID_))) return ERROR_NOACCESS;
    if (dsag && !tt_mem_readable(dsag, sizeof(NET_GUID_))) return ERROR_NOACCESS;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsGetDcNameWithAccountW(LPCWSTR comp, LPCWSTR acct, ULONG uac, LPCWSTR dom,
                                               NET_GUID_ *dg, LPCWSTR site, ULONG flags, void **dc_info)
{
    (void)acct; (void)uac;
    if (dc_info && tt_mem_writable(dc_info, sizeof(void *))) *dc_info = nullptr;
    if (!dc_info || !tt_mem_writable(dc_info, sizeof(void *))) return ERROR_INVALID_PARAMETER;
    auto fn = (DWORD (WINAPI *)(LPCWSTR, LPCWSTR, NET_GUID_ *, LPCWSTR, ULONG, void **))
        NET_CACHED_BUILTIN("netapi32", "DsGetDcNameW");
    return fn ? fn(comp, dom, dg, site, flags, dc_info) : ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsGetDcNameWithAccountA(const char *comp, const char *acct, ULONG uac, const char *dom,
                                               NET_GUID_ *dg, const char *site, ULONG flags, void **dc_info)
{
    (void)acct; (void)uac;
    if (dc_info && tt_mem_writable(dc_info, sizeof(void *))) *dc_info = nullptr;
    if (!dc_info || !tt_mem_writable(dc_info, sizeof(void *))) return ERROR_INVALID_PARAMETER;
    auto fn = (DWORD (WINAPI *)(const char *, const char *, NET_GUID_ *, const char *, ULONG, void **))
        NET_CACHED_BUILTIN("netapi32", "DsGetDcNameA");
    return fn ? fn(comp, dom, dg, site, flags, dc_info) : ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsGetDcNextA(HANDLE ctx, PULONG cnt, void **addrs, char **host)
{
    if (cnt && !tt_mem_writable(cnt, sizeof(ULONG))) return ERROR_NOACCESS;
    if (addrs && !tt_mem_writable(addrs, sizeof(void *))) return ERROR_NOACCESS;
    if (host && !tt_mem_writable(host, sizeof(char *))) return ERROR_NOACCESS;
    if (cnt) *cnt = 0;
    if (addrs) *addrs = nullptr;
    if (host) *host = nullptr;
    return dc_ctx_valid(ctx) ? ERROR_NO_MORE_ITEMS : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_DsGetDcSiteCoverageA(const char *srv, PULONG cnt, char ***sites)
{
    if (!cnt || !sites) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(cnt, sizeof(ULONG)) || !tt_mem_writable(sites, sizeof(char **))) return ERROR_NOACCESS;
    *cnt = 0; *sites = nullptr;
    std::string tmp;
    if (srv && !read_guest_astr(srv, tmp)) return ERROR_NOACCESS;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsValidateSubnetNameA(const char *subnet)
{
    if (!subnet) return 1212u /* ERROR_INVALID_DOMAINNAME */;
    std::string s;
    if (!read_guest_astr(subnet, s)) return ERROR_NOACCESS;
    return ds_validate_subnet_u16(tt_acp_to_u16(s));
}

/* Internal Netlogon / Domain RPC APIs (I_Ds* / I_Net*) */
static WINAPI DWORD tt_I_DsUpdateReadOnlyServerDnsRecords(LPCWSTR srv, LPCWSTR dom, DWORD flags, void *a4, void *a5, void *a6, void **out)
{
    (void)srv; (void)dom; (void)flags; (void)a4; (void)a5; (void)a6;
    if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI LONG tt_I_NetChainSetClientAttributes(LPCWSTR srv, LPCWSTR comp, void *auth, void *rauth, DWORD level, void *in, void *a7, void *a8, void *out)
{ (void)srv; (void)comp; (void)auth; (void)rauth; (void)level; (void)in; (void)a7; (void)a8; (void)out; return (LONG)0xC00000BBu; }
static WINAPI LONG tt_I_NetChainSetClientAttributes2(LPCWSTR srv, LPCWSTR comp, void *auth, void *rauth, DWORD level, void *in, void *a7, void *a8, void *out)
{ (void)srv; (void)comp; (void)auth; (void)rauth; (void)level; (void)in; (void)a7; (void)a8; (void)out; return (LONG)0xC00000BBu; }
static WINAPI LONG tt_I_NetGetForestTrustInformation(LPCWSTR srv, LPCWSTR comp, void *auth, void *rauth, DWORD flags, void **fti)
{
    (void)srv; (void)comp; (void)auth; (void)rauth; (void)flags;
    if (fti && tt_mem_writable(fti, sizeof(void *))) *fti = nullptr;
    return (LONG)0xC00000BBu;
}
static WINAPI LONG tt_I_NetLogonGetDomainInfo(LPCWSTR srv, LPCWSTR comp, void *auth, void *rauth, DWORD level, void *in, void **out)
{
    (void)srv; (void)comp; (void)auth; (void)rauth; (void)level; (void)in;
    if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr;
    return (LONG)0xC00000BBu;
}
static WINAPI LONG tt_I_NetLogonSamLogonEx(LPCWSTR srv, LPCWSTR comp, DWORD level, void *info, DWORD vlevel, void **vinfo, BYTE *auth, DWORD *flags, void *a9, void *a10)
{
    (void)srv; (void)comp; (void)level; (void)info; (void)vlevel; (void)flags; (void)a9; (void)a10;
    if (vinfo && tt_mem_writable(vinfo, sizeof(void *))) *vinfo = nullptr;
    if (auth && tt_mem_writable(auth, 1)) *auth = 0;
    return (LONG)0xC00000BBu;
}
static WINAPI LONG tt_I_NetLogonSamLogonWithFlags(LPCWSTR srv, LPCWSTR comp, void *auth, void *rauth, DWORD level, void *info, DWORD vlevel, void **vinfo, BYTE *authoritative, DWORD *flags)
{
    (void)srv; (void)comp; (void)auth; (void)rauth; (void)level; (void)info; (void)vlevel; (void)flags;
    if (vinfo && tt_mem_writable(vinfo, sizeof(void *))) *vinfo = nullptr;
    if (authoritative && tt_mem_writable(authoritative, 1)) *authoritative = 0;
    return (LONG)0xC00000BBu;
}
static WINAPI LONG tt_I_NetLogonSendToSam(LPCWSTR srv, LPCWSTR comp, void *auth, void *rauth, BYTE *opaque, ULONG cb)
{ (void)srv; (void)comp; (void)auth; (void)rauth; (void)opaque; (void)cb; return (LONG)0xC00000BBu; }
static WINAPI LONG tt_I_NetServerAuthenticate3(LPCWSTR srv, LPCWSTR acct, DWORD type, LPCWSTR comp, void *client_cred, void *ret_cred, DWORD *neg_flags, DWORD *rid)
{
    (void)srv; (void)acct; (void)type; (void)comp; (void)client_cred; (void)ret_cred; (void)neg_flags;
    if (rid && tt_mem_writable(rid, sizeof(DWORD))) *rid = 0;
    return (LONG)0xC00000BBu;
}
static WINAPI LONG tt_I_NetServerAuthenticateKerberos(LPCWSTR srv, LPCWSTR acct, DWORD type, LPCWSTR comp, DWORD *neg_flags, DWORD *rid)
{
    (void)srv; (void)acct; (void)type; (void)comp; (void)neg_flags;
    if (rid && tt_mem_writable(rid, sizeof(DWORD))) *rid = 0;
    return (LONG)0xC00000BBu;
}
static WINAPI LONG tt_I_NetServerGetTrustInfo(LPCWSTR srv, LPCWSTR acct, DWORD type, LPCWSTR comp, void *auth, void *rauth, void *new_owf, void *old_owf, void **trust_info)
{
    (void)srv; (void)acct; (void)type; (void)comp; (void)auth; (void)rauth; (void)new_owf; (void)old_owf;
    if (trust_info && tt_mem_writable(trust_info, sizeof(void *))) *trust_info = nullptr;
    return (LONG)0xC00000BBu;
}
static WINAPI LONG tt_I_NetServerPasswordGet(LPCWSTR srv, LPCWSTR acct, DWORD type, LPCWSTR comp, void *auth, void *rauth, void *owf)
{ (void)srv; (void)acct; (void)type; (void)comp; (void)auth; (void)rauth; (void)owf; return (LONG)0xC00000BBu; }
static WINAPI LONG tt_I_NetServerPasswordSet2(LPCWSTR srv, LPCWSTR acct, DWORD type, LPCWSTR comp, void *auth, void *rauth, void *clear_pw)
{ (void)srv; (void)acct; (void)type; (void)comp; (void)auth; (void)rauth; (void)clear_pw; return (LONG)0xC00000BBu; }
static WINAPI LONG tt_I_NetServerTrustPasswordsGet(LPCWSTR srv, LPCWSTR acct, DWORD type, LPCWSTR comp, void *auth, void *rauth, void *new_owf, void *old_owf)
{ (void)srv; (void)acct; (void)type; (void)comp; (void)auth; (void)rauth; (void)new_owf; (void)old_owf; return (LONG)0xC00000BBu; }
static WINAPI LONG tt_I_NetlogonComputeClientDigest(LPCWSTR dom, BYTE *msg, ULONG cb, BYTE *new_dig, BYTE *old_dig, void *a6)
{ (void)dom; (void)msg; (void)cb; (void)new_dig; (void)old_dig; (void)a6; return (LONG)0xC00000BBu; }
static WINAPI LONG tt_I_NetlogonComputeServerDigest(LPCWSTR dom, DWORD rid, BYTE *msg, ULONG cb, BYTE *new_dig, BYTE *old_dig)
{ (void)dom; (void)rid; (void)msg; (void)cb; (void)new_dig; (void)old_dig; return (LONG)0xC00000BBu; }

/* Legacy LanMan NetAccess* (6 exports) */
static WINAPI DWORD tt_NetAccessAdd(LPCWSTR srv, DWORD level, BYTE *buf, DWORD *parm_err)
{ (void)srv; (void)level; (void)buf; if (parm_err && tt_mem_writable(parm_err, sizeof(DWORD))) *parm_err = 0; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetAccessDel(LPCWSTR srv, LPCWSTR res) { (void)srv; (void)res; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetAccessEnum(LPCWSTR srv, LPCWSTR base, DWORD rec, DWORD level, BYTE **bufptr, DWORD prefmaxlen, DWORD *read_out, DWORD *total_out, DWORD *resume)
{
    (void)srv; (void)base; (void)rec; (void)level; (void)prefmaxlen; (void)resume;
    if (bufptr && tt_mem_writable(bufptr, sizeof(BYTE *))) *bufptr = nullptr;
    if (read_out && tt_mem_writable(read_out, sizeof(DWORD))) *read_out = 0;
    if (total_out && tt_mem_writable(total_out, sizeof(DWORD))) *total_out = 0;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_NetAccessGetInfo(LPCWSTR srv, LPCWSTR res, DWORD level, BYTE **bufptr)
{ (void)srv; (void)res; (void)level; if (bufptr && tt_mem_writable(bufptr, sizeof(BYTE *))) *bufptr = nullptr; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetAccessGetUserPerms(LPCWSTR srv, LPCWSTR ug, LPCWSTR res, DWORD *perms)
{ (void)srv; (void)ug; (void)res; if (perms && tt_mem_writable(perms, sizeof(DWORD))) *perms = 0; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetAccessSetInfo(LPCWSTR srv, LPCWSTR res, DWORD level, BYTE *buf, DWORD *parm_err)
{ (void)srv; (void)res; (void)level; (void)buf; if (parm_err && tt_mem_writable(parm_err, sizeof(DWORD))) *parm_err = 0; return ERROR_NOT_SUPPORTED; }

/* Service accounts, Netlogon bits, Offline Domain Join (12 exports) */
static WINAPI LONG tt_NetAddServiceAccount(LPWSTR srv, LPWSTR acct, LPWSTR reserved, DWORD flags)
{ (void)srv; (void)acct; (void)reserved; (void)flags; return (LONG)0xC00000BBu; }
static WINAPI LONG tt_NetRemoveServiceAccount(LPWSTR srv, LPWSTR acct, DWORD flags)
{ (void)srv; (void)acct; (void)flags; return (LONG)0xC00000BBu; }
static WINAPI LONG tt_NetEnumerateServiceAccounts(LPWSTR srv, DWORD flags, DWORD *count, LPWSTR **accts)
{
    (void)srv; (void)flags;
    if (!count || !accts || !tt_mem_writable(count, sizeof(DWORD)) || !tt_mem_writable(accts, sizeof(LPWSTR *)))
        return (LONG)0xC000000Du;
    *count = 0; *accts = nullptr;
    return 0;
}
static WINAPI LONG tt_NetIsServiceAccount(LPWSTR srv, LPWSTR acct, BOOL *is_svc)
{
    (void)srv; (void)acct;
    if (!is_svc || !tt_mem_writable(is_svc, sizeof(BOOL))) return (LONG)0xC000000Du;
    *is_svc = FALSE;
    return 0;
}
static WINAPI LONG tt_NetIsServiceAccount2(LPWSTR srv, LPWSTR acct, BOOL *is_svc, DWORD *flags)
{
    if (flags && tt_mem_writable(flags, sizeof(DWORD))) *flags = 0;
    return tt_NetIsServiceAccount(srv, acct, is_svc);
}
static WINAPI LONG tt_NetQueryServiceAccount(LPWSTR srv, LPWSTR acct, DWORD level, BYTE **buf)
{
    (void)srv; (void)acct; (void)level;
    if (buf && tt_mem_writable(buf, sizeof(BYTE *))) *buf = nullptr;
    return (LONG)0xC0000225u /* STATUS_NOT_FOUND */;
}
static WINAPI DWORD tt_NetLogonGetTimeServiceParentDomain(LPWSTR srv, LPWSTR *dom_out, BOOLEAN *pdc_same)
{
    (void)srv;
    if (dom_out && tt_mem_writable(dom_out, sizeof(LPWSTR))) *dom_out = nullptr;
    if (pdc_same && tt_mem_writable(pdc_same, sizeof(BOOLEAN))) *pdc_same = FALSE;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_NetLogonSetServiceBits(LPWSTR srv, DWORD bits_of_interest, DWORD bits)
{ (void)srv; (void)bits_of_interest; (void)bits; return NERR_Success_; }
static WINAPI DWORD tt_NetCreateProvisioningPackage(const void *params, BYTE **bin_out, DWORD *bin_sz, LPWSTR *txt_out)
{
    (void)params;
    if (bin_out && tt_mem_writable(bin_out, sizeof(BYTE *))) *bin_out = nullptr;
    if (bin_sz && tt_mem_writable(bin_sz, sizeof(DWORD))) *bin_sz = 0;
    if (txt_out && tt_mem_writable(txt_out, sizeof(LPWSTR))) *txt_out = nullptr;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_NetProvisionComputerAccount(LPCWSTR dom, LPCWSTR mach, LPCWSTR ou, LPCWSTR dc, DWORD opts,
                                                   BYTE **bin_out, DWORD *bin_sz, LPWSTR *txt_out)
{
    (void)dom; (void)mach; (void)ou; (void)dc; (void)opts;
    if (bin_out && tt_mem_writable(bin_out, sizeof(BYTE *))) *bin_out = nullptr;
    if (bin_sz && tt_mem_writable(bin_sz, sizeof(DWORD))) *bin_sz = 0;
    if (txt_out && tt_mem_writable(txt_out, sizeof(LPWSTR))) *txt_out = nullptr;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_NetRequestOfflineDomainJoin(BYTE *bin, DWORD bin_sz, DWORD opts, LPCWSTR win_path)
{ (void)bin; (void)bin_sz; (void)opts; (void)win_path; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetRequestProvisioningPackageInstall(BYTE *bin, DWORD bin_sz, DWORD opts, LPCWSTR win_path, void *reserved)
{ (void)bin; (void)bin_sz; (void)opts; (void)win_path; (void)reserved; return ERROR_NOT_SUPPORTED; }

/* DFS client/root APIs (20 exports) */
static WINAPI DWORD tt_NetDfsAddFtRoot(LPWSTR srv, LPWSTR share, LPWSTR ftd, LPWSTR cmt, DWORD fl)
{ (void)srv; (void)share; (void)ftd; (void)cmt; (void)fl; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsAddRootTarget(LPWSTR p1, LPWSTR p2, ULONG maj, LPWSTR cmt, ULONG fl)
{ (void)p1; (void)p2; (void)maj; (void)cmt; (void)fl; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsAddStdRoot(LPWSTR srv, LPWSTR share, LPWSTR cmt, DWORD fl)
{ (void)srv; (void)share; (void)cmt; (void)fl; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsAddStdRootForced(LPWSTR srv, LPWSTR share, LPWSTR cmt, LPWSTR store)
{ (void)srv; (void)share; (void)cmt; (void)store; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsGetClientInfo(LPWSTR ep, LPWSTR srv, LPWSTR sh, DWORD lvl, BYTE **buf)
{ (void)ep; (void)srv; (void)sh; (void)lvl; if (buf && tt_mem_writable(buf, sizeof(BYTE *))) *buf = nullptr; return 1168u /* ERROR_NOT_FOUND */; }
static WINAPI DWORD tt_NetDfsGetDcAddress(LPWSTR srv, LPWSTR *ip, BOOLEAN *is_root, ULONG *timeout)
{
    (void)srv;
    if (ip && tt_mem_writable(ip, sizeof(LPWSTR))) *ip = nullptr;
    if (is_root && tt_mem_writable(is_root, 1)) *is_root = FALSE;
    if (timeout && tt_mem_writable(timeout, sizeof(ULONG))) *timeout = 0;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_NetDfsGetFtContainerSecurity(LPWSTR dom, DWORD si, void **sd, DWORD *cb)
{ (void)dom; (void)si; if (sd && tt_mem_writable(sd, sizeof(void *))) *sd = nullptr; if (cb && tt_mem_writable(cb, sizeof(DWORD))) *cb = 0; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsGetSecurity(LPWSTR ep, DWORD si, void **sd, DWORD *cb)
{ (void)ep; (void)si; if (sd && tt_mem_writable(sd, sizeof(void *))) *sd = nullptr; if (cb && tt_mem_writable(cb, sizeof(DWORD))) *cb = 0; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsGetStdContainerSecurity(LPWSTR m, DWORD si, void **sd, DWORD *cb)
{ (void)m; (void)si; if (sd && tt_mem_writable(sd, sizeof(void *))) *sd = nullptr; if (cb && tt_mem_writable(cb, sizeof(DWORD))) *cb = 0; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsGetSupportedNamespaceVersion(DWORD origin, LPWSTR name, void **ver_out)
{ (void)origin; (void)name; if (ver_out && tt_mem_writable(ver_out, sizeof(void *))) *ver_out = nullptr; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsManagerInitialize(LPWSTR srv, DWORD fl) { (void)srv; (void)fl; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsManagerSendSiteInfo(LPWSTR srv, LPWSTR ep, void *info) { (void)srv; (void)ep; (void)info; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsRemoveFtRoot(LPWSTR srv, LPWSTR sh, LPWSTR ftd, DWORD fl) { (void)srv; (void)sh; (void)ftd; (void)fl; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsRemoveFtRootForced(LPWSTR dom, LPWSTR srv, LPWSTR sh, LPWSTR ftd, DWORD fl) { (void)dom; (void)srv; (void)sh; (void)ftd; (void)fl; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsRemoveRootTarget(LPWSTR p1, LPWSTR p2, ULONG fl) { (void)p1; (void)p2; (void)fl; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsRemoveStdRoot(LPWSTR srv, LPWSTR sh, DWORD fl) { (void)srv; (void)sh; (void)fl; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsSetClientInfo(LPWSTR ep, LPWSTR srv, LPWSTR sh, DWORD lvl, BYTE *buf) { (void)ep; (void)srv; (void)sh; (void)lvl; (void)buf; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsSetFtContainerSecurity(LPWSTR dom, DWORD si, void *sd) { (void)dom; (void)si; (void)sd; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsSetSecurity(LPWSTR ep, DWORD si, void *sd) { (void)ep; (void)si; (void)sd; return ERROR_NOT_SUPPORTED; }
static WINAPI DWORD tt_NetDfsSetStdContainerSecurity(LPWSTR m, DWORD si, void *sd) { (void)m; (void)si; (void)sd; return ERROR_NOT_SUPPORTED; }

/* DomainNameChangeNotification, Netp*Ftinfo* (8 exports; NetServerAlias* and NetShareDelEx live in netapi32.cpp) */

static WINAPI DWORD tt_NetRegisterDomainNameChangeNotification(HANDLE *ev_out)
{
    if (!ev_out || !tt_mem_writable(ev_out, sizeof(HANDLE))) return ERROR_INVALID_PARAMETER;
    *ev_out = nullptr;
    auto pCe = (HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))NET_CACHED_BUILTIN("kernel32", "CreateEventW");
    if (!pCe) return ERROR_NOT_ENOUGH_MEMORY;
    HANDLE h = pCe(nullptr, TRUE, FALSE, nullptr);
    if (!h) return tt_get_last_error();
    *ev_out = h;
    return NERR_Success_;
}
static WINAPI DWORD tt_NetUnregisterDomainNameChangeNotification(HANDLE ev)
{
    if (!ev) return ERROR_INVALID_PARAMETER;
    auto pCh = (BOOL (WINAPI *)(HANDLE))NET_CACHED_BUILTIN("kernel32", "CloseHandle");
    return (pCh && pCh(ev)) ? (DWORD)NERR_Success_ : (DWORD)ERROR_INVALID_HANDLE;
}

/* Netp*Ftinfo* forest trust info helpers (6 exports) */
static WINAPI void *tt_NetpAllocFtinfoEntry(void *ctx, ULONG type, const void *data, ULONG a4, ULONG a5)
{
    (void)ctx; (void)type; (void)data; (void)a4; (void)a5;
    return nullptr;
}
static WINAPI BOOLEAN tt_NetpAddTlnFtinfoEntry(void *ctx, const void *name)
{ (void)ctx; (void)name; return FALSE; }
static WINAPI void tt_NetpCleanFtinfoContext(void *ctx) { (void)ctx; }
static WINAPI void *tt_NetpCopyFtinfoContext(const void *ctx) { (void)ctx; return nullptr; }
static WINAPI void *tt_NetpInitFtinfoContext(void *ctx) { (void)ctx; return nullptr; }
static WINAPI DWORD tt_NetpMergeFtinfo(const void *local_dom, void *old_fti, void *new_fti, void **merged_fti)
{
    (void)local_dom; (void)old_fti; (void)new_fti;
    if (merged_fti && tt_mem_writable(merged_fti, sizeof(void *))) *merged_fti = nullptr;
    return ERROR_NOT_SUPPORTED;
}

/* logoncli: AuthzrExt* are the authz remote-resource-manager client backends (ext-ms-win-authz-remote-l1-1-0); their
 * signatures mirror the Authz* counterparts. No remote RM exists here: every call fails with ERROR_NOT_SUPPORTED. */
struct LUID_ARG_ { DWORD LowPart; LONG HighPart; };
static BOOL authzr_fail(HANDLE *out)
{
    if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_AuthzrExtAccessCheck(DWORD flags, HANDLE ctx, void *request, HANDLE audit, void *sd, void **opt_sd,
                                           DWORD opt_cnt, void *reply, HANDLE *results)
{ (void)flags; (void)ctx; (void)request; (void)audit; (void)sd; (void)opt_sd; (void)opt_cnt; (void)reply; return authzr_fail(results); }
static WINAPI BOOL tt_AuthzrExtFreeContext(HANDLE ctx) { (void)ctx; return authzr_fail(nullptr); }
static WINAPI BOOL tt_AuthzrExtFreeResourceManager(HANDLE rm) { (void)rm; return authzr_fail(nullptr); }
static WINAPI BOOL tt_AuthzrExtGetInformationFromContext(HANDLE ctx, DWORD cls, DWORD cb, DWORD *needed, void *buf)
{
    (void)ctx; (void)cls; (void)cb; (void)buf;
    if (needed && tt_mem_writable(needed, sizeof(*needed))) *needed = 0;
    return authzr_fail(nullptr);
}
static WINAPI BOOL tt_AuthzrExtInitializeCompoundContext(HANDLE user, HANDLE device, HANDLE *compound)
{ (void)user; (void)device; return authzr_fail(compound); }
static WINAPI BOOL tt_AuthzrExtInitializeContextFromSid(DWORD flags, void *sid, HANDLE rm, int64_t *expire, LUID_ARG_ id,
                                                        void *dyn, HANDLE *ctx)
{ (void)flags; (void)sid; (void)rm; (void)expire; (void)id; (void)dyn; return authzr_fail(ctx); }
static WINAPI BOOL tt_AuthzrExtInitializeRemoteResourceManager(void *rpc_init, HANDLE *rm) { (void)rpc_init; return authzr_fail(rm); }
static WINAPI BOOL tt_AuthzrExtModifyClaims(HANDLE ctx, int cls, void *ops, void *claims)
{ (void)ctx; (void)cls; (void)ops; (void)claims; return authzr_fail(nullptr); }

/* logoncli Netlogon internals: no domain secure channel exists (STATUS_NOT_SUPPORTED, out-params zeroed) */
static WINAPI LONG tt_I_NetLogonGetCapabilities(LPCWSTR srv, LPCWSTR comp, void *auth, void *rauth, DWORD level, void *caps)
{ (void)srv; (void)comp; (void)auth; (void)rauth; (void)level; (void)caps; return (LONG)0xC00000BBu; }
static WINAPI LONG tt_I_NetlogonGetTrustRid(LPCWSTR srv, LPCWSTR dom, ULONG *rid)
{
    (void)srv; (void)dom;
    if (rid && tt_mem_writable(rid, sizeof(*rid))) *rid = 0;
    return (LONG)0xC00000BBu;
}
static WINAPI LONG tt_I_NetlogonComputeClientSignature(LPCWSTR dom, BYTE *msg, ULONG cb, BYTE *new_sig, BYTE *old_sig, void *a6)
{ (void)dom; (void)msg; (void)cb; (void)new_sig; (void)old_sig; (void)a6; return (LONG)0xC00000BBu; }
static WINAPI LONG tt_I_NetlogonComputeServerSignature(LPCWSTR dom, DWORD rid, BYTE *msg, ULONG cb, BYTE *new_sig, BYTE *old_sig)
{ (void)dom; (void)rid; (void)msg; (void)cb; (void)new_sig; (void)old_sig; return (LONG)0xC00000BBu; }
static WINAPI LONG tt_I_NetQuerySecureChannelDCInfo(LPCWSTR dom, DWORD flags, void **info)
{
    (void)dom; (void)flags;
    if (info && tt_mem_writable(info, sizeof(*info))) *info = nullptr;
    return (LONG)0xC00000BBu;
}
static WINAPI LONG tt_I_NetQueryLocatorNameMappings(LPCWSTR srv, void **mappings)
{
    (void)srv;
    if (mappings && tt_mem_writable(mappings, sizeof(*mappings))) *mappings = nullptr;
    return (LONG)0xC00000BBu;
}
static WINAPI LONG tt_I_NetRequestLocatorNameMappingsUpdate(LPCWSTR srv) { (void)srv; return (LONG)0xC00000BBu; }
static WINAPI LONG tt_I_NetExtendMachinePasswordExpirationTimeout(LPCWSTR srv) { (void)srv; return (LONG)0xC00000BBu; }
static WINAPI LONG tt_NlSetDsIsCloningPDC(BOOL cloning) { (void)cloning; return (LONG)0xC00000BBu; }
static WINAPI DWORD tt_I_RpcExtInitializeExtensionPoint(void *a1, void *a2) { (void)a1; (void)a2; return ERROR_NOT_SUPPORTED; }

} // anonymous namespace

/* ============================================================================
 * Export Tables (zero duplicates with netapi32.cpp / kernel32_ext.cpp / ntdll.cpp)
 * ============================================================================ */

TT_EXPORTS("netutils", netutils_ext_api,
    TT_X(NetRemoteComputerSupports),
    TT_X(NetpIsComputerNameValid),
    TT_X(NetpIsDomainNameValid),
    TT_X(NetpIsGroupNameValid),
    TT_X(NetpIsRemote),
    TT_X(NetpIsRemoteNameValid),
    TT_X(NetpIsShareNameValid),
    TT_X(NetpIsUncComputerNameValid),
    TT_X(NetpIsUserNameValid),
    TT_X(NetpwListCanonicalize),
    TT_X(NetpwListTraverse),
    TT_X(NetpwNameCanonicalize),
    TT_X(NetpwNameCompare),
    TT_X(NetpwNameValidate),
    TT_X(NetpwPathCanonicalize),
    TT_X(NetpwPathCompare),
    TT_X(NetpwPathType)
)

TT_EXPORTS("wkscli", wkscli_ext_api,
    TT_X(NetAddAlternateComputerName),
    TT_X(NetEnumerateComputerNames),
    TT_X(NetGetJoinableOUs),
    TT_X(NetJoinDomain),
    TT_X(NetRemoveAlternateComputerName),
    TT_X(NetRenameMachineInDomain),
    TT_X(NetSetPrimaryComputerName),
    TT_X(NetUnjoinDomain),
    TT_X(NetValidateName)
)

TT_EXPORTS("netapi32", netapi32_ext_api,
    /* wkscli Windows forwarders (same pointers, zero duplicates) */
    TT_X(NetAddAlternateComputerName),
    TT_X(NetEnumerateComputerNames),
    TT_X(NetGetJoinableOUs),
    TT_X(NetJoinDomain),
    TT_X(NetRemoveAlternateComputerName),
    TT_X(NetRenameMachineInDomain),
    TT_X(NetSetPrimaryComputerName),
    TT_X(NetUnjoinDomain),
    TT_X(NetValidateName),
    /* netutils forwarders */
    TT_X(NetRemoteComputerSupports),
    TT_X(NetpIsRemote),
    TT_X(NetpIsUncComputerNameValid),
    TT_X(NetpwNameCanonicalize),
    TT_X(NetpwNameCompare),
    TT_X(NetpwNameValidate),
    TT_X(NetpwPathCanonicalize),
    TT_X(NetpwPathCompare),
    TT_X(NetpwPathType),
    /* DS / ForestTrust / Subnet */
    TT_X(DsAddressToSiteNames),
    TT_X(DsAddressToSiteNamesEx),
    TT_X(DsDeregisterDnsHostRecords),
    TT_X(DsGetDcClose),
    TT_X(DsGetDcNext),
    TT_X(DsGetDcSiteCoverage),
    TT_X(DsGetForestTrustInformationW),
    TT_X(DsMergeForestTrustInformationW),
    TT_X(DsValidateSubnetName),
    TT_X(NetEnumerateTrustedDomains),
    /* Browser & Netlogon */
    TT_X(NetBrowserStatisticsGet),
    TT_X(I_BrowserDebugCall),
    TT_X(I_BrowserDebugTrace),
    TT_X(I_BrowserQueryOtherDomains),
    TT_X(I_BrowserQueryStatistics),
    TT_X(I_BrowserResetNetlogonState),
    TT_X(I_BrowserResetStatistics),
    TT_X(I_BrowserServerEnum),
    TT_X(I_NetLogonControl),
    TT_X(I_NetLogonControl2),
    /* DFS */
    TT_X(NetDfsAdd),
    TT_X(NetDfsEnum),
    TT_X(NetDfsGetInfo),
    TT_X(NetDfsManagerGetConfigInfo),
    TT_X(NetDfsMove),
    TT_X(NetDfsRemove),
    TT_X(NetDfsRename),
    TT_X(NetDfsSetInfo),
    /* Config, Alerts, Audit, ErrorLog, Messages, Services */
    TT_X(NetConfigGet),
    TT_X(NetConfigGetAll),
    TT_X(NetConfigSet),
    TT_X(NetAlertRaise),
    TT_X(NetAlertRaiseEx),
    TT_X(NetAuditClear),
    TT_X(NetAuditRead),
    TT_X(NetAuditWrite),
    TT_X(NetErrorLogClear),
    TT_X(NetErrorLogRead),
    TT_X(NetErrorLogWrite),
    TT_X(NetMessageBufferSend),
    TT_X(NetMessageNameAdd),
    TT_X(NetMessageNameDel),
    TT_X(NetMessageNameEnum),
    TT_X(NetMessageNameGetInfo),
    TT_X(NetServiceControl),
    TT_X(NetServiceEnum),
    TT_X(NetServiceGetInfo),
    TT_X(NetServiceInstall),
    /* I_Net* internal */
    TT_X(I_NetAccountDeltas),
    TT_X(I_NetAccountSync),
    TT_X(I_NetDatabaseDeltas),
    TT_X(I_NetDatabaseRedo),
    TT_X(I_NetDatabaseSync),
    TT_X(I_NetDatabaseSync2),
    TT_X(I_NetDfsCreateExitPoint),
    TT_X(I_NetDfsCreateLocalPartition),
    TT_X(I_NetDfsDeleteExitPoint),
    TT_X(I_NetDfsDeleteLocalPartition),
    TT_X(I_NetDfsFixLocalVolume),
    TT_X(I_NetDfsIsThisADomainName),
    TT_X(I_NetDfsModifyPrefix),
    TT_X(I_NetDfsSetLocalVolumeState),
    TT_X(I_NetDfsSetServerInfo),
    TT_X(I_NetGetDCList),
    TT_X(I_NetListCanonicalize),
    TT_X(I_NetListTraverse),
    TT_X(I_NetLogonSamLogoff),
    TT_X(I_NetLogonSamLogon),
    TT_X(I_NetLogonUasLogoff),
    TT_X(I_NetLogonUasLogon),
    TT_X(I_NetNameCanonicalize),
    TT_X(I_NetPathCanonicalize),
    TT_X(I_NetPathCompare),
    TT_X(I_NetPathType),
    TT_X(I_NetServerAuthenticate),
    TT_X(I_NetServerAuthenticate2),
    TT_X(I_NetServerPasswordSet),
    TT_X(I_NetServerReqChallenge),
    /* Netp* utilities */
    TT_X(NetpAccessCheck),
    TT_X(NetpAccessCheckAndAudit),
    TT_X(NetpAllocConfigName),
    TT_X(NetpAllocStrFromStr),
    TT_X(NetpAllocStrFromWStr),
    TT_X(NetpAllocTStrFromString),
    TT_X(NetpAllocWStrFromStr),
    TT_X(NetpAllocWStrFromWStr),
    TT_X(NetpApiStatusToNtStatus),
    TT_X(NetpAssertFailed),
    TT_X(NetpCloseConfigData),
    TT_X(NetpCopyStringToBuffer),
    TT_X(NetpCreateSecurityObject),
    TT_X(NetpDbgDisplayServerInfo),
    TT_X(NetpDbgPrint),
    TT_X(NetpGetConfigBool),
    TT_X(NetpGetConfigDword),
    TT_X(NetpGetConfigTStrArray),
    TT_X(NetpGetConfigValue),
    TT_X(NetpGetDomainName),
    TT_X(NetpGetFileSecurity),
    TT_X(NetpGetPrivilege),
    TT_X(NetpHexDump),
    TT_X(NetpLocalTimeZoneOffset),
    TT_X(NetpLogonPutUnicodeString),
    TT_X(NetpNetBiosAddName),
    TT_X(NetpNetBiosCall),
    TT_X(NetpNetBiosDelName),
    TT_X(NetpNetBiosGetAdapterNumbers),
    TT_X(NetpNetBiosHangup),
    TT_X(NetpNetBiosReceive),
    TT_X(NetpNetBiosReset),
    TT_X(NetpNetBiosSend),
    TT_X(NetpNtStatusToApiStatus),
    TT_X(NetpOpenConfigData),
    TT_X(NetpPackString),
    TT_X(NetpReleasePrivilege),
    TT_X(NetpSetConfigBool),
    TT_X(NetpSetConfigDword),
    TT_X(NetpSetConfigTStrArray),
    TT_X(NetpSetFileSecurity),
    TT_X(NetpSmbCheck),
    TT_X(NetpStringToNetBiosName),
    TT_X(NetpTStrArrayEntryCount),
    /* NlBinding* */
    TT_X(NlBindingAddServerToCache),
    TT_X(NlBindingRemoveServerFromCache),
    TT_X(NlBindingSetAuthInfo),
    /* NetRepl* */
    TT_X(NetReplExportDirAdd),
    TT_X(NetReplExportDirDel),
    TT_X(NetReplExportDirEnum),
    TT_X(NetReplExportDirGetInfo),
    TT_X(NetReplExportDirLock),
    TT_X(NetReplExportDirSetInfo),
    TT_X(NetReplExportDirUnlock),
    TT_X(NetReplGetInfo),
    TT_X(NetReplImportDirAdd),
    TT_X(NetReplImportDirDel),
    TT_X(NetReplImportDirEnum),
    TT_X(NetReplImportDirGetInfo),
    TT_X(NetReplImportDirLock),
    TT_X(NetReplImportDirUnlock),
    TT_X(NetReplSetInfo),
    /* NetRpl* */
    TT_X(NetRplAdapterAdd),
    TT_X(NetRplAdapterDel),
    TT_X(NetRplAdapterEnum),
    TT_X(NetRplBootAdd),
    TT_X(NetRplBootDel),
    TT_X(NetRplBootEnum),
    TT_X(NetRplClose),
    TT_X(NetRplConfigAdd),
    TT_X(NetRplConfigDel),
    TT_X(NetRplConfigEnum),
    TT_X(NetRplGetInfo),
    TT_X(NetRplOpen),
    TT_X(NetRplProfileAdd),
    TT_X(NetRplProfileClone),
    TT_X(NetRplProfileDel),
    TT_X(NetRplProfileEnum),
    TT_X(NetRplProfileGetInfo),
    TT_X(NetRplProfileSetInfo),
    TT_X(NetRplSetInfo),
    TT_X(NetRplSetSecurity),
    TT_X(NetRplVendorAdd),
    TT_X(NetRplVendorDel),
    TT_X(NetRplVendorEnum),
    TT_X(NetRplWkstaAdd),
    TT_X(NetRplWkstaClone),
    TT_X(NetRplWkstaDel),
    TT_X(NetRplWkstaEnum),
    TT_X(NetRplWkstaGetInfo),
    TT_X(NetRplWkstaSetInfo),
    /* Rx* */
    TT_X(RxNetAccessAdd),
    TT_X(RxNetAccessDel),
    TT_X(RxNetAccessEnum),
    TT_X(RxNetAccessGetInfo),
    TT_X(RxNetAccessGetUserPerms),
    TT_X(RxNetAccessSetInfo),
    TT_X(RxNetServerEnum),
    TT_X(RxNetUserPasswordSet),
    TT_X(RxRemoteApi),
    /* Win10/11/26100 100% completion (85 exports) */
    TT_X(DavAddConnection), TT_X(DavDeleteConnection), TT_X(DavFlushFile), TT_X(DavGetExtendedError),
    TT_X(DsAddressToSiteNamesA), { "DsAddressToSiteNamesW", (void *)tt_DsAddressToSiteNames },
    TT_X(DsAddressToSiteNamesExA), { "DsAddressToSiteNamesExW", (void *)tt_DsAddressToSiteNamesEx },
    TT_X(DsDeregisterDnsHostRecordsA), { "DsDeregisterDnsHostRecordsW", (void *)tt_DsDeregisterDnsHostRecords },
    { "DsGetDcCloseW", (void *)tt_DsGetDcClose },
    TT_X(DsGetDcNameWithAccountA), TT_X(DsGetDcNameWithAccountW),
    TT_X(DsGetDcNextA), { "DsGetDcNextW", (void *)tt_DsGetDcNext },
    TT_X(DsGetDcSiteCoverageA), { "DsGetDcSiteCoverageW", (void *)tt_DsGetDcSiteCoverage },
    TT_X(DsValidateSubnetNameA), { "DsValidateSubnetNameW", (void *)tt_DsValidateSubnetName },
    TT_X(I_DsUpdateReadOnlyServerDnsRecords),
    TT_X(I_NetChainSetClientAttributes), TT_X(I_NetChainSetClientAttributes2),
    TT_X(I_NetGetForestTrustInformation), TT_X(I_NetLogonGetDomainInfo),
    TT_X(I_NetLogonSamLogonEx), TT_X(I_NetLogonSamLogonWithFlags), TT_X(I_NetLogonSendToSam),
    TT_X(I_NetServerAuthenticate3), TT_X(I_NetServerAuthenticateKerberos),
    TT_X(I_NetServerGetTrustInfo), TT_X(I_NetServerPasswordGet), TT_X(I_NetServerPasswordSet2),
    TT_X(I_NetServerTrustPasswordsGet), TT_X(I_NetlogonComputeClientDigest), TT_X(I_NetlogonComputeServerDigest),
    TT_X(NetAccessAdd), TT_X(NetAccessDel), TT_X(NetAccessEnum),
    TT_X(NetAccessGetInfo), TT_X(NetAccessGetUserPerms), TT_X(NetAccessSetInfo),
    TT_X(NetAddServiceAccount), TT_X(NetRemoveServiceAccount), TT_X(NetEnumerateServiceAccounts),
    TT_X(NetIsServiceAccount), TT_X(NetIsServiceAccount2), TT_X(NetQueryServiceAccount),
    TT_X(NetLogonGetTimeServiceParentDomain), TT_X(NetLogonSetServiceBits),
    TT_X(NetCreateProvisioningPackage), TT_X(NetProvisionComputerAccount),
    TT_X(NetRequestOfflineDomainJoin), TT_X(NetRequestProvisioningPackageInstall),
    TT_X(NetDfsAddFtRoot), TT_X(NetDfsAddRootTarget), TT_X(NetDfsAddStdRoot), TT_X(NetDfsAddStdRootForced),
    TT_X(NetDfsGetClientInfo), TT_X(NetDfsGetDcAddress), TT_X(NetDfsGetFtContainerSecurity),
    TT_X(NetDfsGetSecurity), TT_X(NetDfsGetStdContainerSecurity), TT_X(NetDfsGetSupportedNamespaceVersion),
    TT_X(NetDfsManagerInitialize), TT_X(NetDfsManagerSendSiteInfo),
    TT_X(NetDfsRemoveFtRoot), TT_X(NetDfsRemoveFtRootForced), TT_X(NetDfsRemoveRootTarget), TT_X(NetDfsRemoveStdRoot),
    TT_X(NetDfsSetClientInfo), TT_X(NetDfsSetFtContainerSecurity), TT_X(NetDfsSetSecurity), TT_X(NetDfsSetStdContainerSecurity),
    TT_X(NetRegisterDomainNameChangeNotification), TT_X(NetUnregisterDomainNameChangeNotification),
    TT_X(NetpAddTlnFtinfoEntry), TT_X(NetpAllocFtinfoEntry), TT_X(NetpCleanFtinfoContext),
    TT_X(NetpCopyFtinfoContext), TT_X(NetpInitFtinfoContext), TT_X(NetpMergeFtinfo)
)

TT_EXPORTS("logoncli", logoncli_ext_api,
    TT_X(DsAddressToSiteNamesA),
    TT_X(DsAddressToSiteNamesExA),
    { "DsAddressToSiteNamesExW", (void *)tt_DsAddressToSiteNamesEx },
    { "DsAddressToSiteNamesW", (void *)tt_DsAddressToSiteNames },
    TT_X(DsDeregisterDnsHostRecordsA),
    { "DsDeregisterDnsHostRecordsW", (void *)tt_DsDeregisterDnsHostRecords },
    { "DsGetDcCloseW", (void *)tt_DsGetDcClose },
    TT_X(DsGetDcNameWithAccountA),
    TT_X(DsGetDcNameWithAccountW),
    TT_X(DsGetDcNextA),
    { "DsGetDcNextW", (void *)tt_DsGetDcNext },
    TT_X(DsGetDcSiteCoverageA),
    { "DsGetDcSiteCoverageW", (void *)tt_DsGetDcSiteCoverage },
    TT_X(DsGetForestTrustInformationW),
    TT_X(DsMergeForestTrustInformationW),
    TT_X(DsValidateSubnetNameA),
    { "DsValidateSubnetNameW", (void *)tt_DsValidateSubnetName },
    TT_X(I_DsUpdateReadOnlyServerDnsRecords),
    TT_X(I_NetAccountDeltas),
    TT_X(I_NetAccountSync),
    TT_X(I_NetChainSetClientAttributes),
    TT_X(I_NetChainSetClientAttributes2),
    TT_X(I_NetDatabaseDeltas),
    TT_X(I_NetDatabaseRedo),
    TT_X(I_NetDatabaseSync),
    TT_X(I_NetDatabaseSync2),
    TT_X(I_NetGetDCList),
    TT_X(I_NetGetForestTrustInformation),
    TT_X(I_NetLogonControl),
    TT_X(I_NetLogonControl2),
    TT_X(I_NetLogonGetDomainInfo),
    TT_X(I_NetLogonSamLogoff),
    TT_X(I_NetLogonSamLogon),
    TT_X(I_NetLogonSamLogonEx),
    TT_X(I_NetLogonSamLogonWithFlags),
    TT_X(I_NetLogonSendToSam),
    TT_X(I_NetLogonUasLogoff),
    TT_X(I_NetLogonUasLogon),
    TT_X(I_NetServerAuthenticate),
    TT_X(I_NetServerAuthenticate2),
    TT_X(I_NetServerAuthenticate3),
    TT_X(I_NetServerAuthenticateKerberos),
    TT_X(I_NetServerGetTrustInfo),
    TT_X(I_NetServerPasswordGet),
    TT_X(I_NetServerPasswordSet),
    TT_X(I_NetServerPasswordSet2),
    TT_X(I_NetServerReqChallenge),
    TT_X(I_NetServerTrustPasswordsGet),
    TT_X(I_NetlogonComputeClientDigest),
    TT_X(I_NetlogonComputeServerDigest),
    TT_X(NetAddServiceAccount),
    TT_X(NetEnumerateServiceAccounts),
    TT_X(NetEnumerateTrustedDomains),
    TT_X(NetIsServiceAccount),
    TT_X(NetIsServiceAccount2),
    TT_X(NetLogonGetTimeServiceParentDomain),
    TT_X(NetLogonSetServiceBits),
    TT_X(NetQueryServiceAccount),
    TT_X(NetRemoveServiceAccount),
    TT_X(NlBindingAddServerToCache),
    TT_X(NlBindingRemoveServerFromCache),
    TT_X(NlBindingSetAuthInfo),
    TT_X(AuthzrExtAccessCheck),
    TT_X(AuthzrExtFreeContext),
    TT_X(AuthzrExtFreeResourceManager),
    TT_X(AuthzrExtGetInformationFromContext),
    TT_X(AuthzrExtInitializeCompoundContext),
    TT_X(AuthzrExtInitializeContextFromSid),
    TT_X(AuthzrExtInitializeRemoteResourceManager),
    TT_X(AuthzrExtModifyClaims),
    TT_X(I_NetExtendMachinePasswordExpirationTimeout),
    TT_X(I_NetLogonGetCapabilities),
    TT_X(I_NetQueryLocatorNameMappings),
    TT_X(I_NetQuerySecureChannelDCInfo),
    TT_X(I_NetRequestLocatorNameMappingsUpdate),
    TT_X(I_NetlogonComputeClientSignature),
    TT_X(I_NetlogonComputeServerSignature),
    TT_X(I_NetlogonGetTrustRid),
    TT_X(I_RpcExtInitializeExtensionPoint),
    TT_X(NlSetDsIsCloningPDC)
)
