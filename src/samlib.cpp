/*
 * samlib.dll: Security Accounts Manager (SAM) client API (all 65 Win11 26100 exports).
 *
 * Maintains a real thread-safe in-memory SAM database seeded with the local prefix identity
 * (account domain S-1-5-21-... and BUILTIN domain S-1-5-32, default users, groups, and aliases),
 * tracked opaque SAM_HANDLEs, tracked SamFreeMemory allocations, and real SID/SD integration
 * via security_internal.h.
 */
#include "titania.h"
#include "util/ascii.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/wipe.h"
#include "fingerprint.h"
#include "security_internal.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <map>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace tt_samlib {

typedef DWORD ACCESS_MASK;

/* NTSTATUS constants used by SAM */
constexpr NTSTATUS ST_SUCCESS                 = (NTSTATUS)0x00000000;
constexpr NTSTATUS ST_SOME_NOT_MAPPED         = (NTSTATUS)0x00000107;
constexpr NTSTATUS ST_NOT_IMPLEMENTED         = (NTSTATUS)0xC0000002;
constexpr NTSTATUS ST_INVALID_INFO_CLASS      = (NTSTATUS)0xC0000003;
constexpr NTSTATUS ST_INVALID_HANDLE          = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_PARAMETER       = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_MEMORY               = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_ACCESS_DENIED           = (NTSTATUS)0xC0000022;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL        = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_OBJECT_NAME_NOT_FOUND   = (NTSTATUS)0xC0000034;
constexpr NTSTATUS ST_OBJECT_NAME_COLLISION   = (NTSTATUS)0xC0000035;
constexpr NTSTATUS ST_USER_EXISTS             = (NTSTATUS)0xC0000063;
constexpr NTSTATUS ST_NO_SUCH_USER            = (NTSTATUS)0xC0000064;
constexpr NTSTATUS ST_GROUP_EXISTS            = (NTSTATUS)0xC0000065;
constexpr NTSTATUS ST_NO_SUCH_GROUP           = (NTSTATUS)0xC0000066;
constexpr NTSTATUS ST_MEMBER_IN_GROUP         = (NTSTATUS)0xC0000067;
constexpr NTSTATUS ST_MEMBER_NOT_IN_GROUP     = (NTSTATUS)0xC0000068;
constexpr NTSTATUS ST_WRONG_PASSWORD          = (NTSTATUS)0xC000006A;
constexpr NTSTATUS ST_PASSWORD_RESTRICTION    = (NTSTATUS)0xC000006C;
constexpr NTSTATUS ST_NONE_MAPPED             = (NTSTATUS)0xC0000073;
constexpr NTSTATUS ST_INVALID_SID             = (NTSTATUS)0xC0000078;
constexpr NTSTATUS ST_INVALID_SECURITY_DESCR  = (NTSTATUS)0xC0000079;
constexpr NTSTATUS ST_NO_SUCH_DOMAIN          = (NTSTATUS)0xC00000DF;
constexpr NTSTATUS ST_SPECIAL_ACCOUNT         = (NTSTATUS)0xC0000124;
constexpr NTSTATUS ST_NO_SUCH_ALIAS           = (NTSTATUS)0xC0000151;
constexpr NTSTATUS ST_MEMBER_NOT_IN_ALIAS     = (NTSTATUS)0xC0000152;
constexpr NTSTATUS ST_MEMBER_IN_ALIAS         = (NTSTATUS)0xC0000153;
constexpr NTSTATUS ST_ALIAS_EXISTS            = (NTSTATUS)0xC0000154;
constexpr NTSTATUS ST_NO_MORE_ENTRIES         = (NTSTATUS)0x8000001A;
constexpr NTSTATUS ST_RPC_SERVER_UNAVAILABLE  = (NTSTATUS)0xC0020017;

/* SID_NAME_USE */
constexpr ULONG SID_TYPE_USER   = 1;
constexpr ULONG SID_TYPE_GROUP  = 2;
constexpr ULONG SID_TYPE_DOMAIN = 3;
constexpr ULONG SID_TYPE_ALIAS  = 4;
constexpr ULONG SID_TYPE_UNKNOWN = 8;

/* Standard SAM ABI structs (matching ntsam.h on both x86_64 and i386) */
struct SAM_OEM_STRING_ {
    USHORT Length;
    USHORT MaximumLength;
    TT_PAD64(pad)
    char *Buffer;
};

struct SAM_RID_ENUMERATION_ {
    ULONG RelativeId;
    TT_PAD64(pad)
    UNICODE_STRING Name;
};

struct GROUP_MEMBERSHIP_ {
    ULONG RelativeId;
    ULONG Attributes;
};

struct DOMAIN_PASSWORD_INFORMATION_ {
    USHORT MinPasswordLength;
    USHORT PasswordHistoryLength;
    ULONG  PasswordProperties;
    LONGLONG MaxPasswordAge;
    LONGLONG MinPasswordAge;
};

struct DOMAIN_GENERAL_INFORMATION_ {
    LONGLONG ForceLogoff;
    UNICODE_STRING OemInformation;
    UNICODE_STRING DomainName;
    UNICODE_STRING ReplicaSourceNodeName;
    LONGLONG DomainModifiedCount;
    ULONG  DomainServerState;
    ULONG  DomainServerRole;
    BOOLEAN UasCompatibilityRequired;
    BYTE   pad_[3];
    ULONG  UserCount;
    ULONG  GroupCount;
    ULONG  AliasCount;
};

struct DOMAIN_GENERAL_INFORMATION2_ {
    DOMAIN_GENERAL_INFORMATION_ I1;
    LONGLONG LockoutDuration;
    LONGLONG LockoutObservationWindow;
    USHORT LockoutThreshold;
    USHORT pad_[3];
};

struct DOMAIN_LOGOFF_INFORMATION_ {
    LONGLONG ForceLogoff;
};

struct DOMAIN_SERVER_ROLE_INFORMATION_ {
    ULONG DomainServerRole;
};

struct DOMAIN_MODIFIED_INFORMATION_ {
    LONGLONG DomainModifiedCount;
    LONGLONG CreationTime;
};

struct DOMAIN_MODIFIED_INFORMATION2_ {
    LONGLONG DomainModifiedCount;
    LONGLONG CreationTime;
    LONGLONG ModifiedCountAtLastPromotion;
};

struct DOMAIN_STATE_INFORMATION_ {
    ULONG DomainServerState;
};

struct DOMAIN_LOCKOUT_INFORMATION_ {
    LONGLONG LockoutDuration;
    LONGLONG LockoutObservationWindow;
    USHORT LockoutThreshold;
    USHORT pad_[3];
};

struct GROUP_GENERAL_INFORMATION_ {
    UNICODE_STRING Name;
    ULONG  Attributes;
    ULONG  MemberCount;
    UNICODE_STRING AdminComment;
};

struct GROUP_ATTRIBUTE_INFORMATION_ {
    ULONG Attributes;
};

struct ALIAS_GENERAL_INFORMATION_ {
    UNICODE_STRING Name;
    ULONG  MemberCount;
    UNICODE_STRING AdminComment;
};

struct USER_GENERAL_INFORMATION_ {
    UNICODE_STRING UserName;
    UNICODE_STRING FullName;
    ULONG  PrimaryGroupId;
    TT_PAD64(pad)
    UNICODE_STRING AdminComment;
    UNICODE_STRING UserComment;
};

struct USER_PREFERENCES_INFORMATION_ {
    UNICODE_STRING UserComment;
    UNICODE_STRING Reserved1;
    USHORT CountryCode;
    USHORT CodePage;
};

struct USER_LOGON_HOURS_INFORMATION_ {
    USHORT UnitsPerWeek;
    TT_PAD64(pad)
    BYTE *LogonHours;
};

struct USER_NAME_INFORMATION_ {
    UNICODE_STRING UserName;
    UNICODE_STRING FullName;
};

struct USER_PRIMARY_GROUP_INFORMATION_ {
    ULONG PrimaryGroupId;
};

struct USER_CONTROL_INFORMATION_ {
    ULONG UserAccountControl;
};

struct USER_EXPIRES_INFORMATION_ {
    LONGLONG AccountExpires;
};

struct USER_SET_PASSWORD_INFORMATION_ {
    UNICODE_STRING Password;
    BOOLEAN PasswordExpired;
    BYTE pad_[3];
};

#pragma pack(push, 4)
struct USER_ALL_INFORMATION_ {
    LONGLONG LastLogon;
    LONGLONG LastLogoff;
    LONGLONG PasswordLastSet;
    LONGLONG AccountExpires;
    LONGLONG PasswordCanChange;
    LONGLONG PasswordMustChange;
    UNICODE_STRING UserName;
    UNICODE_STRING FullName;
    UNICODE_STRING HomeDirectory;
    UNICODE_STRING HomeDirectoryDrive;
    UNICODE_STRING ScriptPath;
    UNICODE_STRING ProfilePath;
    UNICODE_STRING AdminComment;
    UNICODE_STRING WorkStations;
    UNICODE_STRING UserComment;
    UNICODE_STRING Parameters;
    SAM_OEM_STRING_ LmOwfPassword;
    SAM_OEM_STRING_ NtOwfPassword;
    UNICODE_STRING PrivateData;
    struct { ULONG Length; TT_PAD64(pad) BYTE *SecurityDescriptor; } SecurityDescriptor;
    ULONG  UserId;
    ULONG  PrimaryGroupId;
    ULONG  UserAccountControl;
    ULONG  WhichFields;
    USER_LOGON_HOURS_INFORMATION_ LogonHours;
    USHORT BadPasswordCount;
    USHORT LogonCount;
    USHORT CountryCode;
    USHORT CodePage;
    BOOLEAN LmPasswordPresent;
    BOOLEAN NtPasswordPresent;
    BOOLEAN PasswordExpired;
    BOOLEAN PrivateDataSensitive;
};
#pragma pack(pop)
static_assert(sizeof(USER_ALL_INFORMATION_) == (TT_64 ? 316 : 196), "USER_ALL_INFORMATION size");
static_assert(offsetof(USER_ALL_INFORMATION_, UserName) == 48, "USER_ALL_INFORMATION UserName offset");
static_assert(offsetof(USER_ALL_INFORMATION_, SecurityDescriptor) == (TT_64 ? 256 : 152), "USER_ALL_INFORMATION SecurityDescriptor offset");
static_assert(offsetof(USER_ALL_INFORMATION_, UserId) == (TT_64 ? 272 : 160), "USER_ALL_INFORMATION UserId offset");
static_assert(offsetof(USER_ALL_INFORMATION_, LogonHours) == (TT_64 ? 288 : 176), "USER_ALL_INFORMATION LogonHours offset");
static_assert(offsetof(USER_ALL_INFORMATION_, BadPasswordCount) == (TT_64 ? 304 : 184), "USER_ALL_INFORMATION BadPasswordCount offset");
static_assert(offsetof(USER_ALL_INFORMATION_, PrivateDataSensitive) == (TT_64 ? 315 : 195), "USER_ALL_INFORMATION PrivateDataSensitive offset");

struct DOMAIN_DISPLAY_USER_ {
    ULONG  Index;
    ULONG  Rid;
    ULONG  AccountControl;
    TT_PAD64(pad)
    UNICODE_STRING LogonName;
    UNICODE_STRING AdminComment;
    UNICODE_STRING FullName;
};

struct DOMAIN_DISPLAY_MACHINE_ {
    ULONG  Index;
    ULONG  Rid;
    ULONG  AccountControl;
    TT_PAD64(pad)
    UNICODE_STRING Machine;
    UNICODE_STRING Comment;
};

struct DOMAIN_DISPLAY_GROUP_ {
    ULONG  Index;
    ULONG  Rid;
    ULONG  Attributes;
    TT_PAD64(pad)
    UNICODE_STRING Group;
    UNICODE_STRING Comment;
};

struct DOMAIN_DISPLAY_OEM_USER_ {
    ULONG  Index;
    TT_PAD64(pad)
    SAM_OEM_STRING_ OemUser;
};

struct DOMAIN_DISPLAY_OEM_GROUP_ {
    ULONG  Index;
    TT_PAD64(pad)
    SAM_OEM_STRING_ OemGroup;
};

struct USER_PWD_CHANGE_FAILURE_INFORMATION_ {
    ULONG ExtendedFailureReason;
    TT_PAD64(pad)
    UNICODE_STRING FilterModuleName;
};

/* Helpers */
static bool u16_ieq(const std::u16string &a, const std::u16string &b) { return tt_u16_ieq(a, b); }
static int u16_icmp(const std::u16string &a, const std::u16string &b) { return tt_u16_icmp(a, b); }

static bool probe_ustr(const UNICODE_STRING *us, std::u16string &out, bool allow_null = false)
{
    if (!us) {
        out.clear();
        return allow_null;
    }
    NTSTATUS st = ST_SUCCESS;
    return tt_probe_unicode_string(us, out, &st);
}

static bool probe_oem_str(const SAM_OEM_STRING_ *os, std::string &out, bool allow_null = false)
{
    out.clear();
    if (!os) return allow_null;
    SAM_OEM_STRING_ s{};
    if (!tt_probe_read_obj(os) || !tt_probe_peek_copy(&s, os, sizeof(s))) return false;
    if (s.MaximumLength != 0 && s.Length > s.MaximumLength) return false;
    if (s.Length == 0) return true;
    if (!s.Buffer || !tt_mem_readable(s.Buffer, s.Length)) return false;
    if (!tt_probe_try_resize_str(out, s.Length)) return false;
    if (!tt_probe_peek_copy(&out[0], s.Buffer, s.Length)) {
        out.clear();
        return false;
    }
    return true;
}

static bool probe_wstr_bounded(const WCHAR *ws, std::u16string &out, size_t max_chars = 512) { return tt_read_guest_wstr(ws, out, max_chars, true); }

static std::vector<BYTE> sid_from_buf(const tt_sec::sid_buf &sb)
{
    DWORD len = tt_sec::sid_len(sb.b);
    return std::vector<BYTE>(sb.b, sb.b + len);
}

static bool sid_bytes_from_guest(const void *sid, std::vector<BYTE> &out)
{
    tt_sec::sid_buf sb;
    if (!sid || !tt_sec::sid_copy(sb, sid)) return false;
    out = sid_from_buf(sb);
    return true;
}

static std::vector<BYTE> sid_append_rid(const std::vector<BYTE> &dom_sid, ULONG rid)
{
    if (dom_sid.size() < 8) return {};
    BYTE sub_cnt = dom_sid[1];
    if (sub_cnt >= 15) return {};
    std::vector<BYTE> out = dom_sid;
    out[1] = (BYTE)(sub_cnt + 1);
    size_t off = out.size();
    out.resize(off + sizeof(ULONG));
    memcpy(out.data() + off, &rid, sizeof(ULONG));
    return out;
}

static std::vector<BYTE> make_default_sam_sd()
{
    tt_sec::sid_buf admin = tt_sec::make_sid(5, { 32, 544 });
    tt_sec::sid_buf everyone = tt_sec::make_sid(1, { 0 });
    std::vector<BYTE> aces;
    WORD n = 0;
    auto push_allow_ace = [&](DWORD mask, const BYTE *sid) {
        DWORD slen = tt_sec::sid_len(sid);
        WORD sz = (WORD)((8u + slen + 3u) & ~3u);
        size_t o = aces.size();
        aces.resize(o + sz, 0);
        aces[o] = 0; /* ACCESS_ALLOWED_ACE_TYPE */
        aces[o + 1] = 0;
        memcpy(&aces[o + 2], &sz, sizeof(sz));
        memcpy(&aces[o + 4], &mask, sizeof(mask));
        memcpy(&aces[o + 8], sid, slen);
        n++;
    };
    push_allow_ace(0x000F07FFu, admin.b);
    push_allow_ace(0x00020015u, everyone.b);
    std::vector<BYTE> dacl = tt_sec::make_acl(aces, n);
    sd_view v{};
    v.part[0] = admin.b;
    v.part[1] = admin.b;
    v.part[3] = dacl.data();
    v.ctrl = 0x8004; /* SE_SELF_RELATIVE | SE_DACL_PRESENT */
    return tt_sec::build_sd(v, 0x7u /* OWNER | GROUP | DACL */);
}

/* SAM data model */
struct SamUser {
    ULONG rid = 0;
    std::u16string name;
    std::u16string full_name;
    std::u16string admin_comment;
    std::u16string user_comment;
    std::u16string home_dir;
    std::u16string home_drive;
    std::u16string script_path;
    std::u16string profile_path;
    std::u16string workstations;
    std::u16string password;
    ULONG primary_group_id = 513;
    ULONG account_control = 0x00000010u; /* USER_NORMAL_ACCOUNT */
    int64_t account_expires = 0x7FFFFFFFFFFFFFFFLL;
    USHORT country_code = 0;
    USHORT code_page = 0;
    BOOLEAN password_expired = 0;
    bool builtin_special = false;
    std::vector<BYTE> sd;
    SamUser() = default;
    SamUser(const SamUser &) = default;
    SamUser(SamUser &&) noexcept = default;
    SamUser &operator=(const SamUser &) = default;
    SamUser &operator=(SamUser &&) noexcept = default;
    ~SamUser() { tt_wipe(password); }
};

struct SamGroup {
    ULONG rid = 0;
    std::u16string name;
    std::u16string admin_comment;
    ULONG attributes = 7; /* SE_GROUP_MANDATORY | ENABLED_BY_DEFAULT | ENABLED */
    std::map<ULONG, ULONG> members; /* rid -> attributes */
    bool builtin_special = false;
    std::vector<BYTE> sd;
};

struct SamAlias {
    ULONG rid = 0;
    std::u16string name;
    std::u16string admin_comment;
    std::vector<std::vector<BYTE>> members; /* SID byte vectors */
    bool builtin_special = false;
    std::vector<BYTE> sd;
};

struct SamDomain {
    ULONG index = 0;
    std::u16string name;
    std::vector<BYTE> sid;
    std::u16string oem_info;
    std::u16string replica_node;
    int64_t force_logoff = (int64_t)0x8000000000000000ULL;
    int64_t modified_count = 1;
    int64_t creation_time = 133500000000000000LL;
    ULONG server_state = 1; /* DomainServerEnabled */
    ULONG server_role = 3;  /* DomainServerRolePrimary */
    USHORT min_pwd_len = 0;
    USHORT pwd_history_len = 0;
    ULONG pwd_properties = 0;
    int64_t max_pwd_age = -36288000000000LL; /* 42 days */
    int64_t min_pwd_age = 0;
    int64_t lockout_duration = -18000000000LL;
    int64_t lockout_window = -18000000000LL;
    USHORT lockout_threshold = 0;
    ULONG next_rid = 1001;
    std::map<ULONG, SamUser> users;
    std::map<ULONG, SamGroup> groups;
    std::map<ULONG, SamAlias> aliases;
    std::vector<BYTE> sd;
};

enum SamObjKind {
    SAM_OBJ_SERVER = 1,
    SAM_OBJ_DOMAIN = 2,
    SAM_OBJ_USER   = 3,
    SAM_OBJ_GROUP  = 4,
    SAM_OBJ_ALIAS  = 5,
};

struct SamHandleEntry {
    SamObjKind kind = SAM_OBJ_SERVER;
    ULONG domain_idx = 0;
    ULONG rid = 0;
    ACCESS_MASK access = 0;
};

struct SamState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    bool seeded = false;
    std::vector<SamDomain> domains;
    std::unordered_map<uintptr_t, SamHandleEntry> handles;
    std::unordered_set<void *> allocs;
    uintptr_t next_handle = 0x5A100000u;
    ULONG boot_key_type = 1; /* registry-stored syskey */
    std::vector<BYTE> server_sd;

    void ensure_seeded_locked() {
        if (seeded) return;
        seeded = true;
        server_sd = make_default_sam_sd();

        std::u16string comp = tt_utf8_to_u16(tt_fp::computer_name());
        if (comp.empty()) comp = u"DESKTOP";
        std::u16string cur_user = tt_utf8_to_u16(tt_user_name());
        if (cur_user.empty()) cur_user = u"User";

        /* Domain 0: local account domain */
        SamDomain acct;
        acct.index = 0;
        acct.name = comp;
        acct.sid = sid_from_buf(tt_sec::account_domain_sid());
        acct.sd = server_sd;

        auto add_user = [&](ULONG rid, const std::u16string &uname, const std::u16string &full,
                            ULONG ctrl, bool special) {
            SamUser u;
            u.rid = rid;
            u.name = uname;
            u.full_name = full;
            u.account_control = ctrl;
            u.builtin_special = special;
            u.sd = server_sd;
            acct.users[rid] = std::move(u);
        };
        add_user(500, u"Administrator", u"Built-in Administrator", 0x00000010u, true);
        add_user(501, u"Guest", u"Built-in Guest", 0x00000011u, true); /* ACCOUNT_DISABLED */
        if (!u16_ieq(cur_user, u"Administrator") && !u16_ieq(cur_user, u"Guest"))
            add_user(1000, cur_user, cur_user, 0x00000010u, false);

        SamGroup none_grp;
        none_grp.rid = 513;
        none_grp.name = u"None";
        none_grp.admin_comment = u"Ordinary users";
        none_grp.builtin_special = true;
        none_grp.sd = server_sd;
        for (const auto &kv : acct.users) none_grp.members[kv.first] = 7;
        acct.groups[513] = std::move(none_grp);

        /* Domain 1: BUILTIN (S-1-5-32) */
        SamDomain bi;
        bi.index = 1;
        bi.name = u"Builtin";
        bi.sid = sid_from_buf(tt_sec::make_sid(5, { 32 }));
        bi.sd = server_sd;

        auto add_alias = [&](ULONG rid, const std::u16string &aname, const std::u16string &comment) {
            SamAlias a;
            a.rid = rid;
            a.name = aname;
            a.admin_comment = comment;
            a.builtin_special = true;
            a.sd = server_sd;
            bi.aliases[rid] = std::move(a);
        };
        add_alias(544, u"Administrators", u"Administrators have complete and unrestricted access");
        add_alias(545, u"Users", u"Users are prevented from making accidental or intentional system-wide changes");
        add_alias(546, u"Guests", u"Guests have the same access as members of the Users group");
        bi.aliases[544].members.push_back(sid_append_rid(acct.sid, 500));
        if (acct.users.count(1000)) {
            bi.aliases[544].members.push_back(sid_append_rid(acct.sid, 1000));
            bi.aliases[545].members.push_back(sid_append_rid(acct.sid, 1000));
        }
        bi.aliases[546].members.push_back(sid_append_rid(acct.sid, 501));

        domains.push_back(std::move(acct));
        domains.push_back(std::move(bi));
    }
};

static SamState &sam_state()
{
    static SamState s;
    return s;
}

static void *sam_alloc(size_t bytes)
{
    if (bytes == 0) bytes = 1;
    void *p = tt_heap_alloc(bytes, true);
    if (!p) return nullptr;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        if (!st.allocs.count(p) && !tt::try_hash_insert_probe(st.allocs)) {
            lk.unlock();
            tt_heap_free(p);
            return nullptr;
        }
        st.allocs.insert(p);
    }
    return p;
}

static void sam_free_internal(void *p)
{
    if (!p) return;
    bool owned = false;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        owned = st.allocs.erase(p) > 0;
    }
    if (owned) tt_heap_free(p);
}

static HANDLE alloc_handle_locked(SamState &st, const SamHandleEntry &e)
{
    if (!tt::try_hash_insert_probe(st.handles)) return nullptr;
    uintptr_t h = st.next_handle;
    st.next_handle += 4;
    st.handles[h] = e;
    return (HANDLE)h;
}

static bool lookup_handle_locked(SamState &st, HANDLE h, SamHandleEntry &out)
{
    if (!h) return false;
    auto it = st.handles.find((uintptr_t)h);
    if (it == st.handles.end()) return false;
    out = it->second;
    return true;
}

static bool is_local_server_name(const std::u16string &name)
{
    if (name.empty()) return true;
    size_t off = 0;
    while (off + 2 <= name.size() && name[off] == u'\\' && name[off + 1] == u'\\') off += 2;
    std::u16string s = name.substr(off);
    if (s.empty() || s == u"." || u16_ieq(s, u"localhost") || s == u"127.0.0.1") return true;
    std::u16string comp = tt_utf8_to_u16(tt_fp::computer_name());
    if (!comp.empty() && u16_ieq(s, comp)) return true;
    std::u16string dns = tt_utf8_to_u16(tt_fp::dns_host_name());
    if (!dns.empty() && u16_ieq(s, dns)) return true;
    return false;
}

/* Pack a single-allocation struct + trailing UTF-16 strings so SamFreeMemory frees it cleanly. */
struct SamBufBuilder {
    size_t header_sz = 0;
    std::vector<std::pair<size_t, std::u16string>> u16_fields;
    std::vector<std::pair<size_t, std::string>> oem_fields;
    std::vector<std::pair<size_t, std::vector<BYTE>>> raw_fields;

    explicit SamBufBuilder(size_t hdr) : header_sz(hdr) {}

    void add_u16(size_t us_offset, const std::u16string &s) { u16_fields.push_back({ us_offset, s }); }
    void add_oem(size_t os_offset, const std::string &s) { oem_fields.push_back({ os_offset, s }); }
    void add_raw(size_t ptr_offset, const std::vector<BYTE> &b) { raw_fields.push_back({ ptr_offset, b }); }

    static bool add_aligned(size_t cur, size_t nb, size_t *out) {
        size_t s = 0;
        if (!tt::checked_add(cur, nb, &s) || !tt::checked_add(s, (size_t)7u, &s)) return false;
        s &= ~size_t(7u);
        *out = s;
        return true;
    }

    BYTE *build() const {
        size_t total = 0;
        if (!add_aligned(header_sz, 0, &total)) return nullptr;
        for (const auto &f : u16_fields) {
            size_t bytes = 0;
            if (!tt::checked_mul(f.second.size(), sizeof(WCHAR), &bytes)) return nullptr;
            if (bytes > 0xFFFCu) bytes = 0xFFFCu;
            if (!add_aligned(total, bytes + sizeof(WCHAR), &total)) return nullptr;
        }
        for (const auto &f : oem_fields) {
            size_t bytes = std::min<size_t>(f.second.size(), 0xFFFEu);
            if (!add_aligned(total, bytes + 1u, &total)) return nullptr;
        }
        for (const auto &f : raw_fields) {
            if (!f.second.empty() && !add_aligned(total, f.second.size(), &total)) return nullptr;
        }
        BYTE *base = (BYTE *)sam_alloc(total);
        if (!base) return nullptr;
        size_t cur = (header_sz + 7u) & ~size_t(7u);
        for (const auto &f : u16_fields) {
            UNICODE_STRING us{};
            size_t bytes = f.second.size() * sizeof(WCHAR);
            if (bytes > 0xFFFCu) bytes = 0xFFFCu;
            us.Length = (USHORT)bytes;
            us.MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
            us.Buffer = (WCHAR *)(base + cur);
            if (bytes) memcpy(us.Buffer, f.second.data(), bytes);
            us.Buffer[bytes / sizeof(WCHAR)] = 0;
            memcpy(base + f.first, &us, sizeof(us));
            cur = (cur + bytes + sizeof(WCHAR) + 7u) & ~size_t(7u);
        }
        for (const auto &f : oem_fields) {
            SAM_OEM_STRING_ os{};
            size_t bytes = std::min<size_t>(f.second.size(), 0xFFFEu);
            os.Length = (USHORT)bytes;
            os.MaximumLength = (USHORT)(bytes + 1u);
            os.Buffer = (char *)(base + cur);
            if (bytes) memcpy(os.Buffer, f.second.data(), bytes);
            os.Buffer[bytes] = 0;
            memcpy(base + f.first, &os, sizeof(os));
            cur = (cur + bytes + 1u + 7u) & ~size_t(7u);
        }
        for (const auto &f : raw_fields) {
            BYTE *dst = f.second.empty() ? nullptr : (base + cur);
            if (!f.second.empty()) {
                memcpy(dst, f.second.data(), f.second.size());
                cur = (cur + f.second.size() + 7u) & ~size_t(7u);
            }
            memcpy(base + f.first, &dst, sizeof(dst));
        }
        return base;
    }
};

static NTSTATUS build_rid_enum(const std::vector<std::pair<ULONG, std::u16string>> &items,
                               ULONG *ctx, void **buf_out, ULONG *cnt_out)
{
    ULONG start = *ctx;
    if (start >= items.size()) {
        *buf_out = nullptr;
        *cnt_out = 0;
        return ST_NO_MORE_ENTRIES;
    }
    size_t n = items.size() - start;
    size_t arr_sz = 0;
    if (!tt::checked_mul(n, sizeof(SAM_RID_ENUMERATION_), &arr_sz)) return ST_NO_MEMORY;
    SamBufBuilder bb(arr_sz);
    for (size_t i = 0; i < n; i++)
        bb.add_u16(i * sizeof(SAM_RID_ENUMERATION_) + offsetof(SAM_RID_ENUMERATION_, Name), items[start + i].second);
    BYTE *base = bb.build();
    if (!base) return ST_NO_MEMORY;
    auto *arr = (SAM_RID_ENUMERATION_ *)base;
    for (size_t i = 0; i < n; i++) arr[i].RelativeId = items[start + i].first;
    *ctx = (ULONG)items.size();
    *buf_out = base;
    *cnt_out = (ULONG)n;
    return ST_SUCCESS;
}

/* =====================================================================
 * 1. Connection, Memory & Server Operations
 * ===================================================================== */

static WINAPI NTSTATUS tt_SamFreeMemory(void *Buffer)
{
    sam_free_internal(Buffer);
    return ST_SUCCESS;
}

struct SamGenericMap { ACCESS_MASK read, write, exec, all; };
static constexpr SamGenericMap kSamServerMap = { 0x00020010u, 0x0002000Eu, 0x00020021u, 0x000F003Fu };
static constexpr SamGenericMap kSamDomainMap = { 0x00020084u, 0x0002047Au, 0x00020301u, 0x000F07FFu };
static constexpr SamGenericMap kSamUserMap   = { 0x0002031Au, 0x00020044u, 0x00020041u, 0x000F07FFu };
static constexpr SamGenericMap kSamGroupMap  = { 0x00020010u, 0x0002000Eu, 0x00020001u, 0x000F001Fu };
static constexpr SamGenericMap kSamAliasMap  = { 0x00020004u, 0x00020013u, 0x00020008u, 0x000F001Fu };

static NTSTATUS sam_resolve_access(ACCESS_MASK desired, const SamGenericMap &gm, ACCESS_MASK &out)
{
    if ((desired & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_sec::priv_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061u; /* STATUS_PRIVILEGE_NOT_HELD */
    ACCESS_MASK g = desired ? (desired & (gm.all | 0x01000000u)) : gm.all;
    if (desired & 0x80000000u) g |= gm.read;
    if (desired & 0x40000000u) g |= gm.write;
    if (desired & 0x20000000u) g |= gm.exec;
    if (desired & 0x10000000u) g |= gm.all;
    if (desired & 0x02000000u) g |= gm.all;
    out = g;
    return ST_SUCCESS;
}

static inline bool sam_has_access(const SamHandleEntry &e, ACCESS_MASK need)
{
    return (e.access & need) == need;
}

static WINAPI NTSTATUS tt_SamConnect(UNICODE_STRING *ServerName, HANDLE *ServerHandle,
                                     ACCESS_MASK DesiredAccess, void *ObjectAttributes)
{
    if (!ServerHandle || !tt_mem_writable(ServerHandle, sizeof(*ServerHandle)))
        return ST_INVALID_PARAMETER;
    *ServerHandle = nullptr;
    std::u16string sname;
    if (!probe_ustr(ServerName, sname, true)) return ST_INVALID_PARAMETER;
    if (ObjectAttributes && !tt_mem_readable(ObjectAttributes, sizeof(ULONG)))
        return ST_INVALID_PARAMETER;
    if (!is_local_server_name(sname)) return ST_RPC_SERVER_UNAVAILABLE;

    ACCESS_MASK granted = 0;
    if (NTSTATUS ast = sam_resolve_access(DesiredAccess, kSamServerMap, granted)) return ast;
    HANDLE h = nullptr;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_seeded_locked();
        SamHandleEntry e;
        e.kind = SAM_OBJ_SERVER;
        e.access = granted;
        h = alloc_handle_locked(st, e);
    }
    if (!h) return ST_NO_MEMORY;
    *ServerHandle = h;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamConnectWithCreds(UNICODE_STRING *ServerName, HANDLE *ServerHandle,
                                              ACCESS_MASK DesiredAccess, void *ObjectAttributes,
                                              void *AuthIdentity, WCHAR *ServerPrincName, ULONG *AuthLevel)
{
    (void)AuthIdentity;
    if (AuthLevel && !tt_mem_readable(AuthLevel, sizeof(*AuthLevel))) return ST_INVALID_PARAMETER;
    std::u16string spn;
    if (ServerPrincName && !probe_wstr_bounded(ServerPrincName, spn)) return ST_INVALID_PARAMETER;
    return tt_SamConnect(ServerName, ServerHandle, DesiredAccess, ObjectAttributes);
}

static WINAPI NTSTATUS tt_SamCloseHandle(HANDLE SamHandle)
{
    if (!SamHandle) return ST_INVALID_HANDLE;
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    return st.handles.erase((uintptr_t)SamHandle) ? ST_SUCCESS : ST_INVALID_HANDLE;
}

static WINAPI NTSTATUS tt_SamShutdownSamServer(HANDLE ServerHandle)
{
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, ServerHandle, e) || e.kind != SAM_OBJ_SERVER)
        return ST_INVALID_HANDLE;
    return ST_ACCESS_DENIED;
}

static WINAPI NTSTATUS tt_SamGetCompatibilityMode(HANDLE ObjectHandle, ULONG *Mode)
{
    if (!Mode || !tt_mem_writable(Mode, sizeof(*Mode))) return ST_INVALID_PARAMETER;
    *Mode = 0;
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, ObjectHandle, e)) return ST_INVALID_HANDLE;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamEnumerateDomainsInSamServer(HANDLE ServerHandle, ULONG *EnumerationContext,
                                                         void **Buffer, ULONG PreferedMaximumLength,
                                                         ULONG *CountReturned)
{
    (void)PreferedMaximumLength;
    if (!EnumerationContext || !tt_mem_writable(EnumerationContext, sizeof(*EnumerationContext)) ||
        !Buffer || !tt_mem_writable(Buffer, sizeof(*Buffer)) ||
        !CountReturned || !tt_mem_writable(CountReturned, sizeof(*CountReturned)))
        return ST_INVALID_PARAMETER;
    *Buffer = nullptr;
    *CountReturned = 0;
    ULONG ctx = *EnumerationContext;

    std::vector<std::pair<ULONG, std::u16string>> doms;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_seeded_locked();
        SamHandleEntry e;
        if (!lookup_handle_locked(st, ServerHandle, e) || e.kind != SAM_OBJ_SERVER)
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0010u /* SAM_SERVER_ENUMERATE_DOMAINS */))
            return ST_ACCESS_DENIED;
        if (!tt::try_vec_grow(doms, st.domains.size())) return ST_NO_MEMORY;
        for (const auto &d : st.domains) {
            std::u16string nm;
            if (!tt::try_str_reserve(nm, d.name.size())) return ST_NO_MEMORY;
            nm = d.name;
            doms.emplace_back(d.index, std::move(nm));
        }
    }
    void *out_buf = nullptr;
    ULONG out_cnt = 0;
    NTSTATUS status = build_rid_enum(doms, &ctx, &out_buf, &out_cnt);
    if (!tt_poke_copy(EnumerationContext, &ctx, sizeof(ctx)) ||
        !tt_poke_copy(CountReturned, &out_cnt, sizeof(out_cnt)) ||
        !tt_poke_copy(Buffer, &out_buf, sizeof(out_buf))) {
        sam_free_internal(out_buf);
        return ST_INVALID_PARAMETER;
    }
    return status;
}

static WINAPI NTSTATUS tt_SamLookupDomainInSamServer(HANDLE ServerHandle, UNICODE_STRING *Name, void **DomainId)
{
    if (!DomainId || !tt_mem_writable(DomainId, sizeof(*DomainId))) return ST_INVALID_PARAMETER;
    *DomainId = nullptr;
    std::u16string dname;
    if (!probe_ustr(Name, dname, false) || dname.empty()) return ST_INVALID_PARAMETER;

    std::vector<BYTE> found_sid;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_seeded_locked();
        SamHandleEntry e;
        if (!lookup_handle_locked(st, ServerHandle, e) || e.kind != SAM_OBJ_SERVER)
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0020u /* SAM_SERVER_LOOKUP_DOMAIN */))
            return ST_ACCESS_DENIED;
        for (const auto &d : st.domains) {
            if (u16_ieq(d.name, dname)) { found_sid = d.sid; break; }
        }
    }
    if (found_sid.empty()) return ST_NO_SUCH_DOMAIN;
    void *mem = sam_alloc(found_sid.size());
    if (!mem) return ST_NO_MEMORY;
    memcpy(mem, found_sid.data(), found_sid.size());
    *DomainId = mem;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamOpenDomain(HANDLE ServerHandle, ACCESS_MASK DesiredAccess,
                                        void *DomainId, HANDLE *DomainHandle)
{
    if (!DomainHandle || !tt_mem_writable(DomainHandle, sizeof(*DomainHandle)))
        return ST_INVALID_PARAMETER;
    *DomainHandle = nullptr;
    std::vector<BYTE> sid;
    if (!sid_bytes_from_guest(DomainId, sid)) return ST_INVALID_SID;
    ACCESS_MASK granted = 0;
    if (NTSTATUS ast = sam_resolve_access(DesiredAccess, kSamDomainMap, granted)) return ast;

    HANDLE h = nullptr;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_seeded_locked();
        SamHandleEntry e;
        if (!lookup_handle_locked(st, ServerHandle, e) || e.kind != SAM_OBJ_SERVER)
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0020u /* SAM_SERVER_LOOKUP_DOMAIN */))
            return ST_ACCESS_DENIED;
        bool found = false;
        for (const auto &d : st.domains) {
            if (d.sid == sid) {
                found = true;
                SamHandleEntry de;
                de.kind = SAM_OBJ_DOMAIN;
                de.domain_idx = d.index;
                de.access = granted;
                h = alloc_handle_locked(st, de);
                break;
            }
        }
        if (!found) return ST_NO_SUCH_DOMAIN;
    }
    if (!h) return ST_NO_MEMORY;
    *DomainHandle = h;
    return ST_SUCCESS;
}

/* =====================================================================
 * 2. Domain Query / Set / Lookup / Display / RID->SID
 * ===================================================================== */

static WINAPI NTSTATUS tt_SamQueryInformationDomain(HANDLE DomainHandle, ULONG DomainInformationClass, void **Buffer)
{
    if (!Buffer || !tt_mem_writable(Buffer, sizeof(*Buffer))) return ST_INVALID_PARAMETER;
    *Buffer = nullptr;

    ACCESS_MASK qdom_need = 0;
    switch (DomainInformationClass) {
    case 1: case 12: qdom_need = 0x0001u /* DOMAIN_READ_PASSWORD_PARAMETERS */; break;
    case 2: case 3: case 4: case 5: case 6: case 7: case 8: case 9: case 11: case 13:
        qdom_need = 0x0004u /* DOMAIN_READ_OTHER_PARAMETERS */; break;
    default: break;
    }

    SamDomain snap;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (qdom_need && !sam_has_access(e, qdom_need)) return ST_ACCESS_DENIED;
        snap = st.domains[e.domain_idx];
    }

    switch (DomainInformationClass) {
    case 1: { /* DomainPasswordInformation */
        auto *p = (DOMAIN_PASSWORD_INFORMATION_ *)sam_alloc(sizeof(DOMAIN_PASSWORD_INFORMATION_));
        if (!p) return ST_NO_MEMORY;
        p->MinPasswordLength = snap.min_pwd_len;
        p->PasswordHistoryLength = snap.pwd_history_len;
        p->PasswordProperties = snap.pwd_properties;
        p->MaxPasswordAge = snap.max_pwd_age;
        p->MinPasswordAge = snap.min_pwd_age;
        *Buffer = p;
        return ST_SUCCESS;
    }
    case 2: /* DomainGeneralInformation */
    case 11: { /* DomainGeneralInformation2 */
        size_t sz = (DomainInformationClass == 11) ? sizeof(DOMAIN_GENERAL_INFORMATION2_) : sizeof(DOMAIN_GENERAL_INFORMATION_);
        SamBufBuilder bb(sz);
        bb.add_u16(offsetof(DOMAIN_GENERAL_INFORMATION_, OemInformation), snap.oem_info);
        bb.add_u16(offsetof(DOMAIN_GENERAL_INFORMATION_, DomainName), snap.name);
        bb.add_u16(offsetof(DOMAIN_GENERAL_INFORMATION_, ReplicaSourceNodeName), snap.replica_node);
        BYTE *base = bb.build();
        if (!base) return ST_NO_MEMORY;
        auto *g = (DOMAIN_GENERAL_INFORMATION_ *)base;
        g->ForceLogoff = snap.force_logoff;
        g->DomainModifiedCount = snap.modified_count;
        g->DomainServerState = snap.server_state;
        g->DomainServerRole = snap.server_role;
        g->UasCompatibilityRequired = TRUE;
        g->UserCount = (ULONG)snap.users.size();
        g->GroupCount = (ULONG)snap.groups.size();
        g->AliasCount = (ULONG)snap.aliases.size();
        if (DomainInformationClass == 11) {
            auto *g2 = (DOMAIN_GENERAL_INFORMATION2_ *)base;
            g2->LockoutDuration = snap.lockout_duration;
            g2->LockoutObservationWindow = snap.lockout_window;
            g2->LockoutThreshold = snap.lockout_threshold;
        }
        *Buffer = base;
        return ST_SUCCESS;
    }
    case 3: { /* DomainLogoffInformation */
        auto *p = (DOMAIN_LOGOFF_INFORMATION_ *)sam_alloc(sizeof(DOMAIN_LOGOFF_INFORMATION_));
        if (!p) return ST_NO_MEMORY;
        p->ForceLogoff = snap.force_logoff;
        *Buffer = p;
        return ST_SUCCESS;
    }
    case 4: { /* DomainOemInformation */
        SamBufBuilder bb(sizeof(UNICODE_STRING));
        bb.add_u16(0, snap.oem_info);
        BYTE *base = bb.build();
        if (!base) return ST_NO_MEMORY;
        *Buffer = base;
        return ST_SUCCESS;
    }
    case 5: { /* DomainNameInformation */
        SamBufBuilder bb(sizeof(UNICODE_STRING));
        bb.add_u16(0, snap.name);
        BYTE *base = bb.build();
        if (!base) return ST_NO_MEMORY;
        *Buffer = base;
        return ST_SUCCESS;
    }
    case 6: { /* DomainReplicationInformation */
        SamBufBuilder bb(sizeof(UNICODE_STRING));
        bb.add_u16(0, snap.replica_node);
        BYTE *base = bb.build();
        if (!base) return ST_NO_MEMORY;
        *Buffer = base;
        return ST_SUCCESS;
    }
    case 7: { /* DomainServerRoleInformation */
        auto *p = (DOMAIN_SERVER_ROLE_INFORMATION_ *)sam_alloc(sizeof(DOMAIN_SERVER_ROLE_INFORMATION_));
        if (!p) return ST_NO_MEMORY;
        p->DomainServerRole = snap.server_role;
        *Buffer = p;
        return ST_SUCCESS;
    }
    case 8: { /* DomainModifiedInformation */
        auto *p = (DOMAIN_MODIFIED_INFORMATION_ *)sam_alloc(sizeof(DOMAIN_MODIFIED_INFORMATION_));
        if (!p) return ST_NO_MEMORY;
        p->DomainModifiedCount = snap.modified_count;
        p->CreationTime = snap.creation_time;
        *Buffer = p;
        return ST_SUCCESS;
    }
    case 9: { /* DomainStateInformation */
        auto *p = (DOMAIN_STATE_INFORMATION_ *)sam_alloc(sizeof(DOMAIN_STATE_INFORMATION_));
        if (!p) return ST_NO_MEMORY;
        p->DomainServerState = snap.server_state;
        *Buffer = p;
        return ST_SUCCESS;
    }
    case 12: { /* DomainLockoutInformation */
        auto *p = (DOMAIN_LOCKOUT_INFORMATION_ *)sam_alloc(sizeof(DOMAIN_LOCKOUT_INFORMATION_));
        if (!p) return ST_NO_MEMORY;
        p->LockoutDuration = snap.lockout_duration;
        p->LockoutObservationWindow = snap.lockout_window;
        p->LockoutThreshold = snap.lockout_threshold;
        *Buffer = p;
        return ST_SUCCESS;
    }
    case 13: { /* DomainModifiedInformation2 */
        auto *p = (DOMAIN_MODIFIED_INFORMATION2_ *)sam_alloc(sizeof(DOMAIN_MODIFIED_INFORMATION2_));
        if (!p) return ST_NO_MEMORY;
        p->DomainModifiedCount = snap.modified_count;
        p->CreationTime = snap.creation_time;
        p->ModifiedCountAtLastPromotion = snap.modified_count;
        *Buffer = p;
        return ST_SUCCESS;
    }
    default:
        return ST_INVALID_INFO_CLASS;
    }
}

static WINAPI NTSTATUS tt_SamSetInformationDomain(HANDLE DomainHandle, ULONG DomainInformationClass, void *Buffer)
{
    if (!Buffer) return ST_INVALID_PARAMETER;
    DOMAIN_PASSWORD_INFORMATION_ pwd{};
    DOMAIN_LOGOFF_INFORMATION_ logoff{};
    DOMAIN_SERVER_ROLE_INFORMATION_ role{};
    DOMAIN_STATE_INFORMATION_ state{};
    DOMAIN_LOCKOUT_INFORMATION_ lock{};
    std::u16string str_val;

    switch (DomainInformationClass) {
    case 1:
        if (!tt_mem_readable(Buffer, sizeof(pwd))) return ST_INVALID_PARAMETER;
        pwd = *(const DOMAIN_PASSWORD_INFORMATION_ *)Buffer;
        break;
    case 3:
        if (!tt_mem_readable(Buffer, sizeof(logoff))) return ST_INVALID_PARAMETER;
        logoff = *(const DOMAIN_LOGOFF_INFORMATION_ *)Buffer;
        break;
    case 4:
    case 6:
        if (!probe_ustr((const UNICODE_STRING *)Buffer, str_val, false)) return ST_INVALID_PARAMETER;
        break;
    case 7:
        if (!tt_mem_readable(Buffer, sizeof(role))) return ST_INVALID_PARAMETER;
        role = *(const DOMAIN_SERVER_ROLE_INFORMATION_ *)Buffer;
        break;
    case 9:
        if (!tt_mem_readable(Buffer, sizeof(state))) return ST_INVALID_PARAMETER;
        state = *(const DOMAIN_STATE_INFORMATION_ *)Buffer;
        break;
    case 12:
        if (!tt_mem_readable(Buffer, sizeof(lock))) return ST_INVALID_PARAMETER;
        lock = *(const DOMAIN_LOCKOUT_INFORMATION_ *)Buffer;
        break;
    default:
        return ST_INVALID_INFO_CLASS;
    }

    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    ACCESS_MASK sdom_need = (DomainInformationClass == 1 || DomainInformationClass == 12)
        ? 0x0002u /* DOMAIN_WRITE_PASSWORD_PARAMS */ : 0x0008u /* DOMAIN_WRITE_OTHER_PARAMETERS */;
    if (!sam_has_access(e, sdom_need)) return ST_ACCESS_DENIED;
    auto &d = st.domains[e.domain_idx];
    switch (DomainInformationClass) {
    case 1:
        d.min_pwd_len = pwd.MinPasswordLength;
        d.pwd_history_len = pwd.PasswordHistoryLength;
        d.pwd_properties = pwd.PasswordProperties;
        d.max_pwd_age = pwd.MaxPasswordAge;
        d.min_pwd_age = pwd.MinPasswordAge;
        break;
    case 3: d.force_logoff = logoff.ForceLogoff; break;
    case 4: d.oem_info = str_val; break;
    case 6: d.replica_node = str_val; break;
    case 7: d.server_role = role.DomainServerRole; break;
    case 9: d.server_state = state.DomainServerState; break;
    case 12:
        d.lockout_duration = lock.LockoutDuration;
        d.lockout_window = lock.LockoutObservationWindow;
        d.lockout_threshold = lock.LockoutThreshold;
        break;
    }
    d.modified_count++;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamLookupIdsInDomain(HANDLE DomainHandle, ULONG Count, ULONG *RelativeIds,
                                               UNICODE_STRING **Names, ULONG **Use)
{
    if (!Names || !tt_mem_writable(Names, sizeof(*Names)) ||
        !Use || !tt_mem_writable(Use, sizeof(*Use)))
        return ST_INVALID_PARAMETER;
    *Names = nullptr;
    *Use = nullptr;
    if (Count == 0) return ST_SUCCESS;
    size_t rid_bytes = 0;
    if (!RelativeIds || !tt::checked_mul((size_t)Count, sizeof(ULONG), &rid_bytes) ||
        !tt_mem_readable(RelativeIds, rid_bytes))
        return ST_INVALID_PARAMETER;

    size_t arr_sz = 0, total_out = 0;
    if (!tt::checked_mul((size_t)Count, sizeof(UNICODE_STRING), &arr_sz) ||
        !SamBufBuilder::add_aligned(arr_sz, 0, &total_out))
        return ST_NO_MEMORY;

    struct NameSpan { size_t off; USHORT bytes; };
    std::unique_ptr<ULONG, decltype(&free)> rids((ULONG *)malloc(rid_bytes), free);
    std::unique_ptr<ULONG, decltype(&free)> found_uses((ULONG *)malloc(rid_bytes), free);
    std::unique_ptr<NameSpan, decltype(&free)> spans((NameSpan *)calloc(Count, sizeof(NameSpan)), free);
    if (!rids || !found_uses || !spans) return ST_NO_MEMORY;
    if (!tt_peek_copy(rids.get(), RelativeIds, rid_bytes)) return ST_INVALID_PARAMETER;
    for (ULONG i = 0; i < Count; i++) found_uses.get()[i] = SID_TYPE_UNKNOWN;
    ULONG mapped = 0;
    tt::TryBuf str_pool;

    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0200u /* DOMAIN_LOOKUP */)) return ST_ACCESS_DENIED;
        const auto &d = st.domains[e.domain_idx];
        for (ULONG i = 0; i < Count; i++) {
            ULONG r = rids.get()[i];
            const std::u16string *src = nullptr;
            if (auto it = d.users.find(r); it != d.users.end()) {
                src = &it->second.name;
                found_uses.get()[i] = SID_TYPE_USER;
                mapped++;
            } else if (auto it2 = d.groups.find(r); it2 != d.groups.end()) {
                src = &it2->second.name;
                found_uses.get()[i] = SID_TYPE_GROUP;
                mapped++;
            } else if (auto it3 = d.aliases.find(r); it3 != d.aliases.end()) {
                src = &it3->second.name;
                found_uses.get()[i] = SID_TYPE_ALIAS;
                mapped++;
            }
            size_t bytes = 0;
            if (src) {
                if (!tt::checked_mul(src->size(), sizeof(WCHAR), &bytes)) return ST_NO_MEMORY;
                if (bytes > 0xFFFCu) bytes = 0xFFFCu;
            }
            if (!SamBufBuilder::add_aligned(total_out, bytes + sizeof(WCHAR), &total_out))
                return ST_NO_MEMORY;
            spans.get()[i] = { str_pool.size(), (USHORT)bytes };
            if (bytes && !str_pool.append(src->data(), bytes)) return ST_NO_MEMORY;
        }
    }

    BYTE *nb = (BYTE *)sam_alloc(total_out);
    ULONG *ub = (ULONG *)sam_alloc(rid_bytes);
    if (!nb || !ub) {
        sam_free_internal(nb);
        sam_free_internal(ub);
        return ST_NO_MEMORY;
    }
    size_t cur = (arr_sz + 7u) & ~size_t(7u);
    for (ULONG i = 0; i < Count; i++) {
        UNICODE_STRING us{};
        size_t bytes = spans.get()[i].bytes;
        us.Length = (USHORT)bytes;
        us.MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
        us.Buffer = (WCHAR *)(nb + cur);
        if (bytes) memcpy(us.Buffer, str_pool.data() + spans.get()[i].off, bytes);
        us.Buffer[bytes / sizeof(WCHAR)] = 0;
        memcpy(nb + (size_t)i * sizeof(UNICODE_STRING), &us, sizeof(us));
        cur = (cur + bytes + sizeof(WCHAR) + 7u) & ~size_t(7u);
    }
    memcpy(ub, found_uses.get(), rid_bytes);
    *Names = (UNICODE_STRING *)nb;
    *Use = ub;
    if (mapped == 0) return ST_NONE_MAPPED;
    return mapped == Count ? ST_SUCCESS : ST_SOME_NOT_MAPPED;
}

static WINAPI NTSTATUS tt_SamLookupNamesInDomain(HANDLE DomainHandle, ULONG Count, UNICODE_STRING *Names,
                                                 ULONG **RelativeIds, ULONG **Use)
{
    if (!RelativeIds || !tt_mem_writable(RelativeIds, sizeof(*RelativeIds)) ||
        !Use || !tt_mem_writable(Use, sizeof(*Use)))
        return ST_INVALID_PARAMETER;
    *RelativeIds = nullptr;
    *Use = nullptr;
    if (Count == 0) return ST_SUCCESS;
    size_t in_bytes = 0;
    if (!Names || !tt::checked_mul((size_t)Count, sizeof(UNICODE_STRING), &in_bytes) ||
        !tt_mem_readable(Names, in_bytes))
        return ST_INVALID_PARAMETER;

    size_t out_bytes = 0;
    if (!tt::checked_mul((size_t)Count, sizeof(ULONG), &out_bytes)) return ST_NO_MEMORY;
    std::unique_ptr<std::u16string[]> qnames(new (std::nothrow) std::u16string[Count]);
    std::unique_ptr<ULONG, decltype(&free)> out_rids((ULONG *)calloc(Count, sizeof(ULONG)), free);
    std::unique_ptr<ULONG, decltype(&free)> out_uses((ULONG *)malloc(out_bytes), free);
    if (!qnames || !out_rids || !out_uses) return ST_NO_MEMORY;
    for (ULONG i = 0; i < Count; i++) {
        if (!probe_ustr(&Names[i], qnames[i], false)) return ST_INVALID_PARAMETER;
        out_uses.get()[i] = SID_TYPE_UNKNOWN;
    }

    ULONG mapped = 0;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0200u /* DOMAIN_LOOKUP */)) return ST_ACCESS_DENIED;
        const auto &d = st.domains[e.domain_idx];
        for (ULONG i = 0; i < Count; i++) {
            bool hit = false;
            for (const auto &kv : d.users) {
                if (u16_ieq(kv.second.name, qnames[i])) {
                    out_rids.get()[i] = kv.first; out_uses.get()[i] = SID_TYPE_USER; hit = true; break;
                }
            }
            if (!hit) {
                for (const auto &kv : d.groups) {
                    if (u16_ieq(kv.second.name, qnames[i])) {
                        out_rids.get()[i] = kv.first; out_uses.get()[i] = SID_TYPE_GROUP; hit = true; break;
                    }
                }
            }
            if (!hit) {
                for (const auto &kv : d.aliases) {
                    if (u16_ieq(kv.second.name, qnames[i])) {
                        out_rids.get()[i] = kv.first; out_uses.get()[i] = SID_TYPE_ALIAS; hit = true; break;
                    }
                }
            }
            if (hit) mapped++;
        }
    }

    ULONG *rb = (ULONG *)sam_alloc(out_bytes);
    ULONG *ub = (ULONG *)sam_alloc(out_bytes);
    if (!rb || !ub) {
        sam_free_internal(rb);
        sam_free_internal(ub);
        return ST_NO_MEMORY;
    }
    memcpy(rb, out_rids.get(), out_bytes);
    memcpy(ub, out_uses.get(), out_bytes);
    *RelativeIds = rb;
    *Use = ub;
    if (mapped == 0) return ST_NONE_MAPPED;
    return mapped == Count ? ST_SUCCESS : ST_SOME_NOT_MAPPED;
}

static WINAPI NTSTATUS tt_SamRidToSid(HANDLE ObjectHandle, ULONG Rid, void **Sid)
{
    if (!Sid || !tt_mem_writable(Sid, sizeof(*Sid))) return ST_INVALID_PARAMETER;
    *Sid = nullptr;
    std::vector<BYTE> dom_sid;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, ObjectHandle, e) || e.kind == SAM_OBJ_SERVER || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        dom_sid = st.domains[e.domain_idx].sid;
    }
    std::vector<BYTE> full = sid_append_rid(dom_sid, Rid);
    if (full.empty()) return ST_INVALID_SID;
    void *mem = sam_alloc(full.size());
    if (!mem) return ST_NO_MEMORY;
    memcpy(mem, full.data(), full.size());
    *Sid = mem;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamQueryDisplayInformation(HANDLE DomainHandle, ULONG DisplayInformation,
                                                     ULONG Index, ULONG EntryCount, ULONG PreferredMaximumLength,
                                                     ULONG *TotalAvailable, ULONG *TotalReturned,
                                                     ULONG *ReturnedEntryCount, void **SortedBuffer)
{
    (void)PreferredMaximumLength;
    if (!TotalAvailable || !tt_mem_writable(TotalAvailable, sizeof(*TotalAvailable)) ||
        !TotalReturned || !tt_mem_writable(TotalReturned, sizeof(*TotalReturned)) ||
        !ReturnedEntryCount || !tt_mem_writable(ReturnedEntryCount, sizeof(*ReturnedEntryCount)) ||
        !SortedBuffer || !tt_mem_writable(SortedBuffer, sizeof(*SortedBuffer)))
        return ST_INVALID_PARAMETER;
    *TotalAvailable = 0;
    *TotalReturned = 0;
    *ReturnedEntryCount = 0;
    *SortedBuffer = nullptr;

    if (DisplayInformation < 1 || DisplayInformation > 5) return ST_INVALID_INFO_CLASS;

    struct DispUser { ULONG rid; ULONG account_control; std::u16string name, admin_comment, full_name; };
    struct DispGroup { ULONG rid; ULONG attributes; std::u16string name, admin_comment; };
    std::vector<DispUser> users;
    std::vector<DispGroup> groups;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0100u /* DOMAIN_LIST_ACCOUNTS */)) return ST_ACCESS_DENIED;
        const auto &d = st.domains[e.domain_idx];
        if (DisplayInformation == 1 || DisplayInformation == 2 || DisplayInformation == 4) {
            if (!tt::try_vec_grow(users, d.users.size())) return ST_NO_MEMORY;
            for (const auto &kv : d.users) {
                if (DisplayInformation == 2 && !(kv.second.account_control & 0x80u)) continue; /* WORKSTATION_TRUST_ACCOUNT */
                DispUser du{ kv.second.rid, kv.second.account_control, {}, {}, {} };
                if (!tt::try_str_reserve(du.name, kv.second.name.size()) ||
                    !tt::try_str_reserve(du.admin_comment, kv.second.admin_comment.size()) ||
                    !tt::try_str_reserve(du.full_name, kv.second.full_name.size()))
                    return ST_NO_MEMORY;
                du.name = kv.second.name;
                du.admin_comment = kv.second.admin_comment;
                du.full_name = kv.second.full_name;
                users.push_back(std::move(du));
            }
        } else {
            if (!tt::try_vec_grow(groups, d.groups.size())) return ST_NO_MEMORY;
            for (const auto &kv : d.groups) {
                DispGroup dg{ kv.second.rid, kv.second.attributes, {}, {} };
                if (!tt::try_str_reserve(dg.name, kv.second.name.size()) ||
                    !tt::try_str_reserve(dg.admin_comment, kv.second.admin_comment.size()))
                    return ST_NO_MEMORY;
                dg.name = kv.second.name;
                dg.admin_comment = kv.second.admin_comment;
                groups.push_back(std::move(dg));
            }
        }
    }

    std::sort(users.begin(), users.end(), [](const DispUser &a, const DispUser &b) {
        return u16_icmp(a.name, b.name) < 0;
    });
    std::sort(groups.begin(), groups.end(), [](const DispGroup &a, const DispGroup &b) {
        return u16_icmp(a.name, b.name) < 0;
    });

    if (DisplayInformation == 1 || DisplayInformation == 2 || DisplayInformation == 4) {
        if (Index >= users.size()) return ST_SUCCESS;
        size_t cnt = users.size() - Index;
        if (EntryCount > 0 && cnt > EntryCount) cnt = EntryCount;
        BYTE *mem = nullptr;
        if (DisplayInformation == 1) {
            size_t arr_sz = cnt * sizeof(DOMAIN_DISPLAY_USER_);
            SamBufBuilder bb(arr_sz);
            for (size_t i = 0; i < cnt; i++) {
                size_t base_off = i * sizeof(DOMAIN_DISPLAY_USER_);
                bb.add_u16(base_off + offsetof(DOMAIN_DISPLAY_USER_, LogonName), users[Index + i].name);
                bb.add_u16(base_off + offsetof(DOMAIN_DISPLAY_USER_, AdminComment), users[Index + i].admin_comment);
                bb.add_u16(base_off + offsetof(DOMAIN_DISPLAY_USER_, FullName), users[Index + i].full_name);
            }
            mem = bb.build();
            if (!mem) return ST_NO_MEMORY;
            auto *arr = (DOMAIN_DISPLAY_USER_ *)mem;
            for (size_t i = 0; i < cnt; i++) {
                arr[i].Index = Index + (ULONG)i;
                arr[i].Rid = users[Index + i].rid;
                arr[i].AccountControl = users[Index + i].account_control;
            }
        } else if (DisplayInformation == 2) {
            size_t arr_sz = cnt * sizeof(DOMAIN_DISPLAY_MACHINE_);
            SamBufBuilder bb(arr_sz);
            for (size_t i = 0; i < cnt; i++) {
                size_t base_off = i * sizeof(DOMAIN_DISPLAY_MACHINE_);
                bb.add_u16(base_off + offsetof(DOMAIN_DISPLAY_MACHINE_, Machine), users[Index + i].name);
                bb.add_u16(base_off + offsetof(DOMAIN_DISPLAY_MACHINE_, Comment), users[Index + i].admin_comment);
            }
            mem = bb.build();
            if (!mem) return ST_NO_MEMORY;
            auto *arr = (DOMAIN_DISPLAY_MACHINE_ *)mem;
            for (size_t i = 0; i < cnt; i++) {
                arr[i].Index = Index + (ULONG)i;
                arr[i].Rid = users[Index + i].rid;
                arr[i].AccountControl = users[Index + i].account_control;
            }
        } else {
            size_t arr_sz = cnt * sizeof(DOMAIN_DISPLAY_OEM_USER_);
            SamBufBuilder bb(arr_sz);
            for (size_t i = 0; i < cnt; i++) {
                size_t base_off = i * sizeof(DOMAIN_DISPLAY_OEM_USER_);
                bb.add_oem(base_off + offsetof(DOMAIN_DISPLAY_OEM_USER_, OemUser), tt_u16_to_ascii(users[Index + i].name));
            }
            mem = bb.build();
            if (!mem) return ST_NO_MEMORY;
            auto *arr = (DOMAIN_DISPLAY_OEM_USER_ *)mem;
            for (size_t i = 0; i < cnt; i++) arr[i].Index = Index + (ULONG)i;
        }
        void *mem_p = mem;
        ULONG out_cnt = (ULONG)cnt;
        ULONG tot_avail = (ULONG)(users.size() * 64u);
        ULONG tot_ret = (ULONG)(cnt * 64u);
        if (!tt_poke_copy(ReturnedEntryCount, &out_cnt, sizeof(out_cnt)) ||
            !tt_poke_copy(TotalAvailable, &tot_avail, sizeof(tot_avail)) ||
            !tt_poke_copy(TotalReturned, &tot_ret, sizeof(tot_ret)) ||
            !tt_poke_copy(SortedBuffer, &mem_p, sizeof(mem_p))) {
            sam_free_internal(mem);
            return ST_INVALID_PARAMETER;
        }
        return (Index + cnt < users.size()) ? (NTSTATUS)0x00000105 /* STATUS_MORE_ENTRIES */ : ST_SUCCESS;
    } else {
        if (Index >= groups.size()) return ST_SUCCESS;
        size_t cnt = groups.size() - Index;
        if (EntryCount > 0 && cnt > EntryCount) cnt = EntryCount;
        BYTE *mem = nullptr;
        if (DisplayInformation == 3) {
            size_t arr_sz = cnt * sizeof(DOMAIN_DISPLAY_GROUP_);
            SamBufBuilder bb(arr_sz);
            for (size_t i = 0; i < cnt; i++) {
                size_t base_off = i * sizeof(DOMAIN_DISPLAY_GROUP_);
                bb.add_u16(base_off + offsetof(DOMAIN_DISPLAY_GROUP_, Group), groups[Index + i].name);
                bb.add_u16(base_off + offsetof(DOMAIN_DISPLAY_GROUP_, Comment), groups[Index + i].admin_comment);
            }
            mem = bb.build();
            if (!mem) return ST_NO_MEMORY;
            auto *arr = (DOMAIN_DISPLAY_GROUP_ *)mem;
            for (size_t i = 0; i < cnt; i++) {
                arr[i].Index = Index + (ULONG)i;
                arr[i].Rid = groups[Index + i].rid;
                arr[i].Attributes = groups[Index + i].attributes;
            }
        } else {
            size_t arr_sz = cnt * sizeof(DOMAIN_DISPLAY_OEM_GROUP_);
            SamBufBuilder bb(arr_sz);
            for (size_t i = 0; i < cnt; i++) {
                size_t base_off = i * sizeof(DOMAIN_DISPLAY_OEM_GROUP_);
                bb.add_oem(base_off + offsetof(DOMAIN_DISPLAY_OEM_GROUP_, OemGroup), tt_u16_to_ascii(groups[Index + i].name));
            }
            mem = bb.build();
            if (!mem) return ST_NO_MEMORY;
            auto *arr = (DOMAIN_DISPLAY_OEM_GROUP_ *)mem;
            for (size_t i = 0; i < cnt; i++) arr[i].Index = Index + (ULONG)i;
        }
        void *mem_p = mem;
        ULONG out_cnt = (ULONG)cnt;
        ULONG tot_avail = (ULONG)(groups.size() * 64u);
        ULONG tot_ret = (ULONG)(cnt * 64u);
        if (!tt_poke_copy(ReturnedEntryCount, &out_cnt, sizeof(out_cnt)) ||
            !tt_poke_copy(TotalAvailable, &tot_avail, sizeof(tot_avail)) ||
            !tt_poke_copy(TotalReturned, &tot_ret, sizeof(tot_ret)) ||
            !tt_poke_copy(SortedBuffer, &mem_p, sizeof(mem_p))) {
            sam_free_internal(mem);
            return ST_INVALID_PARAMETER;
        }
        return (Index + cnt < groups.size()) ? (NTSTATUS)0x00000105 : ST_SUCCESS;
    }
}

static WINAPI NTSTATUS tt_SamGetDisplayEnumerationIndex(HANDLE DomainHandle, ULONG DisplayInformation,
                                                        UNICODE_STRING *Prefix, ULONG *Index)
{
    if (!Index || !tt_mem_writable(Index, sizeof(*Index))) return ST_INVALID_PARAMETER;
    *Index = 0;
    std::u16string pref;
    if (!probe_ustr(Prefix, pref, false)) return ST_INVALID_PARAMETER;
    if (DisplayInformation < 1 || DisplayInformation > 5) return ST_INVALID_INFO_CLASS;

    std::vector<std::u16string> names;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0100u /* DOMAIN_LIST_ACCOUNTS */)) return ST_ACCESS_DENIED;
        const auto &d = st.domains[e.domain_idx];
        if (DisplayInformation == 1 || DisplayInformation == 2 || DisplayInformation == 4) {
            if (!tt::try_vec_grow(names, d.users.size())) return ST_NO_MEMORY;
            for (const auto &kv : d.users) {
                if (DisplayInformation == 2 && !(kv.second.account_control & 0x80u)) continue;
                std::u16string nm;
                if (!tt::try_str_reserve(nm, kv.second.name.size())) return ST_NO_MEMORY;
                nm = kv.second.name;
                names.push_back(std::move(nm));
            }
        } else {
            if (!tt::try_vec_grow(names, d.groups.size())) return ST_NO_MEMORY;
            for (const auto &kv : d.groups) {
                std::u16string nm;
                if (!tt::try_str_reserve(nm, kv.second.name.size())) return ST_NO_MEMORY;
                nm = kv.second.name;
                names.push_back(std::move(nm));
            }
        }
    }
    std::sort(names.begin(), names.end(), [](const std::u16string &a, const std::u16string &b) {
        return u16_icmp(a, b) < 0;
    });
    for (size_t i = 0; i < names.size(); i++) {
        if (u16_icmp(names[i], pref) >= 0) {
            *Index = (ULONG)i;
            return ST_SUCCESS;
        }
    }
    return ST_NO_MORE_ENTRIES;
}

/* =====================================================================
 * 3. Users
 * ===================================================================== */

static WINAPI NTSTATUS tt_SamCreateUser2InDomain(HANDLE DomainHandle, UNICODE_STRING *AccountName,
                                                 ULONG AccountType, ACCESS_MASK DesiredAccess,
                                                 HANDLE *UserHandle, ULONG *GrantedAccess, ULONG *RelativeId)
{
    if (!UserHandle || !tt_mem_writable(UserHandle, sizeof(*UserHandle)) ||
        !GrantedAccess || !tt_mem_writable(GrantedAccess, sizeof(*GrantedAccess)) ||
        !RelativeId || !tt_mem_writable(RelativeId, sizeof(*RelativeId)))
        return ST_INVALID_PARAMETER;
    *UserHandle = nullptr;
    *GrantedAccess = 0;
    *RelativeId = 0;
    std::u16string name;
    if (!probe_ustr(AccountName, name, false) || name.empty()) return ST_INVALID_PARAMETER;
    if (AccountType == 0) AccountType = 0x00000010u; /* USER_NORMAL_ACCOUNT */
    ACCESS_MASK ug = 0;
    if (NTSTATUS ast = sam_resolve_access(DesiredAccess, kSamUserMap, ug)) return ast;

    HANDLE uh = nullptr;
    ACCESS_MASK granted = 0;
    ULONG rid = 0;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0010u /* DOMAIN_CREATE_USER */)) return ST_ACCESS_DENIED;
        auto &d = st.domains[e.domain_idx];
        for (const auto &kv : d.users) {
            if (u16_ieq(kv.second.name, name)) return ST_USER_EXISTS;
        }
        SamUser u;
        u.rid = d.next_rid;
        u.name = std::move(name);
        u.account_control = AccountType;
        if (!tt::try_vec_grow(u.sd, st.server_sd.size())) return ST_NO_MEMORY;
        u.sd = st.server_sd;
        if (!tt::try_alloc_probe(sizeof(std::pair<const ULONG, SamUser>) + 64u)) return ST_NO_MEMORY;
        rid = d.next_rid++;
        d.users.emplace(rid, std::move(u));
        d.modified_count++;

        SamHandleEntry ue;
        ue.kind = SAM_OBJ_USER;
        ue.domain_idx = e.domain_idx;
        ue.rid = rid;
        ue.access = ug;
        uh = alloc_handle_locked(st, ue);
        if (!uh) { d.users.erase(rid); d.modified_count--; return ST_NO_MEMORY; }
        granted = ue.access;
    }
    *UserHandle = uh;
    *GrantedAccess = granted;
    *RelativeId = rid;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamCreateUserInDomain(HANDLE DomainHandle, UNICODE_STRING *AccountName,
                                                ACCESS_MASK DesiredAccess, HANDLE *UserHandle, ULONG *RelativeId)
{
    ULONG granted = 0;
    return tt_SamCreateUser2InDomain(DomainHandle, AccountName, 0x00000010u, DesiredAccess,
                                     UserHandle, &granted, RelativeId);
}

static WINAPI NTSTATUS tt_SamOpenUser(HANDLE DomainHandle, ACCESS_MASK DesiredAccess,
                                      ULONG UserId, HANDLE *UserHandle)
{
    if (!UserHandle || !tt_mem_writable(UserHandle, sizeof(*UserHandle))) return ST_INVALID_PARAMETER;
    *UserHandle = nullptr;
    ACCESS_MASK ug = 0;
    if (NTSTATUS ast = sam_resolve_access(DesiredAccess, kSamUserMap, ug)) return ast;
    HANDLE uh = nullptr;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        auto &d = st.domains[e.domain_idx];
        if (!d.users.count(UserId)) return ST_NO_SUCH_USER;
        SamHandleEntry ue;
        ue.kind = SAM_OBJ_USER;
        ue.domain_idx = e.domain_idx;
        ue.rid = UserId;
        ue.access = ug;
        uh = alloc_handle_locked(st, ue);
    }
    if (!uh) return ST_NO_MEMORY;
    *UserHandle = uh;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamDeleteUser(HANDLE UserHandle)
{
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, UserHandle, e) || e.kind != SAM_OBJ_USER || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    if (!sam_has_access(e, 0x00010000u /* DELETE */)) return ST_ACCESS_DENIED;
    auto &d = st.domains[e.domain_idx];
    auto it = d.users.find(e.rid);
    if (it == d.users.end()) return ST_NO_SUCH_USER;
    if (it->second.builtin_special) return ST_SPECIAL_ACCOUNT;
    d.users.erase(it);
    for (auto &g : d.groups) g.second.members.erase(e.rid);
    d.modified_count++;
    st.handles.erase((uintptr_t)UserHandle);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamEnumerateUsersInDomain(HANDLE DomainHandle, ULONG *EnumerationContext,
                                                    ULONG UserAccountControl, void **Buffer,
                                                    ULONG PreferedMaximumLength, ULONG *CountReturned)
{
    (void)PreferedMaximumLength;
    if (!EnumerationContext || !tt_mem_writable(EnumerationContext, sizeof(*EnumerationContext)) ||
        !Buffer || !tt_mem_writable(Buffer, sizeof(*Buffer)) ||
        !CountReturned || !tt_mem_writable(CountReturned, sizeof(*CountReturned)))
        return ST_INVALID_PARAMETER;
    *Buffer = nullptr;
    *CountReturned = 0;
    ULONG ctx = *EnumerationContext;

    std::vector<std::pair<ULONG, std::u16string>> items;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0100u /* DOMAIN_LIST_ACCOUNTS */)) return ST_ACCESS_DENIED;
        const auto &um = st.domains[e.domain_idx].users;
        if (!tt::try_vec_grow(items, um.size())) return ST_NO_MEMORY;
        for (const auto &kv : um) {
            if (UserAccountControl != 0 && (kv.second.account_control & UserAccountControl) == 0) continue;
            std::u16string nm;
            if (!tt::try_str_reserve(nm, kv.second.name.size())) return ST_NO_MEMORY;
            nm = kv.second.name;
            items.emplace_back(kv.first, std::move(nm));
        }
    }
    void *out_buf = nullptr;
    ULONG out_cnt = 0;
    NTSTATUS status = build_rid_enum(items, &ctx, &out_buf, &out_cnt);
    if (!tt_poke_copy(EnumerationContext, &ctx, sizeof(ctx)) ||
        !tt_poke_copy(CountReturned, &out_cnt, sizeof(out_cnt)) ||
        !tt_poke_copy(Buffer, &out_buf, sizeof(out_buf))) {
        sam_free_internal(out_buf);
        return ST_INVALID_PARAMETER;
    }
    return status;
}

static WINAPI NTSTATUS tt_SamQueryInformationUser(HANDLE UserHandle, ULONG UserInformationClass, void **Buffer)
{
    if (!Buffer || !tt_mem_writable(Buffer, sizeof(*Buffer))) return ST_INVALID_PARAMETER;
    *Buffer = nullptr;

    ACCESS_MASK qu_need = 0;
    switch (UserInformationClass) {
    case 1: case 6: case 7: case 8: case 13: qu_need = 0x0001u /* USER_READ_GENERAL */; break;
    case 2: qu_need = 0x0002u /* USER_READ_PREFERENCES */; break;
    case 3: case 4: case 10: case 11: case 12: case 14: case 15: qu_need = 0x0008u /* USER_READ_LOGON */; break;
    case 5: case 16: case 17: case 20: qu_need = 0x0010u /* USER_READ_ACCOUNT */; break;
    case 9: qu_need = 0x0200u /* USER_READ_GROUP_INFORMATION */; break;
    default: break;
    }

    SamUser u;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, UserHandle, e) || e.kind != SAM_OBJ_USER || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (qu_need && !sam_has_access(e, qu_need)) return ST_ACCESS_DENIED;
        if (UserInformationClass == 21 && !(e.access & 0x001Bu)) return ST_ACCESS_DENIED;
        const auto &d = st.domains[e.domain_idx];
        auto it = d.users.find(e.rid);
        if (it == d.users.end()) return ST_NO_SUCH_USER;
        u = it->second;
    }

    switch (UserInformationClass) {
    case 1: { /* UserGeneralInformation */
        SamBufBuilder bb(sizeof(USER_GENERAL_INFORMATION_));
        bb.add_u16(offsetof(USER_GENERAL_INFORMATION_, UserName), u.name);
        bb.add_u16(offsetof(USER_GENERAL_INFORMATION_, FullName), u.full_name);
        bb.add_u16(offsetof(USER_GENERAL_INFORMATION_, AdminComment), u.admin_comment);
        bb.add_u16(offsetof(USER_GENERAL_INFORMATION_, UserComment), u.user_comment);
        BYTE *base = bb.build();
        if (!base) return ST_NO_MEMORY;
        ((USER_GENERAL_INFORMATION_ *)base)->PrimaryGroupId = u.primary_group_id;
        *Buffer = base;
        return ST_SUCCESS;
    }
    case 2: { /* UserPreferencesInformation */
        SamBufBuilder bb(sizeof(USER_PREFERENCES_INFORMATION_));
        bb.add_u16(offsetof(USER_PREFERENCES_INFORMATION_, UserComment), u.user_comment);
        bb.add_u16(offsetof(USER_PREFERENCES_INFORMATION_, Reserved1), u"");
        BYTE *base = bb.build();
        if (!base) return ST_NO_MEMORY;
        auto *p = (USER_PREFERENCES_INFORMATION_ *)base;
        p->CountryCode = u.country_code;
        p->CodePage = u.code_page;
        *Buffer = base;
        return ST_SUCCESS;
    }
    case 4: { /* UserLogonHoursInformation */
        std::vector<BYTE> hrs(21, 0xFF);
        SamBufBuilder bb(sizeof(USER_LOGON_HOURS_INFORMATION_));
        bb.add_raw(offsetof(USER_LOGON_HOURS_INFORMATION_, LogonHours), hrs);
        BYTE *base = bb.build();
        if (!base) return ST_NO_MEMORY;
        ((USER_LOGON_HOURS_INFORMATION_ *)base)->UnitsPerWeek = 168;
        *Buffer = base;
        return ST_SUCCESS;
    }
    case 6: { /* UserNameInformation */
        SamBufBuilder bb(sizeof(USER_NAME_INFORMATION_));
        bb.add_u16(offsetof(USER_NAME_INFORMATION_, UserName), u.name);
        bb.add_u16(offsetof(USER_NAME_INFORMATION_, FullName), u.full_name);
        BYTE *base = bb.build();
        if (!base) return ST_NO_MEMORY;
        *Buffer = base;
        return ST_SUCCESS;
    }
    case 7: /* UserAccountNameInformation */
    case 8: /* UserFullNameInformation */
    case 11: /* UserScriptInformation */
    case 12: /* UserProfileInformation */
    case 13: /* UserAdminCommentInformation */
    case 14: { /* UserWorkStationsInformation */
        const std::u16string &s = (UserInformationClass == 7) ? u.name :
                                  (UserInformationClass == 8) ? u.full_name :
                                  (UserInformationClass == 11) ? u.script_path :
                                  (UserInformationClass == 12) ? u.profile_path :
                                  (UserInformationClass == 13) ? u.admin_comment : u.workstations;
        SamBufBuilder bb(sizeof(UNICODE_STRING));
        bb.add_u16(0, s);
        BYTE *base = bb.build();
        if (!base) return ST_NO_MEMORY;
        *Buffer = base;
        return ST_SUCCESS;
    }
    case 9: { /* UserPrimaryGroupInformation */
        auto *p = (USER_PRIMARY_GROUP_INFORMATION_ *)sam_alloc(sizeof(USER_PRIMARY_GROUP_INFORMATION_));
        if (!p) return ST_NO_MEMORY;
        p->PrimaryGroupId = u.primary_group_id;
        *Buffer = p;
        return ST_SUCCESS;
    }
    case 10: { /* UserHomeInformation */
        SamBufBuilder bb(sizeof(USER_NAME_INFORMATION_)); /* two UNICODE_STRINGs */
        bb.add_u16(offsetof(USER_NAME_INFORMATION_, UserName), u.home_dir);
        bb.add_u16(offsetof(USER_NAME_INFORMATION_, FullName), u.home_drive);
        BYTE *base = bb.build();
        if (!base) return ST_NO_MEMORY;
        *Buffer = base;
        return ST_SUCCESS;
    }
    case 16: { /* UserControlInformation */
        auto *p = (USER_CONTROL_INFORMATION_ *)sam_alloc(sizeof(USER_CONTROL_INFORMATION_));
        if (!p) return ST_NO_MEMORY;
        p->UserAccountControl = u.account_control;
        *Buffer = p;
        return ST_SUCCESS;
    }
    case 17: { /* UserExpiresInformation */
        auto *p = (USER_EXPIRES_INFORMATION_ *)sam_alloc(sizeof(USER_EXPIRES_INFORMATION_));
        if (!p) return ST_NO_MEMORY;
        p->AccountExpires = u.account_expires;
        *Buffer = p;
        return ST_SUCCESS;
    }
    case 21: { /* UserAllInformation */
        SamBufBuilder bb(sizeof(USER_ALL_INFORMATION_));
        bb.add_u16(offsetof(USER_ALL_INFORMATION_, UserName), u.name);
        bb.add_u16(offsetof(USER_ALL_INFORMATION_, FullName), u.full_name);
        bb.add_u16(offsetof(USER_ALL_INFORMATION_, HomeDirectory), u.home_dir);
        bb.add_u16(offsetof(USER_ALL_INFORMATION_, HomeDirectoryDrive), u.home_drive);
        bb.add_u16(offsetof(USER_ALL_INFORMATION_, ScriptPath), u.script_path);
        bb.add_u16(offsetof(USER_ALL_INFORMATION_, ProfilePath), u.profile_path);
        bb.add_u16(offsetof(USER_ALL_INFORMATION_, AdminComment), u.admin_comment);
        bb.add_u16(offsetof(USER_ALL_INFORMATION_, WorkStations), u.workstations);
        bb.add_u16(offsetof(USER_ALL_INFORMATION_, UserComment), u.user_comment);
        bb.add_u16(offsetof(USER_ALL_INFORMATION_, Parameters), u"");
        bb.add_u16(offsetof(USER_ALL_INFORMATION_, PrivateData), u"");
        BYTE *base = bb.build();
        if (!base) return ST_NO_MEMORY;
        auto *a = (USER_ALL_INFORMATION_ *)base;
        a->AccountExpires = u.account_expires;
        a->UserId = u.rid;
        a->PrimaryGroupId = u.primary_group_id;
        a->UserAccountControl = u.account_control;
        a->WhichFields = 0x00FFFFFFu;
        a->CountryCode = u.country_code;
        a->CodePage = u.code_page;
        a->NtPasswordPresent = !u.password.empty() ? TRUE : FALSE;
        a->PasswordExpired = u.password_expired;
        *Buffer = base;
        return ST_SUCCESS;
    }
    default:
        return ST_INVALID_INFO_CLASS;
    }
}

static WINAPI NTSTATUS tt_SamSetInformationUser(HANDLE UserHandle, ULONG UserInformationClass, void *Buffer)
{
    if (!Buffer) return ST_INVALID_PARAMETER;
    std::u16string s1, s2;
    tt_wipe_on_exit<std::u16string> wipe_s1{s1};
    ULONG u32 = 0;
    int64_t i64 = 0;
    USHORT cc = 0, cp = 0;
    BOOLEAN pwd_exp = 0;

    switch (UserInformationClass) {
    case 2: { /* UserPreferencesInformation */
        if (!tt_mem_readable(Buffer, sizeof(USER_PREFERENCES_INFORMATION_))) return ST_INVALID_PARAMETER;
        const auto *p = (const USER_PREFERENCES_INFORMATION_ *)Buffer;
        if (!probe_ustr(&p->UserComment, s1, false)) return ST_INVALID_PARAMETER;
        cc = p->CountryCode; cp = p->CodePage;
        break;
    }
    case 6: { /* UserNameInformation */
        if (!tt_mem_readable(Buffer, sizeof(USER_NAME_INFORMATION_))) return ST_INVALID_PARAMETER;
        const auto *p = (const USER_NAME_INFORMATION_ *)Buffer;
        if (!probe_ustr(&p->UserName, s1, false) || !probe_ustr(&p->FullName, s2, false)) return ST_INVALID_PARAMETER;
        break;
    }
    case 7: case 8: case 11: case 12: case 13: case 14: {
        if (!probe_ustr((const UNICODE_STRING *)Buffer, s1, false)) return ST_INVALID_PARAMETER;
        break;
    }
    case 9:
    case 16: {
        if (!tt_mem_readable(Buffer, sizeof(ULONG))) return ST_INVALID_PARAMETER;
        u32 = *(const ULONG *)Buffer;
        break;
    }
    case 10: {
        if (!tt_mem_readable(Buffer, sizeof(USER_NAME_INFORMATION_))) return ST_INVALID_PARAMETER;
        const auto *p = (const USER_NAME_INFORMATION_ *)Buffer;
        if (!probe_ustr(&p->UserName, s1, false) || !probe_ustr(&p->FullName, s2, false)) return ST_INVALID_PARAMETER;
        break;
    }
    case 17: {
        if (!tt_mem_readable(Buffer, sizeof(int64_t))) return ST_INVALID_PARAMETER;
        i64 = *(const int64_t *)Buffer;
        break;
    }
    case 24: { /* UserSetPasswordInformation */
        if (!tt_mem_readable(Buffer, sizeof(USER_SET_PASSWORD_INFORMATION_))) return ST_INVALID_PARAMETER;
        const auto *p = (const USER_SET_PASSWORD_INFORMATION_ *)Buffer;
        if (!probe_ustr(&p->Password, s1, false)) return ST_INVALID_PARAMETER;
        pwd_exp = p->PasswordExpired;
        break;
    }
    default:
        return ST_INVALID_INFO_CLASS;
    }

    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, UserHandle, e) || e.kind != SAM_OBJ_USER || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    ACCESS_MASK su_need = 0x0020u /* USER_WRITE_ACCOUNT */;
    if (UserInformationClass == 2) su_need = 0x0004u /* USER_WRITE_PREFERENCES */;
    else if (UserInformationClass == 9) su_need = 0x0400u /* USER_WRITE_GROUP_INFORMATION */;
    else if (UserInformationClass == 24) su_need = 0x0080u /* USER_FORCE_PASSWORD_CHANGE */;
    if (!sam_has_access(e, su_need)) return ST_ACCESS_DENIED;
    auto &d = st.domains[e.domain_idx];
    auto it = d.users.find(e.rid);
    if (it == d.users.end()) return ST_NO_SUCH_USER;
    auto &u = it->second;
    switch (UserInformationClass) {
    case 2: u.user_comment = s1; u.country_code = cc; u.code_page = cp; break;
    case 6: if (!s1.empty()) u.name = s1; u.full_name = s2; break;
    case 7: if (!s1.empty()) u.name = s1; break;
    case 8: u.full_name = s1; break;
    case 9: u.primary_group_id = u32; break;
    case 10: u.home_dir = s1; u.home_drive = s2; break;
    case 11: u.script_path = s1; break;
    case 12: u.profile_path = s1; break;
    case 13: u.admin_comment = s1; break;
    case 14: u.workstations = s1; break;
    case 16: u.account_control = u32; break;
    case 17: u.account_expires = i64; break;
    case 24: tt_wipe(u.password); u.password = s1; u.password_expired = pwd_exp; break;
    }
    d.modified_count++;
    return ST_SUCCESS;
}

/* =====================================================================
 * 4. Groups
 * ===================================================================== */

static WINAPI NTSTATUS tt_SamCreateGroupInDomain(HANDLE DomainHandle, UNICODE_STRING *Name,
                                                 ACCESS_MASK DesiredAccess, HANDLE *GroupHandle, ULONG *RelativeId)
{
    if (!GroupHandle || !tt_mem_writable(GroupHandle, sizeof(*GroupHandle)) ||
        !RelativeId || !tt_mem_writable(RelativeId, sizeof(*RelativeId)))
        return ST_INVALID_PARAMETER;
    *GroupHandle = nullptr;
    *RelativeId = 0;
    std::u16string gname;
    if (!probe_ustr(Name, gname, false) || gname.empty()) return ST_INVALID_PARAMETER;
    ACCESS_MASK gg = 0;
    if (NTSTATUS ast = sam_resolve_access(DesiredAccess, kSamGroupMap, gg)) return ast;

    HANDLE gh = nullptr;
    ULONG rid = 0;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0020u /* DOMAIN_CREATE_GROUP */)) return ST_ACCESS_DENIED;
        auto &d = st.domains[e.domain_idx];
        for (const auto &kv : d.groups) {
            if (u16_ieq(kv.second.name, gname)) return ST_GROUP_EXISTS;
        }
        SamGroup g;
        g.rid = d.next_rid;
        g.name = std::move(gname);
        if (!tt::try_vec_grow(g.sd, st.server_sd.size())) return ST_NO_MEMORY;
        g.sd = st.server_sd;
        if (!tt::try_alloc_probe(sizeof(std::pair<const ULONG, SamGroup>) + 64u)) return ST_NO_MEMORY;
        rid = d.next_rid++;
        d.groups.emplace(rid, std::move(g));
        d.modified_count++;

        SamHandleEntry ge;
        ge.kind = SAM_OBJ_GROUP;
        ge.domain_idx = e.domain_idx;
        ge.rid = rid;
        ge.access = gg;
        gh = alloc_handle_locked(st, ge);
        if (!gh) { d.groups.erase(rid); d.modified_count--; return ST_NO_MEMORY; }
    }
    *GroupHandle = gh;
    *RelativeId = rid;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamOpenGroup(HANDLE DomainHandle, ACCESS_MASK DesiredAccess,
                                       ULONG GroupId, HANDLE *GroupHandle)
{
    if (!GroupHandle || !tt_mem_writable(GroupHandle, sizeof(*GroupHandle))) return ST_INVALID_PARAMETER;
    *GroupHandle = nullptr;
    ACCESS_MASK gg = 0;
    if (NTSTATUS ast = sam_resolve_access(DesiredAccess, kSamGroupMap, gg)) return ast;
    HANDLE gh = nullptr;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!st.domains[e.domain_idx].groups.count(GroupId)) return ST_NO_SUCH_GROUP;
        SamHandleEntry ge;
        ge.kind = SAM_OBJ_GROUP;
        ge.domain_idx = e.domain_idx;
        ge.rid = GroupId;
        ge.access = gg;
        gh = alloc_handle_locked(st, ge);
    }
    if (!gh) return ST_NO_MEMORY;
    *GroupHandle = gh;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamDeleteGroup(HANDLE GroupHandle)
{
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, GroupHandle, e) || e.kind != SAM_OBJ_GROUP || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    if (!sam_has_access(e, 0x00010000u /* DELETE */)) return ST_ACCESS_DENIED;
    auto &d = st.domains[e.domain_idx];
    auto it = d.groups.find(e.rid);
    if (it == d.groups.end()) return ST_NO_SUCH_GROUP;
    if (it->second.builtin_special) return ST_SPECIAL_ACCOUNT;
    d.groups.erase(it);
    d.modified_count++;
    st.handles.erase((uintptr_t)GroupHandle);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamEnumerateGroupsInDomain(HANDLE DomainHandle, ULONG *EnumerationContext,
                                                     void **Buffer, ULONG PreferedMaximumLength, ULONG *CountReturned)
{
    (void)PreferedMaximumLength;
    if (!EnumerationContext || !tt_mem_writable(EnumerationContext, sizeof(*EnumerationContext)) ||
        !Buffer || !tt_mem_writable(Buffer, sizeof(*Buffer)) ||
        !CountReturned || !tt_mem_writable(CountReturned, sizeof(*CountReturned)))
        return ST_INVALID_PARAMETER;
    *Buffer = nullptr;
    *CountReturned = 0;
    ULONG ctx = *EnumerationContext;

    std::vector<std::pair<ULONG, std::u16string>> items;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0100u /* DOMAIN_LIST_ACCOUNTS */)) return ST_ACCESS_DENIED;
        const auto &gm = st.domains[e.domain_idx].groups;
        if (!tt::try_vec_grow(items, gm.size())) return ST_NO_MEMORY;
        for (const auto &kv : gm) {
            std::u16string nm;
            if (!tt::try_str_reserve(nm, kv.second.name.size())) return ST_NO_MEMORY;
            nm = kv.second.name;
            items.emplace_back(kv.first, std::move(nm));
        }
    }
    void *out_buf = nullptr;
    ULONG out_cnt = 0;
    NTSTATUS status = build_rid_enum(items, &ctx, &out_buf, &out_cnt);
    if (!tt_poke_copy(EnumerationContext, &ctx, sizeof(ctx)) ||
        !tt_poke_copy(CountReturned, &out_cnt, sizeof(out_cnt)) ||
        !tt_poke_copy(Buffer, &out_buf, sizeof(out_buf))) {
        sam_free_internal(out_buf);
        return ST_INVALID_PARAMETER;
    }
    return status;
}

static WINAPI NTSTATUS tt_SamQueryInformationGroup(HANDLE GroupHandle, ULONG GroupInformationClass, void **Buffer)
{
    if (!Buffer || !tt_mem_writable(Buffer, sizeof(*Buffer))) return ST_INVALID_PARAMETER;
    *Buffer = nullptr;
    SamGroup g;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, GroupHandle, e) || e.kind != SAM_OBJ_GROUP || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0001u /* GROUP_READ_INFORMATION */)) return ST_ACCESS_DENIED;
        auto it = st.domains[e.domain_idx].groups.find(e.rid);
        if (it == st.domains[e.domain_idx].groups.end()) return ST_NO_SUCH_GROUP;
        g = it->second;
    }
    switch (GroupInformationClass) {
    case 1: /* GroupGeneralInformation */
    case 5: { /* GroupReplicationInformation */
        SamBufBuilder bb(sizeof(GROUP_GENERAL_INFORMATION_));
        bb.add_u16(offsetof(GROUP_GENERAL_INFORMATION_, Name), g.name);
        bb.add_u16(offsetof(GROUP_GENERAL_INFORMATION_, AdminComment), g.admin_comment);
        BYTE *base = bb.build();
        if (!base) return ST_NO_MEMORY;
        auto *p = (GROUP_GENERAL_INFORMATION_ *)base;
        p->Attributes = g.attributes;
        p->MemberCount = (ULONG)g.members.size();
        *Buffer = base;
        return ST_SUCCESS;
    }
    case 2: /* GroupNameInformation */
    case 4: { /* GroupAdminCommentInformation */
        SamBufBuilder bb(sizeof(UNICODE_STRING));
        bb.add_u16(0, GroupInformationClass == 2 ? g.name : g.admin_comment);
        BYTE *base = bb.build();
        if (!base) return ST_NO_MEMORY;
        *Buffer = base;
        return ST_SUCCESS;
    }
    case 3: { /* GroupAttributeInformation */
        auto *p = (GROUP_ATTRIBUTE_INFORMATION_ *)sam_alloc(sizeof(GROUP_ATTRIBUTE_INFORMATION_));
        if (!p) return ST_NO_MEMORY;
        p->Attributes = g.attributes;
        *Buffer = p;
        return ST_SUCCESS;
    }
    default:
        return ST_INVALID_INFO_CLASS;
    }
}

static WINAPI NTSTATUS tt_SamSetInformationGroup(HANDLE GroupHandle, ULONG GroupInformationClass, void *Buffer)
{
    if (!Buffer) return ST_INVALID_PARAMETER;
    std::u16string s;
    ULONG attrs = 0;
    if (GroupInformationClass == 2 || GroupInformationClass == 4) {
        if (!probe_ustr((const UNICODE_STRING *)Buffer, s, false)) return ST_INVALID_PARAMETER;
    } else if (GroupInformationClass == 3) {
        if (!tt_mem_readable(Buffer, sizeof(ULONG))) return ST_INVALID_PARAMETER;
        attrs = *(const ULONG *)Buffer;
    } else {
        return ST_INVALID_INFO_CLASS;
    }

    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, GroupHandle, e) || e.kind != SAM_OBJ_GROUP || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    if (!sam_has_access(e, 0x0002u /* GROUP_WRITE_ACCOUNT */)) return ST_ACCESS_DENIED;
    auto &d = st.domains[e.domain_idx];
    auto it = d.groups.find(e.rid);
    if (it == d.groups.end()) return ST_NO_SUCH_GROUP;
    if (GroupInformationClass == 2) { if (!s.empty()) it->second.name = s; }
    else if (GroupInformationClass == 4) it->second.admin_comment = s;
    else it->second.attributes = attrs;
    d.modified_count++;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamAddMemberToGroup(HANDLE GroupHandle, ULONG MemberId, ULONG Attributes)
{
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, GroupHandle, e) || e.kind != SAM_OBJ_GROUP || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    if (!sam_has_access(e, 0x0004u /* GROUP_ADD_MEMBER */)) return ST_ACCESS_DENIED;
    auto &d = st.domains[e.domain_idx];
    auto it = d.groups.find(e.rid);
    if (it == d.groups.end()) return ST_NO_SUCH_GROUP;
    if (!d.users.count(MemberId)) return ST_NO_SUCH_USER;
    if (it->second.members.count(MemberId)) return ST_MEMBER_IN_GROUP;
    it->second.members[MemberId] = Attributes ? Attributes : 7;
    d.modified_count++;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamRemoveMemberFromGroup(HANDLE GroupHandle, ULONG MemberId)
{
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, GroupHandle, e) || e.kind != SAM_OBJ_GROUP || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    if (!sam_has_access(e, 0x0008u /* GROUP_REMOVE_MEMBER */)) return ST_ACCESS_DENIED;
    auto &d = st.domains[e.domain_idx];
    auto it = d.groups.find(e.rid);
    if (it == d.groups.end()) return ST_NO_SUCH_GROUP;
    if (!it->second.members.erase(MemberId)) return ST_MEMBER_NOT_IN_GROUP;
    d.modified_count++;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamSetMemberAttributesOfGroup(HANDLE GroupHandle, ULONG MemberId, ULONG Attributes)
{
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, GroupHandle, e) || e.kind != SAM_OBJ_GROUP || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    if (!sam_has_access(e, 0x0002u /* GROUP_WRITE_ACCOUNT */)) return ST_ACCESS_DENIED;
    auto &d = st.domains[e.domain_idx];
    auto it = d.groups.find(e.rid);
    if (it == d.groups.end()) return ST_NO_SUCH_GROUP;
    auto mit = it->second.members.find(MemberId);
    if (mit == it->second.members.end()) return ST_MEMBER_NOT_IN_GROUP;
    mit->second = Attributes;
    d.modified_count++;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamGetMembersInGroup(HANDLE GroupHandle, ULONG **MemberIds,
                                               ULONG **Attributes, ULONG *MemberCount)
{
    if (!MemberIds || !tt_mem_writable(MemberIds, sizeof(*MemberIds)) ||
        !Attributes || !tt_mem_writable(Attributes, sizeof(*Attributes)) ||
        !MemberCount || !tt_mem_writable(MemberCount, sizeof(*MemberCount)))
        return ST_INVALID_PARAMETER;
    *MemberIds = nullptr;
    *Attributes = nullptr;
    *MemberCount = 0;

    std::vector<std::pair<ULONG, ULONG>> mems;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, GroupHandle, e) || e.kind != SAM_OBJ_GROUP || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0010u /* GROUP_LIST_MEMBERS */)) return ST_ACCESS_DENIED;
        const auto &d = st.domains[e.domain_idx];
        auto it = d.groups.find(e.rid);
        if (it == d.groups.end()) return ST_NO_SUCH_GROUP;
        if (!tt::try_vec_grow(mems, it->second.members.size())) return ST_NO_MEMORY;
        for (const auto &kv : it->second.members) mems.push_back(kv);
    }
    if (mems.empty()) return ST_SUCCESS;
    size_t bytes = mems.size() * sizeof(ULONG);
    ULONG *ids = (ULONG *)sam_alloc(bytes);
    ULONG *at = (ULONG *)sam_alloc(bytes);
    if (!ids || !at) {
        sam_free_internal(ids);
        sam_free_internal(at);
        return ST_NO_MEMORY;
    }
    for (size_t i = 0; i < mems.size(); i++) {
        ids[i] = mems[i].first;
        at[i] = mems[i].second;
    }
    ULONG out_cnt = (ULONG)mems.size();
    if (!tt_poke_copy(MemberCount, &out_cnt, sizeof(out_cnt)) ||
        !tt_poke_copy(MemberIds, &ids, sizeof(ids)) ||
        !tt_poke_copy(Attributes, &at, sizeof(at))) {
        ULONG *nul = nullptr;
        ULONG z = 0;
        tt_poke_copy(MemberIds, &nul, sizeof(nul));
        tt_poke_copy(MemberCount, &z, sizeof(z));
        sam_free_internal(ids);
        sam_free_internal(at);
        return ST_INVALID_PARAMETER;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamGetGroupsForUser(HANDLE UserHandle, GROUP_MEMBERSHIP_ **Groups, ULONG *MembershipCount)
{
    if (!Groups || !tt_mem_writable(Groups, sizeof(*Groups)) ||
        !MembershipCount || !tt_mem_writable(MembershipCount, sizeof(*MembershipCount)))
        return ST_INVALID_PARAMETER;
    *Groups = nullptr;
    *MembershipCount = 0;

    std::vector<GROUP_MEMBERSHIP_> list;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, UserHandle, e) || e.kind != SAM_OBJ_USER || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0100u /* USER_LIST_GROUPS */)) return ST_ACCESS_DENIED;
        const auto &d = st.domains[e.domain_idx];
        if (!d.users.count(e.rid)) return ST_NO_SUCH_USER;
        for (const auto &kv : d.groups) {
            auto mit = kv.second.members.find(e.rid);
            if (mit != kv.second.members.end()) {
                if (!tt::try_vec_grow(list, list.size() + 1u)) return ST_NO_MEMORY;
                list.push_back({ kv.first, mit->second });
            }
        }
    }
    if (list.empty()) return ST_SUCCESS;
    size_t bytes = list.size() * sizeof(GROUP_MEMBERSHIP_);
    auto *out = (GROUP_MEMBERSHIP_ *)sam_alloc(bytes);
    if (!out) return ST_NO_MEMORY;
    memcpy(out, list.data(), bytes);
    ULONG cnt = (ULONG)list.size();
    if (!tt_poke_copy(MembershipCount, &cnt, sizeof(cnt)) ||
        !tt_poke_copy(Groups, &out, sizeof(out))) {
        ULONG zero = 0;
        (void)tt_poke_copy(MembershipCount, &zero, sizeof(zero));
        sam_free_internal(out);
        return ST_INVALID_PARAMETER;
    }
    return ST_SUCCESS;
}

/* =====================================================================
 * 5. Aliases
 * ===================================================================== */

static WINAPI NTSTATUS tt_SamCreateAliasInDomain(HANDLE DomainHandle, UNICODE_STRING *AccountName,
                                                 ACCESS_MASK DesiredAccess, HANDLE *AliasHandle, ULONG *RelativeId)
{
    if (!AliasHandle || !tt_mem_writable(AliasHandle, sizeof(*AliasHandle)) ||
        !RelativeId || !tt_mem_writable(RelativeId, sizeof(*RelativeId)))
        return ST_INVALID_PARAMETER;
    *AliasHandle = nullptr;
    *RelativeId = 0;
    std::u16string aname;
    if (!probe_ustr(AccountName, aname, false) || aname.empty()) return ST_INVALID_PARAMETER;
    ACCESS_MASK ag = 0;
    if (NTSTATUS ast = sam_resolve_access(DesiredAccess, kSamAliasMap, ag)) return ast;

    HANDLE ah = nullptr;
    ULONG rid = 0;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0040u /* DOMAIN_CREATE_ALIAS */)) return ST_ACCESS_DENIED;
        auto &d = st.domains[e.domain_idx];
        for (const auto &kv : d.aliases) {
            if (u16_ieq(kv.second.name, aname)) return ST_ALIAS_EXISTS;
        }
        SamAlias a;
        a.rid = d.next_rid;
        a.name = std::move(aname);
        if (!tt::try_vec_grow(a.sd, st.server_sd.size())) return ST_NO_MEMORY;
        a.sd = st.server_sd;
        if (!tt::try_alloc_probe(sizeof(std::pair<const ULONG, SamAlias>) + 64u)) return ST_NO_MEMORY;
        rid = d.next_rid++;
        d.aliases.emplace(rid, std::move(a));
        d.modified_count++;

        SamHandleEntry ae;
        ae.kind = SAM_OBJ_ALIAS;
        ae.domain_idx = e.domain_idx;
        ae.rid = rid;
        ae.access = ag;
        ah = alloc_handle_locked(st, ae);
        if (!ah) { d.aliases.erase(rid); d.modified_count--; return ST_NO_MEMORY; }
    }
    *AliasHandle = ah;
    *RelativeId = rid;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamOpenAlias(HANDLE DomainHandle, ACCESS_MASK DesiredAccess,
                                       ULONG AliasId, HANDLE *AliasHandle)
{
    if (!AliasHandle || !tt_mem_writable(AliasHandle, sizeof(*AliasHandle))) return ST_INVALID_PARAMETER;
    *AliasHandle = nullptr;
    ACCESS_MASK ag = 0;
    if (NTSTATUS ast = sam_resolve_access(DesiredAccess, kSamAliasMap, ag)) return ast;
    HANDLE ah = nullptr;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!st.domains[e.domain_idx].aliases.count(AliasId)) return ST_NO_SUCH_ALIAS;
        SamHandleEntry ae;
        ae.kind = SAM_OBJ_ALIAS;
        ae.domain_idx = e.domain_idx;
        ae.rid = AliasId;
        ae.access = ag;
        ah = alloc_handle_locked(st, ae);
    }
    if (!ah) return ST_NO_MEMORY;
    *AliasHandle = ah;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamDeleteAlias(HANDLE AliasHandle)
{
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, AliasHandle, e) || e.kind != SAM_OBJ_ALIAS || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    if (!sam_has_access(e, 0x00010000u /* DELETE */)) return ST_ACCESS_DENIED;
    auto &d = st.domains[e.domain_idx];
    auto it = d.aliases.find(e.rid);
    if (it == d.aliases.end()) return ST_NO_SUCH_ALIAS;
    if (it->second.builtin_special) return ST_SPECIAL_ACCOUNT;
    d.aliases.erase(it);
    d.modified_count++;
    st.handles.erase((uintptr_t)AliasHandle);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamEnumerateAliasesInDomain(HANDLE DomainHandle, ULONG *EnumerationContext,
                                                      void **Buffer, ULONG PreferedMaximumLength, ULONG *CountReturned)
{
    (void)PreferedMaximumLength;
    if (!EnumerationContext || !tt_mem_writable(EnumerationContext, sizeof(*EnumerationContext)) ||
        !Buffer || !tt_mem_writable(Buffer, sizeof(*Buffer)) ||
        !CountReturned || !tt_mem_writable(CountReturned, sizeof(*CountReturned)))
        return ST_INVALID_PARAMETER;
    *Buffer = nullptr;
    *CountReturned = 0;
    ULONG ctx = *EnumerationContext;

    std::vector<std::pair<ULONG, std::u16string>> items;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0100u /* DOMAIN_LIST_ACCOUNTS */)) return ST_ACCESS_DENIED;
        const auto &am = st.domains[e.domain_idx].aliases;
        if (!tt::try_vec_grow(items, am.size())) return ST_NO_MEMORY;
        for (const auto &kv : am) {
            std::u16string nm;
            if (!tt::try_str_reserve(nm, kv.second.name.size())) return ST_NO_MEMORY;
            nm = kv.second.name;
            items.emplace_back(kv.first, std::move(nm));
        }
    }
    void *out_buf = nullptr;
    ULONG out_cnt = 0;
    NTSTATUS status = build_rid_enum(items, &ctx, &out_buf, &out_cnt);
    if (!tt_poke_copy(EnumerationContext, &ctx, sizeof(ctx)) ||
        !tt_poke_copy(CountReturned, &out_cnt, sizeof(out_cnt)) ||
        !tt_poke_copy(Buffer, &out_buf, sizeof(out_buf))) {
        ULONG zero = 0;
        (void)tt_poke_copy(CountReturned, &zero, sizeof(zero));
        sam_free_internal(out_buf);
        return ST_INVALID_PARAMETER;
    }
    return status;
}

static WINAPI NTSTATUS tt_SamQueryInformationAlias(HANDLE AliasHandle, ULONG AliasInformationClass, void **Buffer)
{
    if (!Buffer || !tt_mem_writable(Buffer, sizeof(*Buffer))) return ST_INVALID_PARAMETER;
    *Buffer = nullptr;
    SamAlias a;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, AliasHandle, e) || e.kind != SAM_OBJ_ALIAS || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0008u /* ALIAS_READ_INFORMATION */)) return ST_ACCESS_DENIED;
        auto it = st.domains[e.domain_idx].aliases.find(e.rid);
        if (it == st.domains[e.domain_idx].aliases.end()) return ST_NO_SUCH_ALIAS;
        a = it->second;
    }
    switch (AliasInformationClass) {
    case 1: { /* AliasGeneralInformation */
        SamBufBuilder bb(sizeof(ALIAS_GENERAL_INFORMATION_));
        bb.add_u16(offsetof(ALIAS_GENERAL_INFORMATION_, Name), a.name);
        bb.add_u16(offsetof(ALIAS_GENERAL_INFORMATION_, AdminComment), a.admin_comment);
        BYTE *base = bb.build();
        if (!base) return ST_NO_MEMORY;
        ((ALIAS_GENERAL_INFORMATION_ *)base)->MemberCount = (ULONG)a.members.size();
        *Buffer = base;
        return ST_SUCCESS;
    }
    case 2: /* AliasNameInformation */
    case 3: { /* AliasAdminCommentInformation */
        SamBufBuilder bb(sizeof(UNICODE_STRING));
        bb.add_u16(0, AliasInformationClass == 2 ? a.name : a.admin_comment);
        BYTE *base = bb.build();
        if (!base) return ST_NO_MEMORY;
        *Buffer = base;
        return ST_SUCCESS;
    }
    default:
        return ST_INVALID_INFO_CLASS;
    }
}

static WINAPI NTSTATUS tt_SamSetInformationAlias(HANDLE AliasHandle, ULONG AliasInformationClass, void *Buffer)
{
    if (!Buffer) return ST_INVALID_PARAMETER;
    if (AliasInformationClass != 2 && AliasInformationClass != 3) return ST_INVALID_INFO_CLASS;
    std::u16string s;
    if (!probe_ustr((const UNICODE_STRING *)Buffer, s, false)) return ST_INVALID_PARAMETER;

    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, AliasHandle, e) || e.kind != SAM_OBJ_ALIAS || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    if (!sam_has_access(e, 0x0010u /* ALIAS_WRITE_ACCOUNT */)) return ST_ACCESS_DENIED;
    auto &d = st.domains[e.domain_idx];
    auto it = d.aliases.find(e.rid);
    if (it == d.aliases.end()) return ST_NO_SUCH_ALIAS;
    if (AliasInformationClass == 2) { if (!s.empty()) it->second.name = s; }
    else it->second.admin_comment = s;
    d.modified_count++;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamAddMemberToAlias(HANDLE AliasHandle, void *MemberId)
{
    std::vector<BYTE> sid;
    if (!sid_bytes_from_guest(MemberId, sid)) return ST_INVALID_SID;
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, AliasHandle, e) || e.kind != SAM_OBJ_ALIAS || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    if (!sam_has_access(e, 0x0001u /* ALIAS_ADD_MEMBER */)) return ST_ACCESS_DENIED;
    auto &d = st.domains[e.domain_idx];
    auto it = d.aliases.find(e.rid);
    if (it == d.aliases.end()) return ST_NO_SUCH_ALIAS;
    for (const auto &m : it->second.members) {
        if (m == sid) return ST_MEMBER_IN_ALIAS;
    }
    if (!tt::try_vec_grow(it->second.members, it->second.members.size() + 1))
        return ST_NO_MEMORY;
    it->second.members.push_back(std::move(sid));
    d.modified_count++;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamAddMultipleMembersToAlias(HANDLE AliasHandle, void **MembersBuffer, ULONG MemberCount)
{
    if (MemberCount == 0) {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, AliasHandle, e) || e.kind != SAM_OBJ_ALIAS) return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0001u /* ALIAS_ADD_MEMBER */)) return ST_ACCESS_DENIED;
        return ST_SUCCESS;
    }
    size_t ptr_bytes = 0;
    if (!MembersBuffer || !tt::checked_mul((size_t)MemberCount, sizeof(void *), &ptr_bytes) ||
        !tt_mem_readable(MembersBuffer, ptr_bytes))
        return ST_INVALID_PARAMETER;
    std::unique_ptr<std::vector<BYTE>[]> sids(new (std::nothrow) std::vector<BYTE>[MemberCount]);
    if (!sids) return ST_NO_MEMORY;
    for (ULONG i = 0; i < MemberCount; i++) {
        void *sp = nullptr;
        if (!tt_peek_ptr(&MembersBuffer[i], &sp) || !sid_bytes_from_guest(sp, sids[i])) return ST_INVALID_SID;
    }
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, AliasHandle, e) || e.kind != SAM_OBJ_ALIAS || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    if (!sam_has_access(e, 0x0001u /* ALIAS_ADD_MEMBER */)) return ST_ACCESS_DENIED;
    auto &d = st.domains[e.domain_idx];
    auto it = d.aliases.find(e.rid);
    if (it == d.aliases.end()) return ST_NO_SUCH_ALIAS;
    for (ULONG i = 0; i < MemberCount; i++) {
        bool exists = false;
        for (const auto &m : it->second.members) if (m == sids[i]) { exists = true; break; }
        if (!exists) {
            if (it->second.members.size() == it->second.members.capacity()) {
                size_t next_cap = it->second.members.capacity() ? it->second.members.capacity() * 2 : 1;
                size_t vec_bytes = 0;
                if (next_cap < it->second.members.capacity() ||
                    !tt::checked_mul(next_cap, sizeof(std::vector<BYTE>), &vec_bytes) ||
                    !tt::try_alloc_probe(vec_bytes))
                    return ST_NO_MEMORY;
            }
            it->second.members.push_back(std::move(sids[i]));
        }
    }
    d.modified_count++;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamRemoveMemberFromAlias(HANDLE AliasHandle, void *MemberId)
{
    std::vector<BYTE> sid;
    if (!sid_bytes_from_guest(MemberId, sid)) return ST_INVALID_SID;
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, AliasHandle, e) || e.kind != SAM_OBJ_ALIAS || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    if (!sam_has_access(e, 0x0002u /* ALIAS_REMOVE_MEMBER */)) return ST_ACCESS_DENIED;
    auto &d = st.domains[e.domain_idx];
    auto it = d.aliases.find(e.rid);
    if (it == d.aliases.end()) return ST_NO_SUCH_ALIAS;
    for (auto mit = it->second.members.begin(); mit != it->second.members.end(); ++mit) {
        if (*mit == sid) {
            it->second.members.erase(mit);
            d.modified_count++;
            return ST_SUCCESS;
        }
    }
    return ST_MEMBER_NOT_IN_ALIAS;
}

static WINAPI NTSTATUS tt_SamRemoveMultipleMembersFromAlias(HANDLE AliasHandle, void **MembersBuffer, ULONG MemberCount)
{
    if (MemberCount == 0) {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, AliasHandle, e) || e.kind != SAM_OBJ_ALIAS) return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0002u /* ALIAS_REMOVE_MEMBER */)) return ST_ACCESS_DENIED;
        return ST_SUCCESS;
    }
    size_t ptr_bytes = 0;
    if (!MembersBuffer || !tt::checked_mul((size_t)MemberCount, sizeof(void *), &ptr_bytes) ||
        !tt_mem_readable(MembersBuffer, ptr_bytes))
        return ST_INVALID_PARAMETER;
    std::unique_ptr<std::vector<BYTE>[]> sids(new (std::nothrow) std::vector<BYTE>[MemberCount]);
    if (!sids) return ST_NO_MEMORY;
    for (ULONG i = 0; i < MemberCount; i++) {
        void *sp = nullptr;
        if (!tt_peek_ptr(&MembersBuffer[i], &sp) || !sid_bytes_from_guest(sp, sids[i])) return ST_INVALID_SID;
    }
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, AliasHandle, e) || e.kind != SAM_OBJ_ALIAS || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    if (!sam_has_access(e, 0x0002u /* ALIAS_REMOVE_MEMBER */)) return ST_ACCESS_DENIED;
    auto &d = st.domains[e.domain_idx];
    auto it = d.aliases.find(e.rid);
    if (it == d.aliases.end()) return ST_NO_SUCH_ALIAS;
    for (ULONG i = 0; i < MemberCount; i++) {
        it->second.members.erase(
            std::remove(it->second.members.begin(), it->second.members.end(), sids[i]),
            it->second.members.end());
    }
    d.modified_count++;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamGetMembersInAlias(HANDLE AliasHandle, void ***MemberIds, ULONG *MemberCount)
{
    if (!MemberIds || !tt_mem_writable(MemberIds, sizeof(*MemberIds)) ||
        !MemberCount || !tt_mem_writable(MemberCount, sizeof(*MemberCount)))
        return ST_INVALID_PARAMETER;
    *MemberIds = nullptr;
    *MemberCount = 0;

    std::vector<std::vector<BYTE>> mems;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, AliasHandle, e) || e.kind != SAM_OBJ_ALIAS || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0004u /* ALIAS_LIST_MEMBERS */)) return ST_ACCESS_DENIED;
        auto it = st.domains[e.domain_idx].aliases.find(e.rid);
        if (it == st.domains[e.domain_idx].aliases.end()) return ST_NO_SUCH_ALIAS;
        mems = it->second.members;
    }
    if (mems.empty()) return ST_SUCCESS;
    size_t hdr_sz = mems.size() * sizeof(void *);
    SamBufBuilder bb(hdr_sz);
    for (size_t i = 0; i < mems.size(); i++) bb.add_raw(i * sizeof(void *), mems[i]);
    BYTE *base = bb.build();
    if (!base) return ST_NO_MEMORY;
    *MemberIds = (void **)base;
    *MemberCount = (ULONG)mems.size();
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamGetAliasMembership(HANDLE DomainHandle, ULONG PassedCount, void **Sids,
                                                ULONG *MembershipCount, ULONG **Aliases)
{
    if (!MembershipCount || !tt_mem_writable(MembershipCount, sizeof(*MembershipCount)) ||
        !Aliases || !tt_mem_writable(Aliases, sizeof(*Aliases)))
        return ST_INVALID_PARAMETER;
    *MembershipCount = 0;
    *Aliases = nullptr;

    std::unique_ptr<std::vector<BYTE>[]> q_sids;
    if (PassedCount > 0) {
        size_t ptr_bytes = 0;
        if (!Sids || !tt::checked_mul((size_t)PassedCount, sizeof(void *), &ptr_bytes) ||
            !tt_mem_readable(Sids, ptr_bytes))
            return ST_INVALID_PARAMETER;
        q_sids.reset(new (std::nothrow) std::vector<BYTE>[PassedCount]);
        if (!q_sids) return ST_NO_MEMORY;
        for (ULONG i = 0; i < PassedCount; i++) {
            void *sp = nullptr;
            if (!tt_peek_ptr(&Sids[i], &sp) || !sid_bytes_from_guest(sp, q_sids[i])) return ST_INVALID_SID;
        }
    }

    std::vector<ULONG> hit_aliases;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
            return ST_INVALID_HANDLE;
        if (!sam_has_access(e, 0x0080u /* DOMAIN_GET_ALIAS_MEMBERSHIP */)) return ST_ACCESS_DENIED;
        const auto &d = st.domains[e.domain_idx];
        for (const auto &kv : d.aliases) {
            bool matched = false;
            for (ULONG i = 0; i < PassedCount; i++) {
                for (const auto &ms : kv.second.members) {
                    if (ms == q_sids[i]) { matched = true; break; }
                }
                if (matched) break;
            }
            if (matched) {
                if (!tt::try_vec_grow(hit_aliases, hit_aliases.size() + 1u)) return ST_NO_MEMORY;
                hit_aliases.push_back(kv.first);
            }
        }
    }
    if (hit_aliases.empty()) return ST_SUCCESS;
    size_t bytes = hit_aliases.size() * sizeof(ULONG);
    ULONG *out = (ULONG *)sam_alloc(bytes);
    if (!out) return ST_NO_MEMORY;
    memcpy(out, hit_aliases.data(), bytes);
    ULONG cnt = (ULONG)hit_aliases.size();
    if (!tt_poke_copy(MembershipCount, &cnt, sizeof(cnt)) ||
        !tt_poke_copy(Aliases, &out, sizeof(out))) {
        ULONG zero = 0;
        (void)tt_poke_copy(MembershipCount, &zero, sizeof(zero));
        sam_free_internal(out);
        return ST_INVALID_PARAMETER;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamRemoveMemberFromForeignDomain(HANDLE DomainHandle, void *MemberSid)
{
    std::vector<BYTE> sid;
    if (!sid_bytes_from_guest(MemberSid, sid)) return ST_INVALID_SID;
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    if (!sam_has_access(e, 0x0400u /* DOMAIN_ADMINISTER_SERVER */)) return ST_ACCESS_DENIED;
    auto &d = st.domains[e.domain_idx];
    for (auto &kv : d.aliases) {
        kv.second.members.erase(
            std::remove(kv.second.members.begin(), kv.second.members.end(), sid),
            kv.second.members.end());
    }
    d.modified_count++;
    return ST_SUCCESS;
}

/* =====================================================================
 * 6. Security Object & Private Test Functions
 * ===================================================================== */

static std::vector<BYTE> *object_sd_locked(SamState &st, const SamHandleEntry &e)
{
    if (e.kind == SAM_OBJ_SERVER) return &st.server_sd;
    if (e.domain_idx >= st.domains.size()) return nullptr;
    auto &d = st.domains[e.domain_idx];
    if (e.kind == SAM_OBJ_DOMAIN) return &d.sd;
    if (e.kind == SAM_OBJ_USER) {
        auto it = d.users.find(e.rid);
        return it == d.users.end() ? nullptr : &it->second.sd;
    }
    if (e.kind == SAM_OBJ_GROUP) {
        auto it = d.groups.find(e.rid);
        return it == d.groups.end() ? nullptr : &it->second.sd;
    }
    if (e.kind == SAM_OBJ_ALIAS) {
        auto it = d.aliases.find(e.rid);
        return it == d.aliases.end() ? nullptr : &it->second.sd;
    }
    return nullptr;
}

static WINAPI NTSTATUS tt_SamQuerySecurityObject(HANDLE ObjectHandle, DWORD SecurityInformation,
                                                 void **SecurityDescriptor)
{
    if (!SecurityDescriptor || !tt_mem_writable(SecurityDescriptor, sizeof(*SecurityDescriptor)))
        return ST_INVALID_PARAMETER;
    *SecurityDescriptor = nullptr;

    DWORD what = SecurityInformation ? (SecurityInformation & 0x1Fu) : 0x7u;
    std::vector<BYTE> sd;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, ObjectHandle, e)) return ST_INVALID_HANDLE;
        if ((what & 0x17u) && !(e.access & 0x00020000u /* READ_CONTROL */))
            return ST_ACCESS_DENIED;
        if ((what & 0x08u) && !(e.access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */))
            return ST_ACCESS_DENIED;
        auto *p = object_sd_locked(st, e);
        if (!p) return ST_INVALID_HANDLE;
        sd = *p;
    }
    if ((what & 0x08u) && !tt_sec::priv_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061u; /* STATUS_PRIVILEGE_NOT_HELD */
    if (sd.empty()) sd = make_default_sam_sd();
    sd_view v{};
    if (!tt_sec::view_sd((const SD_ *)sd.data(), sd.size(), v)) return ST_INVALID_SECURITY_DESCR;
    std::vector<BYTE> filtered = tt_sec::finish_sd(v, what, nullptr);
    if (filtered.empty()) return ST_NO_MEMORY;
    void *mem = sam_alloc(filtered.size());
    if (!mem) return ST_NO_MEMORY;
    memcpy(mem, filtered.data(), filtered.size());
    *SecurityDescriptor = mem;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamSetSecurityObject(HANDLE ObjectHandle, DWORD SecurityInformation,
                                               void *SecurityDescriptor)
{
    if (!SecurityDescriptor) return ST_INVALID_SECURITY_DESCR;
    /* Snapshot guest SD into host memory BEFORE taking st.mu so no guest deref runs under lock. */
    NTSTATUS probe_st = ST_SUCCESS;
    sd_snap in;
    if (!tt_sec::sd_copy(in, (const SD_ *)SecurityDescriptor, &probe_st))
        return probe_st ? probe_st : ST_INVALID_SECURITY_DESCR;
    if (in.used > 65536u - 20u) return ST_INVALID_SECURITY_DESCR;   /* 64 KB at most */

    DWORD what = SecurityInformation ? (SecurityInformation & 0x1Fu) : 0x7u;
    if ((what & 0x01u) && !in.part[0]) return ST_INVALID_SECURITY_DESCR;
    if ((what & 0x02u) && !in.part[1]) return ST_INVALID_SECURITY_DESCR;
    DWORD need = 0;
    if (what & 0x13u) need |= 0x00080000u; /* WRITE_OWNER (OWNER | GROUP | LABEL) */
    if (what & 0x04u) need |= 0x00040000u; /* WRITE_DAC */
    if (what & 0x08u) need |= 0x01000000u; /* ACCESS_SYSTEM_SECURITY */

    bool need_sacl_priv = (what & 0x08u) != 0;
    bool has_sacl_priv = need_sacl_priv ? tt_sec::priv_enabled(8 /* SeSecurityPrivilege */) : true;

    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, ObjectHandle, e)) return ST_INVALID_HANDLE;
    if ((e.access & need) != need) return ST_ACCESS_DENIED;
    if (need_sacl_priv && !has_sacl_priv) return (NTSTATUS)0xC0000061u;
    auto *p = object_sd_locked(st, e);
    if (!p) return ST_INVALID_HANDLE;
    std::vector<BYTE> cur_blob = p->empty() ? make_default_sam_sd() : *p;
    sd_view merged{};
    if (!tt_sec::view_sd((const SD_ *)cur_blob.data(), cur_blob.size(), merged)) {
        cur_blob = make_default_sam_sd();
        tt_sec::view_sd((const SD_ *)cur_blob.data(), cur_blob.size(), merged);
    }
    if (what & 0x01u) merged.part[0] = in.part[0];
    if (what & 0x02u) merged.part[1] = in.part[1];
    std::vector<BYTE> lab_sacl;
    if (what & 0x08u) {
        merged.part[2] = in.part[2];
        merged.ctrl = (WORD)((merged.ctrl & ~0x2A30u) | (in.ctrl & 0x2A30u));
    } else if (what & 0x10u) {
        tt_sec::acl_overflow = false;
        lab_sacl = tt_sec::merge_labels((merged.ctrl & 0x10u) ? (const ACL_ *)merged.part[2] : nullptr,
                                        (in.ctrl & 0x10u) ? (const ACL_ *)in.part[2] : nullptr);
        if (tt_sec::acl_overflow) return (NTSTATUS)0xC0000077u;
        merged.part[2] = lab_sacl.data();
        merged.ctrl |= 0x10u;
    }
    if (what & 0x04u) {
        merged.part[3] = in.part[3];
        merged.ctrl = (WORD)((merged.ctrl & ~0x150Cu) | (in.ctrl & 0x150Cu));
    }
    std::vector<BYTE> sr = tt_sec::build_sd(merged, 0xFu);
    if (sr.empty()) return ST_INVALID_SECURITY_DESCR;
    *p = std::move(sr);
    return ST_SUCCESS;
}

/* Per MS-SAMR 3.1.5.14.1 / 3.1.5.14.2 these always return STATUS_NOT_IMPLEMENTED on Windows. */
static WINAPI NTSTATUS tt_SamTestPrivateFunctionsDomain(HANDLE DomainHandle)
{
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, DomainHandle, e) || e.kind != SAM_OBJ_DOMAIN)
        return ST_INVALID_HANDLE;
    return ST_NOT_IMPLEMENTED;
}

static WINAPI NTSTATUS tt_SamTestPrivateFunctionsUser(HANDLE UserHandle)
{
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, UserHandle, e) || e.kind != SAM_OBJ_USER)
        return ST_INVALID_HANDLE;
    return ST_NOT_IMPLEMENTED;
}

/* =====================================================================
 * 7. Password Change & Sami* Internal APIs
 * ===================================================================== */

static NTSTATUS change_user_password_locked(SamDomain &d, SamUser &u,
                                            const std::u16string &old_pw, const std::u16string &new_pw,
                                            bool check_old)
{
    if (check_old && !u.password.empty() && u.password != old_pw)
        return ST_WRONG_PASSWORD;
    if (new_pw.size() < d.min_pwd_len)
        return ST_PASSWORD_RESTRICTION;
    tt_wipe(u.password);
    u.password = new_pw;
    u.password_expired = FALSE;
    d.modified_count++;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamChangePasswordUser(HANDLE UserHandle, UNICODE_STRING *OldPassword, UNICODE_STRING *NewPassword)
{
    std::u16string old_pw, new_pw;
    tt_wipe_on_exit<std::u16string> wipe_old{old_pw}, wipe_new{new_pw};
    if (!probe_ustr(OldPassword, old_pw, false) || !probe_ustr(NewPassword, new_pw, false))
        return ST_INVALID_PARAMETER;
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, UserHandle, e) || e.kind != SAM_OBJ_USER || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    if (!sam_has_access(e, 0x0040u /* USER_CHANGE_PASSWORD */)) return ST_ACCESS_DENIED;
    auto &d = st.domains[e.domain_idx];
    auto it = d.users.find(e.rid);
    if (it == d.users.end()) return ST_NO_SUCH_USER;
    return change_user_password_locked(d, it->second, old_pw, new_pw, true);
}

static WINAPI NTSTATUS tt_SamChangePasswordUser2(UNICODE_STRING *ServerName, UNICODE_STRING *UserName,
                                                 UNICODE_STRING *OldPassword, UNICODE_STRING *NewPassword)
{
    std::u16string sname, uname, old_pw, new_pw;
    tt_wipe_on_exit<std::u16string> wipe_old{old_pw}, wipe_new{new_pw};
    if (!probe_ustr(ServerName, sname, true) || !probe_ustr(UserName, uname, false) || uname.empty() ||
        !probe_ustr(OldPassword, old_pw, false) || !probe_ustr(NewPassword, new_pw, false))
        return ST_INVALID_PARAMETER;
    if (!is_local_server_name(sname)) return ST_RPC_SERVER_UNAVAILABLE;

    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_seeded_locked();
    auto &d = st.domains[0];
    for (auto &kv : d.users) {
        if (u16_ieq(kv.second.name, uname))
            return change_user_password_locked(d, kv.second, old_pw, new_pw, true);
    }
    return ST_NO_SUCH_USER;
}

static WINAPI NTSTATUS tt_SamChangePasswordUser3(UNICODE_STRING *ServerName, UNICODE_STRING *UserName,
                                                 UNICODE_STRING *OldPassword, UNICODE_STRING *NewPassword,
                                                 DOMAIN_PASSWORD_INFORMATION_ **EffectivePasswordPolicy,
                                                 USER_PWD_CHANGE_FAILURE_INFORMATION_ **PasswordChangeFailureInfo)
{
    if (EffectivePasswordPolicy && !tt_mem_writable(EffectivePasswordPolicy, sizeof(*EffectivePasswordPolicy)))
        return ST_INVALID_PARAMETER;
    if (PasswordChangeFailureInfo && !tt_mem_writable(PasswordChangeFailureInfo, sizeof(*PasswordChangeFailureInfo)))
        return ST_INVALID_PARAMETER;
    if (EffectivePasswordPolicy) *EffectivePasswordPolicy = nullptr;
    if (PasswordChangeFailureInfo) *PasswordChangeFailureInfo = nullptr;

    std::u16string sname, uname, old_pw, new_pw;
    tt_wipe_on_exit<std::u16string> wipe_old{old_pw}, wipe_new{new_pw};
    if (!probe_ustr(ServerName, sname, true) || !probe_ustr(UserName, uname, false) || uname.empty() ||
        !probe_ustr(OldPassword, old_pw, false) || !probe_ustr(NewPassword, new_pw, false))
        return ST_INVALID_PARAMETER;
    if (!is_local_server_name(sname)) return ST_RPC_SERVER_UNAVAILABLE;

    NTSTATUS status = ST_NO_SUCH_USER;
    DOMAIN_PASSWORD_INFORMATION_ pol{};
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        st.ensure_seeded_locked();
        auto &d = st.domains[0];
        pol.MinPasswordLength = d.min_pwd_len;
        pol.PasswordHistoryLength = d.pwd_history_len;
        pol.PasswordProperties = d.pwd_properties;
        pol.MaxPasswordAge = d.max_pwd_age;
        pol.MinPasswordAge = d.min_pwd_age;
        for (auto &kv : d.users) {
            if (u16_ieq(kv.second.name, uname)) {
                status = change_user_password_locked(d, kv.second, old_pw, new_pw, true);
                break;
            }
        }
    }
    if (status == ST_PASSWORD_RESTRICTION) {
        if (EffectivePasswordPolicy) {
            auto *ep = (DOMAIN_PASSWORD_INFORMATION_ *)sam_alloc(sizeof(DOMAIN_PASSWORD_INFORMATION_));
            if (ep) { *ep = pol; *EffectivePasswordPolicy = ep; }
        }
        if (PasswordChangeFailureInfo) {
            auto *fi = (USER_PWD_CHANGE_FAILURE_INFORMATION_ *)sam_alloc(sizeof(USER_PWD_CHANGE_FAILURE_INFORMATION_));
            if (fi) { fi->ExtendedFailureReason = 1; *PasswordChangeFailureInfo = fi; }
        }
    }
    return status;
}

static WINAPI NTSTATUS tt_SamiChangePasswordUser(HANDLE UserHandle, BOOLEAN LmPresent, BYTE *OldLmEncryptedWithNewLm,
                                                 BYTE *NewLmEncryptedWithOldLm, BOOLEAN NtPresent,
                                                 BYTE *OldNtEncryptedWithNewNt, BYTE *NewNtEncryptedWithOldNt)
{
    if (LmPresent && ((!OldLmEncryptedWithNewLm || !tt_mem_readable(OldLmEncryptedWithNewLm, 16)) ||
                      (!NewLmEncryptedWithOldLm || !tt_mem_readable(NewLmEncryptedWithOldLm, 16))))
        return ST_INVALID_PARAMETER;
    if (NtPresent && ((!OldNtEncryptedWithNewNt || !tt_mem_readable(OldNtEncryptedWithNewNt, 16)) ||
                      (!NewNtEncryptedWithOldNt || !tt_mem_readable(NewNtEncryptedWithOldNt, 16))))
        return ST_INVALID_PARAMETER;
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, UserHandle, e) || e.kind != SAM_OBJ_USER || e.domain_idx >= st.domains.size())
        return ST_INVALID_HANDLE;
    if (!sam_has_access(e, 0x0040u /* USER_CHANGE_PASSWORD */)) return ST_ACCESS_DENIED;
    st.domains[e.domain_idx].modified_count++;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamiChangePasswordUser2(UNICODE_STRING *ServerName, UNICODE_STRING *UserName,
                                                  void *NewPasswordEncryptedWithOldNt, void *OldNtOwfPasswordEncryptedWithNewNt,
                                                  BOOLEAN LmPresent, void *NewPasswordEncryptedWithOldLm,
                                                  void *OldLmOwfPasswordEncryptedWithNewLm)
{
    std::u16string sname, uname;
    if (!probe_ustr(ServerName, sname, true) || !probe_ustr(UserName, uname, false) || uname.empty())
        return ST_INVALID_PARAMETER;
    if (!NewPasswordEncryptedWithOldNt || !tt_mem_readable(NewPasswordEncryptedWithOldNt, 16) ||
        !OldNtOwfPasswordEncryptedWithNewNt || !tt_mem_readable(OldNtOwfPasswordEncryptedWithNewNt, 16))
        return ST_INVALID_PARAMETER;
    if (LmPresent && ((!NewPasswordEncryptedWithOldLm || !tt_mem_readable(NewPasswordEncryptedWithOldLm, 16)) ||
                      (!OldLmOwfPasswordEncryptedWithNewLm || !tt_mem_readable(OldLmOwfPasswordEncryptedWithNewLm, 16))))
        return ST_INVALID_PARAMETER;
    if (!is_local_server_name(sname)) return ST_RPC_SERVER_UNAVAILABLE;

    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_seeded_locked();
    for (const auto &kv : st.domains[0].users) {
        if (u16_ieq(kv.second.name, uname)) return ST_SUCCESS;
    }
    return ST_NO_SUCH_USER;
}

static WINAPI NTSTATUS tt_SamiChangePasswordUser3(UNICODE_STRING *ServerName, UNICODE_STRING *UserName,
                                                  void *NewPasswordEncryptedWithOldNt, void *OldNtOwfPasswordEncryptedWithNewNt,
                                                  BOOLEAN LmPresent, void *NewPasswordEncryptedWithOldLm,
                                                  void *OldLmOwfPasswordEncryptedWithNewLm,
                                                  DOMAIN_PASSWORD_INFORMATION_ **EffectivePasswordPolicy,
                                                  USER_PWD_CHANGE_FAILURE_INFORMATION_ **PasswordChangeFailureInfo)
{
    if (EffectivePasswordPolicy && !tt_mem_writable(EffectivePasswordPolicy, sizeof(*EffectivePasswordPolicy)))
        return ST_INVALID_PARAMETER;
    if (PasswordChangeFailureInfo && !tt_mem_writable(PasswordChangeFailureInfo, sizeof(*PasswordChangeFailureInfo)))
        return ST_INVALID_PARAMETER;
    if (EffectivePasswordPolicy) *EffectivePasswordPolicy = nullptr;
    if (PasswordChangeFailureInfo) *PasswordChangeFailureInfo = nullptr;
    return tt_SamiChangePasswordUser2(ServerName, UserName, NewPasswordEncryptedWithOldNt,
                                      OldNtOwfPasswordEncryptedWithNewNt, LmPresent,
                                      NewPasswordEncryptedWithOldLm, OldLmOwfPasswordEncryptedWithNewLm);
}

static WINAPI NTSTATUS tt_SamiLmChangePasswordUser(HANDLE UserHandle, BOOLEAN LmPresent,
                                                   BYTE *NewLmEncryptedWithOldLm, BYTE *OldLmEncryptedWithNewLm)
{
    return tt_SamiChangePasswordUser(UserHandle, LmPresent, OldLmEncryptedWithNewLm,
                                     NewLmEncryptedWithOldLm, FALSE, nullptr, nullptr);
}

static std::u16string oem_to_u16(const std::string &s)
{
    if (s.empty() || s.size() > (size_t)INT_MAX) return {};
    int need = tt_mb_to_utf16(tt_oemcp, s.data(), (int)s.size(), nullptr, 0);
    if (need <= 0) return {};
    std::u16string out((size_t)need, u'\0');
    int got = tt_mb_to_utf16(tt_oemcp, s.data(), (int)s.size(), reinterpret_cast<WCHAR *>(&out[0]), need);
    if (got <= 0) return {};
    out.resize((size_t)got);
    return out;
}

static WINAPI NTSTATUS tt_SamiOemChangePasswordUser2(SAM_OEM_STRING_ *ServerName, SAM_OEM_STRING_ *UserName,
                                                     void *NewPasswordEncryptedWithOldLm, void *OldLmOwfPasswordEncryptedWithNewLm)
{
    std::string sname, uname;
    if (!probe_oem_str(ServerName, sname, true) || !probe_oem_str(UserName, uname, false) || uname.empty())
        return ST_INVALID_PARAMETER;
    if (!NewPasswordEncryptedWithOldLm || !tt_mem_readable(NewPasswordEncryptedWithOldLm, 16) ||
        !OldLmOwfPasswordEncryptedWithNewLm || !tt_mem_readable(OldLmOwfPasswordEncryptedWithNewLm, 16))
        return ST_INVALID_PARAMETER;
    if (!is_local_server_name(oem_to_u16(sname))) return ST_RPC_SERVER_UNAVAILABLE;

    std::u16string u16 = oem_to_u16(uname);
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_seeded_locked();
    for (const auto &kv : st.domains[0].users) {
        if (u16_ieq(kv.second.name, u16)) return ST_SUCCESS;
    }
    return ST_NO_SUCH_USER;
}

static WINAPI NTSTATUS tt_SamiChangeKeys(void)
{
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    st.ensure_seeded_locked();
    st.domains[0].modified_count++;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamiEncryptPasswords(void *Key, void *Data, ULONG Length)
{
    if (!Key || !tt_mem_readable(Key, 16)) return ST_INVALID_PARAMETER;
    if (Length == 0) return ST_SUCCESS;
    if (!Data || !tt_mem_writable(Data, Length)) return ST_INVALID_PARAMETER;
    BYTE k[16];
    memcpy(k, Key, 16);
    BYTE *b = (BYTE *)Data;
    for (ULONG i = 0; i < Length; i++) b[i] ^= k[i & 15u];
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamiGetBootKeyInformation(HANDLE ServerHandle, ULONG *BootKeyType)
{
    if (!BootKeyType || !tt_mem_writable(BootKeyType, sizeof(*BootKeyType))) return ST_INVALID_PARAMETER;
    *BootKeyType = 0;
    ULONG bk = 0;
    {
        auto &st = sam_state();
        tt::SysvScopedLock lk(st.mu);
        SamHandleEntry e;
        if (!lookup_handle_locked(st, ServerHandle, e) || e.kind != SAM_OBJ_SERVER)
            return ST_INVALID_HANDLE;
        bk = st.boot_key_type;
    }
    *BootKeyType = bk;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamiSetBootKeyInformation(HANDLE ServerHandle, ULONG BootKeyType,
                                                    void *OldKey, void *NewKey)
{
    (void)OldKey; (void)NewKey;
    if (BootKeyType > 3) return ST_INVALID_PARAMETER;
    auto &st = sam_state();
    tt::SysvScopedLock lk(st.mu);
    SamHandleEntry e;
    if (!lookup_handle_locked(st, ServerHandle, e) || e.kind != SAM_OBJ_SERVER)
        return ST_INVALID_HANDLE;
    if (!sam_has_access(e, 0x0004u /* SAM_SERVER_INITIALIZE */)) return ST_ACCESS_DENIED;
    st.boot_key_type = BootKeyType;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_SamiSetDSRMPassword(UNICODE_STRING *ServerName, ULONG UserId, UNICODE_STRING *ClearPassword)
{
    (void)UserId;
    std::u16string sname, pwd;
    tt_wipe_on_exit<std::u16string> wipe_pwd{pwd};
    if (!probe_ustr(ServerName, sname, true) || !probe_ustr(ClearPassword, pwd, false))
        return ST_INVALID_PARAMETER;
    if (!is_local_server_name(sname)) return ST_RPC_SERVER_UNAVAILABLE;
    /* Workstations are not Domain Controllers; DSRM password applies only to AD DCs. */
    return ST_ACCESS_DENIED;
}

static WINAPI NTSTATUS tt_SamiSetDSRMPasswordOWF(UNICODE_STRING *ServerName, ULONG UserId, BYTE *NtOwfPassword)
{
    (void)UserId;
    std::u16string sname;
    if (!probe_ustr(ServerName, sname, true)) return ST_INVALID_PARAMETER;
    if (!NtOwfPassword || !tt_mem_readable(NtOwfPassword, 16)) return ST_INVALID_PARAMETER;
    if (!is_local_server_name(sname)) return ST_RPC_SERVER_UNAVAILABLE;
    return ST_ACCESS_DENIED;
}

} /* namespace tt_samlib */

using namespace tt_samlib;

TT_EXPORTS("samlib", samlib_api,
    TT_X(SamAddMemberToAlias),
    TT_X(SamAddMemberToGroup),
    TT_X(SamAddMultipleMembersToAlias),
    TT_X(SamChangePasswordUser),
    TT_X(SamChangePasswordUser2),
    TT_X(SamChangePasswordUser3),
    TT_X(SamCloseHandle),
    TT_X(SamConnect),
    TT_X(SamConnectWithCreds),
    TT_X(SamCreateAliasInDomain),
    TT_X(SamCreateGroupInDomain),
    TT_X(SamCreateUser2InDomain),
    TT_X(SamCreateUserInDomain),
    TT_X(SamDeleteAlias),
    TT_X(SamDeleteGroup),
    TT_X(SamDeleteUser),
    TT_X(SamEnumerateAliasesInDomain),
    TT_X(SamEnumerateDomainsInSamServer),
    TT_X(SamEnumerateGroupsInDomain),
    TT_X(SamEnumerateUsersInDomain),
    TT_X(SamFreeMemory),
    TT_X(SamGetAliasMembership),
    TT_X(SamGetCompatibilityMode),
    TT_X(SamGetDisplayEnumerationIndex),
    TT_X(SamGetGroupsForUser),
    TT_X(SamGetMembersInAlias),
    TT_X(SamGetMembersInGroup),
    TT_X(SamLookupDomainInSamServer),
    TT_X(SamLookupIdsInDomain),
    TT_X(SamLookupNamesInDomain),
    TT_X(SamOpenAlias),
    TT_X(SamOpenDomain),
    TT_X(SamOpenGroup),
    TT_X(SamOpenUser),
    TT_X(SamQueryDisplayInformation),
    TT_X(SamQueryInformationAlias),
    TT_X(SamQueryInformationDomain),
    TT_X(SamQueryInformationGroup),
    TT_X(SamQueryInformationUser),
    TT_X(SamQuerySecurityObject),
    TT_X(SamRemoveMemberFromAlias),
    TT_X(SamRemoveMemberFromForeignDomain),
    TT_X(SamRemoveMemberFromGroup),
    TT_X(SamRemoveMultipleMembersFromAlias),
    TT_X(SamRidToSid),
    TT_X(SamSetInformationAlias),
    TT_X(SamSetInformationDomain),
    TT_X(SamSetInformationGroup),
    TT_X(SamSetInformationUser),
    TT_X(SamSetMemberAttributesOfGroup),
    TT_X(SamSetSecurityObject),
    TT_X(SamShutdownSamServer),
    TT_X(SamTestPrivateFunctionsDomain),
    TT_X(SamTestPrivateFunctionsUser),
    TT_X(SamiChangeKeys),
    TT_X(SamiChangePasswordUser),
    TT_X(SamiChangePasswordUser2),
    TT_X(SamiChangePasswordUser3),
    TT_X(SamiEncryptPasswords),
    TT_X(SamiGetBootKeyInformation),
    TT_X(SamiLmChangePasswordUser),
    TT_X(SamiOemChangePasswordUser2),
    TT_X(SamiSetBootKeyInformation),
    TT_X(SamiSetDSRMPassword),
    TT_X(SamiSetDSRMPasswordOWF))
