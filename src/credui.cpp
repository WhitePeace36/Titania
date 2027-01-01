/*
 * credui.dll: Credential UI, username parsing, authentication buffer packing/unpacking,
 * SSO credential persistence, and SSPI credential prompt APIs.
 */
#include "titania.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/wipe.h"
#include <climits>
#include <cstring>
#include <mutex>
#include <string>
#include <strings.h>
#include <unordered_map>
#include <vector>

extern "C" WINAPI void *tt_LocalFree(void *h);

namespace {

constexpr DWORD CRED_TYPE_GENERIC_              = 1u;
constexpr DWORD CRED_TYPE_DOMAIN_PASSWORD_      = 2u;
constexpr DWORD CRED_PERSIST_SESSION_           = 1u;
constexpr DWORD CRED_PERSIST_LOCAL_MACHINE_     = 2u;
constexpr DWORD CRED_PERSIST_ENTERPRISE_        = 3u;

constexpr DWORD CRED_PACK_PROTECTED_CREDENTIALS_ = 0x00000001u;
constexpr DWORD CRED_PACK_WOW_BUFFER_            = 0x00000002u;
constexpr DWORD CRED_PACK_GENERIC_CREDENTIALS_   = 0x00000004u;
constexpr DWORD CRED_PACK_ID_PROVIDER_           = 0x00000008u;
constexpr DWORD CRED_PACK_ALL_FLAGS_             = 0x0000000Fu;

constexpr DWORD ERR_NO_SUCH_PACKAGE_            = 1364u;
constexpr DWORD ERR_CANCELLED_                  = 1223u;
constexpr DWORD ERR_NOT_FOUND_                  = 1168u;
constexpr DWORD ERR_INVALID_ACCOUNT_NAME_       = 1315u;
constexpr DWORD ERR_BAD_USERNAME_               = 2202u;
constexpr DWORD ERR_INVALID_FLAGS_              = 1004u;

constexpr ULONG KERB_INTERACTIVE_LOGON_TYPE_    = 2u;
constexpr ULONG GENERIC_PACKED_CRED_TYPE_       = 0x54544743u; /* 'TTGC' for generic packed creds */

struct UNICODE_STRING_CRED32_ {
    USHORT Length;
    USHORT MaximumLength;
    uint32_t BufferOffset; /* offset from start of packed auth buffer */
};
static_assert(sizeof(UNICODE_STRING_CRED32_) == 8);

struct KERB_INTERACTIVE_LOGON_PACKED32_ {
    ULONG MessageType;
    UNICODE_STRING_CRED32_ LogonDomainName;
    UNICODE_STRING_CRED32_ UserName;
    UNICODE_STRING_CRED32_ Password;
};
static_assert(sizeof(KERB_INTERACTIVE_LOGON_PACKED32_) == 28);

struct alignas(8) UNICODE_STRING_CRED64_ {
    USHORT Length;
    USHORT MaximumLength;
    ULONG Pad;
    uint64_t BufferOffset; /* offset from start of packed auth buffer */
};
static_assert(sizeof(UNICODE_STRING_CRED64_) == 16);

struct alignas(8) KERB_INTERACTIVE_LOGON_PACKED64_ {
    ULONG MessageType;
    ULONG Pad;
    UNICODE_STRING_CRED64_ LogonDomainName;
    UNICODE_STRING_CRED64_ UserName;
    UNICODE_STRING_CRED64_ Password;
};
static_assert(sizeof(KERB_INTERACTIVE_LOGON_PACKED64_) == 56);

struct CREDENTIAL_W_MINI_ {
    DWORD      Flags;
    DWORD      Type;
    WCHAR     *TargetName;
    WCHAR     *Comment;
    DWORD      LastWrittenLo;
    DWORD      LastWrittenHi;
    DWORD      CredentialBlobSize;
    BYTE      *CredentialBlob;
    DWORD      Persist;
    DWORD      AttributeCount;
    void      *Attributes;
    WCHAR     *TargetAlias;
    WCHAR     *UserName;
};

struct CREDUI_INFO_W_ {
    DWORD        cbSize;
    HWND         hwndParent;
    const WCHAR *pszMessageText;
    const WCHAR *pszCaptionText;
    HANDLE       hbmBanner;
};

struct CREDUI_INFO_A_ {
    DWORD       cbSize;
    HWND        hwndParent;
    const char *pszMessageText;
    const char *pszCaptionText;
    HANDLE      hbmBanner;
};

struct PendingCred {
    std::u16string target;
    std::u16string username;
    std::u16string password;
    bool generic = false;

    void wipe()
    {
        if (!password.empty()) explicit_bzero(&password[0], password.size() * sizeof(char16_t));
        password.clear();
    }
};

struct SsoEntry {
    std::u16string username;
    std::u16string password;
    bool persisted = false;

    void wipe()
    {
        if (!password.empty()) explicit_bzero(&password[0], password.size() * sizeof(char16_t));
        password.clear();
    }
};

struct SspiCredUiEntry {
    uint64_t seq = 0;
    BYTE cred_type[16] = {};
    DWORD logon_lo = 0;
    LONG logon_hi = 0;
    ULONG auth_error = 0;
    std::u16string target;
    std::vector<BYTE> flat_data;

    void wipe()
    {
        if (!flat_data.empty()) explicit_bzero(flat_data.data(), flat_data.size());
        flat_data.clear();
    }
};

struct CredUiState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    bool controls_inited = false;
    std::vector<PendingCred> pending;
    std::unordered_map<std::string, SsoEntry> sso;
    uintptr_t next_sspi_handle = 0x53430001u;
    uint64_t next_sspi_seq = 1u;
    std::unordered_map<uintptr_t, SspiCredUiEntry> sspi_ctxs;

    ~CredUiState()
    {
        for (auto &p : pending) p.wipe();
        for (auto &kv : sso) kv.second.wipe();
        for (auto &kv : sspi_ctxs) kv.second.wipe();
    }
};

CredUiState *g_credui_state = nullptr;
static WINAPI __attribute__((noinline, cold)) CredUiState *credui_state_init_slow()
{
    static CredUiState s;
    __atomic_store_n(&g_credui_state, &s, __ATOMIC_RELEASE);
    return &s;
}
inline CredUiState &credui_state()
{
    CredUiState *s = __atomic_load_n(&g_credui_state, __ATOMIC_ACQUIRE);
    return __builtin_expect(s != nullptr, 1) ? *s : *credui_state_init_slow();
}

static bool read_guest_wstr(const WCHAR *p, std::u16string &out)
{
    return tt_peek_guest_wstr(p, out, true);
}

static bool read_guest_astr_u16(const char *p, std::u16string &out, size_t max_chars)
{
    (void)max_chars;
    out.clear();
    if (!p) return true;
    std::string s;
    tt_wipe_on_exit<std::string> wipe_s{s};
    if (!tt_peek_guest_astr(p, s, true) || s.size() > 0x7FFFFFFFu) return false;
    if (s.empty()) return true;
    int need = tt_acp_to_utf16(s.c_str(), (int)s.size(), nullptr, 0);
    if (need > 0) {
        if (!tt::try_str_reset_resize(out, (size_t)need)) return false;
        int got = tt_acp_to_utf16(s.c_str(), (int)s.size(), (WCHAR *)out.data(), need);
        if (got > 0 && (size_t)got <= out.size()) out.resize((size_t)got);
        else { tt_wipe(out); out.clear(); return false; }
    }
    return true;
}

static std::string u16_to_upper_key(const std::u16string &s)
{
    std::string k;
    k.reserve(s.size());
    for (char16_t ch : s) {
        if (ch < 128) {
            char c = (char)ch;
            if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
            k.push_back(c);
        } else {
            char buf[8];
            snprintf(buf, sizeof(buf), "\\u%04x", (unsigned)ch);
            k += buf;
        }
    }
    return k;
}

static bool ieq_w(const std::u16string &a, const char *ascii)
{
    size_t n = strlen(ascii);
    if (a.size() != n) return false;
    for (size_t i = 0; i < n; i++) {
        char16_t c = a[i];
        if (c >= 'A' && c <= 'Z') c = (char16_t)(c - 'A' + 'a');
        char b = ascii[i];
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (c != (char16_t)(unsigned char)b) return false;
    }
    return true;
}

/* Persist credential into advapi32 CredMan if available */
static DWORD save_to_credman(const std::u16string &target, const std::u16string &user,
                             const std::u16string &pass, bool generic, bool persist)
{
    using cred_write_fn = BOOL (WINAPI *)(CREDENTIAL_W_MINI_ *, DWORD);
    static void *s_cred_write = nullptr;
    auto pCredWrite = (cred_write_fn)tt_cached_builtin(&s_cred_write, "advapi32", "CredWriteW");
    if (!pCredWrite) return ERROR_SUCCESS;

    std::vector<WCHAR> tbuf(target.begin(), target.end()); tbuf.push_back(0);
    std::vector<WCHAR> ubuf(user.begin(), user.end());     ubuf.push_back(0);
    std::vector<WCHAR> pbuf(pass.begin(), pass.end());

    CREDENTIAL_W_MINI_ c{};
    c.Type = generic ? CRED_TYPE_GENERIC_ : CRED_TYPE_DOMAIN_PASSWORD_;
    c.TargetName = tbuf.data();
    c.UserName = ubuf.data();
    c.CredentialBlobSize = (DWORD)(pbuf.size() * sizeof(WCHAR));
    c.CredentialBlob = pbuf.empty() ? nullptr : (BYTE *)pbuf.data();
    c.Persist = persist ? CRED_PERSIST_LOCAL_MACHINE_ : CRED_PERSIST_SESSION_;

    BOOL ok = pCredWrite(&c, 0);
    DWORD err = ok ? ERROR_SUCCESS : tt_get_last_error();
    if (!pbuf.empty()) explicit_bzero(pbuf.data(), pbuf.size() * sizeof(WCHAR));
    return err;
}

static std::u16string sso_target_name(const std::u16string &realm)
{
    std::u16string t = u"SSO_";
    t += realm;
    return t;
}

static DWORD parse_username_core(const std::u16string &input, std::u16string &user_out, std::u16string &dom_out)
{
    user_out.clear();
    dom_out.clear();
    if (input.empty()) return ERR_INVALID_ACCOUNT_NAME_;
    size_t slash = input.find(u'\\');
    if (slash != std::u16string::npos) {
        if (slash == 0 || slash + 1 >= input.size()) return ERR_INVALID_ACCOUNT_NAME_;
        dom_out = input.substr(0, slash);
        user_out = input.substr(slash + 1);
        if (dom_out.find(u':') != std::u16string::npos) return ERR_INVALID_ACCOUNT_NAME_;
        return ERROR_SUCCESS;
    }
    size_t at = input.rfind(u'@');
    if (at != std::u16string::npos) {
        if (at == 0 || at + 1 >= input.size()) return ERR_INVALID_ACCOUNT_NAME_;
        user_out = input.substr(0, at);
        dom_out = input.substr(at + 1);
        return ERROR_SUCCESS;
    }
    user_out = input;
    return ERROR_SUCCESS;
}

} // anonymous namespace

static WINAPI DWORD tt_CredUIParseUserNameW(const WCHAR *pszUserName, WCHAR *pszUser, ULONG ulMaxUserChars,
                                            WCHAR *pszDomain, ULONG ulMaxDomainChars)
{
    if (!pszUserName || !pszUser || !ulMaxUserChars || !pszDomain || !ulMaxDomainChars)
        return ERROR_INVALID_PARAMETER;

    std::u16string input;
    if (!read_guest_wstr(pszUserName, input)) return ERROR_INVALID_PARAMETER;

    std::u16string user, dom;
    DWORD rc = parse_username_core(input, user, dom);
    if (rc != ERROR_SUCCESS) {
        tt_set_last_error(input.empty() ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS);
        return rc;
    }

    if (user.size() >= ulMaxUserChars || dom.size() >= ulMaxDomainChars)
        return ERROR_INSUFFICIENT_BUFFER;

    size_t ubytes = 0, dbytes = 0;
    if (!tt::checked_mul(user.size() + 1, sizeof(WCHAR), &ubytes) ||
        !tt::checked_mul(dom.size() + 1, sizeof(WCHAR), &dbytes) ||
        !tt_mem_writable(pszUser, ubytes) || !tt_mem_writable(pszDomain, dbytes))
        return ERROR_INVALID_PARAMETER;

    if (!user.empty()) memcpy(pszUser, user.data(), user.size() * sizeof(WCHAR));
    pszUser[user.size()] = 0;
    if (!dom.empty()) memcpy(pszDomain, dom.data(), dom.size() * sizeof(WCHAR));
    pszDomain[dom.size()] = 0;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_CredUIParseUserNameA(const char *pszUserName, char *pszUser, ULONG ulMaxUserChars,
                                            char *pszDomain, ULONG ulMaxDomainChars)
{
    if (!pszUserName || !pszUser || !ulMaxUserChars || !pszDomain || !ulMaxDomainChars)
        return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(pszUser, ulMaxUserChars) || !tt_mem_writable(pszDomain, ulMaxDomainChars))
        return ERROR_INVALID_PARAMETER;

    std::u16string input;
    if (!read_guest_astr_u16(pszUserName, input, 1024)) return ERROR_INVALID_PARAMETER;

    std::u16string user, dom;
    DWORD rc = parse_username_core(input, user, dom);
    if (rc != ERROR_SUCCESS) return rc;

    int un = user.empty() ? 0 : tt_utf16_to_acp((const WCHAR *)user.data(), (int)user.size(), nullptr, 0);
    int dn = dom.empty() ? 0 : tt_utf16_to_acp((const WCHAR *)dom.data(), (int)dom.size(), nullptr, 0);
    if (un < 0 || dn < 0) return ERROR_INVALID_PARAMETER;
    if ((ULONG)un >= ulMaxUserChars || (ULONG)dn >= ulMaxDomainChars)
        return ERROR_INSUFFICIENT_BUFFER;

    if (un > 0) tt_utf16_to_acp((const WCHAR *)user.data(), (int)user.size(), pszUser, un);
    pszUser[un] = '\0';
    if (dn > 0) tt_utf16_to_acp((const WCHAR *)dom.data(), (int)dom.size(), pszDomain, dn);
    pszDomain[dn] = '\0';
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_CredPackAuthenticationBufferW(DWORD dwFlags, WCHAR *pszUserName, WCHAR *pszPassword,
                                                    BYTE *pPackedCredentials, DWORD *pcbPackedCredentials)
{
    if (!pcbPackedCredentials || !tt_mem_writable(pcbPackedCredentials, sizeof(*pcbPackedCredentials))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!pszUserName) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string raw_user, pass;
    if (!read_guest_wstr(pszUserName, raw_user) || !read_guest_wstr(pszPassword, pass)) {
        if (!pass.empty()) explicit_bzero(&pass[0], pass.size() * sizeof(char16_t));
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::u16string dom, user;
    size_t slash = raw_user.find(u'\\');
    if (slash != std::u16string::npos) {
        dom = raw_user.substr(0, slash);
        user = raw_user.substr(slash + 1);
    } else {
        user = raw_user;
    }

    size_t dom_b = dom.size() * sizeof(WCHAR);
    size_t usr_b = user.size() * sizeof(WCHAR);
    size_t pwd_b = pass.size() * sizeof(WCHAR);
    if (dom_b > 0xFFFEu || usr_b > 0xFFFEu || pwd_b > 0xFFFEu) {
        if (!pass.empty()) explicit_bzero(&pass[0], pass.size() * sizeof(char16_t));
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    const bool use_wow32 = !TT_64 || (dwFlags & CRED_PACK_WOW_BUFFER_) != 0;
    size_t off_dom = use_wow32 ? sizeof(KERB_INTERACTIVE_LOGON_PACKED32_) : sizeof(KERB_INTERACTIVE_LOGON_PACKED64_);
    size_t off_usr = 0, off_pwd = 0, total = 0;
    if (!tt::checked_add(off_dom, dom_b + sizeof(WCHAR), &off_usr) ||
        !tt::checked_add(off_usr, usr_b + sizeof(WCHAR), &off_pwd) ||
        !tt::checked_add(off_pwd, pwd_b + sizeof(WCHAR), &total) ||
        total > 0x7FFFFFFFu) {
        if (!pass.empty()) explicit_bzero(&pass[0], pass.size() * sizeof(char16_t));
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    if (!pPackedCredentials || *pcbPackedCredentials < (DWORD)total) {
        *pcbPackedCredentials = (DWORD)total;
        if (!pass.empty()) explicit_bzero(&pass[0], pass.size() * sizeof(char16_t));
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (dwFlags & ~CRED_PACK_ALL_FLAGS_) {
        if (!pass.empty()) explicit_bzero(&pass[0], pass.size() * sizeof(char16_t));
        tt_set_last_error(ERR_INVALID_FLAGS_);
        return FALSE;
    }
    if (!tt_mem_writable(pPackedCredentials, total)) {
        if (!pass.empty()) explicit_bzero(&pass[0], pass.size() * sizeof(char16_t));
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    memset(pPackedCredentials, 0, total);
    ULONG msg_type = (dwFlags & CRED_PACK_GENERIC_CREDENTIALS_) ? GENERIC_PACKED_CRED_TYPE_ : KERB_INTERACTIVE_LOGON_TYPE_;
    if (use_wow32) {
        KERB_INTERACTIVE_LOGON_PACKED32_ hdr{};
        hdr.MessageType = msg_type;
        hdr.LogonDomainName = { (USHORT)dom_b, (USHORT)(dom_b + sizeof(WCHAR)), (uint32_t)off_dom };
        hdr.UserName        = { (USHORT)usr_b, (USHORT)(usr_b + sizeof(WCHAR)), (uint32_t)off_usr };
        hdr.Password        = { (USHORT)pwd_b, (USHORT)(pwd_b + sizeof(WCHAR)), (uint32_t)off_pwd };
        memcpy(pPackedCredentials, &hdr, sizeof(hdr));
    } else {
        KERB_INTERACTIVE_LOGON_PACKED64_ hdr{};
        hdr.MessageType = msg_type;
        hdr.LogonDomainName = { (USHORT)dom_b, (USHORT)(dom_b + sizeof(WCHAR)), 0, (uint64_t)off_dom };
        hdr.UserName        = { (USHORT)usr_b, (USHORT)(usr_b + sizeof(WCHAR)), 0, (uint64_t)off_usr };
        hdr.Password        = { (USHORT)pwd_b, (USHORT)(pwd_b + sizeof(WCHAR)), 0, (uint64_t)off_pwd };
        memcpy(pPackedCredentials, &hdr, sizeof(hdr));
    }
    if (dom_b) memcpy(pPackedCredentials + off_dom, dom.data(), dom_b);
    if (usr_b) memcpy(pPackedCredentials + off_usr, user.data(), usr_b);
    if (pwd_b) memcpy(pPackedCredentials + off_pwd, pass.data(), pwd_b);

    if (!pass.empty()) explicit_bzero(&pass[0], pass.size() * sizeof(char16_t));
    *pcbPackedCredentials = (DWORD)total;
    tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
    return TRUE;
}

static bool extract_packed_u16(const BYTE *buf, size_t cb, size_t hdr_sz, USHORT len, uint64_t off, std::u16string &out)
{
    out.clear();
    if (len == 0) return true;
    if ((len & 1u) != 0) return false;
    size_t end = 0;
    uintptr_t ptr = 0;
    if (off < hdr_sz || off > cb ||
        !tt::checked_add((size_t)off, (size_t)len, &end) ||
        end > cb ||
        !tt::checked_add((uintptr_t)buf, (size_t)off, &ptr) ||
        !tt_mem_readable((const void *)ptr, len))
        return false;
    out.resize(len / sizeof(WCHAR));
    memcpy(&out[0], (const void *)ptr, len);
    return true;
}

static WINAPI BOOL tt_CredUnPackAuthenticationBufferW(DWORD dwFlags, void *pAuthBuffer, DWORD cbAuthBuffer,
                                                      WCHAR *pszUserName, DWORD *pcchMaxUserName,
                                                      WCHAR *pszDomainName, DWORD *pcchMaxDomainName,
                                                      WCHAR *pszPassword, DWORD *pcchMaxPassword)
{
    const bool use_wow32 = !TT_64 || (dwFlags & CRED_PACK_WOW_BUFFER_) != 0;
    const size_t hdr_sz = use_wow32 ? sizeof(KERB_INTERACTIVE_LOGON_PACKED32_) : sizeof(KERB_INTERACTIVE_LOGON_PACKED64_);
    if (!pAuthBuffer || cbAuthBuffer < hdr_sz ||
        !tt_mem_readable(pAuthBuffer, hdr_sz)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!pcchMaxUserName || !tt_mem_writable(pcchMaxUserName, sizeof(*pcchMaxUserName))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pcchMaxDomainName && !tt_mem_writable(pcchMaxDomainName, sizeof(*pcchMaxDomainName))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pcchMaxPassword && !tt_mem_writable(pcchMaxPassword, sizeof(*pcchMaxPassword))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    ULONG msg_type = 0;
    USHORT dom_len = 0, usr_len = 0, pwd_len = 0;
    uint64_t dom_off = 0, usr_off = 0, pwd_off = 0;
    if (use_wow32) {
        KERB_INTERACTIVE_LOGON_PACKED32_ hdr{};
        memcpy(&hdr, pAuthBuffer, sizeof(hdr));
        msg_type = hdr.MessageType;
        dom_len = hdr.LogonDomainName.Length; dom_off = hdr.LogonDomainName.BufferOffset;
        usr_len = hdr.UserName.Length;        usr_off = hdr.UserName.BufferOffset;
        pwd_len = hdr.Password.Length;        pwd_off = hdr.Password.BufferOffset;
    } else {
        KERB_INTERACTIVE_LOGON_PACKED64_ hdr{};
        memcpy(&hdr, pAuthBuffer, sizeof(hdr));
        msg_type = hdr.MessageType;
        dom_len = hdr.LogonDomainName.Length; dom_off = hdr.LogonDomainName.BufferOffset;
        usr_len = hdr.UserName.Length;        usr_off = hdr.UserName.BufferOffset;
        pwd_len = hdr.Password.Length;        pwd_off = hdr.Password.BufferOffset;
    }
    if (msg_type != 0 &&
        msg_type != KERB_INTERACTIVE_LOGON_TYPE_ &&
        msg_type != GENERIC_PACKED_CRED_TYPE_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    const BYTE *bytes = (const BYTE *)pAuthBuffer;
    std::u16string dom, usr, pwd;
    if (!extract_packed_u16(bytes, cbAuthBuffer, hdr_sz, dom_len, dom_off, dom) ||
        !extract_packed_u16(bytes, cbAuthBuffer, hdr_sz, usr_len, usr_off, usr) ||
        !extract_packed_u16(bytes, cbAuthBuffer, hdr_sz, pwd_len, pwd_off, pwd)) {
        if (!pwd.empty()) explicit_bzero(&pwd[0], pwd.size() * sizeof(char16_t));
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    /* Windows Vista+ CredUnPackAuthenticationBuffer returns "DOMAIN\User" in pszUserName and "" in pszDomainName */
    std::u16string out_user = dom.empty() ? usr : (dom + u"\\" + usr);

    DWORD need_u = (DWORD)(out_user.size() + 1);
    DWORD need_d = 1;
    DWORD need_p = (DWORD)(pwd.size() + 1);

    bool small = false;
    if (!pszUserName || *pcchMaxUserName < need_u) small = true;
    if (pcchMaxDomainName && (!pszDomainName || *pcchMaxDomainName < need_d)) small = true;
    if (pcchMaxPassword && (!pszPassword || *pcchMaxPassword < need_p)) small = true;

    if (small) {
        *pcchMaxUserName = need_u;
        if (pcchMaxDomainName) *pcchMaxDomainName = need_d;
        if (pcchMaxPassword) *pcchMaxPassword = need_p;
        if (!pwd.empty()) explicit_bzero(&pwd[0], pwd.size() * sizeof(char16_t));
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }

    size_t ubytes = 0, dbytes = 0, pbytes = 0;
    if (!tt::checked_mul((size_t)need_u, sizeof(WCHAR), &ubytes) || !tt_mem_writable(pszUserName, ubytes) ||
        (pcchMaxDomainName && (!tt::checked_mul((size_t)need_d, sizeof(WCHAR), &dbytes) || !tt_mem_writable(pszDomainName, dbytes))) ||
        (pcchMaxPassword && (!tt::checked_mul((size_t)need_p, sizeof(WCHAR), &pbytes) || !tt_mem_writable(pszPassword, pbytes)))) {
        if (!pwd.empty()) explicit_bzero(&pwd[0], pwd.size() * sizeof(char16_t));
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    if (!out_user.empty()) memcpy(pszUserName, out_user.data(), out_user.size() * sizeof(WCHAR));
    pszUserName[out_user.size()] = 0;
    *pcchMaxUserName = need_u;

    if (pcchMaxDomainName) {
        pszDomainName[0] = 0;
        *pcchMaxDomainName = 1;
    }
    if (pcchMaxPassword) {
        if (!pwd.empty()) memcpy(pszPassword, pwd.data(), pwd.size() * sizeof(WCHAR));
        pszPassword[pwd.size()] = 0;
        *pcchMaxPassword = need_p;
    }

    if (!pwd.empty()) explicit_bzero(&pwd[0], pwd.size() * sizeof(char16_t));
    return TRUE;
}

static WINAPI DWORD tt_CredUIConfirmCredentialsW(const WCHAR *pszTargetName, BOOL bConfirm)
{
    if (!pszTargetName) return ERROR_INVALID_PARAMETER;
    std::u16string target;
    if (!read_guest_wstr(pszTargetName, target) || target.empty())
        return ERR_NOT_FOUND_;

    PendingCred found;
    bool has = false;
    {
        auto &st = credui_state();
        tt::ScopedLock lk(st.mu);
        for (auto it = st.pending.begin(); it != st.pending.end(); ++it) {
            if (it->target == target) {
                found = std::move(*it);
                st.pending.erase(it);
                has = true;
                break;
            }
        }
    }
    if (!has) return ERR_NOT_FOUND_;
    DWORD rc = ERROR_SUCCESS;
    if (bConfirm) rc = save_to_credman(found.target, found.username, found.password, found.generic, true);
    found.wipe();
    return rc;
}

static WINAPI DWORD tt_CredUIConfirmCredentialsA(const char *pszTargetName, BOOL bConfirm)
{
    if (!pszTargetName) return ERROR_INVALID_PARAMETER;
    std::u16string target;
    if (!read_guest_astr_u16(pszTargetName, target, 1024) || target.empty())
        return ERROR_INVALID_PARAMETER;
    std::vector<WCHAR> tw(target.begin(), target.end());
    tw.push_back(0);
    return tt_CredUIConfirmCredentialsW(tw.data(), bConfirm);
}

static WINAPI DWORD tt_CredUIStoreSSOCredW(const WCHAR *pszRealm, const WCHAR *pszUsername,
                                           const WCHAR *pszPassword, BOOL bPersist)
{
    if (!pszRealm && !pszUsername && !pszPassword) return 31u /* ERROR_GEN_FAILURE */;
    std::u16string realm, user, pass;
    if (!read_guest_wstr(pszRealm, realm) ||
        !read_guest_wstr(pszUsername, user) ||
        !read_guest_wstr(pszPassword, pass)) {
        if (!pass.empty()) explicit_bzero(&pass[0], pass.size() * sizeof(char16_t));
        return ERROR_INVALID_PARAMETER;
    }
    if (user.empty()) {
        if (!pass.empty()) explicit_bzero(&pass[0], pass.size() * sizeof(char16_t));
        return (!bPersist && realm.empty()) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
    }
    if (realm.find(u':') != std::u16string::npos || user.find(u':') != std::u16string::npos) {
        if (!pass.empty()) explicit_bzero(&pass[0], pass.size() * sizeof(char16_t));
        tt_set_last_error(ERR_BAD_USERNAME_);
        return 31u /* ERROR_GEN_FAILURE */;
    }
    std::string key = u16_to_upper_key(realm);
    DWORD cm_err = save_to_credman(sso_target_name(realm), user, pass, true, bPersist != FALSE);
    if (!bPersist || !cm_err) {   /* a call that fails changes nothing; without bPersist the credential is for this session */
        SsoEntry e;
        if (!tt::try_str_reserve(e.username, user.size()) ||
            !tt::try_str_reserve(e.password, pass.size())) {
            if (!pass.empty()) explicit_bzero(&pass[0], pass.size() * sizeof(char16_t));
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        e.username = user;
        e.password = pass;
        e.persisted = bPersist != FALSE;
        auto &st = credui_state();
        tt::ScopedLock lk(st.mu);
        auto it = st.sso.find(key);
        if (it != st.sso.end()) {
            it->second.wipe();
            it->second = std::move(e);
        } else {
            if (!tt::try_hash_insert_probe(st.sso)) {
                lk.unlock();
                e.wipe();
                if (!pass.empty()) explicit_bzero(&pass[0], pass.size() * sizeof(char16_t));
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            st.sso.emplace(std::move(key), std::move(e));
        }
    }
    if (!pass.empty()) explicit_bzero(&pass[0], pass.size() * sizeof(char16_t));
    return bPersist ? cm_err : ERROR_SUCCESS;
}

static WINAPI DWORD tt_CredUIStoreSSOCredA(const char *pszRealm, const char *pszUsername,
                                           const char *pszPassword, BOOL bPersist)
{
    std::u16string realm, user, pass;
    if (!read_guest_astr_u16(pszRealm, realm, 512) ||
        !read_guest_astr_u16(pszUsername, user, 512) ||
        !read_guest_astr_u16(pszPassword, pass, 512)) {
        if (!pass.empty()) explicit_bzero(&pass[0], pass.size() * sizeof(char16_t));
        return ERROR_INVALID_PARAMETER;
    }
    std::vector<WCHAR> rw(realm.begin(), realm.end()); rw.push_back(0);
    std::vector<WCHAR> uw(user.begin(), user.end());   uw.push_back(0);
    std::vector<WCHAR> pw(pass.begin(), pass.end());   pw.push_back(0);
    if (!pass.empty()) explicit_bzero(&pass[0], pass.size() * sizeof(char16_t));
    DWORD rc = tt_CredUIStoreSSOCredW(pszRealm ? rw.data() : nullptr,
                                      pszUsername ? uw.data() : nullptr,
                                      pszPassword ? pw.data() : nullptr, bPersist);
    explicit_bzero(pw.data(), pw.size() * sizeof(WCHAR));
    return rc;
}

static WINAPI DWORD tt_CredUIReadSSOCredW(const WCHAR *pszRealm, WCHAR **ppszUsername)
{
    std::u16string realm;
    if (pszRealm) {
        if (!read_guest_wstr(pszRealm, realm) || realm.empty()) return ERROR_INVALID_PARAMETER;
    }
    std::u16string found;
    {
        auto &st = credui_state();
        tt::ScopedLock lk(st.mu);
        auto it = st.sso.find(u16_to_upper_key(realm));
        if (it == st.sso.end()) {
            if (!realm.empty()) tt_set_last_error(ERR_NOT_FOUND_);
            return ERR_NOT_FOUND_;
        }
        found = it->second.username;
    }
    if (!ppszUsername || !tt_mem_writable(ppszUsername, sizeof(*ppszUsername)))
        return ERROR_INVALID_PARAMETER;
    *ppszUsername = nullptr;
    size_t bytes = 0;
    if (!tt::checked_mul(found.size() + 1, sizeof(WCHAR), &bytes)) return ERROR_NOT_ENOUGH_MEMORY;
    WCHAR *out = (WCHAR *)tt_local_alloc(bytes, true);
    if (!out) return ERROR_NOT_ENOUGH_MEMORY;
    if (!found.empty()) memcpy(out, found.data(), found.size() * sizeof(WCHAR));
    out[found.size()] = 0;
    if (!tt_poke(ppszUsername, out)) {
        tt_LocalFree(out);
        return 998 /* ERROR_NOACCESS */;
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_CredUIReadSSOCredA(const char *pszRealm, char **ppszUsername)
{
    std::u16string realm;
    if (pszRealm) {
        if (!read_guest_astr_u16(pszRealm, realm, 512) || realm.empty()) return ERROR_INVALID_PARAMETER;
    }
    std::u16string found;
    {
        auto &st = credui_state();
        tt::ScopedLock lk(st.mu);
        auto it = st.sso.find(u16_to_upper_key(realm));
        if (it == st.sso.end()) {
            if (!realm.empty()) tt_set_last_error(ERR_NOT_FOUND_);
            return ERR_NOT_FOUND_;
        }
        found = it->second.username;
    }
    if (!ppszUsername || !tt_mem_writable(ppszUsername, sizeof(*ppszUsername)))
        return ERROR_INVALID_PARAMETER;
    *ppszUsername = nullptr;
    int need = found.empty() ? 1 : tt_utf16_to_acp((const WCHAR *)found.data(), (int)found.size(), nullptr, 0) + 1;
    if (need <= 0) need = 1;
    char *out = (char *)tt_local_alloc((size_t)need, true);
    if (!out) return ERROR_NOT_ENOUGH_MEMORY;
    if (!found.empty()) {
        int got = tt_utf16_to_acp((const WCHAR *)found.data(), (int)found.size(), out, need - 1);
        if (got >= 0) out[got] = '\0';
    }
    if (!tt_poke(ppszUsername, out)) {
        tt_LocalFree(out);
        return 998 /* ERROR_NOACCESS */;
    }
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_CredUIInitControls(void)
{
    auto &st = credui_state();
    tt::ScopedLock lk(st.mu);
    st.controls_inited = true;
    return TRUE;
}

static WINAPI DWORD tt_CredUIPromptForCredentialsW(CREDUI_INFO_W_ *pUiInfo, const WCHAR *pszTargetName,
                                                   void *pContext, DWORD dwAuthError,
                                                   WCHAR *pszUserName, ULONG ulUserNameBufferSize,
                                                   WCHAR *pszPassword, ULONG ulPasswordBufferSize,
                                                   BOOL *pfSave, DWORD dwFlags)
{
    (void)pContext; (void)dwAuthError;
    if ((dwFlags & 0x80u /* CREDUI_FLAGS_ALWAYS_SHOW_UI */) && !(dwFlags & 0x40000u /* CREDUI_FLAGS_GENERIC_CREDENTIALS */))
        return 1004 /* ERROR_INVALID_FLAGS */;
    if ((dwFlags & 0x40u /* CREDUI_FLAGS_SHOW_SAVE_CHECK_BOX */) && !pfSave)
        return ERROR_INVALID_PARAMETER;
    if (pUiInfo) {
        if (!tt_mem_readable(pUiInfo, sizeof(CREDUI_INFO_W_)) || pUiInfo->cbSize < sizeof(CREDUI_INFO_W_))
            return ERROR_INVALID_PARAMETER;
    }
    if (!pszTargetName || !pszUserName || !ulUserNameBufferSize || !pszPassword || !ulPasswordBufferSize)
        return ERROR_INVALID_PARAMETER;
    size_t ubytes = 0, pbytes = 0;
    if (!tt::checked_mul((size_t)ulUserNameBufferSize, sizeof(WCHAR), &ubytes) ||
        !tt::checked_mul((size_t)ulPasswordBufferSize, sizeof(WCHAR), &pbytes) ||
        !tt_mem_writable(pszUserName, ubytes) || !tt_mem_writable(pszPassword, pbytes))
        return ERROR_INVALID_PARAMETER;
    std::u16string target;
    if (!read_guest_wstr(pszTargetName, target) || target.empty())
        return ERROR_INVALID_PARAMETER;
    if (pfSave && !tt_mem_writable(pfSave, sizeof(*pfSave))) return ERROR_INVALID_PARAMETER;
    if (pfSave) *pfSave = FALSE;
    return ERR_CANCELLED_;
}

static WINAPI DWORD tt_CredUIPromptForCredentialsA(CREDUI_INFO_A_ *pUiInfo, const char *pszTargetName,
                                                   void *pContext, DWORD dwAuthError,
                                                   char *pszUserName, ULONG ulUserNameBufferSize,
                                                   char *pszPassword, ULONG ulPasswordBufferSize,
                                                   BOOL *pfSave, DWORD dwFlags)
{
    (void)pContext; (void)dwAuthError;
    if ((dwFlags & 0x80u /* CREDUI_FLAGS_ALWAYS_SHOW_UI */) && !(dwFlags & 0x40000u /* CREDUI_FLAGS_GENERIC_CREDENTIALS */))
        return 1004 /* ERROR_INVALID_FLAGS */;
    if ((dwFlags & 0x40u /* CREDUI_FLAGS_SHOW_SAVE_CHECK_BOX */) && !pfSave)
        return ERROR_INVALID_PARAMETER;
    if (pUiInfo) {
        if (!tt_mem_readable(pUiInfo, sizeof(CREDUI_INFO_A_)) || pUiInfo->cbSize < sizeof(CREDUI_INFO_A_))
            return ERROR_INVALID_PARAMETER;
    }
    if (!pszTargetName || !pszUserName || !ulUserNameBufferSize || !pszPassword || !ulPasswordBufferSize)
        return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(pszUserName, ulUserNameBufferSize) || !tt_mem_writable(pszPassword, ulPasswordBufferSize))
        return ERROR_INVALID_PARAMETER;
    std::u16string target;
    if (!read_guest_astr_u16(pszTargetName, target, 1024) || target.empty())
        return ERROR_INVALID_PARAMETER;
    if (pfSave && !tt_mem_writable(pfSave, sizeof(*pfSave))) return ERROR_INVALID_PARAMETER;
    if (pfSave) *pfSave = FALSE;
    return ERR_CANCELLED_;
}

static WINAPI DWORD tt_CredUICmdLinePromptForCredentialsW(const WCHAR *pszTargetName, void *pContext,
                                                          DWORD dwAuthError, WCHAR *pszUserName,
                                                          ULONG ulUserNameBufferSize, WCHAR *pszPassword,
                                                          ULONG ulPasswordBufferSize, BOOL *pfSave, DWORD dwFlags)
{
    (void)pContext; (void)dwAuthError; (void)dwFlags;
    if (!pszTargetName || !pszUserName || !ulUserNameBufferSize || !pszPassword || !ulPasswordBufferSize)
        return ERROR_INVALID_PARAMETER;
    size_t ubytes = 0, pbytes = 0;
    if (!tt::checked_mul((size_t)ulUserNameBufferSize, sizeof(WCHAR), &ubytes) ||
        !tt::checked_mul((size_t)ulPasswordBufferSize, sizeof(WCHAR), &pbytes) ||
        !tt_mem_writable(pszUserName, ubytes) || !tt_mem_writable(pszPassword, pbytes))
        return ERROR_INVALID_PARAMETER;
    std::u16string target;
    if (!read_guest_wstr(pszTargetName, target) || target.empty())
        return ERROR_INVALID_PARAMETER;
    if (pfSave && !tt_mem_writable(pfSave, sizeof(*pfSave))) return ERROR_INVALID_PARAMETER;
    if (pfSave) *pfSave = FALSE;
    return ERR_CANCELLED_;
}

static WINAPI DWORD tt_CredUICmdLinePromptForCredentialsA(const char *pszTargetName, void *pContext,
                                                          DWORD dwAuthError, char *pszUserName,
                                                          ULONG ulUserNameBufferSize, char *pszPassword,
                                                          ULONG ulPasswordBufferSize, BOOL *pfSave, DWORD dwFlags)
{
    (void)pContext; (void)dwAuthError; (void)dwFlags;
    if (!pszTargetName || !pszUserName || !ulUserNameBufferSize || !pszPassword || !ulPasswordBufferSize)
        return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(pszUserName, ulUserNameBufferSize) || !tt_mem_writable(pszPassword, ulPasswordBufferSize))
        return ERROR_INVALID_PARAMETER;
    std::u16string target;
    if (!read_guest_astr_u16(pszTargetName, target, 1024) || target.empty())
        return ERROR_INVALID_PARAMETER;
    if (pfSave && !tt_mem_writable(pfSave, sizeof(*pfSave))) return ERROR_INVALID_PARAMETER;
    if (pfSave) *pfSave = FALSE;
    return ERR_CANCELLED_;
}

static WINAPI DWORD tt_CredUIPromptForWindowsCredentialsW(CREDUI_INFO_W_ *pUiInfo, DWORD dwAuthError,
                                                          ULONG *pulAuthPackage, const void *pvInAuthBuffer,
                                                          ULONG ulInAuthBufferSize, void **ppvOutAuthBuffer,
                                                          ULONG *pulOutAuthBufferSize, BOOL *pfSave, DWORD dwFlags)
{
    (void)dwAuthError; (void)dwFlags;
    if (pUiInfo) {
        if (!tt_mem_readable(pUiInfo, sizeof(CREDUI_INFO_W_)) || pUiInfo->cbSize < sizeof(CREDUI_INFO_W_))
            return ERROR_INVALID_PARAMETER;
    }
    if (!pulAuthPackage || !tt_mem_writable(pulAuthPackage, sizeof(*pulAuthPackage)))
        return ERROR_INVALID_PARAMETER;
    if (!ppvOutAuthBuffer || !tt_mem_writable(ppvOutAuthBuffer, sizeof(*ppvOutAuthBuffer)) ||
        !pulOutAuthBufferSize || !tt_mem_writable(pulOutAuthBufferSize, sizeof(*pulOutAuthBufferSize)))
        return ERROR_INVALID_PARAMETER;
    if (ulInAuthBufferSize && (!pvInAuthBuffer || !tt_mem_readable(pvInAuthBuffer, ulInAuthBufferSize)))
        return ERROR_INVALID_PARAMETER;
    if (pfSave && !tt_mem_writable(pfSave, sizeof(*pfSave))) return ERROR_INVALID_PARAMETER;
    *ppvOutAuthBuffer = nullptr;
    *pulOutAuthBufferSize = 0;
    if (pfSave) *pfSave = FALSE;
    return ERR_CANCELLED_;
}

static WINAPI ULONG tt_SspiPromptForCredentialsW(const WCHAR *pszTargetName, void *pUiInfo, DWORD dwAuthError,
                                                 const WCHAR *pszPackage, void *pInputAuthIdentity,
                                                 void **ppAuthIdentity, BOOL *pfSave, DWORD dwFlags)
{
    (void)dwAuthError; (void)pInputAuthIdentity; (void)dwFlags;
    if (!pszTargetName || !ppAuthIdentity || !tt_mem_writable(ppAuthIdentity, sizeof(*ppAuthIdentity)))
        return ERROR_INVALID_PARAMETER;
    *ppAuthIdentity = nullptr;
    if (pfSave) {
        if (!tt_mem_writable(pfSave, sizeof(*pfSave))) return ERROR_INVALID_PARAMETER;
        *pfSave = FALSE;
    }
    if (pUiInfo) {
        if (!tt_mem_readable(pUiInfo, sizeof(CREDUI_INFO_W_))) return ERROR_INVALID_PARAMETER;
        CREDUI_INFO_W_ ci{};
        memcpy(&ci, pUiInfo, sizeof(ci));
        if (ci.cbSize < sizeof(CREDUI_INFO_W_)) return ERROR_INVALID_PARAMETER;
    }
    if (pInputAuthIdentity && !tt_mem_readable(pInputAuthIdentity, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    std::u16string target, pkg;
    if (!read_guest_wstr(pszTargetName, target) || target.empty())
        return ERROR_INVALID_PARAMETER;
    if (!pszPackage || !read_guest_wstr(pszPackage, pkg) || pkg.empty())
        return ERR_NO_SUCH_PACKAGE_;
    if (!ieq_w(pkg, "Basic") && !ieq_w(pkg, "NTLM") && !ieq_w(pkg, "Negotiate") &&
        !ieq_w(pkg, "Kerberos") && !ieq_w(pkg, "Digest") && !ieq_w(pkg, "CredSSP"))
        return ERR_NO_SUCH_PACKAGE_;
    return ERR_CANCELLED_;
}

static WINAPI BOOL tt_CredPackAuthenticationBufferA(DWORD dwFlags, const char *pszUserName, const char *pszPassword,
                                                    BYTE *pPackedCredentials, DWORD *pcbPackedCredentials)
{
    if (!pszUserName) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string u, p;
    if (!read_guest_astr_u16(pszUserName, u, 1024) ||
        (pszPassword && !read_guest_astr_u16(pszPassword, p, 1024))) {
        if (!p.empty()) explicit_bzero(&p[0], p.size() * sizeof(char16_t));
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    BOOL r = tt_CredPackAuthenticationBufferW(dwFlags, (WCHAR *)u.c_str(),
                                              pszPassword ? (WCHAR *)p.c_str() : nullptr,
                                              pPackedCredentials, pcbPackedCredentials);
    if (!p.empty()) explicit_bzero(&p[0], p.size() * sizeof(char16_t));
    return r;
}

static WINAPI BOOL tt_CredUnPackAuthenticationBufferA(DWORD dwFlags, void *pAuthBuffer, DWORD cbAuthBuffer,
                                                      char *pszUserName, DWORD *pcchMaxUserName,
                                                      char *pszDomainName, DWORD *pcchMaxDomainName,
                                                      char *pszPassword, DWORD *pcchMaxPassword)
{
    if (!pcchMaxUserName || !tt_mem_writable(pcchMaxUserName, sizeof(*pcchMaxUserName))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pcchMaxDomainName && !tt_mem_writable(pcchMaxDomainName, sizeof(*pcchMaxDomainName))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pcchMaxPassword && !tt_mem_writable(pcchMaxPassword, sizeof(*pcchMaxPassword))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD need_u = 0, need_d = 0, need_p = 0;
    tt_CredUnPackAuthenticationBufferW(dwFlags, pAuthBuffer, cbAuthBuffer,
                                       nullptr, &need_u,
                                       nullptr, pcchMaxDomainName ? &need_d : nullptr,
                                       nullptr, pcchMaxPassword ? &need_p : nullptr);
    if (tt_get_last_error() != ERROR_INSUFFICIENT_BUFFER) return FALSE;
    size_t nu = need_u ? (size_t)need_u : 1u;
    size_t nd = need_d ? (size_t)need_d : 1u;
    size_t np = need_p ? (size_t)need_p : 1u;
    std::vector<WCHAR> wu, wd, wp;
    if (!tt::try_vec_grow(wu, nu) || !tt::try_vec_grow(wd, nd) || !tt::try_vec_grow(wp, np)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    wu.assign(nu, 0);
    wd.assign(nd, 0);
    wp.assign(np, 0);
    DWORD cu = (DWORD)wu.size(), cd = (DWORD)wd.size(), cp = (DWORD)wp.size();
    BOOL ok = tt_CredUnPackAuthenticationBufferW(dwFlags, pAuthBuffer, cbAuthBuffer,
                                                 wu.data(), &cu,
                                                 pcchMaxDomainName ? wd.data() : nullptr, pcchMaxDomainName ? &cd : nullptr,
                                                 pcchMaxPassword ? wp.data() : nullptr, pcchMaxPassword ? &cp : nullptr);
    if (!ok) {
        if (!wp.empty()) explicit_bzero(wp.data(), wp.size() * sizeof(WCHAR));
        return FALSE;
    }
    bool conv_oom = false;
    auto conv_acp = [&](const WCHAR *ws, DWORD cch, std::vector<char> &out) -> bool {
        size_t wlen = 0;
        while (wlen < cch && ws[wlen]) wlen++;
        if (wlen == 0) {
            if (!tt::try_vec_grow(out, 1u)) { conv_oom = true; return false; }
            out.assign(1, '\0');
            return true;
        }
        if (wlen > (size_t)INT_MAX) return false;
        int need = tt_utf16_to_acp(ws, (int)wlen, nullptr, 0);
        if (need < 0) return false;
        size_t sz = (size_t)need + 1u;
        if (!tt::try_vec_grow(out, sz)) { conv_oom = true; return false; }
        out.resize(sz);
        if (need > 0) tt_utf16_to_acp(ws, (int)wlen, out.data(), need);
        out[(size_t)need] = '\0';
        return true;
    };
    std::vector<char> vu, vd, vp;
    bool conv_ok = conv_acp(wu.data(), cu, vu) &&
                   (!pcchMaxDomainName || conv_acp(wd.data(), cd, vd)) &&
                   (!pcchMaxPassword || conv_acp(wp.data(), cp, vp));
    if (!wp.empty()) explicit_bzero(wp.data(), wp.size() * sizeof(WCHAR));
    if (!conv_ok) {
        if (!vp.empty()) explicit_bzero(vp.data(), vp.size());
        tt_set_last_error(conv_oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    DWORD ru = (DWORD)vu.size();
    DWORD rd = pcchMaxDomainName ? (DWORD)vd.size() : 0;
    DWORD rp = pcchMaxPassword ? (DWORD)vp.size() : 0;
    DWORD cap_u = 0, cap_d = 0, cap_p = 0;
    if (!tt_peek_copy(&cap_u, pcchMaxUserName, sizeof(cap_u)) ||
        (pcchMaxDomainName && !tt_peek_copy(&cap_d, pcchMaxDomainName, sizeof(cap_d))) ||
        (pcchMaxPassword && !tt_peek_copy(&cap_p, pcchMaxPassword, sizeof(cap_p)))) {
        if (!vp.empty()) explicit_bzero(vp.data(), vp.size());
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    bool small = (!pszUserName || cap_u < ru);
    if (pcchMaxDomainName && (!pszDomainName || cap_d < rd)) small = true;
    if (pcchMaxPassword && (!pszPassword || cap_p < rp)) small = true;
    if (small) {
        bool pok = tt_poke(pcchMaxUserName, ru) &&
                   (!pcchMaxDomainName || tt_poke(pcchMaxDomainName, rd)) &&
                   (!pcchMaxPassword || tt_poke(pcchMaxPassword, rp));
        if (!vp.empty()) explicit_bzero(vp.data(), vp.size());
        tt_set_last_error(pok ? ERROR_INSUFFICIENT_BUFFER : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(pszUserName, ru) ||
        (pcchMaxDomainName && !tt_mem_writable(pszDomainName, rd)) ||
        (pcchMaxPassword && !tt_mem_writable(pszPassword, rp))) {
        if (!vp.empty()) explicit_bzero(vp.data(), vp.size());
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    bool w_ok = tt_poke_copy(pszUserName, vu.data(), ru) && tt_poke(pcchMaxUserName, ru) &&
                (!pcchMaxDomainName || (tt_poke_copy(pszDomainName, vd.data(), rd) && tt_poke(pcchMaxDomainName, rd))) &&
                (!pcchMaxPassword || (tt_poke_copy(pszPassword, vp.data(), rp) && tt_poke(pcchMaxPassword, rp)));
    if (!vp.empty()) explicit_bzero(vp.data(), vp.size());
    if (!w_ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

static WINAPI DWORD tt_CredUIPromptForWindowsCredentialsA(CREDUI_INFO_A_ *pUiInfo, DWORD dwAuthError,
                                                          ULONG *pulAuthPackage, const void *pvInAuthBuffer,
                                                          ULONG ulInAuthBufferSize, void **ppvOutAuthBuffer,
                                                          ULONG *pulOutAuthBufferSize, BOOL *pfSave, DWORD dwFlags)
{
    if (pUiInfo) {
        if (!tt_mem_readable(pUiInfo, sizeof(CREDUI_INFO_A_)) || pUiInfo->cbSize < sizeof(CREDUI_INFO_A_))
            return ERROR_INVALID_PARAMETER;
    }
    return tt_CredUIPromptForWindowsCredentialsW(nullptr, dwAuthError, pulAuthPackage, pvInAuthBuffer,
                                                 ulInAuthBufferSize, ppvOutAuthBuffer, pulOutAuthBufferSize,
                                                 pfSave, dwFlags);
}

static WINAPI DWORD tt_CredUIPromptForWindowsCredentialsWorker(CREDUI_INFO_W_ *pUiInfo, DWORD dwAuthError,
                                                               ULONG *pulAuthPackage, const void *pvInAuthBuffer,
                                                               ULONG ulInAuthBufferSize, void **ppvOutAuthBuffer,
                                                               ULONG *pulOutAuthBufferSize, BOOL *pfSave,
                                                               DWORD dwFlags, void *pReserved1, void *pReserved2)
{
    (void)pReserved1; (void)pReserved2;
    return tt_CredUIPromptForWindowsCredentialsW(pUiInfo, dwAuthError, pulAuthPackage, pvInAuthBuffer,
                                                 ulInAuthBufferSize, ppvOutAuthBuffer, pulOutAuthBufferSize,
                                                 pfSave, dwFlags);
}

static WINAPI ULONG tt_SspiPromptForCredentialsA(const char *pszTargetName, void *pUiInfo, DWORD dwAuthError,
                                                 const char *pszPackage, void *pInputAuthIdentity,
                                                 void **ppAuthIdentity, BOOL *pfSave, DWORD dwFlags)
{
    if (!pszTargetName || !ppAuthIdentity || !tt_mem_writable(ppAuthIdentity, sizeof(*ppAuthIdentity)))
        return ERROR_INVALID_PARAMETER;
    *ppAuthIdentity = nullptr;
    if (pfSave) {
        if (!tt_mem_writable(pfSave, sizeof(*pfSave))) return ERROR_INVALID_PARAMETER;
        *pfSave = FALSE;
    }
    if (pUiInfo) {
        if (!tt_mem_readable(pUiInfo, sizeof(CREDUI_INFO_A_))) return ERROR_INVALID_PARAMETER;
        CREDUI_INFO_A_ ci{};
        memcpy(&ci, pUiInfo, sizeof(ci));
        if (ci.cbSize < sizeof(CREDUI_INFO_A_)) return ERROR_INVALID_PARAMETER;
    }
    std::u16string target, pkg;
    if (!read_guest_astr_u16(pszTargetName, target, 1024) || target.empty())
        return ERROR_INVALID_PARAMETER;
    if (!pszPackage || !read_guest_astr_u16(pszPackage, pkg, 256) || pkg.empty())
        return ERR_NO_SUCH_PACKAGE_;
    return tt_SspiPromptForCredentialsW((const WCHAR *)target.c_str(), nullptr, dwAuthError,
                                        (const WCHAR *)pkg.c_str(), pInputAuthIdentity,
                                        ppAuthIdentity, pfSave, dwFlags);
}

/* ---- SSPI CredUI context marshal/unmarshal & update ---- */
namespace {
constexpr ULONG SEC_E_OK_                   = 0x00000000u;
constexpr ULONG SEC_E_INSUFFICIENT_MEMORY_  = 0x80090300u;
constexpr ULONG SEC_E_INVALID_HANDLE_       = 0x80090301u;
constexpr ULONG SEC_E_SECPKG_NOT_FOUND_     = 0x80090305u;
constexpr ULONG SEC_E_INVALID_TOKEN_        = 0x80090308u;
constexpr ULONG SEC_E_INVALID_PARAMETER_    = 0x80090361u;

struct SSPI_UNICODE_STRING_ {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
};
struct SSPI_BYTE_VECTOR_ {
    ULONG  ByteArrayOffset;
    USHORT ByteArrayLength;
};
struct SSPI_CREDUI_CONTEXT_VECTOR_ {
    ULONG  CredUIContextArrayOffset;
    USHORT CredUIContextCount;
};
struct SSPI_MARSHALED_CONTEXT_ {
    BYTE   StructureType[16];
    USHORT cbHeaderLength;
    DWORD  LogonIdLo;
    LONG   LogonIdHi;
    BYTE   MarshaledDataType[16];
    ULONG  MarshaledDataOffset;
    USHORT MarshaledDataLength;
};
struct SSPI_CREDUI_CONTEXT_ {
    USHORT               cbHeaderLength;
    HANDLE               CredUIContextHandle;
    void                *UIInfo;
    ULONG                dwAuthError;
    void                *pInputAuthIdentity;
    SSPI_UNICODE_STRING_ *TargetName;
};
static_assert(sizeof(SSPI_CREDUI_CONTEXT_VECTOR_) == 8, "SEC_WINNT_CREDUI_CONTEXT_VECTOR ABI size");
static_assert(sizeof(SSPI_BYTE_VECTOR_) == 8, "SEC_WINNT_AUTH_BYTE_VECTOR ABI size");
static_assert(sizeof(SSPI_MARSHALED_CONTEXT_) == 52, "CREDUIWIN_MARSHALED_CONTEXT ABI size");
static_assert(sizeof(SSPI_CREDUI_CONTEXT_) == (sizeof(void *) == 8 ? 48 : 24), "SEC_WINNT_CREDUI_CONTEXT ABI size");

bool is_known_marshaled_struct_type(const BYTE g[16])
{
    /* CREDUIWIN_STRUCTURE_TYPE_SSPIPFC ({3c3e93d9-d96b-49b5-94a7-458592088337}) and
     * SSPIPFC_STRUCTURE_TYPE_CREDUI_CONTEXT ({c2fffe6f-503d-4c3d-a95e-bce821213d44}) */
    static const BYTE k_struct_types[2][16] = {
        { 0xd9, 0x93, 0x3e, 0x3c, 0x6b, 0xd9, 0xb5, 0x49, 0x94, 0xa7, 0x45, 0x85, 0x92, 0x08, 0x83, 0x37 },
        { 0x6f, 0xfe, 0xff, 0xc2, 0x3d, 0x50, 0x3d, 0x4c, 0xa9, 0x5e, 0xbc, 0xe8, 0x21, 0x21, 0x3d, 0x44 },
    };
    return memcmp(g, k_struct_types[0], 16) == 0 || memcmp(g, k_struct_types[1], 16) == 0;
}

bool is_known_sspi_cred_type(const BYTE g[16])
{
    /* SEC_WINNT_AUTH_DATA_TYPE_PASSWORD, CERT, CSP_DATA */
    static const BYTE k_known[3][16] = {
        { 0x2f, 0xc3, 0xbf, 0x28, 0xf6, 0x10, 0x38, 0x47, 0x98, 0xd1, 0x1a, 0xc0, 0x61, 0xdf, 0x71, 0x6a },
        { 0xad, 0x69, 0x5f, 0x23, 0xfb, 0x73, 0xbc, 0x4d, 0x82, 0x03, 0x06, 0x29, 0xe7, 0x39, 0x33, 0x9b },
        { 0x79, 0x98, 0xfd, 0x68, 0x9c, 0x07, 0xfe, 0x4d, 0x82, 0x81, 0x57, 0x8a, 0xad, 0xc1, 0xc1, 0x00 },
    };
    for (int i = 0; i < 3; i++)
        if (memcmp(g, k_known[i], 16) == 0) return true;
    return false;
}
} /* namespace */

static WINAPI ULONG tt_SspiGetCredUIContext(HANDLE ContextHandle, const void *CredType, void *Luid,
                                            void **CredUIContextHandles, HANDLE *TokenHandle)
{
    if (CredUIContextHandles && tt_mem_writable(CredUIContextHandles, sizeof(*CredUIContextHandles)))
        *CredUIContextHandles = nullptr;
    if (TokenHandle) {
        if (!tt_mem_writable(TokenHandle, sizeof(*TokenHandle))) return SEC_E_INVALID_HANDLE_;
        *TokenHandle = nullptr;
    }
    if (!CredType || !tt_mem_readable(CredType, 16)) return SEC_E_SECPKG_NOT_FOUND_;
    if (!CredUIContextHandles || !tt_mem_writable(CredUIContextHandles, sizeof(*CredUIContextHandles)))
        return SEC_E_INVALID_HANDLE_;
    if (Luid && !tt_mem_readable(Luid, 8)) return SEC_E_INVALID_HANDLE_;

    BYTE want_type[16];
    memcpy(want_type, CredType, 16);
    if (!ContextHandle) return SEC_E_INVALID_HANDLE_;

    std::vector<BYTE> data;
    BYTE stored_type[16] = {};
    bool found = false;
    bool oom = false;
    {
        auto &st = credui_state();
        tt::ScopedLock lk(st.mu);
        auto it = st.sspi_ctxs.find((uintptr_t)ContextHandle);
        if (it != st.sspi_ctxs.end()) {
            found = true;
            memcpy(stored_type, it->second.cred_type, 16);
            size_t sz = it->second.flat_data.size();
            if (sz) {
                if (!tt::try_alloc_probe(sz)) oom = true;
                else data.assign(it->second.flat_data.begin(), it->second.flat_data.end());
            }
        }
    }
    if (oom) return SEC_E_INSUFFICIENT_MEMORY_;
    if (!found) {
        if (!is_known_sspi_cred_type(want_type)) return SEC_E_SECPKG_NOT_FOUND_;
        return SEC_E_INVALID_HANDLE_;
    }
    if (!is_known_sspi_cred_type(want_type) && memcmp(want_type, stored_type, 16) != 0) {
        if (!data.empty()) explicit_bzero(data.data(), data.size());
        return SEC_E_SECPKG_NOT_FOUND_;
    }
    if (data.size() > 0xFFFFu) {
        explicit_bzero(data.data(), data.size());
        return SEC_E_INSUFFICIENT_MEMORY_;
    }

    size_t hdr_sz = sizeof(SSPI_CREDUI_CONTEXT_VECTOR_) + sizeof(SSPI_BYTE_VECTOR_);
    size_t total = 0;
    if (!tt::checked_add(hdr_sz, data.size(), &total)) {
        if (!data.empty()) explicit_bzero(data.data(), data.size());
        return SEC_E_INSUFFICIENT_MEMORY_;
    }
    BYTE *buf = (BYTE *)tt_local_alloc(total, true);
    if (!buf) {
        if (!data.empty()) explicit_bzero(data.data(), data.size());
        return SEC_E_INSUFFICIENT_MEMORY_;
    }
    SSPI_CREDUI_CONTEXT_VECTOR_ vec{};
    vec.CredUIContextArrayOffset = (ULONG)sizeof(SSPI_CREDUI_CONTEXT_VECTOR_);
    vec.CredUIContextCount = 1;
    SSPI_BYTE_VECTOR_ bv{};
    bv.ByteArrayOffset = (ULONG)hdr_sz;
    bv.ByteArrayLength = (USHORT)data.size();
    memcpy(buf, &vec, sizeof vec);
    memcpy(buf + sizeof vec, &bv, sizeof bv);
    if (!data.empty()) {
        memcpy(buf + hdr_sz, data.data(), data.size());
        explicit_bzero(data.data(), data.size());
    }
    if (!tt_poke(CredUIContextHandles, (void *)buf)) {
        explicit_bzero(buf, total);
        tt_LocalFree(buf);
        return SEC_E_INVALID_PARAMETER_;
    }

    if (TokenHandle && tt_mem_writable(TokenHandle, sizeof(*TokenHandle))) {
        typedef HANDLE (WINAPI *gcp_t)(void);
        typedef BOOL (WINAPI *opt_t)(HANDLE, DWORD, HANDLE *);
        typedef BOOL (WINAPI *ch_t)(HANDLE);
        static void *s_gcp = nullptr;
        static void *s_opt = nullptr;
        static void *s_ch = nullptr;
        auto gcp = (gcp_t)tt_cached_builtin(&s_gcp, "kernel32", "GetCurrentProcess");
        auto opt = (opt_t)tt_cached_builtin(&s_opt, "advapi32", "OpenProcessToken");
        auto ch = (ch_t)tt_cached_builtin(&s_ch, "kernel32", "CloseHandle");
        HANDLE tok = nullptr;
        if (gcp && opt && opt(gcp(), 0x0008u /* TOKEN_QUERY */, &tok)) {
            if (!tt_poke(TokenHandle, tok) && ch) ch(tok);
        }
    }
    return SEC_E_OK_;
}

static WINAPI ULONG tt_SspiUpdateCredentials(HANDLE ContextHandle, const void *CredType,
                                             ULONG FlatCredUIContextLength, const BYTE *FlatCredUIContext)
{
    if (!ContextHandle) return SEC_E_INVALID_PARAMETER_;
    if (!CredType || !tt_mem_readable(CredType, 16)) return SEC_E_INVALID_PARAMETER_;
    if (FlatCredUIContextLength && (!FlatCredUIContext || !tt_mem_readable(FlatCredUIContext, FlatCredUIContextLength)))
        return SEC_E_INVALID_PARAMETER_;

    BYTE ctype[16];
    memcpy(ctype, CredType, 16);
    std::vector<BYTE> staged;
    if (FlatCredUIContextLength) {
        if (!tt::try_alloc_probe(FlatCredUIContextLength)) return SEC_E_INSUFFICIENT_MEMORY_;
        staged.resize(FlatCredUIContextLength);
        memcpy(staged.data(), FlatCredUIContext, FlatCredUIContextLength);
    }

    auto &st = credui_state();
    tt::ScopedLock lk(st.mu);
    auto it = st.sspi_ctxs.find((uintptr_t)ContextHandle);
    if (it == st.sspi_ctxs.end()) {
        if (!staged.empty()) explicit_bzero(staged.data(), staged.size());
        return SEC_E_INVALID_HANDLE_;
    }
    it->second.wipe();
    memcpy(it->second.cred_type, ctype, 16);
    it->second.flat_data = std::move(staged);
    return SEC_E_OK_;
}

static WINAPI ULONG tt_SspiUnmarshalCredUIContext(const BYTE *MarshaledCredUIContext,
                                                  ULONG MarshaledCredUIContextLength, void **CredUIContext)
{
    void *z = nullptr;
    if (!CredUIContext || !tt_probe_poke_copy(CredUIContext, &z, sizeof z)) return SEC_E_INVALID_TOKEN_;
    if (!MarshaledCredUIContext || MarshaledCredUIContextLength < sizeof(SSPI_CREDUI_CONTEXT_) ||
        !tt_mem_readable(MarshaledCredUIContext, MarshaledCredUIContextLength))
        return SEC_E_INVALID_TOKEN_;

    if (!tt::try_alloc_probe(MarshaledCredUIContextLength)) return SEC_E_INSUFFICIENT_MEMORY_;
    std::vector<BYTE> snap(MarshaledCredUIContextLength);
    if (!tt_probe_peek_copy(snap.data(), MarshaledCredUIContext, MarshaledCredUIContextLength))
        return SEC_E_INVALID_TOKEN_;

    SspiCredUiEntry entry;
    bool parsed = false;

    /* Format 1: CREDUIWIN_MARSHALED_CONTEXT */
    if (snap.size() >= sizeof(SSPI_MARSHALED_CONTEXT_)) {
        SSPI_MARSHALED_CONTEXT_ mc{};
        memcpy(&mc, snap.data(), sizeof mc);
        size_t data_end = 0;
        if (is_known_marshaled_struct_type(mc.StructureType) &&
            mc.cbHeaderLength >= sizeof(SSPI_MARSHALED_CONTEXT_) &&
            mc.cbHeaderLength <= snap.size() &&
            tt::checked_add((size_t)mc.MarshaledDataOffset, (size_t)mc.MarshaledDataLength, &data_end) &&
            data_end <= snap.size() &&
            (mc.MarshaledDataLength == 0 || mc.MarshaledDataOffset >= mc.cbHeaderLength)) {
            memcpy(entry.cred_type, mc.MarshaledDataType, 16);
            entry.logon_lo = mc.LogonIdLo;
            entry.logon_hi = mc.LogonIdHi;
            if (mc.MarshaledDataLength) {
                if (!tt::try_alloc_probe(mc.MarshaledDataLength)) {
                    explicit_bzero(snap.data(), snap.size());
                    return SEC_E_INSUFFICIENT_MEMORY_;
                }
                entry.flat_data.assign(snap.data() + mc.MarshaledDataOffset, snap.data() + data_end);
            }
            parsed = true;
        }
    }

    /* Format 2: Flat SEC_WINNT_CREDUI_CONTEXT */
    if (!parsed) {
        SSPI_CREDUI_CONTEXT_ sc{};
        memcpy(&sc, snap.data(), sizeof sc);
        if (sc.cbHeaderLength == sizeof(SSPI_CREDUI_CONTEXT_)) {
            entry.auth_error = sc.dwAuthError;
            if (sc.TargetName && tt_mem_readable(sc.TargetName, sizeof(SSPI_UNICODE_STRING_))) {
                SSPI_UNICODE_STRING_ us{};
                memcpy(&us, sc.TargetName, sizeof us);
                if (us.Length > 0xFFFCu) {
                    explicit_bzero(snap.data(), snap.size());
                    return SEC_E_INVALID_TOKEN_;
                }
                if (us.Length && us.Buffer && (us.Length % sizeof(WCHAR)) == 0 &&
                    tt_mem_readable(us.Buffer, us.Length)) {
                    size_t nch = us.Length / sizeof(WCHAR);
                    if (!tt::try_alloc_probe(us.Length)) {
                        explicit_bzero(snap.data(), snap.size());
                        return SEC_E_INSUFFICIENT_MEMORY_;
                    }
                    entry.target.resize(nch);
                    memcpy(&entry.target[0], us.Buffer, us.Length);
                }
            }
            if (snap.size() > sizeof(SSPI_CREDUI_CONTEXT_)) {
                size_t extra = snap.size() - sizeof(SSPI_CREDUI_CONTEXT_);
                if (!tt::try_alloc_probe(extra)) {
                    explicit_bzero(snap.data(), snap.size());
                    entry.wipe();
                    return SEC_E_INSUFFICIENT_MEMORY_;
                }
                entry.flat_data.assign(snap.data() + sizeof(SSPI_CREDUI_CONTEXT_), snap.data() + snap.size());
            }
            parsed = true;
        }
    }
    explicit_bzero(snap.data(), snap.size());
    if (!parsed) {
        entry.wipe();
        return SEC_E_INVALID_TOKEN_;
    }

    size_t total = sizeof(SSPI_CREDUI_CONTEXT_);
    size_t tbytes = 0;
    if (!entry.target.empty()) {
        if (!tt::checked_mul(entry.target.size() + 1, sizeof(WCHAR), &tbytes) ||
            !tt::checked_add(total, sizeof(SSPI_UNICODE_STRING_), &total) ||
            !tt::checked_add(total, tbytes, &total)) {
            entry.wipe();
            return SEC_E_INSUFFICIENT_MEMORY_;
        }
    }
    BYTE *out = (BYTE *)tt_local_alloc(total, true);
    if (!out) {
        entry.wipe();
        return SEC_E_INSUFFICIENT_MEMORY_;
    }

    SSPI_CREDUI_CONTEXT_ *ctx = (SSPI_CREDUI_CONTEXT_ *)out;
    ctx->cbHeaderLength = sizeof(SSPI_CREDUI_CONTEXT_);
    ctx->dwAuthError = entry.auth_error;
    if (!entry.target.empty()) {
        SSPI_UNICODE_STRING_ *us = (SSPI_UNICODE_STRING_ *)(out + sizeof(SSPI_CREDUI_CONTEXT_));
        WCHAR *wbuf = (WCHAR *)(out + sizeof(SSPI_CREDUI_CONTEXT_) + sizeof(SSPI_UNICODE_STRING_));
        memcpy(wbuf, entry.target.data(), entry.target.size() * sizeof(WCHAR));
        wbuf[entry.target.size()] = 0;
        us->Length = (USHORT)(entry.target.size() * sizeof(WCHAR));
        us->MaximumLength = (USHORT)((entry.target.size() + 1) * sizeof(WCHAR));
        us->Buffer = wbuf;
        ctx->TargetName = us;
    }

    uintptr_t hval = 0;
    uint64_t seq = 0;
    {
        auto &st = credui_state();
        tt::ScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.sspi_ctxs)) {
            lk.unlock();
            tt_heap_free(out);
            entry.wipe();
            return SEC_E_INSUFFICIENT_MEMORY_;
        }
        uintptr_t start = st.next_sspi_handle;
        do {
            uintptr_t cand = st.next_sspi_handle++;
            if (cand && st.sspi_ctxs.find(cand) == st.sspi_ctxs.end()) { hval = cand; break; }
        } while (st.next_sspi_handle != start);
        if (!hval) {
            lk.unlock();
            tt_heap_free(out);
            entry.wipe();
            return SEC_E_INSUFFICIENT_MEMORY_;
        }
        seq = st.next_sspi_seq++;
        entry.seq = seq;
        st.sspi_ctxs.emplace(hval, std::move(entry));
    }
    ctx->CredUIContextHandle = (HANDLE)hval;
    if (!tt_probe_poke_copy(CredUIContext, &out, sizeof out)) {
        SspiCredUiEntry dropped;
        bool owned = false;
        {
            auto &st = credui_state();
            tt::ScopedLock lk(st.mu);
            auto it = st.sspi_ctxs.find(hval);
            if (it != st.sspi_ctxs.end() && it->second.seq == seq) {
                dropped = std::move(it->second);
                st.sspi_ctxs.erase(it);
                owned = true;
            }
        }
        if (owned) dropped.wipe();
        tt_heap_free(out);
        return SEC_E_INVALID_TOKEN_;
    }
    return SEC_E_OK_;
}

static WINAPI BOOLEAN tt_SspiIsPromptingNeeded(ULONG ErrorOrNtStatus)
{
    switch (ErrorOrNtStatus) {
    case 0x8009030Cu: /* SEC_E_LOGON_DENIED */
    case 0x8009030Eu: /* SEC_E_NO_CREDENTIALS */
    case 0xC000006Du: /* STATUS_LOGON_FAILURE */
    case 1326u:       /* ERROR_LOGON_FAILURE */
        return TRUE;
    default:
        return FALSE;
    }
}

TT_EXPORTS("credui", credui,
    TT_X(CredPackAuthenticationBufferA),
    TT_X(CredPackAuthenticationBufferW),
    TT_X(CredUnPackAuthenticationBufferA),
    TT_X(CredUnPackAuthenticationBufferW),
    TT_X(CredUIPromptForWindowsCredentialsA),
    TT_X(CredUIPromptForWindowsCredentialsWorker),
    TT_X(SspiPromptForCredentialsA),
    TT_X(SspiGetCredUIContext),
    TT_X(SspiUpdateCredentials),
    TT_X(SspiUnmarshalCredUIContext),
    TT_X(SspiIsPromptingNeeded),
    TT_X(CredUIParseUserNameA),
    TT_X(CredUIParseUserNameW),
    TT_X(CredUIConfirmCredentialsA),
    TT_X(CredUIConfirmCredentialsW),
    TT_X(CredUIStoreSSOCredW),
    TT_X(CredUIStoreSSOCredA),
    TT_X(CredUIReadSSOCredW),
    TT_X(CredUIReadSSOCredA),
    TT_X(CredUIInitControls),
    TT_X(CredUIPromptForCredentialsA),
    TT_X(CredUIPromptForCredentialsW),
    TT_X(CredUICmdLinePromptForCredentialsA),
    TT_X(CredUICmdLinePromptForCredentialsW),
    TT_X(CredUIPromptForWindowsCredentialsW),
    TT_X(SspiPromptForCredentialsW))
