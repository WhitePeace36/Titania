/*
 * credui.dll: Credential UI, username parsing, authentication buffer packing/unpacking,
 * SSO credential persistence, and SSPI credential prompt APIs.
 */
#include "titania.h"
#include "util/guest_probe.h"
#include <cstring>
#include <mutex>
#include <string>
#include <strings.h>
#include <unordered_map>
#include <vector>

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

struct UNICODE_STRING_CRED_ {
    USHORT Length;
    USHORT MaximumLength;
    ULONG_PTR BufferOffset; /* offset from start of packed auth buffer */
};

struct KERB_INTERACTIVE_LOGON_PACKED_ {
    ULONG MessageType;
    UNICODE_STRING_CRED_ LogonDomainName;
    UNICODE_STRING_CRED_ UserName;
    UNICODE_STRING_CRED_ Password;
};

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

struct CredUiState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    bool controls_inited = false;
    std::vector<PendingCred> pending;
    std::unordered_map<std::string, SsoEntry> sso;

    ~CredUiState()
    {
        for (auto &p : pending) p.wipe();
        for (auto &kv : sso) kv.second.wipe();
    }
};

CredUiState &credui_state() { static CredUiState s; return s; }

static bool read_guest_wstr(const WCHAR *p, std::u16string &out, size_t max_chars) { return tt_read_guest_wstr(p, out, max_chars, true); }

static bool read_guest_astr_u16(const char *p, std::u16string &out, size_t max_chars)
{
    out.clear();
    if (!p) return true;
    size_t n = 0;
    if (!tt_safe_strnlen(p, 1, max_chars, &n) || n >= max_chars) return false;
    if (n == 0) return true;
    std::string s(p, n);
    WCHAR stack_buf[256] = {};
    std::vector<WCHAR> heap_buf;
    int need = tt_acp_to_utf16(s.c_str(), (int)s.size(), nullptr, 0);
    if (need > 0) {
        WCHAR *dst = stack_buf;
        if ((size_t)need > 256) {
            heap_buf.resize((size_t)need);
            dst = heap_buf.data();
        }
        int got = tt_acp_to_utf16(s.c_str(), (int)s.size(), dst, need);
        if (got > 0) out.assign((const char16_t *)dst, (size_t)got);
    }
    explicit_bzero(&s[0], s.size());
    explicit_bzero(stack_buf, sizeof(stack_buf));
    if (!heap_buf.empty()) explicit_bzero(heap_buf.data(), heap_buf.size() * sizeof(WCHAR));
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
    auto pCredWrite = (cred_write_fn)tt_builtin_lookup("advapi32", "CredWriteW");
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
    if (!read_guest_wstr(pszUserName, input, 1024)) return ERROR_INVALID_PARAMETER;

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
    if (!read_guest_wstr(pszUserName, raw_user, 1024) || !read_guest_wstr(pszPassword, pass, 1024)) {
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

    size_t off_dom = sizeof(KERB_INTERACTIVE_LOGON_PACKED_);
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
    KERB_INTERACTIVE_LOGON_PACKED_ hdr{};
    hdr.MessageType = (dwFlags & CRED_PACK_GENERIC_CREDENTIALS_) ? GENERIC_PACKED_CRED_TYPE_ : KERB_INTERACTIVE_LOGON_TYPE_;
    hdr.LogonDomainName.Length = (USHORT)dom_b;
    hdr.LogonDomainName.MaximumLength = (USHORT)(dom_b + sizeof(WCHAR));
    hdr.LogonDomainName.BufferOffset = (ULONG_PTR)off_dom;
    hdr.UserName.Length = (USHORT)usr_b;
    hdr.UserName.MaximumLength = (USHORT)(usr_b + sizeof(WCHAR));
    hdr.UserName.BufferOffset = (ULONG_PTR)off_usr;
    hdr.Password.Length = (USHORT)pwd_b;
    hdr.Password.MaximumLength = (USHORT)(pwd_b + sizeof(WCHAR));
    hdr.Password.BufferOffset = (ULONG_PTR)off_pwd;

    memcpy(pPackedCredentials, &hdr, sizeof(hdr));
    if (dom_b) memcpy(pPackedCredentials + off_dom, dom.data(), dom_b);
    if (usr_b) memcpy(pPackedCredentials + off_usr, user.data(), usr_b);
    if (pwd_b) memcpy(pPackedCredentials + off_pwd, pass.data(), pwd_b);

    if (!pass.empty()) explicit_bzero(&pass[0], pass.size() * sizeof(char16_t));
    *pcbPackedCredentials = (DWORD)total;
    tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
    return TRUE;
}

static bool extract_packed_u16(const BYTE *buf, size_t cb, const UNICODE_STRING_CRED_ &us, std::u16string &out)
{
    out.clear();
    if (us.Length == 0) return true;
    if ((us.Length & 1u) != 0) return false;
    size_t end = 0;
    uintptr_t ptr = 0;
    if (us.BufferOffset < sizeof(KERB_INTERACTIVE_LOGON_PACKED_) ||
        !tt::checked_add((size_t)us.BufferOffset, (size_t)us.Length, &end) ||
        end > cb ||
        !tt::checked_add((uintptr_t)buf, (size_t)us.BufferOffset, &ptr) ||
        !tt_mem_readable((const void *)ptr, us.Length))
        return false;
    out.resize(us.Length / sizeof(WCHAR));
    memcpy(&out[0], (const void *)ptr, us.Length);
    return true;
}

static WINAPI BOOL tt_CredUnPackAuthenticationBufferW(DWORD dwFlags, void *pAuthBuffer, DWORD cbAuthBuffer,
                                                      WCHAR *pszUserName, DWORD *pcchMaxUserName,
                                                      WCHAR *pszDomainName, DWORD *pcchMaxDomainName,
                                                      WCHAR *pszPassword, DWORD *pcchMaxPassword)
{
    (void)dwFlags;
    if (!pAuthBuffer || cbAuthBuffer < sizeof(KERB_INTERACTIVE_LOGON_PACKED_) ||
        !tt_mem_readable(pAuthBuffer, sizeof(KERB_INTERACTIVE_LOGON_PACKED_))) {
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

    KERB_INTERACTIVE_LOGON_PACKED_ hdr{};
    memcpy(&hdr, pAuthBuffer, sizeof(hdr));
    if (hdr.MessageType != 0 &&
        hdr.MessageType != KERB_INTERACTIVE_LOGON_TYPE_ &&
        hdr.MessageType != GENERIC_PACKED_CRED_TYPE_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    const BYTE *bytes = (const BYTE *)pAuthBuffer;
    std::u16string dom, usr, pwd;
    if (!extract_packed_u16(bytes, cbAuthBuffer, hdr.LogonDomainName, dom) ||
        !extract_packed_u16(bytes, cbAuthBuffer, hdr.UserName, usr) ||
        !extract_packed_u16(bytes, cbAuthBuffer, hdr.Password, pwd)) {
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
    if (!read_guest_wstr(pszTargetName, target, 1024) || target.empty())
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
    if (!read_guest_wstr(pszRealm, realm, 512) ||
        !read_guest_wstr(pszUsername, user, 512) ||
        !read_guest_wstr(pszPassword, pass, 512)) {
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
        auto &st = credui_state();
        tt::ScopedLock lk(st.mu);
        auto it = st.sso.find(key);
        if (it != st.sso.end()) it->second.wipe();
        SsoEntry e;
        e.username = user;
        e.password = pass;
        e.persisted = bPersist != FALSE;
        st.sso[std::move(key)] = std::move(e);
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
        if (!read_guest_wstr(pszRealm, realm, 512) || realm.empty()) return ERROR_INVALID_PARAMETER;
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
    *ppszUsername = out;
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
    *ppszUsername = out;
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
    if (!read_guest_wstr(pszTargetName, target, 1024) || target.empty())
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
    if (!read_guest_wstr(pszTargetName, target, 1024) || target.empty())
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
    if (!read_guest_wstr(pszTargetName, target, 1024) || target.empty())
        return ERROR_INVALID_PARAMETER;
    if (!pszPackage || !read_guest_wstr(pszPackage, pkg, 256) || pkg.empty())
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
    std::vector<WCHAR> wu(need_u ? need_u : 1, 0);
    std::vector<WCHAR> wd(need_d ? need_d : 1, 0);
    std::vector<WCHAR> wp(need_p ? need_p : 1, 0);
    DWORD cu = (DWORD)wu.size(), cd = (DWORD)wd.size(), cp = (DWORD)wp.size();
    BOOL ok = tt_CredUnPackAuthenticationBufferW(dwFlags, pAuthBuffer, cbAuthBuffer,
                                                 wu.data(), &cu,
                                                 pcchMaxDomainName ? wd.data() : nullptr, pcchMaxDomainName ? &cd : nullptr,
                                                 pcchMaxPassword ? wp.data() : nullptr, pcchMaxPassword ? &cp : nullptr);
    if (!ok) {
        if (!wp.empty()) explicit_bzero(wp.data(), wp.size() * sizeof(WCHAR));
        return FALSE;
    }
    auto conv_acp = [](const WCHAR *ws, DWORD cch, std::vector<char> &out) -> bool {
        size_t wlen = 0;
        while (wlen < cch && ws[wlen]) wlen++;
        if (wlen == 0) { out.assign(1, '\0'); return true; }
        int need = tt_utf16_to_acp(ws, (int)wlen, nullptr, 0);
        if (need < 0) return false;
        out.resize((size_t)need + 1);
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
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    DWORD ru = (DWORD)vu.size();
    DWORD rd = pcchMaxDomainName ? (DWORD)vd.size() : 0;
    DWORD rp = pcchMaxPassword ? (DWORD)vp.size() : 0;
    bool small = (!pszUserName || *pcchMaxUserName < ru);
    if (pcchMaxDomainName && (!pszDomainName || *pcchMaxDomainName < rd)) small = true;
    if (pcchMaxPassword && (!pszPassword || *pcchMaxPassword < rp)) small = true;
    if (small) {
        *pcchMaxUserName = ru;
        if (pcchMaxDomainName) *pcchMaxDomainName = rd;
        if (pcchMaxPassword) *pcchMaxPassword = rp;
        if (!vp.empty()) explicit_bzero(vp.data(), vp.size());
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(pszUserName, ru) ||
        (pcchMaxDomainName && !tt_mem_writable(pszDomainName, rd)) ||
        (pcchMaxPassword && !tt_mem_writable(pszPassword, rp))) {
        if (!vp.empty()) explicit_bzero(vp.data(), vp.size());
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    memcpy(pszUserName, vu.data(), ru);
    *pcchMaxUserName = ru;
    if (pcchMaxDomainName) { memcpy(pszDomainName, vd.data(), rd); *pcchMaxDomainName = rd; }
    if (pcchMaxPassword) { memcpy(pszPassword, vp.data(), rp); *pcchMaxPassword = rp; }
    if (!vp.empty()) explicit_bzero(vp.data(), vp.size());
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

static WINAPI ULONG tt_SspiGetCredUIContext(HANDLE ContextHandle, const void *CredType, void *Luid,
                                            void **CredUIContextHandles, HANDLE *TokenHandle)
{
    (void)ContextHandle; (void)Luid;
    if (CredUIContextHandles && tt_mem_writable(CredUIContextHandles, sizeof(*CredUIContextHandles)))
        *CredUIContextHandles = nullptr;
    if (TokenHandle && tt_mem_writable(TokenHandle, sizeof(*TokenHandle)))
        *TokenHandle = nullptr;
    if (!CredType || !tt_mem_readable(CredType, 16)) return 0x80090305u; /* SEC_E_SECPKG_NOT_FOUND */
    if (!CredUIContextHandles || !tt_mem_writable(CredUIContextHandles, sizeof(*CredUIContextHandles)))
        return 0x80090302u;
    return 0x80090302u; /* SEC_E_UNSUPPORTED_FUNCTION */
}

static WINAPI ULONG tt_SspiUpdateCredentials(HANDLE ContextHandle, const void *CredType,
                                             ULONG FlatCredUIContextLength, const BYTE *FlatCredUIContext)
{
    (void)ContextHandle;
    if (!CredType || !tt_mem_readable(CredType, 16)) return 0x80090302u;
    if (FlatCredUIContextLength && (!FlatCredUIContext || !tt_mem_readable(FlatCredUIContext, FlatCredUIContextLength)))
        return 0x80090302u;
    return 0x80090302u; /* SEC_E_UNSUPPORTED_FUNCTION */
}

static WINAPI ULONG tt_SspiUnmarshalCredUIContext(const BYTE *MarshaledCredUIContext,
                                                  ULONG MarshaledCredUIContextLength, void **CredUIContext)
{
    if (!CredUIContext || !tt_mem_writable(CredUIContext, sizeof(*CredUIContext))) return 0x80090302u;
    *CredUIContext = nullptr;
    if (MarshaledCredUIContextLength &&
        (!MarshaledCredUIContext || !tt_mem_readable(MarshaledCredUIContext, MarshaledCredUIContextLength)))
        return 0x80090302u;
    return 0x80090302u; /* SEC_E_UNSUPPORTED_FUNCTION */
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
